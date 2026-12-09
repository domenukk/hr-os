//! Hierarchical directory operations, entry-set serialization, and transactional rollback for
//! [`ExfatDriver`].

use alloc::vec;
use alloc::vec::Vec;

use super::{
    compute_entry_set_checksum, compute_name_hash, decode_utf16_name, names_equal_ci, read_u16_le,
    read_u32_le, read_u64_le, split_safe_exfat_path, write_u16_le, write_u32_le, write_u64_le,
    BlockDevice, ExfatDirEntry, ExfatDriver, DEFAULT_TIMESTAMP_DOS, DIR_ENTRY_BYTES,
    ENTRY_IN_USE_MASK, ENTRY_TYPE_BENIGN_SECONDARY_MIN, ENTRY_TYPE_END, ENTRY_TYPE_FILE,
    ENTRY_TYPE_FILENAME, ENTRY_TYPE_STREAM, ERR_EEXIST, ERR_EINVAL, ERR_EISDIR, ERR_ENOENT,
    ERR_ENOTDIR, ERR_ENOTEMPTY, ERR_IO, EXFAT_ATTR_ARCHIVE, EXFAT_ATTR_DIRECTORY, FAT_EOC,
    MAX_FILENAME_UNITS, NAME_CHARS_PER_ENTRY, STREAM_FLAG_ALLOC_POSSIBLE, STREAM_FLAG_NO_FAT_CHAIN,
};

type DirLocation = (u32, u8, u64);
type ParentEntryMeta = (u32, u8, u64, usize);

impl<B: BlockDevice> ExfatDriver<B> {
    pub(super) fn list_dir_cluster(
        &mut self,
        dir_cluster: u32,
        stream_flags: u8,
        dir_len: u64,
    ) -> Result<Vec<ExfatDirEntry>, i64> {
        let chain = self.collect_cluster_chain(dir_cluster, stream_flags, dir_len)?;
        let bpc = self.geom.bytes_per_cluster;
        let total_bytes = chain.len().checked_mul(bpc).ok_or(ERR_IO)?;
        let mut raw = vec![0u8; total_bytes];
        for (i, &cl) in chain.iter().enumerate() {
            self.read_cluster(cl, &mut raw[i * bpc..(i + 1) * bpc])?;
        }
        let mut entries = Vec::new();
        let total_slots = raw.len() / DIR_ENTRY_BYTES;
        let mut idx = 0usize;
        while idx < total_slots {
            let off = idx * DIR_ENTRY_BYTES;
            let etype = raw[off];
            if etype == ENTRY_TYPE_END {
                break;
            }
            if etype == ENTRY_TYPE_FILE {
                let sec_cnt = raw[off + 1];
                let set_slots = 1usize + sec_cnt as usize;
                if sec_cnt >= 2 && idx + set_slots <= total_slots {
                    let set_end = off + set_slots * DIR_ENTRY_BYTES;
                    let stored_csum = read_u16_le(&raw, off + 2);
                    let calc_csum = compute_entry_set_checksum(&raw[off..set_end]);
                    let s_off = (idx + 1) * DIR_ENTRY_BYTES;
                    if stored_csum == calc_csum && raw[s_off] == ENTRY_TYPE_STREAM {
                        let attrs = read_u16_le(&raw, off + 4);
                        let s_flags = raw[s_off + 1];
                        let name_len = raw[s_off + 3] as usize;
                        let valid_data_len = read_u64_le(&raw, s_off + 8);
                        let first_cluster = read_u32_le(&raw, s_off + 20);
                        let data_len = read_u64_le(&raw, s_off + 24);
                        let name_entries = name_len.div_ceil(NAME_CHARS_PER_ENTRY);
                        let mut valid_set = name_len > 0
                            && name_len <= MAX_FILENAME_UNITS
                            && valid_data_len <= data_len
                            && 2 + name_entries <= set_slots;
                        let mut units = Vec::with_capacity(if valid_set { name_len } else { 0 });
                        if valid_set {
                            for k in 2..set_slots {
                                let n_off = (idx + k) * DIR_ENTRY_BYTES;
                                let sec_type = raw[n_off];
                                if k < 2 + name_entries {
                                    if sec_type != ENTRY_TYPE_FILENAME {
                                        valid_set = false;
                                        break;
                                    }
                                    for ci in 0..NAME_CHARS_PER_ENTRY {
                                        if units.len() < name_len {
                                            units.push(read_u16_le(&raw, n_off + 2 + ci * 2));
                                        }
                                    }
                                } else if sec_type < ENTRY_TYPE_BENIGN_SECONDARY_MIN {
                                    valid_set = false;
                                    break;
                                }
                            }
                        }
                        if valid_set && units.len() == name_len {
                            let cl_idx = off / bpc;
                            entries.push(ExfatDirEntry {
                                name: decode_utf16_name(&units),
                                attrs,
                                size: data_len,
                                valid_data_len,
                                first_cluster,
                                stream_flags: s_flags,
                                entry_dir_cluster: chain[cl_idx],
                                entry_byte_offset: off,
                                secondary_count: sec_cnt,
                            });
                            idx += set_slots;
                            continue;
                        }
                    }
                }
            }
            idx += 1;
        }
        Ok(entries)
    }

    fn resolve_dir_cluster(&mut self, parts: &[&str]) -> Result<DirLocation, i64> {
        let mut cur_cl = self.geom.root_cluster;
        let mut cur_flags = 0u8;
        let mut cur_len = 0u64;
        for &seg in parts {
            let items = self.list_dir_cluster(cur_cl, cur_flags, cur_len)?;
            let found = items
                .into_iter()
                .find(|e| names_equal_ci(&e.name, seg, &self.upcase))
                .ok_or(ERR_ENOENT)?;
            if !found.is_dir() {
                return Err(ERR_ENOTDIR);
            }
            cur_cl = found.first_cluster;
            cur_flags = found.stream_flags;
            cur_len = found.size;
        }
        Ok((cur_cl, cur_flags, cur_len))
    }

    fn build_entry_set(
        &self,
        name: &str,
        attrs: u16,
        first_cluster: u32,
        data_len: u64,
        valid_data_len: u64,
        stream_flags: u8,
    ) -> Result<Vec<u8>, i64> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        if utf16.is_empty() || utf16.len() > MAX_FILENAME_UNITS {
            return Err(ERR_EINVAL);
        }
        let name_entries = utf16.len().div_ceil(NAME_CHARS_PER_ENTRY);
        let secondary_count = (1 + name_entries) as u8;
        let total_slots = 1 + secondary_count as usize;
        let mut set = vec![0u8; total_slots * DIR_ENTRY_BYTES];

        // 0x85 File Directory Entry
        set[0] = ENTRY_TYPE_FILE;
        set[1] = secondary_count;
        write_u16_le(&mut set, 4, attrs);
        write_u32_le(&mut set, 8, DEFAULT_TIMESTAMP_DOS);
        write_u32_le(&mut set, 12, DEFAULT_TIMESTAMP_DOS);
        write_u32_le(&mut set, 16, DEFAULT_TIMESTAMP_DOS);

        // 0xC0 Stream Extension Directory Entry
        let s = DIR_ENTRY_BYTES;
        set[s] = ENTRY_TYPE_STREAM;
        set[s + 1] = stream_flags | STREAM_FLAG_ALLOC_POSSIBLE;
        set[s + 3] = utf16.len() as u8;
        write_u16_le(&mut set, s + 4, compute_name_hash(&utf16, &self.upcase));
        write_u64_le(&mut set, s + 8, valid_data_len.min(data_len));
        write_u32_le(&mut set, s + 20, first_cluster);
        write_u64_le(&mut set, s + 24, data_len);

        // 0xC1 File Name Directory Entries
        for k in 0..name_entries {
            let n = (2 + k) * DIR_ENTRY_BYTES;
            set[n] = ENTRY_TYPE_FILENAME;
            set[n + 1] = 0;
            for ci in 0..NAME_CHARS_PER_ENTRY {
                let ui = k * NAME_CHARS_PER_ENTRY + ci;
                if ui < utf16.len() {
                    write_u16_le(&mut set, n + 2 + ci * 2, utf16[ui]);
                }
            }
        }
        let csum = compute_entry_set_checksum(&set);
        write_u16_le(&mut set, 2, csum);
        Ok(set)
    }

    pub(super) fn read_dir_bytes(
        &mut self,
        chain: &[u32],
        byte_offset: usize,
        out: &mut [u8],
    ) -> Result<(), i64> {
        let bpc = self.geom.bytes_per_cluster;
        let mut copied = 0usize;
        let mut cl_buf = vec![0u8; bpc];
        while copied < out.len() {
            let abs = byte_offset.checked_add(copied).ok_or(ERR_IO)?;
            let cl_idx = abs / bpc;
            let in_cl = abs % bpc;
            let &cl = chain.get(cl_idx).ok_or(ERR_IO)?;
            let chunk = (out.len() - copied).min(bpc - in_cl);
            self.read_cluster(cl, &mut cl_buf)?;
            out[copied..copied + chunk].copy_from_slice(&cl_buf[in_cl..in_cl + chunk]);
            copied += chunk;
        }
        Ok(())
    }

    pub(super) fn write_dir_bytes(
        &mut self,
        chain: &[u32],
        byte_offset: usize,
        data: &[u8],
    ) -> Result<(), i64> {
        let bpc = self.geom.bytes_per_cluster;
        let mut written = 0usize;
        let mut cl_buf = vec![0u8; bpc];
        while written < data.len() {
            let abs = byte_offset.checked_add(written).ok_or(ERR_IO)?;
            let cl_idx = abs / bpc;
            let in_cl = abs % bpc;
            let &cl = chain.get(cl_idx).ok_or(ERR_IO)?;
            let chunk = (data.len() - written).min(bpc - in_cl);
            self.read_cluster(cl, &mut cl_buf)?;
            cl_buf[in_cl..in_cl + chunk].copy_from_slice(&data[written..written + chunk]);
            self.write_cluster(cl, &cl_buf)?;
            written += chunk;
        }
        Ok(())
    }

    fn update_parent_dir_size(
        &mut self,
        parent_entry: ParentEntryMeta,
        new_dir_bytes: u64,
    ) -> Result<(), i64> {
        let (p_cl, p_flags, p_len, p_off) = parent_entry;
        let p_chain = self.collect_cluster_chain(p_cl, p_flags, p_len)?;
        let mut p_hdr = [0u8; DIR_ENTRY_BYTES];
        self.read_dir_bytes(&p_chain, p_off, &mut p_hdr)?;
        let sec_cnt = p_hdr[1] as usize;
        if sec_cnt < 2 {
            return Err(ERR_IO);
        }
        let total = (1 + sec_cnt) * DIR_ENTRY_BYTES;
        let mut entry_copy = vec![0u8; total];
        self.read_dir_bytes(&p_chain, p_off, &mut entry_copy)?;
        entry_copy[DIR_ENTRY_BYTES + 1] &= !STREAM_FLAG_NO_FAT_CHAIN;
        write_u64_le(&mut entry_copy, DIR_ENTRY_BYTES + 8, new_dir_bytes);
        write_u64_le(&mut entry_copy, DIR_ENTRY_BYTES + 24, new_dir_bytes);
        let csum = compute_entry_set_checksum(&entry_copy);
        write_u16_le(&mut entry_copy, 2, csum);
        self.write_dir_bytes(&p_chain, p_off, &entry_copy)
    }

    /// Appends `set_bytes` into a free/end slot run without ever leaving an `ENTRY_TYPE_END`
    /// (`0x00`) slot ahead of valid entries. Returns `(updated_chain, byte_offset)`.
    fn append_entry_set_to_dir(
        &mut self,
        dir_cluster: u32,
        dir_flags: u8,
        dir_len: u64,
        parent_entry: Option<ParentEntryMeta>,
        set_bytes: &[u8],
    ) -> Result<(Vec<u32>, usize), i64> {
        let needed_slots = set_bytes.len() / DIR_ENTRY_BYTES;
        let mut chain = self.collect_cluster_chain(dir_cluster, dir_flags, dir_len)?;
        let bpc = self.geom.bytes_per_cluster;
        let slots_per_cluster = bpc / DIR_ENTRY_BYTES;
        let total_bytes = chain.len().checked_mul(bpc).ok_or(ERR_IO)?;
        let mut raw = vec![0u8; total_bytes];
        for (i, &cl) in chain.iter().enumerate() {
            self.read_cluster(cl, &mut raw[i * bpc..(i + 1) * bpc])?;
        }
        let total_slots = raw.len() / DIR_ENTRY_BYTES;
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        let mut end_slot: Option<usize> = None;
        let mut found_slot: Option<usize> = None;
        for slot in 0..total_slots {
            let etype = raw[slot * DIR_ENTRY_BYTES];
            if etype == ENTRY_TYPE_END {
                let start_at_end = if run_len > 0 { run_start } else { slot };
                end_slot = Some(start_at_end);
                if start_at_end + needed_slots <= total_slots {
                    found_slot = Some(start_at_end);
                }
                break;
            }
            if (etype & ENTRY_IN_USE_MASK) == 0 {
                if run_len == 0 {
                    run_start = slot;
                }
                run_len += 1;
                if run_len >= needed_slots {
                    found_slot = Some(run_start);
                    break;
                }
            } else {
                run_len = 0;
            }
        }
        let (target_slot, added_clusters, old_last_cl) = match found_slot {
            Some(s) => (s, Vec::new(), None),
            None => {
                let target_slot = match end_slot {
                    Some(es) => es,
                    None if run_len > 0 => run_start,
                    None => total_slots,
                };
                let deficit_slots = (target_slot + needed_slots).saturating_sub(total_slots);
                let extra_clusters = deficit_slots.div_ceil(slots_per_cluster).max(1);
                let last_cl = *chain.last().ok_or(ERR_IO)?;
                if (dir_flags & STREAM_FLAG_NO_FAT_CHAIN) != 0 {
                    for i in 0..chain.len() {
                        let next = if i + 1 < chain.len() {
                            chain[i + 1]
                        } else {
                            FAT_EOC
                        };
                        self.write_fat_entry(chain[i], next)?;
                    }
                }
                let added = self.alloc_cluster_chain(extra_clusters)?;
                let zeroes = vec![0u8; bpc];
                for &new_cl in &added {
                    if let Err(err) = self.write_cluster(new_cl, &zeroes) {
                        self.rollback_clusters(&added);
                        return Err(err);
                    }
                }
                if let Err(err) = self.write_fat_entry(last_cl, added[0]) {
                    self.rollback_clusters(&added);
                    return Err(err);
                }
                let orig_len = chain.len();
                chain.extend_from_slice(&added);
                if let Some(p_meta) = parent_entry {
                    let new_dir_bytes = (chain.len() * bpc) as u64;
                    if let Err(err) = self.update_parent_dir_size(p_meta, new_dir_bytes) {
                        let _restore_failed = self.restore_fat_eoc(last_cl);
                        self.rollback_clusters(&added);
                        chain.truncate(orig_len);
                        return Err(err);
                    }
                }
                (target_slot, added, Some(last_cl))
            }
        };
        let byte_off = target_slot * DIR_ENTRY_BYTES;
        if let Err(err) = self.write_dir_bytes(&chain, byte_off, set_bytes) {
            if !added_clusters.is_empty() {
                if let Some(last_cl) = old_last_cl {
                    let _restore_failed = self.restore_fat_eoc(last_cl);
                }
                if let Some(p_meta) = parent_entry {
                    let old_dir_bytes = (total_slots * DIR_ENTRY_BYTES) as u64;
                    let _parent_restore_failed =
                        self.update_parent_dir_size(p_meta, old_dir_bytes).err();
                }
                self.rollback_clusters(&added_clusters);
            }
            return Err(err);
        }
        Ok((chain, byte_off))
    }

    fn resolve_parent_with_meta(
        &mut self,
        dir_parts: &[&str],
    ) -> Result<(DirLocation, Option<ParentEntryMeta>), i64> {
        let mut cur = (self.geom.root_cluster, 0u8, 0u64);
        let mut parent_meta = None;
        for &seg in dir_parts {
            let items = self.list_dir_cluster(cur.0, cur.1, cur.2)?;
            let found = items
                .into_iter()
                .find(|e| names_equal_ci(&e.name, seg, &self.upcase))
                .ok_or(ERR_ENOENT)?;
            if !found.is_dir() {
                return Err(ERR_ENOTDIR);
            }
            parent_meta = Some((cur.0, cur.1, cur.2, found.entry_byte_offset));
            cur = (found.first_cluster, found.stream_flags, found.size);
        }
        Ok((cur, parent_meta))
    }

    /// Lists all active file and directory entries inside `dir_path` (`""` or `"/"` for root).
    pub fn readdir(&mut self, dir_path: &str) -> Result<Vec<ExfatDirEntry>, i64> {
        let parts = split_safe_exfat_path(dir_path)?;
        let (cl, flags, len) = self.resolve_dir_cluster(&parts)?;
        self.list_dir_cluster(cl, flags, len)
    }

    /// Returns metadata for `path`.
    pub fn stat(&mut self, path: &str) -> Result<ExfatDirEntry, i64> {
        let parts = split_safe_exfat_path(path)?;
        let (&leaf, parent) = parts.split_last().ok_or(ERR_EINVAL)?;
        let (cl, flags, len) = self.resolve_dir_cluster(parent)?;
        self.list_dir_cluster(cl, flags, len)?
            .into_iter()
            .find(|e| names_equal_ci(&e.name, leaf, &self.upcase))
            .ok_or(ERR_ENOENT)
    }

    /// Reads the entire contents of `path` (up to `max_bytes`), zero-filling any sparse tail
    /// between `ValidDataLength` and `DataLength` per ExFAT §7.6.4.
    pub fn read_file(&mut self, path: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
        let entry = self.stat(path)?;
        if entry.is_dir() {
            return Err(ERR_EISDIR);
        }
        let target_len = match usize::try_from(entry.size) {
            Ok(v) => v,
            Err(_conv_err) => return Err(ERR_EINVAL),
        };
        if target_len > max_bytes {
            return Err(ERR_EINVAL);
        }
        let mut data = self.read_data_clusters(
            entry.first_cluster,
            entry.stream_flags,
            entry.valid_data_len,
        )?;
        if data.len() < target_len {
            data.resize(target_len, 0);
        }
        Ok(data)
    }

    /// Creates a new directory at `path` (parent directory must exist; rejects existing names).
    pub fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        let parts = split_safe_exfat_path(path)?;
        let (&leaf, parent) = parts.split_last().ok_or(ERR_EINVAL)?;
        let ((p_cl, p_flags, p_len), p_meta) = self.resolve_parent_with_meta(parent)?;
        let existing = self.list_dir_cluster(p_cl, p_flags, p_len)?;
        if existing
            .iter()
            .any(|e| names_equal_ci(&e.name, leaf, &self.upcase))
        {
            return Err(ERR_EEXIST);
        }
        let bpc = self.geom.bytes_per_cluster;
        let added = self.alloc_cluster_chain(1)?;
        let new_cl = added[0];
        let zeroes = vec![0u8; bpc];
        if let Err(err) = self.write_cluster(new_cl, &zeroes) {
            self.rollback_clusters(&added);
            return Err(err);
        }
        let set = match self.build_entry_set(
            leaf,
            EXFAT_ATTR_DIRECTORY,
            new_cl,
            bpc as u64,
            bpc as u64,
            STREAM_FLAG_ALLOC_POSSIBLE,
        ) {
            Ok(s) => s,
            Err(err) => {
                self.rollback_clusters(&added);
                return Err(err);
            }
        };
        if let Err(err) = self.append_entry_set_to_dir(p_cl, p_flags, p_len, p_meta, &set) {
            self.rollback_clusters(&added);
            return Err(err);
        }
        self.dev.flush()
    }

    /// Creates or overwrites a regular file at `path` with `data`, rolling back newly allocated
    /// clusters on any failure so `ENOSPC` or I/O errors never leak clusters or destroy old files.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<usize, i64> {
        let parts = split_safe_exfat_path(path)?;
        let (&leaf, parent) = parts.split_last().ok_or(ERR_EINVAL)?;
        let ((p_cl, p_flags, p_len), p_meta) = self.resolve_parent_with_meta(parent)?;
        let existing = self
            .list_dir_cluster(p_cl, p_flags, p_len)?
            .into_iter()
            .find(|e| names_equal_ci(&e.name, leaf, &self.upcase));
        if let Some(ref ex) = existing {
            if ex.is_dir() {
                return Err(ERR_EISDIR);
            }
        }
        let bpc = self.geom.bytes_per_cluster;
        let need_clusters = if data.is_empty() {
            0
        } else {
            data.len().div_ceil(bpc)
        };
        let new_chain = self.alloc_cluster_chain(need_clusters)?;
        let first_cl = if new_chain.is_empty() {
            0
        } else {
            new_chain[0]
        };
        let mut cbuf = vec![0u8; bpc];
        for (i, &cl) in new_chain.iter().enumerate() {
            let start = i * bpc;
            let take = (data.len() - start).min(bpc);
            cbuf[..take].copy_from_slice(&data[start..start + take]);
            if take < bpc {
                cbuf[take..].fill(0);
            }
            if let Err(err) = self.write_cluster(cl, &cbuf) {
                self.rollback_clusters(&new_chain);
                return Err(err);
            }
        }
        let set = match self.build_entry_set(
            leaf,
            EXFAT_ATTR_ARCHIVE,
            first_cl,
            data.len() as u64,
            data.len() as u64,
            STREAM_FLAG_ALLOC_POSSIBLE,
        ) {
            Ok(s) => s,
            Err(err) => {
                self.rollback_clusters(&new_chain);
                return Err(err);
            }
        };
        if let Some(ex) = existing {
            let old_len = (1 + ex.secondary_count as usize) * DIR_ENTRY_BYTES;
            if old_len == set.len() {
                let p_chain = match self.collect_cluster_chain(p_cl, p_flags, p_len) {
                    Ok(c) => c,
                    Err(err) => {
                        self.rollback_clusters(&new_chain);
                        return Err(err);
                    }
                };
                if let Err(err) = self.write_dir_bytes(&p_chain, ex.entry_byte_offset, &set) {
                    self.rollback_clusters(&new_chain);
                    return Err(err);
                }
            } else {
                let (updated_chain, new_off) =
                    match self.append_entry_set_to_dir(p_cl, p_flags, p_len, p_meta, &set) {
                        Ok(res) => res,
                        Err(err) => {
                            self.rollback_clusters(&new_chain);
                            return Err(err);
                        }
                    };
                if let Err(err) = self.mark_entry_set_deleted(
                    &updated_chain,
                    ex.entry_byte_offset,
                    ex.secondary_count,
                ) {
                    let _cleanup_err = self
                        .mark_entry_set_deleted(&updated_chain, new_off, set[1])
                        .err();
                    self.rollback_clusters(&new_chain);
                    return Err(err);
                }
            }
            self.free_cluster_chain(ex.first_cluster, ex.stream_flags, ex.size)?;
        } else if let Err(err) = self.append_entry_set_to_dir(p_cl, p_flags, p_len, p_meta, &set) {
            self.rollback_clusters(&new_chain);
            return Err(err);
        }
        self.dev.flush()?;
        Ok(data.len())
    }

    /// Clears `ENTRY_IN_USE_MASK` across an entry set, batching reads/writes per cluster.
    fn mark_entry_set_deleted(
        &mut self,
        dir_chain: &[u32],
        byte_offset: usize,
        secondary_count: u8,
    ) -> Result<(), i64> {
        let slots = 1 + secondary_count as usize;
        let bpc = self.geom.bytes_per_cluster;
        let mut cbuf = vec![0u8; bpc];
        let mut loaded_cl: Option<u32> = None;
        for s in 0..slots {
            let abs = byte_offset.checked_add(s * DIR_ENTRY_BYTES).ok_or(ERR_IO)?;
            let cl_idx = abs / bpc;
            let in_cl = abs % bpc;
            let &cl = dir_chain.get(cl_idx).ok_or(ERR_IO)?;
            if loaded_cl != Some(cl) {
                if let Some(prev_cl) = loaded_cl {
                    self.write_cluster(prev_cl, &cbuf)?;
                }
                self.read_cluster(cl, &mut cbuf)?;
                loaded_cl = Some(cl);
            }
            cbuf[in_cl] &= !ENTRY_IN_USE_MASK;
        }
        if let Some(prev_cl) = loaded_cl {
            self.write_cluster(prev_cl, &cbuf)?;
        }
        Ok(())
    }

    /// Deletes a regular file or empty directory at `path`.
    pub fn delete(&mut self, path: &str) -> Result<(), i64> {
        let parts = split_safe_exfat_path(path)?;
        let (&leaf, parent) = parts.split_last().ok_or(ERR_EINVAL)?;
        let (p_cl, p_flags, p_len) = self.resolve_dir_cluster(parent)?;
        let target = self
            .list_dir_cluster(p_cl, p_flags, p_len)?
            .into_iter()
            .find(|e| names_equal_ci(&e.name, leaf, &self.upcase))
            .ok_or(ERR_ENOENT)?;
        if target.is_dir() {
            let children =
                self.list_dir_cluster(target.first_cluster, target.stream_flags, target.size)?;
            if !children.is_empty() {
                return Err(ERR_ENOTEMPTY);
            }
        }
        let p_chain = self.collect_cluster_chain(p_cl, p_flags, p_len)?;
        self.mark_entry_set_deleted(&p_chain, target.entry_byte_offset, target.secondary_count)?;
        self.free_cluster_chain(target.first_cluster, target.stream_flags, target.size)?;
        self.dev.flush()
    }

    /// Renames or moves a file or directory across root or nested subdirectories without copying clusters.
    pub fn rename(&mut self, from_path: &str, to_path: &str) -> Result<(), i64> {
        let src_parts = split_safe_exfat_path(from_path)?;
        let dst_parts = split_safe_exfat_path(to_path)?;
        let (&src_leaf, src_parent) = src_parts.split_last().ok_or(ERR_EINVAL)?;
        let (&dst_leaf, dst_parent) = dst_parts.split_last().ok_or(ERR_EINVAL)?;
        let (sp_cl, sp_flags, sp_len) = self.resolve_dir_cluster(src_parent)?;
        let src = self
            .list_dir_cluster(sp_cl, sp_flags, sp_len)?
            .into_iter()
            .find(|e| names_equal_ci(&e.name, src_leaf, &self.upcase))
            .ok_or(ERR_ENOENT)?;
        let ((dp_cl, dp_flags, dp_len), dp_meta) = self.resolve_parent_with_meta(dst_parent)?;
        let same_dir_case_only = sp_cl == dp_cl && names_equal_ci(src_leaf, dst_leaf, &self.upcase);
        if !same_dir_case_only {
            if src.is_dir()
                && dst_parts.len() >= src_parts.len()
                && src_parts
                    .iter()
                    .zip(dst_parts.iter())
                    .all(|(a, b)| names_equal_ci(a, b, &self.upcase))
            {
                return Err(ERR_EINVAL);
            }
            let dst_items = self.list_dir_cluster(dp_cl, dp_flags, dp_len)?;
            if dst_items
                .iter()
                .any(|e| names_equal_ci(&e.name, dst_leaf, &self.upcase))
            {
                return Err(ERR_EEXIST);
            }
        } else if src.name == dst_leaf {
            return Ok(());
        }
        let set = self.build_entry_set(
            dst_leaf,
            src.attrs,
            src.first_cluster,
            src.size,
            src.valid_data_len,
            src.stream_flags,
        )?;
        let old_len = (1 + src.secondary_count as usize) * DIR_ENTRY_BYTES;
        if same_dir_case_only && old_len == set.len() {
            let sp_chain = self.collect_cluster_chain(sp_cl, sp_flags, sp_len)?;
            self.write_dir_bytes(&sp_chain, src.entry_byte_offset, &set)?;
        } else {
            let (dp_chain, new_off) =
                self.append_entry_set_to_dir(dp_cl, dp_flags, dp_len, dp_meta, &set)?;
            let del_res = if sp_cl == dp_cl {
                self.mark_entry_set_deleted(&dp_chain, src.entry_byte_offset, src.secondary_count)
            } else {
                match self.collect_cluster_chain(sp_cl, sp_flags, sp_len) {
                    Ok(sp_chain) => self.mark_entry_set_deleted(
                        &sp_chain,
                        src.entry_byte_offset,
                        src.secondary_count,
                    ),
                    Err(err) => Err(err),
                }
            };
            if let Err(err) = del_res {
                let _rollback_err = self
                    .mark_entry_set_deleted(&dp_chain, new_off, set[1])
                    .err();
                return Err(err);
            }
        }
        self.dev.flush()
    }
}
