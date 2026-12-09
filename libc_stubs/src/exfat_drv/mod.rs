//! Unprivileged userspace (`EL0t` / Ring-3) ExFAT microkernel filesystem driver.
//!
//! Runs strictly outside the kernel (`EL0t` / `CPL=3`), consuming only minimal
//! capability-gated raw block-sector syscalls (`HROS_SYS_BLK_OP`) and exposing full
//! hierarchical directory traversal, UTF-16LE long filenames (up to 255 code units),
//! `readdir`, `stat`, `read_file`, `write_file`, `mkdir`, `delete`, and `rename`.

mod dir;
mod ops;
mod virtio_blk_el0;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub use ops::{
    el0_exfat_delete, el0_exfat_list_dir, el0_exfat_mkdir, el0_exfat_read_file, el0_exfat_rename,
    el0_exfat_stat, el0_exfat_stats, el0_exfat_volume_info, el0_exfat_write_file,
    el0_query_drivers, ExfatVolumeSummary,
};

pub const SECTOR_BYTES: usize = 512;
pub const DIR_ENTRY_BYTES: usize = 32;
pub const EXFAT_ATTR_READONLY: u16 = 0x0001;
pub const EXFAT_ATTR_HIDDEN: u16 = 0x0002;
pub const EXFAT_ATTR_SYSTEM: u16 = 0x0004;
pub const EXFAT_ATTR_DIRECTORY: u16 = 0x0010;
pub const EXFAT_ATTR_ARCHIVE: u16 = 0x0020;

const ENTRY_TYPE_END: u8 = 0x00;
const ENTRY_TYPE_BITMAP: u8 = 0x81;
const ENTRY_TYPE_UPCASE: u8 = 0x82;
const ENTRY_TYPE_VOL_LABEL: u8 = 0x83;
const ENTRY_TYPE_FILE: u8 = 0x85;
const ENTRY_TYPE_STREAM: u8 = 0xC0;
const ENTRY_TYPE_FILENAME: u8 = 0xC1;
const ENTRY_TYPE_BENIGN_SECONDARY_MIN: u8 = 0xE0;
const ENTRY_IN_USE_MASK: u8 = 0x80;
const STREAM_FLAG_ALLOC_POSSIBLE: u8 = 0x01;
const STREAM_FLAG_NO_FAT_CHAIN: u8 = 0x02;
const FIRST_DATA_CLUSTER: u32 = 2;
const FAT_EOC: u32 = 0xFFFF_FFFF;
const FAT_EOC_MIN: u32 = 0xFFFF_FFF8;
const FAT_BAD: u32 = 0xFFFF_FFF7;
const FAT_FREE: u32 = 0;
const MAX_FILENAME_UNITS: usize = 255;
const NAME_CHARS_PER_ENTRY: usize = 15;
const DEFAULT_TIMESTAMP_DOS: u32 = 0x5B84_0000;

pub const ERR_IO: i64 = -5;
pub const ERR_ENOENT: i64 = -2;
pub const ERR_EEXIST: i64 = -17;
pub const ERR_ENOTDIR: i64 = -20;
pub const ERR_EISDIR: i64 = -21;
pub const ERR_EINVAL: i64 = -22;
pub const ERR_ENOSPC: i64 = -28;
pub const ERR_ENOTEMPTY: i64 = -39;
pub const ERR_ENOSYS: i64 = -38;

/// Raw block device interface implemented by `HROS_SYS_BLK_OP` in `EL0t` or memory buffers in tests.
pub trait BlockDevice {
    fn capacity_sectors(&self) -> u64;
    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), i64>;
    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), i64>;
    fn flush(&mut self) -> Result<(), i64>;
}

/// Directory entry metadata returned by [`ExfatDriver::readdir`] and [`ExfatDriver::stat`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExfatDirEntry {
    pub name: String,
    pub attrs: u16,
    pub size: u64,
    pub valid_data_len: u64,
    pub first_cluster: u32,
    pub stream_flags: u8,
    pub entry_dir_cluster: u32,
    pub entry_byte_offset: usize,
    pub secondary_count: u8,
}

impl ExfatDirEntry {
    #[inline]
    pub fn is_dir(&self) -> bool {
        (self.attrs & EXFAT_ATTR_DIRECTORY) != 0
    }
}

/// Parsed ExFAT boot sector geometry + allocation bitmap & up-case table descriptors.
#[derive(Debug, Clone)]
pub struct ExfatGeometry {
    pub bytes_per_sector: usize,
    pub sectors_per_cluster: usize,
    pub bytes_per_cluster: usize,
    pub fat_offset_sectors: u64,
    pub fat_length_sectors: u64,
    pub heap_offset_sectors: u64,
    pub cluster_count: u32,
    pub root_cluster: u32,
    pub volume_serial: u32,
    pub num_fats: u8,
    pub active_fat: u8,
    pub bitmap_cluster: u32,
    pub bitmap_len: usize,
    pub bitmap_no_fat_chain: bool,
    pub volume_label: String,
}

/// Pure-Rust `no_std + alloc` ExFAT filesystem driver executing in unprivileged userspace.
pub struct ExfatDriver<B: BlockDevice> {
    dev: B,
    geom: ExfatGeometry,
    bitmap: Vec<u8>,
    upcase: Vec<u16>,
    free_clusters_hint: u32,
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn write_u16_le(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn write_u32_le(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn write_u64_le(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn is_valid_exfat_name_char(ch: char) -> bool {
    let cp = ch as u32;
    cp >= 0x20
        && !matches!(
            ch,
            '"' | '*' | '/' | ':' | '<' | '>' | '?' | '\\' | '|' | '\u{7f}'
        )
}

/// Validates and splits a relative or `/`-prefixed ExFAT path into clean components.
pub fn split_safe_exfat_path(raw: &str) -> Result<Vec<&str>, i64> {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.contains('\\') || trimmed.contains('\0') {
        return Err(ERR_EINVAL);
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with(' ') || seg.ends_with('.') {
            return Err(ERR_EINVAL);
        }
        let mut utf16_len = 0usize;
        for ch in seg.chars() {
            if !is_valid_exfat_name_char(ch) {
                return Err(ERR_EINVAL);
            }
            utf16_len += ch.len_utf16();
        }
        if utf16_len == 0 || utf16_len > MAX_FILENAME_UNITS {
            return Err(ERR_EINVAL);
        }
        parts.push(seg);
    }
    Ok(parts)
}

fn upcase_unit(table: &[u16], u: u16) -> u16 {
    if (u as usize) < table.len() {
        table[u as usize]
    } else if (b'a' as u16..=b'z' as u16).contains(&u) {
        u - 32
    } else {
        u
    }
}

fn expand_upcase_table(raw: &[u8]) -> Vec<u16> {
    let mut out = vec![0u16; 65536];
    for (idx, slot) in out.iter_mut().enumerate() {
        *slot = idx as u16;
    }
    let mut off = 0usize;
    let mut cp = 0usize;
    while off + 2 <= raw.len() && cp < 65536 {
        let val = read_u16_le(raw, off);
        off += 2;
        if val == 0xFFFF && off + 2 <= raw.len() {
            let run = read_u16_le(raw, off) as usize;
            off += 2;
            cp = cp.saturating_add(run);
        } else {
            out[cp] = val;
            cp += 1;
        }
    }
    out
}

/// Computes the standard ExFAT 16-bit rotated NameHash over up-cased UTF-16LE code units.
pub fn compute_name_hash(utf16: &[u16], upcase_table: &[u16]) -> u16 {
    let mut hash: u16 = 0;
    for &u in utf16 {
        let up = upcase_unit(upcase_table, u);
        for b in up.to_le_bytes() {
            hash = hash.rotate_right(1).wrapping_add(u16::from(b));
        }
    }
    hash
}

/// Computes the standard ExFAT 16-bit rotated EntrySetChecksum (skipping bytes 2..4 of `0x85`).
pub fn compute_entry_set_checksum(set_bytes: &[u8]) -> u16 {
    let mut sum: u16 = 0;
    for (idx, &b) in set_bytes.iter().enumerate() {
        if idx == 2 || idx == 3 {
            continue;
        }
        sum = sum.rotate_right(1).wrapping_add(u16::from(b));
    }
    sum
}

fn names_equal_ci(a: &str, b: &str, upcase_table: &[u16]) -> bool {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return true,
            (Some(ua), Some(ub)) => {
                if upcase_unit(upcase_table, ua) != upcase_unit(upcase_table, ub) {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

fn decode_utf16_name(units: &[u16]) -> String {
    core::char::decode_utf16(units.iter().copied())
        .map(|r| match r {
            Ok(c) => c,
            Err(_unpaired) => '\u{FFFD}',
        })
        .collect()
}

impl<B: BlockDevice> ExfatDriver<B> {
    /// Mounts an ExFAT volume by parsing the boot sector, allocation bitmap, and up-case table.
    pub fn mount(mut dev: B) -> Result<Self, i64> {
        let mut boot = [0u8; SECTOR_BYTES];
        dev.read_sectors(0, &mut boot)?;
        if &boot[3..11] != b"EXFAT   " || boot[510] != 0x55 || boot[511] != 0xAA {
            return Err(ERR_EINVAL);
        }
        let bps_shift = boot[108];
        let spc_shift = boot[109];
        if bps_shift != 9 || spc_shift > 16 {
            return Err(ERR_EINVAL);
        }
        let bytes_per_sector = 1usize << bps_shift;
        let sectors_per_cluster = 1usize << spc_shift;
        let bytes_per_cluster = bytes_per_sector
            .checked_mul(sectors_per_cluster)
            .ok_or(ERR_EINVAL)?;
        let fat_offset_sectors = u64::from(read_u32_le(&boot, 80));
        let fat_length_sectors = u64::from(read_u32_le(&boot, 84));
        let heap_offset_sectors = u64::from(read_u32_le(&boot, 88));
        let cluster_count = read_u32_le(&boot, 92);
        let root_cluster = read_u32_le(&boot, 96);
        let volume_serial = read_u32_le(&boot, 100);
        let volume_flags = read_u16_le(&boot, 106);
        let num_fats = boot[110];
        let active_fat = if num_fats >= 2 {
            (volume_flags & 1) as u8
        } else {
            0
        };
        let total_clusters_plus = u64::from(FIRST_DATA_CLUSTER)
            .checked_add(u64::from(cluster_count))
            .ok_or(ERR_EINVAL)?;
        let fat_entries_per_sector = (SECTOR_BYTES / 4) as u64;
        let fat_entry_cap = fat_length_sectors
            .checked_mul(fat_entries_per_sector)
            .ok_or(ERR_EINVAL)?;
        let fat_span = u64::from(num_fats)
            .checked_mul(fat_length_sectors)
            .ok_or(ERR_EINVAL)?;
        let fat_end = fat_offset_sectors.checked_add(fat_span).ok_or(ERR_EINVAL)?;
        let heap_sectors = u64::from(cluster_count)
            .checked_mul(sectors_per_cluster as u64)
            .ok_or(ERR_EINVAL)?;
        let heap_end = heap_offset_sectors
            .checked_add(heap_sectors)
            .ok_or(ERR_EINVAL)?;
        if cluster_count == 0
            || root_cluster < FIRST_DATA_CLUSTER
            || u64::from(root_cluster) >= total_clusters_plus
            || num_fats == 0
            || num_fats > 2
            || fat_offset_sectors == 0
            || fat_length_sectors == 0
            || fat_entry_cap < total_clusters_plus
            || fat_end > heap_offset_sectors
            || heap_end > dev.capacity_sectors()
        {
            return Err(ERR_EINVAL);
        }

        let geom = ExfatGeometry {
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
            fat_offset_sectors,
            fat_length_sectors,
            heap_offset_sectors,
            cluster_count,
            root_cluster,
            volume_serial,
            num_fats,
            active_fat,
            bitmap_cluster: 0,
            bitmap_len: 0,
            bitmap_no_fat_chain: false,
            volume_label: String::new(),
        };
        let mut drv = Self {
            dev,
            geom,
            bitmap: Vec::new(),
            upcase: Vec::new(),
            free_clusters_hint: 0,
        };

        let root_chain = drv.collect_cluster_chain(root_cluster, 0, 0)?;
        let mut upcase_info: Option<(u32, usize, bool)> = None;
        let mut raw_bitmap_len = 0u64;
        let mut cl_buf = vec![0u8; drv.geom.bytes_per_cluster];
        'scan: for &cl in &root_chain {
            drv.read_cluster(cl, &mut cl_buf)?;
            for off in (0..cl_buf.len()).step_by(DIR_ENTRY_BYTES) {
                let etype = cl_buf[off];
                if etype == ENTRY_TYPE_END {
                    break 'scan;
                }
                if etype == ENTRY_TYPE_BITMAP && drv.geom.bitmap_cluster == 0 {
                    let flags = cl_buf[off + 1];
                    if (flags & 1) == drv.geom.active_fat {
                        drv.geom.bitmap_cluster = read_u32_le(&cl_buf, off + 20);
                        raw_bitmap_len = read_u64_le(&cl_buf, off + 24);
                        drv.geom.bitmap_no_fat_chain = false;
                    }
                } else if etype == ENTRY_TYPE_UPCASE && upcase_info.is_none() {
                    let u_cl = read_u32_le(&cl_buf, off + 20);
                    let u_len_raw = read_u64_le(&cl_buf, off + 24);
                    if u_cl >= FIRST_DATA_CLUSTER && u_len_raw > 0 && u_len_raw <= 131_072 {
                        upcase_info = Some((u_cl, u_len_raw as usize, false));
                    }
                } else if etype == ENTRY_TYPE_VOL_LABEL {
                    let char_cnt = (cl_buf[off + 1] as usize).min(11);
                    let mut units = Vec::with_capacity(char_cnt);
                    for i in 0..char_cnt {
                        units.push(read_u16_le(&cl_buf, off + 2 + i * 2));
                    }
                    drv.geom.volume_label = decode_utf16_name(&units);
                }
            }
        }
        let min_bmp = (cluster_count as usize).div_ceil(8);
        let max_valid_bmp = min_bmp.saturating_add(drv.geom.bytes_per_cluster);
        if !drv.is_valid_cluster(drv.geom.bitmap_cluster)
            || raw_bitmap_len < min_bmp as u64
            || raw_bitmap_len > max_valid_bmp as u64
        {
            return Err(ERR_IO);
        }
        drv.geom.bitmap_len = raw_bitmap_len as usize;
        drv.bitmap =
            drv.read_data_clusters(drv.geom.bitmap_cluster, 0, drv.geom.bitmap_len as u64)?;
        if drv.bitmap.len() < min_bmp {
            return Err(ERR_IO);
        }
        drv.recount_free_clusters();
        if let Some((u_cl, u_len, _)) = upcase_info {
            let raw_up = drv.read_data_clusters(u_cl, 0, u_len as u64)?;
            drv.upcase = expand_upcase_table(&raw_up);
        }
        Ok(drv)
    }

    pub fn geometry(&self) -> &ExfatGeometry {
        &self.geom
    }

    pub fn free_clusters(&self) -> u32 {
        self.free_clusters_hint
    }

    pub fn block_device(&self) -> &B {
        &self.dev
    }

    fn recount_free_clusters(&mut self) {
        let mut free = 0u32;
        for c in 0..self.geom.cluster_count {
            let byte_i = (c / 8) as usize;
            let bit = 1u8 << (c % 8);
            if byte_i < self.bitmap.len() && (self.bitmap[byte_i] & bit) == 0 {
                free += 1;
            }
        }
        self.free_clusters_hint = free;
    }

    #[inline]
    fn is_valid_cluster(&self, cl: u32) -> bool {
        cl >= FIRST_DATA_CLUSTER && cl < FIRST_DATA_CLUSTER.saturating_add(self.geom.cluster_count)
    }

    #[inline]
    fn cluster_lba(&self, cl: u32) -> Result<u64, i64> {
        if !self.is_valid_cluster(cl) {
            return Err(ERR_IO);
        }
        let rel = u64::from(cl - FIRST_DATA_CLUSTER);
        Ok(self.geom.heap_offset_sectors + rel * (self.geom.sectors_per_cluster as u64))
    }

    fn read_cluster(&mut self, cl: u32, dst: &mut [u8]) -> Result<(), i64> {
        let lba = self.cluster_lba(cl)?;
        self.dev
            .read_sectors(lba, &mut dst[..self.geom.bytes_per_cluster])
    }

    fn write_cluster(&mut self, cl: u32, src: &[u8]) -> Result<(), i64> {
        let lba = self.cluster_lba(cl)?;
        self.dev
            .write_sectors(lba, &src[..self.geom.bytes_per_cluster])
    }

    fn read_fat_entry(&mut self, cl: u32) -> Result<u32, i64> {
        if !self.is_valid_cluster(cl) {
            return Err(ERR_IO);
        }
        let byte_off = u64::from(cl) * 4;
        let rel_sec = byte_off / (SECTOR_BYTES as u64);
        if rel_sec >= self.geom.fat_length_sectors {
            return Err(ERR_IO);
        }
        let sec = self.geom.fat_offset_sectors
            + u64::from(self.geom.active_fat) * self.geom.fat_length_sectors
            + rel_sec;
        let in_sec = (byte_off % (SECTOR_BYTES as u64)) as usize;
        let mut sbuf = [0u8; SECTOR_BYTES];
        self.dev.read_sectors(sec, &mut sbuf)?;
        Ok(read_u32_le(&sbuf, in_sec))
    }

    pub(super) fn write_fat_entry(&mut self, cl: u32, val: u32) -> Result<(), i64> {
        if !self.is_valid_cluster(cl) {
            return Err(ERR_IO);
        }
        let byte_off = u64::from(cl) * 4;
        let rel_sec = byte_off / (SECTOR_BYTES as u64);
        if rel_sec >= self.geom.fat_length_sectors {
            return Err(ERR_IO);
        }
        let in_sec = (byte_off % (SECTOR_BYTES as u64)) as usize;
        let mut sbuf = [0u8; SECTOR_BYTES];
        for fat_idx in 0..u64::from(self.geom.num_fats) {
            let sec =
                self.geom.fat_offset_sectors + fat_idx * self.geom.fat_length_sectors + rel_sec;
            self.dev.read_sectors(sec, &mut sbuf)?;
            write_u32_le(&mut sbuf, in_sec, val);
            self.dev.write_sectors(sec, &sbuf)?;
        }
        Ok(())
    }

    pub(super) fn restore_fat_eoc(&mut self, cl: u32) -> Option<i64> {
        self.write_fat_entry(cl, FAT_EOC).err()
    }

    pub(super) fn rollback_clusters(&mut self, clusters: &[u32]) {
        let mut rollback_errs = 0usize;
        for &cl in clusters {
            if let Err(_rc) = self.set_bitmap_bit(cl, false) {
                rollback_errs += 1;
            }
            if let Err(_rc) = self.write_fat_entry(cl, FAT_FREE) {
                rollback_errs += 1;
            }
        }
        if rollback_errs > 0 {
            self.recount_free_clusters();
        }
    }

    fn sync_bitmap_byte(&mut self, byte_idx: usize) -> Result<(), i64> {
        let bpc = self.geom.bytes_per_cluster;
        let cl_step = byte_idx / bpc;
        let in_cl = byte_idx % bpc;
        let sec_in_cl = in_cl / SECTOR_BYTES;
        let chain = self.collect_cluster_chain(
            self.geom.bitmap_cluster,
            if self.geom.bitmap_no_fat_chain {
                STREAM_FLAG_NO_FAT_CHAIN
            } else {
                0
            },
            self.geom.bitmap_len as u64,
        )?;
        let &cl = chain.get(cl_step).ok_or(ERR_IO)?;
        let lba = self.cluster_lba(cl)? + sec_in_cl as u64;
        let start = cl_step * bpc + sec_in_cl * SECTOR_BYTES;
        let mut sbuf = [0u8; SECTOR_BYTES];
        self.dev.read_sectors(lba, &mut sbuf)?;
        let avail = self.bitmap.len().saturating_sub(start).min(SECTOR_BYTES);
        sbuf[..avail].copy_from_slice(&self.bitmap[start..start + avail]);
        self.dev.write_sectors(lba, &sbuf)
    }

    fn set_bitmap_bit(&mut self, cl: u32, allocated: bool) -> Result<(), i64> {
        if !self.is_valid_cluster(cl) {
            return Err(ERR_IO);
        }
        let bit_idx = (cl - FIRST_DATA_CLUSTER) as usize;
        let byte_idx = bit_idx / 8;
        let mask = 1u8 << (bit_idx % 8);
        if byte_idx >= self.bitmap.len() {
            return Err(ERR_IO);
        }
        let was_set = (self.bitmap[byte_idx] & mask) != 0;
        if allocated {
            self.bitmap[byte_idx] |= mask;
            if !was_set {
                self.free_clusters_hint = self.free_clusters_hint.saturating_sub(1);
            }
        } else {
            self.bitmap[byte_idx] &= !mask;
            if was_set {
                self.free_clusters_hint = self.free_clusters_hint.saturating_add(1);
            }
        }
        self.sync_bitmap_byte(byte_idx)
    }

    pub(super) fn alloc_cluster_chain(&mut self, count: usize) -> Result<Vec<u32>, i64> {
        if count == 0 {
            return Ok(Vec::new());
        }
        if count > self.geom.cluster_count as usize {
            return Err(ERR_ENOSPC);
        }
        let mut chosen = Vec::with_capacity(count);
        for rel in 0..self.geom.cluster_count {
            let bi = (rel / 8) as usize;
            let mask = 1u8 << (rel % 8);
            if bi < self.bitmap.len() && (self.bitmap[bi] & mask) == 0 {
                chosen.push(FIRST_DATA_CLUSTER + rel);
                if chosen.len() == count {
                    break;
                }
            }
        }
        if chosen.len() < count {
            return Err(ERR_ENOSPC);
        }
        for i in 0..chosen.len() {
            let cl = chosen[i];
            let next = if i + 1 < chosen.len() {
                chosen[i + 1]
            } else {
                FAT_EOC
            };
            if let Err(err) = self.set_bitmap_bit(cl, true) {
                self.rollback_clusters(&chosen[..=i]);
                return Err(err);
            }
            if let Err(err) = self.write_fat_entry(cl, next) {
                self.rollback_clusters(&chosen[..=i]);
                return Err(err);
            }
        }
        Ok(chosen)
    }

    pub(super) fn free_cluster_chain(
        &mut self,
        first: u32,
        stream_flags: u8,
        data_len: u64,
    ) -> Result<(), i64> {
        if first == 0 || !self.is_valid_cluster(first) {
            return Ok(());
        }
        let no_fat = (stream_flags & STREAM_FLAG_NO_FAT_CHAIN) != 0;
        let chain = self.collect_cluster_chain(first, stream_flags, data_len)?;
        for cl in chain {
            self.set_bitmap_bit(cl, false)?;
            if !no_fat {
                self.write_fat_entry(cl, FAT_FREE)?;
            }
        }
        Ok(())
    }

    pub(super) fn collect_cluster_chain(
        &mut self,
        first: u32,
        stream_flags: u8,
        data_len: u64,
    ) -> Result<Vec<u32>, i64> {
        if first == 0 {
            return Ok(Vec::new());
        }
        if !self.is_valid_cluster(first) {
            return Err(ERR_IO);
        }
        let bpc = self.geom.bytes_per_cluster as u64;
        if (stream_flags & STREAM_FLAG_NO_FAT_CHAIN) != 0 {
            let cnt_u64 = if data_len == 0 {
                1
            } else {
                data_len.div_ceil(bpc)
            };
            if cnt_u64 > u64::from(self.geom.cluster_count) {
                return Err(ERR_IO);
            }
            let cnt = match usize::try_from(cnt_u64) {
                Ok(v) => v,
                Err(_conv_err) => return Err(ERR_IO),
            };
            let mut out = Vec::with_capacity(cnt);
            for i in 0..cnt {
                let delta = match u32::try_from(i) {
                    Ok(v) => v,
                    Err(_conv_err) => return Err(ERR_IO),
                };
                let cl = first.checked_add(delta).ok_or(ERR_IO)?;
                if !self.is_valid_cluster(cl) {
                    return Err(ERR_IO);
                }
                out.push(cl);
            }
            return Ok(out);
        }
        let mut out = Vec::new();
        let mut cur = first;
        let mut tortoise = first;
        let mut power = 1usize;
        let mut lam = 0usize;
        let max_steps = self.geom.cluster_count as usize;
        while out.len() < max_steps {
            if !self.is_valid_cluster(cur) {
                return Err(ERR_IO);
            }
            out.push(cur);
            let next = self.read_fat_entry(cur)?;
            if next >= FAT_EOC_MIN {
                return Ok(out);
            }
            if next == FAT_FREE || next == FAT_BAD || next == cur || next == tortoise {
                return Err(ERR_IO);
            }
            cur = next;
            lam += 1;
            if lam == power {
                tortoise = cur;
                power = power.saturating_mul(2);
                lam = 0;
            }
        }
        Err(ERR_IO)
    }

    pub(super) fn read_data_clusters(
        &mut self,
        first: u32,
        stream_flags: u8,
        data_len: u64,
    ) -> Result<Vec<u8>, i64> {
        if data_len == 0 {
            return Ok(Vec::new());
        }
        if first == 0 {
            return Err(ERR_IO);
        }
        let target = match usize::try_from(data_len) {
            Ok(v) => v,
            Err(_conv_err) => return Err(ERR_EINVAL),
        };
        let chain = self.collect_cluster_chain(first, stream_flags, data_len)?;
        let bpc = self.geom.bytes_per_cluster;
        if chain.len().saturating_mul(bpc) < target {
            return Err(ERR_IO);
        }
        let mut out = Vec::with_capacity(target);
        let mut tmp = vec![0u8; bpc];
        for cl in chain {
            if out.len() >= target {
                break;
            }
            self.read_cluster(cl, &mut tmp)?;
            let take = (target - out.len()).min(bpc);
            out.extend_from_slice(&tmp[..take]);
        }
        if out.len() != target {
            return Err(ERR_IO);
        }
        Ok(out)
    }
}
