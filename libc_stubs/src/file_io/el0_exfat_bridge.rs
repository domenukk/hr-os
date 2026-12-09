//! Userspace (`EL0t` / Ring-3) ExFAT persistence bridge for POSIX `file_io` calls under
//! `feature = "servo_user"`, keeping `PERSISTENT_VFS` strictly coherent with the ExFAT disk.

#[cfg(all(not(test), feature = "servo_user"))]
use alloc::string::String;
#[cfg(all(not(test), feature = "servo_user"))]
use alloc::vec::Vec;

#[cfg(all(not(test), feature = "servo_user"))]
use super::get_exfat_relpath;
#[cfg(all(not(test), feature = "servo_user"))]
use crate::errno_impl::{EEXIST, EINVAL, EIO, EISDIR, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY};
#[cfg(all(not(test), feature = "servo_user"))]
use crate::exfat_drv::{
    el0_exfat_delete, el0_exfat_mkdir, el0_exfat_read_file, el0_exfat_rename, el0_exfat_stat,
    el0_exfat_write_file, split_safe_exfat_path, ExfatDirEntry, ERR_EEXIST, ERR_EINVAL, ERR_EISDIR,
    ERR_ENOENT, ERR_ENOSPC, ERR_ENOSYS, ERR_ENOTDIR, ERR_ENOTEMPTY,
};

#[inline]
pub(super) fn is_virtual_non_disk_path(path: &[u8]) -> bool {
    path.starts_with(b"/proc/") || path.starts_with(b"/sys/") || path.starts_with(b"/dev/")
}

#[cfg(all(not(test), feature = "servo_user"))]
fn map_el0_err(rc: i64) -> i32 {
    match rc {
        ERR_ENOENT => ENOENT,
        ERR_EEXIST => EEXIST,
        ERR_ENOTDIR => ENOTDIR,
        ERR_EISDIR => EISDIR,
        ERR_EINVAL => EINVAL,
        ERR_ENOSPC => ENOSPC,
        ERR_ENOTEMPTY => ENOTEMPTY,
        _ => EIO,
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
unsafe fn path_bytes_to_rel_str(path: &[u8]) -> Result<String, i32> {
    if path.is_empty() {
        return Err(EINVAL);
    }
    let mut c_path = Vec::with_capacity(path.len() + 1);
    c_path.extend_from_slice(path);
    c_path.push(0);
    cstr_to_rel_str(c_path.as_ptr())
}

#[cfg(all(not(test), feature = "servo_user"))]
unsafe fn cstr_to_rel_str(cstr_ptr: *const u8) -> Result<String, i32> {
    let relpath = get_exfat_relpath(cstr_ptr);
    let r_len = crate::string::strlen(relpath);
    let rel_bytes = core::slice::from_raw_parts(relpath, r_len);
    let rel_str = match core::str::from_utf8(rel_bytes) {
        Ok(s) => s.trim_matches('/'),
        Err(_utf8_err) => return Err(EINVAL),
    };
    let parts = match split_safe_exfat_path(rel_str) {
        Ok(p) if !p.is_empty() => p,
        Ok(_empty) => return Err(EINVAL),
        Err(_rc) => return Err(EINVAL),
    };
    let mut normalized = String::new();
    for (idx, seg) in parts.iter().enumerate() {
        if idx > 0 {
            normalized.push('/');
        }
        normalized.push_str(seg);
    }
    Ok(normalized)
}

#[cfg(all(not(test), feature = "servo_user"))]
fn ensure_parent_dirs(rel_str: &str) -> Result<(), i32> {
    let parts = match split_safe_exfat_path(rel_str) {
        Ok(p) => p,
        Err(rc) => return Err(map_el0_err(rc)),
    };
    if parts.len() <= 1 {
        return Ok(());
    }
    let mut prefix = String::new();
    for seg in &parts[..parts.len() - 1] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        match el0_exfat_mkdir(&prefix) {
            Ok(()) | Err(ERR_EEXIST) | Err(ERR_ENOSYS) => {}
            Err(rc) => return Err(map_el0_err(rc)),
        }
    }
    Ok(())
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_stat_cstr(cstr_ptr: *const u8) -> Option<ExfatDirEntry> {
    let rel = match cstr_to_rel_str(cstr_ptr) {
        Ok(s) => s,
        Err(_e) => return None,
    };
    match el0_exfat_stat(&rel) {
        Ok(entry) => Some(entry),
        Err(_rc) => None,
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_read_cstr(cstr_ptr: *const u8, max_bytes: usize) -> Option<Vec<u8>> {
    let rel = match cstr_to_rel_str(cstr_ptr) {
        Ok(s) => s,
        Err(_e) => return None,
    };
    match el0_exfat_read_file(&rel, max_bytes) {
        Ok(bytes) => Some(bytes),
        Err(_rc) => None,
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_read_path(path: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    if is_virtual_non_disk_path(path) {
        return None;
    }
    let rel = match path_bytes_to_rel_str(path) {
        Ok(s) => s,
        Err(_e) => return None,
    };
    match el0_exfat_read_file(&rel, max_bytes) {
        Ok(bytes) => Some(bytes),
        Err(_rc) => None,
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_persist_file(path: &[u8], data: *const u8, len: usize) -> Result<(), i32> {
    if is_virtual_non_disk_path(path) {
        return Ok(());
    }
    let rel = path_bytes_to_rel_str(path)?;
    ensure_parent_dirs(&rel)?;
    let data_slice = if !data.is_null() && len > 0 {
        core::slice::from_raw_parts(data, len)
    } else {
        &[]
    };
    match el0_exfat_write_file(&rel, data_slice) {
        Ok(_written) => Ok(()),
        Err(ERR_ENOSYS) => Ok(()),
        Err(rc) => Err(map_el0_err(rc)),
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_mkdir_path(path: &[u8]) -> Result<(), i32> {
    if is_virtual_non_disk_path(path) {
        return Ok(());
    }
    let rel = path_bytes_to_rel_str(path)?;
    ensure_parent_dirs(&rel)?;
    match el0_exfat_mkdir(&rel) {
        Ok(()) | Err(ERR_ENOSYS) => Ok(()),
        Err(ERR_EEXIST) => match el0_exfat_stat(&rel) {
            Ok(ent) if ent.is_dir() => Ok(()),
            Ok(_file_ent) => Err(EEXIST),
            Err(rc) => Err(map_el0_err(rc)),
        },
        Err(rc) => Err(map_el0_err(rc)),
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_rmdir_path(path: &[u8], must_exist: bool) -> Result<(), i32> {
    if is_virtual_non_disk_path(path) {
        return if must_exist { Err(ENOENT) } else { Ok(()) };
    }
    let rel = path_bytes_to_rel_str(path)?;
    match el0_exfat_stat(&rel) {
        Ok(ent) if !ent.is_dir() => return Err(ENOTDIR),
        Ok(_dir_ent) => {}
        Err(ERR_ENOENT) => return if must_exist { Err(ENOENT) } else { Ok(()) },
        Err(ERR_ENOSYS) => return if must_exist { Err(ENOENT) } else { Ok(()) },
        Err(rc) => return Err(map_el0_err(rc)),
    }
    match el0_exfat_delete(&rel) {
        Ok(()) => Ok(()),
        Err(ERR_ENOENT) | Err(ERR_ENOSYS) if !must_exist => Ok(()),
        Err(rc) => Err(map_el0_err(rc)),
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_unlink_path(path: &[u8], must_exist: bool) -> Result<(), i32> {
    if is_virtual_non_disk_path(path) {
        return if must_exist { Err(ENOENT) } else { Ok(()) };
    }
    let rel = path_bytes_to_rel_str(path)?;
    match el0_exfat_stat(&rel) {
        Ok(ent) if ent.is_dir() => return Err(EISDIR),
        Ok(_file_ent) => {}
        Err(ERR_ENOENT) | Err(ERR_ENOSYS) => return if must_exist { Err(ENOENT) } else { Ok(()) },
        Err(rc) => return Err(map_el0_err(rc)),
    }
    match el0_exfat_delete(&rel) {
        Ok(()) => Ok(()),
        Err(ERR_ENOENT) | Err(ERR_ENOSYS) if !must_exist => Ok(()),
        Err(rc) => Err(map_el0_err(rc)),
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_stat_path(path: &[u8]) -> Option<ExfatDirEntry> {
    if is_virtual_non_disk_path(path) {
        return None;
    }
    let rel = match path_bytes_to_rel_str(path) {
        Ok(s) => s,
        Err(_e) => return None,
    };
    match el0_exfat_stat(&rel) {
        Ok(entry) => Some(entry),
        Err(_rc) => None,
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_list_dir_path(path: &[u8]) -> Option<Vec<ExfatDirEntry>> {
    if is_virtual_non_disk_path(path) {
        return None;
    }
    let rel = if path == b"/"
        || path == b"/mnt/exfat"
        || path == b"/mnt/exfat/"
        || path == b"/disk"
        || path == b"/disk/"
    {
        String::new()
    } else {
        match path_bytes_to_rel_str(path) {
            Ok(s) => s,
            Err(_e) => return None,
        }
    };
    match crate::exfat_drv::el0_exfat_list_dir(&rel) {
        Ok(entries) => Some(entries),
        Err(_rc) => None,
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
pub(super) unsafe fn el0_rename_path(
    old_path: &[u8],
    new_path: &[u8],
    must_exist: bool,
) -> Result<(), i32> {
    if is_virtual_non_disk_path(old_path) || is_virtual_non_disk_path(new_path) {
        return if must_exist { Err(ENOENT) } else { Ok(()) };
    }
    let old_rel = path_bytes_to_rel_str(old_path)?;
    let new_rel = path_bytes_to_rel_str(new_path)?;
    let src = match el0_exfat_stat(&old_rel) {
        Ok(s) => s,
        Err(ERR_ENOENT) | Err(ERR_ENOSYS) => return if must_exist { Err(ENOENT) } else { Ok(()) },
        Err(rc) => return Err(map_el0_err(rc)),
    };
    ensure_parent_dirs(&new_rel)?;
    // Compare resolved directory entry coordinates (honoring full UTF-16LE up-case table!) so
    // non-ASCII case-only renames (e.g. `über.txt` -> `ÜBER.txt`) never delete the source entry.
    match el0_exfat_stat(&new_rel) {
        Ok(dst)
            if dst.entry_dir_cluster == src.entry_dir_cluster
                && dst.entry_byte_offset == src.entry_byte_offset => {}
        Ok(dst) if !dst.is_dir() => {
            if let Err(rc) = el0_exfat_delete(&new_rel) {
                return Err(map_el0_err(rc));
            }
        }
        Ok(_dst_dir) => return Err(EISDIR),
        Err(ERR_ENOENT) | Err(ERR_ENOSYS) => {}
        Err(rc) => return Err(map_el0_err(rc)),
    }
    match el0_exfat_rename(&old_rel, &new_rel) {
        Ok(()) | Err(ERR_ENOSYS) => Ok(()),
        Err(rc) => Err(map_el0_err(rc)),
    }
}
