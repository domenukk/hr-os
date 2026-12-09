//! Dynamic POSIX directory streams (`opendir` / `readdir64` / `readdir` / `closedir`)
//! backed by heap-allocated `Box<DirStream>` handles (zero fixed stream limit) and merged
//! with live on-disk `EL0t` ExFAT directory entries under `feature = "servo_user"`.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::*;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct LinuxDirent64 {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_reclen: u16,
    pub d_type: u8,
    pub d_name: [u8; 256],
}

const EMPTY_DIRENT64: LinuxDirent64 = LinuxDirent64 {
    d_ino: 0,
    d_off: 0,
    d_reclen: 0,
    d_type: 0,
    d_name: [0u8; 256],
};

struct DirEntryItem {
    name: Vec<u8>,
    ino: u64,
    dtype: u8,
}

struct DirStream {
    entries: Vec<DirEntryItem>,
    cursor: usize,
    entry_buf: LinuxDirent64,
}

static mut ACTIVE_DIR_STREAMS: Vec<usize> = Vec::new();

fn direct_child_basename<'a>(parent: &[u8], node_path: &'a [u8]) -> Option<&'a [u8]> {
    if parent == b"/" {
        if node_path.len() <= 1 || node_path[0] != b'/' {
            return None;
        }
        let rest = &node_path[1..];
        if rest.contains(&b'/') {
            return None;
        }
        return Some(rest);
    }
    if node_path.len() <= parent.len() + 1 {
        return None;
    }
    if &node_path[..parent.len()] != parent || node_path[parent.len()] != b'/' {
        return None;
    }
    let rest = &node_path[parent.len() + 1..];
    if rest.is_empty() || rest.contains(&b'/') {
        return None;
    }
    Some(rest)
}

unsafe fn find_active_dir_stream_idx(dirp: *mut u8) -> Option<usize> {
    if dirp.is_null() {
        return None;
    }
    let addr = dirp as usize;
    crate::static_ref(&raw const ACTIVE_DIR_STREAMS)
        .iter()
        .position(|&p| p == addr)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn opendir(name: *const u8) -> *mut u8 {
    if name.is_null() {
        *crate::__errno_location() = ENOENT;
        return core::ptr::null_mut();
    }
    if !crate::process::access_ok_cstr(name, MAX_OPEN_PATH_SCAN) {
        *crate::__errno_location() = EFAULT;
        return core::ptr::null_mut();
    }
    let _vlock = VfilesLockGuard::acquire();
    let Some(norm) = normalize_vfs_path_vec(name) else {
        *crate::__errno_location() = ENOENT;
        return core::ptr::null_mut();
    };
    let is_dir = if is_valid_vfs_dir(&norm) {
        true
    } else {
        #[cfg(all(not(test), feature = "servo_user"))]
        {
            super::el0_exfat_bridge::el0_stat_path(&norm).is_some_and(|ent| ent.is_dir())
        }
        #[cfg(not(all(not(test), feature = "servo_user")))]
        {
            false
        }
    };
    if !is_dir {
        *crate::__errno_location() = ENOENT;
        return core::ptr::null_mut();
    }

    let mut entries: Vec<DirEntryItem> = Vec::new();
    for node in crate::static_ref(&raw const PERSISTENT_VFS).iter() {
        if !node.active {
            continue;
        }
        if let Some(child_name) = direct_child_basename(&norm, &node.path) {
            if !entries.iter().any(|e| e.name.as_slice() == child_name) {
                entries.push(DirEntryItem {
                    name: child_name.to_vec(),
                    ino: node.ino,
                    dtype: if node.is_dir { DT_DIR } else { DT_REG },
                });
            }
        }
    }
    #[cfg(all(not(test), feature = "servo_user"))]
    if let Some(disk_entries) = super::el0_exfat_bridge::el0_list_dir_path(&norm) {
        for ent in disk_entries {
            let nb = ent.name.as_bytes();
            let dup = entries.iter().any(|e| e.name.eq_ignore_ascii_case(nb));
            if !dup {
                entries.push(DirEntryItem {
                    name: nb.to_vec(),
                    ino: u64::from(ent.first_cluster).saturating_add(100_000),
                    dtype: if ent.is_dir() { DT_DIR } else { DT_REG },
                });
            }
        }
    }

    let raw_ptr = Box::into_raw(Box::new(DirStream {
        entries,
        cursor: 0,
        entry_buf: EMPTY_DIRENT64,
    }));
    crate::static_mut(&raw mut ACTIVE_DIR_STREAMS).push(raw_ptr as usize);
    raw_ptr.cast::<u8>()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn readdir64(dirp: *mut u8) -> *mut u8 {
    let _vlock = VfilesLockGuard::acquire();
    if find_active_dir_stream_idx(dirp).is_none() {
        *crate::__errno_location() = EBADF;
        return core::ptr::null_mut();
    }
    let stream = &mut *(dirp as *mut DirStream);
    if stream.cursor >= stream.entries.len() {
        return core::ptr::null_mut();
    }
    let idx = stream.cursor;
    stream.cursor += 1;
    let item = &stream.entries[idx];
    let mut dirent = EMPTY_DIRENT64;
    dirent.d_ino = item.ino;
    dirent.d_off = (idx + 1) as i64;
    dirent.d_reclen = core::mem::size_of::<LinuxDirent64>() as u16;
    dirent.d_type = item.dtype;
    let copy_len = item.name.len().min(255);
    dirent.d_name[..copy_len].copy_from_slice(&item.name[..copy_len]);
    dirent.d_name[copy_len] = 0;
    stream.entry_buf = dirent;
    (&raw mut stream.entry_buf).cast::<u8>()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn readdir(dirp: *mut u8) -> *mut u8 {
    readdir64(dirp)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn closedir(dirp: *mut u8) -> i32 {
    let _vlock = VfilesLockGuard::acquire();
    let Some(pos) = find_active_dir_stream_idx(dirp) else {
        return set_errno_ret(EBADF);
    };
    let addr = crate::static_mut(&raw mut ACTIVE_DIR_STREAMS).swap_remove(pos);
    let _dropped = Box::from_raw(addr as *mut DirStream);
    0
}
