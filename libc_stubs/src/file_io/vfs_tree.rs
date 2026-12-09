use alloc::vec::Vec;

use super::*;

pub(crate) const MAX_CWD_LEN: usize = 1024;
pub(crate) const MAX_VFS_PATH_LEN: usize = 1024;

pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;
const AT_REMOVEDIR: i32 = 0x200;

pub(crate) static mut CURRENT_WORKING_DIR: [u8; MAX_CWD_LEN] = {
    let mut buf = [0u8; MAX_CWD_LEN];
    buf[0] = b'/';
    buf
};
pub(crate) static mut CURRENT_WORKING_DIR_LEN: usize = 1;

pub(crate) struct PersistentVfsNode {
    pub(crate) active: bool,
    pub(crate) is_dir: bool,
    pub(crate) path: Vec<u8>,
    pub(crate) data: *mut u8,
    pub(crate) len: usize,
    pub(crate) cap: usize,
    pub(crate) ino: u64,
}

impl PersistentVfsNode {
    fn clear(&mut self) {
        self.active = false;
        self.is_dir = false;
        self.path.clear();
        self.data = core::ptr::null_mut();
        self.len = 0;
        self.cap = 0;
        self.ino = 0;
    }
}

pub(crate) static mut PERSISTENT_VFS: Vec<PersistentVfsNode> = Vec::new();
pub(crate) static mut NEXT_VFS_INO: u64 = 1000;
pub static EXFAT_DISK_SYNC_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub static EXFAT_SYNC_WRITES: &core::sync::atomic::AtomicU64 = &EXFAT_DISK_SYNC_COUNT;
static mut EXFAT_SYNCED_PATHS: Vec<Vec<u8>> = Vec::new();

unsafe fn is_exfat_synced_path(path: &[u8]) -> bool {
    if path.is_empty() {
        return false;
    }
    crate::static_ref(&raw const EXFAT_SYNCED_PATHS)
        .iter()
        .any(|p| p.as_slice() == path)
}

unsafe fn record_exfat_synced_path(path: &[u8]) {
    if path.is_empty() {
        return;
    }
    let list = crate::static_mut(&raw mut EXFAT_SYNCED_PATHS);
    if !list.iter().any(|p| p.as_slice() == path) {
        list.push(path.to_vec());
    }
}

unsafe fn remove_exfat_synced_path(path: &[u8]) {
    crate::static_mut(&raw mut EXFAT_SYNCED_PATHS).retain(|p| p.as_slice() != path);
}

unsafe fn rename_exfat_synced_path(old_path: &[u8], new_path: &[u8]) {
    if new_path.is_empty() {
        return;
    }
    for entry in crate::static_mut(&raw mut EXFAT_SYNCED_PATHS).iter_mut() {
        if entry.as_slice() == old_path {
            entry.clear();
            entry.extend_from_slice(new_path);
        }
    }
}

#[cfg(all(not(test), not(feature = "servo_user")))]
extern "C" {
    fn exfat_write_file(name_ptr: *const u8, data_addr: usize, data_len: usize) -> i64;
    fn exfat_bcache_sync() -> i64;
}

pub(crate) unsafe fn normalize_vfs_path_vec(raw: *const u8) -> Option<Vec<u8>> {
    if raw.is_null() {
        return None;
    }
    let mut raw_len = 0usize;
    while *raw.add(raw_len) != 0 && raw_len < MAX_OPEN_PATH_SCAN {
        raw_len += 1;
    }
    if raw_len == 0 || *raw.add(raw_len) != 0 {
        return None;
    }
    let raw_slice = core::slice::from_raw_parts(raw, raw_len);

    let mut out = Vec::with_capacity(raw_len + 16);
    if raw_slice[0] == b'/' {
        out.push(b'/');
    } else {
        let cwd_len = CURRENT_WORKING_DIR_LEN.clamp(1, MAX_CWD_LEN);
        let cwd = &CURRENT_WORKING_DIR[..cwd_len];
        if cwd[0] != b'/' {
            out.push(b'/');
        } else {
            out.extend_from_slice(cwd);
        }
    }

    let mut i = 0usize;
    while i < raw_len {
        while i < raw_len && raw_slice[i] == b'/' {
            i += 1;
        }
        if i >= raw_len {
            break;
        }
        let comp_start = i;
        while i < raw_len && raw_slice[i] != b'/' {
            i += 1;
        }
        let comp = &raw_slice[comp_start..i];
        if comp.is_empty() || comp == b"." {
            continue;
        }
        if comp == b".." {
            if out.len() > 1 {
                let mut pos = out.len() - 1;
                while pos > 0 && out[pos] != b'/' {
                    pos -= 1;
                }
                out.truncate(if pos == 0 { 1 } else { pos });
            }
            continue;
        }
        if out.len() > 1 {
            out.push(b'/');
        }
        out.extend_from_slice(comp);
    }
    Some(out)
}

pub(crate) unsafe fn normalize_vfs_path(
    raw: *const u8,
    out: &mut [u8; MAX_VFS_PATH_LEN],
) -> Option<usize> {
    let vec = normalize_vfs_path_vec(raw)?;
    if vec.len() >= MAX_VFS_PATH_LEN {
        return None;
    }
    *out = [0u8; MAX_VFS_PATH_LEN];
    out[..vec.len()].copy_from_slice(&vec);
    Some(vec.len())
}

unsafe fn push_or_reuse_vfs_node(node: PersistentVfsNode) -> usize {
    let vfs = crate::static_mut(&raw mut PERSISTENT_VFS);
    for (i, slot) in vfs.iter_mut().enumerate() {
        if !slot.active {
            *slot = node;
            return i;
        }
    }
    let idx = vfs.len();
    vfs.push(node);
    idx
}

pub(crate) unsafe fn vfs_lookup_node(path: &[u8]) -> Option<usize> {
    if path.is_empty() {
        return None;
    }
    for (i, node) in crate::static_ref(&raw const PERSISTENT_VFS)
        .iter()
        .enumerate()
    {
        if node.active && node.path.as_slice() == path {
            return Some(i);
        }
    }
    if is_exfat_synced_path(path) {
        #[cfg(all(not(test), feature = "servo_user"))]
        if let Some(bytes) = super::el0_exfat_bridge::el0_read_path(path, usize::MAX) {
            let found_size = bytes.len();
            let alloc_cap = found_size.max(64);
            let buf = crate::memory::malloc(alloc_cap);
            if !buf.is_null() {
                if found_size > 0 {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, found_size);
                }
                NEXT_VFS_INO += 1;
                return Some(push_or_reuse_vfs_node(PersistentVfsNode {
                    active: true,
                    is_dir: false,
                    path: path.to_vec(),
                    data: buf,
                    len: found_size,
                    cap: alloc_cap,
                    ino: NEXT_VFS_INO,
                }));
            }
        }
        #[cfg(not(all(not(test), feature = "servo_user")))]
        {
            let mut c_path = Vec::with_capacity(path.len() + 1);
            c_path.extend_from_slice(path);
            c_path.push(0);
            let relpath = get_exfat_relpath(c_path.as_ptr());
            ensure_exfat_mounted();
            if exfat_find_file(relpath) == 0 {
                let found_size = exfat_get_found_size().max(0) as usize;
                let alloc_cap = found_size.max(64);
                let buf = crate::memory::malloc(alloc_cap);
                if !buf.is_null() {
                    if found_size > 0 {
                        exfat_read_file(relpath, buf as usize, found_size);
                    }
                    NEXT_VFS_INO += 1;
                    return Some(push_or_reuse_vfs_node(PersistentVfsNode {
                        active: true,
                        is_dir: false,
                        path: path.to_vec(),
                        data: buf,
                        len: found_size,
                        cap: alloc_cap,
                        ino: NEXT_VFS_INO,
                    }));
                }
            }
        }
    }
    None
}

unsafe fn vfs_dir_has_children(dir_path: &[u8]) -> bool {
    let trimmed = if dir_path.len() > 1 && dir_path.ends_with(b"/") {
        &dir_path[..dir_path.len() - 1]
    } else {
        dir_path
    };
    for node in crate::static_ref(&raw const PERSISTENT_VFS).iter() {
        if !node.active || node.path.len() <= trimmed.len() {
            continue;
        }
        let np = node.path.as_slice();
        let is_child = if trimmed == b"/" {
            np.starts_with(b"/") && np.len() > 1
        } else {
            np.starts_with(trimmed) && np.get(trimmed.len()).copied() == Some(b'/')
        };
        if is_child {
            return true;
        }
    }
    false
}

unsafe fn find_or_alloc_vfs_node(path: &[u8]) -> usize {
    if let Some(idx) = vfs_lookup_node(path) {
        return idx;
    }
    let vfs = crate::static_mut(&raw mut PERSISTENT_VFS);
    for (i, node) in vfs.iter().enumerate() {
        if !node.active {
            return i;
        }
    }
    let idx = vfs.len();
    vfs.push(PersistentVfsNode {
        active: false,
        is_dir: false,
        path: Vec::new(),
        data: core::ptr::null_mut(),
        len: 0,
        cap: 0,
        ino: 0,
    });
    idx
}

pub(crate) unsafe fn vfs_persist_file(path: &[u8], data: *const u8, len: usize) -> Result<(), i32> {
    if path.is_empty() {
        return Err(EINVAL);
    }
    let idx = find_or_alloc_vfs_node(path);
    if PERSISTENT_VFS[idx].active && PERSISTENT_VFS[idx].is_dir {
        return Err(EISDIR);
    }

    // Validate & persist to EL0t ExFAT BEFORE mutating in-RAM `PERSISTENT_VFS[idx]` so ENOSPC /
    // EIO / EINVAL never leaves diverged RAM state.
    #[cfg(all(not(test), feature = "servo_user"))]
    super::el0_exfat_bridge::el0_persist_file(path, data, len)?;

    if len > 0 {
        if PERSISTENT_VFS[idx].data.is_null() || PERSISTENT_VFS[idx].cap < len {
            let new_cap = len.max(64);
            let new_buf = if PERSISTENT_VFS[idx].data.is_null() {
                crate::memory::malloc(new_cap)
            } else {
                crate::memory::realloc(PERSISTENT_VFS[idx].data, new_cap)
            };
            if new_buf.is_null() {
                return Err(ENOMEM);
            }
            PERSISTENT_VFS[idx].data = new_buf;
            PERSISTENT_VFS[idx].cap = new_cap;
        }
        if !data.is_null() {
            core::ptr::copy_nonoverlapping(data, PERSISTENT_VFS[idx].data, len);
        }
    }
    PERSISTENT_VFS[idx].len = len;
    if !PERSISTENT_VFS[idx].active {
        PERSISTENT_VFS[idx].active = true;
        PERSISTENT_VFS[idx].is_dir = false;
        PERSISTENT_VFS[idx].path = path.to_vec();
        NEXT_VFS_INO += 1;
        PERSISTENT_VFS[idx].ino = NEXT_VFS_INO;
    }

    if !super::el0_exfat_bridge::is_virtual_non_disk_path(path) {
        #[cfg(not(all(not(test), feature = "servo_user")))]
        {
            let mut c_path = Vec::with_capacity(path.len() + 1);
            c_path.extend_from_slice(path);
            c_path.push(0);
            let relpath = get_exfat_relpath(c_path.as_ptr());
            #[cfg(not(test))]
            {
                ensure_exfat_mounted();
                if exfat_write_file(relpath, data as usize, len) < 0 || exfat_bcache_sync() < 0 {
                    return Err(crate::errno_impl::EIO);
                }
            }
            #[cfg(test)]
            {
                let r_len = crate::string::strlen(relpath);
                let relpath_slice = core::slice::from_raw_parts(relpath, r_len);
                let data_slice = if !data.is_null() && len > 0 {
                    core::slice::from_raw_parts(data, len)
                } else {
                    &[]
                };
                crate::test_mocks::set_mock_exfat_file(relpath_slice, data_slice);
            }
        }
        EXFAT_DISK_SYNC_COUNT.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        record_exfat_synced_path(path);
    }

    Ok(())
}

pub(crate) unsafe fn vfile_flush_to_storage(idx: usize) -> Result<(), i32> {
    if idx >= MAX_VFILES
        || !VFILES[idx].active
        || !VFILES[idx].dirty
        || VFILES[idx].path_ptr.is_null()
        || VFILES[idx].path_len == 0
    {
        return Ok(());
    }
    let path_copy = VFILES[idx].path_slice().to_vec();
    vfs_persist_file(&path_copy, VFILES[idx].data, VFILES[idx].len)?;
    VFILES[idx].dirty = false;
    Ok(())
}

pub(crate) unsafe fn is_valid_vfs_dir(path: &[u8]) -> bool {
    if matches!(
        path,
        b"/" | b"/tmp"
            | b"/home"
            | b"/mnt"
            | b"/mnt/exfat"
            | b"/disk"
            | b"/dev"
            | b"/proc"
            | b"/proc/self"
            | b"/proc/sys"
            | b"/proc/sys/vm"
            | b"/sys"
            | b"/sys/kernel"
            | b"/sys/kernel/mm"
            | b"/sys/kernel/mm/transparent_hugepage"
            | b"/usr"
            | b"/usr/share"
            | b"/usr/share/fonts"
            | b"/etc"
            | b"/var"
    ) {
        return true;
    }
    if let Some(idx) = vfs_lookup_node(path) {
        return PERSISTENT_VFS[idx].is_dir;
    }
    false
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fsync(fd: i32) -> i32 {
    if fd < 0 {
        return set_errno_ret(EBADF);
    }
    let _vlock = VfilesLockGuard::acquire();
    let fd = resolve_fd(fd);
    if is_vfile_fd(fd) {
        let idx = vfile_idx(fd);
        if !VFILES[idx].active {
            return set_errno_ret(EBADF);
        }
        if let Err(err) = vfile_flush_to_storage(idx) {
            return set_errno_ret(err);
        }
        return 0;
    }
    if is_open_file_or_pipe_fd(fd) || crate::net::is_open_socket_fd(fd) {
        return 0;
    }
    set_errno_ret(EBADF)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fdatasync(fd: i32) -> i32 {
    fsync(fd)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn access(pathname: *const u8, _mode: i32) -> i32 {
    if !crate::process::access_ok_cstr(pathname, MAX_OPEN_PATH_SCAN) {
        return set_errno_ret(EFAULT);
    }
    stat(pathname, core::ptr::null_mut())
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn faccessat(
    _dirfd: i32,
    pathname: *const u8,
    mode: i32,
    _flags: i32,
) -> i32 {
    access(pathname, mode)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mkdir(pathname: *const u8, _mode: u32) -> i32 {
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    if let Err(e) = crate::process::copy_user_cstr(pathname, &mut kpath, MAX_OPEN_PATH_SCAN) {
        return set_errno_ret(e);
    }
    let _vlock = VfilesLockGuard::acquire();
    let Some(norm) = normalize_vfs_path_vec(kpath.as_ptr()) else {
        return set_errno_ret(ENOENT);
    };
    if is_valid_vfs_dir(&norm) {
        return 0;
    }
    if let Some(idx) = vfs_lookup_node(&norm) {
        if !PERSISTENT_VFS[idx].is_dir {
            return set_errno_ret(EEXIST);
        }
        return 0;
    }
    #[cfg(all(not(test), feature = "servo_user"))]
    if let Err(err) = super::el0_exfat_bridge::el0_mkdir_path(&norm) {
        return set_errno_ret(err);
    }
    let idx = find_or_alloc_vfs_node(&norm);
    NEXT_VFS_INO += 1;
    PERSISTENT_VFS[idx] = PersistentVfsNode {
        active: true,
        is_dir: true,
        path: norm,
        data: core::ptr::null_mut(),
        len: 0,
        cap: 0,
        ino: NEXT_VFS_INO,
    };
    0
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mkdirat(_dirfd: i32, pathname: *const u8, mode: u32) -> i32 {
    mkdir(pathname, mode)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn rmdir(pathname: *const u8) -> i32 {
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    if let Err(e) = crate::process::copy_user_cstr(pathname, &mut kpath, MAX_OPEN_PATH_SCAN) {
        return set_errno_ret(e);
    }
    let _vlock = VfilesLockGuard::acquire();
    let Some(norm) = normalize_vfs_path_vec(kpath.as_ptr()) else {
        return set_errno_ret(ENOENT);
    };
    if let Some(idx) = vfs_lookup_node(&norm) {
        if !PERSISTENT_VFS[idx].is_dir {
            return set_errno_ret(ENOTDIR);
        }
        if vfs_dir_has_children(&norm) {
            return set_errno_ret(crate::errno_impl::ENOTEMPTY);
        }
        #[cfg(all(not(test), feature = "servo_user"))]
        if let Err(err) = super::el0_exfat_bridge::el0_rmdir_path(&norm, false) {
            return set_errno_ret(err);
        }
        PERSISTENT_VFS[idx].clear();
        return 0;
    }
    #[cfg(all(not(test), feature = "servo_user"))]
    return match super::el0_exfat_bridge::el0_rmdir_path(&norm, true) {
        Ok(()) => 0,
        Err(err) => set_errno_ret(err),
    };
    #[cfg(not(all(not(test), feature = "servo_user")))]
    set_errno_ret(ENOENT)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn unlink(pathname: *const u8) -> i32 {
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    if let Err(e) = crate::process::copy_user_cstr(pathname, &mut kpath, MAX_OPEN_PATH_SCAN) {
        return set_errno_ret(e);
    }
    let _vlock = VfilesLockGuard::acquire();
    let Some(norm) = normalize_vfs_path_vec(kpath.as_ptr()) else {
        return set_errno_ret(ENOENT);
    };
    if let Some(idx) = vfs_lookup_node(&norm) {
        if PERSISTENT_VFS[idx].is_dir {
            return set_errno_ret(EISDIR);
        }
        #[cfg(all(not(test), feature = "servo_user"))]
        if let Err(err) = super::el0_exfat_bridge::el0_unlink_path(&norm, false) {
            return set_errno_ret(err);
        }
        if !PERSISTENT_VFS[idx].data.is_null() {
            crate::memory::free(PERSISTENT_VFS[idx].data);
        }
        if is_exfat_synced_path(&norm) {
            remove_exfat_synced_path(&norm);
            #[cfg(test)]
            crate::test_mocks::remove_mock_exfat_file(&norm);
        }
        PERSISTENT_VFS[idx].clear();
        return 0;
    }
    #[cfg(all(not(test), feature = "servo_user"))]
    return match super::el0_exfat_bridge::el0_unlink_path(&norm, true) {
        Ok(()) => {
            remove_exfat_synced_path(&norm);
            0
        }
        Err(err) => set_errno_ret(err),
    };
    #[cfg(not(all(not(test), feature = "servo_user")))]
    set_errno_ret(ENOENT)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn unlinkat(_dirfd: i32, pathname: *const u8, flags: i32) -> i32 {
    if (flags & AT_REMOVEDIR) != 0 {
        rmdir(pathname)
    } else {
        unlink(pathname)
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn remove(pathname: *const u8) -> i32 {
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    if let Err(e) = crate::process::copy_user_cstr(pathname, &mut kpath, MAX_OPEN_PATH_SCAN) {
        return set_errno_ret(e);
    }
    let _vlock = VfilesLockGuard::acquire();
    if let Some(norm) = normalize_vfs_path_vec(kpath.as_ptr()) {
        if let Some(idx) = vfs_lookup_node(&norm) {
            if PERSISTENT_VFS[idx].is_dir {
                return rmdir(pathname);
            }
        }
        #[cfg(all(not(test), feature = "servo_user"))]
        if let Some(ent) = super::el0_exfat_bridge::el0_stat_path(&norm) {
            if ent.is_dir() {
                return rmdir(pathname);
            }
        }
    }
    unlink(pathname)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn rename(oldpath: *const u8, newpath: *const u8) -> i32 {
    let mut old_kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    let mut new_kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    if let Err(e) = crate::process::copy_user_cstr(oldpath, &mut old_kpath, MAX_OPEN_PATH_SCAN) {
        return set_errno_ret(e);
    }
    if let Err(e) = crate::process::copy_user_cstr(newpath, &mut new_kpath, MAX_OPEN_PATH_SCAN) {
        return set_errno_ret(e);
    }
    let _vlock = VfilesLockGuard::acquire();
    let Some(old_norm) = normalize_vfs_path_vec(old_kpath.as_ptr()) else {
        return set_errno_ret(ENOENT);
    };
    let Some(new_norm) = normalize_vfs_path_vec(new_kpath.as_ptr()) else {
        return set_errno_ret(ENOENT);
    };
    let old_idx_opt = vfs_lookup_node(&old_norm);
    #[cfg(not(all(not(test), feature = "servo_user")))]
    let Some(old_idx) = old_idx_opt
    else {
        return set_errno_ret(ENOENT);
    };
    if old_norm == new_norm {
        return 0;
    }
    #[cfg(all(not(test), feature = "servo_user"))]
    if let Err(err) =
        super::el0_exfat_bridge::el0_rename_path(&old_norm, &new_norm, old_idx_opt.is_none())
    {
        return set_errno_ret(err);
    }
    if let Some(existing_idx) = vfs_lookup_node(&new_norm) {
        if !PERSISTENT_VFS[existing_idx].data.is_null() {
            crate::memory::free(PERSISTENT_VFS[existing_idx].data);
        }
        PERSISTENT_VFS[existing_idx].clear();
    }
    if is_exfat_synced_path(&old_norm) {
        rename_exfat_synced_path(&old_norm, &new_norm);
        #[cfg(test)]
        {
            crate::test_mocks::remove_mock_exfat_file(&old_norm);
            let data_slice =
                if !PERSISTENT_VFS[old_idx].data.is_null() && PERSISTENT_VFS[old_idx].len > 0 {
                    core::slice::from_raw_parts(
                        PERSISTENT_VFS[old_idx].data,
                        PERSISTENT_VFS[old_idx].len,
                    )
                } else {
                    &[]
                };
            crate::test_mocks::set_mock_exfat_file(&new_norm, data_slice);
        }
    }
    #[cfg(all(not(test), feature = "servo_user"))]
    if let Some(old_idx) = old_idx_opt {
        PERSISTENT_VFS[old_idx].path = new_norm;
    }
    #[cfg(not(all(not(test), feature = "servo_user")))]
    {
        PERSISTENT_VFS[old_idx].path = new_norm;
    }
    0
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn renameat(
    _olddirfd: i32,
    oldpath: *const u8,
    _newdirfd: i32,
    newpath: *const u8,
) -> i32 {
    rename(oldpath, newpath)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn chdir(path: *const u8) -> i32 {
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    if let Err(e) = crate::process::copy_user_cstr(path, &mut kpath, MAX_OPEN_PATH_SCAN) {
        return set_errno_ret(e);
    }
    let _vlock = VfilesLockGuard::acquire();
    let mut norm = [0u8; MAX_VFS_PATH_LEN];
    let nlen = match normalize_vfs_path(kpath.as_ptr(), &mut norm) {
        Some(n) => n,
        None => return set_errno_ret(ENOENT),
    };
    let is_dir = if is_valid_vfs_dir(&norm[..nlen]) {
        true
    } else {
        #[cfg(all(not(test), feature = "servo_user"))]
        {
            super::el0_exfat_bridge::el0_stat_path(&norm[..nlen]).is_some_and(|ent| ent.is_dir())
        }
        #[cfg(not(all(not(test), feature = "servo_user")))]
        {
            false
        }
    };
    if !is_dir {
        return set_errno_ret(ENOENT);
    }
    CURRENT_WORKING_DIR = [0u8; MAX_CWD_LEN];
    CURRENT_WORKING_DIR[..nlen].copy_from_slice(&norm[..nlen]);
    CURRENT_WORKING_DIR_LEN = nlen;
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getcwd(buf: *mut u8, size: usize) -> *mut u8 {
    if buf.is_null() || size == 0 {
        *crate::__errno_location() = EINVAL;
        return core::ptr::null_mut();
    }
    let _vlock = VfilesLockGuard::acquire();
    let cwd_len = CURRENT_WORKING_DIR_LEN.clamp(1, MAX_CWD_LEN - 1);
    if size <= cwd_len {
        *crate::__errno_location() = ERANGE;
        return core::ptr::null_mut();
    }
    if !crate::process::access_ok_write(buf as u64, (cwd_len + 1) as u64) {
        *crate::__errno_location() = EFAULT;
        return core::ptr::null_mut();
    }
    {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::copy_nonoverlapping((&raw const CURRENT_WORKING_DIR).cast(), buf, cwd_len);
        *buf.add(cwd_len) = 0;
    }
    buf
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __getcwd_chk(buf: *mut u8, size: usize, buflen: usize) -> *mut u8 {
    getcwd(buf, size.min(buflen))
}

unsafe fn realpath_bounded(
    path: *const u8,
    resolved_path: *mut u8,
    max_resolved_len: usize,
) -> *mut u8 {
    if path.is_null() {
        *crate::__errno_location() = EINVAL;
        return core::ptr::null_mut();
    }
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    if let Err(e) = crate::process::copy_user_cstr(path, &mut kpath, MAX_OPEN_PATH_SCAN) {
        *crate::__errno_location() = e;
        return core::ptr::null_mut();
    }
    let _vlock = VfilesLockGuard::acquire();
    let Some(norm) = normalize_vfs_path_vec(kpath.as_ptr()) else {
        *crate::__errno_location() = ENOENT;
        return core::ptr::null_mut();
    };
    let nlen = norm.len();
    let exists = if is_valid_vfs_dir(&norm) || vfs_lookup_node(&norm).is_some() {
        true
    } else {
        #[cfg(all(not(test), feature = "servo_user"))]
        {
            super::el0_exfat_bridge::el0_stat_path(&norm).is_some()
        }
        #[cfg(not(all(not(test), feature = "servo_user")))]
        {
            false
        }
    };
    if !exists {
        *crate::__errno_location() = ENOENT;
        return core::ptr::null_mut();
    }
    if !resolved_path.is_null() {
        if max_resolved_len < nlen + 1 {
            *crate::__errno_location() = ERANGE;
            return core::ptr::null_mut();
        }
        if !crate::process::access_ok_write(resolved_path as u64, (nlen + 1) as u64) {
            *crate::__errno_location() = EFAULT;
            return core::ptr::null_mut();
        }
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::copy_nonoverlapping(norm.as_ptr(), resolved_path, nlen);
        *resolved_path.add(nlen) = 0;
        return resolved_path;
    }
    let out = crate::memory::malloc(nlen + 1);
    if out.is_null() {
        *crate::__errno_location() = ENOMEM;
        return core::ptr::null_mut();
    }
    core::ptr::copy_nonoverlapping(norm.as_ptr(), out, nlen);
    *out.add(nlen) = 0;
    out
}

/// Resolves `path` to a canonical VFS path in `resolved_path` (or `malloc`-allocated buffer when null).
///
/// # Safety
/// `path`, if non-null, must point to a NUL-terminated path; `resolved_path`, if non-null, must hold `PATH_MAX` bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn realpath(path: *const u8, resolved_path: *mut u8) -> *mut u8 {
    realpath_bounded(path, resolved_path, usize::MAX)
}

/// Fortified `__realpath_chk` enforcing `resolved_len >= canonical_len + 1`.
///
/// # Safety
/// `path`, if non-null, must point to a NUL-terminated path; `resolved_path`, if non-null, must span `resolved_len` writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __realpath_chk(
    path: *const u8,
    resolved_path: *mut u8,
    resolved_len: usize,
) -> *mut u8 {
    if !resolved_path.is_null() && resolved_len < 2 {
        *crate::__errno_location() = ERANGE;
        return core::ptr::null_mut();
    }
    realpath_bounded(path, resolved_path, resolved_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_persistent_vfile_writeback_and_posix_dir_mutations() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            assert_eq!(chdir(c"/".as_ptr().cast::<u8>()), 0);
            assert_eq!(mkdir(c"/tmp/hros_test_dir".as_ptr().cast::<u8>(), 0o755), 0);
            assert_eq!(chdir(c"/tmp/hros_test_dir".as_ptr().cast::<u8>()), 0);

            let mut cwd_buf = [0u8; 64];
            let cwd_ptr = getcwd(cwd_buf.as_mut_ptr(), cwd_buf.len());
            assert!(!cwd_ptr.is_null());
            let cwd_len = crate::string::strlen(cwd_buf.as_ptr());
            assert_eq!(&cwd_buf[..cwd_len], b"/tmp/hros_test_dir");

            let sync_before = EXFAT_DISK_SYNC_COUNT.load(core::sync::atomic::Ordering::SeqCst);
            assert_eq!(open(c"notes.txt".as_ptr().cast::<u8>(), 0), -1);
            assert_eq!(*crate::__errno_location(), ENOENT);
            let fd = open(c"notes.txt".as_ptr().cast::<u8>(), O_CREAT | 2);
            assert!(is_vfile_fd(fd));
            let payload = b"persisted payload";
            assert_eq!(
                write(fd, payload.as_ptr(), payload.len()),
                payload.len() as isize
            );
            assert_eq!(fsync(fd), 0);
            assert_eq!(close(fd), 0);
            let sync_after = EXFAT_DISK_SYNC_COUNT.load(core::sync::atomic::Ordering::SeqCst);
            assert!(
                sync_after > sync_before,
                "fsync/close on /tmp/hros_test_dir/notes.txt must sync to ExFAT disk"
            );

            // Simulate system reboot by clearing volatile PERSISTENT_VFS nodes
            for node in crate::static_mut(&raw mut PERSISTENT_VFS).iter_mut() {
                if !node.is_dir && !node.data.is_null() {
                    crate::memory::free(node.data);
                }
                if !node.is_dir {
                    node.active = false;
                    node.data = core::ptr::null_mut();
                    node.len = 0;
                    node.path.clear();
                }
            }

            let fd_reopen = open(c"/tmp/hros_test_dir/notes.txt".as_ptr().cast::<u8>(), 0);
            assert!(is_vfile_fd(fd_reopen));
            let mut read_buf = [0u8; 32];
            let n = read(fd_reopen, read_buf.as_mut_ptr(), read_buf.len());
            assert_eq!(n, payload.len() as isize);
            assert_eq!(&read_buf[..payload.len()], payload);
            assert_eq!(close(fd_reopen), 0);

            let dirp = opendir(c"/tmp/hros_test_dir".as_ptr().cast::<u8>());
            assert!(!dirp.is_null());
            let ent_ptr = readdir64(dirp) as *const LinuxDirent64;
            assert!(!ent_ptr.is_null());
            let ent = &*ent_ptr;
            assert_eq!(ent.d_type, DT_REG);
            let name_len = crate::string::strlen(ent.d_name.as_ptr());
            assert_eq!(&ent.d_name[..name_len], b"notes.txt");
            assert!(readdir64(dirp).is_null());
            assert_eq!(closedir(dirp), 0);

            assert_eq!(
                rename(
                    c"/tmp/hros_test_dir/notes.txt".as_ptr().cast::<u8>(),
                    c"/tmp/hros_test_dir/renamed.txt".as_ptr().cast::<u8>()
                ),
                0
            );
            let mut st_buf = [0u8; 144];
            assert_eq!(
                stat(
                    c"/tmp/hros_test_dir/renamed.txt".as_ptr().cast::<u8>(),
                    st_buf.as_mut_ptr()
                ),
                0
            );
            let st_size = core::ptr::read_unaligned(st_buf.as_ptr().add(48) as *const i64);
            assert_eq!(st_size, 17);

            assert_eq!(
                unlink(c"/tmp/hros_test_dir/renamed.txt".as_ptr().cast::<u8>()),
                0
            );
            assert_eq!(
                unlink(c"/tmp/hros_test_dir/renamed.txt".as_ptr().cast::<u8>()),
                -1
            );
            assert_eq!(*crate::__errno_location(), ENOENT);

            assert_eq!(chdir(c"/".as_ptr().cast::<u8>()), 0);
            assert_eq!(rmdir(c"/tmp/hros_test_dir".as_ptr().cast::<u8>()), 0);
            assert_eq!(rmdir(c"/tmp/hros_test_dir".as_ptr().cast::<u8>()), -1);
            assert_eq!(*crate::__errno_location(), ENOENT);

            // Verify hierarchical path-preserving ExFAT persistence across subdirectories
            // (/tmp/data.txt vs /home/data.txt must NOT collide on basename "data.txt")
            let tmp_payload = b"tmp_dir_payload";
            let fd_tmp = open(c"/tmp/data.txt".as_ptr().cast::<u8>(), O_CREAT | 2);
            assert!(is_vfile_fd(fd_tmp));
            assert_eq!(
                write(fd_tmp, tmp_payload.as_ptr(), tmp_payload.len()),
                tmp_payload.len() as isize
            );
            assert_eq!(fsync(fd_tmp), 0);
            assert_eq!(close(fd_tmp), 0);

            let home_payload = b"home_dir_payload";
            let fd_home = open(c"/home/data.txt".as_ptr().cast::<u8>(), O_CREAT | 2);
            assert!(is_vfile_fd(fd_home));
            assert_eq!(
                write(fd_home, home_payload.as_ptr(), home_payload.len()),
                home_payload.len() as isize
            );
            assert_eq!(fsync(fd_home), 0);
            assert_eq!(close(fd_home), 0);

            // Simulate system reboot by clearing volatile PERSISTENT_VFS nodes
            for node in crate::static_mut(&raw mut PERSISTENT_VFS).iter_mut() {
                if !node.is_dir && !node.data.is_null() {
                    crate::memory::free(node.data);
                }
                if !node.is_dir {
                    node.active = false;
                    node.data = core::ptr::null_mut();
                    node.len = 0;
                    node.path.clear();
                }
            }

            let fd_tmp_re = open(c"/tmp/data.txt".as_ptr().cast::<u8>(), 0);
            assert!(is_vfile_fd(fd_tmp_re));
            let mut buf_tmp = [0u8; 32];
            let n_tmp = read(fd_tmp_re, buf_tmp.as_mut_ptr(), buf_tmp.len());
            assert_eq!(n_tmp, tmp_payload.len() as isize);
            assert_eq!(&buf_tmp[..tmp_payload.len()], tmp_payload);
            assert_eq!(close(fd_tmp_re), 0);

            let fd_home_re = open(c"/home/data.txt".as_ptr().cast::<u8>(), 0);
            assert!(is_vfile_fd(fd_home_re));
            let mut buf_home = [0u8; 32];
            let n_home = read(fd_home_re, buf_home.as_mut_ptr(), buf_home.len());
            assert_eq!(n_home, home_payload.len() as isize);
            assert_eq!(&buf_home[..home_payload.len()], home_payload);
            assert_eq!(close(fd_home_re), 0);

            assert_eq!(unlink(c"/tmp/data.txt".as_ptr().cast::<u8>()), 0);
            assert_eq!(unlink(c"/home/data.txt".as_ptr().cast::<u8>()), 0);
        }
    }
}
