//! File I/O stubs.
//!
//! - write(1/2, ...) → serial output
//! - read → return 0 (EOF)
//! - Everything else → ENOSYS or ENOENT

use crate::errno_impl::*;

// Fake file descriptor for stdin/stdout/stderr
pub(crate) const FD_STDIN: i32 = 0;
pub(crate) const FD_STDOUT: i32 = 1;
pub(crate) const FD_STDERR: i32 = 2;

// ==========================================================================
// Core I/O: read, write, open, close
// ==========================================================================

#[inline]
pub(crate) fn is_noisy_trace_line(slice: &[u8]) -> bool {
    slice.starts_with(b"[WR-TCB]")
        || slice.starts_with(b"[WR-SB]")
        || slice.starts_with(b"[WR-RB]")
        || slice.starts_with(b"[WR-FB]")
        || slice.starts_with(b"[TRACE-HMFS]")
        || slice.starts_with(b"[SCRIPT THREAD]")
        || slice.starts_with(b"[SERVO-REFLOW]")
        || slice.starts_with(b"[getSelfHostedScriptIndexRange]")
        || slice.starts_with(b"[NewFunctionFromSpec]")
        || slice.starts_with(b"[InitSelfHosting]")
        || slice.starts_with(b"[mlock #")
}

#[inline]
pub(crate) fn should_emit_serial_slice(slice: &[u8]) -> bool {
    if is_noisy_trace_line(slice) {
        return false;
    }
    slice.starts_with(b"[")
        || slice.starts_with(b"thread '")
        || slice.starts_with(b"panicked")
        || slice.starts_with(b"fatal")
        || slice.starts_with(b"Assertion")
        || slice.starts_with(b"Rust")
        || slice.starts_with(b"PANIC")
}

const UIO_MAXIOV: i32 = 1024;
const MAX_OPEN_PATH_SCAN: usize = 4096;
pub(crate) const URANDOM_FD: i32 = 999;

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn write(fd: i32, buf: *const u8, count: usize) -> isize {
    if fd < 0 {
        return set_errno_ret(EBADF) as isize;
    }
    let fd = {
        let _vlock = VfilesLockGuard::acquire();
        resolve_fd(fd)
    };
    if fd >= 10000 || (100..=115).contains(&fd) {
        return crate::net::send(fd, buf, count, 0);
    }
    if is_vfile_fd(fd) {
        let _vlock = VfilesLockGuard::acquire();
        let idx = vfile_idx(fd);
        if !VFILES[idx].active {
            return set_errno_ret(EBADF) as isize;
        }
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_read(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        let write_off = if VFILES[idx].append {
            VFILES[idx].len
        } else {
            VFILES[idx].cursor
        };
        let Some(end_pos) = write_off.checked_add(count) else {
            return set_errno_ret(EINVAL) as isize;
        };
        if end_pos > MAX_VFILE_BYTES {
            return set_errno_ret(crate::errno_impl::EFBIG) as isize;
        }
        if !vfile_ensure_capacity(&mut VFILES[idx], end_pos) {
            return set_errno_ret(ENOMEM) as isize;
        }
        if write_off > VFILES[idx].len {
            core::ptr::write_bytes(
                VFILES[idx].data.add(VFILES[idx].len),
                0,
                write_off - VFILES[idx].len,
            );
        }
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(buf, VFILES[idx].data.add(write_off), count);
        }
        VFILES[idx].cursor = end_pos;
        if end_pos > VFILES[idx].len {
            VFILES[idx].len = end_pos;
        }
        VFILES[idx].dirty = true;
        return count as isize;
    }
    if (116..=199).contains(&fd) {
        if !waker_is_active(fd) {
            return set_errno_ret(EBADF) as isize;
        }
        if count > 0 && !crate::process::access_ok_read(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        return waker_write(fd, buf, count);
    }
    if fd == URANDOM_FD {
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_read(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        let mut entropy_buf = [0u8; 256];
        let take = count.min(entropy_buf.len());
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(buf, entropy_buf.as_mut_ptr(), take);
        }
        mix_csprng_entropy(&entropy_buf[..take]);
        return count as isize;
    }
    match fd {
        FD_STDERR | FD_STDOUT => {
            if count == 0 {
                return 0;
            }
            if !crate::process::access_ok_read(buf as u64, count as u64) {
                return set_errno_ret(EFAULT) as isize;
            }
            let mut head = [0u8; 64];
            let head_len = count.min(head.len());
            {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::copy_nonoverlapping(buf, head.as_mut_ptr(), head_len);
            }
            if !should_emit_serial_slice(&head[..head_len]) {
                return count as isize;
            }
            let mut chunk_buf = [0u8; 256];
            let mut off = 0usize;
            while off < count {
                let n = (count - off).min(chunk_buf.len());
                {
                    let _smap = crate::process::SmapUserAccessGuard::enter();
                    core::ptr::copy_nonoverlapping(buf.add(off), chunk_buf.as_mut_ptr(), n);
                }
                for &b in &chunk_buf[..n] {
                    crate::serial_putchar(b);
                }
                off += n;
            }
            count as isize
        }
        _ => set_errno_ret(EBADF) as isize,
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn writev(fd: i32, iov: *const Iovec, iovcnt: i32) -> isize {
    if fd < 0 {
        return set_errno_ret(EBADF) as isize;
    }
    if !(0..=UIO_MAXIOV).contains(&iovcnt) {
        return set_errno_ret(EINVAL) as isize;
    }
    if iovcnt == 0 {
        return write(fd, core::ptr::null(), 0);
    }
    let arr_bytes = (iovcnt as u64) * (core::mem::size_of::<Iovec>() as u64);
    if !crate::process::access_ok_read(iov as u64, arr_bytes) {
        return set_errno_ret(EFAULT) as isize;
    }
    let mut total_req = 0usize;
    for i in 0..iovcnt as usize {
        let v = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(iov.add(i))
        };
        if v.iov_len > 0 {
            if !crate::process::access_ok_read(v.iov_base as u64, v.iov_len as u64) {
                return set_errno_ret(EFAULT) as isize;
            }
            let Some(next) = total_req.checked_add(v.iov_len) else {
                return set_errno_ret(EINVAL) as isize;
            };
            if next > isize::MAX as usize {
                return set_errno_ret(EINVAL) as isize;
            }
            total_req = next;
        }
    }
    if total_req == 0 {
        return write(fd, core::ptr::null(), 0);
    }
    let mut total: isize = 0;
    for i in 0..iovcnt as usize {
        let v = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(iov.add(i))
        };
        if v.iov_len == 0 {
            continue;
        }
        let n = write(fd, v.iov_base, v.iov_len);
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        total += n;
    }
    total
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct Iovec {
    pub iov_base: *const u8,
    pub iov_len: usize,
}

#[cfg(not(all(not(test), feature = "servo_user")))]
extern "C" {
    fn vfs_mount_exfat() -> i64;
    fn exfat_find_file(name_ptr: *const u8) -> i64;
    fn exfat_get_found_size() -> i64;
    fn exfat_read_file(name_ptr: *const u8, buf_addr: usize, max_len: usize) -> usize;
}

/// Maximum virtual-file allocation size (bounded only by available RAM, preventing integer wrap).
pub const MAX_VFILE_BYTES: usize = usize::MAX / 2;
pub(crate) const O_CREAT: i32 = 0x0040;
pub(crate) const O_EXCL: i32 = 0x0080;
pub(crate) const O_TRUNC: i32 = 0x0200;
pub(crate) const O_APPEND: i32 = 0x0400;

#[derive(Copy, Clone)]
pub(crate) struct VFile {
    pub(crate) active: bool,
    pub(crate) owned: bool,
    pub(crate) dirty: bool,
    pub(crate) append: bool,
    pub(crate) data: *mut u8,
    pub(crate) len: usize,
    pub(crate) capacity: usize,
    pub(crate) cursor: usize,
    pub(crate) path_ptr: *mut u8,
    pub(crate) path_len: usize,
}

impl VFile {
    #[inline]
    pub(crate) unsafe fn path_slice(&self) -> &[u8] {
        if self.path_ptr.is_null() || self.path_len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(self.path_ptr, self.path_len)
        }
    }
}

pub(crate) const EMPTY_VFILE: VFile = VFile {
    active: false,
    owned: false,
    dirty: false,
    append: false,
    data: core::ptr::null_mut(),
    len: 0,
    capacity: 0,
    cursor: 0,
    path_ptr: core::ptr::null_mut(),
    path_len: 0,
};
pub(crate) const MAX_VFILES: usize = 512;
pub(crate) const VFILE_MASK_WORDS: usize = MAX_VFILES / 64;
pub(crate) const VFILE_FD_BASE: i32 = 3000;
const _: () = {
    assert!(VFILE_FD_BASE >= 2016 && VFILE_FD_BASE + (MAX_VFILES as i32) <= 10000);
};
const DUP_FD_ALLOC_LIMIT: i32 = 998;
pub(crate) static mut VFILES: [VFile; MAX_VFILES] = [EMPTY_VFILE; MAX_VFILES];
pub(crate) static mut VFILE_ACTIVE_MASK: [u64; VFILE_MASK_WORDS] = [0; VFILE_MASK_WORDS];
pub(crate) static mut VFILE_REFCOUNT: [u32; MAX_VFILES] = [0; MAX_VFILES];
pub(crate) const MAX_DUP_FDS: usize = 1024;
pub(crate) static mut FD_DUP_MAP: [i32; MAX_DUP_FDS] = [-1; MAX_DUP_FDS];
pub(crate) static mut NEXT_DUP_FD: i32 = 200;
#[cfg(not(all(not(test), feature = "servo_user")))]
pub(crate) static mut EXFAT_MOUNTED: bool = false;

#[cfg(not(all(not(test), feature = "servo_user")))]
#[inline]
pub(crate) unsafe fn ensure_exfat_mounted() {
    if !EXFAT_MOUNTED {
        vfs_mount_exfat();
        EXFAT_MOUNTED = true;
    }
}

#[inline]
pub(crate) unsafe fn resolve_fd(fd: i32) -> i32 {
    if fd >= 0 && (fd as usize) < MAX_DUP_FDS {
        let mapped = FD_DUP_MAP[fd as usize];
        if mapped >= 0 {
            return mapped;
        }
    }
    fd
}

#[inline]
pub(crate) fn is_vfile_fd(fd: i32) -> bool {
    fd >= VFILE_FD_BASE && (fd - VFILE_FD_BASE) < MAX_VFILES as i32
}

#[inline]
pub(crate) fn vfile_idx(fd: i32) -> usize {
    (fd - VFILE_FD_BASE) as usize
}

#[inline]
pub(crate) unsafe fn set_vfile_slot_active(idx: usize, active: bool) {
    if idx >= MAX_VFILES {
        return;
    }
    let word = idx / 64;
    let bit = 1u64 << (idx % 64);
    if active {
        VFILE_ACTIVE_MASK[word] |= bit;
        VFILE_REFCOUNT[idx] = 1;
    } else {
        VFILE_ACTIVE_MASK[word] &= !bit;
        VFILE_REFCOUNT[idx] = 0;
    }
    VFILES[idx].active = active;
}

pub(crate) unsafe fn find_free_vfile_slot() -> Option<usize> {
    for (w, mask_word) in crate::static_mut(&raw mut VFILE_ACTIVE_MASK)
        .iter_mut()
        .enumerate()
    {
        let mut inv = !*mask_word;
        while inv != 0 {
            let bit_idx = inv.trailing_zeros() as usize;
            let idx = w * 64 + bit_idx;
            if !VFILES[idx].active {
                return Some(idx);
            }
            *mask_word |= 1u64 << bit_idx;
            inv &= !(1u64 << bit_idx);
        }
    }
    for i in 0..MAX_VFILES {
        if !VFILES[i].active {
            VFILE_ACTIVE_MASK[i / 64] &= !(1u64 << (i % 64));
            return Some(i);
        }
    }
    None
}

pub(crate) unsafe fn vfile_ensure_capacity(vf: &mut VFile, needed: usize) -> bool {
    if needed > MAX_VFILE_BYTES {
        return false;
    }
    if vf.owned && needed <= vf.capacity {
        return true;
    }
    let new_cap = needed
        .max(vf.capacity.saturating_mul(2))
        .clamp(4096, MAX_VFILE_BYTES);
    let new_data = if !vf.owned || vf.data.is_null() {
        let buf = crate::memory::malloc(new_cap);
        if !buf.is_null() && vf.len > 0 && !vf.data.is_null() {
            core::ptr::copy_nonoverlapping(vf.data, buf, vf.len.min(new_cap));
        }
        buf
    } else {
        crate::memory::realloc(vf.data, new_cap)
    };
    if new_data.is_null() {
        return false;
    }
    vf.data = new_data;
    vf.capacity = new_cap;
    vf.owned = true;
    true
}

#[inline]
unsafe fn cstr_has_prefix(ptr: *const u8, prefix: &[u8]) -> bool {
    for (idx, &expected) in prefix.iter().enumerate() {
        let b = *ptr.add(idx);
        if b == 0 || b != expected {
            return false;
        }
    }
    true
}

pub(crate) unsafe fn exfat_relative_path(pathname: *const u8) -> *const u8 {
    if pathname.is_null() {
        return pathname;
    }
    const MNT_EXFAT_PREFIX: &[u8] = b"/mnt/exfat/";
    const DISK_PREFIX: &[u8] = b"/disk/";
    let mut curr = pathname;
    if cstr_has_prefix(curr, MNT_EXFAT_PREFIX) {
        curr = curr.add(MNT_EXFAT_PREFIX.len());
    } else if cstr_has_prefix(curr, DISK_PREFIX) {
        curr = curr.add(DISK_PREFIX.len());
    }
    while *curr == b'/' {
        curr = curr.add(1);
    }
    curr
}

#[inline]
pub(crate) unsafe fn get_exfat_relpath(pathname: *const u8) -> *const u8 {
    exfat_relative_path(pathname)
}

unsafe fn dup_vfile_path(path: &[u8]) -> (*mut u8, usize) {
    if path.is_empty() {
        return (core::ptr::null_mut(), 0);
    }
    let ptr = crate::memory::malloc(path.len());
    if ptr.is_null() {
        return (core::ptr::null_mut(), 0);
    }
    core::ptr::copy_nonoverlapping(path.as_ptr(), ptr, path.len());
    (ptr, path.len())
}

unsafe fn alloc_static_vfile(data: &'static [u8], norm_path: &[u8]) -> Option<i32> {
    let i = find_free_vfile_slot()?;
    let (path_ptr, path_len) = dup_vfile_path(norm_path);
    VFILES[i] = VFile {
        active: true,
        owned: false,
        dirty: false,
        append: false,
        data: data.as_ptr() as *mut u8,
        len: data.len(),
        capacity: data.len(),
        cursor: 0,
        path_ptr,
        path_len,
    };
    set_vfile_slot_active(i, true);
    Some(VFILE_FD_BASE + i as i32)
}

unsafe fn alloc_owned_vfile(
    initial: Option<(*const u8, usize)>,
    cap: usize,
    norm_path: &[u8],
) -> Option<i32> {
    let i = find_free_vfile_slot()?;
    let buf = crate::memory::malloc(cap);
    if buf.is_null() {
        return None;
    }
    let (path_ptr, path_len) = dup_vfile_path(norm_path);
    if !norm_path.is_empty() && path_ptr.is_null() {
        crate::memory::free(buf);
        return None;
    }
    let len = if let Some((src, slen)) = initial {
        if slen > 0 && !src.is_null() {
            core::ptr::copy_nonoverlapping(src, buf, slen);
        }
        slen
    } else {
        0
    };
    VFILES[i] = VFile {
        active: true,
        owned: true,
        dirty: false,
        append: false,
        data: buf,
        len,
        capacity: cap,
        cursor: 0,
        path_ptr,
        path_len,
    };
    set_vfile_slot_active(i, true);
    Some(VFILE_FD_BASE + i as i32)
}

unsafe fn try_open_virtual_proc_sys_dev(path: &[u8], norm_path: &[u8]) -> i32 {
    if let Some(data) = lookup_virtual_proc_sys_dev(path) {
        if let Some(fd) = alloc_static_vfile(data, norm_path) {
            return fd;
        }
        return set_errno_ret(EMFILE);
    }
    set_errno_ret(ENOENT)
}

unsafe fn open_kpath_inner(path: &[u8], cstr_ptr: *const u8, allow_create: bool) -> i32 {
    if check_if_random(cstr_ptr) {
        return URANDOM_FD;
    }
    if path.is_empty() {
        return set_errno_ret(ENOENT);
    }
    let _vlock = VfilesLockGuard::acquire();
    let Some(norm_vec) = normalize_vfs_path_vec(cstr_ptr) else {
        return set_errno_ret(ENAMETOOLONG);
    };
    let norm_path = norm_vec.as_slice();

    if path.starts_with(b"/proc/") || path.starts_with(b"/sys/") || path.starts_with(b"/dev/") {
        return try_open_virtual_proc_sys_dev(path, norm_path);
    }
    if let Some(vidx) = vfs_lookup_node(norm_path) {
        if PERSISTENT_VFS[vidx].is_dir {
            return set_errno_ret(EISDIR);
        }
        let plen = PERSISTENT_VFS[vidx].len;
        return alloc_owned_vfile(
            Some((PERSISTENT_VFS[vidx].data, plen)),
            plen.max(4096),
            norm_path,
        )
        .unwrap_or_else(|| set_errno_ret(EMFILE));
    }

    if let Some(data) = lookup_embedded_font(path) {
        return alloc_static_vfile(data, norm_path).unwrap_or_else(|| set_errno_ret(EMFILE));
    }

    #[cfg(all(not(test), feature = "servo_user"))]
    if let Some(bytes) = el0_exfat_bridge::el0_read_cstr(cstr_ptr, usize::MAX) {
        let found_size = bytes.len();
        return alloc_owned_vfile(
            if found_size > 0 {
                Some((bytes.as_ptr(), found_size))
            } else {
                None
            },
            found_size.max(64),
            norm_path,
        )
        .unwrap_or_else(|| set_errno_ret(EMFILE));
    }
    #[cfg(not(all(not(test), feature = "servo_user")))]
    {
        ensure_exfat_mounted();
        let relpath = get_exfat_relpath(cstr_ptr);
        if exfat_find_file(relpath) == 0 {
            let found_size = exfat_get_found_size().max(0) as usize;
            if let Some(fd) = alloc_owned_vfile(None, found_size.max(64), norm_path) {
                if found_size > 0 {
                    exfat_read_file(relpath, VFILES[vfile_idx(fd)].data as usize, found_size);
                    VFILES[vfile_idx(fd)].len = found_size;
                }
                return fd;
            }
            return set_errno_ret(EMFILE);
        }
    }

    if allow_create {
        return alloc_owned_vfile(None, 65536, norm_path).unwrap_or_else(|| set_errno_ret(EMFILE));
    }
    set_errno_ret(ENOENT)
}

unsafe fn open_path_inner(pathname: *const u8, allow_create: bool) -> i32 {
    if pathname.is_null() {
        return set_errno_ret(ENOENT);
    }
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    let len = match crate::process::copy_user_cstr(pathname, &mut kpath, MAX_OPEN_PATH_SCAN) {
        Ok(n) => n,
        Err(e) => return set_errno_ret(e),
    };
    open_kpath_inner(&kpath[..len], kpath.as_ptr(), allow_create)
}

/// Opens an existing virtual/font/VFS/ExFAT path read-only, returning `-1` (`ENOENT`) if missing.
///
/// # Safety
/// Any non-null pointer argument must reference a valid, NUL-terminated C string.
pub unsafe fn sys_open_helper(pathname: *const u8) -> i32 {
    open_path_inner(pathname, false)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn read(fd: i32, buf: *mut u8, count: usize) -> isize {
    if fd < 0 {
        return set_errno_ret(EBADF) as isize;
    }
    let fd = {
        let _vlock = VfilesLockGuard::acquire();
        resolve_fd(fd)
    };
    if fd >= 10000 || (100..=115).contains(&fd) {
        return crate::net::recv(fd, buf, count, 0);
    }
    if is_vfile_fd(fd) {
        let _vlock = VfilesLockGuard::acquire();
        let idx = vfile_idx(fd);
        if !VFILES[idx].active {
            return set_errno_ret(EBADF) as isize;
        }
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_write(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        let rem = VFILES[idx].len.saturating_sub(VFILES[idx].cursor);
        let to_copy = count.min(rem);
        if to_copy > 0 {
            {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::copy_nonoverlapping(
                    VFILES[idx].data.add(VFILES[idx].cursor),
                    buf,
                    to_copy,
                );
            }
            VFILES[idx].cursor += to_copy;
        }
        return to_copy as isize;
    }
    if (116..=199).contains(&fd) {
        if !waker_is_active(fd) {
            return set_errno_ret(EBADF) as isize;
        }
        if count > 0 && !crate::process::access_ok_write(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        return waker_read(fd, buf, count);
    }
    if fd == URANDOM_FD {
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_write(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        fill_prng_bytes(buf, count);
        return count as isize;
    }
    if fd == FD_STDIN {
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_write(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        return 0;
    }
    set_errno_ret(EBADF) as isize
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn readv(fd: i32, iov: *const Iovec, iovcnt: i32) -> isize {
    if fd < 0 {
        return set_errno_ret(EBADF) as isize;
    }
    if !(0..=UIO_MAXIOV).contains(&iovcnt) {
        return set_errno_ret(EINVAL) as isize;
    }
    if iovcnt == 0 {
        return read(fd, core::ptr::null_mut(), 0);
    }
    let arr_bytes = (iovcnt as u64) * (core::mem::size_of::<Iovec>() as u64);
    if !crate::process::access_ok_read(iov as u64, arr_bytes) {
        return set_errno_ret(EFAULT) as isize;
    }
    let mut total_req = 0usize;
    for i in 0..iovcnt as usize {
        let v = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(iov.add(i))
        };
        if v.iov_len > 0 {
            if !crate::process::access_ok_write(v.iov_base as u64, v.iov_len as u64) {
                return set_errno_ret(EFAULT) as isize;
            }
            let Some(next) = total_req.checked_add(v.iov_len) else {
                return set_errno_ret(EINVAL) as isize;
            };
            if next > isize::MAX as usize {
                return set_errno_ret(EINVAL) as isize;
            }
            total_req = next;
        }
    }
    if total_req == 0 {
        return read(fd, core::ptr::null_mut(), 0);
    }
    let mut total: isize = 0;
    for i in 0..iovcnt as usize {
        let v = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(iov.add(i))
        };
        if v.iov_len == 0 {
            continue;
        }
        let n = read(fd, v.iov_base as *mut u8, v.iov_len);
        if n < 0 {
            return if total > 0 { total } else { n };
        }
        total += n;
        if (n as usize) < v.iov_len {
            break;
        }
    }
    total
}

unsafe fn apply_open_flags_to_vfile(fd: i32, flags: i32) -> i32 {
    if !is_vfile_fd(fd) {
        return fd;
    }
    let idx = vfile_idx(fd);
    if VFILES[idx].active && VFILES[idx].owned {
        if (flags & O_TRUNC) != 0 {
            VFILES[idx].len = 0;
            VFILES[idx].cursor = 0;
            VFILES[idx].dirty = true;
        }
        if (flags & O_APPEND) != 0 {
            VFILES[idx].append = true;
            VFILES[idx].cursor = VFILES[idx].len;
        }
    }
    fd
}

pub(crate) unsafe fn open_with_flags(pathname: *const u8, flags: i32) -> i32 {
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    let len = match crate::process::copy_user_cstr(pathname, &mut kpath, MAX_OPEN_PATH_SCAN) {
        Ok(n) => n,
        Err(e) => return set_errno_ret(e),
    };
    let cstr_ptr = kpath.as_ptr();
    let _vlock = VfilesLockGuard::acquire();
    let allow_create = (flags & O_CREAT) != 0;
    if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
        if let Some(norm) = normalize_vfs_path_vec(cstr_ptr) {
            if vfs_lookup_node(&norm).is_some() || is_valid_vfs_dir(&norm) {
                return set_errno_ret(crate::errno_impl::EEXIST);
            }
        }
        #[cfg(all(not(test), feature = "servo_user"))]
        if el0_exfat_bridge::el0_stat_cstr(cstr_ptr).is_some() {
            return set_errno_ret(crate::errno_impl::EEXIST);
        }
        #[cfg(not(all(not(test), feature = "servo_user")))]
        {
            ensure_exfat_mounted();
            if exfat_find_file(get_exfat_relpath(cstr_ptr)) == 0 {
                return set_errno_ret(crate::errno_impl::EEXIST);
            }
        }
    }
    apply_open_flags_to_vfile(
        open_kpath_inner(&kpath[..len], cstr_ptr, allow_create),
        flags,
    )
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn open(pathname: *const u8, flags: i32, _args: ...) -> i32 {
    open_with_flags(pathname, flags)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn open64(pathname: *const u8, flags: i32, _args: ...) -> i32 {
    open_with_flags(pathname, flags)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn close(fd: i32) -> i32 {
    if fd < 0 {
        return set_errno_ret(EBADF);
    }
    let caller_pid = crate::process::current_process_pid();
    crate::process::prune_syscall_epoll_entries_for_fd(caller_pid, fd);
    let _vlock = VfilesLockGuard::acquire();
    let (was_dup, base_fd) = if (fd as usize) < MAX_DUP_FDS && FD_DUP_MAP[fd as usize] >= 0 {
        let target = FD_DUP_MAP[fd as usize];
        FD_DUP_MAP[fd as usize] = -1;
        (true, target)
    } else {
        (false, fd)
    };
    if (100..=115).contains(&base_fd) {
        if !crate::net::is_open_socket_fd(base_fd) {
            return if was_dup { 0 } else { set_errno_ret(EBADF) };
        }
        crate::net::close_kernel_socket(base_fd);
        return 0;
    }
    if base_fd >= 20000 {
        if !crate::net::is_open_socket_fd(base_fd) {
            return if was_dup { 0 } else { set_errno_ret(EBADF) };
        }
        return crate::net::vnet_close(base_fd);
    }
    if (10000..11024).contains(&base_fd) {
        if !crate::net::is_open_socket_fd(base_fd) {
            return if was_dup { 0 } else { set_errno_ret(EBADF) };
        }
        crate::net::unix_close_socket(base_fd);
        return 0;
    }
    if (116..=199).contains(&base_fd) {
        if !waker_is_active(base_fd) {
            return if was_dup { 0 } else { set_errno_ret(EBADF) };
        }
        waker_close(base_fd);
        return 0;
    }
    if epoll_is_active(base_fd) && epoll_close(base_fd) {
        return 0;
    }
    if is_vfile_fd(base_fd) {
        let idx = vfile_idx(base_fd);
        if !VFILES[idx].active {
            return if was_dup { 0 } else { set_errno_ret(EBADF) };
        }
        if VFILE_REFCOUNT[idx] > 1 {
            VFILE_REFCOUNT[idx] -= 1;
            return 0;
        }
        let flush_res = if VFILES[idx].dirty && VFILES[idx].path_len > 0 {
            vfile_flush_to_storage(idx)
        } else {
            Ok(())
        };
        if VFILES[idx].owned && !VFILES[idx].data.is_null() {
            crate::memory::free(VFILES[idx].data);
        }
        if !VFILES[idx].path_ptr.is_null() {
            crate::memory::free(VFILES[idx].path_ptr);
        }
        VFILES[idx] = EMPTY_VFILE;
        set_vfile_slot_active(idx, false);
        return match flush_res {
            Ok(()) => 0,
            Err(err) => set_errno_ret(err),
        };
    }
    if base_fd == URANDOM_FD || (0..=2).contains(&base_fd) || was_dup {
        return 0;
    }
    set_errno_ret(EBADF)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dup(oldfd: i32) -> i32 {
    if oldfd < 0 {
        return set_errno_ret(EBADF);
    }
    let _vlock = VfilesLockGuard::acquire();
    let base_fd = resolve_fd(oldfd);
    if !is_open_file_or_pipe_fd(base_fd) && !crate::net::is_open_socket_fd(base_fd) {
        return set_errno_ret(EBADF);
    }
    for _ in 200..DUP_FD_ALLOC_LIMIT {
        let cand = NEXT_DUP_FD;
        NEXT_DUP_FD += 1;
        if NEXT_DUP_FD >= DUP_FD_ALLOC_LIMIT || NEXT_DUP_FD < 200 {
            NEXT_DUP_FD = 200;
        }
        if FD_DUP_MAP[cand as usize] < 0 {
            return dup2(oldfd, cand);
        }
    }
    set_errno_ret(EMFILE)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dup2(oldfd: i32, newfd: i32) -> i32 {
    if oldfd < 0 || newfd < 0 || (newfd as usize) >= MAX_DUP_FDS {
        return set_errno_ret(EBADF);
    }
    let _vlock = VfilesLockGuard::acquire();
    let base_fd = resolve_fd(oldfd);
    if !is_open_file_or_pipe_fd(base_fd) && !crate::net::is_open_socket_fd(base_fd) {
        return set_errno_ret(EBADF);
    }
    if oldfd == newfd {
        return newfd;
    }
    if FD_DUP_MAP[newfd as usize] >= 0 && close(newfd) != 0 && crate::is_serial_verbose() {
        crate::serial_log(b"[FD] dup2 close of existing target fd failed");
    }
    if (116..=199).contains(&base_fd) {
        waker_dup_ref(base_fd);
    } else if is_vfile_fd(base_fd) {
        let idx = vfile_idx(base_fd);
        VFILE_REFCOUNT[idx] = VFILE_REFCOUNT[idx].max(1) + 1;
    }
    FD_DUP_MAP[newfd as usize] = base_fd;
    newfd
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pipe(pipefd: *mut i32) -> i32 {
    pipe2(pipefd, 0)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pipe2(pipefd: *mut i32, _flags: i32) -> i32 {
    if !crate::process::access_ok_write(pipefd as u64, 8) {
        return set_errno_ret(EFAULT);
    }
    let rfd = next_dummy_fd();
    if rfd < 0 {
        return -1;
    }
    let wfd = next_dummy_fd();
    if wfd < 0 {
        release_dummy_fd(rfd);
        return -1;
    }
    waker_bind_pipe(rfd, wfd);
    {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        *pipefd = rfd;
        *pipefd.add(1) = wfd;
    }
    0
}

// ==========================================================================
// File control & status
// ==========================================================================

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fcntl(_fd: i32, _cmd: i32, _args: ...) -> i32 {
    0
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn ioctl(_fd: i32, _request: u64, _args: ...) -> i32 {
    0
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn isatty(fd: i32) -> i32 {
    match fd {
        FD_STDOUT | FD_STDERR | FD_STDIN => 1,
        _ => {
            *crate::__errno_location() = ENOTTY;
            0
        }
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn lseek(fd: i32, offset: i64, whence: i32) -> i64 {
    if fd < 0 {
        return set_errno_ret(EBADF) as i64;
    }
    let _vlock = VfilesLockGuard::acquire();
    let fd = resolve_fd(fd);
    if is_vfile_fd(fd) {
        let idx = vfile_idx(fd);
        if !VFILES[idx].active {
            return set_errno_ret(EBADF) as i64;
        }
        let new_pos = match whence {
            0 => Some(offset),
            1 => (VFILES[idx].cursor as i64).checked_add(offset),
            2 => (VFILES[idx].len as i64).checked_add(offset),
            _ => None,
        };
        let Some(new_pos) = new_pos else {
            return set_errno_ret(EINVAL) as i64;
        };
        if new_pos < 0 {
            return set_errno_ret(EINVAL) as i64;
        }
        let pos_usize = new_pos as usize;
        if pos_usize > MAX_VFILE_BYTES {
            return set_errno_ret(crate::errno_impl::EFBIG) as i64;
        }
        if pos_usize > VFILES[idx].capacity && !vfile_ensure_capacity(&mut VFILES[idx], pos_usize) {
            return set_errno_ret(ENOMEM) as i64;
        }
        VFILES[idx].cursor = pos_usize;
        return new_pos;
    }
    if (0..=2).contains(&fd)
        || fd == URANDOM_FD
        || waker_is_active(fd)
        || epoll_is_active(fd)
        || crate::net::is_open_socket_fd(fd)
    {
        return set_errno_ret(ESPIPE) as i64;
    }
    set_errno_ret(EBADF) as i64
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn lseek64(fd: i32, offset: i64, whence: i32) -> i64 {
    lseek(fd, offset, whence)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pread64(fd: i32, buf: *mut u8, count: usize, offset: i64) -> isize {
    if fd < 0 {
        return set_errno_ret(EBADF) as isize;
    }
    if offset < 0 {
        return set_errno_ret(EINVAL) as isize;
    }
    let _vlock = VfilesLockGuard::acquire();
    let fd = resolve_fd(fd);
    let off = offset as usize;
    if is_vfile_fd(fd) {
        let idx = vfile_idx(fd);
        if !VFILES[idx].active {
            return set_errno_ret(EBADF) as isize;
        }
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_write(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        if off >= VFILES[idx].len {
            return 0;
        }
        let to_read = count.min(VFILES[idx].len - off);
        if to_read > 0 {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(VFILES[idx].data.add(off), buf, to_read);
        }
        return to_read as isize;
    }
    if fd == URANDOM_FD {
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_write(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        fill_prng_bytes(buf, count);
        return count as isize;
    }
    if (0..=2).contains(&fd) || waker_is_active(fd) || crate::net::is_open_socket_fd(fd) {
        return set_errno_ret(ESPIPE) as isize;
    }
    set_errno_ret(EBADF) as isize
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pwrite64(fd: i32, buf: *const u8, count: usize, offset: i64) -> isize {
    if fd < 0 {
        return set_errno_ret(EBADF) as isize;
    }
    if offset < 0 {
        return set_errno_ret(EINVAL) as isize;
    }
    let _vlock = VfilesLockGuard::acquire();
    let fd = resolve_fd(fd);
    let off = offset as usize;
    if is_vfile_fd(fd) {
        let idx = vfile_idx(fd);
        if !VFILES[idx].active {
            return set_errno_ret(EBADF) as isize;
        }
        if count == 0 {
            return 0;
        }
        if !crate::process::access_ok_read(buf as u64, count as u64) {
            return set_errno_ret(EFAULT) as isize;
        }
        let Some(end_pos) = off.checked_add(count) else {
            return set_errno_ret(EINVAL) as isize;
        };
        if end_pos > MAX_VFILE_BYTES {
            return set_errno_ret(crate::errno_impl::EFBIG) as isize;
        }
        if !vfile_ensure_capacity(&mut VFILES[idx], end_pos) {
            return set_errno_ret(ENOMEM) as isize;
        }
        if off > VFILES[idx].len {
            core::ptr::write_bytes(
                VFILES[idx].data.add(VFILES[idx].len),
                0,
                off - VFILES[idx].len,
            );
        }
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(buf, VFILES[idx].data.add(off), count);
        }
        if end_pos > VFILES[idx].len {
            VFILES[idx].len = end_pos;
        }
        VFILES[idx].dirty = true;
        return count as isize;
    }
    if (116..=199).contains(&fd) {
        if !waker_is_active(fd) {
            return set_errno_ret(EBADF) as isize;
        }
        return set_errno_ret(ESPIPE) as isize;
    }
    if (0..=2).contains(&fd) || crate::net::is_open_socket_fd(fd) {
        return set_errno_ret(ESPIPE) as isize;
    }
    set_errno_ret(EBADF) as isize
}

mod dir_streams;
mod el0_exfat_bridge;
mod file_io_ext;
mod stat_and_rng;
mod stdio_streams;
mod vfs_tree;
mod waker_poll;
pub use dir_streams::*;
pub use file_io_ext::*;
pub use stat_and_rng::*;
pub use stdio_streams::*;
pub use vfs_tree::*;
pub use waker_poll::*;

#[cfg(test)]
mod file_io_tests;
