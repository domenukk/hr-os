//! `FILE*` buffered/unbuffered stream shims, fortified formatters, and POSIX
//! filesystem/locking entry points backed by the bare-metal VFile layer.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::*;

#[repr(C)]
struct FileHandle {
    fd: i32,
}

static mut ACTIVE_FILE_HANDLES: Vec<usize> = Vec::new();

/// Allocate a `FILE*` handle for the given fd (dynamically heap-backed, zero fixed slot cap).
pub(crate) unsafe fn alloc_file_slot(fd: i32) -> *mut u8 {
    let _vlock = VfilesLockGuard::acquire();
    let raw = Box::into_raw(Box::new(FileHandle { fd }));
    crate::static_mut(&raw mut ACTIVE_FILE_HANDLES).push(raw as usize);
    raw.cast::<u8>()
}

/// Get the fd from a `FILE*` pointer, or `-1` if invalid.
pub(crate) unsafe fn file_to_fd(stream: *mut u8) -> i32 {
    if stream.is_null() {
        return -1;
    }
    if stream == crate::stdout || stream == crate::stderr || stream == crate::stdin {
        return -1;
    }
    let _vlock = VfilesLockGuard::acquire();
    let addr = stream as usize;
    if crate::static_ref(&raw const ACTIVE_FILE_HANDLES).contains(&addr) {
        (*(stream as *const FileHandle)).fd
    } else {
        -1
    }
}

#[inline]
unsafe fn fopen_mode_to_oflags(mode: *const u8) -> i32 {
    if mode.is_null() || !crate::process::access_ok_cstr(mode, 16) {
        return 0;
    }
    let first = *mode;
    let mut has_plus = false;
    let mut has_excl = false;
    let mut i = 1usize;
    while i < 16 && *mode.add(i) != 0 {
        match *mode.add(i) {
            b'+' => has_plus = true,
            b'x' => has_excl = true,
            _ => {}
        }
        i += 1;
    }
    let excl = if has_excl { super::O_EXCL } else { 0 };
    match first {
        b'w' => (if has_plus { 2 } else { 1 }) | super::O_CREAT | super::O_TRUNC | excl,
        b'a' => (if has_plus { 2 } else { 1 }) | super::O_CREAT | super::O_APPEND | excl,
        _ => {
            if has_plus {
                2
            } else {
                0
            }
        }
    }
}

/// # Safety
/// `pathname`, when non-null, must point to a valid NUL-terminated C path string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fopen(pathname: *const u8, mode: *const u8) -> *mut u8 {
    if pathname.is_null() {
        *crate::__errno_location() = ENOENT;
        return core::ptr::null_mut();
    }

    let fd = super::open_with_flags(pathname, fopen_mode_to_oflags(mode));
    if fd < 0 {
        return core::ptr::null_mut();
    }
    let file = alloc_file_slot(fd);
    if file.is_null() {
        let close_rc = close(fd);
        debug_assert_eq!(close_rc, 0);
        *crate::__errno_location() = ENOMEM;
    }
    file
}

/// # Safety
/// `stream` must be null, `stdin`/`stdout`/`stderr`, or a `FILE*` returned by `fopen`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fclose(stream: *mut u8) -> i32 {
    let fd = file_to_fd(stream);
    if fd >= 0 {
        let close_rc = close(fd);
        debug_assert_eq!(close_rc, 0);
        let _vlock = VfilesLockGuard::acquire();
        let addr = stream as usize;
        let handles = crate::static_mut(&raw mut ACTIVE_FILE_HANDLES);
        if let Some(pos) = handles.iter().position(|&p| p == addr) {
            handles.swap_remove(pos);
            let _freed = Box::from_raw(addr as *mut FileHandle);
        }
    }
    0
}

/// # Safety
/// When `size * nmemb > 0`, `ptr` must be writable for `size * nmemb` bytes and `stream` must be valid.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fread(ptr: *mut u8, size: usize, nmemb: usize, stream: *mut u8) -> usize {
    if ptr.is_null() || size == 0 || nmemb == 0 {
        return 0;
    }
    let Some(total) = size.checked_mul(nmemb) else {
        *crate::__errno_location() = EINVAL;
        return 0;
    };
    let fd = file_to_fd(stream);
    if fd >= 0 {
        let bytes_read = read(fd, ptr, total);
        if bytes_read > 0 {
            return (bytes_read as usize) / size;
        }
        return 0;
    }
    0
}

/// # Safety
/// When `size * nmemb > 0`, `ptr` must be readable for `size * nmemb` bytes and `stream` must be valid.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fwrite(
    ptr: *const u8,
    size: usize,
    nmemb: usize,
    stream: *mut u8,
) -> usize {
    if ptr.is_null() || size == 0 || nmemb == 0 {
        return 0;
    }
    let Some(total) = size.checked_mul(nmemb) else {
        *crate::__errno_location() = EINVAL;
        return 0;
    };
    let fd = file_to_fd(stream);
    if is_vfile_fd(fd) {
        let written = write(fd, ptr, total);
        if written > 0 {
            let _vlock = VfilesLockGuard::acquire();
            if VFILES[vfile_idx(fd)].active {
                VFILES[vfile_idx(fd)].dirty = true;
            }
            return (written as usize) / size.max(1);
        }
        return 0;
    }
    let is_stdout = stream == crate::stdout || stream == crate::stderr;
    if is_stdout {
        let slice = core::slice::from_raw_parts(ptr, total);
        if is_noisy_trace_line(slice) {
            return nmemb;
        }
        for &byte in slice {
            crate::serial_putchar(byte);
        }
        nmemb
    } else {
        0
    }
}

/// # Safety
/// Safe no-op flush for unbuffered serial/VFile streams.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fflush(_stream: *mut u8) -> i32 {
    0
}

/// # Safety
/// `stream` may be null or a valid `FILE*` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fputc(c: i32, stream: *mut u8) -> i32 {
    let is_std = stream.is_null() || stream == crate::stdout || stream == crate::stderr;
    if is_std {
        crate::serial_putchar(c as u8);
    }
    c
}

/// # Safety
/// `s`, when non-null, must point to a NUL-terminated C string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fputs(s: *const u8, stream: *mut u8) -> i32 {
    if s.is_null() {
        return -1;
    }
    let is_std = stream.is_null() || stream == crate::stdout || stream == crate::stderr;
    if !is_std {
        return 0;
    }
    let len = crate::string::strlen(s);
    let slice = core::slice::from_raw_parts(s, len);
    if slice.starts_with(b"Redirect")
        || slice.starts_with(b"Object")
        || slice.starts_with(b"Reflect")
        || slice.starts_with(b"descriptors")
        || slice.starts_with(b"Throw")
        || slice.starts_with(b"Error")
    {
        return 0;
    }
    crate::serial_write(b"[fputs] ");
    crate::serial_write_cstr(s);
    crate::serial_write(b"\r\n");
    0
}

/// # Safety
/// `stream` may be null or a valid `FILE*` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn putc(c: i32, stream: *mut u8) -> i32 {
    fputc(c, stream)
}

/// # Safety
/// Safe C-ABI wide-character stub.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn putwc(wc: u32, _stream: *mut u8) -> u32 {
    wc
}

/// # Safety
/// Safe C-ABI `getc` stub returning `EOF` (`-1`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getc(_stream: *mut u8) -> i32 {
    -1
}

/// # Safety
/// Safe C-ABI `getwc` stub returning `WEOF` (`-1`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getwc(_stream: *mut u8) -> i32 {
    -1
}

/// # Safety
/// Safe C-ABI `ungetwc` stub.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn ungetwc(wc: u32, _stream: *mut u8) -> u32 {
    wc
}

/// # Safety
/// Safe C-ABI `fcntl64` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fcntl64(_fd: i32, _cmd: i32, _args: ...) -> i32 {
    0
}

/// # Safety
/// `pathname` is validated via `access_ok_cstr` before dereference.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn openat64(_dirfd: i32, pathname: *const u8, flags: i32, _args: ...) -> i32 {
    super::open_with_flags(pathname, flags)
}

/// # Safety
/// `pathname` is validated via `access_ok_cstr` before dereference.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn openat(_dirfd: i32, pathname: *const u8, flags: i32, _args: ...) -> i32 {
    super::open_with_flags(pathname, flags)
}

/// Fortified `__snprintf_chk` — enforces `size <= slen` when `slen != usize::MAX` and formats via `vsnprintf`.
///
/// # Safety
/// `buf` must be writable for `size.min(slen)` bytes when non-null; `format` and variadic args must match.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __snprintf_chk(
    buf: *mut u8,
    size: usize,
    _flag: i32,
    slen: usize,
    format: *const u8,
    args: ...
) -> i32 {
    if slen != usize::MAX && size > slen {
        if !buf.is_null() && slen > 0 {
            *buf = 0;
        }
        return set_errno_ret(ERANGE);
    }
    let eff_size = if slen != usize::MAX {
        size.min(slen)
    } else {
        size
    };
    vsnprintf(buf, eff_size, format, args)
}

/// Fortified `__vfprintf_chk` — delegates to `vfprintf`.
///
/// # Safety
/// `format` and `ap` must match C `printf` variadic argument types.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __vfprintf_chk(
    stream: *mut u8,
    _flag: i32,
    format: *const u8,
    ap: core::ffi::VaList<'_>,
) -> i32 {
    vfprintf(stream, format, ap)
}

/// # Safety
/// `_iov` is not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn preadv(_fd: i32, _iov: *const u8, _iovcnt: i32, _offset: i64) -> isize {
    *crate::__errno_location() = ENOSYS;
    -1
}

/// # Safety
/// `_iov` is not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pwritev(_fd: i32, _iov: *const u8, _iovcnt: i32, _offset: i64) -> isize {
    *crate::__errno_location() = ENOSYS;
    -1
}

/// # Safety
/// `_offset` is not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sendfile64(
    _out_fd: i32,
    _in_fd: i32,
    _offset: *mut i64,
    _count: usize,
) -> isize {
    *crate::__errno_location() = ENOSYS;
    -1
}

/// # Safety
/// `_off_in` and `_off_out` are not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn splice(
    _fd_in: i32,
    _off_in: *mut i64,
    _fd_out: i32,
    _off_out: *mut i64,
    _len: usize,
    _flags: u32,
) -> isize {
    *crate::__errno_location() = ENOSYS;
    -1
}

/// # Safety
/// Safe C-ABI `flock` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn flock(_fd: i32, _operation: i32) -> i32 {
    0
}

/// # Safety
/// Pointer arguments are not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mount(
    _source: *const u8,
    _target: *const u8,
    _filesystemtype: *const u8,
    _mountflags: u64,
    _data: *const u8,
) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// `_pathname` is not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mkfifo(_pathname: *const u8, _mode: u32) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Safe unbuffered flush stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fflush_unlocked(_stream: *mut u8) -> i32 {
    0
}

/// # Safety
/// Safe C-ABI `flockfile` stub.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn flockfile(_filehandle: *mut u8) {}

/// # Safety
/// Safe C-ABI `funlockfile` stub.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn funlockfile(_filehandle: *mut u8) {}
