//! Errno implementation for single-threaded bare-metal.
//! All POSIX errno constants are defined for ABI completeness.

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const ENXIO: i32 = 6;
pub const E2BIG: i32 = 7;
pub const ENOEXEC: i32 = 8;
pub const EBADF: i32 = 9;
pub const ECHILD: i32 = 10;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EXDEV: i32 = 18;
pub const ENODEV: i32 = 19;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const ENFILE: i32 = 23;
pub const EMFILE: i32 = 24;
pub const ENOTTY: i32 = 25;
pub const EFBIG: i32 = 27;
pub const ENOSPC: i32 = 28;
pub const ESPIPE: i32 = 29;
pub const EROFS: i32 = 30;
pub const EPIPE: i32 = 32;
pub const EDOM: i32 = 33;
pub const ERANGE: i32 = 34;
pub const ENOSYS: i32 = 38;
pub const ENOTEMPTY: i32 = 39;
pub const ELOOP: i32 = 40;
pub const ENAMETOOLONG: i32 = 36;
pub const ENOTSOCK: i32 = 88;
pub const EMSGSIZE: i32 = 90;
pub const ECONNREFUSED: i32 = 111;
pub const ECONNRESET: i32 = 104;
pub const ECONNABORTED: i32 = 103;
pub const ENETUNREACH: i32 = 101;
pub const EAFNOSUPPORT: i32 = 97;
pub const EADDRINUSE: i32 = 98;
pub const EADDRNOTAVAIL: i32 = 99;
pub const EOPNOTSUPP: i32 = 95;
pub const ENOBUFS: i32 = 105;
pub const EDEADLK: i32 = 35;
pub const EOVERFLOW: i32 = 75;
pub const ETIMEDOUT: i32 = 110;

/// Per-thread errno values to ensure thread isolation in multi-threaded code.
static mut THREAD_ERRNO: [i32; crate::pthread::MAX_THREADS] = [0; crate::pthread::MAX_THREADS];
static mut ERRNO_VAL: i32 = 0;

/// Returns a pointer to the current thread's errno.
///
/// # Safety
/// Returns a writable pointer to the calling pthread slot's `errno` cell.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __errno_location() -> *mut i32 {
    let slot = crate::pthread::CURRENT_SLOT;
    if slot < crate::pthread::MAX_THREADS {
        core::ptr::addr_of_mut!(THREAD_ERRNO[slot])
    } else {
        core::ptr::addr_of_mut!(ERRNO_VAL)
    }
}

/// Set errno and return -1 (common pattern for syscall stubs).
///
/// # Safety
/// Writes to the calling pthread slot's `errno` cell.
#[inline]
pub unsafe fn set_errno_ret(e: i32) -> i32 {
    *__errno_location() = e;
    -1
}
