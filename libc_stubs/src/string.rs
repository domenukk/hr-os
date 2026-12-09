//! String and memory utility functions.

use crate::memory;

// ==========================================================================
// Memory operations (fallbacks — compiler-builtins should provide these)
// ==========================================================================

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn memchr(s: *const u8, c: i32, n: usize) -> *const u8 {
    libhr_common::mem::c_memchr(s, c, n)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn memrchr(s: *const u8, c: i32, n: usize) -> *const u8 {
    libhr_common::mem::c_memrchr(s, c, n)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
pub unsafe extern "C" fn bcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    libhr_common::mem::c_bcmp(s1, s2, n)
}

/// # Safety
/// Standard C ABI `int bcmp(const void *s1, const void *s2, size_t n)`.
#[cfg_attr(not(test), export_name = "bcmp")]
pub unsafe extern "C" fn c_abi_bcmp(
    s1: *const core::ffi::c_void,
    s2: *const core::ffi::c_void,
    n: usize,
) -> core::ffi::c_int {
    bcmp(s1.cast::<u8>(), s2.cast::<u8>(), n)
}

// ==========================================================================
// String functions
// ==========================================================================

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strchr(s: *const u8, c: i32) -> *const u8 {
    libhr_common::str::c_strchr(s, c)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strrchr(s: *const u8, c: i32) -> *const u8 {
    libhr_common::str::c_strrchr(s, c)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strstr(haystack: *const u8, needle: *const u8) -> *const u8 {
    libhr_common::str::c_strstr(haystack, needle)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strspn(s: *const u8, accept: *const u8) -> usize {
    libhr_common::str::c_strspn(s, accept)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strcspn(s: *const u8, reject: *const u8) -> usize {
    libhr_common::str::c_strcspn(s, reject)
}

const FORTIFY_UNBOUNDED: usize = usize::MAX;
static FORTIFY_VIOLATION_COUNT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[inline(never)]
unsafe fn on_fortify_overflow(tag: &[u8]) {
    FORTIFY_VIOLATION_COUNT.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    crate::serial_write(b"[FORTIFY] buffer overflow blocked in ");
    crate::serial_write(tag);
    crate::serial_write(b"\r\n");
    *crate::__errno_location() = crate::errno_impl::ERANGE;
    #[cfg(not(test))]
    crate::process::abort();
}

#[cfg(test)]
pub(crate) fn fortify_violation_count() -> usize {
    FORTIFY_VIOLATION_COUNT.load(core::sync::atomic::Ordering::Acquire)
}

/// Fortified `memset` enforcing `len <= destlen` when `destlen != usize::MAX`.
///
/// # Safety
/// `dest` must be null or valid for `len.min(destlen)` writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __memset_chk(
    dest: *mut u8,
    val: i32,
    len: usize,
    destlen: usize,
) -> *mut u8 {
    if dest.is_null() {
        return dest;
    }
    if destlen != FORTIFY_UNBOUNDED && len > destlen {
        on_fortify_overflow(b"__memset_chk");
        return dest;
    }
    memset(dest, val, len)
}

/// Fortified `strcat` enforcing `strlen(dest) + strlen(src) + 1 <= destlen`.
///
/// # Safety
/// `dest` and `src` must be valid NUL-terminated C strings with `dest` holding `destlen` bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __strcat_chk(dest: *mut u8, src: *const u8, destlen: usize) -> *mut u8 {
    if dest.is_null() || src.is_null() {
        return dest;
    }
    if destlen == FORTIFY_UNBOUNDED {
        return strcat(dest, src);
    }
    let dst_len = strnlen(dest, destlen);
    if dst_len >= destlen {
        on_fortify_overflow(b"__strcat_chk");
        return dest;
    }
    let rem = destlen - dst_len;
    let src_len = strnlen(src, rem);
    if src_len >= rem {
        on_fortify_overflow(b"__strcat_chk");
        return dest;
    }
    core::ptr::copy_nonoverlapping(src, dest.add(dst_len), src_len);
    *dest.add(dst_len + src_len) = 0;
    dest
}

/// Fortified `strcpy` enforcing `strlen(src) + 1 <= destlen`.
///
/// # Safety
/// `src` must be a valid NUL-terminated string and `dest` must span `destlen` writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __strcpy_chk(dest: *mut u8, src: *const u8, destlen: usize) -> *mut u8 {
    if dest.is_null() || src.is_null() {
        return dest;
    }
    if destlen == FORTIFY_UNBOUNDED {
        return strcpy(dest, src);
    }
    if destlen == 0 {
        on_fortify_overflow(b"__strcpy_chk");
        return dest;
    }
    let src_len = strnlen(src, destlen);
    if src_len >= destlen {
        *dest = 0;
        on_fortify_overflow(b"__strcpy_chk");
        return dest;
    }
    core::ptr::copy_nonoverlapping(src, dest, src_len);
    *dest.add(src_len) = 0;
    dest
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strcpy(dest: *mut u8, src: *const u8) -> *mut u8 {
    libhr_common::str::c_strcpy(dest, src)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strncpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    libhr_common::str::c_strncpy(dest, src, n)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strcat(dest: *mut u8, src: *const u8) -> *mut u8 {
    libhr_common::str::c_strcat(dest, src)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strncat(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    libhr_common::str::c_strncat(dest, src, n)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strncmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    libhr_common::str::c_strncmp(s1, s2, n)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strnlen(s: *const u8, maxlen: usize) -> usize {
    libhr_common::str::c_strnlen(s, maxlen)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strdup(s: *const u8) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let len = c_strlen(s);
    let Some(alloc_len) = len.checked_add(1) else {
        *crate::__errno_location() = crate::errno_impl::ENOMEM;
        return core::ptr::null_mut();
    };
    let new = memory::malloc(alloc_len);
    if new.is_null() {
        *crate::__errno_location() = crate::errno_impl::ENOMEM;
        return core::ptr::null_mut();
    }
    core::ptr::copy_nonoverlapping(s, new, alloc_len);
    new
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strndup(s: *const u8, n: usize) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let len = strnlen(s, n);
    let Some(alloc_len) = len.checked_add(1) else {
        *crate::__errno_location() = crate::errno_impl::ENOMEM;
        return core::ptr::null_mut();
    };
    let new = memory::malloc(alloc_len);
    if new.is_null() {
        *crate::__errno_location() = crate::errno_impl::ENOMEM;
        return core::ptr::null_mut();
    }
    core::ptr::copy_nonoverlapping(s, new, len);
    *new.add(len) = 0;
    new
}

// ==========================================================================
// Error strings
// ==========================================================================

static ENOSYS_MSG: &[u8] = b"Function not implemented\0";
static UNKNOWN_MSG: &[u8] = b"Unknown error\0";

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strerror(errnum: i32) -> *const u8 {
    match errnum {
        0 => c"Success".as_ptr().cast::<u8>(),
        1 => c"Operation not permitted".as_ptr().cast::<u8>(),
        2 => c"No such file or directory".as_ptr().cast::<u8>(),
        5 => c"I/O error".as_ptr().cast::<u8>(),
        9 => c"Bad file descriptor".as_ptr().cast::<u8>(),
        11 => c"Resource temporarily unavailable".as_ptr().cast::<u8>(),
        12 => c"Cannot allocate memory".as_ptr().cast::<u8>(),
        13 => c"Permission denied".as_ptr().cast::<u8>(),
        22 => c"Invalid argument".as_ptr().cast::<u8>(),
        38 => ENOSYS_MSG.as_ptr(),
        _ => UNKNOWN_MSG.as_ptr(),
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strerror_r(errnum: i32, buf: *mut u8, buflen: usize) -> i32 {
    if buf.is_null() {
        return crate::errno_impl::EINVAL;
    }
    if buflen == 0 {
        return crate::errno_impl::ERANGE;
    }
    if !crate::process::access_ok_write(buf as u64, buflen as u64) {
        return crate::errno_impl::EFAULT;
    }
    let msg = strerror(errnum);
    let msg_len = c_strlen(msg);
    let (copy_len, rc) = if msg_len < buflen {
        (msg_len, 0)
    } else {
        (buflen - 1, crate::errno_impl::ERANGE)
    };
    core::ptr::copy_nonoverlapping(msg, buf, copy_len);
    *buf.add(copy_len) = 0;
    rc
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __xpg_strerror_r(errnum: i32, buf: *mut u8, buflen: usize) -> i32 {
    strerror_r(errnum, buf, buflen)
}

// ==========================================================================
// Wide character stubs
// ==========================================================================

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wcslen(s: *const u32) -> usize {
    if s.is_null() {
        return 0;
    }
    let mut len = 0;
    while *s.add(len) != 0 {
        len += 1;
    }
    len
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mbsrtowcs(
    _dest: *mut u32,
    _src: *mut *const u8,
    _len: usize,
    _ps: *mut u8,
) -> usize {
    0 // No conversion
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wcsrtombs(
    _dest: *mut u8,
    _src: *mut *const u32,
    _len: usize,
    _ps: *mut u8,
) -> usize {
    0
}

// ==========================================================================
// Case-insensitive comparison
// ==========================================================================

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strcasecmp(s1: *const u8, s2: *const u8) -> i32 {
    libhr_common::str::c_strcasecmp(s1, s2)
}

// ==========================================================================
// Core C string/memory functions
// These are also provided by compiler-builtins (weak) and the kernel runtime,
// but we provide strong definitions here for completeness.
// ==========================================================================

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn u_init(status: *mut i32) {
    if !status.is_null() {
        *status = 0; // U_ZERO_ERROR
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn u_init_77(status: *mut i32) {
    if !status.is_null() {
        *status = 0; // U_ZERO_ERROR
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn u_cleanup() {}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn u_cleanup_77() {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "u_setDataDirectory")]
pub unsafe extern "C" fn c_abi_u_set_data_directory(_dir: *const u8) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "u_setDataDirectory_77")]
pub unsafe extern "C" fn c_abi_u_set_data_directory_77(_dir: *const u8) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
pub unsafe extern "C" fn strlen(s: *const u8) -> usize {
    libhr_common::str::c_strlen(s)
}

/// # Safety
/// Standard C ABI `size_t strlen(const char *s)`.
#[cfg_attr(not(test), export_name = "strlen")]
pub unsafe extern "C" fn c_abi_strlen(s: *const core::ffi::c_char) -> usize {
    strlen(s.cast::<u8>())
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strcmp(s1: *const u8, s2: *const u8) -> i32 {
    libhr_common::str::c_strcmp(s1, s2)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
pub unsafe extern "C" fn memcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    libhr_common::mem::c_memcmp(s1, s2, n)
}

/// # Safety
/// Standard C ABI `int memcmp(const void *s1, const void *s2, size_t n)`.
#[cfg_attr(not(test), export_name = "memcmp")]
pub unsafe extern "C" fn c_abi_memcmp(
    s1: *const core::ffi::c_void,
    s2: *const core::ffi::c_void,
    n: usize,
) -> core::ffi::c_int {
    memcmp(s1.cast::<u8>(), s2.cast::<u8>(), n)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
pub unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    libhr_common::mem::c_memcpy(dest, src, n)
}

/// # Safety
/// Standard C ABI `void *memcpy(void *dest, const void *src, size_t n)`.
#[cfg_attr(not(test), export_name = "memcpy")]
pub unsafe extern "C" fn c_abi_memcpy(
    dest: *mut core::ffi::c_void,
    src: *const core::ffi::c_void,
    n: usize,
) -> *mut core::ffi::c_void {
    memcpy(dest.cast::<u8>(), src.cast::<u8>(), n).cast::<core::ffi::c_void>()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
pub unsafe extern "C" fn memmove(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    libhr_common::mem::c_memmove(dest, src, n)
}

/// # Safety
/// Standard C ABI `void *memmove(void *dest, const void *src, size_t n)`.
#[cfg_attr(not(test), export_name = "memmove")]
pub unsafe extern "C" fn c_abi_memmove(
    dest: *mut core::ffi::c_void,
    src: *const core::ffi::c_void,
    n: usize,
) -> *mut core::ffi::c_void {
    memmove(dest.cast::<u8>(), src.cast::<u8>(), n).cast::<core::ffi::c_void>()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
pub unsafe extern "C" fn memset(dest: *mut u8, val: i32, n: usize) -> *mut u8 {
    libhr_common::mem::c_memset(dest, val, n)
}

/// # Safety
/// Standard C ABI `void *memset(void *dest, int val, size_t n)`.
#[cfg_attr(not(test), export_name = "memset")]
pub unsafe extern "C" fn c_abi_memset(
    dest: *mut core::ffi::c_void,
    val: core::ffi::c_int,
    n: usize,
) -> *mut core::ffi::c_void {
    memset(dest.cast::<u8>(), val, n).cast::<core::ffi::c_void>()
}

// ==========================================================================
// Helpers
// ==========================================================================

/// Internal strlen (avoids symbol conflicts).
pub(crate) unsafe fn c_strlen(s: *const u8) -> usize {
    libhr_common::str::c_strlen(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_null_checks() {
        unsafe {
            assert!(memchr(core::ptr::null(), b'a' as i32, 10).is_null());
            assert!(memchr(core::ptr::null(), b'a' as i32, 0).is_null());
            assert!(memrchr(core::ptr::null(), b'a' as i32, 10).is_null());
            assert_eq!(bcmp(core::ptr::null(), core::ptr::null(), 5), 0);
            assert_eq!(bcmp(core::ptr::null(), b"abc".as_ptr(), 3), 1);
            assert_eq!(strcasecmp(core::ptr::null(), core::ptr::null()), 0);
            assert_eq!(
                strcasecmp(core::ptr::null(), c"abc".as_ptr().cast::<u8>()),
                -1
            );
            assert_eq!(
                strcasecmp(c"abc".as_ptr().cast::<u8>(), core::ptr::null()),
                1
            );

            let null_mut: *mut u8 = core::ptr::null_mut();
            assert_eq!(memcpy(null_mut, b"abc".as_ptr(), 3), null_mut);
            assert_eq!(memset(null_mut, 0, 10), null_mut);
            assert_eq!(memmove(null_mut, b"abc".as_ptr(), 3), null_mut);
        }
    }

    #[test]
    fn test_string_utilities() {
        unsafe {
            let buf = b"Hello, World!\0";
            let found = memchr(buf.as_ptr(), b',' as i32, buf.len());
            assert!(!found.is_null());
            assert_eq!(*found, b',');

            let not_found = memchr(buf.as_ptr(), b'z' as i32, buf.len());
            assert!(not_found.is_null());

            let mut dest = [0u8; 16];
            memset(dest.as_mut_ptr(), b'A' as i32, 5);
            assert_eq!(&dest[..5], b"AAAAA");
            assert_eq!(dest[5], 0);

            memcpy(dest.as_mut_ptr(), b"Hello".as_ptr(), 5);
            assert_eq!(&dest[..5], b"Hello");

            assert_eq!(
                strcasecmp(
                    c"hello".as_ptr().cast::<u8>(),
                    c"HELLO".as_ptr().cast::<u8>()
                ),
                0
            );
            assert_eq!(
                strcasecmp(c"abc".as_ptr().cast::<u8>(), c"abd".as_ptr().cast::<u8>()),
                -1
            );
        }
    }
}
