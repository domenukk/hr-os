//! Additional stubs required for the Servo-linked kernel.
//!
//! These cover locale, wide-char, glibc-internal, and fortified functions
//! that are referenced by libstdc++, FreeType, Fontconfig, and zlib.

mod statvfs;
pub use statvfs::*;

// ==========================================================================
// Locale stubs — bare-metal uses "C" locale only
// ==========================================================================

/// Opaque locale type — just a non-null pointer.
static mut LOCALE_BUF: [u8; 16] = [1; 16];

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __newlocale(_mask: i32, _locale: *const u8, _base: *mut u8) -> *mut u8 {
    (&raw mut LOCALE_BUF).cast()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __duplocale(_locale: *mut u8) -> *mut u8 {
    (&raw mut LOCALE_BUF).cast()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __freelocale(_locale: *mut u8) {
    // No-op
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __uselocale(_locale: *mut u8) -> *mut u8 {
    (&raw mut LOCALE_BUF).cast()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __nl_langinfo_l(_item: i32, _locale: *mut u8) -> *const u8 {
    c"".as_ptr().cast::<u8>()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __strcoll_l(s1: *const u8, s2: *const u8, _locale: *mut u8) -> i32 {
    crate::string::strcmp(s1, s2)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __strxfrm_l(
    dest: *mut u8,
    src: *const u8,
    n: usize,
    _locale: *mut u8,
) -> usize {
    let len = crate::string::c_strlen(src);
    if n > 0 && !dest.is_null() {
        let copy_len = if len < n { len } else { n - 1 };
        core::ptr::copy_nonoverlapping(src, dest, copy_len);
        *dest.add(copy_len) = 0;
    }
    len
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __strftime_l(
    _s: *mut u8,
    _maxsize: usize,
    _format: *const u8,
    _timeptr: *const u8,
    _locale: *mut u8,
) -> usize {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __strtod_l(
    nptr: *const u8,
    endptr: *mut *const u8,
    _locale: *mut u8,
) -> f64 {
    crate::file_io::strtod(nptr, endptr)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __strtof_l(
    nptr: *const u8,
    endptr: *mut *const u8,
    _locale: *mut u8,
) -> f32 {
    crate::file_io::strtod(nptr, endptr) as f32
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strtold_l(
    nptr: *const u8,
    endptr: *mut *const u8,
    _locale: *mut u8,
) -> f64 {
    crate::file_io::strtod(nptr, endptr)
}

// ==========================================================================
// Wide character locale stubs
// ==========================================================================

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __towlower_l(wc: u32, _locale: *mut u8) -> u32 {
    if wc >= b'A' as u32 && wc <= b'Z' as u32 {
        wc + 32
    } else {
        wc
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __towupper_l(wc: u32, _locale: *mut u8) -> u32 {
    if wc >= b'a' as u32 && wc <= b'z' as u32 {
        wc - 32
    } else {
        wc
    }
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __wcscoll_l(_s1: *const u32, _s2: *const u32, _locale: *mut u8) -> i32 {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __wcsxfrm_l(
    _dest: *mut u32,
    _src: *const u32,
    _n: usize,
    _locale: *mut u8,
) -> usize {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __wcsftime_l(
    _s: *mut u32,
    _maxsize: usize,
    _format: *const u32,
    _timeptr: *const u8,
    _locale: *mut u8,
) -> usize {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __wctype_l(_name: *const u8, _locale: *mut u8) -> u64 {
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __iswctype_l(_wc: u32, _desc: u64, _locale: *mut u8) -> i32 {
    0
}

// ==========================================================================
// Wide character functions
// ==========================================================================

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn btowc(c: i32) -> u32 {
    if (0..=127).contains(&c) {
        c as u32
    } else {
        0xFFFFFFFF // WEOF
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wctob(c: u32) -> i32 {
    if c <= 127 {
        c as i32
    } else {
        -1 // EOF
    }
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mbrtowc(pwc: *mut u32, s: *const u8, _n: usize, _ps: *mut u8) -> usize {
    if s.is_null() || *s == 0 {
        if !pwc.is_null() {
            *pwc = 0;
        }
        return 0;
    }
    if !pwc.is_null() {
        *pwc = *s as u32;
    }
    1
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wcrtomb(s: *mut u8, wc: u32, _ps: *mut u8) -> usize {
    if s.is_null() {
        return 1;
    }
    if wc <= 127 {
        *s = wc as u8;
        1
    } else {
        *s = b'?';
        1
    }
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mbsnrtowcs(
    _dst: *mut u32,
    _src: *mut *const u8,
    _nms: usize,
    _len: usize,
    _ps: *mut u8,
) -> usize {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wcsnrtombs(
    _dst: *mut u8,
    _src: *mut *const u32,
    _nwc: usize,
    _len: usize,
    _ps: *mut u8,
) -> usize {
    0
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wcscmp(s1: *const u32, s2: *const u32) -> i32 {
    if s1.is_null() || s2.is_null() {
        return 0;
    }
    let mut i = 0;
    loop {
        let c1 = *s1.add(i);
        let c2 = *s2.add(i);
        if c1 != c2 {
            return if c1 < c2 { -1 } else { 1 };
        }
        if c1 == 0 {
            return 0;
        }
        i += 1;
    }
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wmemchr(s: *const u32, c: u32, n: usize) -> *const u32 {
    for i in 0..n {
        if *s.add(i) == c {
            return s.add(i);
        }
    }
    core::ptr::null()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wmemcpy(dest: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    core::ptr::copy_nonoverlapping(src, dest, n);
    dest
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wmemmove(dest: *mut u32, src: *const u32, n: usize) -> *mut u32 {
    core::ptr::copy(src, dest, n);
    dest
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wmemset(dest: *mut u32, c: u32, n: usize) -> *mut u32 {
    for i in 0..n {
        *dest.add(i) = c;
    }
    dest
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn wmemcmp(s1: *const u32, s2: *const u32, n: usize) -> i32 {
    for i in 0..n {
        let c1 = *s1.add(i);
        let c2 = *s2.add(i);
        if c1 != c2 {
            return if c1 < c2 { -1 } else { 1 };
        }
    }
    0
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __ctype_get_mb_cur_max() -> usize {
    1 // ASCII only
}

// ==========================================================================
// Fortified glibc functions
// ==========================================================================

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __memcpy_chk(
    dest: *mut u8,
    src: *const u8,
    len: usize,
    _destlen: usize,
) -> *mut u8 {
    core::ptr::copy_nonoverlapping(src, dest, len);
    dest
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __memmove_chk(
    dest: *mut u8,
    src: *const u8,
    len: usize,
    _destlen: usize,
) -> *mut u8 {
    core::ptr::copy(src, dest, len);
    dest
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __fprintf_chk(
    stream: *mut u8,
    _flag: i32,
    format: *const u8,
    _args: ...
) -> i32 {
    let is_stdout = stream == crate::stdout || stream == crate::stderr;
    if is_stdout && !format.is_null() {
        crate::serial_write_cstr(format);
    }
    0
}

// ==========================================================================
// Math additions
// ==========================================================================

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn lround(x: f64) -> i64 {
    if x >= 0.0 {
        (x + 0.5) as i64
    } else {
        (x - 0.5) as i64
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn modff(x: f32, iptr: *mut f32) -> f32 {
    let trunc = x as i32 as f32;
    if !iptr.is_null() {
        *iptr = trunc;
    }
    x - trunc
}

// ==========================================================================
// Misc libc
// ==========================================================================

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sprintf(buf: *mut u8, format: *const u8, _args: ...) -> i32 {
    // Minimal: copy format string
    if buf.is_null() || format.is_null() {
        return 0;
    }
    let mut i = 0;
    loop {
        let c = *format.add(i);
        *buf.add(i) = c;
        if c == 0 {
            break;
        }
        i += 1;
    }
    i as i32
}

/// Standard C `div_t` return layout (`{ int quot; int rem; }`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DivT {
    pub quot: i32,
    pub rem: i32,
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn div(numer: i32, denom: i32) -> DivT {
    if denom == 0 {
        return DivT { quot: 0, rem: 0 };
    }
    DivT {
        quot: numer / denom,
        rem: numer % denom,
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn malloc_usable_size(ptr: *mut u8) -> usize {
    crate::memory::get_block_size(ptr, 0)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn memfd_create(_name: *const u8, _flags: u32) -> i32 {
    *crate::__errno_location() = crate::errno_impl::ENOSYS;
    -1
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fdopendir(_fd: i32) -> *mut u8 {
    *crate::__errno_location() = crate::errno_impl::ENOENT;
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dirfd(_dirp: *mut u8) -> i32 {
    *crate::__errno_location() = crate::errno_impl::EBADF;
    -1
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fegetenv(_envp: *mut u8) -> i32 {
    0
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fesetenv(_envp: *const u8) -> i32 {
    0
}

#[cfg(not(test))]
#[export_name = "__libc_single_threaded"]
pub static mut C_LIBC_SINGLE_THREADED: u8 = 0; // Multi-threaded: Servo spawns threads

#[cfg_attr(not(test), export_name = "_dl_find_object")]
pub static mut C_DL_FIND_OBJECT: [u8; 8] = [0; 8];

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn gnu_get_libc_version() -> *const u8 {
    c"2.40".as_ptr().cast::<u8>()
}

// ==========================================================================
// iconv stubs — no character conversion
// ==========================================================================

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn iconv_open(_tocode: *const u8, _fromcode: *const u8) -> isize {
    -1 // Conversion not available
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn iconv(
    _cd: isize,
    _inbuf: *mut *const u8,
    _inbytesleft: *mut usize,
    _outbuf: *mut *mut u8,
    _outbytesleft: *mut usize,
) -> usize {
    usize::MAX // Error
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn iconv_close(_cd: isize) -> i32 {
    0
}

// ==========================================================================
// gettext stubs — no translation
// ==========================================================================

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn gettext(msgid: *const u8) -> *const u8 {
    msgid // Return untranslated
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dgettext(_domainname: *const u8, msgid: *const u8) -> *const u8 {
    msgid
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn bind_textdomain_codeset(
    _domainname: *const u8,
    _codeset: *const u8,
) -> *const u8 {
    core::ptr::null()
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn bindtextdomain(_domainname: *const u8, _dirname: *const u8) -> *const u8 {
    core::ptr::null()
}

// ==========================================================================
// Additional fortified / libc stubs (batch 2)
// ==========================================================================

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __printf_chk(_flag: i32, format: *const u8, _args: ...) -> i32 {
    if !format.is_null() {
        crate::serial_write_cstr(format);
    }
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __sprintf_chk(
    buf: *mut u8,
    _flag: i32,
    _buflen: usize,
    format: *const u8,
    _args: ...
) -> i32 {
    sprintf(buf, format)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __strncpy_chk(
    dest: *mut u8,
    src: *const u8,
    n: usize,
    _destlen: usize,
) -> *mut u8 {
    crate::string::strncpy(dest, src, n)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __open_2(_pathname: *const u8, _flags: i32) -> i32 {
    *crate::__errno_location() = crate::errno_impl::ENOENT;
    -1
}

/// _setjmp: save the current execution context.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn _setjmp(_env: *mut u8) -> i32 {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("jmp {imp}", imp = sym crate::signal::setjmp);
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!("b {imp}", imp = sym crate::signal::setjmp);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::arch::naked_asm!("ret");
}

/// longjmp: restore execution context saved by setjmp/_setjmp and reset `THREAD_SIG_DEPTH`.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn longjmp(env: *mut u8, val: i32) -> ! {
    crate::signal::longjmp_impl(env, val)
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fdopen(_fd: i32, _mode: *const u8) -> *mut u8 {
    *crate::__errno_location() = crate::errno_impl::ENOSYS;
    core::ptr::null_mut()
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn lstat(_pathname: *const u8, _buf: *mut u8) -> i32 {
    *crate::__errno_location() = crate::errno_impl::ENOENT;
    -1
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn link(_oldpath: *const u8, _newpath: *const u8) -> i32 {
    *crate::__errno_location() = crate::errno_impl::ENOSYS;
    -1
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn stpcpy(dest: *mut u8, src: *const u8) -> *mut u8 {
    let mut i = 0;
    loop {
        let c = *src.add(i);
        *dest.add(i) = c;
        if c == 0 {
            return dest.add(i);
        }
        i += 1;
    }
}

// ==========================================================================
// Locale / misc
// ==========================================================================

/// Minimal localeconv struct.
#[repr(C)]
pub struct Lconv {
    pub decimal_point: *const u8,
    pub thousands_sep: *const u8,
    pub grouping: *const u8,
    pub int_curr_symbol: *const u8,
    pub currency_symbol: *const u8,
    pub mon_decimal_point: *const u8,
    pub mon_thousands_sep: *const u8,
    pub mon_grouping: *const u8,
    pub positive_sign: *const u8,
    pub negative_sign: *const u8,
    pub int_frac_digits: u8,
    pub frac_digits: u8,
    pub p_cs_precedes: u8,
    pub p_sep_by_space: u8,
    pub n_cs_precedes: u8,
    pub n_sep_by_space: u8,
    pub p_sign_posn: u8,
    pub n_sign_posn: u8,
}

static DECIMAL_POINT: [u8; 2] = [b'.', 0];
static EMPTY: [u8; 1] = [0];

static mut LCONV: Lconv = Lconv {
    decimal_point: DECIMAL_POINT.as_ptr(),
    thousands_sep: EMPTY.as_ptr(),
    grouping: EMPTY.as_ptr(),
    int_curr_symbol: EMPTY.as_ptr(),
    currency_symbol: EMPTY.as_ptr(),
    mon_decimal_point: EMPTY.as_ptr(),
    mon_thousands_sep: EMPTY.as_ptr(),
    mon_grouping: EMPTY.as_ptr(),
    positive_sign: EMPTY.as_ptr(),
    negative_sign: EMPTY.as_ptr(),
    int_frac_digits: 127,
    frac_digits: 127,
    p_cs_precedes: 127,
    p_sep_by_space: 127,
    n_cs_precedes: 127,
    n_sep_by_space: 127,
    p_sign_posn: 127,
    n_sign_posn: 127,
};

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn localeconv() -> *mut Lconv {
    &raw mut LCONV
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_fadvise(_fd: i32, _offset: i64, _len: i64, _advice: i32) -> i32 {
    0 // No-op — advisory only
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn posix_fadvise64(_fd: i32, _offset: i64, _len: i64, _advice: i32) -> i32 {
    0 // No-op — advisory only
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mkostemp(_template: *mut u8, _flags: i32) -> i32 {
    *crate::__errno_location() = crate::errno_impl::ENOSYS;
    -1
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fstatfs(_fd: i32, _buf: *mut u8) -> i32 {
    *crate::__errno_location() = crate::errno_impl::ENOSYS;
    -1
}

/// ctype lookup table — ASCII only, 128 entries.
/// Bits: 1=upper, 2=lower, 4=digit, 8=space, 16=punct, 32=cntrl, 64=blank, 128=xdigit, 256=alpha, 512=alnum, 1024=print, 2048=graph
static CTYPE_TABLE: [u16; 384] = {
    let mut table = [0u16; 384];
    // Offset by 128 so negative chars work
    let mut i = 0;
    while i < 384 {
        let c = i as i32 - 128;
        if c >= 0 && c < 128 {
            let cu = c as u8;
            let mut v: u16 = 0;
            if cu >= b'A' && cu <= b'Z' {
                v |= 1 | 256 | 512 | 1024 | 2048;
            }
            if cu >= b'a' && cu <= b'z' {
                v |= 2 | 256 | 512 | 1024 | 2048;
            }
            if cu >= b'0' && cu <= b'9' {
                v |= 4 | 512 | 1024 | 2048 | 128;
            }
            if cu == b' ' || cu == b'\t' || cu == b'\n' || cu == b'\r' || cu == 0x0B || cu == 0x0C {
                v |= 8;
            }
            if cu == b' ' || cu == b'\t' {
                v |= 64;
            }
            if cu < 0x20 || cu == 0x7F {
                v |= 32;
            }
            if (cu >= b'A' && cu <= b'F') || (cu >= b'a' && cu <= b'f') {
                v |= 128;
            }
            if cu >= 0x20 && cu <= 0x7E {
                v |= 1024;
            }
            if cu > 0x20 && cu <= 0x7E {
                v |= 2048;
            }
            if cu > 0x20 && cu <= 0x7E && (v & (1 | 2 | 4)) == 0 {
                v |= 16;
            }
            table[i] = v;
        }
        i += 1;
    }
    table
};

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __ctype_b_loc() -> *const *const u16 {
    static mut PTR: *const u16 = core::ptr::null();
    PTR = CTYPE_TABLE.as_ptr().add(128);
    &raw const PTR
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dcgettext(
    _domainname: *const u8,
    msgid: *const u8,
    _category: i32,
) -> *const u8 {
    msgid // Return untranslated
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __isoc23_strtoull(
    nptr: *const u8,
    endptr: *mut *const u8,
    base: i32,
) -> u64 {
    crate::file_io::strtoul(nptr, endptr, base)
}

// ==========================================================================
// Random number (reentrant)
// ==========================================================================

#[repr(C)]
pub struct RandomData {
    fptr: *mut i32,
    rptr: *mut i32,
    state: *mut i32,
    rand_type: i32,
    rand_deg: i32,
    rand_sep: i32,
    end_ptr: *mut i32,
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn initstate_r(
    _seed: u32,
    _statebuf: *mut u8,
    _statelen: usize,
    _buf: *mut RandomData,
) -> i32 {
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn random_r(_buf: *mut RandomData, result: *mut i32) -> i32 {
    if !result.is_null() {
        *result = crate::process::rand();
    }
    0
}

// ==========================================================================
// FreeType optional feature stubs
// ==========================================================================

/// FT_Get_BDF_Property — optional BDF font support (not needed for rendering).
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FT_Get_BDF_Property")]
pub unsafe extern "C" fn c_abi_ft_get_bdf_property(
    _face: *mut u8,
    _prop_name: *const u8,
    _property: *mut u8,
) -> i32 {
    7 // FT_Err_Invalid_Argument
}

/// FT_Get_PS_Font_Info — optional PostScript font info (not needed for rendering).
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Get_PS_Font_Info")]
pub unsafe extern "C" fn c_abi_ft_get_ps_font_info(_face: *mut u8, _afont_info: *mut u8) -> i32 {
    7 // FT_Err_Invalid_Argument
}

// ==========================================================================
// Final batch of missing stubs
// ==========================================================================

/// arc4random_buf: fill buffer with random bytes.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn arc4random_buf(buf: *mut u8, nbytes: usize) {
    for i in 0..nbytes {
        *buf.add(i) = crate::process::rand() as u8;
    }
}

/// arc4random: return a random 32-bit value.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn arc4random() -> u32 {
    crate::process::rand() as u32
}

/// getentropy: fill buffer with random bytes. Returns 0 on success.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getentropy(buf: *mut u8, buflen: usize) -> i32 {
    if buf.is_null() || buflen > 256 {
        *crate::__errno_location() = crate::errno_impl::EINVAL;
        return -1;
    }
    if buflen > 0 {
        if !crate::process::access_ok_write(buf as u64, buflen as u64) {
            *crate::__errno_location() = crate::errno_impl::EFAULT;
            return -1;
        }
        crate::file_io::fill_prng_bytes(buf, buflen);
    }
    0
}

/// fgetc: read one character from a stream. Returns EOF.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fgetc(_stream: *mut u8) -> i32 {
    -1 // EOF
}

/// fopen64: 64-bit fopen. Delegates to fopen.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fopen64(pathname: *const u8, mode: *const u8) -> *mut u8 {
    crate::file_io::fopen(pathname, mode)
}

/// frexp: decompose float into significand and exponent.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn frexp(x: f64, exp: *mut i32) -> f64 {
    if x == 0.0 {
        if !exp.is_null() {
            *exp = 0;
        }
        return 0.0;
    }
    let bits = x.to_bits();
    let exponent = ((bits >> 52) & 0x7FF) as i32 - 1022;
    if !exp.is_null() {
        *exp = exponent;
    }
    // significand = x * 2^(-exponent), in [0.5, 1.0)
    let sig_bits = (bits & 0x800FFFFFFFFFFFFF) | 0x3FE0000000000000;
    f64::from_bits(sig_bits)
}

/// gmtime: convert time_t to struct tm (UTC).
/// Returns pointer to static struct tm, zeroed (epoch).
#[repr(C)]
pub struct Tm {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    pub tm_mon: i32,
    pub tm_year: i32,
    pub tm_wday: i32,
    pub tm_yday: i32,
    pub tm_isdst: i32,
    pub tm_gmtoff: i64,
    pub tm_zone: *const u8,
}

static mut GM_TM: Tm = Tm {
    tm_sec: 0,
    tm_min: 0,
    tm_hour: 0,
    tm_mday: 1,
    tm_mon: 0,
    tm_year: 126, // 2026 - 1900
    tm_wday: 0,
    tm_yday: 0,
    tm_isdst: 0,
    tm_gmtoff: 0,
    tm_zone: c"UTC".as_ptr().cast::<u8>(),
};

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn gmtime(timer: *const i64) -> *mut Tm {
    if timer.is_null() {
        return core::ptr::null_mut();
    }
    crate::time::gmtime_r(timer, (&raw mut GM_TM).cast::<crate::time::Tm>()).cast::<Tm>()
}

/// modf: decompose float into integer and fractional parts.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn modf(x: f64, iptr: *mut f64) -> f64 {
    let trunc = x as i64 as f64;
    if !iptr.is_null() {
        *iptr = trunc;
    }
    x - trunc
}

/// ungetc: push a character back into a stream. No-op stub.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn ungetc(_c: i32, _stream: *mut u8) -> i32 {
    -1 // EOF — can't push back
}

// ==========================================================================
// Unwinding stubs for libstdc++ exception handling
// ==========================================================================

/// _Unwind_Resume_or_Rethrow — called by C++ exception rethrow.
/// In bare-metal, kill the thread.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "__wrap__Unwind_Resume_or_Rethrow")]
pub unsafe extern "C" fn c_abi_wrap_unwind_resume_or_rethrow(_exception: *mut u8) -> ! {
    crate::serial_log(b"_Unwind_Resume_or_Rethrow -- killing thread");
    crate::pthread::hr_kill_current_thread();
}

#[cfg(feature = "fake_js_stubs")]
mod servo_extras_js;
#[cfg(feature = "fake_js_stubs")]
pub use servo_extras_js::*;

#[cfg(feature = "fake_js_stubs")]
mod servo_extras_js_gc;
#[cfg(feature = "fake_js_stubs")]
pub use servo_extras_js_gc::*;
