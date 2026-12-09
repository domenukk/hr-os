//! Extended `stdio` seeking, `#![no_std]` C `vsnprintf`/`snprintf` formatting, and numeric parsers.

use core::ffi::VaList;

use super::*;

/// # Safety
/// `stream` must be null, standard I/O, or a valid `FILE*` slot.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fseeko64(stream: *mut u8, offset: i64, whence: i32) -> i32 {
    let fd = file_to_fd(stream);
    if is_vfile_fd(fd) {
        if lseek(fd, offset, whence) >= 0 {
            return 0;
        }
        return -1;
    }
    0
}

/// # Safety
/// `stream` must be null, standard I/O, or a valid `FILE*` slot.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn ftello64(stream: *mut u8) -> i64 {
    let fd = file_to_fd(stream);
    if is_vfile_fd(fd) {
        return lseek(fd, 0, 1);
    }
    0
}

/// # Safety
/// Returns null (`EOF`) for unbuffered bare-metal streams.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fgets(_s: *mut u8, _size: i32, _stream: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// `stream` must be null, standard I/O, or a valid `FILE*` slot.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn feof(stream: *mut u8) -> i32 {
    let fd = file_to_fd(stream);
    if is_vfile_fd(fd) {
        let _vlock = VfilesLockGuard::acquire();
        let idx = vfile_idx(fd);
        if VFILES[idx].active {
            return (VFILES[idx].cursor >= VFILES[idx].len) as i32;
        }
    }
    1
}

/// # Safety
/// Safe C-ABI `ferror` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn ferror(_stream: *mut u8) -> i32 {
    0
}

/// # Safety
/// `stream` must be null, `stdin`/`stdout`/`stderr`, or a `FILE*` returned by `fopen`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fileno(stream: *mut u8) -> i32 {
    if stream == crate::stdout {
        FD_STDOUT
    } else if stream == crate::stderr {
        FD_STDERR
    } else if stream == crate::stdin {
        FD_STDIN
    } else {
        let fd = file_to_fd(stream);
        if fd >= 0 {
            return fd;
        }
        set_errno_ret(EBADF)
    }
}

/// # Safety
/// `stream` must be null, standard I/O, or a valid `FILE*` slot.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fseek(stream: *mut u8, offset: i64, whence: i32) -> i32 {
    fseeko64(stream, offset, whence)
}

/// # Safety
/// `stream` must be null, standard I/O, or a valid `FILE*` slot.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn ftell(stream: *mut u8) -> i64 {
    ftello64(stream)
}

/// # Safety
/// Safe no-op `clearerr` stub.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn clearerr(_stream: *mut u8) {}

/// # Safety
/// `stream` must be null, standard I/O, or a valid `FILE*` slot.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn rewind(stream: *mut u8) {
    let _rc = fseek(stream, 0, 0);
}

/// # Safety
/// Safe no-op `setvbuf` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setvbuf(_stream: *mut u8, _buf: *mut u8, _mode: i32, _size: usize) -> i32 {
    0
}

struct SnprintfSink {
    buf: *mut u8,
    cap: usize,
    total: usize,
}

impl SnprintfSink {
    #[inline]
    unsafe fn push_byte(&mut self, b: u8) {
        if !self.buf.is_null() && self.cap > 1 && self.total < self.cap - 1 {
            *self.buf.add(self.total) = b;
        }
        self.total = self.total.saturating_add(1);
    }

    #[inline]
    unsafe fn push_slice(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.push_byte(b);
        }
    }

    #[inline]
    unsafe fn finish(self) -> i32 {
        if !self.buf.is_null() && self.cap > 0 {
            let nul_pos = self.total.min(self.cap - 1);
            *self.buf.add(nul_pos) = 0;
        }
        self.total.min(i32::MAX as usize) as i32
    }
}

fn format_u64_radix(mut val: u64, radix: u32, upper: bool, scratch: &mut [u8; 24]) -> &[u8] {
    if val == 0 {
        scratch[0] = b'0';
        return &scratch[..1];
    }
    let digits = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut pos = scratch.len();
    let base = radix as u64;
    while val > 0 {
        pos -= 1;
        scratch[pos] = digits[(val % base) as usize];
        val /= base;
    }
    &scratch[pos..]
}

#[cfg(target_arch = "x86_64")]
#[repr(C)]
struct RawVaListTag {
    gp_offset: u32,
    fp_offset: u32,
    overflow_arg_area: *const u64,
    reg_save_area: *const u8,
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
struct RawVaListTag {
    stack: *const u64,
    gr_top: *const u8,
    vr_top: *const u8,
    gr_offs: i32,
    vr_offs: i32,
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[repr(C)]
struct RawVaListTag {
    ptr: *const u8,
}

const _: () = {
    assert!(core::mem::size_of::<VaList<'static>>() == core::mem::size_of::<RawVaListTag>());
};

#[inline]
unsafe fn va_next_u64(_ap: &mut VaList<'_>) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        let tag = &mut *(_ap as *mut VaList<'_> as *mut RawVaListTag);
        if tag.gp_offset <= 40 {
            let val = *(tag.reg_save_area.add(tag.gp_offset as usize) as *const u64);
            tag.gp_offset += 8;
            val
        } else {
            let val = *tag.overflow_arg_area;
            tag.overflow_arg_area = tag.overflow_arg_area.add(1);
            val
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let tag = &mut *(_ap as *mut VaList<'_> as *mut RawVaListTag);
        let offs = tag.gr_offs;
        if offs < 0 {
            tag.gr_offs = offs + 8;
            if tag.gr_offs <= 0 {
                return *(tag.gr_top.offset(offs as isize) as *const u64);
            }
        }
        let val = *tag.stack;
        tag.stack = tag.stack.add(1);
        val
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

#[derive(Clone, Copy)]
struct FmtSpec {
    left_align: bool,
    zero_pad: bool,
    plus_sign: bool,
    space_sign: bool,
    alt_prefix: bool,
    width: usize,
    precision: Option<usize>,
    len_rank: u8, // 0=int, 1=long/size_t, 2=long long
}

unsafe fn parse_fmt_spec(fmt: &[u8], idx: &mut usize, ap: &mut VaList<'_>) -> FmtSpec {
    let mut spec = FmtSpec {
        left_align: false,
        zero_pad: false,
        plus_sign: false,
        space_sign: false,
        alt_prefix: false,
        width: 0,
        precision: None,
        len_rank: 0,
    };
    while *idx < fmt.len() {
        match fmt[*idx] {
            b'-' => spec.left_align = true,
            b'0' => spec.zero_pad = true,
            b'+' => spec.plus_sign = true,
            b' ' => spec.space_sign = true,
            b'#' => spec.alt_prefix = true,
            _ => break,
        }
        *idx += 1;
    }
    if *idx < fmt.len() && fmt[*idx] == b'*' {
        *idx += 1;
        let w = va_next_u64(ap) as i32;
        if w < 0 {
            spec.left_align = true;
            spec.width = w.unsigned_abs() as usize;
        } else {
            spec.width = w as usize;
        }
    } else {
        while *idx < fmt.len() && fmt[*idx].is_ascii_digit() {
            spec.width = spec
                .width
                .saturating_mul(10)
                .saturating_add((fmt[*idx] - b'0') as usize);
            *idx += 1;
        }
    }
    if *idx < fmt.len() && fmt[*idx] == b'.' {
        *idx += 1;
        if *idx < fmt.len() && fmt[*idx] == b'*' {
            *idx += 1;
            let p = va_next_u64(ap) as i32;
            if p >= 0 {
                spec.precision = Some(p as usize);
            }
        } else {
            let mut prec = 0usize;
            while *idx < fmt.len() && fmt[*idx].is_ascii_digit() {
                prec = prec
                    .saturating_mul(10)
                    .saturating_add((fmt[*idx] - b'0') as usize);
                *idx += 1;
            }
            spec.precision = Some(prec);
        }
    }
    if *idx < fmt.len() {
        match fmt[*idx] {
            b'h' => {
                *idx += 1;
                if *idx < fmt.len() && fmt[*idx] == b'h' {
                    *idx += 1;
                }
            }
            b'l' => {
                *idx += 1;
                if *idx < fmt.len() && fmt[*idx] == b'l' {
                    *idx += 1;
                    spec.len_rank = 2;
                } else {
                    spec.len_rank = 1;
                }
            }
            b'z' | b't' => {
                *idx += 1;
                spec.len_rank = 1;
            }
            b'j' => {
                *idx += 1;
                spec.len_rank = 2;
            }
            _ => {}
        }
    }
    spec
}

unsafe fn emit_numeric_field(sink: &mut SnprintfSink, spec: FmtSpec, prefix: &[u8], digits: &[u8]) {
    let mut min_digits = 0usize;
    if let Some(p) = spec.precision {
        min_digits = p;
    }
    let zero_prec = min_digits.saturating_sub(digits.len());
    let content_len = prefix.len() + zero_prec + digits.len();
    let pad_len = spec.width.saturating_sub(content_len);
    let pad_zero = spec.zero_pad && !spec.left_align && spec.precision.is_none();

    if !spec.left_align && !pad_zero {
        for _ in 0..pad_len {
            sink.push_byte(b' ');
        }
    }
    sink.push_slice(prefix);
    if pad_zero {
        for _ in 0..pad_len {
            sink.push_byte(b'0');
        }
    }
    for _ in 0..zero_prec {
        sink.push_byte(b'0');
    }
    sink.push_slice(digits);
    if spec.left_align {
        for _ in 0..pad_len {
            sink.push_byte(b' ');
        }
    }
}

unsafe fn emit_cstr_field(sink: &mut SnprintfSink, spec: FmtSpec, ptr: *const u8) {
    let slice: &[u8] = if ptr.is_null() {
        let null_lit = b"(null)";
        let take = spec
            .precision
            .map_or(null_lit.len(), |p| p.min(null_lit.len()));
        &null_lit[..take]
    } else {
        let max_scan = match spec.precision {
            Some(p) => p,
            None => usize::MAX,
        };
        let mut slen = 0usize;
        while slen < max_scan && *ptr.add(slen) != 0 {
            slen += 1;
        }
        core::slice::from_raw_parts(ptr, slen)
    };
    let pad_len = spec.width.saturating_sub(slice.len());
    if !spec.left_align {
        for _ in 0..pad_len {
            sink.push_byte(b' ');
        }
    }
    sink.push_slice(slice);
    if spec.left_align {
        for _ in 0..pad_len {
            sink.push_byte(b' ');
        }
    }
}

unsafe fn dispatch_vsnprintf_conv(
    sink: &mut SnprintfSink,
    spec: FmtSpec,
    conv: u8,
    ap: &mut VaList<'_>,
) {
    let mut scratch = [0u8; 24];
    match conv {
        b'c' => {
            let ch = (va_next_u64(ap) & 0xFF) as u8;
            let pad = spec.width.saturating_sub(1);
            if !spec.left_align {
                for _ in 0..pad {
                    sink.push_byte(b' ');
                }
            }
            sink.push_byte(ch);
            if spec.left_align {
                for _ in 0..pad {
                    sink.push_byte(b' ');
                }
            }
        }
        b's' => emit_cstr_field(sink, spec, va_next_u64(ap) as usize as *const u8),
        b'd' | b'i' => {
            let raw = va_next_u64(ap);
            let signed: i64 = match spec.len_rank {
                0 => (raw as i32) as i64,
                1 => (raw as isize) as i64,
                _ => raw as i64,
            };
            let (prefix, mag): (&[u8], u64) = if signed < 0 {
                (b"-", signed.unsigned_abs())
            } else if spec.plus_sign {
                (b"+", signed as u64)
            } else if spec.space_sign {
                (b" ", signed as u64)
            } else {
                (b"", signed as u64)
            };
            let digits = if mag == 0 && spec.precision == Some(0) {
                &[][..]
            } else {
                format_u64_radix(mag, 10, false, &mut scratch)
            };
            emit_numeric_field(sink, spec, prefix, digits);
        }
        b'u' | b'x' | b'X' | b'o' => {
            let raw = va_next_u64(ap);
            let unsigned: u64 = match spec.len_rank {
                0 => (raw as u32) as u64,
                1 => (raw as usize) as u64,
                _ => raw,
            };
            let has_alt = spec.alt_prefix && unsigned != 0;
            let (radix, upper, alt): (u32, bool, &[u8]) = match conv {
                b'x' => (16, false, if has_alt { b"0x" } else { b"" }),
                b'X' => (16, true, if has_alt { b"0X" } else { b"" }),
                b'o' => (8, false, if has_alt { b"0" } else { b"" }),
                _ => (10, false, b""),
            };
            let digits = if unsigned == 0 && spec.precision == Some(0) {
                &[][..]
            } else {
                format_u64_radix(unsigned, radix, upper, &mut scratch)
            };
            emit_numeric_field(sink, spec, alt, digits);
        }
        b'p' => {
            let digits = format_u64_radix(va_next_u64(ap), 16, false, &mut scratch);
            emit_numeric_field(sink, spec, b"0x", digits);
        }
        other => {
            sink.push_byte(b'%');
            sink.push_byte(other);
        }
    }
}

unsafe fn format_vsnprintf_into(sink: &mut SnprintfSink, format: *const u8, mut ap: VaList<'_>) {
    let fmt_len = crate::string::strlen(format);
    let fmt = core::slice::from_raw_parts(format, fmt_len);
    let mut i = 0usize;

    while i < fmt.len() {
        if fmt[i] != b'%' {
            sink.push_byte(fmt[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= fmt.len() {
            break;
        }
        if fmt[i] == b'%' {
            sink.push_byte(b'%');
            i += 1;
            continue;
        }
        let spec = parse_fmt_spec(fmt, &mut i, &mut ap);
        if i >= fmt.len() {
            break;
        }
        let conv = fmt[i];
        i += 1;
        dispatch_vsnprintf_conv(sink, spec, conv, &mut ap);
    }
}

/// # Safety
/// `format`, when non-null, must be a valid NUL-terminated C format string matching `args`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn printf(format: *const u8, args: ...) -> i32 {
    vfprintf(crate::stdout, format, args)
}

/// # Safety
/// `format`, when non-null, must be a valid NUL-terminated C format string matching `args`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fprintf(stream: *mut u8, format: *const u8, args: ...) -> i32 {
    vfprintf(stream, format, args)
}

/// # Safety
/// `format`, when non-null, must be a valid NUL-terminated C format string matching `ap`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn vfprintf(stream: *mut u8, format: *const u8, ap: VaList<'_>) -> i32 {
    if format.is_null() {
        return 0;
    }
    let mut stack_buf = [0u8; 512];
    let total = vsnprintf(stack_buf.as_mut_ptr(), stack_buf.len(), format, ap);
    let written_len = (total.max(0) as usize).min(stack_buf.len() - 1);
    let slice = &stack_buf[..written_len];
    let is_stdout = stream == crate::stdout || stream == crate::stderr;
    if is_stdout && should_emit_serial_slice(slice) {
        crate::serial_write(slice);
    }
    total
}

/// Fortified `__vsnprintf_chk` enforcing `size <= maxlen` when `maxlen != usize::MAX`.
///
/// # Safety
/// `buf` must be writable for `size.min(maxlen)` bytes when non-null; `format` and `ap` must match.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __vsnprintf_chk(
    buf: *mut u8,
    size: usize,
    _flags: i32,
    maxlen: usize,
    format: *const u8,
    ap: VaList<'_>,
) -> i32 {
    if maxlen != usize::MAX && size > maxlen {
        if !buf.is_null() && maxlen > 0 {
            *buf = 0;
        }
        return set_errno_ret(ERANGE);
    }
    let eff_size = if maxlen != usize::MAX {
        size.min(maxlen)
    } else {
        size
    };
    vsnprintf(buf, eff_size, format, ap)
}

/// Formats `format` and `ap` into `buf[0..size]` with guaranteed NUL termination when `size > 0`.
///
/// # Safety
/// `buf`, when non-null and `size > 0`, must be writable for `size` bytes; `format` and `ap` must match.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn vsnprintf(
    buf: *mut u8,
    size: usize,
    format: *const u8,
    ap: VaList<'_>,
) -> i32 {
    if format.is_null() {
        if !buf.is_null() && size > 0 {
            *buf = 0;
        }
        return 0;
    }
    let mut sink = SnprintfSink {
        buf,
        cap: size,
        total: 0,
    };
    format_vsnprintf_into(&mut sink, format, ap);
    sink.finish()
}

/// Formats `format` and variadic `args` into `buf[0..size]`.
///
/// # Safety
/// `buf`, when non-null and `size > 0`, must be writable for `size` bytes; `format` and `args` must match.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn snprintf(buf: *mut u8, size: usize, format: *const u8, args: ...) -> i32 {
    vsnprintf(buf, size, format, args)
}

/// # Safety
/// Emits a single byte to the debug UART.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn putchar(c: i32) -> i32 {
    crate::serial_putchar(c as u8);
    c
}

/// # Safety
/// `s`, when non-null, must point to a NUL-terminated C string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn puts(s: *const u8) -> i32 {
    if !s.is_null() {
        crate::serial_write_cstr(s);
    }
    crate::serial_putchar(b'\n');
    0
}

/// # Safety
/// `s`, when non-null, must point to a NUL-terminated C string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn perror(s: *const u8) {
    if !s.is_null() {
        crate::serial_write_cstr(s);
        crate::serial_write(b": ");
    }
    crate::serial_write(b"error\r\n");
}

/// # Safety
/// Stub returning `-1` (parse failure).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __isoc23_sscanf(_s: *const u8, _format: *const u8, _args: ...) -> i32 {
    -1
}

/// # Safety
/// Same safety requirements as `strtol`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __isoc23_strtol(
    nptr: *const u8,
    endptr: *mut *const u8,
    base: i32,
) -> i64 {
    strtol(nptr, endptr, base)
}

/// # Safety
/// Same safety requirements as `strtoul`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __isoc23_strtoul(
    nptr: *const u8,
    endptr: *mut *const u8,
    base: i32,
) -> u64 {
    strtoul(nptr, endptr, base)
}

/// Minimal `strtol`: parses signed integers in base 8, 10, 16, or custom `2..=36`.
///
/// # Safety
/// `nptr`, if non-null, must be a NUL-terminated C string; `endptr`, if non-null, must be writable.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strtol(nptr: *const u8, endptr: *mut *const u8, base: i32) -> i64 {
    if nptr.is_null() {
        if !endptr.is_null() {
            *endptr = nptr;
        }
        return 0;
    }

    let mut p = nptr;
    while *p == b' ' || *p == b'\t' || *p == b'\n' || *p == b'\r' {
        p = p.add(1);
    }

    let negative = *p == b'-';
    if *p == b'+' || *p == b'-' {
        p = p.add(1);
    }

    let actual_base = if base == 0 {
        if *p == b'0' && (*p.add(1) == b'x' || *p.add(1) == b'X') {
            p = p.add(2);
            16
        } else if *p == b'0' {
            8
        } else {
            10
        }
    } else {
        if base == 16 && *p == b'0' && (*p.add(1) == b'x' || *p.add(1) == b'X') {
            p = p.add(2);
        }
        base as u64
    };

    let mut result: i64 = 0;
    loop {
        let c = *p;
        let digit = if c.is_ascii_digit() {
            (c - b'0') as u64
        } else if c.is_ascii_lowercase() {
            (c - b'a' + 10) as u64
        } else if c.is_ascii_uppercase() {
            (c - b'A' + 10) as u64
        } else {
            break;
        };
        if digit >= actual_base {
            break;
        }
        result = result
            .wrapping_mul(actual_base as i64)
            .wrapping_add(digit as i64);
        p = p.add(1);
    }

    if !endptr.is_null() {
        *endptr = p;
    }
    if negative {
        result.wrapping_neg()
    } else {
        result
    }
}

/// # Safety
/// Same safety requirements as `strtol`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strtoul(nptr: *const u8, endptr: *mut *const u8, base: i32) -> u64 {
    strtol(nptr, endptr, base) as u64
}

/// Minimal `strtod`: parses simple floating-point numbers.
///
/// # Safety
/// `nptr`, if non-null, must be a NUL-terminated C string; `endptr`, if non-null, must be writable.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strtod(nptr: *const u8, endptr: *mut *const u8) -> f64 {
    if nptr.is_null() {
        if !endptr.is_null() {
            *endptr = nptr;
        }
        return 0.0;
    }

    let mut p = nptr;
    while *p == b' ' || *p == b'\t' || *p == b'\n' {
        p = p.add(1);
    }

    let negative = *p == b'-';
    if *p == b'+' || *p == b'-' {
        p = p.add(1);
    }

    let mut result: f64 = 0.0;
    while (*p).is_ascii_digit() {
        result = result * 10.0 + (*p - b'0') as f64;
        p = p.add(1);
    }

    if *p == b'.' {
        p = p.add(1);
        let mut frac: f64 = 0.1;
        while (*p).is_ascii_digit() {
            result += (*p - b'0') as f64 * frac;
            frac *= 0.1;
            p = p.add(1);
        }
    }

    if *p == b'e' || *p == b'E' {
        p = p.add(1);
        let exp_neg = *p == b'-';
        if *p == b'+' || *p == b'-' {
            p = p.add(1);
        }
        let mut exp: i32 = 0;
        while (*p).is_ascii_digit() {
            exp = exp.saturating_mul(10).saturating_add((*p - b'0') as i32);
            p = p.add(1);
        }
        let power = libm::pow(10.0, if exp_neg { -(exp as f64) } else { exp as f64 });
        result *= power;
    }

    if !endptr.is_null() {
        *endptr = p;
    }
    if negative {
        -result
    } else {
        result
    }
}

/// # Safety
/// `nptr`, if non-null, must point to a NUL-terminated C string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn atoi(nptr: *const u8) -> i32 {
    strtol(nptr, core::ptr::null_mut(), 10) as i32
}

/// # Safety
/// `s`, `delim`, and `saveptr` must obey POSIX `strtok_r` pointer validity rules.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn strtok_r(s: *mut u8, delim: *const u8, saveptr: *mut *mut u8) -> *mut u8 {
    let mut token = if s.is_null() {
        if saveptr.is_null() {
            return core::ptr::null_mut();
        }
        *saveptr
    } else {
        s
    };

    if token.is_null() || delim.is_null() {
        return core::ptr::null_mut();
    }

    while *token != 0 && is_delim(*token, delim) {
        token = token.add(1);
    }

    if *token == 0 {
        if !saveptr.is_null() {
            *saveptr = core::ptr::null_mut();
        }
        return core::ptr::null_mut();
    }

    let start = token;
    while *token != 0 && !is_delim(*token, delim) {
        token = token.add(1);
    }

    if *token != 0 {
        *token = 0;
        token = token.add(1);
    }

    if !saveptr.is_null() {
        *saveptr = token;
    }
    start
}

unsafe fn is_delim(c: u8, delim: *const u8) -> bool {
    let mut d = delim;
    while *d != 0 {
        if c == *d {
            return true;
        }
        d = d.add(1);
    }
    false
}

pub(crate) fn lookup_virtual_proc_sys_dev(path: &[u8]) -> Option<&'static [u8]> {
    if path == b"/proc/self/cgroup" {
        Some(b"0::/\n")
    } else if path == b"/proc/self/mountinfo" {
        Some(b"1 1 0:1 / / rw,relatime - exfat /dev/sda rw\n")
    } else if path.ends_with(b"cpu.max") {
        Some(b"max 100000\n")
    } else if path == b"/proc/sys/vm/overcommit_memory" {
        Some(b"0\n")
    } else if path == b"/sys/kernel/mm/transparent_hugepage/enabled" {
        Some(b"always [madvise] never\n")
    } else if path == b"/sys/kernel/mm/transparent_hugepage/defrag" {
        Some(b"always defer [madvise] never\n")
    } else if path == b"/proc/meminfo" {
        Some(b"MemTotal: 4194304 kB\nMemFree: 4000000 kB\n")
    } else if path == b"/proc/cpuinfo" {
        Some(b"processor\t: 0\nmodel name\t: HR-OS Virtual CPU\n")
    } else if path == b"/dev/null" {
        Some(b"")
    } else {
        None
    }
}

pub(crate) fn lookup_embedded_font(path: &[u8]) -> Option<&'static [u8]> {
    static DEJAVU_SANS: &[u8] = include_bytes!(env!("HROS_DEJAVU_SANS_TTF"));
    static DEJAVU_SERIF: &[u8] = include_bytes!(env!("HROS_DEJAVU_SERIF_TTF"));
    static DEJAVU_SANS_MONO: &[u8] = include_bytes!(env!("HROS_DEJAVU_MONO_TTF"));

    if path.ends_with(b"DejaVuSansMono.ttf") {
        Some(DEJAVU_SANS_MONO)
    } else if path.ends_with(b"DejaVuSerif.ttf") {
        Some(DEJAVU_SERIF)
    } else if path.ends_with(b"DejaVuSans.ttf") || path.ends_with(b".ttf") {
        Some(DEJAVU_SANS)
    } else {
        None
    }
}
