//! Console I/O wrappers: print, print_num, readline.
//!
//! These wrap `sys_read(0, ...)` and `sys_write(1, ...)` for stdin/stdout.

use crate::syscall::{syscall3, SYS_WRITE};

/// Print a null-terminated string to stdout (fd=1).
///
/// # Safety
/// `s` must be null or point to a valid null-terminated byte string.
#[no_mangle]
pub unsafe extern "C" fn hr_user_print(s: *const u8) {
    if s.is_null() {
        return;
    }
    let mut len: i64 = 0;
    while *s.add(len as usize) != 0 {
        len += 1;
    }
    if len > 0 {
        syscall3(SYS_WRITE, 1, s as i64, len);
    }
}

/// Write `len` raw bytes from `buf` to stdout (`fd = 1`).
///
/// # Safety
/// `buf` must be null or point to at least `len` readable bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_print_bytes(buf: *const u8, len: i64) {
    if !buf.is_null() && len > 0 {
        syscall3(SYS_WRITE, 1, buf as i64, len);
    }
}

/// Read a monotonic hardware tick counter (`rdtsc` on x86_64, `cntvct_el0` on AArch64).
///
/// # Safety
/// Safe to invoke from Ring 3 or Ring 0 on x86_64 and AArch64.
#[no_mangle]
pub unsafe extern "C" fn hr_user_get_ticks() -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        core::arch::x86_64::_rdtsc() as i64
    }
    #[cfg(target_arch = "aarch64")]
    {
        let cnt: u64;
        core::arch::asm!("mrs {}, cntvct_el0", out(reg) cnt, options(nomem, nostack, preserves_flags));
        cnt as i64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

/// Formats a signed 64-bit decimal integer into the tail of `buf` with zero NUL padding.
#[inline]
fn format_i64_decimal(val: i64, buf: &mut [u8; 21]) -> &[u8] {
    let mut pos = buf.len();
    let negative = val < 0;
    let mut v = val.unsigned_abs();

    if v == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while v > 0 {
            pos -= 1;
            buf[pos] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    if negative {
        pos -= 1;
        buf[pos] = b'-';
    }
    &buf[pos..]
}

/// Print a decimal integer to stdout.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_WRITE` (`int 0x80` / `svc #0`) is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_user_print_num(val: i64) {
    let mut buf = [0u8; 21]; // enough for i64::MIN ("-9223372036854775808")
    let formatted = format_i64_decimal(val, &mut buf);
    syscall3(
        SYS_WRITE,
        1,
        formatted.as_ptr() as i64,
        formatted.len() as i64,
    );
}

#[cfg(test)]
mod tests {
    use super::format_i64_decimal;

    #[test]
    fn test_format_i64_decimal_exact_without_nul_bytes() {
        let mut buf = [0u8; 21];
        assert_eq!(format_i64_decimal(0, &mut buf), b"0");
        assert_eq!(format_i64_decimal(5, &mut buf), b"5");
        assert_eq!(format_i64_decimal(-5, &mut buf), b"-5");
        assert_eq!(
            format_i64_decimal(i64::MAX, &mut buf),
            b"9223372036854775807"
        );
        assert_eq!(
            format_i64_decimal(i64::MIN, &mut buf),
            b"-9223372036854775808"
        );
    }
}
