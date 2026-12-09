//! Ring-3 / EL0t `HROS_SYS_AVF_HTTP_FETCH` (`0x1010`) syscall client for `servo_user` builds
//! running under Android AVF / pKVM (where `virtio-vsock` provides the host Wi-Fi bridge).

#[cfg(all(
    not(test),
    feature = "servo_user",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
use libhr_common::syscall::{Ring3AvfHttpReq, HROS_SYS_AVF_HTTP_FETCH};

#[cfg(all(
    not(test),
    feature = "servo_user",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const HTTP_METHOD_GET: &[u8] = b"GET";
#[cfg(all(
    not(test),
    feature = "servo_user",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MIN_HTTP_URL_BYTES: usize = 7;
#[cfg(all(
    not(test),
    feature = "servo_user",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const DEFAULT_HTTP_OK_STATUS: u16 = 200;

#[cfg(all(
    not(test),
    feature = "servo_user",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const AVF_ERR_ENOSYS: i64 = -38;

/// Attempts an HTTP/HTTPS `GET` fetch via `HROS_SYS_AVF_HTTP_FETCH` when compiled in `servo_user`
/// mode and executing on Android AVF. Returns `None` ONLY on non-AVF platforms (`-ENOSYS`) so
/// AVF fetch timeouts/404s/oversized payloads never fall through to Ring-0 x86 socket memory.
#[cfg(all(
    not(test),
    feature = "servo_user",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[inline]
pub(super) unsafe fn try_avf_http_fetch(
    method: &[u8],
    url_slice: &[u8],
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> Option<(usize, u16)> {
    if !method.eq_ignore_ascii_case(HTTP_METHOD_GET)
        || url_slice.len() < MIN_HTTP_URL_BYTES
        || out_buf_max == 0
    {
        #[cfg(target_arch = "aarch64")]
        {
            return Some((0, 0));
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            return None;
        }
    }
    let mut req = Ring3AvfHttpReq {
        url_ptr: url_slice.as_ptr() as u64,
        url_len: url_slice.len() as u64,
        out_ptr: out_buf as u64,
        out_cap: out_buf_max as u64,
        preserve_headers: u32::from(preserve_response_headers),
        out_status_code: 0,
    };
    let rc: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        inlateout("rax") HROS_SYS_AVF_HTTP_FETCH => rc,
        in("rdi") (&raw mut req) as usize,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") HROS_SYS_AVF_HTTP_FETCH,
        inlateout("x0") (&raw mut req) as i64 => rc,
        options(nostack),
    );
    if rc > 0 {
        let status = if req.out_status_code > 0 {
            req.out_status_code as u16
        } else {
            DEFAULT_HTTP_OK_STATUS
        };
        Some((rc as usize, status))
    } else if rc == AVF_ERR_ENOSYS {
        #[cfg(target_arch = "aarch64")]
        {
            Some((0, 0))
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            None
        }
    } else {
        let status = if req.out_status_code > 0 {
            req.out_status_code as u16
        } else {
            0
        };
        Some((0, status))
    }
}

#[cfg(not(all(
    not(test),
    feature = "servo_user",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[inline]
pub(super) unsafe fn try_avf_http_fetch(
    _method: &[u8],
    _url_slice: &[u8],
    _preserve_response_headers: bool,
    _out_buf: *mut u8,
    _out_buf_max: usize,
) -> Option<(usize, u16)> {
    None
}
