//! Optional in-process HTTP route bridge forwarding `about:desktop`-authorized
//! `/api/kernel/app/flm-chat/*` requests to `libhros_flm.a`'s `hr_flm_dispatch_http`.
//!
//! Compiled as a zero-overhead no-op unless the optional `flm` Cargo feature is enabled.

#[cfg(feature = "flm")]
const FLM_APP_API_PREFIX: &str = "/api/kernel/app/flm-chat";

#[cfg(feature = "flm")]
fn is_local_gateway_authority(authority: &str) -> bool {
    matches!(
        authority,
        "10.0.2.2:18080"
            | "127.0.0.1:18080"
            | "localhost:18080"
            | "[::1]:18080"
            | "10.0.2.2"
            | "127.0.0.1"
            | "localhost"
            | "[::1]"
    )
}

#[cfg(feature = "flm")]
fn matches_flm_app_prefix(full_url: &str) -> bool {
    if full_url.is_empty() || full_url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return false;
    }
    let path_part = match full_url.split_once("://") {
        Some((scheme, after_scheme)) if !scheme.contains(['/', '?', '#']) => {
            if !scheme.eq_ignore_ascii_case("http") {
                return false;
            }
            match after_scheme.find('/') {
                Some(idx) if is_local_gateway_authority(&after_scheme[..idx]) => {
                    &after_scheme[idx..]
                }
                _ => return false,
            }
        }
        _ => full_url,
    };
    let path = match path_part.split(['?', '#']).next() {
        Some(p) => p,
        None => return false,
    };
    if path.contains("..")
        || path.contains("//")
        || path.contains('\\')
        || path.contains(';')
        || path.contains('%')
        || path.contains('\0')
        || path.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return false;
    }
    path == FLM_APP_API_PREFIX || path.starts_with("/api/kernel/app/flm-chat/")
}

/// Intercepts `/api/kernel/app/flm-chat/*` requests when the optional `flm` feature is enabled.
///
/// Returns `Some(written_bytes)` if handled locally by `hros-flm`, or `None` to fall through to
/// the standard `hr_http_request` transport.
///
/// # Safety
/// `buf_ptr..buf_ptr+buf_cap` must be valid and writable when non-null.
#[cfg(feature = "flm")]
pub(crate) unsafe fn dispatch(
    method: &str,
    full_url: &str,
    body: &[u8],
    buf_ptr: *mut u8,
    buf_cap: usize,
) -> Option<usize> {
    if buf_ptr.is_null() || buf_cap == 0 || !matches_flm_app_prefix(full_url) {
        return None;
    }
    extern "C" {
        fn hr_flm_dispatch_http(
            method_ptr: *const u8,
            method_len: usize,
            url_ptr: *const u8,
            url_len: usize,
            body_ptr: *const u8,
            body_len: usize,
            out_ptr: *mut u8,
            out_cap: usize,
        ) -> isize;
    }
    let rc = hr_flm_dispatch_http(
        method.as_ptr(),
        method.len(),
        full_url.as_ptr(),
        full_url.len(),
        body.as_ptr(),
        body.len(),
        buf_ptr,
        buf_cap,
    );
    if rc > 0 {
        Some(rc as usize)
    } else {
        None
    }
}

/// Zero-overhead fallback when the optional `flm` feature is disabled.
///
/// # Safety
/// No pointers are dereferenced.
#[cfg(not(feature = "flm"))]
pub(crate) unsafe fn dispatch(
    _method: &str,
    _full_url: &str,
    _body: &[u8],
    _buf_ptr: *mut u8,
    _buf_cap: usize,
) -> Option<usize> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "flm"))]
    #[test]
    fn disabled_feature_returns_none() {
        let mut buf = [0u8; 64];
        // SAFETY: `buf` is valid and writable.
        let res = unsafe {
            dispatch(
                "GET",
                "/api/kernel/app/flm-chat/status",
                b"",
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!(res, None);
    }

    #[cfg(feature = "flm")]
    #[no_mangle]
    pub unsafe extern "C" fn hr_flm_dispatch_http(
        _method_ptr: *const u8,
        _method_len: usize,
        _url_ptr: *const u8,
        _url_len: usize,
        _body_ptr: *const u8,
        _body_len: usize,
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> isize {
        let resp = b"HTTP/1.1 200 OK\r\n\r\n{}";
        let n = resp.len().min(out_cap);
        core::ptr::copy_nonoverlapping(resp.as_ptr(), out_ptr, n);
        n as isize
    }

    #[cfg(feature = "flm")]
    #[test]
    fn enabled_feature_scopes_prefix_and_dispatches() {
        assert!(matches_flm_app_prefix(
            "http://10.0.2.2:18080/api/kernel/app/flm-chat/status"
        ));
        assert!(matches_flm_app_prefix("/api/kernel/app/flm-chat"));
        assert!(!matches_flm_app_prefix("/api/kernel/proc/kill"));
        assert!(!matches_flm_app_prefix(
            "/api/kernel/app/flm-chat-other/status"
        ));
        assert!(!matches_flm_app_prefix(
            "/api/kernel/app/flm-chat/../../proc/kill"
        ));
        assert!(!matches_flm_app_prefix(
            "/api/kernel/app/flm-chat/%2e%2e/proc/kill"
        ));
        assert!(!matches_flm_app_prefix(
            "http://evil.example/api/kernel/app/flm-chat/status"
        ));
        assert!(!matches_flm_app_prefix(
            "http://user@10.0.2.2:18080/api/kernel/app/flm-chat/status"
        ));
        assert!(!matches_flm_app_prefix(
            "https://10.0.2.2:18080/api/kernel/app/flm-chat/status"
        ));
        assert!(!matches_flm_app_prefix(
            "//10.0.2.2:18080/api/kernel/app/flm-chat/status"
        ));
        assert!(!matches_flm_app_prefix("/api/kernel/app/flm-chat/status\n"));

        let mut buf = [0u8; 64];
        // SAFETY: `buf` is valid and writable.
        let hit = unsafe {
            dispatch(
                "GET",
                "http://10.0.2.2:18080/api/kernel/app/flm-chat/status",
                b"",
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!(hit, Some(21));
        assert_eq!(&buf[..21], b"HTTP/1.1 200 OK\r\n\r\n{}");

        // SAFETY: `buf` is valid and writable.
        let miss = unsafe {
            dispatch(
                "GET",
                "/api/kernel/status",
                b"",
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        assert_eq!(miss, None);
    }
}
