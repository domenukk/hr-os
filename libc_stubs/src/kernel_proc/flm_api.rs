//! Optional in-process `/api/kernel/app/flm-chat/*` bridge inside `libc_stubs` when linked with
//! `libhros_flm.a` (`--features flm_user`).
//!
//! Invoked strictly after `net_http_fetch` has verified a local kernel API host and trusted
//! `about:desktop` origin/method headers (`extra_headers_allow_kernel_api_request`).

fn is_flm_chat_kernel_path(eff_path: &[u8]) -> bool {
    let trimmed = match eff_path.strip_prefix(b"/") {
        Some(rest) => rest,
        None => eff_path,
    };
    let route_part = match trimmed.iter().position(|&b| b == b'?' || b == b'#') {
        Some(idx) => &trimmed[..idx],
        None => trimmed,
    };
    if route_part.contains(&b'%')
        || route_part.contains(&b'\\')
        || route_part.contains(&b';')
        || route_part.iter().any(|&b| b <= b' ' || b == 0x7f)
        || route_part.windows(2).any(|w| w == b".." || w == b"//")
    {
        return false;
    }
    route_part == b"api/kernel/app/flm-chat" || route_part.starts_with(b"api/kernel/app/flm-chat/")
}

fn strip_http_headers(resp: &[u8]) -> &[u8] {
    match resp.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(idx) => &resp[idx + 4..],
        None => resp,
    }
}

/// Dispatches `/api/kernel/app/flm-chat/*` into `out_buf` when `flm_user` is enabled.
///
/// # Safety
/// `out_buf..out_buf+out_buf_max` must be writable.
#[cfg(feature = "flm_user")]
pub unsafe fn try_serve_flm_kernel_api(
    method: &[u8],
    eff_path: &[u8],
    req_body: &[u8],
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> Option<usize> {
    if out_buf.is_null() || out_buf_max == 0 || !is_flm_chat_kernel_path(eff_path) {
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
    let mut normalized = alloc::vec::Vec::with_capacity(eff_path.len() + 1);
    if !eff_path.starts_with(b"/") {
        normalized.push(b'/');
    }
    normalized.extend_from_slice(eff_path);

    let scratch_cap = out_buf_max.clamp(8192, 256 * 1024);
    let mut scratch = alloc::vec![0u8; scratch_cap];
    let rc = hr_flm_dispatch_http(
        method.as_ptr(),
        method.len(),
        normalized.as_ptr(),
        normalized.len(),
        req_body.as_ptr(),
        req_body.len(),
        scratch.as_mut_ptr(),
        scratch.len(),
    );
    if rc <= 0 {
        return None;
    }
    let full = &scratch[..(rc as usize).min(scratch.len())];
    let payload = if preserve_response_headers {
        full
    } else {
        strip_http_headers(full)
    };
    let copy_len = payload.len().min(out_buf_max);
    let dst = core::slice::from_raw_parts_mut(out_buf, out_buf_max);
    dst[..copy_len].copy_from_slice(&payload[..copy_len]);
    if copy_len < out_buf_max {
        dst[copy_len] = 0;
    }
    Some(copy_len)
}

/// Zero-overhead no-op when `flm_user` is not enabled.
///
/// # Safety
/// No pointers are dereferenced.
#[cfg(not(feature = "flm_user"))]
pub unsafe fn try_serve_flm_kernel_api(
    _method: &[u8],
    eff_path: &[u8],
    _req_body: &[u8],
    _preserve_response_headers: bool,
    _out_buf: *mut u8,
    _out_buf_max: usize,
) -> Option<usize> {
    let _matched = is_flm_chat_kernel_path(eff_path);
    let _body = strip_http_headers(b"");
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "flm_user")]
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
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}";
        let n = resp.len().min(out_cap);
        core::ptr::copy_nonoverlapping(resp.as_ptr(), out_ptr, n);
        n as isize
    }

    #[test]
    fn flm_chat_kernel_path_filter_rejects_traversal_and_control_bytes() {
        assert!(is_flm_chat_kernel_path(b"/api/kernel/app/flm-chat/status"));
        assert!(is_flm_chat_kernel_path(
            b"api/kernel/app/flm-chat/models?limit=5"
        ));
        assert!(is_flm_chat_kernel_path(b"/api/kernel/app/flm-chat"));
        assert!(!is_flm_chat_kernel_path(b"/api/kernel/proc/kill"));
        assert!(!is_flm_chat_kernel_path(
            b"/api/kernel/app/flm-chat-evil/status"
        ));
        assert!(!is_flm_chat_kernel_path(
            b"/api/kernel/app/flm-chat/../../proc/kill"
        ));
        assert!(!is_flm_chat_kernel_path(
            b"/api/kernel/app/flm-chat/%2e%2e/proc/kill"
        ));
        assert!(!is_flm_chat_kernel_path(
            b"/api/kernel/app/flm-chat//status"
        ));
        assert!(!is_flm_chat_kernel_path(
            b"/api/kernel/app/flm-chat/\\status"
        ));
        assert!(!is_flm_chat_kernel_path(
            b"/api/kernel/app/flm-chat/;v=1/status"
        ));
        assert!(!is_flm_chat_kernel_path(
            b"/api/kernel/app/flm-chat/\0status"
        ));
        assert!(!is_flm_chat_kernel_path(
            b"/api/kernel/app/flm-chat/status\r\n"
        ));
        assert_eq!(
            strip_http_headers(b"HTTP/1.1 200 OK\r\n\r\n{\"a\":1}"),
            b"{\"a\":1}"
        );
    }

    #[cfg(feature = "flm_user")]
    #[test]
    fn flm_user_dispatch_preserves_or_strips_http_headers() {
        let mut buf = [0u8; 256];
        // SAFETY: `buf` is valid writable stack storage.
        unsafe {
            let full_n = try_serve_flm_kernel_api(
                b"GET",
                b"/api/kernel/app/flm-chat/status",
                b"",
                true,
                buf.as_mut_ptr(),
                buf.len(),
            )
            .expect("full HTTP response");
            assert!(buf[..full_n].starts_with(b"HTTP/1.1 200 OK\r\n"));

            let body_n = try_serve_flm_kernel_api(
                b"GET",
                b"api/kernel/app/flm-chat/status",
                b"",
                false,
                buf.as_mut_ptr(),
                buf.len(),
            )
            .expect("stripped JSON body");
            assert_eq!(&buf[..body_n], b"{\"ok\":true}");
            assert_eq!(buf[body_n], 0);

            assert_eq!(
                try_serve_flm_kernel_api(
                    b"GET",
                    b"/api/kernel/proc/kill",
                    b"",
                    true,
                    buf.as_mut_ptr(),
                    buf.len(),
                ),
                None
            );
        }
    }
}
