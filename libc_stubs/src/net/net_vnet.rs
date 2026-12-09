//! Virtual Network (`VNET`, fd range `20000..21023`) HTTP fallback sockets and origin-gated routing.

use alloc::vec;
use alloc::vec::Vec;

use super::*;
pub use crate::kernel_proc::{
    format_kernel_status_json, handle_kernel_api_path, kernel_proc_kill, kernel_proc_set_state,
    kernel_proc_spawn,
};

pub(crate) const VNET_BASE: i32 = 20000;
pub(crate) const MAX_VNET: usize = 1024;

static NEXT_VNET_GEN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

pub(super) struct VNetSocket {
    pub(super) active: bool,
    pub(super) connected: bool,
    pub(super) dispatching: bool,
    pub(super) gen: u64,
    pub(super) req_buf: Vec<u8>,
    pub(super) resp_buf: *mut u8,
    pub(super) resp_len: usize,
    pub(super) resp_cursor: usize,
}

impl VNetSocket {
    const fn empty() -> Self {
        Self {
            active: false,
            connected: false,
            dispatching: false,
            gen: 0,
            req_buf: Vec::new(),
            resp_buf: core::ptr::null_mut(),
            resp_len: 0,
            resp_cursor: 0,
        }
    }

    fn reset(&mut self) {
        self.active = false;
        self.connected = false;
        self.dispatching = false;
        self.gen = 0;
        self.req_buf.clear();
        self.resp_buf = core::ptr::null_mut();
        self.resp_len = 0;
        self.resp_cursor = 0;
    }
}

pub(super) static mut VNET_SOCKETS: Vec<VNetSocket> = Vec::new();

#[inline]
unsafe fn vnet_sock_ref_locked(fd: i32) -> Option<&'static VNetSocket> {
    if fd < VNET_BASE || fd >= VNET_BASE + MAX_VNET as i32 {
        return None;
    }
    let idx = (fd - VNET_BASE) as usize;
    crate::static_ref(&raw const VNET_SOCKETS).get(idx)
}

#[inline]
unsafe fn vnet_sock_mut_locked(fd: i32) -> Option<&'static mut VNetSocket> {
    if fd < VNET_BASE || fd >= VNET_BASE + MAX_VNET as i32 {
        return None;
    }
    let idx = (fd - VNET_BASE) as usize;
    crate::static_mut(&raw mut VNET_SOCKETS).get_mut(idx)
}

/// Returns `true` when `fd` is an allocated, active VNET socket.
///
/// # Safety
/// Serializes reads of `VNET_SOCKETS` under `VNET_SOCKETS_LOCK`.
pub(super) unsafe fn vnet_is_active(fd: i32) -> bool {
    let _lock = lock_vnet_sockets();
    match vnet_sock_ref_locked(fd) {
        Some(s) => s.active,
        None => false,
    }
}

/// Returns `true` when `fd` is an active VNET socket with unread response bytes.
///
/// # Safety
/// Serializes reads of `VNET_SOCKETS` under `VNET_SOCKETS_LOCK`.
pub unsafe fn vnet_has_data(fd: i32) -> bool {
    let _lock = lock_vnet_sockets();
    match vnet_sock_ref_locked(fd) {
        Some(s) => s.active && !s.resp_buf.is_null() && s.resp_cursor < s.resp_len,
        None => false,
    }
}

/// Returns `true` when `fd` is a connected VNET socket.
///
/// # Safety
/// Serializes reads of `VNET_SOCKETS` under `VNET_SOCKETS_LOCK`.
pub unsafe fn vnet_is_connected(fd: i32) -> bool {
    let _lock = lock_vnet_sockets();
    match vnet_sock_ref_locked(fd) {
        Some(s) => s.active && s.connected,
        None => false,
    }
}

/// Closes a VNET socket and frees any buffered response allocation.
///
/// # Safety
/// Serializes `VNET_SOCKETS` updates under `VNET_SOCKETS_LOCK` and frees `resp_buf` outside the lock.
pub unsafe fn vnet_close(fd: i32) -> i32 {
    let (found, old_buf) = {
        let _lock = lock_vnet_sockets();
        if let Some(sock) = vnet_sock_mut_locked(fd) {
            let buf = if sock.active {
                let p = sock.resp_buf;
                sock.reset();
                p
            } else {
                core::ptr::null_mut()
            };
            (true, buf)
        } else {
            (false, core::ptr::null_mut())
        }
    };
    if !old_buf.is_null() {
        crate::memory::free(old_buf);
    }
    if found {
        0
    } else {
        -1
    }
}

/// Allocates a free VNET socket descriptor (`20000..21023`).
///
/// # Safety
/// Serializes mutations to `VNET_SOCKETS` under `VNET_SOCKETS_LOCK`.
pub unsafe fn vnet_socket() -> i32 {
    let allocated = {
        let _lock = lock_vnet_sockets();
        let sockets = crate::static_mut(&raw mut VNET_SOCKETS);
        let mut reused_fd = None;
        let new_gen = NEXT_VNET_GEN.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        for (i, sock) in sockets.iter_mut().enumerate() {
            if !sock.active {
                sock.reset();
                sock.active = true;
                sock.gen = new_gen;
                reused_fd = Some(VNET_BASE + i as i32);
                break;
            }
        }
        if let Some(fd) = reused_fd {
            Some(fd)
        } else if sockets.len() < MAX_VNET {
            let idx = sockets.len();
            let mut s = VNetSocket::empty();
            s.active = true;
            s.gen = new_gen;
            sockets.push(s);
            Some(VNET_BASE + idx as i32)
        } else {
            None
        }
    };
    match allocated {
        Some(fd) => {
            crate::serial_log(b"[VNET] Created virtual network socket\r\n");
            fd
        }
        None => set_errno_ret(EMFILE),
    }
}

/// Marks VNET socket `fd` connected.
///
/// # Safety
/// Serializes mutations to `VNET_SOCKETS` under `VNET_SOCKETS_LOCK`.
pub unsafe fn vnet_connect(fd: i32) -> i32 {
    let ok = {
        let _lock = lock_vnet_sockets();
        if let Some(sock) = vnet_sock_mut_locked(fd) {
            if sock.active {
                sock.connected = true;
                true
            } else {
                false
            }
        } else {
            false
        }
    };
    if ok {
        crate::serial_log(b"[VNET] Connected socket to remote online web endpoint\r\n");
        0
    } else {
        set_errno_ret(EBADF)
    }
}

#[inline]
fn has_ascii_ctl(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b <= 0x1F || b == 0x7F)
}

unsafe fn build_vnet_response(status_prefix: &[u8], body: &[u8]) -> (*mut u8, usize) {
    let mut nbuf = [0u8; 10];
    let cl_s = crate::format_u32(body.len() as u32, &mut nbuf);
    let suffix = b"\r\nConnection: close\r\n\r\n";
    let Some(hdr_len) = status_prefix
        .len()
        .checked_add(cl_s.len())
        .and_then(|v| v.checked_add(suffix.len()))
    else {
        return (core::ptr::null_mut(), 0);
    };
    let mut hdr_buf = alloc::vec::Vec::new();
    if try_reserve_net_vec(&mut hdr_buf, hdr_len).is_none() {
        return (core::ptr::null_mut(), 0);
    }
    hdr_buf.extend_from_slice(status_prefix);
    hdr_buf.extend_from_slice(cl_s);
    hdr_buf.extend_from_slice(suffix);
    let Some(total_len) = hdr_buf.len().checked_add(body.len()) else {
        return (core::ptr::null_mut(), 0);
    };
    let resp_ptr = crate::memory::malloc(total_len);
    if !resp_ptr.is_null() {
        core::ptr::copy_nonoverlapping(hdr_buf.as_ptr(), resp_ptr, hdr_buf.len());
        if !body.is_empty() {
            core::ptr::copy_nonoverlapping(body.as_ptr(), resp_ptr.add(hdr_buf.len()), body.len());
        }
        (resp_ptr, total_len)
    } else {
        (core::ptr::null_mut(), 0)
    }
}

const VNET_JSONP_MAX_URL_BYTES: usize = 4096;
const VNET_JSONP_FETCH_BUF_BYTES: usize = 2 * 1024 * 1024;
const VNET_JSONP_EXTERNAL_HDRS: &[u8] = b"Sec-Fetch-Site: cross-site\r\n";

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_query_param_decoded(
    pq: &[u8],
    key: &[u8],
    max_len: usize,
) -> Option<alloc::vec::Vec<u8>> {
    let q_pos = pq.iter().position(|&b| b == b'?')?;
    let query = &pq[q_pos + 1..];
    for pair in query.split(|&b| b == b'&') {
        let Some(eq) = pair.iter().position(|&b| b == b'=') else {
            continue;
        };
        if &pair[..eq] != key {
            continue;
        }
        let raw_val = &pair[eq + 1..];
        let mut out = alloc::vec::Vec::new();
        let mut i = 0usize;
        while i < raw_val.len() && out.len() < max_len {
            if raw_val[i] == b'%' && i + 2 < raw_val.len() {
                if let (Some(hi), Some(lo)) = (
                    decode_hex_nibble(raw_val[i + 1]),
                    decode_hex_nibble(raw_val[i + 2]),
                ) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
            out.push(if raw_val[i] == b'+' { b' ' } else { raw_val[i] });
            i += 1;
        }
        return Some(out);
    }
    None
}

fn append_json_escaped_script_safe(out: &mut alloc::vec::Vec<u8>, raw: &[u8]) {
    let text = alloc::string::String::from_utf8_lossy(raw);
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '<' => out.extend_from_slice(b"\\u003c"),
            '>' => out.extend_from_slice(b"\\u003e"),
            '&' => out.extend_from_slice(b"\\u0026"),
            '\u{2028}' => out.extend_from_slice(b"\\u2028"),
            '\u{2029}' => out.extend_from_slice(b"\\u2029"),
            c if (c as u32) < 0x20 => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let byte = c as u8;
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(byte >> 4) as usize],
                    HEX[(byte & 0x0f) as usize],
                ]);
            }
            other => {
                let mut utf8 = [0u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut utf8).as_bytes());
            }
        }
    }
}

fn parse_http_status_and_body(raw_resp: &[u8]) -> Option<(u16, &[u8])> {
    let hdr_end = raw_resp.windows(4).position(|w| w == b"\r\n\r\n")?;
    let status_line_end = match raw_resp[..hdr_end].windows(2).position(|w| w == b"\r\n") {
        Some(pos) => pos,
        None => hdr_end,
    };
    let status_line = &raw_resp[..status_line_end];
    let sp = status_line.iter().position(|&b| b == b' ')?;
    let code_bytes = status_line.get(sp + 1..sp + 4)?;
    if !code_bytes.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status = u16::from(code_bytes[0] - b'0') * 100
        + u16::from(code_bytes[1] - b'0') * 10
        + u16::from(code_bytes[2] - b'0');
    Some((status, &raw_resp[hdr_end + 4..]))
}

const VNET_JSONP_MAX_CT_BYTES: usize = 256;
const VNET_JSONP_MAX_BODY_B64_BYTES: usize = 1024 * 1024;

fn decode_base64url_bytes(input: &[u8]) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec::Vec::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        if b == b'=' {
            break;
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

unsafe fn build_vnet_jsonp_request_params(
    pq: &[u8],
) -> Option<(&'static [u8], alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> {
    let method: &'static [u8] = match extract_query_param_decoded(pq, b"method", 16) {
        Some(m) if m.eq_ignore_ascii_case(b"POST") => b"POST",
        Some(m) if m.eq_ignore_ascii_case(b"HEAD") => b"HEAD",
        Some(m) if m.eq_ignore_ascii_case(b"GET") || m.is_empty() => b"GET",
        Some(_) => return None,
        None => b"GET",
    };
    let mut hdrs = alloc::vec::Vec::from(VNET_JSONP_EXTERNAL_HDRS);
    if let Some(ct) = extract_query_param_decoded(pq, b"ct", VNET_JSONP_MAX_CT_BYTES) {
        if !ct.is_empty() && !has_ascii_ctl(&ct) {
            hdrs.extend_from_slice(b"Content-Type: ");
            hdrs.extend_from_slice(&ct);
            hdrs.extend_from_slice(b"\r\n");
        } else if !ct.is_empty() {
            return None;
        }
    }
    let body = if method == b"POST" {
        match extract_query_param_decoded(pq, b"body_b64", VNET_JSONP_MAX_BODY_B64_BYTES) {
            Some(raw_b64) if !raw_b64.is_empty() => decode_base64url_bytes(&raw_b64)?,
            _ => alloc::vec::Vec::new(),
        }
    } else {
        alloc::vec::Vec::new()
    };
    Some((method, hdrs, body))
}

unsafe fn build_vnet_jsonp_error_response(cb: &[u8], err_msg: &[u8]) -> (*mut u8, usize) {
    let mut js = alloc::vec::Vec::new();
    let cap = cb
        .len()
        .saturating_mul(2)
        .saturating_add(err_msg.len())
        .saturating_add(96);
    if try_reserve_net_vec(&mut js, cap).is_none() {
        return (core::ptr::null_mut(), 0);
    }
    js.extend_from_slice(b"window[\"");
    js.extend_from_slice(cb);
    js.extend_from_slice(b"\"]&&window[\"");
    js.extend_from_slice(cb);
    js.extend_from_slice(b"\"]({\"status\":502,\"error\":\"");
    append_json_escaped_script_safe(&mut js, err_msg);
    js.extend_from_slice(b"\",\"body\":\"\"});\n");
    build_vnet_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\nContent-Length: ",
        &js,
    )
}

unsafe fn try_live_vnet_jsonp_fetch(pq: &[u8], cb: &[u8]) -> Option<(*mut u8, usize)> {
    let target_url = extract_query_param_decoded(pq, b"url", VNET_JSONP_MAX_URL_BYTES)?;
    let parsed = parse_http_or_https_url(&target_url)?;
    if is_any_local_redirect_host(parsed.host) {
        return None;
    }
    let (method, extra_hdrs, req_body) = build_vnet_jsonp_request_params(pq)?;
    let mut raw_buf = alloc::vec::Vec::new();
    try_reserve_net_vec(&mut raw_buf, VNET_JSONP_FETCH_BUF_BYTES)?;
    raw_buf.resize(VNET_JSONP_FETCH_BUF_BYTES, 0);
    let mut meta = HttpResponseMeta::new();
    let n = {
        let _active_guard = ActiveFetchGuard::enter();
        hr_http_request_unlocked(
            method,
            &target_url,
            &extra_hdrs,
            &req_body,
            raw_buf.as_mut_ptr(),
            raw_buf.len(),
            &mut meta,
        )
    };
    if n == 0 || n > raw_buf.len() {
        return Some(build_vnet_jsonp_error_response(
            cb,
            last_net_fetch_err().as_user_message(),
        ));
    }
    let (status_code, body_bytes) = parse_http_status_and_body(&raw_buf[..n])?;
    let meta_final = meta.final_url_slice();
    let final_url = if !meta_final.is_empty() {
        meta_final
    } else {
        &target_url[..]
    };
    let mut js = alloc::vec::Vec::new();
    try_reserve_net_vec(
        &mut js,
        body_bytes
            .len()
            .saturating_add(final_url.len())
            .saturating_add(256),
    )?;
    js.extend_from_slice(b"window[\"");
    js.extend_from_slice(cb);
    js.extend_from_slice(b"\"]&&window[\"");
    js.extend_from_slice(cb);
    js.extend_from_slice(b"\"](");
    js.extend_from_slice(b"{\"status\":");
    let mut sbuf = [0u8; 10];
    js.extend_from_slice(crate::format_u32(u32::from(status_code), &mut sbuf));
    js.extend_from_slice(b",\"final_url\":\"");
    append_json_escaped_script_safe(&mut js, final_url);
    js.extend_from_slice(b"\",\"body\":\"");
    append_json_escaped_script_safe(&mut js, body_bytes);
    js.extend_from_slice(b"\"});\n");
    Some(build_vnet_response(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\nContent-Length: ",
        &js,
    ))
}

unsafe fn build_vnet_direct_proxy_response(
    method: &[u8],
    pq: &[u8],
    req_headers: &[u8],
    req_body: &[u8],
) -> (*mut u8, usize) {
    if !matches!(method, b"GET" | b"POST" | b"HEAD") {
        return build_vnet_response(
            b"HTTP/1.1 405 Method Not Allowed\r\nContent-Type: application/json\r\nContent-Length: ",
            b"{\"error\":\"method_not_allowed\"}",
        );
    }
    let Some(target_url) = extract_query_param_decoded(pq, b"url", VNET_JSONP_MAX_URL_BYTES) else {
        return build_vnet_response(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: ",
            b"{\"error\":\"missing_url\"}",
        );
    };
    if has_ascii_ctl(&target_url) {
        return build_vnet_response(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: ",
            b"{\"error\":\"invalid_url\"}",
        );
    }
    let Some(parsed) = parse_http_or_https_url(&target_url) else {
        return build_vnet_response(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: ",
            b"{\"error\":\"invalid_url\"}",
        );
    };
    if is_any_local_redirect_host(parsed.host) {
        return build_vnet_response(
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: ",
            b"{\"error\":\"ssrf_blocked\"}",
        );
    }
    let mut extra_hdrs = alloc::vec::Vec::from(VNET_JSONP_EXTERNAL_HDRS);
    for line in req_headers.split(|&b| b == b'\n') {
        let trimmed = match line.strip_suffix(b"\r") {
            Some(stripped) => stripped,
            None => line,
        };
        if trimmed.len() > 13 && trimmed[..13].eq_ignore_ascii_case(b"content-type:") {
            if has_ascii_ctl(trimmed) {
                return build_vnet_response(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: ",
                    b"{\"error\":\"invalid_content_type\"}",
                );
            }
            extra_hdrs.extend_from_slice(trimmed);
            extra_hdrs.extend_from_slice(b"\r\n");
            break;
        }
    }
    let mut raw_buf = alloc::vec::Vec::new();
    if try_reserve_net_vec(&mut raw_buf, VNET_JSONP_FETCH_BUF_BYTES).is_none() {
        return build_vnet_response(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: ",
            b"{\"error\":\"oom\"}",
        );
    }
    raw_buf.resize(VNET_JSONP_FETCH_BUF_BYTES, 0);
    let mut meta = HttpResponseMeta::new();
    let n = {
        let _active_guard = ActiveFetchGuard::enter();
        hr_http_request_unlocked(
            method,
            &target_url,
            &extra_hdrs,
            req_body,
            raw_buf.as_mut_ptr(),
            raw_buf.len(),
            &mut meta,
        )
    };
    if n == 0 {
        return build_vnet_response(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: ",
            b"{\"error\":\"upstream_unreachable\"}",
        );
    }
    let (status_code, body_bytes) = match parse_http_status_and_body(&raw_buf[..n]) {
        Some(pair) => pair,
        None => (200u16, &raw_buf[..n]),
    };
    let meta_final = meta.final_url_slice();
    let final_url: &[u8] = if !meta_final.is_empty() && !has_ascii_ctl(meta_final) {
        meta_final
    } else {
        &target_url
    };
    let mut hdr = alloc::vec::Vec::new();
    let hdr_cap = final_url.len().saturating_add(160);
    if try_reserve_net_vec(&mut hdr, hdr_cap).is_none() {
        return (core::ptr::null_mut(), 0);
    }
    hdr.extend_from_slice(b"HTTP/1.1 ");
    let mut sbuf = [0u8; 10];
    hdr.extend_from_slice(crate::format_u32(u32::from(status_code), &mut sbuf));
    hdr.extend_from_slice(
        b" OK\r\nContent-Type: application/octet-stream\r\nX-Content-Type-Options: nosniff\r\nX-HROS-Final-URL: ",
    );
    hdr.extend_from_slice(final_url);
    hdr.extend_from_slice(b"\r\nContent-Length: ");
    build_vnet_response(&hdr, body_bytes)
}

unsafe fn build_vnet_jsonp_response(pq: &[u8]) -> (*mut u8, usize) {
    let mut cb_buf = [0u8; 48];
    let mut cb_len = 0usize;
    for w in 0..pq.len().saturating_sub(3) {
        if &pq[w..w + 3] == b"cb=" {
            let mut k = w + 3;
            while k < pq.len() && pq[k] != b'&' && cb_len < cb_buf.len() {
                let ch = pq[k];
                if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'$' {
                    cb_buf[cb_len] = ch;
                    cb_len += 1;
                }
                k += 1;
            }
            break;
        }
    }
    if cb_len == 0 {
        let def_cb = b"__hros_j_1";
        cb_buf[..def_cb.len()].copy_from_slice(def_cb);
        cb_len = def_cb.len();
    }
    if let Some(live_resp) = try_live_vnet_jsonp_fetch(pq, &cb_buf[..cb_len]) {
        return live_resp;
    }
    let prefix = b"window[\"";
    let mid = b"\"]&&window[\"";
    let payload_js =
        b"\"]({\"status\":502,\"error\":\"Host gateway unreachable\",\"body\":\"\"});\n";
    let js_len = prefix.len() + cb_len + mid.len() + cb_len + payload_js.len();
    let mut hdr_buf = [0u8; 256];
    let status =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript; charset=utf-8\r\nContent-Length: ";
    let mut h_idx = status.len();
    hdr_buf[..h_idx].copy_from_slice(status);
    let mut nbuf = [0u8; 10];
    let cl_s = crate::format_u32(js_len as u32, &mut nbuf);
    hdr_buf[h_idx..h_idx + cl_s.len()].copy_from_slice(cl_s);
    h_idx += cl_s.len();
    let suffix = b"\r\nConnection: close\r\n\r\n";
    hdr_buf[h_idx..h_idx + suffix.len()].copy_from_slice(suffix);
    h_idx += suffix.len();
    let total_len = h_idx + js_len;
    let resp_ptr = crate::memory::malloc(total_len);
    if !resp_ptr.is_null() {
        let mut off = 0usize;
        for part in [
            &hdr_buf[..h_idx],
            prefix,
            &cb_buf[..cb_len],
            mid,
            &cb_buf[..cb_len],
            payload_js,
        ] {
            core::ptr::copy_nonoverlapping(part.as_ptr(), resp_ptr.add(off), part.len());
            off += part.len();
        }
    }
    (resp_ptr, total_len)
}

fn html_escape_vnet_path(raw: &[u8], out: &mut [u8; 384]) -> usize {
    let mut pos = 0usize;
    for &b in raw {
        let repl: &[u8] = match b {
            b'&' => b"&amp;",
            b'<' => b"&lt;",
            b'>' => b"&gt;",
            b'"' => b"&quot;",
            b'\'' => b"&#39;",
            c if c <= 0x1f || c == 0x7f => b"?",
            other => {
                if pos < out.len() {
                    out[pos] = other;
                    pos += 1;
                }
                continue;
            }
        };
        if pos + repl.len() <= out.len() {
            out[pos..pos + repl.len()].copy_from_slice(repl);
            pos += repl.len();
        }
    }
    pos
}

pub(crate) unsafe fn build_vnet_404_response(fname: &[u8]) -> (*mut u8, usize) {
    let mut esc_buf = [0u8; 384];
    let esc_len = html_escape_vnet_path(fname, &mut esc_buf);
    let esc_fname = &esc_buf[..esc_len];
    let body = b"<!DOCTYPE html><html><head><style>body{margin:0;padding:40px;background:#1a1a2e;color:#eee;font-family:sans-serif}h1{color:#e94560;font-size:48px}p{font-size:18px;color:#aaa}</style></head><body><h1>404 Not Found</h1><p>The requested file was not found on the ExFAT disk.</p><p style=\"color:#e94560\">Requested: /";
    let body_suffix = b"</p></body></html>";
    let body_len = body.len() + esc_fname.len() + body_suffix.len();
    let mut hdr_buf = [0u8; 128];
    let prefix =
        b"HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ";
    let mut h_idx = prefix.len();
    hdr_buf[..h_idx].copy_from_slice(prefix);
    let mut nbuf = [0u8; 10];
    let cl_s = crate::format_u32(body_len as u32, &mut nbuf);
    hdr_buf[h_idx..h_idx + cl_s.len()].copy_from_slice(cl_s);
    h_idx += cl_s.len();
    let suffix = b"\r\nConnection: close\r\n\r\n";
    hdr_buf[h_idx..h_idx + suffix.len()].copy_from_slice(suffix);
    h_idx += suffix.len();
    let total_len = h_idx + body_len;
    let resp_ptr = crate::memory::malloc(total_len);
    if !resp_ptr.is_null() {
        let mut off = 0usize;
        for part in [&hdr_buf[..h_idx], body, esc_fname, body_suffix] {
            core::ptr::copy_nonoverlapping(part.as_ptr(), resp_ptr.add(off), part.len());
            off += part.len();
        }
    }
    (resp_ptr, total_len)
}

fn split_vnet_target_host_and_path(raw_target: &[u8]) -> (Option<&[u8]>, &[u8]) {
    let skip = if raw_target.len() >= 8 && raw_target[..8].eq_ignore_ascii_case(b"https://") {
        Some(8usize)
    } else if raw_target.len() >= 7 && raw_target[..7].eq_ignore_ascii_case(b"http://") {
        Some(7usize)
    } else {
        None
    };
    let Some(host_start) = skip else {
        return (None, raw_target);
    };
    let rest = &raw_target[host_start..];
    let path_off = match rest.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')) {
        Some(pos) => pos,
        None => rest.len(),
    };
    let auth = &rest[..path_off];
    let host_only = match auth.iter().position(|&b| b == b':') {
        Some(c) => &auth[..c],
        None => auth,
    };
    let path_part = if path_off < rest.len() {
        &rest[path_off..]
    } else {
        b"/"
    };
    (Some(host_only), path_part)
}

unsafe fn build_complete_vnet_response(req_buf: &[u8], hdr_end: usize) -> (*mut u8, usize) {
    static EMBEDDED_HTML: &[u8] = include_bytes!("../../../boot/servo_test.html");
    static EMBEDDED_PNG: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f,
        0x15, 0xc4, 0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00,
        0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49,
        0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];

    let req_headers = &req_buf[..hdr_end];
    let Some((method, raw_target)) = extract_http_request_target(req_headers) else {
        return build_vnet_response(
            b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: ",
            b"Bad Request",
        );
    };

    let (abs_host, target_path) = split_vnet_target_host_and_path(raw_target);
    if is_kernel_api_endpoint_path(target_path) {
        let req_allowed = abs_host.is_none_or(is_local_kernel_api_host)
            && raw_http_request_allows_kernel_api(method, target_path, req_headers);
        let mut json_buf = vec![0u8; 65536];
        if req_allowed && is_canonical_apps_api_path(target_path) {
            build_vnet_response(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ",
                b"{\"apps\":[]}",
            )
        } else if req_allowed {
            let req_body = if hdr_end < req_buf.len() {
                &req_buf[hdr_end..]
            } else {
                &[]
            };
            let mut large_buf = alloc::vec::Vec::new();
            let served_large = if try_reserve_net_vec(&mut large_buf, VNET_JSONP_FETCH_BUF_BYTES)
                .is_some()
            {
                large_buf.resize(VNET_JSONP_FETCH_BUF_BYTES, 0);
                crate::kernel_proc::exfat_and_wasm_api::try_serve_large_kernel_wasm_jsonp_with_body(
                    method,
                    target_path,
                    req_body,
                    true,
                    large_buf.as_mut_ptr(),
                    large_buf.len(),
                )
            } else {
                None
            };
            if let Some(n) = served_large {
                let raw_ptr = crate::memory::malloc(n);
                if !raw_ptr.is_null() {
                    core::ptr::copy_nonoverlapping(large_buf.as_ptr(), raw_ptr, n);
                    (raw_ptr, n)
                } else {
                    (core::ptr::null_mut(), 0)
                }
            } else if let Some(json_len) = handle_kernel_api_path(target_path, &mut json_buf) {
                let is_jsonp = json_buf[..json_len].starts_with(b"window[\"");
                let hdr = if is_jsonp {
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: "
                        .as_slice()
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                        .as_slice()
                };
                build_vnet_response(hdr, &json_buf[..json_len])
            } else {
                build_vnet_response(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: ",
                    b"{\"error\":\"kernel_api_failed\"}",
                )
            }
        } else {
            build_vnet_response(
                b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: ",
                b"{\"error\":\"forbidden\"}",
            )
        }
    } else {
        let pq_slice = match target_path.strip_prefix(b"/") {
            Some(stripped) => stripped,
            None => target_path,
        };
        let raw_fname = strip_query_and_fragment(pq_slice);
        let fname = if raw_fname.is_empty() {
            &b"index.html"[..]
        } else {
            &raw_fname[..raw_fname.len().min(62)]
        };
        if fname == b"api/proxy_fetch" {
            if headers_allow_kernel_api_origin(req_headers) {
                let req_body = if hdr_end < req_buf.len() {
                    &req_buf[hdr_end..]
                } else {
                    &[]
                };
                build_vnet_direct_proxy_response(method, pq_slice, req_headers, req_body)
            } else {
                build_vnet_response(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: ",
                    b"{\"error\":\"forbidden\"}",
                )
            }
        } else if fname == b"api/jsonp_fetch" {
            if headers_allow_kernel_api_origin(req_headers) {
                build_vnet_jsonp_response(pq_slice)
            } else {
                build_vnet_response(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: ",
                    b"{\"error\":\"forbidden\"}",
                )
            }
        } else if matches!(fname, b"index.html" | b"servo_test.html" | b"page.html") {
            build_vnet_response(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ",
                EMBEDDED_HTML,
            )
        } else if fname.len() > 4 && &fname[fname.len() - 4..] == b".png" {
            build_vnet_response(
                b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: ",
                EMBEDDED_PNG,
            )
        } else {
            build_vnet_404_response(fname)
        }
    }
}

/// Appends `buf[0..count]` to VNET socket `fd` and dispatches once `\r\n\r\n` arrives.
/// Releases `VNET_SOCKETS_LOCK` BEFORE outbound HTTP dispatch so concurrent VNET calls never deadlock.
///
/// # Safety
/// `buf` must be readable for `count` bytes when `count > 0` (`access_ok_read`-checked).
pub unsafe fn vnet_send(fd: i32, buf: *const u8, count: usize) -> isize {
    if count > 0 && !crate::process::access_ok_read(buf as u64, count as u64) {
        return set_errno_ret(EFAULT) as isize;
    }

    let dispatch_req: Option<(Vec<u8>, usize, u64)> = {
        let _lock = lock_vnet_sockets();
        let Some(sock) = vnet_sock_mut_locked(fd) else {
            return set_errno_ret(EBADF) as isize;
        };
        if !sock.active {
            return set_errno_ret(EBADF) as isize;
        }
        if count == 0 {
            return 0;
        }
        if let Err(_oom) = sock.req_buf.try_reserve(count) {
            return set_errno_ret(crate::errno_impl::ENOMEM) as isize;
        }
        let old_len = sock.req_buf.len();
        sock.req_buf.resize(old_len + count, 0);
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(buf, sock.req_buf.as_mut_ptr().add(old_len), count);
        }
        if sock.resp_buf.is_null() && !sock.dispatching {
            if let Some(hdr_end) = find_http_header_end(&sock.req_buf) {
                sock.dispatching = true;
                let expected_gen = sock.gen;
                Some((core::mem::take(&mut sock.req_buf), hdr_end, expected_gen))
            } else {
                None
            }
        } else {
            None
        }
    };

    if let Some((req_snapshot, hdr_end, expected_gen)) = dispatch_req {
        let (resp_ptr, total_len) = build_complete_vnet_response(&req_snapshot, hdr_end);
        let orphan_ptr = {
            let _lock = lock_vnet_sockets();
            if let Some(sock) = vnet_sock_mut_locked(fd) {
                if sock.active
                    && sock.dispatching
                    && sock.gen == expected_gen
                    && sock.resp_buf.is_null()
                {
                    sock.dispatching = false;
                    sock.resp_buf = resp_ptr;
                    sock.resp_len = total_len;
                    sock.resp_cursor = 0;
                    core::ptr::null_mut()
                } else {
                    if sock.gen == expected_gen {
                        sock.dispatching = false;
                    }
                    resp_ptr
                }
            } else {
                resp_ptr
            }
        };
        if !orphan_ptr.is_null() {
            crate::memory::free(orphan_ptr);
        }
    }
    count as isize
}

/// Reads up to `count` response bytes from VNET socket `fd` into `buf`.
///
/// # Safety
/// `buf` must be writable for `count` bytes when `count > 0` (`access_ok_write`-checked).
pub unsafe fn vnet_recv(fd: i32, buf: *mut u8, count: usize) -> isize {
    if count > 0 && !crate::process::access_ok_write(buf as u64, count as u64) {
        return set_errno_ret(EFAULT) as isize;
    }
    let _lock = lock_vnet_sockets();
    let Some(sock) = vnet_sock_mut_locked(fd) else {
        return set_errno_ret(EBADF) as isize;
    };
    if !sock.active {
        return set_errno_ret(EBADF) as isize;
    }
    if count == 0 {
        return 0;
    }
    if sock.resp_buf.is_null() {
        return 0;
    }

    let rem = sock.resp_len.saturating_sub(sock.resp_cursor);
    let to_copy = count.min(rem);
    if to_copy > 0 {
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(sock.resp_buf.add(sock.resp_cursor), buf, to_copy);
        }
        sock.resp_cursor += to_copy;
    }
    to_copy as isize
}

#[cfg(test)]
mod vnet_jsonp_tests {
    use super::*;

    #[test]
    fn test_vnet_jsonp_url_decode_escaping_and_local_ssrf_block() {
        let pq = b"api/jsonp_fetch?url=https%3A%2F%2Fexample.org%2F%3Fa%3D1&cb=__hros_j_7";
        let decoded = extract_query_param_decoded(pq, b"url", VNET_JSONP_MAX_URL_BYTES)
            .expect("url param present");
        assert_eq!(decoded, b"https://example.org/?a=1");

        let mut esc = alloc::vec::Vec::new();
        append_json_escaped_script_safe(&mut esc, b"</script>\"\\\n\xe2\x80\xa8");
        assert_eq!(esc, b"\\u003c/script\\u003e\\\"\\\\\\n\\u2028");

        let (st, body) = parse_http_status_and_body(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>hi</p>",
        )
        .expect("valid HTTP response");
        assert_eq!(st, 200);
        assert_eq!(body, b"<p>hi</p>");

        // Localhost/gateway targets MUST be blocked by SSRF guard (preventing recursion into 10.0.2.2:18080).
        let local_pq =
            b"api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fapi%2Fkernel%2Fstatus&cb=x";
        assert!(unsafe { try_live_vnet_jsonp_fetch(local_pq, b"x") }.is_none());

        // POST + Content-Type + base64url body_b64 decoding and CRLF header-injection rejection.
        let post_pq = b"api/jsonp_fetch?url=https%3A%2F%2Fexample.org%2F&method=POST&ct=application%2Fjson&body_b64=eyJrIjoxfQ";
        let (m, h, b) = unsafe { build_vnet_jsonp_request_params(post_pq) }.expect("valid POST");
        assert_eq!(m, b"POST");
        assert_eq!(b, br#"{"k":1}"#);
        assert!(h
            .windows(30)
            .any(|w| w == b"Content-Type: application/json"));

        let crlf_pq = b"api/jsonp_fetch?url=https%3A%2F%2Fexample.org%2F&method=POST&ct=text%2Fplain%0D%0AX-Evil%3A%201";
        assert!(unsafe { build_vnet_jsonp_request_params(crlf_pq) }.is_none());

        set_last_net_fetch_err(NetFetchErrorKind::TlsCertRejected);
        let (ep, el) = unsafe {
            build_vnet_jsonp_error_response(b"cb1", last_net_fetch_err().as_user_message())
        };
        assert!(!ep.is_null() && el > 0);
        let err_slice = unsafe { core::slice::from_raw_parts(ep, el) };
        let err_txt = core::str::from_utf8(err_slice).expect("utf8");
        assert!(err_txt.contains("\"status\":502"));
        assert!(err_txt.contains("TLS certificate verification failed"));
        unsafe { crate::memory::free(ep) };
    }
}
