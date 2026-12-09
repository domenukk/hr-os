//! HTTP/1.1 and TLS 1.3 HTTPS client fetch & `hr_http_request` engine for `libc_stubs`.
//!
//! Security invariants:
//! - Never downgrades `https://` failures to cleartext port-80 HTTP.
//! - Scopes `Cookie` and `Set-Cookie` headers strictly by `(host, path, is_https)`.
//! - Bounds-checks every outbound request header and path slice.

use super::*;

pub(super) use super::net_sync::{ActiveFetchGuard, ACTIVE_NET_FETCH_COUNT, NET_FETCH_LOCK};

const HTTP_REQ_HDR_CAP: usize = 65536;
pub(super) const MAX_REDIRECT_HOPS: usize = 5;

#[inline]
fn append_req_slice(buf: &mut [u8], pos: &mut usize, src: &[u8]) -> bool {
    let Some(end) = pos.checked_add(src.len()) else {
        return false;
    };
    if end > buf.len() {
        return false;
    }
    buf[*pos..end].copy_from_slice(src);
    *pos = end;
    true
}

#[inline]
pub(crate) fn is_http_tchar_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[inline]
pub(crate) fn is_valid_http_method(method: &[u8]) -> bool {
    !method.is_empty() && method.len() <= 16 && method.iter().all(|&b| is_http_tchar_byte(b))
}

#[inline]
fn is_valid_http_header_value_bytes(val: &[u8]) -> bool {
    !val.iter()
        .any(|&b| matches!(b, b'\r' | b'\n' | 0) || (b < 0x20 && b != b'\t') || b == 0x7F)
}

#[inline]
fn trim_ascii_ows(mut val: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = val.split_first() {
        if b == b' ' || b == b'\t' {
            val = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = val.split_last() {
        if b == b' ' || b == b'\t' {
            val = rest;
        } else {
            break;
        }
    }
    val
}

#[inline]
fn is_stripped_wire_request_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"host")
        || name.eq_ignore_ascii_case(b"content-length")
        || name.eq_ignore_ascii_case(b"transfer-encoding")
        || name.eq_ignore_ascii_case(b"connection")
        || name.eq_ignore_ascii_case(b"keep-alive")
        || name.eq_ignore_ascii_case(b"upgrade")
        || name.eq_ignore_ascii_case(b"te")
        || name.eq_ignore_ascii_case(b"trailer")
        || name.eq_ignore_ascii_case(b"cookie")
        || name.eq_ignore_ascii_case(b"cookie2")
        || starts_with_ignore_ascii_case(name, b"proxy-")
        || starts_with_ignore_ascii_case(name, b"sec-")
}

#[inline]
fn is_request_body_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"content-type")
        || name.eq_ignore_ascii_case(b"content-encoding")
        || name.eq_ignore_ascii_case(b"content-language")
        || name.eq_ignore_ascii_case(b"content-location")
        || name.eq_ignore_ascii_case(b"content-length")
}

#[inline]
fn is_cross_origin_stripped_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"authorization")
        || name.eq_ignore_ascii_case(b"proxy-authorization")
        || name.eq_ignore_ascii_case(b"cookie")
        || name.eq_ignore_ascii_case(b"cookie2")
}

fn format_usize_dec(mut val: usize, out: &mut [u8; 20]) -> &[u8] {
    if val == 0 {
        out[out.len() - 1] = b'0';
        return &out[out.len() - 1..];
    }
    let mut pos = out.len();
    while val > 0 {
        pos -= 1;
        out[pos] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    &out[pos..]
}

fn parse_validated_header_line(raw_line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = raw_line.iter().position(|&b| b == b':')?;
    let name = &raw_line[..colon];
    if name.is_empty() || !name.iter().all(|&b| is_http_tchar_byte(b)) {
        return None;
    }
    let raw_val = &raw_line[colon + 1..];
    if !is_valid_http_header_value_bytes(raw_val) {
        return None;
    }
    Some((name, trim_ascii_ows(raw_val)))
}

#[inline]
fn has_bare_cr(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .any(|(i, &b)| b == b'\r' && bytes.get(i + 1) != Some(&b'\n'))
}

/// Validates `extra_headers` line-by-line (rejecting CRLF/NUL/control/obs-fold smuggling) and
/// appends allowed headers into `buf`, stripping caller `Host`, `Content-Length`,
/// `Transfer-Encoding`, hop-by-hop, `Cookie`/`Cookie2`, `Proxy-*`, and `Sec-*` headers.
pub(crate) fn append_sanitized_extra_headers(
    extra_headers: &[u8],
    buf: &mut [u8],
    pos: &mut usize,
) -> bool {
    if extra_headers.is_empty() {
        return true;
    }
    if has_bare_cr(extra_headers) {
        return false;
    }
    let mut saw_empty_line = false;
    let mut first = true;
    for raw_line in extra_headers.split(|&b| b == b'\n') {
        let line = strip_trailing_cr(raw_line);
        if line.is_empty() {
            if first {
                return false;
            }
            saw_empty_line = true;
            continue;
        }
        first = false;
        if saw_empty_line {
            return false;
        }
        let Some((name, val)) = parse_validated_header_line(line) else {
            return false;
        };
        if is_stripped_wire_request_header(name) {
            continue;
        }
        if !append_req_slice(buf, pos, name)
            || !append_req_slice(buf, pos, b": ")
            || !append_req_slice(buf, pos, val)
            || !append_req_slice(buf, pos, b"\r\n")
        {
            return false;
        }
    }
    true
}

pub(crate) fn extra_headers_has_field(extra_headers: &[u8], field_name: &[u8]) -> bool {
    for raw_line in extra_headers.split(|&b| b == b'\n') {
        let line = strip_trailing_cr(raw_line);
        if let Some((name, _)) = parse_validated_header_line(line) {
            if name.eq_ignore_ascii_case(field_name) {
                return true;
            }
        }
    }
    false
}

/// Emits authoritative `Content-Length` computed strictly from `body.len()` whenever `body` is
/// non-empty or `method` is `POST`, `PUT`, or `PATCH`.
pub(crate) fn append_authoritative_content_length(
    method: &[u8],
    body: &[u8],
    buf: &mut [u8],
    pos: &mut usize,
) -> bool {
    let needs_cl = !body.is_empty()
        || method.eq_ignore_ascii_case(b"POST")
        || method.eq_ignore_ascii_case(b"PUT")
        || method.eq_ignore_ascii_case(b"PATCH");
    if !needs_cl {
        return true;
    }
    let mut cl_buf = [0u8; 20];
    let cl_str = format_usize_dec(body.len(), &mut cl_buf);
    append_req_slice(buf, pos, b"Content-Length: ")
        && append_req_slice(buf, pos, cl_str)
        && append_req_slice(buf, pos, b"\r\n")
}

#[inline]
pub(crate) fn is_valid_request_target_and_host(host: &[u8], eff_path: &[u8]) -> bool {
    !host.is_empty()
        && !eff_path.is_empty()
        && eff_path.starts_with(b"/")
        && !host.iter().any(|&b| b <= 0x20 || b == 0x7F)
        && !eff_path.iter().any(|&b| b <= 0x20 || b == 0x7F)
}

#[inline]
pub(crate) fn is_same_http_origin(a: &ParsedHttpUrl<'_>, b: &ParsedHttpUrl<'_>) -> bool {
    a.is_https == b.is_https && a.port == b.port && a.host.eq_ignore_ascii_case(b.host)
}

#[inline]
pub(crate) fn should_rewrite_redirect_method_to_get(status_code: u16, method: &[u8]) -> bool {
    match status_code {
        301 | 302 => method.eq_ignore_ascii_case(b"POST"),
        303 => !method.eq_ignore_ascii_case(b"GET") && !method.eq_ignore_ascii_case(b"HEAD"),
        _ => false,
    }
}

/// Rewrites outbound `extra_headers` across an HTTP redirect hop per WHATWG Fetch §4.4:
/// - On cross-origin hops: strips `Authorization`, `Proxy-Authorization`, `Cookie`, `Cookie2`,
///   and rewrites any `Origin` header to `Origin: null`.
/// - When rewriting method to `GET`: strips `Content-Type`, `Content-Encoding`,
///   `Content-Language`, `Content-Location`, and `Content-Length`.
pub(crate) fn rewrite_headers_for_redirect(
    headers: &[u8],
    cross_origin: bool,
    strip_body_headers: bool,
    out: &mut [u8],
) -> Option<usize> {
    if headers.is_empty() {
        return Some(0);
    }
    if has_bare_cr(headers) {
        return None;
    }
    let mut pos = 0usize;
    let mut saw_empty_line = false;
    let mut first = true;
    let mut emitted_null_origin = false;
    for raw_line in headers.split(|&b| b == b'\n') {
        let line = strip_trailing_cr(raw_line);
        if line.is_empty() {
            if first {
                return None;
            }
            saw_empty_line = true;
            continue;
        }
        first = false;
        if saw_empty_line {
            return None;
        }
        let (name, val) = parse_validated_header_line(line)?;
        if is_stripped_wire_request_header(name) {
            continue;
        }
        if strip_body_headers && is_request_body_header(name) {
            continue;
        }
        if cross_origin {
            if is_cross_origin_stripped_header(name) {
                continue;
            }
            if name.eq_ignore_ascii_case(b"origin") {
                if !emitted_null_origin {
                    if !append_req_slice(out, &mut pos, b"Origin: null\r\n") {
                        return None;
                    }
                    emitted_null_origin = true;
                }
                continue;
            }
        }
        if !append_req_slice(out, &mut pos, name)
            || !append_req_slice(out, &mut pos, b": ")
            || !append_req_slice(out, &mut pos, val)
            || !append_req_slice(out, &mut pos, b"\r\n")
        {
            return None;
        }
    }
    Some(pos)
}

pub(crate) struct ParsedHttpUrl<'a> {
    pub(crate) is_https: bool,
    pub(crate) host: &'a [u8],
    pub(crate) port: u16,
    pub(crate) default_port: u16,
    pub(crate) path: &'a [u8],
}

pub(crate) fn parse_http_or_https_url(raw_url: &[u8]) -> Option<ParsedHttpUrl<'_>> {
    let url_end = match raw_url.iter().position(|&b| b == 0) {
        Some(pos) => pos,
        None => raw_url.len(),
    };
    let url = &raw_url[..url_end];
    let (is_https, host_start, default_port) = if starts_with_ignore_ascii_case(url, b"https://") {
        (true, 8usize, 443u16)
    } else if starts_with_ignore_ascii_case(url, b"http://") {
        (false, 7usize, 80u16)
    } else {
        return None;
    };

    let host_end = if host_start < url.len() && url[host_start] == b'[' {
        let mut close_idx = host_start + 1;
        while close_idx < url.len() && url[close_idx] != b']' {
            let b = url[close_idx];
            if b <= 0x20 || b == 0x7F || matches!(b, b'\\' | b'@' | b'/' | b'?' | b'#' | b'[') {
                return None;
            }
            close_idx += 1;
        }
        if close_idx <= host_start + 1 || close_idx >= url.len() {
            return None;
        }
        close_idx + 1
    } else {
        let mut end = host_start;
        while end < url.len() && !matches!(url[end], b':' | b'/' | b'?' | b'#') {
            let b = url[end];
            if b <= 0x20 || b == 0x7F || matches!(b, b'\\' | b'@' | b'[' | b']') {
                return None;
            }
            end += 1;
        }
        end
    };
    let host = &url[host_start..host_end];
    if host.is_empty() || host.len() > 253 {
        return None;
    }

    let mut port = default_port;
    let mut cursor = host_end;
    if cursor < url.len() && url[cursor] == b':' {
        cursor += 1;
        let mut parsed_port: u32 = 0;
        let mut digits = 0usize;
        while cursor < url.len() && url[cursor].is_ascii_digit() {
            parsed_port = parsed_port
                .saturating_mul(10)
                .saturating_add((url[cursor] - b'0') as u32);
            digits += 1;
            cursor += 1;
        }
        if digits == 0 || parsed_port == 0 || parsed_port > 65535 {
            return None;
        }
        port = parsed_port as u16;
    }
    if cursor < url.len() && !matches!(url[cursor], b'/' | b'?' | b'#') {
        return None;
    }

    let path = if cursor < url.len() {
        &url[cursor..]
    } else {
        &b"/"[..]
    };
    if path.iter().any(|&b| b == b'\r' || b == b'\n') {
        return None;
    }

    Some(ParsedHttpUrl {
        is_https,
        host,
        port,
        default_port,
        path,
    })
}

pub(super) fn validate_redirect_hop(
    initial_was_local: bool,
    was_https: bool,
    current_url: &[u8],
    redirect_loc: &[u8],
    out_url: &mut [u8],
) -> Option<usize> {
    if redirect_loc.is_empty() || redirect_loc.len() >= out_url.len() {
        return None;
    }
    let rlen = resolve_relative_url(current_url, redirect_loc, out_url);
    if rlen == 0 || rlen >= out_url.len() {
        return None;
    }
    let next_parsed = parse_http_or_https_url(&out_url[..rlen])?;
    if was_https && !next_parsed.is_https {
        crate::serial_log(b"[NET-FETCH] Refusing HTTPS->HTTP redirect downgrade\r\n");
        return None;
    }
    if is_kernel_api_endpoint_path(next_parsed.path) {
        crate::serial_log(b"[NET-FETCH] Refusing HTTP redirect to /api/kernel/*\r\n");
        return None;
    }
    if !initial_was_local && is_any_local_redirect_host(next_parsed.host) {
        crate::serial_log(b"[NET-FETCH] Refusing cross-origin redirect to local host\r\n");
        return None;
    }
    Some(rlen)
}

#[cfg(test)]
pub(crate) fn build_cleartext_http_request(
    method: &[u8],
    parsed: &ParsedHttpUrl<'_>,
    eff_path: &[u8],
    extra_headers: &[u8],
    body: &[u8],
    req_buf: &mut [u8],
) -> Option<usize> {
    build_cleartext_http_request_with_conn(
        method,
        parsed,
        eff_path,
        extra_headers,
        body,
        false,
        None,
        req_buf,
    )
}

pub(crate) fn build_cleartext_http_request_with_conn(
    method: &[u8],
    parsed: &ParsedHttpUrl<'_>,
    eff_path: &[u8],
    extra_headers: &[u8],
    body: &[u8],
    keep_alive: bool,
    meta: Option<&HttpResponseMeta>,
    req_buf: &mut [u8],
) -> Option<usize> {
    if !is_valid_http_method(method) || !is_valid_request_target_and_host(parsed.host, eff_path) {
        return None;
    }
    let mut rlen = 0usize;
    let ok_req = append_req_slice(req_buf, &mut rlen, method)
        && append_req_slice(req_buf, &mut rlen, b" ")
        && append_req_slice(req_buf, &mut rlen, eff_path)
        && append_req_slice(req_buf, &mut rlen, b" HTTP/1.1\r\nHost: ")
        && append_req_slice(req_buf, &mut rlen, parsed.host);
    if !ok_req {
        return None;
    }
    if parsed.port != parsed.default_port {
        let mut pbuf = [0u8; 10];
        let ps = crate::format_u32(parsed.port as u32, &mut pbuf);
        if !append_req_slice(req_buf, &mut rlen, b":") || !append_req_slice(req_buf, &mut rlen, ps)
        {
            return None;
        }
    }
    if !append_req_slice(req_buf, &mut rlen, b"\r\n") {
        return None;
    }
    if !extra_headers_has_field(extra_headers, b"user-agent")
        && !append_req_slice(
            req_buf,
            &mut rlen,
            b"User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Servo/1.0 Firefox/128.0\r\n",
        )
    {
        return None;
    }
    if !extra_headers_has_field(extra_headers, b"accept")
        && !append_req_slice(
            req_buf,
            &mut rlen,
            b"Accept: text/html,application/xhtml+xml,text/css,image/svg+xml,*/*;q=0.8\r\n",
        )
    {
        return None;
    }
    if !extra_headers_has_field(extra_headers, b"accept-language")
        && !append_req_slice(req_buf, &mut rlen, b"Accept-Language: en-US,en;q=0.9\r\n")
    {
        return None;
    }
    let conn_hdr: &[u8] = if keep_alive {
        b"Connection: keep-alive\r\n"
    } else {
        b"Connection: close\r\n"
    };
    if !append_req_slice(req_buf, &mut rlen, conn_hdr) {
        return None;
    }
    if !append_sanitized_extra_headers(extra_headers, req_buf, &mut rlen) {
        return None;
    }
    let effective_body = if method.eq_ignore_ascii_case(b"HEAD") {
        &[]
    } else {
        body
    };
    if !append_authoritative_content_length(method, effective_body, req_buf, &mut rlen) {
        return None;
    }
    let mut cookie_buf = [0u8; 4096];
    let cookie_len = unsafe {
        write_cookie_header_for_request_partitioned(
            method,
            parsed.host,
            eff_path,
            extra_headers,
            false,
            meta,
            &mut cookie_buf,
        )
    };
    if cookie_len > 0 && !append_req_slice(req_buf, &mut rlen, &cookie_buf[..cookie_len]) {
        return None;
    }
    if !append_req_slice(req_buf, &mut rlen, b"\r\n") {
        return None;
    }
    Some(rlen)
}

struct CleartextHttpTx<'a> {
    fd: i32,
    reused: bool,
    method: &'a [u8],
    dest_ip: [u8; 4],
    parsed: &'a ParsedHttpUrl<'a>,
    eff_path: &'a [u8],
    req_buf: &'a [u8],
    rlen: usize,
    body: &'a [u8],
    preserve_response_headers: bool,
}

unsafe fn recv_cleartext_response_on_fd(
    fd: i32,
    method: &[u8],
    out_buf: *mut u8,
    out_buf_max: usize,
) -> (usize, Option<(usize, bool)>) {
    let mut total_recv = 0usize;
    let mut recv_attempts = 0usize;
    let mut framed: Option<(usize, bool)> = None;
    let mut frame_cursor = super::net_http_pool::Http11FrameCursor::new();
    while total_recv < out_buf_max {
        let n = kernel_tcp_recv(fd, out_buf.add(total_recv), out_buf_max - total_recv);
        if n == 0 {
            break;
        }
        if n < 0 {
            recv_attempts += 1;
            if recv_attempts > 3 {
                break;
            }
            qemu_yield_many(100);
            continue;
        }
        total_recv += n as usize;
        recv_attempts = 0;
        let cur = core::slice::from_raw_parts(out_buf, total_recv);
        if let Some(done) = frame_cursor.poll(method, cur) {
            framed = Some(done);
            break;
        }
    }
    (total_recv, framed)
}

unsafe fn send_and_recv_cleartext_http(
    tx: &CleartextHttpTx<'_>,
    out_buf: *mut u8,
    out_buf_max: usize,
    meta: &mut HttpResponseMeta,
) -> usize {
    let mut fd = tx.fd;
    let mut reused = tx.reused;
    for attempt in 0..2usize {
        if !reused && kernel_tcp_connect(fd, tx.dest_ip, tx.parsed.port) < 0 {
            close_kernel_socket(fd);
            let vfd = vnet_socket();
            if vfd >= 0 {
                vnet_connect(vfd);
                vnet_send(vfd, tx.req_buf.as_ptr(), tx.rlen);
                if !tx.body.is_empty() {
                    vnet_send(vfd, tx.body.as_ptr(), tx.body.len());
                }
                let n = vnet_recv(vfd, out_buf, out_buf_max);
                if vnet_close(vfd) < 0 {
                    crate::serial_debug_log(b"[NET-FETCH] vnet_close failed\r\n");
                }
                if n > 0 {
                    return finalize_raw_http_response_with_meta(
                        out_buf,
                        n as usize,
                        out_buf_max,
                        tx.parsed.host,
                        tx.eff_path,
                        false,
                        tx.preserve_response_headers,
                        meta,
                    );
                }
            }
            return 0;
        }

        let send_ok = kernel_tcp_send(fd, tx.req_buf.as_ptr(), tx.rlen) > 0
            && (tx.body.is_empty() || kernel_tcp_send(fd, tx.body.as_ptr(), tx.body.len()) > 0);
        if !send_ok {
            close_kernel_socket(fd);
            if reused && attempt == 0 {
                fd = kernel_socket_alloc(2);
                if fd < 0 {
                    return 0;
                }
                reused = false;
                continue;
            }
            return 0;
        }

        let (total_recv, framed) =
            recv_cleartext_response_on_fd(fd, tx.method, out_buf, out_buf_max);
        if total_recv == 0 && reused && attempt == 0 {
            close_kernel_socket(fd);
            fd = kernel_socket_alloc(2);
            if fd < 0 {
                return 0;
            }
            reused = false;
            continue;
        }

        let keep_open = matches!(framed, Some((fl, false)) if fl == total_recv && total_recv > 0)
            && super::net_http_pool::is_kernel_socket_keepalive_eligible(fd);
        if keep_open {
            super::net_http_pool::return_pooled_http_socket(
                tx.dest_ip,
                tx.parsed.port,
                fd,
                hr_get_ticks(),
            );
        } else {
            close_kernel_socket(fd);
        }
        return finalize_raw_http_response_with_meta(
            out_buf,
            total_recv,
            out_buf_max,
            tx.parsed.host,
            tx.eff_path,
            false,
            tx.preserve_response_headers,
            meta,
        );
    }
    0
}

fn normalize_url_path(raw_path: &[u8]) -> alloc::vec::Vec<u8> {
    if raw_path.starts_with(b"/") {
        raw_path.to_vec()
    } else {
        let mut out = alloc::vec::Vec::with_capacity(1 + raw_path.len());
        out.push(b'/');
        out.extend_from_slice(raw_path);
        out
    }
}

unsafe fn dispatch_local_kernel_api_exchange(
    method: &[u8],
    host: &[u8],
    eff_path: &[u8],
    extra_headers: &[u8],
    body: &[u8],
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    if !is_local_kernel_api_host(host)
        || !extra_headers_allow_kernel_api_request(method, eff_path, extra_headers)
    {
        crate::serial_log(b"[NET-FETCH] blocked unauthorized /api/kernel/* request\r\n");
        return 0;
    }
    crate::kernel_proc::exfat_and_wasm_api::serve_kernel_api_http_with_body(
        method,
        eff_path,
        body,
        preserve_response_headers,
        out_buf,
        out_buf_max,
    )
}

pub(super) struct HttpExchangeSpec<'a> {
    pub(super) method: &'a [u8],
    pub(super) url_slice: &'a [u8],
    pub(super) extra_headers: &'a [u8],
    pub(super) body: &'a [u8],
    pub(super) preserve_response_headers: bool,
    pub(super) disallow_local_dest: bool,
}

unsafe fn check_or_dispatch_privileged_api(
    ex: &HttpExchangeSpec<'_>,
    host: &[u8],
    eff_path: &[u8],
    out_buf: *mut u8,
    out_buf_max: usize,
) -> Option<usize> {
    if !is_kernel_api_endpoint_path(eff_path) {
        return None;
    }
    if !is_local_kernel_api_host(host)
        || !extra_headers_allow_kernel_api_request(ex.method, eff_path, ex.extra_headers)
    {
        crate::serial_log(b"[NET-FETCH] blocked unauthorized privileged API request\r\n");
        return Some(0);
    }
    if is_canonical_apps_api_path(eff_path) {
        return None;
    }
    Some(dispatch_local_kernel_api_exchange(
        ex.method,
        host,
        eff_path,
        ex.extra_headers,
        ex.body,
        ex.preserve_response_headers,
        out_buf,
        out_buf_max,
    ))
}

pub(super) unsafe fn execute_http_exchange_unlocked(
    ex: &HttpExchangeSpec<'_>,
    out_buf: *mut u8,
    out_buf_max: usize,
    meta: &mut HttpResponseMeta,
) -> usize {
    meta.reset_hop();
    if out_buf.is_null() || out_buf_max == 0 || !is_valid_http_method(ex.method) {
        return 0;
    }
    set_last_net_fetch_err(NetFetchErrorKind::None);
    let Some(parsed) = parse_http_or_https_url(ex.url_slice) else {
        set_last_net_fetch_err(NetFetchErrorKind::InvalidUrl);
        crate::serial_log(b"[NET-FETCH] invalid http/https URL\r\n");
        return 0;
    };

    let eff_path_vec = normalize_url_path(parsed.path);
    let eff_path = eff_path_vec.as_slice();

    if let Some(handled) =
        check_or_dispatch_privileged_api(ex, parsed.host, eff_path, out_buf, out_buf_max)
    {
        return handled;
    }

    let external_caller =
        ex.disallow_local_dest || headers_indicate_external_fetch_caller(ex.extra_headers);
    let allow_direct_local_harness =
        !external_caller && is_explicit_local_harness_host(parsed.host);
    if !allow_direct_local_harness && is_any_local_redirect_host(parsed.host) {
        set_last_net_fetch_err(NetFetchErrorKind::BlockedLocalHost);
        crate::serial_log(b"[NET-FETCH] Refusing SSRF fetch to disallowed local/private host\r\n");
        return 0;
    }
    if let Some((n, st)) = super::net_avf_bridge::try_avf_http_fetch(
        ex.method,
        ex.url_slice,
        ex.preserve_response_headers,
        out_buf,
        out_buf_max,
    ) {
        meta.status_code = st;
        return n;
    }

    let mut host_buf = [0u8; 256];
    host_buf[..parsed.host.len()].copy_from_slice(parsed.host);
    let Some(dest_ip) = resolve_hostname_opt(&host_buf[..parsed.host.len()]) else {
        set_last_net_fetch_err(NetFetchErrorKind::DnsFailed);
        crate::serial_log(b"[NET-FETCH] DNS resolution failed\r\n");
        return 0;
    };
    if !allow_direct_local_harness && is_disallowed_redirect_ipv4(dest_ip) {
        set_last_net_fetch_err(NetFetchErrorKind::BlockedLocalHost);
        crate::serial_log(
            b"[NET-FETCH] Refusing hop-0/redirect DNS rebind to private/local IP\r\n",
        );
        return 0;
    }

    let req_body: &[u8] = if ex.method.eq_ignore_ascii_case(b"HEAD") {
        &[]
    } else {
        ex.body
    };

    if parsed.is_https {
        let tls_res = crate::tls_client::tls_http_request(
            &crate::tls_client::TlsHttpRequestSpec {
                dest_ip,
                port: parsed.port,
                method: ex.method,
                host: parsed.host,
                path: eff_path,
                extra_headers: ex.extra_headers,
                body: req_body,
                preserve_response_headers: ex.preserve_response_headers,
            },
            out_buf,
            out_buf_max,
            Some(meta),
        );
        if tls_res == 0 {
            if last_net_fetch_err() == NetFetchErrorKind::None {
                set_last_net_fetch_err(NetFetchErrorKind::TlsHandshakeFailed);
            }
            crate::serial_log(b"[NET-FETCH] TLS 1.3 fetch failed; refusing HTTP downgrade\r\n");
        } else if ex.preserve_response_headers {
            let out_slice = core::slice::from_raw_parts(out_buf, tls_res.min(out_buf_max));
            if let Some(hdr_end) = find_http_header_end(out_slice) {
                parse_response_headers_into_meta(
                    &out_slice[..hdr_end],
                    parsed.host,
                    eff_path,
                    true,
                    false,
                    meta,
                );
            }
        }
        return tls_res;
    }

    let Some(req_cap) = eff_path
        .len()
        .checked_add(ex.extra_headers.len())
        .and_then(|n| n.checked_add(4608))
        .map(|n| n.max(HTTP_REQ_HDR_CAP))
    else {
        return 0;
    };
    let mut req_buf = alloc::vec::Vec::new();
    if try_reserve_net_vec(&mut req_buf, req_cap).is_none() {
        return 0;
    }
    req_buf.resize(req_cap, 0);
    let Some(rlen) = build_cleartext_http_request_with_conn(
        ex.method,
        &parsed,
        eff_path,
        ex.extra_headers,
        req_body,
        true,
        Some(meta),
        &mut req_buf,
    ) else {
        return 0;
    };

    let (fd, reused) =
        match super::net_http_pool::take_pooled_http_socket(dest_ip, parsed.port, hr_get_ticks()) {
            Some(pooled_fd) => (pooled_fd, true),
            None => {
                let fresh = kernel_socket_alloc(2);
                if fresh < 0 {
                    crate::serial_log(b"[NET-FETCH] socket alloc failed\r\n");
                    return 0;
                }
                (fresh, false)
            }
        };

    send_and_recv_cleartext_http(
        &CleartextHttpTx {
            fd,
            reused,
            method: ex.method,
            dest_ip,
            parsed: &parsed,
            eff_path,
            req_buf: &req_buf,
            rlen,
            body: req_body,
            preserve_response_headers: ex.preserve_response_headers,
        },
        out_buf,
        out_buf_max,
        meta,
    )
}

/// Fetches a single subresource into a freshly allocated per-request `Vec<u8>` without acquiring
/// the global `NET_FETCH_LOCK`, enabling concurrent multi-socket HTTP/HTTPS transfers.
pub(super) unsafe fn hr_http_fetch_subresource_owned(
    url_slice: &[u8],
    disallow_local_dest: bool,
    max_bytes: usize,
) -> Option<alloc::vec::Vec<u8>> {
    if url_slice.len() < 7 || max_bytes == 0 {
        return None;
    }
    let _active_guard = ActiveFetchGuard::enter();
    let cap = max_bytes.min(HTTP_FETCH_BUF_SIZE);
    let mut owned = alloc::vec::Vec::new();
    try_reserve_net_vec(&mut owned, cap)?;
    owned.resize(cap, 0);
    let mut meta = HttpResponseMeta::new();
    let n = execute_http_exchange_unlocked(
        &HttpExchangeSpec {
            method: b"GET",
            url_slice,
            extra_headers: &[],
            body: &[],
            preserve_response_headers: false,
            disallow_local_dest,
        },
        owned.as_mut_ptr(),
        cap,
        &mut meta,
    );
    if n == 0 {
        return None;
    }
    owned.truncate(n.min(cap));
    Some(owned)
}

pub(super) unsafe fn hr_http_fetch_single_with_policy(
    url_slice: &[u8],
    disallow_local_dest: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    if url_slice.len() < 7 || out_buf.is_null() || out_buf_max == 0 {
        return 0;
    }
    let _active_guard = ActiveFetchGuard::enter();
    let mut meta = HttpResponseMeta::new();
    execute_http_exchange_unlocked(
        &HttpExchangeSpec {
            method: b"GET",
            url_slice,
            extra_headers: &[],
            body: &[],
            preserve_response_headers: false,
            disallow_local_dest,
        },
        out_buf,
        out_buf_max,
        &mut meta,
    )
}

/// Single HTTP/HTTPS resource fetch over real TCP and TLS 1.3 (never downgrades HTTPS to HTTP).
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
pub unsafe fn hr_http_fetch_single(
    url_ptr: *const u8,
    url_len: usize,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    if url_ptr.is_null()
        || url_len < 7
        || out_buf.is_null()
        || out_buf_max == 0
        || !crate::process::access_ok_read(url_ptr as u64, url_len as u64)
        || !crate::process::access_ok_write(out_buf as u64, out_buf_max as u64)
    {
        return 0;
    }
    let url_slice = core::slice::from_raw_parts(url_ptr, url_len);
    hr_http_fetch_single_with_policy(url_slice, false, out_buf, out_buf_max)
}

#[inline]
pub(super) unsafe fn checked_slice_from_nullable<'a>(
    ptr: *const u8,
    len: usize,
) -> Option<&'a [u8]> {
    if len == 0 {
        Some(&[])
    } else if ptr.is_null() || !crate::process::access_ok_read(ptr as u64, len as u64) {
        None
    } else {
        Some(core::slice::from_raw_parts(ptr, len))
    }
}

pub(super) unsafe fn hr_http_request_unlocked(
    initial_method: &[u8],
    url_slice: &[u8],
    extra_headers: &[u8],
    initial_body: &[u8],
    out_buf: *mut u8,
    out_buf_max: usize,
    meta: &mut HttpResponseMeta,
) -> usize {
    hr_http_request_unlocked_ex(
        initial_method,
        url_slice,
        extra_headers,
        initial_body,
        true,
        out_buf,
        out_buf_max,
        meta,
    )
}

pub(super) unsafe fn hr_http_request_unlocked_ex(
    initial_method: &[u8],
    url_slice: &[u8],
    extra_headers: &[u8],
    initial_body: &[u8],
    follow_redirects: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
    meta: &mut HttpResponseMeta,
) -> usize {
    let Some(initial_parsed) = parse_http_or_https_url(url_slice) else {
        return 0;
    };
    let initial_was_local = !headers_indicate_external_fetch_caller(extra_headers)
        && is_explicit_local_harness_host(initial_parsed.host);
    let mut current_url: alloc::vec::Vec<u8> = alloc::vec::Vec::new();

    let mut cur_method_buf = [0u8; 16];
    let mut cur_method_len = initial_method.len();
    cur_method_buf[..cur_method_len].copy_from_slice(initial_method);
    let mut send_body = !initial_method.eq_ignore_ascii_case(b"HEAD");
    let redir_init_cap = extra_headers.len().max(HTTP_REQ_HDR_CAP);
    let mut redirected_hdrs = alloc::vec::Vec::new();
    if try_reserve_net_vec(&mut redirected_hdrs, redir_init_cap).is_none() {
        return 0;
    }
    redirected_hdrs.resize(redir_init_cap, 0);
    let mut redirected_hdrs_len = 0usize;
    let mut use_redirected_hdrs = false;

    for hop in 0..=MAX_REDIRECT_HOPS {
        meta.reset_hop();
        let active_url: &[u8] = if hop == 0 {
            url_slice
        } else {
            current_url.as_slice()
        };
        let active_headers: &[u8] = if use_redirected_hdrs {
            &redirected_hdrs[..redirected_hdrs_len]
        } else {
            extra_headers
        };
        let active_body = if send_body { initial_body } else { &[] };
        let written = execute_http_exchange_unlocked(
            &HttpExchangeSpec {
                method: &cur_method_buf[..cur_method_len],
                url_slice: active_url,
                extra_headers: active_headers,
                body: active_body,
                preserve_response_headers: true,
                disallow_local_dest: hop > 0 && !initial_was_local,
            },
            out_buf,
            out_buf_max,
            meta,
        );
        if written == 0 {
            return 0;
        }

        let is_redirect = matches!(meta.status_code, 301 | 302 | 303 | 307 | 308);
        if is_redirect && meta.redirect_len > 0 {
            let was_https = starts_with_ignore_ascii_case(active_url, b"https://");
            let Some(resolve_cap) = active_url
                .len()
                .checked_add(meta.redirect_len)
                .and_then(|n| n.checked_add(64))
                .map(|n| n.max(4096))
            else {
                return 0;
            };
            let mut resolved_url = alloc::vec::Vec::new();
            if try_reserve_net_vec(&mut resolved_url, resolve_cap).is_none() {
                return 0;
            }
            resolved_url.resize(resolve_cap, 0);
            let Some(rlen) = validate_redirect_hop(
                initial_was_local,
                was_https,
                active_url,
                meta.redirect_slice(),
                &mut resolved_url,
            ) else {
                return 0;
            };
            if !follow_redirects {
                meta.set_final_url(active_url);
                return written;
            }
            let cross_origin = match (
                parse_http_or_https_url(active_url),
                parse_http_or_https_url(&resolved_url[..rlen]),
            ) {
                (Some(prev_u), Some(next_u)) => !is_same_http_origin(&prev_u, &next_u),
                _ => return 0,
            };
            let rewrite_to_get = should_rewrite_redirect_method_to_get(
                meta.status_code,
                &cur_method_buf[..cur_method_len],
            );
            if rewrite_to_get {
                cur_method_buf[..3].copy_from_slice(b"GET");
                cur_method_len = 3;
                send_body = false;
            }
            if cross_origin || rewrite_to_get {
                let next_cap = active_headers.len().max(HTTP_REQ_HDR_CAP);
                let mut next_hdrs = alloc::vec::Vec::new();
                if try_reserve_net_vec(&mut next_hdrs, next_cap).is_none() {
                    return 0;
                }
                next_hdrs.resize(next_cap, 0);
                let Some(nh_len) = rewrite_headers_for_redirect(
                    active_headers,
                    cross_origin,
                    rewrite_to_get,
                    &mut next_hdrs,
                ) else {
                    return 0;
                };
                redirected_hdrs = next_hdrs;
                redirected_hdrs_len = nh_len;
                use_redirected_hdrs = true;
            }
            current_url.clear();
            current_url.extend_from_slice(&resolved_url[..rlen]);
            continue;
        }
        meta.set_final_url(active_url);
        return written;
    }
    0
}
