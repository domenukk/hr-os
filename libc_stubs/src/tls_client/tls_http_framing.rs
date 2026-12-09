//! HTTP/1.1 request-header formatting (`Host: host:port` on non-default ports) and
//! fail-closed HTTP/1.1 response framing verification over decrypted TLS 1.3 streams.

use super::{append_checked, TlsHttpRequestSpec};

/// Builds a bounds-checked HTTP/1.1 request header block for `spec`, appending `:port` to
/// `Host:` whenever `spec.port` is non-zero and differs from the default HTTPS port (`443`).
#[cfg(test)]
pub(crate) fn build_tls_http_request_headers(
    spec: &TlsHttpRequestSpec<'_>,
    eff_path: &[u8],
    req_buf: &mut [u8],
) -> Option<usize> {
    build_tls_http_request_headers_partitioned(spec, eff_path, None, req_buf)
}

pub(crate) fn build_tls_http_request_headers_partitioned(
    spec: &TlsHttpRequestSpec<'_>,
    eff_path: &[u8],
    meta: Option<&crate::net::HttpResponseMeta>,
    req_buf: &mut [u8],
) -> Option<usize> {
    let mut rlen = 0usize;
    let method = if spec.method.is_empty() {
        b"GET"
    } else {
        spec.method
    };
    if !crate::net::is_valid_http_method(method)
        || !crate::net::is_valid_request_target_and_host(spec.host, eff_path)
    {
        return None;
    }
    let mut ok_hdr = append_checked(req_buf, &mut rlen, method)
        && append_checked(req_buf, &mut rlen, b" ")
        && append_checked(req_buf, &mut rlen, eff_path)
        && append_checked(req_buf, &mut rlen, b" HTTP/1.1\r\nHost: ")
        && append_checked(req_buf, &mut rlen, spec.host);
    if ok_hdr && spec.port != 0 && spec.port != 443 {
        let mut pbuf = [0u8; 10];
        let pstr = crate::format_u32(u32::from(spec.port), &mut pbuf);
        ok_hdr =
            append_checked(req_buf, &mut rlen, b":") && append_checked(req_buf, &mut rlen, pstr);
    }
    if !ok_hdr || !append_checked(req_buf, &mut rlen, b"\r\n") {
        return None;
    }
    if !crate::net::extra_headers_has_field(spec.extra_headers, b"user-agent")
        && !append_checked(
            req_buf,
            &mut rlen,
            b"User-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Servo/1.0 Firefox/128.0\r\n",
        )
    {
        return None;
    }
    if !crate::net::extra_headers_has_field(spec.extra_headers, b"accept")
        && !append_checked(
            req_buf,
            &mut rlen,
            b"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n",
        )
    {
        return None;
    }
    if !crate::net::extra_headers_has_field(spec.extra_headers, b"accept-language")
        && !append_checked(req_buf, &mut rlen, b"Accept-Language: en-US,en;q=0.5\r\n")
    {
        return None;
    }
    if !append_checked(req_buf, &mut rlen, b"Connection: close\r\n") {
        return None;
    }
    if !crate::net::append_sanitized_extra_headers(spec.extra_headers, req_buf, &mut rlen) {
        return None;
    }
    let effective_body = if method.eq_ignore_ascii_case(b"HEAD") {
        &[]
    } else {
        spec.body
    };
    if !crate::net::append_authoritative_content_length(method, effective_body, req_buf, &mut rlen)
    {
        return None;
    }
    let mut cookie_buf = [0u8; 4096];
    let cookie_len = unsafe {
        crate::net::write_cookie_header_for_request_partitioned(
            method,
            spec.host,
            eff_path,
            spec.extra_headers,
            true,
            meta,
            &mut cookie_buf,
        )
    };
    if cookie_len > 0 && !append_checked(req_buf, &mut rlen, &cookie_buf[..cookie_len]) {
        return None;
    }
    append_checked(req_buf, &mut rlen, b"\r\n").then_some(rlen)
}

fn has_complete_chunked_terminator(body: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos < body.len() {
        let mut chunk_size = 0usize;
        let mut digits = 0usize;
        while pos < body.len() {
            let b = body[pos];
            let d = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'f' => (b - b'a' + 10) as usize,
                b'A'..=b'F' => (b - b'A' + 10) as usize,
                _ => break,
            };
            let Some(next) = chunk_size.checked_mul(16).and_then(|v| v.checked_add(d)) else {
                return false;
            };
            chunk_size = next;
            digits += 1;
            pos += 1;
        }
        if digits == 0 {
            return false;
        }
        if pos < body.len() && matches!(body[pos], b';' | b' ' | b'\t') {
            while pos + 1 < body.len() && !(body[pos] == b'\r' && body[pos + 1] == b'\n') {
                if matches!(body[pos], b'\r' | b'\n' | 0) {
                    return false;
                }
                pos += 1;
            }
        }
        if pos + 1 >= body.len() || body[pos] != b'\r' || body[pos + 1] != b'\n' {
            return false;
        }
        pos += 2;
        if chunk_size == 0 {
            // Strictly require RFC 9112 `\r\n` terminator (`0\r\n\r\n` or `0\r\n<trailers>\r\n\r\n`).
            loop {
                if pos + 1 >= body.len() {
                    return false;
                }
                if body[pos] == b'\r' && body[pos + 1] == b'\n' {
                    return true;
                }
                let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
                    return false;
                };
                pos += rel + 2;
            }
        }
        let Some(after_data) = pos.checked_add(chunk_size) else {
            return false;
        };
        if after_data + 2 > body.len() || body[after_data] != b'\r' || body[after_data + 1] != b'\n'
        {
            return false;
        }
        pos = after_data + 2;
    }
    false
}

#[inline]
fn strip_trailing_cr(line: &[u8]) -> &[u8] {
    match line.strip_suffix(b"\r") {
        Some(stripped) => stripped,
        None => line,
    }
}

fn parse_http_status_and_content_length(headers: &[u8]) -> Option<(u16, Option<usize>)> {
    let first_nl = headers.iter().position(|&b| b == b'\n')?;
    let status_line = strip_trailing_cr(&headers[..first_nl]);
    if !status_line.starts_with(b"HTTP/") {
        return None;
    }
    let sp = status_line.iter().position(|&b| b == b' ')?;
    let rest = status_line[sp..]
        .iter()
        .position(|&b| b != b' ')
        .map(|p| &status_line[sp + p..])?;
    if rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let status = u16::from(rest[0] - b'0') * 100
        + u16::from(rest[1] - b'0') * 10
        + u16::from(rest[2] - b'0');

    let mut content_len: Option<usize> = None;
    for raw_line in headers[first_nl + 1..].split(|&b| b == b'\n') {
        let line = strip_trailing_cr(raw_line);
        if line.len() >= 15 && line[..15].eq_ignore_ascii_case(b"content-length:") {
            let mut v = &line[15..];
            while let Some((&b, r)) = v.split_first() {
                if b == b' ' || b == b'\t' {
                    v = r;
                } else {
                    break;
                }
            }
            while let Some((&b, r)) = v.split_last() {
                if b == b' ' || b == b'\t' {
                    v = r;
                } else {
                    break;
                }
            }
            if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                return None;
            }
            let mut parsed = 0usize;
            for &d in v {
                parsed = parsed.checked_mul(10)?.checked_add((d - b'0') as usize)?;
            }
            if let Some(prev) = content_len {
                if prev != parsed {
                    return None;
                }
            }
            content_len = Some(parsed);
        }
    }
    Some((status, content_len))
}

/// Validates HTTP response framing completeness on TLS 1.3 EOF:
/// - Requires complete headers (`\r\n\r\n`).
/// - If `Transfer-Encoding: chunked` is present, requires the terminal `0\r\n...\r\n` chunk.
/// - If `Content-Length: N` is present, requires `body.len() >= N` (unless `HEAD`/`1xx`/`204`/`304`).
/// - If neither `chunked` nor `Content-Length` is present, requires authenticated `saw_close_notify`.
pub fn validate_http_response_eof_framing(
    method: &[u8],
    plain_http: &[u8],
    saw_close_notify: bool,
) -> bool {
    let Some(hdr_split) = plain_http.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let headers = &plain_http[..hdr_split + 4];
    let body = &plain_http[hdr_split + 4..];
    let Some((status, content_len_opt)) = parse_http_status_and_content_length(headers) else {
        return false;
    };
    let bodiless = method.eq_ignore_ascii_case(b"HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304;
    if bodiless {
        return true;
    }
    if crate::net::is_chunked_transfer_encoding(headers) {
        return has_complete_chunked_terminator(body);
    }
    if let Some(expected_len) = content_len_opt {
        return body.len() >= expected_len;
    }
    saw_close_notify
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
pub unsafe fn tls_http_fetch(
    dest_ip: [u8; 4],
    port: u16,
    host: &[u8],
    path: &[u8],
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    super::tls_http_request(
        &TlsHttpRequestSpec {
            dest_ip,
            port,
            method: b"GET",
            host,
            path,
            extra_headers: &[],
            body: &[],
            preserve_response_headers: false,
        },
        out_buf,
        out_buf_max,
        None,
    )
}
