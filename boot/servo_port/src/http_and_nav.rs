#[cfg(not(test))]
use super::*;

// ==========================================================================
// Typed Byte-Slice JSON Queue Parser (`window.__hros_drain_queue`)
// ==========================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct QueuedHttpReq {
    pub(crate) req_type: String,
    pub(crate) id: u64,
    pub(crate) url: String,
    pub(crate) method: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TaggedQueuedHttpReq {
    pub(crate) tab_id: u32,
    pub(crate) captured_origin: Option<String>,
    pub(crate) req: QueuedHttpReq,
}

/// Validates that a queued async request still belongs to `target_tab_id`, its `captured_origin`
/// at drain time matches the tab's current origin, and both authorize the target URL.
pub(crate) fn authorize_tagged_queued_request(
    tagged: &TaggedQueuedHttpReq,
    full_url: &str,
    target_tab_id: u32,
    current_tab_origin: Option<&str>,
) -> bool {
    if tagged.tab_id != target_tab_id {
        return false;
    }
    let captured_origin = tagged.captured_origin.as_deref();
    if serialize_document_origin(captured_origin) != serialize_document_origin(current_tab_origin) {
        return false;
    }
    let req_url = tagged.req.url.as_str();
    is_kernel_rpc_authorized(req_url, captured_origin)
        && is_kernel_rpc_authorized(full_url, captured_origin)
        && is_kernel_rpc_authorized(req_url, current_tab_origin)
        && is_kernel_rpc_authorized(full_url, current_tab_origin)
}

// ==========================================================================
// SEC-02: Origin-Gated `/api/kernel/*` Privileged RPC Guard (see `html_loader`)
// ==========================================================================
pub use crate::html_loader::{is_kernel_privileged_api_url, is_kernel_rpc_authorized};
pub(crate) use crate::json_queue::{json_escape, parse_queued_http_reqs};

// ==========================================================================
// HTTP Response Parsing & JS Promise Resolution
// ==========================================================================

pub(crate) const HTTP_STATUS_OK: u16 = 200;
pub(crate) const HTTP_STATUS_BAD_GATEWAY: u16 = 502;
const HDR_TRANSFER_ENCODING: &str = "transfer-encoding";
const HDR_CONTENT_ENCODING: &str = "content-encoding";
const HDR_CONTENT_LENGTH: &str = "content-length";

pub(crate) struct ParsedHttpResponse<'a> {
    pub(crate) status_code: u16,
    pub(crate) status_text: &'a str,
    pub(crate) headers: Vec<(&'a str, &'a str)>,
    pub(crate) body: &'a [u8],
}

/// Owned, framing-sanitized HTTP response forwarded directly to `servo::BareMetalHttpResponse`
/// without synthesizing wildcard `Access-Control-Allow-Origin: *` or forging `200 OK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OwnedSubresourceHttpResponse {
    pub(crate) status_code: u16,
    pub(crate) reason: Vec<u8>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

fn find_header_body_split(raw: &[u8]) -> usize {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return pos + 4;
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return pos + 2;
    }
    raw.len()
}

fn parse_status_line(status_line: &[u8]) -> (u16, &str) {
    if !status_line.starts_with(b"HTTP/") && !status_line.starts_with(b"http/") {
        return (HTTP_STATUS_OK, "OK");
    }
    let mut i = 0;
    while i < status_line.len() && status_line[i] != b' ' {
        i += 1;
    }
    while i < status_line.len() && status_line[i] == b' ' {
        i += 1;
    }
    if i + 3 > status_line.len() {
        return (HTTP_STATUS_BAD_GATEWAY, "Bad Gateway");
    }
    let (s0, s1, s2) = (status_line[i], status_line[i + 1], status_line[i + 2]);
    if !s0.is_ascii_digit() || !s1.is_ascii_digit() || !s2.is_ascii_digit() {
        return (HTTP_STATUS_BAD_GATEWAY, "Bad Gateway");
    }
    let status_code = ((s0 - b'0') as u16) * 100 + ((s1 - b'0') as u16) * 10 + ((s2 - b'0') as u16);
    i += 3;
    if i < status_line.len() && !matches!(status_line[i], b' ' | b'\t' | b'\r' | b'\n') {
        return (HTTP_STATUS_BAD_GATEWAY, "Bad Gateway");
    }
    while i < status_line.len() && status_line[i] == b' ' {
        i += 1;
    }
    let status_text = core::str::from_utf8(&status_line[i..]).map_or("", str::trim);
    (status_code, status_text)
}

fn trim_ascii_hspace(slice: &[u8]) -> &[u8] {
    let mut start = 0;
    while start < slice.len() && (slice[start] == b' ' || slice[start] == b'\t') {
        start += 1;
    }
    let mut end = slice.len();
    while end > start && (slice[end - 1] == b' ' || slice[end - 1] == b'\t') {
        end -= 1;
    }
    &slice[start..end]
}

pub(crate) fn parse_http_response_hros<'a>(raw: &'a [u8]) -> ParsedHttpResponse<'a> {
    if raw.is_empty() {
        return ParsedHttpResponse {
            status_code: 0,
            status_text: "",
            headers: Vec::new(),
            body: &[],
        };
    }
    if !raw.starts_with(b"HTTP/") && !raw.starts_with(b"http/") {
        return ParsedHttpResponse {
            status_code: 200,
            status_text: "OK",
            headers: Vec::new(),
            body: raw,
        };
    }

    let header_end = find_header_body_split(raw);
    let header_bytes = &raw[..header_end];
    let body_bytes = if header_end < raw.len() {
        &raw[header_end..]
    } else {
        &[]
    };
    let first_line_end = match header_bytes.iter().position(|&b| b == b'\r' || b == b'\n') {
        Some(pos) => pos,
        None => header_bytes.len(),
    };
    let (status_code, status_text) = parse_status_line(&header_bytes[..first_line_end]);

    let mut headers = Vec::new();
    for raw_line in header_bytes[first_line_end..].split(|&b| b == b'\n') {
        let line = match raw_line.strip_suffix(b"\r") {
            Some(trimmed) => trimmed,
            None => raw_line,
        };
        if line.is_empty() {
            continue;
        }
        if let Some(colon_pos) = line.iter().position(|&b| b == b':') {
            let name_bytes = trim_ascii_hspace(&line[..colon_pos]);
            let val_bytes = trim_ascii_hspace(&line[colon_pos + 1..]);
            if let (Ok(name_str), Ok(val_str)) = (
                core::str::from_utf8(name_bytes),
                core::str::from_utf8(val_bytes),
            ) {
                headers.push((name_str, val_str));
            }
        }
    }

    ParsedHttpResponse {
        status_code,
        status_text,
        headers,
        body: body_bytes,
    }
}

/// Converts raw HTTP response bytes into an owned [`OwnedSubresourceHttpResponse`] preserving
/// the server's real status code, reason phrase, and validated headers while stripping only
/// already-decoded framing headers (`transfer-encoding`, `content-encoding`, and pre-decoding
/// `content-length`). Never injects synthetic `Access-Control-Allow-Origin` or overrides status.
pub(crate) fn build_subresource_http_response(raw: &[u8]) -> Option<OwnedSubresourceHttpResponse> {
    let parsed = parse_http_response_hros(raw);
    if parsed.status_code == 0 {
        return None;
    }
    let decoded_framing = parsed.headers.iter().any(|(name, _)| {
        name.eq_ignore_ascii_case(HDR_TRANSFER_ENCODING)
            || name.eq_ignore_ascii_case(HDR_CONTENT_ENCODING)
    });
    let mut headers = Vec::with_capacity(parsed.headers.len());
    for (name, val) in parsed.headers {
        if name.eq_ignore_ascii_case(HDR_TRANSFER_ENCODING)
            || name.eq_ignore_ascii_case(HDR_CONTENT_ENCODING)
            || (decoded_framing && name.eq_ignore_ascii_case(HDR_CONTENT_LENGTH))
        {
            continue;
        }
        if is_valid_http_token(name) && is_valid_http_header_value(val) {
            headers.push((String::from(name), String::from(val)));
        }
    }
    Some(OwnedSubresourceHttpResponse {
        status_code: parsed.status_code,
        reason: parsed.status_text.as_bytes().to_vec(),
        headers,
        body: parsed.body.to_vec(),
    })
}

fn is_valid_http_token_byte(b: u8) -> bool {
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

pub(crate) fn is_valid_http_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_valid_http_token_byte)
}

fn is_valid_http_header_value(val: &str) -> bool {
    !val.bytes()
        .any(|b| matches!(b, b'\r' | b'\n' | b'\0') || (b < 0x20 && b != b'\t') || b == 0x7F)
}

const FORBIDDEN_OUTBOUND_REQUEST_HEADERS: &[&str] = &[
    "accept-charset",
    "accept-encoding",
    "access-control-request-headers",
    "access-control-request-method",
    "access-control-request-private-network",
    "connection",
    "content-length",
    "cookie",
    "cookie2",
    "date",
    "dnt",
    "expect",
    "host",
    "keep-alive",
    "permissions-policy",
    "referer",
    "set-cookie",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "via",
];

/// Returns `true` for all WHATWG Fetch forbidden request header names (including `Proxy-*`
/// and `Sec-*` prefixes, case-insensitive). `Origin` is validated separately against the
/// authoritative initiator origin.
pub(crate) fn is_forbidden_outbound_request_header(name: &str) -> bool {
    let nb = name.as_bytes();
    (nb.len() >= 6 && nb[..6].eq_ignore_ascii_case(b"proxy-"))
        || (nb.len() >= 4 && nb[..4].eq_ignore_ascii_case(b"sec-"))
        || FORBIDDEN_OUTBOUND_REQUEST_HEADERS
            .iter()
            .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
}

/// Normalizes supported HTTP methods for `BARE_METAL_HTTP_FETCHER`, rejecting unknown/smuggled tokens.
pub(crate) fn normalize_bare_metal_http_method(raw_method: &str) -> Option<&'static str> {
    if !is_valid_http_token(raw_method) {
        return None;
    }
    if raw_method.eq_ignore_ascii_case("GET") {
        Some("GET")
    } else if raw_method.eq_ignore_ascii_case("HEAD") {
        Some("HEAD")
    } else if raw_method.eq_ignore_ascii_case("POST") {
        Some("POST")
    } else if raw_method.eq_ignore_ascii_case("PUT") {
        Some("PUT")
    } else if raw_method.eq_ignore_ascii_case("DELETE") {
        Some("DELETE")
    } else if raw_method.eq_ignore_ascii_case("OPTIONS") {
        Some("OPTIONS")
    } else if raw_method.eq_ignore_ascii_case("PATCH") {
        Some("PATCH")
    } else {
        None
    }
}

pub(crate) fn format_sanitized_outbound_headers(
    headers: &[(String, String)],
) -> Result<String, &'static str> {
    let mut extra_headers = String::new();
    for (k, v) in headers {
        if !is_valid_http_token(k) {
            return Err("Invalid HTTP header name");
        }
        if !is_valid_http_header_value(v) {
            return Err("Forbidden CRLF or control byte in HTTP header value");
        }
        if is_forbidden_outbound_request_header(k) || k.eq_ignore_ascii_case("origin") {
            continue;
        }
        let trimmed_v = v.trim_matches([' ', '\t']);
        extra_headers.push_str(k);
        extra_headers.push_str(": ");
        extra_headers.push_str(trimmed_v);
        extra_headers.push_str("\r\n");
    }
    Ok(extra_headers)
}

/// Sanitizes Servo `HeaderMap` pairs for [`bare_metal_http_fetch`], stripping all WHATWG Fetch
/// forbidden request headers and any caller-supplied `Origin` header, then appending the single
/// authoritative `Origin: <resolved_origin>\r\n` header for `http(s)://` targets.
pub(crate) fn format_bare_metal_request_headers(
    headers: &[(&str, &str)],
    resolved_origin: &str,
    target_url: &str,
) -> Result<String, &'static str> {
    let mut extra_headers = String::new();
    for &(k, v) in headers {
        if !is_valid_http_token(k) {
            return Err("Invalid HTTP header name");
        }
        if !is_valid_http_header_value(v) {
            return Err("Forbidden CRLF or control byte in HTTP header value");
        }
        if is_forbidden_outbound_request_header(k) || k.eq_ignore_ascii_case("origin") {
            continue;
        }
        let trimmed_v = v.trim_matches([' ', '\t']);
        extra_headers.push_str(k);
        extra_headers.push_str(": ");
        extra_headers.push_str(trimmed_v);
        extra_headers.push_str("\r\n");
    }
    if is_http_or_https_target(target_url) {
        if !is_valid_http_header_value(resolved_origin) {
            return Err("Invalid serialized Origin value");
        }
        extra_headers.push_str("Origin: ");
        extra_headers.push_str(resolved_origin);
        extra_headers.push_str("\r\n");
    }
    Ok(extra_headers)
}

/// Resolves root-relative `/path` URLs against the initiating tab's serialized `http(s)://`
/// origin, reserving `http://10.0.2.2:18080` strictly for built-in local origins (`about:*`,
/// `file://`, `exfat://`, `None`) and never resolving opaque `data:`/`blob:` origins to the gateway.
pub(crate) fn resolve_queued_request_url(req_url: &str, tab_origin: Option<&str>) -> String {
    if !(req_url.starts_with('/') && !req_url.starts_with("//") && !req_url.starts_with("/\\")) {
        return String::from(req_url);
    }
    let Some(trimmed) = tab_origin.map(str::trim).filter(|s| !s.is_empty()) else {
        return format!("http://10.0.2.2:18080{req_url}");
    };
    if let Some(http_orig) = crate::url_security::extract_serialized_http_origin(trimmed) {
        return format!("{http_orig}{req_url}");
    }
    let tb = trimmed.as_bytes();
    let is_local_builtin = (tb.len() >= 6 && tb[..6].eq_ignore_ascii_case(b"about:"))
        || (tb.len() >= 7 && tb[..7].eq_ignore_ascii_case(b"file://"))
        || (tb.len() >= 8 && tb[..8].eq_ignore_ascii_case(b"exfat://"));
    if is_local_builtin {
        format!("http://10.0.2.2:18080{req_url}")
    } else {
        String::from(req_url)
    }
}

pub(crate) fn serialize_document_origin(doc_url: Option<&str>) -> String {
    let Some(trimmed) = doc_url.map(str::trim).filter(|s| !s.is_empty()) else {
        return String::from("null");
    };
    if trimmed.eq_ignore_ascii_case("about:desktop") {
        return String::from("about:desktop");
    }
    crate::url_security::extract_serialized_http_origin(trimmed)
        .unwrap_or_else(|| String::from("null"))
}

fn is_http_or_https_target(url: &str) -> bool {
    let b = url.trim().as_bytes();
    (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
}

pub(crate) fn format_outbound_headers_with_origin(
    headers: &[(String, String)],
    doc_url: Option<&str>,
    target_url: &str,
) -> Result<String, &'static str> {
    let mut extra_headers = format_sanitized_outbound_headers(headers)?;
    if !is_http_or_https_target(target_url) {
        return Ok(extra_headers);
    }
    let expected_origin = serialize_document_origin(doc_url);
    let mut existing_origin: Option<&str> = None;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("origin") {
            if existing_origin.is_some() {
                return Err("Duplicate Origin header");
            }
            existing_origin = Some(v.trim_matches([' ', '\t']));
        }
    }
    if let Some(val) = existing_origin {
        if !val.eq_ignore_ascii_case(&expected_origin) {
            return Err("Forbidden Origin header spoof");
        }
    }
    extra_headers.push_str("Origin: ");
    extra_headers.push_str(&expected_origin);
    extra_headers.push_str("\r\n");
    Ok(extra_headers)
}

#[cfg(not(test))]
mod servo_http_nav_glue {
    #[cfg(not(test))]
    use super::*;

    fn eval_js_logged(webview: &WebView, script: String) {
        webview.evaluate_javascript(script, |res| {
            if let Err(err) = res {
                unsafe {
                    serial_log(format!("[SERVO] JS evaluation error: {:?}", err).as_bytes());
                }
            }
        });
    }

    fn reject_queued_request(webview: &WebView, req: &QueuedHttpReq, status: u16, reason: &str) {
        let status_label = if status == 403 {
            "Forbidden"
        } else {
            "Network Error"
        };
        let script = if req.req_type == "fetch" {
            format!(
            "if (typeof window !== 'undefined' && window.__hros_resolve_fetch) window.__hros_resolve_fetch({}, {}, {}, \"{{}}\", \"\", {});",
            req.id,
            status,
            json_escape(status_label),
            json_escape(reason),
        )
        } else {
            format!(
            "if (typeof window !== 'undefined' && window.__hros_resolve_xhr) window.__hros_resolve_xhr({}, {}, {}, \"\", \"{{}}\", \"\", {});",
            req.id,
            status,
            json_escape(status_label),
            json_escape(reason),
        )
        };
        eval_js_logged(webview, script);
    }

    fn resolve_queued_request_from_bytes(
        webview: &WebView,
        req: &QueuedHttpReq,
        resp_slice: &[u8],
    ) {
        let parsed = parse_http_response_hros(resp_slice);
        let body_str = String::from_utf8_lossy(parsed.body);

        let mut headers_json = String::from("{");
        let mut headers_raw = String::new();
        for (i, (k, v)) in parsed.headers.iter().enumerate() {
            if i > 0 {
                headers_json.push_str(", ");
            }
            headers_json.push_str(&json_escape(k));
            headers_json.push_str(": ");
            headers_json.push_str(&json_escape(v));

            headers_raw.push_str(k);
            headers_raw.push_str(": ");
            headers_raw.push_str(v);
            headers_raw.push_str("\r\n");
        }
        headers_json.push('}');

        let script = if req.req_type == "fetch" {
            format!(
            "if (typeof window !== 'undefined' && window.__hros_resolve_fetch) window.__hros_resolve_fetch({}, {}, {}, {}, {}, null);",
            req.id,
            parsed.status_code,
            json_escape(parsed.status_text),
            json_escape(&headers_json),
            json_escape(&body_str),
        )
        } else {
            format!(
            "if (typeof window !== 'undefined' && window.__hros_resolve_xhr) window.__hros_resolve_xhr({}, {}, {}, {}, {}, {}, null);",
            req.id,
            parsed.status_code,
            json_escape(parsed.status_text),
            json_escape(&headers_raw),
            json_escape(&headers_json),
            json_escape(&body_str),
        )
        };
        eval_js_logged(webview, script);
    }

    fn into_bare_metal_response(
        resp: super::OwnedSubresourceHttpResponse,
    ) -> BareMetalHttpResponse {
        BareMetalHttpResponse {
            status_code: resp.status_code,
            reason: resp.reason,
            headers: resp.headers,
            body: resp.body,
        }
    }

    fn plain_error_response(status_code: u16, reason: &str, body: &str) -> BareMetalHttpResponse {
        BareMetalHttpResponse {
            status_code,
            reason: reason.as_bytes().to_vec(),
            headers: vec![(
                String::from("Content-Type"),
                String::from("text/plain; charset=utf-8"),
            )],
            body: body.as_bytes().to_vec(),
        }
    }

    /// Executes an HTTP/HTTPS request for Servo's `ResourceManager`, deriving initiator `Origin`
    /// strictly from `req` (never foreground tab state), preserving method, sanitized headers,
    /// and raw body bytes, and returning the honest parsed status code, reason, and headers.
    pub(crate) fn bare_metal_http_fetch(
        req: &BareMetalHttpRequest<'_>,
    ) -> Option<BareMetalHttpResponse> {
        let Some(method) = super::normalize_bare_metal_http_method(req.method) else {
            unsafe {
                serial_log(b"[SERVO-SEC] Blocked unsupported bare-metal HTTP method");
            }
            return Some(plain_error_response(
                405,
                "Method Not Allowed",
                "405 Method Not Allowed",
            ));
        };
        let resolved_origin =
            crate::resolve_subresource_request_origin(&req.origin, req.document_url);
        if let Err(forbidden_resp) =
            crate::authorize_subresource_url_for_origin(req.url, &resolved_origin)
        {
            unsafe {
                serial_log(
                    b"[SERVO-SEC] Blocked unauthorized subresource /api/kernel or jsonp request",
                );
            }
            return Some(into_bare_metal_response(forbidden_resp));
        }
        let is_ext_top_safe_nav = req.is_top_level_navigation
            && matches!(method, "GET" | "HEAD")
            && !crate::url_security::is_local_kernel_target_host(req.url);
        let extra_headers = if is_ext_top_safe_nav {
            match super::format_sanitized_outbound_headers(
                &req.headers
                    .iter()
                    .map(|&(k, v)| (String::from(k), String::from(v)))
                    .collect::<Vec<_>>(),
            ) {
                Ok(hdrs) => hdrs,
                Err(_hdr_err) => {
                    unsafe {
                        serial_log(b"[SERVO-SEC] Blocked malformed bare-metal request header");
                    }
                    return Some(plain_error_response(400, "Bad Request", "400 Bad Request"));
                }
            }
        } else {
            match super::format_bare_metal_request_headers(&req.headers, &resolved_origin, req.url)
            {
                Ok(hdrs) => hdrs,
                Err(_hdr_err) => {
                    unsafe {
                        serial_log(b"[SERVO-SEC] Blocked malformed bare-metal request header");
                    }
                    return Some(plain_error_response(400, "Bad Request", "400 Bad Request"));
                }
            }
        };
        let body_bytes: &[u8] = if method == "HEAD" { &[] } else { req.body };
        const FETCH_CAP: usize = 8 * 1024 * 1024;
        static FETCH_POOL: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        let mut fetch_buf = {
            let mut guard = FETCH_POOL.lock().unwrap_or_else(|e| e.into_inner());
            let pooled = core::mem::take(&mut *guard);
            if pooled.len() == FETCH_CAP {
                pooled
            } else {
                vec![0u8; FETCH_CAP]
            }
        };
        let initiator_host = crate::browser_views::extract_http_initiator_host(&resolved_origin);
        let mut req_flags = 0u32;
        if !req.credentials_flag {
            req_flags |= crate::browser_views::HROS_HTTP_FLAG_OMIT_CREDENTIALS;
        }
        if req.is_top_level_navigation && matches!(method, "GET" | "HEAD") {
            req_flags |= crate::browser_views::HROS_HTTP_FLAG_TOP_LEVEL_SAFE_NAV;
        }
        let n = unsafe {
            crate::browser_views::send_raw_http_request_partitioned(
                method,
                req.url,
                &extra_headers,
                body_bytes,
                req.cookie_partition.as_bytes(),
                initiator_host.as_bytes(),
                req_flags,
                fetch_buf.as_mut_ptr(),
                FETCH_CAP,
            )
        };
        if n == 0 && req.is_top_level_navigation {
            let err_msg = unsafe { crate::browser_views::read_last_net_fetch_error_message() };
            crate::browser_views::record_top_level_nav_error(&req.webview_tag, req.url, &err_msg);
        }
        let result = (n > 0)
            .then(|| super::build_subresource_http_response(&fetch_buf[..n.min(FETCH_CAP)]))
            .flatten()
            .map(|mut resp| {
                if method == "HEAD" {
                    resp.body.clear();
                }
                into_bare_metal_response(resp)
            });
        let mut guard = FETCH_POOL.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            *guard = fetch_buf;
        }
        result
    }

    unsafe fn send_raw_http_request(
        method: &str,
        full_url: &str,
        extra_headers: &str,
        body: &[u8],
        buf_ptr: *mut u8,
        buf_cap: usize,
    ) -> usize {
        if let Some(n) = crate::flm_routes::dispatch(method, full_url, body, buf_ptr, buf_cap) {
            return n;
        }
        extern "C" {
            fn hr_http_request(
                method_ptr: *const u8,
                method_len: usize,
                url_ptr: *const u8,
                url_len: usize,
                headers_ptr: *const u8,
                headers_len: usize,
                body_ptr: *const u8,
                body_len: usize,
                out_buf: *mut u8,
                out_buf_max: usize,
            ) -> usize;
        }
        hr_http_request(
            method.as_ptr(),
            method.len(),
            full_url.as_ptr(),
            full_url.len(),
            extra_headers.as_ptr(),
            extra_headers.len(),
            body.as_ptr(),
            body.len(),
            buf_ptr,
            buf_cap,
        )
    }

    fn execute_and_resolve_request(
        tab_id: u32,
        webview: &WebView,
        delegate: &Rc<HrOsDelegate>,
        tagged: TaggedQueuedHttpReq,
    ) {
        let (full_url, doc_origin, origin_allowed) = match delegate.current_url.lock() {
            Ok(guard) => {
                let cur = guard.clone();
                let resolved_url = resolve_queued_request_url(
                    &tagged.req.url,
                    cur.as_deref().or(tagged.captured_origin.as_deref()),
                );
                let allowed =
                    authorize_tagged_queued_request(&tagged, &resolved_url, tab_id, cur.as_deref());
                (
                    resolved_url,
                    tagged.captured_origin.clone().or(cur),
                    allowed,
                )
            }
            Err(_poison_err) => (tagged.req.url.clone(), None, false),
        };
        let req = tagged.req;
        if !origin_allowed {
            unsafe {
                serial_log(b"[SERVO-SEC] Blocked unauthorized or cross-tab queued HTTP request");
            }
            reject_queued_request(webview, &req, 403, "Origin denied for /api/kernel/ RPC");
            delegate.needs_composite.store(true, Ordering::Release);
            return;
        }

        if !is_valid_http_token(&req.method) {
            unsafe {
                serial_log(b"[SERVO-SEC] Blocked invalid HTTP method token");
            }
            reject_queued_request(webview, &req, 0, "Invalid HTTP method");
            delegate.needs_composite.store(true, Ordering::Release);
            return;
        }

        let extra_headers = match format_outbound_headers_with_origin(
            &req.headers,
            doc_origin.as_deref(),
            &full_url,
        ) {
            Ok(hdrs) => hdrs,
            Err(reason) => {
                unsafe {
                    serial_log(b"[SERVO-SEC] Blocked invalid/CRLF outbound HTTP header");
                }
                reject_queued_request(webview, &req, 0, reason);
                delegate.needs_composite.store(true, Ordering::Release);
                return;
            }
        };

        const ASYNC_BUF_CAP: usize = 8 * 1024 * 1024;
        static ASYNC_RESP_POOL: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        let mut resp_buf = {
            let mut guard = ASYNC_RESP_POOL.lock().unwrap_or_else(|e| e.into_inner());
            let pooled = core::mem::take(&mut *guard);
            if pooled.len() == ASYNC_BUF_CAP {
                pooled
            } else {
                vec![0u8; ASYNC_BUF_CAP]
            }
        };
        let body_bytes: &[u8] = if req.method.eq_ignore_ascii_case("HEAD") {
            &[]
        } else {
            req.body.as_bytes()
        };
        let n = unsafe {
            send_raw_http_request(
                &req.method,
                &full_url,
                &extra_headers,
                body_bytes,
                resp_buf.as_mut_ptr(),
                ASYNC_BUF_CAP,
            )
        };

        if n > 0 {
            let clamped_n = n.min(ASYNC_BUF_CAP);
            resolve_queued_request_from_bytes(webview, &req, &resp_buf[..clamped_n]);
        } else {
            let msg = if req.req_type == "fetch" {
                "Failed to fetch"
            } else {
                "Network request failed"
            };
            reject_queued_request(webview, &req, 0, msg);
        }
        let mut guard = ASYNC_RESP_POOL.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            *guard = resp_buf;
        }

        delegate.needs_composite.store(true, Ordering::Release);
    }

    unsafe fn spin_servo_adaptive(
        servo: &servo::Servo,
        waker_flag: &AtomicBool,
        needs_composite: &AtomicBool,
        max_extra_spins: usize,
    ) {
        extern "C" {
            fn hr_set_exception_recovery() -> u64;
            fn hr_clear_exception_recovery();
        }

        waker_flag.store(false, Ordering::Release);
        if hr_set_exception_recovery() == 0 {
            servo.spin_event_loop();
            hr_clear_exception_recovery();
        }
        std::thread::yield_now();

        for _ in 0..max_extra_spins {
            if needs_composite.load(Ordering::Acquire) || !waker_flag.swap(false, Ordering::AcqRel)
            {
                break;
            }
            if hr_set_exception_recovery() == 0 {
                servo.spin_event_loop();
                hr_clear_exception_recovery();
            }
            std::thread::yield_now();
        }
    }

    fn decrement_if_positive(counter: &AtomicU32) -> bool {
        let mut cur = counter.load(Ordering::Acquire);
        while cur > 0 {
            match counter.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
        false
    }

    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_tick(out_needs_present: *mut bool) -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };

        static DRAIN_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
        static LAST_TICK_HAD_REQS: AtomicBool = AtomicBool::new(false);
        static IDLE_DRAIN_COUNTER: AtomicU32 = AtomicU32::new(0);
        static PENDING_REQS: Mutex<Vec<TaggedQueuedHttpReq>> = Mutex::new(Vec::new());

        let active_tab = match state.tabs.get(state.active_tab_idx) {
            Some(t) => t,
            None => return 0,
        };

        let input_recent = decrement_if_positive(&INPUT_ACTIVITY_TICKS);
        let load_incomplete = !active_tab.delegate.load_complete.load(Ordering::Acquire);
        let prev_had_reqs = LAST_TICK_HAD_REQS.load(Ordering::Acquire);
        let tick_seq = IDLE_DRAIN_COUNTER.fetch_add(1, Ordering::Relaxed);
        let active_origin = crate::lock_mutex_unpoisoned(&active_tab.delegate.current_url).clone();
        let is_idle_desktop =
            crate::browser_views::is_desktop_shell_origin(active_origin.as_deref());
        let pane_busy = state.browser_pane.is_active_loading_or_animating();
        let periodic_mask = if is_idle_desktop && !pane_busy { 7 } else { 1 };
        let should_poll_queue = prev_had_reqs
            || load_incomplete
            || input_recent
            || pane_busy
            || (tick_seq & periodic_mask) == 0;

        if should_poll_queue {
            state
                .browser_pane
                .schedule_cmd_drain_if_desktop(active_tab, active_origin.as_deref());
        }
        if should_poll_queue && !DRAIN_IN_FLIGHT.swap(true, Ordering::AcqRel) {
            let drain_tab_id = active_tab.id;
            let captured_origin = active_origin;
            active_tab.webview.evaluate_javascript(
                "if (typeof window !== 'undefined' && window.__hros_drain_queue) window.__hros_drain_queue(); else '';",
                move |res| {
                    DRAIN_IN_FLIGHT.store(false, Ordering::Release);
                    match res {
                        Ok(JSValue::String(json_str)) => {
                            if !json_str.is_empty() && json_str != "[]" && json_str != "null" {
                                if let Some(reqs) = parse_queued_http_reqs(json_str.as_bytes()) {
                                    if !reqs.is_empty() {
                                        let mut pending = crate::lock_mutex_unpoisoned(&PENDING_REQS);
                                        pending.extend(reqs.into_iter().map(|req| {
                                            TaggedQueuedHttpReq {
                                                tab_id: drain_tab_id,
                                                captured_origin: captured_origin.clone(),
                                                req,
                                            }
                                        }));
                                    }
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(err) => unsafe {
                            serial_log(
                                format!("[SERVO] drain_queue eval error: {:?}", err).as_bytes(),
                            );
                        },
                    }
                },
            );
        }

        spin_servo_adaptive(
            &state.servo,
            &state.waker_flag,
            &active_tab.delegate.needs_composite,
            7,
        );

        let drained: Vec<TaggedQueuedHttpReq> = {
            let mut q = crate::lock_mutex_unpoisoned(&PENDING_REQS);
            core::mem::take(&mut *q)
        };
        let had_drained_reqs = !drained.is_empty();
        LAST_TICK_HAD_REQS.store(had_drained_reqs, Ordering::Release);

        if had_drained_reqs {
            for tagged in drained {
                if let Some(target_tab) = state.tabs.iter().find(|t| t.id == tagged.tab_id) {
                    execute_and_resolve_request(
                        target_tab.id,
                        &target_tab.webview,
                        &target_tab.delegate,
                        tagged,
                    );
                }
            }
            if let Some(cur_tab) = state.tabs.get(state.active_tab_idx) {
                spin_servo_adaptive(
                    &state.servo,
                    &state.waker_flag,
                    &cur_tab.delegate.needs_composite,
                    3,
                );
            }
        }

        let cur_is_desktop = state.tabs.get(state.active_tab_idx).is_some_and(|t| {
            let cur = crate::lock_mutex_unpoisoned(&t.delegate.current_url);
            crate::browser_views::is_desktop_shell_origin(cur.as_deref())
        });
        let applied_browser_cmds =
            cur_is_desktop && state.browser_pane.apply_pending_cmds(&state.servo);
        if applied_browser_cmds {
            if let Some(cur_tab) = state.tabs.get(state.active_tab_idx) {
                spin_servo_adaptive(
                    &state.servo,
                    &state.waker_flag,
                    &cur_tab.delegate.needs_composite,
                    4,
                );
            }
        }
        let active_tab = match state.tabs.get(state.active_tab_idx) {
            Some(t) => t,
            None => return 0,
        };
        let needs_present = active_tab
            .delegate
            .needs_composite
            .swap(false, Ordering::AcqRel);
        if needs_present {
            ensure_context_current(&state.rendering_context);
            state.rendering_context.prepare_for_rendering();
            active_tab.webview.paint();
            state.rendering_context.present();
        }
        let pane_dirty = state.browser_pane.paint_dirty_active_view();
        if let Some(cur_tab) = state.tabs.get(state.active_tab_idx) {
            let cur = crate::lock_mutex_unpoisoned(&cur_tab.delegate.current_url);
            if crate::browser_views::is_desktop_shell_origin(cur.as_deref()) {
                state.browser_pane.flush_state_updates_to_desktop(cur_tab);
            }
        }

        if !out_needs_present.is_null() {
            *out_needs_present = needs_present || pane_dirty;
        }

        0
    }

    /// Query whether the browser currently has active CSS/DOM animations.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_is_animating() -> bool {
        match (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
            Some(s) => {
                s.browser_pane.is_active_loading_or_animating()
                    || s.browser_pane.any_needs_composite()
                    || s.tabs.get(s.active_tab_idx).is_some_and(|active_tab| {
                        active_tab.webview.animating()
                            || active_tab.delegate.animating.load(Ordering::Acquire)
                            || active_tab.delegate.needs_composite.load(Ordering::Acquire)
                    })
            }
            None => false,
        }
    }

    /// Query whether the browser can navigate back in its history stack.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_can_go_back() -> bool {
        match (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
            Some(s) => s
                .tabs
                .get(s.active_tab_idx)
                .is_some_and(|t| t.webview.can_go_back()),
            None => false,
        }
    }

    /// Navigate back in the browser history stack.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_go_back() -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        if let Some(active_tab) = state.tabs.get(state.active_tab_idx) {
            if active_tab.webview.can_go_back() {
                active_tab
                    .delegate
                    .load_complete
                    .store(false, Ordering::Release);
                active_tab
                    .delegate
                    .frames_after_load
                    .store(0, Ordering::Release);
                INPUT_ACTIVITY_TICKS.store(8, Ordering::Release);
                *crate::lock_mutex_unpoisoned(&active_tab.delegate.screenshot_image) = None;
                active_tab.webview.go_back(1);
                0
            } else {
                -1
            }
        } else {
            -1
        }
    }

    /// Query whether the browser can navigate forward in its history stack.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_can_go_forward() -> bool {
        match (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
            Some(s) => s
                .tabs
                .get(s.active_tab_idx)
                .is_some_and(|t| t.webview.can_go_forward()),
            None => false,
        }
    }

    /// Navigate forward in the browser history stack.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_go_forward() -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        if let Some(active_tab) = state.tabs.get(state.active_tab_idx) {
            if active_tab.webview.can_go_forward() {
                active_tab
                    .delegate
                    .load_complete
                    .store(false, Ordering::Release);
                active_tab
                    .delegate
                    .frames_after_load
                    .store(0, Ordering::Release);
                INPUT_ACTIVITY_TICKS.store(8, Ordering::Release);
                *crate::lock_mutex_unpoisoned(&active_tab.delegate.screenshot_image) = None;
                active_tab.webview.go_forward(1);
                0
            } else {
                -1
            }
        } else {
            -1
        }
    }

    /// Reload the currently active page (re-fetching over HTTP/HTTPS when the active tab holds a
    /// committed pre-fetched `InternalDataLoad` origin instead of replaying stale `data:` HTML).
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_reload() -> i32 {
        let refetch_origin = match (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
            Some(s) => match s.tabs.get(s.active_tab_idx) {
                Some(active_tab) => crate::html_loader::committed_http_reload_target(
                    &active_tab.delegate.internal_data_load,
                ),
                None => return -1,
            },
            None => return -1,
        };
        if let Some(orig) = refetch_origin {
            return load_url_with_origin(&orig, None);
        }
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        if let Some(active_tab) = state.tabs.get(state.active_tab_idx) {
            active_tab
                .delegate
                .load_complete
                .store(false, Ordering::Release);
            active_tab
                .delegate
                .frames_after_load
                .store(0, Ordering::Release);
            INPUT_ACTIVITY_TICKS.store(8, Ordering::Release);
            *crate::lock_mutex_unpoisoned(&active_tab.delegate.screenshot_image) = None;
            active_tab.webview.reload();
            0
        } else {
            -1
        }
    }

    /// Retrieve the current URL string of the browser.
    ///
    /// Returns the number of bytes written to `out_buf` (excluding null terminator).
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_get_url(out_buf: *mut u8, max_len: usize) -> usize {
        if out_buf.is_null() || max_len == 0 {
            return 0;
        }
        let state = match (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
            Some(s) => s,
            None => return 0,
        };
        if let Some(active_tab) = state.tabs.get(state.active_tab_idx) {
            {
                let guard = crate::lock_mutex_unpoisoned(&active_tab.delegate.current_url);
                if let Some(ref url_str) = *guard {
                    let bytes = url_str.as_bytes();
                    let copy_len = bytes.len().min(max_len.saturating_sub(1));
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, copy_len);
                    *out_buf.add(copy_len) = 0;
                    return copy_len;
                }
            }
            if let Some(url) = active_tab.webview.url() {
                let bytes = url.as_str().as_bytes();
                let copy_len = bytes.len().min(max_len.saturating_sub(1));
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, copy_len);
                *out_buf.add(copy_len) = 0;
                copy_len
            } else {
                0
            }
        } else {
            0
        }
    }

    /// Check and reset the URL change flag.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_has_url_changed() -> bool {
        match (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
            Some(s) => s
                .tabs
                .get(s.active_tab_idx)
                .is_some_and(|t| t.delegate.url_changed.swap(false, Ordering::AcqRel)),
            None => false,
        }
    }

    /// Present the rendered frame to a hardware linear framebuffer.
    ///
    pub use crate::rendering_context::{hr_servo_present_frame, hr_servo_present_frame_damage};
}

#[cfg(not(test))]
pub use servo_http_nav_glue::*;
