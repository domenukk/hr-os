//! Modular HTML subresource inliner (`<base>`, `<link rel="stylesheet">`, `<style>`,
//! `<script src>`, `<img>`/`<image>`) with HTML-attribute `<base href>` escaping,
//! `</style` / `</script` rawtext breakout sanitization, and HTTP chunked decoding.

use super::*;

pub(super) fn resolve_html_subresource_url(
    base_url: &[u8],
    raw_attr: &[u8],
) -> Option<(alloc::vec::Vec<u8>, alloc::vec::Vec<u8>)> {
    let dec_cap = raw_attr.len().max(1);
    let mut decoded = alloc::vec::Vec::new();
    try_reserve_net_vec(&mut decoded, dec_cap)?;
    decoded.resize(dec_cap, 0);
    let d_len = decode_html_entities(raw_attr, &mut decoded);
    decoded.truncate(d_len);

    let full_cap = base_url
        .len()
        .saturating_add(d_len)
        .saturating_add(32)
        .max(512);
    let mut full_url = alloc::vec::Vec::new();
    try_reserve_net_vec(&mut full_url, full_cap)?;
    full_url.resize(full_cap, 0);
    let full_len = resolve_relative_url(base_url, &decoded, &mut full_url);
    if full_len == 0 {
        return None;
    }
    full_url.truncate(full_len);
    Some((decoded, full_url))
}

struct HtmlOutWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> HtmlOutWriter<'a> {
    #[inline]
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.pos >= self.buf.len()
    }

    #[inline]
    fn write_bytes(&mut self, src: &[u8]) {
        let copy = src.len().min(self.buf.len().saturating_sub(self.pos));
        if copy > 0 {
            self.buf[self.pos..self.pos + copy].copy_from_slice(&src[..copy]);
            self.pos += copy;
        }
    }

    #[inline]
    fn write_byte(&mut self, b: u8) {
        if self.pos < self.buf.len() {
            self.buf[self.pos] = b;
            self.pos += 1;
        }
    }

    fn write_html_attr_escaped(&mut self, raw: &[u8]) {
        for &b in raw {
            match b {
                b'&' => self.write_bytes(b"&amp;"),
                b'"' => self.write_bytes(b"&quot;"),
                b'\'' => self.write_bytes(b"&#39;"),
                b'<' => self.write_bytes(b"&lt;"),
                b'>' => self.write_bytes(b"&gt;"),
                b'\r' | b'\n' | b'\0' => {}
                other => self.write_byte(other),
            }
        }
    }

    /// Writes CSS inside `<style>...</style>`, escaping any case-insensitive `</style`
    /// sequence to CSS hex escape `\3c /style` so untrusted stylesheets cannot break out.
    fn write_sanitized_inline_css(&mut self, css: &[u8]) {
        let mut i = 0usize;
        while i < css.len() {
            if i + 7 <= css.len() && css[i..i + 7].eq_ignore_ascii_case(b"</style") {
                self.write_bytes(b"\\3c ");
                self.write_bytes(&css[i + 1..i + 7]);
                i += 7;
            } else {
                self.write_byte(css[i]);
                i += 1;
            }
        }
    }

    /// Writes JS inside `<script>...</script>`, escaping any case-insensitive `</script`
    /// sequence to `<\/script` so fetched scripts cannot terminate the enclosing tag early.
    fn write_sanitized_inline_js(&mut self, js: &[u8]) {
        let mut i = 0usize;
        while i < js.len() {
            if i + 8 <= js.len() && js[i..i + 8].eq_ignore_ascii_case(b"</script") {
                self.write_bytes(b"<\\/");
                self.write_bytes(&js[i + 2..i + 8]);
                i += 8;
            } else {
                self.write_byte(js[i]);
                i += 1;
            }
        }
    }
}

#[inline]
fn is_tag_boundary_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'/' | b'>')
}

#[inline]
fn starts_with_html_tag(rem: &[u8], tag_prefix_with_lt: &[u8]) -> bool {
    let n = tag_prefix_with_lt.len();
    rem.len() >= n
        && rem[..n].eq_ignore_ascii_case(tag_prefix_with_lt)
        && (rem.len() == n || is_tag_boundary_byte(rem[n]))
}

pub(super) fn should_inline_top_level_html(base_url: &[u8], html_in: &[u8]) -> bool {
    let trimmed_in = match html_in.strip_prefix(b"\xEF\xBB\xBF") {
        Some(stripped) => stripped,
        None => html_in,
    };
    let starts_with_tag = trimmed_in
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace())
        == Some(b'<');
    let is_html = starts_with_tag
        && (find_case_insensitive(html_in, b"<html").is_some()
            || find_case_insensitive(html_in, b"<!doctype").is_some()
            || find_case_insensitive(html_in, b"<head").is_some()
            || find_case_insensitive(html_in, b"<body").is_some());
    is_html
        && find_case_insensitive(base_url, b"/api/jsonp_fetch").is_none()
        && find_case_insensitive(html_in, b"data:image/").is_none()
}

fn has_existing_base_tag(html_in: &[u8]) -> bool {
    let mut pos = 0usize;
    while pos + 5 <= html_in.len() {
        let Some(rel) = find_case_insensitive(&html_in[pos..], b"<base") else {
            return false;
        };
        let idx = pos + rel;
        if idx + 5 == html_in.len() || is_tag_boundary_byte(html_in[idx + 5]) {
            return true;
        }
        pos = idx + 5;
    }
    false
}

fn try_inject_head_base_tag(
    rem: &[u8],
    base_url: &[u8],
    out: &mut HtmlOutWriter<'_>,
) -> Option<usize> {
    if !starts_with_html_tag(rem, b"<head") {
        return None;
    }
    let tag_end = rem.iter().position(|&b| b == b'>')?;
    let head_tag_len = tag_end + 1;
    out.write_bytes(&rem[..head_tag_len]);
    out.write_bytes(b"\n<base href=\"");
    out.write_html_attr_escaped(base_url);
    out.write_bytes(b"\">\n");
    Some(head_tag_len)
}

unsafe fn try_inline_stylesheet_link(
    rem: &[u8],
    base_url: &[u8],
    disallow_local_dest: bool,
    out: &mut HtmlOutWriter<'_>,
) -> Option<usize> {
    if !starts_with_html_tag(rem, b"<link") {
        return None;
    }
    let tag_end = rem.iter().position(|&b| b == b'>')?;
    let link_tag = &rem[..tag_end + 1];
    let rel = extract_attribute(link_tag, b"rel")?;
    if find_case_insensitive(rel, b"stylesheet").is_none()
        || find_case_insensitive(rel, b"alternate").is_some()
    {
        return None;
    }
    let href = extract_attribute(link_tag, b"href")?;
    let (_decoded_href, full_url) = resolve_html_subresource_url(base_url, href)?;

    let css_url = full_url.as_slice();
    let css_bytes =
        fetch_or_cache_subresource_owned(css_url, disallow_local_dest, CSS_FETCH_BUF_SIZE)?;
    let css_disallow_local = disallow_local_dest || !origin_allows_local_subresources(css_url);
    let processed = inline_css_urls_with_policy_owned(css_url, css_disallow_local, &css_bytes)?;
    out.write_bytes(b"\n<style type=\"text/css\">\n");
    out.write_sanitized_inline_css(&processed);
    out.write_bytes(b"\n</style>\n");
    Some(tag_end + 1)
}

unsafe fn try_rewrite_inline_style_block(
    rem: &[u8],
    base_url: &[u8],
    disallow_local_dest: bool,
    out: &mut HtmlOutWriter<'_>,
) -> Option<usize> {
    if !starts_with_html_tag(rem, b"<style") {
        return None;
    }
    let tag_end = rem.iter().position(|&b| b == b'>')?;
    let rest = &rem[tag_end + 1..];
    let close_idx = find_case_insensitive(rest, b"</style>")?;
    let raw_style = &rest[..close_idx];
    let processed = inline_css_urls_with_policy_owned(base_url, disallow_local_dest, raw_style)?;
    out.write_bytes(&rem[..tag_end + 1]);
    out.write_sanitized_inline_css(&processed);
    out.write_bytes(b"</style>");
    Some(tag_end + 1 + close_idx + 8)
}

unsafe fn try_inline_external_script(
    rem: &[u8],
    base_url: &[u8],
    disallow_local_dest: bool,
    out: &mut HtmlOutWriter<'_>,
) -> Option<usize> {
    if !starts_with_html_tag(rem, b"<script") {
        return None;
    }
    let tag_end = rem.iter().position(|&b| b == b'>')?;
    let script_tag = &rem[..tag_end + 1];
    let src = extract_attribute(script_tag, b"src")?;
    let (_decoded_src, full_url) = resolve_html_subresource_url(base_url, src)?;

    let js_bytes =
        fetch_or_cache_subresource_owned(&full_url, disallow_local_dest, JS_FETCH_BUF_SIZE)?;
    out.write_bytes(b"\n<script type=\"text/javascript\">\n");
    out.write_sanitized_inline_js(&js_bytes);
    out.write_bytes(b"\n</script>\n");

    let rest = &rem[tag_end + 1..];
    let check_len = rest.len().min(128);
    if let Some(close_idx) = find_case_insensitive(&rest[..check_len], b"</script>") {
        Some(tag_end + 1 + close_idx + 9)
    } else {
        Some(tag_end + 1)
    }
}

unsafe fn try_inline_img_or_svg_image(
    rem: &[u8],
    base_url: &[u8],
    disallow_local_dest: bool,
    out: &mut HtmlOutWriter<'_>,
) -> Option<usize> {
    let is_img = starts_with_html_tag(rem, b"<img");
    let is_image = !is_img && starts_with_html_tag(rem, b"<image");
    if !is_img && !is_image {
        return None;
    }
    let tag_end = rem.iter().position(|&b| b == b'>')?;
    let img_tag = &rem[..tag_end + 1];
    let (attr_start, attr_end, val_start, val_end) = if is_image {
        extract_attribute_span(img_tag, b"href")
            .or_else(|| extract_attribute_span(img_tag, b"xlink:href"))?
    } else {
        extract_attribute_span(img_tag, b"src")?
    };
    let raw_src = &img_tag[val_start..val_end];
    if starts_with_ignore_ascii_case(raw_src, b"data:") {
        return None;
    }

    let (decoded_src, full_url) = resolve_html_subresource_url(base_url, raw_src)?;

    let img_bytes =
        fetch_or_cache_subresource_owned(&full_url, disallow_local_dest, IMG_FETCH_BUF_SIZE)?;
    let b64_cap = img_bytes
        .len()
        .div_ceil(3)
        .saturating_mul(4)
        .min(IMG_B64_BUF_SIZE);
    let mut b64_buf = alloc::vec::Vec::new();
    try_reserve_net_vec(&mut b64_buf, b64_cap)?;
    b64_buf.resize(b64_cap, 0);
    let mime = guess_mime_type(&decoded_src, &img_bytes);
    let b64_len = base64_encode(&img_bytes, &mut b64_buf);
    let attr_name: &[u8] = if is_image { b"href" } else { b"src" };

    out.write_bytes(&img_tag[..attr_start]);
    out.write_bytes(attr_name);
    out.write_bytes(b"=\"data:");
    out.write_bytes(mime);
    out.write_bytes(b";base64,");
    out.write_bytes(&b64_buf[..b64_len]);
    out.write_byte(b'"');
    out.write_bytes(&img_tag[attr_end..]);
    Some(tag_end + 1)
}

/// Scans HTML for `<head>`, `<link rel="stylesheet">`, `<style>`, `<script src>`, and
/// `<img>`/`<image>`, inlining subresources safely with escaped `<base href>` and sanitized
/// `</style` / `</script` payloads.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
pub unsafe fn inline_html_subresources(
    base_url: &[u8],
    html_in: &[u8],
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    if html_in.is_empty() || out_buf.is_null() || out_buf_max == 0 {
        return 0;
    }
    if !should_inline_top_level_html(base_url, html_in) {
        let copy_len = html_in.len().min(out_buf_max);
        core::ptr::copy_nonoverlapping(html_in.as_ptr(), out_buf, copy_len);
        return copy_len;
    }

    let out_slice = core::slice::from_raw_parts_mut(out_buf, out_buf_max);
    let mut out = HtmlOutWriter::new(out_slice);
    let disallow_local_dest = !origin_allows_local_subresources(base_url);
    let has_base = has_existing_base_tag(html_in);
    let mut injected_base = false;
    let mut in_pos = 0usize;

    while in_pos < html_in.len() && !out.is_full() {
        if html_in[in_pos] == b'<' {
            let rem = &html_in[in_pos..];
            if !has_base && !injected_base {
                if let Some(consumed) = try_inject_head_base_tag(rem, base_url, &mut out) {
                    injected_base = true;
                    in_pos += consumed;
                    continue;
                }
            }
            if let Some(consumed) =
                try_inline_stylesheet_link(rem, base_url, disallow_local_dest, &mut out)
            {
                in_pos += consumed;
                continue;
            }
            if let Some(consumed) =
                try_rewrite_inline_style_block(rem, base_url, disallow_local_dest, &mut out)
            {
                in_pos += consumed;
                continue;
            }
            if let Some(consumed) =
                try_inline_external_script(rem, base_url, disallow_local_dest, &mut out)
            {
                in_pos += consumed;
                continue;
            }
            if let Some(consumed) =
                try_inline_img_or_svg_image(rem, base_url, disallow_local_dest, &mut out)
            {
                in_pos += consumed;
                continue;
            }
        }
        out.write_byte(html_in[in_pos]);
        in_pos += 1;
    }

    let written = out.pos;
    if written < out_buf_max {
        *out_buf.add(written) = 0;
    }
    written
}

/// Performs a case-insensitive scan of HTTP response headers for
/// `Transfer-Encoding:` containing `chunked`.
pub fn is_chunked_transfer_encoding(headers: &[u8]) -> bool {
    let mut line_start = 0usize;
    for i in 0..=headers.len() {
        if i == headers.len() || headers[i] == b'\n' {
            let mut line_end = i;
            if line_end > line_start && headers[line_end - 1] == b'\r' {
                line_end -= 1;
            }
            let mut line = &headers[line_start..line_end];
            while !line.is_empty() && (line[0] == b' ' || line[0] == b'\t') {
                line = &line[1..];
            }
            if line.len() >= 18
                && line[..18].eq_ignore_ascii_case(b"transfer-encoding:")
                && find_case_insensitive(&line[18..], b"chunked").is_some()
            {
                return true;
            }
            line_start = i + 1;
        }
    }
    false
}

/// Strict RFC 9112 §7.1 chunked transfer-encoding decoder requiring exact `\r\n` framing after
/// every chunk and an explicit final `0\r\n\r\n` (or `0\r\n<trailers>\r\n\r\n`) terminator.
pub fn decode_chunked_body_checked(raw: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut in_pos = 0usize;
    let in_len = raw.len();
    let mut out_pos = 0usize;

    loop {
        if in_pos >= in_len {
            return None;
        }
        let mut chunk_size: usize = 0;
        let mut parsed_digits = 0usize;
        while in_pos < in_len {
            let b = raw[in_pos];
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'f' => (b - b'a' + 10) as usize,
                b'A'..=b'F' => (b - b'A' + 10) as usize,
                _ => break,
            };
            chunk_size = chunk_size.checked_mul(16)?.checked_add(digit)?;
            parsed_digits += 1;
            in_pos += 1;
        }
        if parsed_digits == 0 {
            return None;
        }
        if in_pos < in_len && matches!(raw[in_pos], b';' | b' ' | b'\t') {
            while in_pos + 1 < in_len && !(raw[in_pos] == b'\r' && raw[in_pos + 1] == b'\n') {
                if matches!(raw[in_pos], b'\r' | b'\n' | 0) {
                    return None;
                }
                in_pos += 1;
            }
        }
        if in_pos + 1 >= in_len || raw[in_pos] != b'\r' || raw[in_pos + 1] != b'\n' {
            return None;
        }
        in_pos += 2;

        if chunk_size == 0 {
            loop {
                if in_pos + 1 >= in_len {
                    return None;
                }
                if raw[in_pos] == b'\r' && raw[in_pos + 1] == b'\n' {
                    return Some(out_pos);
                }
                let rel_crlf = raw[in_pos..].windows(2).position(|w| w == b"\r\n")?;
                in_pos += rel_crlf + 2;
            }
        }

        let data_end = in_pos.checked_add(chunk_size)?;
        let trailer_end = data_end.checked_add(2)?;
        if trailer_end > in_len || raw[data_end] != b'\r' || raw[data_end + 1] != b'\n' {
            return None;
        }
        let next_out = out_pos.checked_add(chunk_size)?;
        if next_out > out.len() {
            return None;
        }
        out[out_pos..next_out].copy_from_slice(&raw[in_pos..data_end]);
        out_pos = next_out;
        in_pos = trailer_end;
    }
}

/// RFC 9112 chunked body decoder returning `0` on truncated/malformed input lacking `0\r\n\r\n`.
#[inline]
pub fn decode_chunked_body(raw: &[u8], out: &mut [u8]) -> usize {
    let Some(len) = decode_chunked_body_checked(raw, out) else {
        return 0;
    };
    len
}

/// Decodes an HTTP/1.1 `Transfer-Encoding: chunked` body verifying the final `0\r\n\r\n` terminator.
#[inline]
pub fn decode_http_chunked_body(raw_body: &[u8], out: &mut [u8]) -> usize {
    let Some(len) = decode_chunked_body_checked(raw_body, out) else {
        return 0;
    };
    len
}

#[inline]
fn trim_resp_hdr_ws(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if matches!(b, b' ' | b'\t') {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if matches!(b, b' ' | b'\t') {
            s = rest;
        } else {
            break;
        }
    }
    s
}

/// Parses HTTP response status, `Transfer-Encoding`, `Location`, and optional origin-scoped
/// `Set-Cookie` directly into a stack-owned [`HttpResponseMeta`] (zero global mutable state).
pub(crate) unsafe fn parse_response_headers_into_meta(
    headers_slice: &[u8],
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
    process_cookies: bool,
    meta: &mut HttpResponseMeta,
) {
    meta.reset_hop();
    if headers_slice.is_empty() {
        return;
    }

    let mut line_start = 0usize;
    let mut is_first_line = true;
    for i in 0..headers_slice.len() {
        if headers_slice[i] == b'\n' {
            let mut line_end = i;
            if line_end > line_start && headers_slice[line_end - 1] == b'\r' {
                line_end -= 1;
            }
            let line = &headers_slice[line_start..line_end];
            if is_first_line {
                is_first_line = false;
                if line.starts_with(b"HTTP/") {
                    let mut sp = 0usize;
                    while sp < line.len() && line[sp] != b' ' {
                        sp += 1;
                    }
                    while sp < line.len() && line[sp] == b' ' {
                        sp += 1;
                    }
                    if sp + 3 <= line.len()
                        && line[sp].is_ascii_digit()
                        && line[sp + 1].is_ascii_digit()
                        && line[sp + 2].is_ascii_digit()
                    {
                        meta.status_code = ((line[sp] - b'0') as u16) * 100
                            + ((line[sp + 1] - b'0') as u16) * 10
                            + ((line[sp + 2] - b'0') as u16);
                    }
                }
            } else if line.len() >= 18 && line[..18].eq_ignore_ascii_case(b"transfer-encoding:") {
                if find_case_insensitive(&line[18..], b"chunked").is_some() {
                    meta.is_chunked = true;
                }
            } else if line.len() >= 9 && line[..9].eq_ignore_ascii_case(b"location:") {
                meta.set_redirect(trim_resp_hdr_ws(&line[9..]));
            } else if process_cookies
                && line.len() >= 11
                && line[..11].eq_ignore_ascii_case(b"set-cookie:")
                && !req_host.is_empty()
            {
                process_set_cookie_header_for_origin_partitioned(
                    &line[11..],
                    req_host,
                    req_path,
                    is_https,
                    meta.cookie_partition_slice(),
                );
            }
            line_start = i + 1;
        }
    }
}

/// Legacy wrapper parsing headers into synchronized `RESPONSE_*` globals for tests and C-ABI.
#[cfg(test)]
pub(crate) unsafe fn handle_response_headers_for_origin(
    headers_ptr: *const u8,
    headers_len: usize,
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
) {
    if headers_ptr.is_null() || headers_len == 0 {
        return;
    }
    let headers_slice = core::slice::from_raw_parts(headers_ptr, headers_len);
    let mut meta = HttpResponseMeta::new();
    parse_response_headers_into_meta(headers_slice, req_host, req_path, is_https, true, &mut meta);
    sync_legacy_response_meta(&meta);
}

/// Shared HTTP/HTTPS response post-processor recording origin-scoped `Set-Cookie`, strictly
/// verifying chunked `0\r\n\r\n` terminators, and decoding gzip/deflate bodies into per-call
/// heap scratch (zero global mutable buffers).
pub(crate) unsafe fn finalize_raw_http_response_with_meta(
    out_buf: *mut u8,
    total_recv: usize,
    out_buf_max: usize,
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
    preserve_headers: bool,
    meta: &mut HttpResponseMeta,
) -> usize {
    if total_recv == 0 || out_buf.is_null() || out_buf_max == 0 {
        return 0;
    }
    let total_recv = total_recv.min(out_buf_max);

    let mut body_offset = 0usize;
    if total_recv >= 4 {
        for i in 0..total_recv - 3 {
            if *out_buf.add(i) == b'\r'
                && *out_buf.add(i + 1) == b'\n'
                && *out_buf.add(i + 2) == b'\r'
                && *out_buf.add(i + 3) == b'\n'
            {
                body_offset = i + 4;
                break;
            }
        }
    }

    let (header_chunked, encoding) = if body_offset > 0 {
        let hdrs = core::slice::from_raw_parts(out_buf, body_offset);
        let chunked = is_chunked_transfer_encoding(hdrs);
        let enc = crate::tls_client::detect_http_content_encoding(hdrs);
        parse_response_headers_into_meta(
            hdrs,
            req_host,
            req_path,
            is_https,
            meta.include_credentials,
            meta,
        );
        (chunked, enc)
    } else {
        meta.reset_hop();
        (false, crate::tls_client::HttpContentEncoding::Identity)
    };

    let dst_offset = if preserve_headers { body_offset } else { 0 };
    let dst_cap = out_buf_max.saturating_sub(dst_offset);
    let raw_body_len = if body_offset > 0 {
        total_recv.saturating_sub(body_offset)
    } else {
        total_recv
    };

    if !preserve_headers && body_offset > 0 && raw_body_len > 0 {
        core::ptr::copy(out_buf.add(body_offset), out_buf, raw_body_len);
    }

    let body_ptr = out_buf.add(dst_offset);
    let mut final_body_len = if header_chunked || meta.is_chunked {
        if raw_body_len == 0 || raw_body_len > CHUNK_DECODE_BUF_SIZE {
            return 0;
        }
        let mut scratch = alloc::vec::Vec::new();
        if try_reserve_net_vec(&mut scratch, raw_body_len).is_none() {
            return 0;
        }
        scratch.extend_from_slice(core::slice::from_raw_parts(body_ptr, raw_body_len));
        let Some(dec_chunk_len) = decode_chunked_body_checked(
            &scratch,
            core::slice::from_raw_parts_mut(body_ptr, dst_cap),
        ) else {
            return 0;
        };
        dec_chunk_len
    } else {
        raw_body_len.min(dst_cap)
    };

    if encoding != crate::tls_client::HttpContentEncoding::Identity && final_body_len > 0 {
        if final_body_len > CHUNK_DECODE_BUF_SIZE {
            return 0;
        }
        let mut scratch = alloc::vec::Vec::new();
        if try_reserve_net_vec(&mut scratch, final_body_len).is_none() {
            return 0;
        }
        scratch.extend_from_slice(core::slice::from_raw_parts(body_ptr, final_body_len));
        let Some(dec) = crate::tls_client::decompress_http_body_with_encoding(
            &scratch,
            encoding,
            core::slice::from_raw_parts_mut(body_ptr, dst_cap),
        ) else {
            return 0;
        };
        final_body_len = dec;
    }

    let total_out = dst_offset + final_body_len;
    if total_out < out_buf_max {
        *out_buf.add(total_out) = 0;
    }
    total_out
}

/// Legacy 7-argument entrypoint (or stack-owned `meta_out` when `Some`) invoked by `tls_client`.
pub(crate) unsafe fn finalize_raw_http_response(
    out_buf: *mut u8,
    total_recv: usize,
    out_buf_max: usize,
    req_host: &[u8],
    req_path: &[u8],
    is_https: bool,
    preserve_headers: bool,
    meta_out: Option<&mut HttpResponseMeta>,
) -> usize {
    if let Some(meta) = meta_out {
        return finalize_raw_http_response_with_meta(
            out_buf,
            total_recv,
            out_buf_max,
            req_host,
            req_path,
            is_https,
            preserve_headers,
            meta,
        );
    }
    let mut meta = HttpResponseMeta::new();
    let total_out = finalize_raw_http_response_with_meta(
        out_buf,
        total_recv,
        out_buf_max,
        req_host,
        req_path,
        is_https,
        preserve_headers,
        &mut meta,
    );
    if !preserve_headers {
        sync_legacy_response_meta(&meta);
    }
    total_out
}

pub use crate::tls_client::{decompress_http_encoded_body, is_gzip_or_deflate_encoding};

#[cfg(test)]
mod chunked_tests {
    use super::*;

    #[test]
    fn test_is_chunked_transfer_encoding_and_decode_http_chunked_body() {
        let hdrs_chunked = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\ntransfer-encoding: gzip, Chunked\r\n\r\n";
        let hdrs_plain = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n";
        assert!(is_chunked_transfer_encoding(hdrs_chunked));
        assert!(!is_chunked_transfer_encoding(hdrs_plain));

        let raw = b"5\r\nHello\r\n7;ext=1\r\n, World\r\n0\r\n\r\n";
        let mut out = [0u8; 64];
        let n = decode_http_chunked_body(raw, &mut out);
        assert_eq!(n, 12);
        assert_eq!(&out[..n], b"Hello, World");

        let raw_hex = b"10\r\n0123456789abcdef\r\n4\r\n!@#$\r\n0\r\n\r\n";
        let n2 = decode_http_chunked_body(raw_hex, &mut out);
        assert_eq!(n2, 20);
        assert_eq!(&out[..n2], b"0123456789abcdef!@#$");

        assert!(is_gzip_or_deflate_encoding(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"
        ));
        let stored_deflate = [0x01, 0x05, 0x00, 0xfa, 0xff, b'H', b'R', b'-', b'O', b'S'];
        let dec_len = decompress_http_encoded_body(&stored_deflate, &mut out).unwrap();
        assert_eq!(&out[..dec_len], b"HR-OS");
    }
}
