//! `#![no_std]` canonical `/api/kernel/*` path, `Host:`, `Origin:`, and SSRF redirect guards.

use alloc::vec::Vec;

use super::{is_local_kernel_api_host, strip_trailing_cr};

const MAX_PERCENT_DECODE_PASSES: usize = 16;

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline]
fn has_control_or_nul(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b| b <= 0x1F || b == 0x7F)
}

#[inline]
fn trim_http_ows(mut s: &[u8]) -> &[u8] {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&b, rest)) = s.split_last() {
        if b == b' ' || b == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

#[inline]
fn next_http_header_line<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    if *pos >= buf.len() {
        return None;
    }
    let start = *pos;
    let line_end = match buf[start..].iter().position(|&b| b == b'\n') {
        Some(rel) => start + rel,
        None => buf.len(),
    };
    *pos = line_end.saturating_add(1);
    Some(strip_trailing_cr(&buf[start..line_end]))
}

#[inline]
pub(crate) fn strip_query_and_fragment(raw: &[u8]) -> &[u8] {
    let end = match raw.iter().position(|&b| b == b'?' || b == b'#') {
        Some(pos) => pos,
        None => raw.len(),
    };
    &raw[..end]
}

#[inline]
pub(crate) fn split_path_and_query_no_frag(raw: &[u8]) -> (&[u8], &[u8]) {
    let no_frag_end = match raw.iter().position(|&b| b == b'#') {
        Some(pos) => pos,
        None => raw.len(),
    };
    let no_frag = &raw[..no_frag_end];
    match no_frag.iter().position(|&b| b == b'?') {
        Some(q_pos) => (&no_frag[..q_pos], &no_frag[q_pos + 1..]),
        None => (no_frag, &[]),
    }
}

fn percent_decode_convergent_vec(raw_path: &[u8]) -> Option<Vec<u8>> {
    if has_control_or_nul(raw_path) {
        return None;
    }
    let mut cur = raw_path.to_vec();
    let mut next_buf = Vec::with_capacity(cur.len());

    for _ in 0..MAX_PERCENT_DECODE_PASSES {
        let mut i = 0usize;
        next_buf.clear();
        let mut changed = false;
        while i < cur.len() {
            if cur[i] == b'%' && i + 2 < cur.len() {
                if let (Some(hi), Some(lo)) =
                    (decode_hex_nibble(cur[i + 1]), decode_hex_nibble(cur[i + 2]))
                {
                    let dec = (hi << 4) | lo;
                    if dec <= 0x1F || dec == 0x7F {
                        return None;
                    }
                    next_buf.push(dec);
                    i += 3;
                    changed = true;
                    continue;
                }
            }
            next_buf.push(cur[i]);
            i += 1;
        }
        if !changed {
            return Some(cur);
        }
        core::mem::swap(&mut cur, &mut next_buf);
    }
    None
}

#[inline]
fn strip_matrix_params(seg: &[u8]) -> &[u8] {
    match seg.split(|&b| b == b';').next() {
        Some(head) => head,
        None => seg,
    }
}

#[inline]
fn stack_matches_kernel_api(buf: &[u8], segs: &[(usize, usize)]) -> bool {
    if segs.len() < 2 {
        return false;
    }
    let s0 = strip_matrix_params(&buf[segs[0].0..segs[0].1]);
    let s1 = strip_matrix_params(&buf[segs[1].0..segs[1].1]);
    s0.eq_ignore_ascii_case(b"api")
        && (s1.eq_ignore_ascii_case(b"kernel")
            || s1.eq_ignore_ascii_case(b"status")
            || s1.eq_ignore_ascii_case(b"telemetry")
            || s1.eq_ignore_ascii_case(b"apps"))
}

/// Canonical `#![no_std]` path classifier for `/api/kernel/*`, `/api/status`, `/api/telemetry`,
/// and `/api/apps/*` (including `%XX`, `;params` matrix parameters, and `..` normalized variants).
pub(crate) fn is_kernel_api_endpoint_path(path_and_query: &[u8]) -> bool {
    if path_and_query.is_empty() {
        return false;
    }
    let raw_path = strip_query_and_fragment(path_and_query);
    let Some(decoded) = percent_decode_convergent_vec(raw_path) else {
        return true;
    };
    let clean = strip_query_and_fragment(&decoded);
    let mut segs: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;

    while i < clean.len() {
        while i < clean.len() && (clean[i] == b'/' || clean[i] == b'\\') {
            i += 1;
        }
        let start = i;
        while i < clean.len() && clean[i] != b'/' && clean[i] != b'\\' {
            i += 1;
        }
        let raw_seg = &clean[start..i];
        let base_seg = strip_matrix_params(raw_seg);
        if base_seg.is_empty() || base_seg == b"." {
            continue;
        }
        if base_seg == b".." {
            let _popped = segs.pop();
            if stack_matches_kernel_api(clean, &segs) {
                return true;
            }
            continue;
        }
        segs.push((start, start + base_seg.len()));
        // Also classify ANY `/api/*` path containing `;` as restricted so `canonicalize_strict_kernel_api_route`
        // rejects semicolon parameter smuggling across `/api/*` fail-closed.
        if stack_matches_kernel_api(clean, &segs)
            || (clean[segs[0].0..segs[0].1].eq_ignore_ascii_case(b"api") && clean.contains(&b';'))
        {
            return true;
        }
    }
    stack_matches_kernel_api(clean, &segs)
}

/// Returns `true` iff `path_and_query` is a clean canonical `/api/apps` or `/api/apps/...` route
/// (without `..` traversal or control bytes).
pub(crate) fn is_canonical_apps_api_path(path_and_query: &[u8]) -> bool {
    let mut canon_buf = [0u8; 512];
    let Some((canon_path, _)) =
        canonicalize_strict_kernel_api_route(path_and_query, &mut canon_buf)
    else {
        return false;
    };
    canon_path == b"api/apps" || canon_path.starts_with(b"api/apps/")
}

/// Canonicalizes a local kernel API path into lowercase `api/...` form inside `canon_buf`,
/// returning `(canonical_path, raw_query)` and rejecting NUL/control bytes or `..` traversal.
pub(crate) fn canonicalize_strict_kernel_api_route<'a>(
    path_and_query: &'a [u8],
    canon_buf: &'a mut [u8; 512],
) -> Option<(&'a [u8], &'a [u8])> {
    if path_and_query.is_empty() || has_control_or_nul(path_and_query) {
        return None;
    }
    let (raw_path, query) = split_path_and_query_no_frag(path_and_query);
    let decoded = percent_decode_convergent_vec(raw_path)?;
    let clean = decoded.as_slice();
    // Reject embedded query/fragment delimiters and `;` matrix parameters inside `/api/*` paths.
    if clean.iter().any(|&b| matches!(b, b'?' | b'#' | b';')) {
        return None;
    }

    let mut out_len = 0usize;
    let mut i = 0usize;
    while i < clean.len() {
        while i < clean.len() && (clean[i] == b'/' || clean[i] == b'\\') {
            i += 1;
        }
        let start = i;
        while i < clean.len() && clean[i] != b'/' && clean[i] != b'\\' {
            i += 1;
        }
        let seg = &clean[start..i];
        if seg.is_empty() || seg == b"." {
            continue;
        }
        if seg == b".." {
            return None;
        }
        let sep = usize::from(out_len > 0);
        if out_len + sep + seg.len() > canon_buf.len() {
            return None;
        }
        if sep == 1 {
            canon_buf[out_len] = b'/';
            out_len += 1;
        }
        for &b in seg {
            canon_buf[out_len] = b.to_ascii_lowercase();
            out_len += 1;
        }
    }
    Some((&canon_buf[..out_len], query))
}

/// Returns the byte index immediately following `\r\n\r\n` or `\n\n`, if complete headers exist.
pub(crate) fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i + 1 < buf.len() {
        if buf[i] == b'\n' && buf[i + 1] == b'\n' {
            return Some(i + 2);
        }
        if i + 3 < buf.len()
            && buf[i] == b'\r'
            && buf[i + 1] == b'\n'
            && buf[i + 2] == b'\r'
            && buf[i + 3] == b'\n'
        {
            return Some(i + 4);
        }
        i += 1;
    }
    None
}

/// Extracts `(method, request_target)` from the first line of an HTTP request.
pub(crate) fn extract_http_request_target(req_headers: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut pos = 0usize;
    let line = next_http_header_line(req_headers, &mut pos)?;
    let sp1 = line.iter().position(|&b| b == b' ')?;
    let method = &line[..sp1];
    if method.is_empty() {
        return None;
    }
    let rest = &line[sp1 + 1..];
    let target_end = match rest.iter().position(|&b| b == b' ') {
        Some(idx) => idx,
        None => rest.len(),
    };
    let target = &rest[..target_end];
    if target.is_empty() {
        return None;
    }
    Some((method, target))
}

fn strip_valid_host_port(val: &[u8]) -> Option<&[u8]> {
    if val.is_empty()
        || val
            .iter()
            .any(|&b| b <= 0x20 || b == 0x7F || matches!(b, b'@' | b'/' | b'\\'))
    {
        return None;
    }
    if val[0] == b'[' {
        let close = val.iter().position(|&b| b == b']')?;
        if close <= 1 {
            return None;
        }
        let bracketed = &val[..=close];
        let rest = &val[close + 1..];
        if rest.is_empty() {
            return Some(bracketed);
        }
        let port_part = rest.strip_prefix(b":")?;
        return if is_valid_port_digits(port_part) {
            Some(bracketed)
        } else {
            None
        };
    }
    let Some(colon) = val.iter().position(|&b| b == b':') else {
        return Some(val);
    };
    let host_part = &val[..colon];
    let port_part = &val[colon + 1..];
    if host_part.is_empty() || !is_valid_port_digits(port_part) {
        return None;
    }
    Some(host_part)
}

/// Extracts the single `Host:` header hostname (stripping an optional valid `:port`).
/// Returns `None` if `Host:` is missing, duplicated, malformed, or uses obs-whitespace before `:`.
pub(crate) fn extract_http_host_header(raw_req: &[u8]) -> Option<&[u8]> {
    let hdr_end = match find_http_header_end(raw_req) {
        Some(end) => end,
        None => raw_req.len(),
    };
    let headers = &raw_req[..hdr_end];
    let mut found_host: Option<&[u8]> = None;
    let mut i = 0usize;
    while let Some(line) = next_http_header_line(headers, &mut i) {
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let raw_name = &line[..colon];
            let trimmed_name = trim_http_ows(raw_name);
            if trimmed_name.eq_ignore_ascii_case(b"host") {
                if raw_name.len() != trimmed_name.len() || found_host.is_some() {
                    return None;
                }
                let host_only = strip_valid_host_port(trim_http_ows(&line[colon + 1..]))?;
                found_host = Some(host_only);
            }
        }
    }
    found_host
}

const DESKTOP_SHELL_ORIGIN: &[u8] = b"about:desktop";
const HEADER_ORIGIN: &[u8] = b"origin";
const HEADER_REFERER: &[u8] = b"referer";
const HEADER_HOST: &[u8] = b"host";
const HEADER_SEC_FETCH_SITE: &[u8] = b"sec-fetch-site";
pub(crate) const HEADER_X_HROS_CAP: &[u8] = b"x-hros-cap";
const KERNEL_API_CAP_RAW_BYTES: usize = 16;
pub(crate) const KERNEL_API_CAP_HEX_LEN: usize = KERNEL_API_CAP_RAW_BYTES * 2;
const CAP_INIT_UNSET: u8 = 0;
const CAP_INIT_BUSY: u8 = 1;
const CAP_INIT_READY: u8 = 2;

static KERNEL_API_CAP_STATE: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(CAP_INIT_UNSET);
static mut KERNEL_API_CAP_HEX: [u8; KERNEL_API_CAP_HEX_LEN] = [0u8; KERNEL_API_CAP_HEX_LEN];

/// Copies the boot-generated 128-bit CSPRNG `X-HROS-Cap` hex capability token into `out`.
pub(crate) fn kernel_api_cap_token_hex(out: &mut [u8; KERNEL_API_CAP_HEX_LEN]) -> &[u8] {
    use core::sync::atomic::Ordering::{Acquire, Relaxed, Release};
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    loop {
        match KERNEL_API_CAP_STATE.load(Acquire) {
            CAP_INIT_READY => {
                unsafe {
                    out.copy_from_slice(
                        crate::static_ref(&raw const KERNEL_API_CAP_HEX).as_slice(),
                    );
                }
                return &out[..];
            }
            CAP_INIT_UNSET => match KERNEL_API_CAP_STATE.compare_exchange(
                CAP_INIT_UNSET,
                CAP_INIT_BUSY,
                Acquire,
                Relaxed,
            ) {
                Ok(_prev) => {
                    let mut raw = [0u8; KERNEL_API_CAP_RAW_BYTES];
                    unsafe {
                        crate::file_io::fill_prng_bytes(raw.as_mut_ptr(), raw.len());
                        let dst = crate::static_mut(&raw mut KERNEL_API_CAP_HEX);
                        for (i, &b) in raw.iter().enumerate() {
                            dst[i * 2] = HEX_LOWER[(b >> 4) as usize];
                            dst[i * 2 + 1] = HEX_LOWER[(b & 0x0f) as usize];
                        }
                        for slot in &mut raw {
                            core::ptr::write_volatile(slot, 0);
                        }
                        out.copy_from_slice(dst);
                    }
                    KERNEL_API_CAP_STATE.store(CAP_INIT_READY, Release);
                    return &out[..];
                }
                Err(_raced) => core::hint::spin_loop(),
            },
            _ => core::hint::spin_loop(),
        }
    }
}

fn is_valid_kernel_api_cap_value(raw_val: &[u8]) -> bool {
    let val = trim_http_ows(raw_val);
    if val.len() != KERNEL_API_CAP_HEX_LEN {
        return false;
    }
    let mut expected = [0u8; KERNEL_API_CAP_HEX_LEN];
    let expected_slice = kernel_api_cap_token_hex(&mut expected);
    let mut diff = 0u8;
    for (&a, &b) in val.iter().zip(expected_slice.iter()) {
        diff |= a.to_ascii_lowercase() ^ b;
    }
    for slot in &mut expected {
        unsafe {
            core::ptr::write_volatile(slot, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    diff == 0
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum OriginTrustClass {
    DesktopShell,
    LocalLoopback,
    Untrusted,
}

fn classify_kernel_api_origin(raw_val: &[u8]) -> OriginTrustClass {
    let val = trim_http_ows(raw_val);
    if val.is_empty()
        || val.eq_ignore_ascii_case(b"null")
        || val.iter().any(|&b| b <= 0x20 || b == 0x7F)
    {
        return OriginTrustClass::Untrusted;
    }
    // Disallow arbitrary `file:///` pages on `/api/kernel/*` (local HTML file != OS shell).
    if val.eq_ignore_ascii_case(DESKTOP_SHELL_ORIGIN) {
        return OriginTrustClass::DesktopShell;
    }
    let rest = if val.len() >= 8 && val[..8].eq_ignore_ascii_case(b"https://") {
        &val[8..]
    } else if val.len() >= 7 && val[..7].eq_ignore_ascii_case(b"http://") {
        &val[7..]
    } else {
        return OriginTrustClass::Untrusted;
    };
    let rest = match rest.strip_suffix(b"/") {
        Some(stripped) => stripped,
        None => rest,
    };
    let Some(host) = strip_valid_host_port(rest) else {
        return OriginTrustClass::Untrusted;
    };
    if is_local_kernel_api_host(host) {
        OriginTrustClass::LocalLoopback
    } else {
        OriginTrustClass::Untrusted
    }
}

fn classify_kernel_api_referer(raw_val: &[u8]) -> OriginTrustClass {
    let val = trim_http_ows(raw_val);
    if val.is_empty() || val.iter().any(|&b| b <= 0x20 || b == 0x7F) {
        return OriginTrustClass::Untrusted;
    }
    // Disallow arbitrary `file:///` pages on `/api/kernel/*` (local HTML file != OS shell).
    if val.eq_ignore_ascii_case(DESKTOP_SHELL_ORIGIN) {
        return OriginTrustClass::DesktopShell;
    }
    let rest = if val.len() >= 8 && val[..8].eq_ignore_ascii_case(b"https://") {
        &val[8..]
    } else if val.len() >= 7 && val[..7].eq_ignore_ascii_case(b"http://") {
        &val[7..]
    } else {
        return OriginTrustClass::Untrusted;
    };
    let auth_end = match rest.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')) {
        Some(pos) => pos,
        None => rest.len(),
    };
    if strip_valid_host_port(&rest[..auth_end]).is_some_and(is_local_kernel_api_host) {
        OriginTrustClass::LocalLoopback
    } else {
        OriginTrustClass::Untrusted
    }
}

#[cfg(test)]
pub(crate) fn is_allowed_kernel_api_origin_value(raw_val: &[u8]) -> bool {
    classify_kernel_api_origin(raw_val) == OriginTrustClass::DesktopShell
}

#[derive(Copy, Clone, PartialEq, Eq)]
struct KernelApiAuthSummary {
    authorized: bool,
    trusted_desktop: bool,
    valid_loopback_cap: bool,
    non_cross_site: bool,
}

const DENIED_AUTH_SUMMARY: KernelApiAuthSummary = KernelApiAuthSummary {
    authorized: false,
    trusted_desktop: false,
    valid_loopback_cap: false,
    non_cross_site: false,
};

fn evaluate_kernel_api_auth_headers(raw_headers: &[u8]) -> KernelApiAuthSummary {
    let mut origin_class: Option<OriginTrustClass> = None;
    let mut referer_class: Option<OriginTrustClass> = None;
    let mut cap_valid: Option<bool> = None;
    let mut seen_sec_fetch_site = false;
    let mut i = 0usize;
    while let Some(line) = next_http_header_line(raw_headers, &mut i) {
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let raw_name = &line[..colon];
            let trimmed_name = trim_http_ows(raw_name);
            let val = &line[colon + 1..];
            if trimmed_name.eq_ignore_ascii_case(HEADER_ORIGIN) {
                if raw_name.len() != trimmed_name.len() || origin_class.is_some() {
                    return DENIED_AUTH_SUMMARY;
                }
                let cls = classify_kernel_api_origin(val);
                if cls == OriginTrustClass::Untrusted {
                    return DENIED_AUTH_SUMMARY;
                }
                origin_class = Some(cls);
            } else if trimmed_name.eq_ignore_ascii_case(HEADER_REFERER) {
                if raw_name.len() != trimmed_name.len() || referer_class.is_some() {
                    return DENIED_AUTH_SUMMARY;
                }
                let cls = classify_kernel_api_referer(val);
                if cls == OriginTrustClass::Untrusted {
                    return DENIED_AUTH_SUMMARY;
                }
                referer_class = Some(cls);
            } else if trimmed_name.eq_ignore_ascii_case(HEADER_X_HROS_CAP) {
                if raw_name.len() != trimmed_name.len() || cap_valid.is_some() {
                    return DENIED_AUTH_SUMMARY;
                }
                if !is_valid_kernel_api_cap_value(val) {
                    return DENIED_AUTH_SUMMARY;
                }
                cap_valid = Some(true);
            } else if trimmed_name.eq_ignore_ascii_case(HEADER_SEC_FETCH_SITE) {
                if raw_name.len() != trimmed_name.len() || seen_sec_fetch_site {
                    return DENIED_AUTH_SUMMARY;
                }
                seen_sec_fetch_site = true;
                let sfs = trim_http_ows(val);
                if !sfs.eq_ignore_ascii_case(b"same-origin") && !sfs.eq_ignore_ascii_case(b"none") {
                    return DENIED_AUTH_SUMMARY;
                }
            }
        }
    }

    // Fail CLOSED when BOTH Origin and Referer are absent (`no-referrer` CSRF defense).
    if origin_class.is_none() && referer_class.is_none() {
        return DENIED_AUTH_SUMMARY;
    }

    let has_cap = cap_valid == Some(true);
    let any_loopback = origin_class == Some(OriginTrustClass::LocalLoopback)
        || referer_class == Some(OriginTrustClass::LocalLoopback);
    let any_desktop = origin_class == Some(OriginTrustClass::DesktopShell)
        || referer_class == Some(OriginTrustClass::DesktopShell);

    // Loopback Origin/Referer is strictly forbidden unless authenticated with a valid X-HROS-Cap.
    if any_loopback && !has_cap {
        return DENIED_AUTH_SUMMARY;
    }
    let trusted_desktop = any_desktop && !any_loopback;
    let valid_loopback_cap = any_loopback && has_cap;
    if !trusted_desktop && !valid_loopback_cap {
        return DENIED_AUTH_SUMMARY;
    }
    KernelApiAuthSummary {
        authorized: true,
        trusted_desktop,
        valid_loopback_cap,
        non_cross_site: true,
    }
}

/// Returns `true` iff `path_and_query` targets a state-mutating kernel API route (`proc/*`,
/// `pipe` with `write|open|dup2|close`, `usb/*`, `vs6/*`, `audio`, `apps/upload`, or malformed).
pub(crate) fn is_mutating_kernel_api_route(path_and_query: &[u8]) -> bool {
    let mut canon_buf = [0u8; 512];
    let Some((canon_path, query)) =
        canonicalize_strict_kernel_api_route(path_and_query, &mut canon_buf)
    else {
        return true;
    };
    if matches!(canon_path, b"api/status" | b"api/telemetry" | b"api/apps") {
        return false;
    }
    if canon_path.starts_with(b"api/apps/") {
        return true;
    }
    let Some(route) = canon_path.strip_prefix(b"api/kernel/") else {
        return true;
    };
    if matches!(
        route,
        b"status" | b"processes" | b"app/flm-chat/status" | b"app/flm-chat/models"
    ) {
        return false;
    }
    if route == b"pipe/read" {
        return false;
    }
    if route == b"pipe" {
        // Only explicit `op=read` (with no overriding second `op=`) is non-mutating.
        let mut saw_read = false;
        for pair in query.split(|&b| b == b'&') {
            if let Some(val) = pair.strip_prefix(b"op=") {
                if val.eq_ignore_ascii_case(b"read") {
                    saw_read = true;
                } else {
                    return true;
                }
            }
        }
        return !saw_read;
    }
    // All `proc/spawn`, `proc/state`, `proc/kill`, `pipe/{write,open,dup2,close}`, `usb/*`,
    // `vs6/*`, `audio`, and unknown `/api/kernel/*` endpoints are treated as state-mutating.
    true
}

fn check_method_and_auth_for_route(
    method: &[u8],
    path_and_query: &[u8],
    auth: KernelApiAuthSummary,
) -> bool {
    if !auth.authorized || !auth.non_cross_site {
        return false;
    }
    let is_post = method.eq_ignore_ascii_case(b"POST");
    let is_get = method.eq_ignore_ascii_case(b"GET");
    let is_head = method.eq_ignore_ascii_case(b"HEAD");
    if is_mutating_kernel_api_route(path_and_query) {
        if is_post {
            auth.trusted_desktop || auth.valid_loopback_cap
        } else if is_get {
            auth.trusted_desktop
        } else {
            false
        }
    } else {
        is_get || is_head || is_post
    }
}

/// Inspects `Origin:`, `Referer:`, `Sec-Fetch-Site:`, and `X-HROS-Cap:` headers.
/// Fails closed when both `Origin` and `Referer` are missing, or when origin is untrusted.
pub(crate) fn headers_allow_kernel_api_origin(raw_headers: &[u8]) -> bool {
    evaluate_kernel_api_auth_headers(raw_headers).authorized
}

/// Validates `extra_headers` passed to `hr_http_request` when targeting a kernel API endpoint.
pub(crate) fn extra_headers_allow_kernel_api_request(
    method: &[u8],
    path_and_query: &[u8],
    extra_headers: &[u8],
) -> bool {
    let auth = evaluate_kernel_api_auth_headers(extra_headers);
    if !check_method_and_auth_for_route(method, path_and_query, auth) {
        return false;
    }
    let mut host_count = 0usize;
    let mut i = 0usize;
    while let Some(line) = next_http_header_line(extra_headers, &mut i) {
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let raw_name = &line[..colon];
            let trimmed_name = trim_http_ows(raw_name);
            if trimmed_name.eq_ignore_ascii_case(HEADER_HOST) {
                host_count += 1;
                let Some(h) = strip_valid_host_port(trim_http_ows(&line[colon + 1..])) else {
                    return false;
                };
                if raw_name.len() != trimmed_name.len()
                    || host_count > 1
                    || !is_local_kernel_api_host(h)
                {
                    return false;
                }
            }
        }
    }
    true
}

/// Requires an explicit local `Host:` header and trusted `Origin:`/`Referer:` authentication.
#[cfg(test)]
pub(crate) fn raw_http_headers_allow_kernel_api(complete_req_headers: &[u8]) -> bool {
    extract_http_host_header(complete_req_headers).is_some_and(is_local_kernel_api_host)
        && headers_allow_kernel_api_origin(complete_req_headers)
}

/// Full HTTP request gate for `/api/kernel/*` validating `Host:`, `Origin:`/`Referer:`,
/// `X-HROS-Cap:`, `Sec-Fetch-Site:`, and HTTP method policy on mutating vs read-only routes.
pub(crate) fn raw_http_request_allows_kernel_api(
    method: &[u8],
    path_and_query: &[u8],
    complete_req_headers: &[u8],
) -> bool {
    if !extract_http_host_header(complete_req_headers).is_some_and(is_local_kernel_api_host) {
        return false;
    }
    let auth = evaluate_kernel_api_auth_headers(complete_req_headers);
    check_method_and_auth_for_route(method, path_and_query, auth)
}

/// Returns `true` if `extra_headers` indicates a cross-site, external-origin, or opaque (`null`)
/// caller that must never connect to local/private IPv4/IPv6 addresses even on `hop == 0`.
pub(crate) fn headers_indicate_external_fetch_caller(extra_headers: &[u8]) -> bool {
    let mut i = 0usize;
    while let Some(line) = next_http_header_line(extra_headers, &mut i) {
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let raw_name = &line[..colon];
            let trimmed_name = trim_http_ows(raw_name);
            let val = &line[colon + 1..];
            if trimmed_name.eq_ignore_ascii_case(HEADER_ORIGIN) {
                if raw_name.len() != trimmed_name.len()
                    || classify_kernel_api_origin(val) == OriginTrustClass::Untrusted
                {
                    return true;
                }
            } else if trimmed_name.eq_ignore_ascii_case(HEADER_REFERER) {
                if raw_name.len() != trimmed_name.len()
                    || classify_kernel_api_referer(val) == OriginTrustClass::Untrusted
                {
                    return true;
                }
            } else if trimmed_name.eq_ignore_ascii_case(HEADER_SEC_FETCH_SITE) {
                let sfs = trim_http_ows(val);
                if raw_name.len() != trimmed_name.len() || sfs.eq_ignore_ascii_case(b"cross-site") {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns `true` iff `host` is an explicit canonical local harness endpoint (`127.0.0.1`,
/// `10.0.2.2`, `[::1]`, or exact `localhost`) addressed directly (never via a rebound DNS name,
/// leading-zero/octal/hex IPv4, link-local `169.254.0.0/16`, `0.0.0.0`, or arbitrary RFC 1918).
pub(crate) fn is_explicit_local_harness_host(host: &[u8]) -> bool {
    let trimmed = trim_http_ows(host);
    trimmed.eq_ignore_ascii_case(b"127.0.0.1")
        || trimmed.eq_ignore_ascii_case(b"10.0.2.2")
        || trimmed.eq_ignore_ascii_case(b"[::1]")
        || trimmed.eq_ignore_ascii_case(b"localhost")
}

#[inline]
pub(crate) const fn is_disallowed_redirect_ipv4(ip: [u8; 4]) -> bool {
    ip[0] == 0
        || ip[0] == 10
        || (ip[0] == 100 && (ip[1] & 0xC0) == 64)
        || ip[0] == 127
        || (ip[0] == 169 && ip[1] == 254)
        || (ip[0] == 172 && (ip[1] & 0xF0) == 16)
        || (ip[0] == 192 && ip[1] == 0 && ip[2] == 0)
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 198 && (ip[1] & 0xFE) == 18)
        || ip[0] >= 224
}

#[inline]
fn is_valid_port_digits(port_part: &[u8]) -> bool {
    if port_part.is_empty() || port_part.len() > 5 {
        return false;
    }
    let mut port: u32 = 0;
    for &d in port_part {
        if !d.is_ascii_digit() {
            return false;
        }
        port = port * 10 + u32::from(d - b'0');
    }
    (1..=65535).contains(&port)
}

fn strip_redirect_host_brackets_and_port(host: &[u8]) -> Option<(&[u8], bool)> {
    if host.is_empty() {
        return None;
    }
    if host[0] == b'[' {
        let close = host.iter().position(|&b| b == b']')?;
        let inner = &host[1..close];
        if inner.is_empty() {
            return None;
        }
        let rest = &host[close + 1..];
        if !rest.is_empty() {
            let port_part = rest.strip_prefix(b":")?;
            if !is_valid_port_digits(port_part) {
                return None;
            }
        }
        return Some((inner, true));
    }
    let mut colon_count = 0usize;
    let mut first_colon = 0usize;
    for (idx, &b) in host.iter().enumerate() {
        if b == b':' {
            if colon_count == 0 {
                first_colon = idx;
            }
            colon_count += 1;
        }
    }
    if colon_count == 0 {
        Some((host, false))
    } else if colon_count == 1 {
        let host_part = &host[..first_colon];
        let port_part = &host[first_colon + 1..];
        if host_part.is_empty() || !is_valid_port_digits(port_part) {
            return None;
        }
        Some((host_part, false))
    } else {
        Some((host, true))
    }
}

#[inline]
fn has_leading_zero_ipv4_octet(s: &[u8]) -> bool {
    s.split(|&b| b == b'.')
        .any(|oct| oct.len() > 1 && oct[0] == b'0')
}

fn parse_ipv6_side(part: &[u8], allow_v4_tail: bool, out: &mut [u16; 8]) -> Option<usize> {
    if part.is_empty() {
        return Some(0);
    }
    let mut count = 0usize;
    let mut start = 0usize;
    while start <= part.len() {
        let rel_end = part[start..]
            .iter()
            .position(|&b| b == b':')
            .map(|p| start + p);
        let seg = match rel_end {
            Some(end) => &part[start..end],
            None => &part[start..],
        };
        if seg.is_empty() {
            return None;
        }
        if allow_v4_tail && rel_end.is_none() && seg.contains(&b'.') {
            if count + 2 > 8 || has_leading_zero_ipv4_octet(seg) {
                return None;
            }
            let v4 = crate::net::net_dns::parse_ipv4(seg, seg.len())?.to_le_bytes();
            out[count] = u16::from_be_bytes([v4[0], v4[1]]);
            out[count + 1] = u16::from_be_bytes([v4[2], v4[3]]);
            return Some(count + 2);
        }
        if seg.len() > 4 || count >= 8 {
            return None;
        }
        let mut val: u16 = 0;
        for &ch in seg {
            val = (val << 4) | u16::from(decode_hex_nibble(ch)?);
        }
        out[count] = val;
        count += 1;
        match rel_end {
            Some(end) => start = end + 1,
            None => break,
        }
    }
    Some(count)
}

fn parse_ipv6_words(s: &[u8]) -> Option<[u16; 8]> {
    if s.is_empty() || s.contains(&b'%') {
        return None;
    }
    let mut dc_pos: Option<usize> = None;
    let mut i = 0usize;
    while i + 1 < s.len() {
        if s[i] == b':' && s[i + 1] == b':' {
            if dc_pos.is_some() {
                return None;
            }
            dc_pos = Some(i);
            i += 2;
            continue;
        }
        i += 1;
    }
    let mut words = [0u16; 8];
    if let Some(pos) = dc_pos {
        let head = &s[..pos];
        let tail = &s[pos + 2..];
        if head.ends_with(b":") || tail.starts_with(b":") {
            return None;
        }
        let mut head_w = [0u16; 8];
        let mut tail_w = [0u16; 8];
        let h_cnt = parse_ipv6_side(head, false, &mut head_w)?;
        let t_cnt = parse_ipv6_side(tail, true, &mut tail_w)?;
        if h_cnt + t_cnt >= 8 {
            return None;
        }
        words[..h_cnt].copy_from_slice(&head_w[..h_cnt]);
        words[8 - t_cnt..].copy_from_slice(&tail_w[..t_cnt]);
        Some(words)
    } else {
        let cnt = parse_ipv6_side(s, true, &mut words)?;
        if cnt != 8 {
            return None;
        }
        Some(words)
    }
}

pub(crate) fn parse_ipv6_words_for_tls(s: &[u8]) -> Option<[u16; 8]> {
    parse_ipv6_words(s)
}

pub(crate) fn is_disallowed_redirect_ipv6(s: &[u8]) -> bool {
    let Some(w) = parse_ipv6_words(s) else {
        return true;
    };
    // RFC 6890 special-purpose IPv6 blocks:
    // - `::/128` (unspecified), `::1/128` (loopback), `::/96` (deprecated IPv4-compatible)
    // - `::ffff:0:0:0/96` (RFC 2765 SIIT IPv4-translated)
    // - `64:ff9b::/96` (RFC 6052 well-known NAT64) & `64:ff9b:1::/48` (RFC 8215 local-use NAT64)
    // - `100::/64` (RFC 6666 discard-only)
    // - `2001::/32` (RFC 4380 Teredo tunneling)
    // - `2002::/16` (RFC 3056 6to4 tunneling)
    // - `fc00::/7` (RFC 4193 unique-local), `fe80::/10` (link-local), `ff00::/8` (multicast)
    if w[..6] == [0; 6]
        || (w[..4] == [0; 4] && w[4] == 0xffff && w[5] == 0)
        || (w[0] == 0x0064 && w[1] == 0xff9b && (w[2..6] == [0; 4] || w[2] == 0x0001))
        || (w[0] == 0x0100 && w[1..4] == [0; 3])
        || (w[0] == 0x2001 && w[1] == 0x0000)
        || w[0] == 0x2002
        || (w[0] & 0xfe00) == 0xfc00
        || (w[0] & 0xffc0) == 0xfe80
        || (w[0] & 0xff00) == 0xff00
    {
        return true;
    }
    if w[..5] == [0; 5] && w[5] == 0xffff {
        let v4 = [(w[6] >> 8) as u8, w[6] as u8, (w[7] >> 8) as u8, w[7] as u8];
        return is_disallowed_redirect_ipv4(v4);
    }
    false
}

#[inline]
fn is_numeric_or_hex_label(label: &[u8]) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.iter().all(u8::is_ascii_digit) {
        return true;
    }
    label.len() >= 2
        && label[0] == b'0'
        && (label[1] == b'x' || label[1] == b'X')
        && label[2..].iter().all(u8::is_ascii_hexdigit)
}

/// Returns `true` if a redirect target host is any loopback, QEMU slirp, `0.0.0.0`, link-local,
/// non-standard numeric/octal/hex IPv4, `.localhost`, or IPv6 local/mapped host.
pub(crate) fn is_any_local_redirect_host(host: &[u8]) -> bool {
    let trimmed = trim_http_ows(host);
    if trimmed.is_empty() || has_control_or_nul(trimmed) {
        return true;
    }
    let Some((outer_stripped, outer_v6)) = strip_redirect_host_brackets_and_port(trimmed) else {
        return true;
    };
    let Some(decoded) = percent_decode_convergent_vec(outer_stripped) else {
        return true;
    };
    let dec_slice = decoded.as_slice();
    if dec_slice
        .iter()
        .any(|&b| b <= 0x20 || b == 0x7F || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return true;
    }
    let (mut clean, is_v6) = if outer_v6 && !dec_slice.starts_with(b"[") {
        (dec_slice, true)
    } else {
        let Some((inner, inner_v6)) = strip_redirect_host_brackets_and_port(dec_slice) else {
            return true;
        };
        (inner, outer_v6 || inner_v6)
    };
    while let Some(no_dot) = clean.strip_suffix(b".") {
        clean = no_dot;
    }
    if clean.is_empty() {
        return true;
    }
    if is_v6 || clean.contains(&b':') {
        return is_disallowed_redirect_ipv6(clean);
    }
    if is_local_kernel_api_host(clean)
        || clean.eq_ignore_ascii_case(b"localhost")
        || (clean.len() > 10 && clean[clean.len() - 10..].eq_ignore_ascii_case(b".localhost"))
    {
        return true;
    }
    if let Some(packed) = crate::net::net_dns::parse_ipv4(clean, clean.len()) {
        return is_disallowed_redirect_ipv4(packed.to_le_bytes())
            || has_leading_zero_ipv4_octet(clean);
    }
    if clean.split(|&b| b == b'.').any(|lbl| lbl.is_empty()) {
        return true;
    }
    let last_label = match clean.rsplit(|&b| b == b'.').next() {
        Some(lbl) => lbl,
        None => clean,
    };
    is_numeric_or_hex_label(last_label)
}
