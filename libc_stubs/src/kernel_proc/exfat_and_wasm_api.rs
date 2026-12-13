//! In-process `/api/kernel/exfat/*`, `/api/kernel/drivers`, and
//! `/api/kernel/wasm/hr_frontend.b64` handlers backed by the unprivileged `EL0t` / Ring-3
//! ExFAT microkernel driver (`crate::exfat_drv` over `HROS_SYS_BLK_OP`) and live driver
//! registry (`HROS_SYS_DRV_INFO`), with Ring-0 boot-compat fallback only on `ERR_ENOSYS`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use libhr_common::syscall::{DRV_RING_USERSPACE, DRV_STATUS_ACTIVE};

use crate::exfat_drv::{
    el0_exfat_delete, el0_exfat_list_dir, el0_exfat_mkdir, el0_exfat_read_file, el0_exfat_rename,
    el0_exfat_volume_info, el0_exfat_write_file, el0_query_drivers, split_safe_exfat_path,
    ERR_EEXIST, ERR_EINVAL, ERR_EISDIR, ERR_ENOENT, ERR_ENOSPC, ERR_ENOSYS, ERR_ENOTEMPTY,
};

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

#[cfg(not(test))]
extern "C" {
    fn vfs_mount_exfat() -> i64;
    fn exfat_find_file(name_ptr: *const u8) -> i64;
    fn exfat_get_found_size() -> i64;
    fn exfat_read_file(name_ptr: *const u8, buf_addr: usize, max_len: usize) -> usize;
    fn exfat_write_file(name_ptr: *const u8, buf_addr: usize, len: usize) -> i64;
    fn exfat_bcache_sync() -> i64;
}

#[cfg(not(test))]
static RING0_EXFAT_MOUNTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(not(test))]
#[inline]
unsafe fn ensure_ring0_exfat_mounted() -> i64 {
    if RING0_EXFAT_MOUNTED.load(core::sync::atomic::Ordering::Acquire) {
        return 0;
    }
    let rc = vfs_mount_exfat();
    if rc >= 0 {
        RING0_EXFAT_MOUNTED.store(true, core::sync::atomic::Ordering::Release);
    } else {
        crate::serial_log(b"[EXFAT-API] vfs_mount_exfat failed\r\n");
    }
    rc
}

#[cfg(not(test))]
unsafe fn write_exfat_root_file(filename: &[u8], data: &[u8]) -> Result<usize, i64> {
    if !is_safe_exfat_basename(filename) || is_protected_exfat_basename(filename) {
        return Err(ERR_EINVAL);
    }
    if ensure_ring0_exfat_mounted() < 0 {
        return Err(ERR_ENOENT);
    }
    let mut cstr = Vec::with_capacity(filename.len() + 1);
    cstr.extend_from_slice(filename);
    cstr.push(0);
    let rc = exfat_write_file(cstr.as_ptr(), data.as_ptr() as usize, data.len());
    if rc < 0 {
        return Err(rc);
    }
    let sync_rc = exfat_bcache_sync();
    if sync_rc < 0 {
        return Err(sync_rc);
    }
    Ok(data.len())
}

#[cfg(test)]
unsafe fn write_exfat_root_file(_filename: &[u8], _data: &[u8]) -> Result<usize, i64> {
    Err(ERR_ENOSYS)
}

#[cfg(not(test))]
unsafe fn read_exfat_root_file(filename: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    if filename.is_empty() || filename.contains(&0) {
        return None;
    }
    if ensure_ring0_exfat_mounted() < 0 {
        return None;
    }
    let mut cstr = Vec::with_capacity(filename.len() + 1);
    cstr.extend_from_slice(filename);
    cstr.push(0);
    let find_rc = exfat_find_file(cstr.as_ptr());
    if find_rc != 0 {
        crate::serial_log(b"[EXFAT-API] exfat_find_file failed\r\n");
        return None;
    }
    let raw_sz = exfat_get_found_size();
    if raw_sz < 0 || (raw_sz as usize) > max_bytes {
        crate::serial_log(b"[EXFAT-API] exfat_get_found_size invalid\r\n");
        return None;
    }
    let sz = raw_sz as usize;
    if sz == 0 {
        return Some(Vec::new());
    }
    let mut buf = vec![0u8; sz];
    let got = exfat_read_file(cstr.as_ptr(), buf.as_mut_ptr() as usize, sz);
    if got == 0 {
        crate::serial_log(b"[EXFAT-API] exfat_read_file returned 0\r\n");
        return None;
    }
    buf.truncate(got.min(sz));
    Some(buf)
}

#[cfg(test)]
unsafe fn read_exfat_root_file(_filename: &[u8], _max_bytes: usize) -> Option<Vec<u8>> {
    None
}

pub fn is_safe_exfat_basename(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 255 || name.starts_with(b".") {
        return false;
    }
    name.iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

pub fn is_protected_exfat_basename(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"servo")
        || name.eq_ignore_ascii_case(b"desktop_shell.html")
        || name.eq_ignore_ascii_case(b"hr_frontend.wasm")
        || name.len() >= 4 && name[name.len() - 4..].eq_ignore_ascii_case(b".ttf")
}

/// Validates a UTF-8 relative ExFAT path (allows nested subdirectories, rejects dotfiles/traversal).
pub fn is_safe_exfat_rel_path(path: &str, allow_empty: bool) -> bool {
    let parts = match split_safe_exfat_path(path) {
        Ok(p) => p,
        Err(_rc) => return false,
    };
    if parts.is_empty() {
        return allow_empty;
    }
    parts.iter().all(|seg| !seg.starts_with('.'))
}

/// Returns `true` when `path` refers to a protected root boot or system font asset.
pub fn is_protected_exfat_rel_path(path: &str) -> bool {
    let parts = match split_safe_exfat_path(path) {
        Ok(p) => p,
        Err(_rc) => return true,
    };
    parts.len() == 1 && is_protected_exfat_basename(parts[0].as_bytes())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decodes a query parameter into a UTF-8 `String` (strict UTF-8 validation, no `+` magic).
pub fn percent_decode_path_param(raw: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'%' {
            if i + 2 >= raw.len() {
                return None;
            }
            let hi = hex_nibble(raw[i + 1])?;
            let lo = hex_nibble(raw[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    match String::from_utf8(out) {
        Ok(s) => Some(s),
        Err(_utf8_err) => None,
    }
}

fn find_query_param<'a>(query: &'a [u8], key_eq: &[u8]) -> Option<&'a [u8]> {
    for part in query.split(|&b| b == b'&') {
        if let Some(val) = part.strip_prefix(key_eq) {
            return Some(val);
        }
    }
    None
}

pub fn decode_url_base64(src: &[u8], max_out: usize) -> Option<Vec<u8>> {
    let map_char = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    };
    let mut trimmed = src;
    while let Some((&last, rest)) = trimmed.split_last() {
        if last == b'=' {
            trimmed = rest;
        } else {
            break;
        }
    }
    if trimmed.len() % 4 == 1 {
        return None;
    }
    let est = (trimmed.len() / 4) * 3
        + match trimmed.len() % 4 {
            2 => 1,
            3 => 2,
            _ => 0,
        };
    if est > max_out {
        return None;
    }
    let mut out = Vec::with_capacity(est);
    let mut i = 0usize;
    while i + 4 <= trimmed.len() {
        let a = map_char(trimmed[i])?;
        let b = map_char(trimmed[i + 1])?;
        let c = map_char(trimmed[i + 2])?;
        let d = map_char(trimmed[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    let rem = trimmed.len() - i;
    if rem == 2 {
        let a = map_char(trimmed[i])?;
        let b = map_char(trimmed[i + 1])?;
        out.push((a << 2) | (b >> 4));
    } else if rem == 3 {
        let a = map_char(trimmed[i])?;
        let b = map_char(trimmed[i + 1])?;
        let c = map_char(trimmed[i + 2])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
    }
    Some(out)
}

pub fn encode_base64_into(src: &[u8], out: &mut [u8], pos: &mut usize) {
    let mut i = 0usize;
    let push_b = |b: u8, dst: &mut [u8], p: &mut usize| {
        if *p < dst.len() {
            dst[*p] = b;
            *p += 1;
        }
    };
    while i + 3 <= src.len() {
        let n = (u32::from(src[i]) << 16) | (u32::from(src[i + 1]) << 8) | u32::from(src[i + 2]);
        push_b(B64_ALPHABET[((n >> 18) & 0x3F) as usize], out, pos);
        push_b(B64_ALPHABET[((n >> 12) & 0x3F) as usize], out, pos);
        push_b(B64_ALPHABET[((n >> 6) & 0x3F) as usize], out, pos);
        push_b(B64_ALPHABET[(n & 0x3F) as usize], out, pos);
        i += 3;
    }
    let rem = src.len() - i;
    if rem == 1 {
        let n = u32::from(src[i]) << 16;
        push_b(B64_ALPHABET[((n >> 18) & 0x3F) as usize], out, pos);
        push_b(B64_ALPHABET[((n >> 12) & 0x3F) as usize], out, pos);
        push_b(b'=', out, pos);
        push_b(b'=', out, pos);
    } else if rem == 2 {
        let n = (u32::from(src[i]) << 16) | (u32::from(src[i + 1]) << 8);
        push_b(B64_ALPHABET[((n >> 18) & 0x3F) as usize], out, pos);
        push_b(B64_ALPHABET[((n >> 12) & 0x3F) as usize], out, pos);
        push_b(B64_ALPHABET[((n >> 6) & 0x3F) as usize], out, pos);
        push_b(b'=', out, pos);
    }
}

fn push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) {
    let n = src.len().min(out.len().saturating_sub(*pos));
    out[*pos..*pos + n].copy_from_slice(&src[..n]);
    *pos += n;
}

fn vec_push_json_escaped(out: &mut Vec<u8>, raw: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for &b in raw {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            0x00..=0x1f | 0x7f => {
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[(b >> 4) as usize],
                    HEX[(b & 0x0f) as usize],
                ]);
            }
            _ => out.push(b),
        }
    }
}

fn vec_push_u64(out: &mut Vec<u8>, val: u64) {
    let mut buf = [0u8; 20];
    out.extend_from_slice(crate::format_u64(val, &mut buf));
}

fn cstr_trim_nul(buf: &[u8]) -> &[u8] {
    let end = match buf.iter().position(|&b| b == 0) {
        Some(idx) => idx,
        None => buf.len(),
    };
    &buf[..end]
}

fn is_valid_jsonp_cb(cb: &[u8]) -> bool {
    let Some(digits) = cb.strip_prefix(b"__hros_j_") else {
        return false;
    };
    !digits.is_empty() && digits.len() <= 8 && digits.iter().all(|b| b.is_ascii_digit())
}

fn find_query_cb(query: &[u8]) -> Option<&[u8]> {
    for part in query.split(|&b| b == b'&') {
        if let Some(val) = part.strip_prefix(b"cb=") {
            if is_valid_jsonp_cb(val) {
                return Some(val);
            }
        }
    }
    None
}

fn append_exfat_volume_json(out: &mut Vec<u8>) {
    let vol = match el0_exfat_volume_info() {
        Ok(v) => v,
        Err(_rc) => return,
    };
    out.extend_from_slice(b",\"volume\":{\"label\":\"");
    vec_push_json_escaped(out, vol.label.as_bytes());
    out.extend_from_slice(b"\",\"serial\":");
    vec_push_u64(out, u64::from(vol.serial));
    out.extend_from_slice(b",\"bytes_per_sector\":");
    vec_push_u64(out, vol.bytes_per_sector as u64);
    out.extend_from_slice(b",\"bytes_per_cluster\":");
    vec_push_u64(out, vol.bytes_per_cluster as u64);
    out.extend_from_slice(b",\"total_clusters\":");
    vec_push_u64(out, u64::from(vol.total_clusters));
    out.extend_from_slice(b",\"free_clusters\":");
    vec_push_u64(out, u64::from(vol.free_clusters));
    out.extend_from_slice(b",\"total_bytes\":");
    vec_push_u64(out, vol.total_bytes);
    out.extend_from_slice(b",\"free_bytes\":");
    vec_push_u64(out, vol.free_bytes);
    out.extend_from_slice(b",\"capacity_sectors\":");
    vec_push_u64(out, vol.capacity_sectors);
    out.push(b'}');
}

/// Builds `/api/kernel/exfat/list?dir=<rel>` JSON dynamically from the `EL0t` ExFAT driver,
/// falling back to `.hros_exfat_index.json` only when `el0_exfat_list_dir` returns `ERR_ENOSYS`.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI invariants.
pub unsafe fn build_exfat_list_json_vec(dir_rel: &str) -> Result<Vec<u8>, (u64, &'static [u8])> {
    if !is_safe_exfat_rel_path(dir_rel, true) {
        return Err((403, b"forbidden_path"));
    }
    match el0_exfat_list_dir(dir_rel) {
        Ok(entries) => {
            let mut json = Vec::with_capacity(256 + entries.len() * 64);
            json.extend_from_slice(b"{\"source\":\"el0_exfat_drv\",\"dir\":\"");
            vec_push_json_escaped(&mut json, dir_rel.trim_matches('/').as_bytes());
            json.extend_from_slice(b"\",\"entries\":[");
            let mut first = true;
            for ent in entries {
                if ent.name.starts_with('.') {
                    continue;
                }
                if !first {
                    json.push(b',');
                }
                first = false;
                json.extend_from_slice(b"{\"name\":\"");
                vec_push_json_escaped(&mut json, ent.name.as_bytes());
                json.extend_from_slice(b"\",\"size\":");
                vec_push_u64(&mut json, ent.size);
                json.extend_from_slice(b",\"is_dir\":");
                json.extend_from_slice(if ent.is_dir() { b"true" } else { b"false" });
                json.extend_from_slice(b",\"attrs\":");
                vec_push_u64(&mut json, u64::from(ent.attrs));
                json.push(b'}');
            }
            json.push(b']');
            append_exfat_volume_json(&mut json);
            json.push(b'}');
            Ok(json)
        }
        Err(ERR_ENOSYS) => {
            let mut json = Vec::new();
            if dir_rel.trim_matches('/').is_empty() {
                if let Some(index_bytes) =
                    read_exfat_root_file(b".hros_exfat_index.json", usize::MAX)
                {
                    if index_bytes.starts_with(b"[") && index_bytes.ends_with(b"]") {
                        json.extend_from_slice(
                            b"{\"source\":\"kernel_exfat\",\"dir\":\"\",\"entries\":",
                        );
                        json.extend_from_slice(&index_bytes);
                        json.push(b'}');
                        return Ok(json);
                    }
                }
            }
            json.extend_from_slice(b"{\"source\":\"fallback_vfs\",\"dir\":\"");
            vec_push_json_escaped(&mut json, dir_rel.trim_matches('/').as_bytes());
            json.extend_from_slice(b"\",\"entries\":[]}");
            Ok(json)
        }
        Err(ERR_ENOENT) => Err((404, b"not_found")),
        Err(rc) => Err(map_exfat_err(rc)),
    }
}

/// Formats `/api/kernel/exfat/list` JSON (honoring optional `dir=` query param) into `out`.
/// Returns `None` if the encoded JSON exceeds `out.len()` or `dir=` is malformed.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI invariants.
pub unsafe fn format_exfat_list_json_for_query(query: &[u8], out: &mut [u8]) -> Option<usize> {
    let dir_raw = find_query_param(query, b"dir=").map_or(&b""[..], |v| v);
    let dir_str = percent_decode_path_param(dir_raw)?;
    let bytes = match build_exfat_list_json_vec(&dir_str) {
        Ok(vec_json) => vec_json,
        Err(_err) => return None,
    };
    if bytes.len() > out.len() {
        return None;
    }
    out[..bytes.len()].copy_from_slice(&bytes);
    Some(bytes.len())
}

/// Formats live `/api/kernel/drivers` telemetry JSON from `HROS_SYS_DRV_INFO` (`0x1012`).
pub fn build_drivers_json_vec() -> Vec<u8> {
    let entries = el0_query_drivers();
    let mut json = Vec::with_capacity(512);
    let source: &[u8] = if entries.is_empty() {
        b"host_or_ring0"
    } else {
        b"hros_sys_drv_info"
    };
    json.extend_from_slice(b"{\"source\":\"");
    json.extend_from_slice(source);
    json.extend_from_slice(b"\",\"drivers\":[");
    for (idx, ent) in entries.iter().enumerate() {
        if idx > 0 {
            json.push(b',');
        }
        #[cfg(target_arch = "aarch64")]
        let ring_label: &[u8] = if ent.ring == DRV_RING_USERSPACE {
            b"EL0t"
        } else {
            b"EL1-shim"
        };
        #[cfg(not(target_arch = "aarch64"))]
        let ring_label: &[u8] = if ent.ring == DRV_RING_USERSPACE {
            b"Ring3"
        } else {
            b"Ring0-shim"
        };
        let status: &[u8] = if ent.status == DRV_STATUS_ACTIVE {
            b"active"
        } else {
            b"offline"
        };
        json.extend_from_slice(b"{\"name\":\"");
        vec_push_json_escaped(&mut json, cstr_trim_nul(&ent.name));
        json.extend_from_slice(b"\",\"transport\":\"");
        vec_push_json_escaped(&mut json, cstr_trim_nul(&ent.transport));
        json.extend_from_slice(b"\",\"ring\":");
        vec_push_u64(&mut json, u64::from(ent.ring));
        json.extend_from_slice(b",\"ring_label\":\"");
        json.extend_from_slice(ring_label);
        json.extend_from_slice(b"\",\"status\":\"");
        json.extend_from_slice(status);
        json.extend_from_slice(b"\",\"cap_mask\":");
        vec_push_u64(&mut json, u64::from(ent.cap_mask));
        json.extend_from_slice(b",\"pid\":");
        vec_push_u64(&mut json, u64::from(ent.pid));
        json.extend_from_slice(b",\"ipc_port\":");
        vec_push_u64(&mut json, u64::from(ent.ipc_port));
        json.extend_from_slice(b",\"ops\":");
        vec_push_u64(&mut json, ent.ops_count);
        json.extend_from_slice(b",\"bytes\":");
        vec_push_u64(&mut json, ent.bytes_count);
        json.push(b'}');
    }
    json.push(b']');
    append_exfat_volume_json(&mut json);
    json.push(b'}');
    json
}

fn map_exfat_err(rc: i64) -> (u64, &'static [u8]) {
    match rc {
        ERR_ENOENT => (404, b"not_found"),
        ERR_EEXIST => (409, b"already_exists"),
        ERR_ENOTEMPTY => (409, b"not_empty"),
        ERR_EISDIR => (400, b"is_directory"),
        ERR_EINVAL => (400, b"invalid_path"),
        ERR_ENOSPC => (507, b"no_space"),
        ERR_ENOSYS => (501, b"unsupported"),
        _ => (500, b"io_error"),
    }
}

fn emit_json_http_or_jsonp(
    json_bytes: &[u8],
    cb: Option<&[u8]>,
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    if out_buf.is_null() || out_buf_max == 0 {
        return 0;
    }
    let mut payload = Vec::with_capacity(json_bytes.len() + 128);
    if let Some(c) = cb {
        payload.extend_from_slice(b"window[\"");
        payload.extend_from_slice(c);
        payload.extend_from_slice(b"\"]&&window[\"");
        payload.extend_from_slice(c);
        payload.extend_from_slice(b"\"]({\"status\":200,\"body\":\"");
        vec_push_json_escaped(&mut payload, json_bytes);
        payload.extend_from_slice(b"\"});\n");
    } else {
        payload.extend_from_slice(json_bytes);
    }
    let header_reserve = if preserve_response_headers { 192 } else { 0 };
    if payload
        .len()
        .checked_add(header_reserve)
        .is_none_or(|tot| tot > out_buf_max)
    {
        return 0;
    }
    // SAFETY: caller guarantees `out_buf` is writable for `out_buf_max` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(out_buf, out_buf_max) };
    let mut pos = 0usize;
    if preserve_response_headers {
        let ct: &[u8] = if cb.is_some() {
            b"application/javascript; charset=utf-8"
        } else {
            b"application/json; charset=utf-8"
        };
        push_bytes(dst, &mut pos, b"HTTP/1.1 200 OK\r\nContent-Type: ");
        push_bytes(dst, &mut pos, ct);
        push_bytes(dst, &mut pos, b"\r\nContent-Length: ");
        let mut num = [0u8; 20];
        push_bytes(
            dst,
            &mut pos,
            crate::format_u64(payload.len() as u64, &mut num),
        );
        push_bytes(dst, &mut pos, b"\r\nConnection: close\r\n\r\n");
    }
    push_bytes(dst, &mut pos, &payload);
    if pos < out_buf_max {
        dst[pos] = 0;
    }
    pos
}

fn emit_b64_http_or_jsonp(
    raw_bytes: &[u8],
    cb: Option<&[u8]>,
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    if out_buf.is_null() || out_buf_max == 0 {
        return 0;
    }
    let b64_len = raw_bytes.len().div_ceil(3) * 4;
    let body_overhead = match cb {
        Some(c) => 50 + c.len() * 2,
        None => 0,
    };
    let total_body_len = b64_len + body_overhead;
    let header_reserve = if preserve_response_headers { 192 } else { 0 };
    if total_body_len
        .checked_add(header_reserve)
        .is_none_or(|tot| tot > out_buf_max)
    {
        return 0;
    }
    // SAFETY: caller guarantees `out_buf` is writable for `out_buf_max` bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(out_buf, out_buf_max) };
    let mut pos = 0usize;
    let ct: &[u8] = if cb.is_some() {
        b"application/javascript; charset=utf-8"
    } else {
        b"text/plain; charset=ascii"
    };
    if preserve_response_headers {
        push_bytes(dst, &mut pos, b"HTTP/1.1 200 OK\r\nContent-Type: ");
        push_bytes(dst, &mut pos, ct);
        push_bytes(dst, &mut pos, b"\r\nContent-Length: ");
        let mut num = [0u8; 20];
        push_bytes(
            dst,
            &mut pos,
            crate::format_u64(total_body_len as u64, &mut num),
        );
        push_bytes(dst, &mut pos, b"\r\nConnection: close\r\n\r\n");
    }
    let body_start = pos;
    if let Some(c) = cb {
        push_bytes(dst, &mut pos, b"window[\"");
        push_bytes(dst, &mut pos, c);
        push_bytes(dst, &mut pos, b"\"]&&window[\"");
        push_bytes(dst, &mut pos, c);
        push_bytes(dst, &mut pos, b"\"]({\"status\":200,\"body\":\"");
        encode_base64_into(raw_bytes, dst, &mut pos);
        push_bytes(dst, &mut pos, b"\"});\n");
    } else {
        encode_base64_into(raw_bytes, dst, &mut pos);
    }
    if preserve_response_headers {
        let actual_body_len = pos - body_start;
        if actual_body_len != total_body_len {
            let mut hdr = [0u8; 192];
            let mut hpos = 0usize;
            push_bytes(&mut hdr, &mut hpos, b"HTTP/1.1 200 OK\r\nContent-Type: ");
            push_bytes(&mut hdr, &mut hpos, ct);
            push_bytes(&mut hdr, &mut hpos, b"\r\nContent-Length: ");
            let mut num = [0u8; 20];
            push_bytes(
                &mut hdr,
                &mut hpos,
                crate::format_u64(actual_body_len as u64, &mut num),
            );
            push_bytes(&mut hdr, &mut hpos, b"\r\nConnection: close\r\n\r\n");
            dst.copy_within(body_start..pos, hpos);
            dst[..hpos].copy_from_slice(&hdr[..hpos]);
            pos = hpos + actual_body_len;
        }
    }
    pos
}

fn http_status_line(status: u64, has_cb: bool) -> &'static [u8] {
    if status == 200 || has_cb {
        b"HTTP/1.1 200 OK\r\nContent-Type: "
    } else {
        match status {
            400 => b"HTTP/1.1 400 Bad Request\r\nContent-Type: ",
            403 => b"HTTP/1.1 403 Forbidden\r\nContent-Type: ",
            409 => b"HTTP/1.1 409 Conflict\r\nContent-Type: ",
            500 => b"HTTP/1.1 500 Internal Server Error\r\nContent-Type: ",
            501 => b"HTTP/1.1 501 Not Implemented\r\nContent-Type: ",
            507 => b"HTTP/1.1 507 Insufficient Storage\r\nContent-Type: ",
            _ => b"HTTP/1.1 404 Not Found\r\nContent-Type: ",
        }
    }
}

fn emit_jsonp_status(
    status: u64,
    body_ascii: &[u8],
    cb: Option<&[u8]>,
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    if out_buf.is_null() || out_buf_max == 0 {
        return 0;
    }
    let mut body = Vec::with_capacity(body_ascii.len() + 96);
    let mut snum = [0u8; 20];
    if let Some(c) = cb {
        body.extend_from_slice(b"window[\"");
        body.extend_from_slice(c);
        body.extend_from_slice(b"\"]&&window[\"");
        body.extend_from_slice(c);
        body.extend_from_slice(b"\"]({\"status\":");
        body.extend_from_slice(crate::format_u64(status, &mut snum));
        body.extend_from_slice(b",\"body\":\"");
        vec_push_json_escaped(&mut body, body_ascii);
        body.extend_from_slice(b"\"});\n");
    } else {
        body.extend_from_slice(body_ascii);
    }
    let mut hdr = [0u8; 192];
    let mut hpos = 0usize;
    if preserve_response_headers {
        let ct: &[u8] = if cb.is_some() {
            b"application/javascript; charset=utf-8"
        } else {
            b"text/plain; charset=utf-8"
        };
        push_bytes(&mut hdr, &mut hpos, http_status_line(status, cb.is_some()));
        push_bytes(&mut hdr, &mut hpos, ct);
        push_bytes(&mut hdr, &mut hpos, b"\r\nContent-Length: ");
        let mut num = [0u8; 20];
        push_bytes(
            &mut hdr,
            &mut hpos,
            crate::format_u64(body.len() as u64, &mut num),
        );
        push_bytes(&mut hdr, &mut hpos, b"\r\nConnection: close\r\n\r\n");
    }
    let total_len = match hpos.checked_add(body.len()) {
        Some(t) if t <= out_buf_max => t,
        _ => return 0,
    };
    // SAFETY: `out_buf` is non-null and caller guarantees `out_buf_max` writable bytes.
    let dst = unsafe { core::slice::from_raw_parts_mut(out_buf, out_buf_max) };
    if hpos > 0 {
        dst[..hpos].copy_from_slice(&hdr[..hpos]);
    }
    dst[hpos..total_len].copy_from_slice(&body);
    if total_len < out_buf_max {
        dst[total_len] = 0;
    }
    total_len
}

fn parse_validated_rel_param(
    query: &[u8],
    primary_key: &[u8],
    alt_key: Option<&[u8]>,
    missing_msg: &'static [u8],
    invalid_msg: &'static [u8],
    forbidden_msg: &'static [u8],
    block_protected: bool,
) -> Result<String, (u64, &'static [u8])> {
    let raw = match find_query_param(query, primary_key) {
        Some(v) => v,
        None => match alt_key.and_then(|k| find_query_param(query, k)) {
            Some(v) => v,
            None => return Err((400, missing_msg)),
        },
    };
    let decoded = percent_decode_path_param(raw).ok_or((400, invalid_msg))?;
    let trimmed = decoded.trim_matches('/');
    let blocked = if block_protected {
        is_protected_exfat_rel_path(trimmed)
    } else {
        trimmed.eq_ignore_ascii_case("servo")
    };
    if !is_safe_exfat_rel_path(trimmed, false) || blocked {
        return Err((403, forbidden_msg));
    }
    Ok(String::from(trimmed))
}

/// Handles streaming `/api/kernel/wasm/hr_frontend.b64`, `/api/kernel/drivers`, and full
/// hierarchical `/api/kernel/exfat/{list,read,write,mkdir,delete,rename}` routes directly into `out_buf`.
///
/// # Safety
/// `out_buf` must be writable for `out_buf_max` bytes.
pub unsafe fn try_serve_large_kernel_wasm_jsonp_with_body(
    method: &[u8],
    eff_path: &[u8],
    req_body: &[u8],
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> Option<usize> {
    let mut canon_buf = [0u8; 512];
    let (canon_path, query) =
        crate::net::canonicalize_strict_kernel_api_route(eff_path, &mut canon_buf)?;
    let cb = find_query_cb(query);
    let reply = |code: u64, msg: &[u8]| -> Option<usize> {
        Some(emit_jsonp_status(
            code,
            msg,
            cb,
            preserve_response_headers,
            out_buf,
            out_buf_max,
        ))
    };
    match canon_path {
        b"api/kernel/wasm/hr_frontend.b64" => {
            let wasm_bytes = match el0_exfat_read_file("hr_frontend.wasm", usize::MAX) {
                Ok(bytes) => bytes,
                Err(ERR_ENOSYS) => read_exfat_root_file(b"hr_frontend.wasm", usize::MAX)?,
                Err(rc) => {
                    let (code, msg) = map_exfat_err(rc);
                    return reply(code, msg);
                }
            };
            Some(emit_b64_http_or_jsonp(
                &wasm_bytes,
                cb,
                preserve_response_headers,
                out_buf,
                out_buf_max,
            ))
        }
        b"api/kernel/drivers" => {
            let json = build_drivers_json_vec();
            Some(emit_json_http_or_jsonp(
                &json,
                cb,
                preserve_response_headers,
                out_buf,
                out_buf_max,
            ))
        }
        b"api/kernel/exfat/list" => {
            let dir_raw = find_query_param(query, b"dir=").map_or(&b""[..], |v| v);
            let Some(dir_str) = percent_decode_path_param(dir_raw) else {
                return reply(400, b"invalid_dir");
            };
            match build_exfat_list_json_vec(&dir_str) {
                Ok(json) => Some(emit_json_http_or_jsonp(
                    &json,
                    cb,
                    preserve_response_headers,
                    out_buf,
                    out_buf_max,
                )),
                Err((code, msg)) => reply(code, msg),
            }
        }
        b"api/kernel/exfat/read" => {
            let path = match parse_validated_rel_param(
                query,
                b"name=",
                Some(b"path="),
                b"missing_name",
                b"invalid_name",
                b"forbidden_name",
                false,
            ) {
                Ok(p) => p,
                Err((code, msg)) => return reply(code, msg),
            };
            let bytes = match el0_exfat_read_file(&path, usize::MAX) {
                Ok(b) => b,
                Err(ERR_ENOSYS) => {
                    if !is_safe_exfat_basename(path.as_bytes()) {
                        return reply(501, b"unsupported");
                    }
                    let Some(b) = read_exfat_root_file(path.as_bytes(), usize::MAX) else {
                        return reply(404, b"not_found");
                    };
                    b
                }
                Err(rc) => {
                    let (code, msg) = map_exfat_err(rc);
                    return reply(code, msg);
                }
            };
            Some(emit_b64_http_or_jsonp(
                &bytes,
                cb,
                preserve_response_headers,
                out_buf,
                out_buf_max,
            ))
        }
        b"api/kernel/exfat/write" => {
            let path = match parse_validated_rel_param(
                query,
                b"name=",
                Some(b"path="),
                b"missing_name",
                b"invalid_name",
                b"forbidden_name",
                true,
            ) {
                Ok(p) => p,
                Err((code, msg)) => return reply(code, msg),
            };
            let chunk_bytes: Vec<u8> = if let Some(raw_b64) = find_query_param(query, b"body_b64=")
            {
                let Some(decoded) = decode_url_base64(raw_b64, usize::MAX) else {
                    return reply(400, b"invalid_b64");
                };
                decoded
            } else if method.eq_ignore_ascii_case(b"POST") {
                req_body.to_vec()
            } else {
                return reply(400, b"missing_body");
            };
            let is_append = find_query_param(query, b"append=") == Some(b"1");
            let final_bytes = if is_append {
                let mut combined = match el0_exfat_read_file(&path, usize::MAX) {
                    Ok(existing) => existing,
                    Err(ERR_ENOENT) => Vec::new(),
                    Err(ERR_ENOSYS) => match read_exfat_root_file(path.as_bytes(), usize::MAX) {
                        Some(b) => b,
                        None => Vec::new(),
                    },
                    Err(rc) => {
                        let (code, msg) = map_exfat_err(rc);
                        return reply(code, msg);
                    }
                };
                combined.extend_from_slice(&chunk_bytes);
                combined
            } else {
                chunk_bytes
            };
            let write_res = match el0_exfat_write_file(&path, &final_bytes) {
                Ok(written) => Ok(written),
                Err(ERR_ENOSYS) => write_exfat_root_file(path.as_bytes(), &final_bytes),
                Err(rc) => Err(rc),
            };
            match write_res {
                Ok(written) => {
                    let mut msg = [0u8; 48];
                    let mut mpos = 0usize;
                    let mut num = [0u8; 20];
                    push_bytes(&mut msg, &mut mpos, b"ok:");
                    push_bytes(
                        &mut msg,
                        &mut mpos,
                        crate::format_u64(written as u64, &mut num),
                    );
                    reply(200, &msg[..mpos])
                }
                Err(rc) => {
                    let (code, msg) = map_exfat_err(rc);
                    reply(code, msg)
                }
            }
        }
        b"api/kernel/exfat/mkdir" => {
            let path = match parse_validated_rel_param(
                query,
                b"path=",
                None,
                b"missing_path",
                b"invalid_path",
                b"forbidden_path",
                true,
            ) {
                Ok(p) => p,
                Err((code, msg)) => return reply(code, msg),
            };
            match el0_exfat_mkdir(&path) {
                Ok(()) => reply(200, b"ok"),
                Err(rc) => {
                    let (code, msg) = map_exfat_err(rc);
                    reply(code, msg)
                }
            }
        }
        b"api/kernel/exfat/delete" => {
            let path = match parse_validated_rel_param(
                query,
                b"path=",
                None,
                b"missing_path",
                b"invalid_path",
                b"forbidden_path",
                true,
            ) {
                Ok(p) => p,
                Err((code, msg)) => return reply(code, msg),
            };
            match el0_exfat_delete(&path) {
                Ok(()) => reply(200, b"ok"),
                Err(rc) => {
                    let (code, msg) = map_exfat_err(rc);
                    reply(code, msg)
                }
            }
        }
        b"api/kernel/exfat/rename" => {
            let from_p = match parse_validated_rel_param(
                query,
                b"from=",
                None,
                b"missing_param",
                b"invalid_path",
                b"forbidden_path",
                true,
            ) {
                Ok(p) => p,
                Err((code, msg)) => return reply(code, msg),
            };
            let to_p = match parse_validated_rel_param(
                query,
                b"to=",
                None,
                b"missing_param",
                b"invalid_path",
                b"forbidden_path",
                true,
            ) {
                Ok(p) => p,
                Err((code, msg)) => return reply(code, msg),
            };
            match el0_exfat_rename(&from_p, &to_p) {
                Ok(()) => reply(200, b"ok"),
                Err(rc) => {
                    let (code, msg) = map_exfat_err(rc);
                    reply(code, msg)
                }
            }
        }
        _ => None,
    }
}

/// Dispatches any `/api/kernel/*` HTTP request into `out_buf`, handling both large
/// ExFAT-backed `/api/kernel/wasm/hr_frontend.b64` responses and standard JSON/JSONP routes.
///
/// # Safety
/// `out_buf` must be writable for `out_buf_max` bytes.
pub unsafe fn serve_kernel_api_http(
    eff_path: &[u8],
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    serve_kernel_api_http_with_body(
        b"GET",
        eff_path,
        &[],
        preserve_response_headers,
        out_buf,
        out_buf_max,
    )
}

/// Dispatches any `/api/kernel/*` HTTP request with its HTTP method and optional raw request body.
///
/// # Safety
/// `out_buf` must be writable for `out_buf_max` bytes.
pub unsafe fn serve_kernel_api_http_with_body(
    method: &[u8],
    eff_path: &[u8],
    req_body: &[u8],
    preserve_response_headers: bool,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    if out_buf.is_null() || out_buf_max == 0 {
        return 0;
    }
    if let Some(n) = super::flm_api::try_serve_flm_kernel_api(
        method,
        eff_path,
        req_body,
        preserve_response_headers,
        out_buf,
        out_buf_max,
    ) {
        return n;
    }
    if let Some(n) = try_serve_large_kernel_wasm_jsonp_with_body(
        method,
        eff_path,
        req_body,
        preserve_response_headers,
        out_buf,
        out_buf_max,
    ) {
        return n;
    }
    let scratch_cap = out_buf_max.clamp(8192, 256 * 1024);
    let mut json_buf = vec![0u8; scratch_cap];
    let Some(json_len) = super::handle_kernel_api_path(eff_path, &mut json_buf) else {
        return 0;
    };
    let mut hdr = [0u8; 192];
    let mut hpos = 0usize;
    if preserve_response_headers {
        let is_js = json_buf[..json_len].starts_with(b"window[\"");
        let ct: &[u8] = if is_js {
            b"application/javascript; charset=utf-8"
        } else {
            b"application/json; charset=utf-8"
        };
        push_bytes(&mut hdr, &mut hpos, b"HTTP/1.1 200 OK\r\nContent-Type: ");
        push_bytes(&mut hdr, &mut hpos, ct);
        push_bytes(&mut hdr, &mut hpos, b"\r\nContent-Length: ");
        let mut num = [0u8; 20];
        push_bytes(
            &mut hdr,
            &mut hpos,
            crate::format_u64(json_len as u64, &mut num),
        );
        push_bytes(&mut hdr, &mut hpos, b"\r\nConnection: close\r\n\r\n");
    }
    let total_len = match hpos.checked_add(json_len) {
        Some(t) if t <= out_buf_max => t,
        _ => return 0,
    };
    let dst = core::slice::from_raw_parts_mut(out_buf, out_buf_max);
    if hpos > 0 {
        dst[..hpos].copy_from_slice(&hdr[..hpos]);
    }
    dst[hpos..total_len].copy_from_slice(&json_buf[..json_len]);
    if total_len < out_buf_max {
        dst[total_len] = 0;
    }
    total_len
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_encoder_matches_rfc4648_vectors() {
        let cases: &[(&[u8], &[u8])] = &[
            (b"", b""),
            (b"f", b"Zg=="),
            (b"fo", b"Zm8="),
            (b"foo", b"Zm9v"),
            (b"\x00asm\x01\x00\x00\x00", b"AGFzbQEAAAA="),
        ];
        for (inp, exp) in cases {
            let mut out = [0u8; 64];
            let mut pos = 0;
            encode_base64_into(inp, &mut out, &mut pos);
            assert_eq!(&out[..pos], *exp);
            let dec = decode_url_base64(&out[..pos], 64).expect("valid b64");
            assert_eq!(dec.as_slice(), *inp);
        }
        let url_safe = decode_url_base64(b"aGVsbG8td29ybGRfIQ", 64).expect("unpadded url-safe");
        assert_eq!(url_safe.as_slice(), b"hello-world_!");
        assert!(decode_url_base64(b"abcde", 64).is_none());
    }

    #[test]
    fn test_exfat_basename_and_protection_guards() {
        assert!(is_safe_exfat_basename(b"doom_engine.hr"));
        assert!(is_safe_exfat_basename(b"hello.wasm"));
        assert!(!is_safe_exfat_basename(b""));
        assert!(!is_safe_exfat_basename(b".hros_exfat_index.json"));
        assert!(!is_safe_exfat_basename(b"../etc/passwd"));
        assert!(!is_safe_exfat_basename(b"sub/file.hr"));
        assert!(is_protected_exfat_basename(b"servo"));
        assert!(is_protected_exfat_basename(b"desktop_shell.html"));
        assert!(is_protected_exfat_basename(b"hr_frontend.wasm"));
        assert!(is_protected_exfat_basename(b"DejaVuSansMono.ttf"));
        assert!(!is_protected_exfat_basename(b"my_notes.hr"));
    }

    #[test]
    fn test_exfat_nested_rel_path_and_percent_decode() {
        assert!(is_safe_exfat_rel_path("", true));
        assert!(!is_safe_exfat_rel_path("", false));
        assert!(is_safe_exfat_rel_path("projects/demo/hello.hr", false));
        assert!(is_safe_exfat_rel_path(
            "my folder/long file name (1).hr",
            false
        ));
        assert!(!is_safe_exfat_rel_path("projects/../secret.hr", false));
        assert!(!is_safe_exfat_rel_path("projects/.hidden", false));
        assert!(is_protected_exfat_rel_path("servo"));
        assert!(is_protected_exfat_rel_path("DejaVuSans.ttf"));
        assert!(!is_protected_exfat_rel_path("projects/servo"));
        assert_eq!(
            percent_decode_path_param(b"projects%2Fmy%20app%2Fhello.hr").as_deref(),
            Some("projects/my app/hello.hr")
        );
        assert!(percent_decode_path_param(b"bad%ZZ").is_none());
        let drv_json = build_drivers_json_vec();
        let drv_str = core::str::from_utf8(&drv_json).expect("valid utf8");
        assert!(drv_str.contains("\"drivers\":["));
    }
}
