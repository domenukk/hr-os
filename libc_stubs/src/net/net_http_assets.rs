use super::*;

// ==========================================================================
// Kernel-callable HTTP Fetch (real TCP via E1000 NIC)
// ==========================================================================

/// HTTP response scratch buffer (`64 KiB` under `slim_arena`, `2 MiB` full Servo).
#[cfg(feature = "slim_arena")]
pub const HTTP_FETCH_BUF_SIZE: usize = 64 * 1024;
#[cfg(not(feature = "slim_arena"))]
pub const HTTP_FETCH_BUF_SIZE: usize = 2 * 1024 * 1024;
pub(crate) static mut HTTP_FETCH_BUF: [u8; HTTP_FETCH_BUF_SIZE] = [0u8; HTTP_FETCH_BUF_SIZE];

/// Maximum inlined CSS subresource payload size (allocated per-request, owned before unlock).
pub const CSS_FETCH_BUF_SIZE: usize = 1024 * 1024;
/// Maximum inlined JS subresource payload size (allocated per-request, owned before unlock).
pub const JS_FETCH_BUF_SIZE: usize = 1024 * 1024;
/// Maximum inlined image subresource payload size (allocated per-request, owned before unlock).
pub const IMG_FETCH_BUF_SIZE: usize = 1024 * 1024;
/// Maximum Base64-encoded inlined image size.
pub const IMG_B64_BUF_SIZE: usize = 2 * 1024 * 1024;

/// Maximum chunked/compressed HTTP body decode size (`64 KiB` under `slim_arena`, `2 MiB` full Servo).
#[cfg(feature = "slim_arena")]
pub const CHUNK_DECODE_BUF_SIZE: usize = 64 * 1024;
#[cfg(not(feature = "slim_arena"))]
pub const CHUNK_DECODE_BUF_SIZE: usize = 2 * 1024 * 1024;

/// Maximum rewritten CSS `url(...)` output size (`8 MiB`, preventing unbounded amplification on repeated assets).
pub const CSS_INLINE_BUF_SIZE: usize = 8 * 1024 * 1024;

pub(crate) static mut RESPONSE_IS_CHUNKED: bool = false;
pub(crate) static mut RESPONSE_STATUS_CODE: u16 = 200;
pub(crate) static mut RESPONSE_REDIRECT_URL: [u8; 512] = [0u8; 512];
pub(crate) static mut RESPONSE_REDIRECT_LEN: usize = 0;
pub(crate) static mut RESPONSE_FINAL_URL: [u8; 1024] = [0u8; 1024];
pub(crate) static mut RESPONSE_FINAL_URL_LEN: usize = 0;

/// Structured reason for the most recent `execute_http_exchange_unlocked` failure.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NetFetchErrorKind {
    None = 0,
    DnsFailed = 1,
    TlsCertRejected = 2,
    TlsHandshakeFailed = 3,
    ConnectFailed = 4,
    BlockedLocalHost = 5,
    InvalidUrl = 6,
}

impl NetFetchErrorKind {
    pub(crate) const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::DnsFailed,
            2 => Self::TlsCertRejected,
            3 => Self::TlsHandshakeFailed,
            4 => Self::ConnectFailed,
            5 => Self::BlockedLocalHost,
            6 => Self::InvalidUrl,
            _ => Self::None,
        }
    }

    pub(crate) const fn as_user_message(self) -> &'static [u8] {
        match self {
            Self::DnsFailed => b"DNS resolution failed",
            Self::TlsCertRejected => b"TLS certificate verification failed",
            Self::TlsHandshakeFailed => b"TLS 1.3 handshake failed",
            Self::ConnectFailed => b"Connection refused or timed out",
            Self::BlockedLocalHost => b"Blocked private or loopback destination",
            Self::InvalidUrl => b"Invalid HTTP/HTTPS URL",
            Self::None => b"Remote network fetch failed",
        }
    }
}

static LAST_NET_FETCH_ERR: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[inline]
pub(crate) fn set_last_net_fetch_err(kind: NetFetchErrorKind) {
    LAST_NET_FETCH_ERR.store(kind as u8, core::sync::atomic::Ordering::Release);
}

#[inline]
pub(crate) fn last_net_fetch_err() -> NetFetchErrorKind {
    NetFetchErrorKind::from_u8(LAST_NET_FETCH_ERR.load(core::sync::atomic::Ordering::Acquire))
}

// ==========================================================================
// Spinlocked LRU Asset Cache
// ==========================================================================

#[cfg(feature = "slim_arena")]
pub const ASSET_CACHE_CAPACITY: usize = 4;
#[cfg(not(feature = "slim_arena"))]
pub const ASSET_CACHE_CAPACITY: usize = 16;

#[cfg(feature = "slim_arena")]
pub const ASSET_CACHE_ENTRY_MAX: usize = 32 * 1024;
#[cfg(not(feature = "slim_arena"))]
pub const ASSET_CACHE_ENTRY_MAX: usize = 256 * 1024;

static ASSET_CACHE_LOCK: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

struct AssetCacheGuard;
impl AssetCacheGuard {
    #[inline]
    fn acquire() -> Self {
        use core::sync::atomic::Ordering::{Acquire, Relaxed};
        while ASSET_CACHE_LOCK.load(Relaxed) || ASSET_CACHE_LOCK.swap(true, Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for AssetCacheGuard {
    #[inline]
    fn drop(&mut self) {
        ASSET_CACHE_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

#[derive(Copy, Clone)]
pub struct AssetCacheEntry {
    pub url: [u8; 256],
    pub url_len: usize,
    pub url_hash: u64,
    pub data_len: usize,
    pub last_used: u64,
    pub valid: bool,
}

impl AssetCacheEntry {
    pub const fn new() -> Self {
        Self {
            url: [0u8; 256],
            url_len: 0,
            url_hash: 0,
            data_len: 0,
            last_used: 0,
            valid: false,
        }
    }
}

impl Default for AssetCacheEntry {
    fn default() -> Self {
        Self::new()
    }
}

static mut ASSET_CACHE: [AssetCacheEntry; ASSET_CACHE_CAPACITY] =
    [AssetCacheEntry::new(); ASSET_CACHE_CAPACITY];
static mut ASSET_CACHE_DATA: [[u8; ASSET_CACHE_ENTRY_MAX]; ASSET_CACHE_CAPACITY] =
    [[0u8; ASSET_CACHE_ENTRY_MAX]; ASSET_CACHE_CAPACITY];
static mut ASSET_ACCESS_TICK: u64 = 0;

pub fn compute_url_hash(url: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in url {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn reset_asset_cache() {
    let _lock = AssetCacheGuard::acquire();
    for entry in crate::static_mut(&raw mut ASSET_CACHE).iter_mut() {
        entry.valid = false;
        entry.data_len = 0;
        entry.url_len = 0;
        entry.url_hash = 0;
        entry.last_used = 0;
    }
    ASSET_ACCESS_TICK = 0;
}

unsafe fn asset_cache_lookup_unlocked(url: &[u8]) -> Option<(*const u8, usize)> {
    if url.is_empty() || url.len() > 256 {
        return None;
    }
    let hash = compute_url_hash(url);
    for i in 0..ASSET_CACHE_CAPACITY {
        let entry = &mut ASSET_CACHE[i];
        if entry.valid
            && entry.url_hash == hash
            && entry.url_len == url.len()
            && &entry.url[..entry.url_len] == url
        {
            ASSET_ACCESS_TICK = ASSET_ACCESS_TICK.wrapping_add(1);
            entry.last_used = ASSET_ACCESS_TICK;
            return Some((ASSET_CACHE_DATA[i].as_ptr(), entry.data_len));
        }
    }
    None
}

unsafe fn asset_cache_copy_out(url: &[u8], out_buf: *mut u8, out_max: usize) -> Option<usize> {
    let _lock = AssetCacheGuard::acquire();
    let (ptr, len) = asset_cache_lookup_unlocked(url)?;
    let copy_len = len.min(out_max);
    if copy_len > 0 {
        core::ptr::copy_nonoverlapping(ptr, out_buf, copy_len);
    }
    Some(copy_len)
}

unsafe fn asset_cache_clone_owned(url: &[u8], max_bytes: usize) -> Option<alloc::vec::Vec<u8>> {
    let _lock = AssetCacheGuard::acquire();
    let (ptr, len) = asset_cache_lookup_unlocked(url)?;
    let copy_len = len.min(max_bytes);
    let mut owned = alloc::vec::Vec::new();
    try_reserve_net_vec(&mut owned, copy_len)?;
    owned.extend_from_slice(core::slice::from_raw_parts(ptr, copy_len));
    Some(owned)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn asset_cache_lookup(url: &[u8]) -> Option<(*const u8, usize)> {
    let _lock = AssetCacheGuard::acquire();
    asset_cache_lookup_unlocked(url)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn asset_cache_insert(url: &[u8], data: &[u8]) {
    if url.is_empty() || url.len() > 256 || data.is_empty() || data.len() > ASSET_CACHE_ENTRY_MAX {
        return;
    }
    let _lock = AssetCacheGuard::acquire();
    let hash = compute_url_hash(url);

    // 1. Check if already present
    for i in 0..ASSET_CACHE_CAPACITY {
        let entry = &mut ASSET_CACHE[i];
        if entry.valid
            && entry.url_hash == hash
            && entry.url_len == url.len()
            && &entry.url[..entry.url_len] == url
        {
            ASSET_CACHE_DATA[i][..data.len()].copy_from_slice(data);
            entry.data_len = data.len();
            ASSET_ACCESS_TICK = ASSET_ACCESS_TICK.wrapping_add(1);
            entry.last_used = ASSET_ACCESS_TICK;
            return;
        }
    }

    // 2. Look for free slot
    let mut target_idx = None;
    for (i, entry) in crate::static_ref(&raw const ASSET_CACHE).iter().enumerate() {
        if !entry.valid {
            target_idx = Some(i);
            break;
        }
    }

    // 3. Evict LRU
    let idx = target_idx.unwrap_or_else(|| {
        let mut min_tick = u64::MAX;
        let mut lru_idx = 0;
        for (i, entry) in crate::static_ref(&raw const ASSET_CACHE).iter().enumerate() {
            if entry.last_used < min_tick {
                min_tick = entry.last_used;
                lru_idx = i;
            }
        }
        lru_idx
    });

    let entry = &mut ASSET_CACHE[idx];
    ASSET_CACHE_DATA[idx][..data.len()].copy_from_slice(data);
    entry.data_len = data.len();
    entry.url[..url.len()].copy_from_slice(url);
    entry.url_len = url.len();
    entry.url_hash = hash;
    ASSET_ACCESS_TICK = ASSET_ACCESS_TICK.wrapping_add(1);
    entry.last_used = ASSET_ACCESS_TICK;
    entry.valid = true;
}

// ==========================================================================
// Base64 Encoding & MIME Guessing
// ==========================================================================

const BASE64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8], output: &mut [u8]) -> usize {
    let mut in_idx = 0;
    let mut out_idx = 0;
    let len = input.len();

    while in_idx + 2 < len {
        if out_idx + 4 > output.len() {
            return out_idx;
        }
        let b0 = input[in_idx] as usize;
        let b1 = input[in_idx + 1] as usize;
        let b2 = input[in_idx + 2] as usize;

        output[out_idx] = BASE64_TABLE[(b0 >> 2) & 0x3F];
        output[out_idx + 1] = BASE64_TABLE[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0F)];
        output[out_idx + 2] = BASE64_TABLE[((b1 & 0x0F) << 2) | ((b2 >> 6) & 0x03)];
        output[out_idx + 3] = BASE64_TABLE[b2 & 0x3F];

        in_idx += 3;
        out_idx += 4;
    }

    let rem = len - in_idx;
    if rem == 1 {
        if out_idx + 4 <= output.len() {
            let b0 = input[in_idx] as usize;
            output[out_idx] = BASE64_TABLE[(b0 >> 2) & 0x3F];
            output[out_idx + 1] = BASE64_TABLE[(b0 & 0x03) << 4];
            output[out_idx + 2] = b'=';
            output[out_idx + 3] = b'=';
            out_idx += 4;
        }
    } else if rem == 2 && out_idx + 4 <= output.len() {
        let b0 = input[in_idx] as usize;
        let b1 = input[in_idx + 1] as usize;
        output[out_idx] = BASE64_TABLE[(b0 >> 2) & 0x3F];
        output[out_idx + 1] = BASE64_TABLE[((b0 & 0x03) << 4) | ((b1 >> 4) & 0x0F)];
        output[out_idx + 2] = BASE64_TABLE[(b1 & 0x0F) << 2];
        output[out_idx + 3] = b'=';
        out_idx += 4;
    }

    out_idx
}

pub fn guess_mime_type(filename_or_url: &[u8], data: &[u8]) -> &'static [u8] {
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        return b"image/png";
    }
    if data.starts_with(b"\xff\xd8\xff") {
        return b"image/jpeg";
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        return b"image/gif";
    }
    if data.starts_with(b"<svg") || data.starts_with(b"<?xml") {
        return b"image/svg+xml";
    }
    if data.starts_with(b"RIFF") && data.len() >= 12 && &data[8..12] == b"WEBP" {
        return b"image/webp";
    }
    if data.starts_with(b"wOF2") {
        return b"font/woff2";
    }
    if data.starts_with(b"wOFF") {
        return b"font/woff";
    }
    if data.starts_with(b"\x00\x01\x00\x00") || data.starts_with(b"true") {
        return b"font/ttf";
    }
    if data.starts_with(b"OTTO") {
        return b"font/otf";
    }

    let len = filename_or_url.len();
    if len >= 4 {
        let ext4 = &filename_or_url[len - 4..];
        if ext4.eq_ignore_ascii_case(b".png") {
            return b"image/png";
        }
        if ext4.eq_ignore_ascii_case(b".jpg") {
            return b"image/jpeg";
        }
        if ext4.eq_ignore_ascii_case(b".gif") {
            return b"image/gif";
        }
        if ext4.eq_ignore_ascii_case(b".svg") {
            return b"image/svg+xml";
        }
        if ext4.eq_ignore_ascii_case(b".ico") {
            return b"image/x-icon";
        }
        if ext4.eq_ignore_ascii_case(b".ttf") {
            return b"font/ttf";
        }
        if ext4.eq_ignore_ascii_case(b".otf") {
            return b"font/otf";
        }
    }
    if len >= 5 {
        let ext5 = &filename_or_url[len - 5..];
        if ext5.eq_ignore_ascii_case(b".jpeg") {
            return b"image/jpeg";
        }
        if ext5.eq_ignore_ascii_case(b".webp") {
            return b"image/webp";
        }
        if ext5.eq_ignore_ascii_case(b".woff") {
            return b"font/woff";
        }
    }
    if len >= 6 {
        let ext6 = &filename_or_url[len - 6..];
        if ext6.eq_ignore_ascii_case(b".woff2") {
            return b"font/woff2";
        }
    }
    b"image/png"
}

// ==========================================================================
// ExFAT Asset Loading & Unified Subresource Fetch
// ==========================================================================

extern "C" {
    fn vfs_mount_exfat() -> i64;
    fn exfat_find_file(name_ptr: *const u8) -> i64;
    fn exfat_get_found_size() -> i64;
    fn exfat_read_file(name_ptr: *const u8, buf_addr: usize, max_len: usize) -> usize;
}

static mut EXFAT_MOUNTED_NET: bool = false;

#[inline]
pub(crate) fn is_explicit_local_asset_scheme(url: &[u8]) -> bool {
    starts_with_ignore_ascii_case(url, b"exfat://")
        || starts_with_ignore_ascii_case(url, b"file://")
        || starts_with_ignore_ascii_case(url, b"about:")
}

/// Returns `true` iff `base_url` is a local asset scheme (`exfat://`, `file://`, `about:`) or
/// an explicit local host (`127.0.0.1`, `localhost`, `10.0.2.2`, `10.0.2.15`) permitted to load
/// local subresources. Remote `http(s)://` origins return `false` to block SSRF.
#[inline]
pub(crate) fn origin_allows_local_subresources(base_url: &[u8]) -> bool {
    if is_explicit_local_asset_scheme(base_url) {
        return true;
    }
    parse_http_or_https_url(base_url).is_some_and(|p| is_local_kernel_api_host(p.host))
}

fn strip_explicit_local_scheme(url: &[u8]) -> Option<&[u8]> {
    let raw = if starts_with_ignore_ascii_case(url, b"exfat://") {
        &url[8..]
    } else if starts_with_ignore_ascii_case(url, b"file://") {
        &url[7..]
    } else if starts_with_ignore_ascii_case(url, b"about:") {
        &url[6..]
    } else {
        return None;
    };
    let end = match raw.iter().position(|&b| matches!(b, b'?' | b'#')) {
        Some(pos) => pos,
        None => raw.len(),
    };
    let path = &raw[..end];
    if path.is_empty()
        || path
            .iter()
            .any(|&b| b == 0 || b == b'\\' || b <= 0x1f || b == 0x7f)
        || path.split(|&b| b == b'/').any(|seg| seg == b"..")
    {
        return None;
    }
    Some(path)
}

unsafe fn query_exfat_cstr_name(cstr_buf: &[u8; 128], out_buf: *mut u8, max_len: usize) -> usize {
    if exfat_find_file(cstr_buf.as_ptr()) != 0 {
        return 0;
    }
    let raw_size = exfat_get_found_size();
    if raw_size <= 0 {
        return 0;
    }
    let fsize = raw_size as usize;
    if fsize > max_len {
        return 0;
    }
    exfat_read_file(cstr_buf.as_ptr(), out_buf as usize, fsize).min(fsize)
}

/// Reads an ExFAT asset strictly when `filename_or_url` uses an explicit local scheme
/// (`exfat://`, `file://`, or `about:`). Never reads local ExFAT files for `http(s)://` or
/// scheme-less URLs.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
pub unsafe fn try_read_exfat_asset(
    filename_or_url: &[u8],
    out_buf: *mut u8,
    max_len: usize,
) -> usize {
    if filename_or_url.is_empty() || out_buf.is_null() || max_len == 0 {
        return 0;
    }
    let Some(mut path) = strip_explicit_local_scheme(filename_or_url) else {
        return 0;
    };
    if !EXFAT_MOUNTED_NET {
        if vfs_mount_exfat() < 0 {
            crate::serial_log(b"[NET-CACHE] ExFAT mount failed\r\n");
        }
        EXFAT_MOUNTED_NET = true;
    }

    if path.starts_with(b"/disk/") {
        path = &path[6..];
    } else if path.starts_with(b"/") {
        path = &path[1..];
    }
    if path.is_empty() {
        return 0;
    }

    let base_start = match path.iter().rposition(|&b| b == b'/') {
        Some(i) => i + 1,
        None => 0,
    };
    let base_slice = &path[base_start..];
    if !base_slice.is_empty() && base_slice.len() < 128 {
        let mut name_buf = [0u8; 128];
        name_buf[..base_slice.len()].copy_from_slice(base_slice);
        let got = query_exfat_cstr_name(&name_buf, out_buf, max_len);
        if got > 0 {
            return got;
        }
    }

    if base_start > 0 && path.len() < 128 {
        let mut path_buf = [0u8; 128];
        path_buf[..path.len()].copy_from_slice(path);
        return query_exfat_cstr_name(&path_buf, out_buf, max_len);
    }
    0
}

#[inline]
fn is_subresource_url_allowed(url: &[u8], disallow_local_dest: bool) -> bool {
    if url.is_empty() {
        return false;
    }
    if let Some(parsed) = parse_http_or_https_url(url) {
        if is_kernel_api_endpoint_path(parsed.path) {
            return false;
        }
        if disallow_local_dest && is_any_local_redirect_host(parsed.host) {
            crate::serial_log(
                b"[NET-CACHE] Blocked cross-origin SSRF subresource to local host\r\n",
            );
            return false;
        }
        true
    } else {
        !is_kernel_api_endpoint_path(url)
            && !(disallow_local_dest && is_explicit_local_asset_scheme(url))
    }
}

/// Internal policy-aware subresource cache fetch.
/// When `disallow_local_dest` is `true` (remote page inlining), loopback, RFC 1918, `10.0.2.2`,
/// link-local, `file://`, `/disk/`, and `/api/kernel/*` URLs are rejected even if cached.
pub(super) unsafe fn fetch_or_cache_subresource_with_policy(
    url: &[u8],
    disallow_local_dest: bool,
    out_buf: *mut u8,
    out_max: usize,
) -> usize {
    if out_buf.is_null() || out_max == 0 || !is_subresource_url_allowed(url, disallow_local_dest) {
        return 0;
    }

    if let Some(copy_len) = asset_cache_copy_out(url, out_buf, out_max) {
        crate::serial_write(b"[NET-CACHE] Hit for: ");
        crate::serial_write(url);
        crate::serial_write(b"\r\n");
        return copy_len;
    }

    if is_explicit_local_asset_scheme(url) {
        if disallow_local_dest {
            return 0;
        }
        let exfat_read = try_read_exfat_asset(url, out_buf, out_max);
        if exfat_read > 0 {
            crate::serial_write(b"[NET-CACHE] Loaded from ExFAT: ");
            crate::serial_write(url);
            crate::serial_write(b"\r\n");
            let data_slice = core::slice::from_raw_parts(out_buf, exfat_read);
            asset_cache_insert(url, data_slice);
            return exfat_read;
        }
        return 0;
    }

    if starts_with_ignore_ascii_case(url, b"http://")
        || starts_with_ignore_ascii_case(url, b"https://")
    {
        crate::serial_write(b"[NET-CACHE] Miss, fetching over network: ");
        crate::serial_write(url);
        crate::serial_write(b"\r\n");

        let fetched_len =
            hr_http_fetch_single_with_policy(url, disallow_local_dest, out_buf, out_max);
        if fetched_len > 0 {
            let data_slice = core::slice::from_raw_parts(out_buf, fetched_len);
            asset_cache_insert(url, data_slice);
            return fetched_len;
        }
    }

    0
}

/// Fetches or retrieves a subresource into an exclusively owned `Vec<u8>` whose bytes are copied
/// out while holding `ASSET_CACHE_LOCK` / `NET_FETCH_LOCK` (never racing after `unlock_net_fetch`).
pub(super) unsafe fn fetch_or_cache_subresource_owned(
    url: &[u8],
    disallow_local_dest: bool,
    max_bytes: usize,
) -> Option<alloc::vec::Vec<u8>> {
    if max_bytes == 0 || !is_subresource_url_allowed(url, disallow_local_dest) {
        return None;
    }
    if let Some(cached) = asset_cache_clone_owned(url, max_bytes) {
        return Some(cached);
    }
    if is_explicit_local_asset_scheme(url) {
        if disallow_local_dest {
            return None;
        }
        let mut local_buf = alloc::vec::Vec::new();
        let cap = max_bytes.min(ASSET_CACHE_ENTRY_MAX);
        try_reserve_net_vec(&mut local_buf, cap)?;
        local_buf.resize(cap, 0);
        let n = try_read_exfat_asset(url, local_buf.as_mut_ptr(), cap);
        if n == 0 {
            return None;
        }
        local_buf.truncate(n);
        asset_cache_insert(url, &local_buf);
        return Some(local_buf);
    }
    if starts_with_ignore_ascii_case(url, b"http://")
        || starts_with_ignore_ascii_case(url, b"https://")
    {
        let owned = hr_http_fetch_subresource_owned(url, disallow_local_dest, max_bytes)?;
        asset_cache_insert(url, &owned);
        return Some(owned);
    }
    None
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
pub unsafe fn fetch_or_cache_subresource(url: &[u8], out_buf: *mut u8, out_max: usize) -> usize {
    fetch_or_cache_subresource_with_policy(url, false, out_buf, out_max)
}

/// Finds `needle` (case-insensitively) in `haystack`.
pub fn find_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let limit = haystack.len() - needle.len();
    for i in 0..=limit {
        let mut matches = true;
        for j in 0..needle.len() {
            let h = haystack[i + j].to_ascii_lowercase();
            let n = needle[j].to_ascii_lowercase();
            if h != n {
                matches = false;
                break;
            }
        }
        if matches {
            return Some(i);
        }
    }
    None
}

/// Extracts the span of an attribute: (attr_start, attr_end, val_start, val_end)
pub fn extract_attribute_span(
    tag: &[u8],
    attr_name: &[u8],
) -> Option<(usize, usize, usize, usize)> {
    let mut i = 0;
    while i < tag.len() {
        let remaining = &tag[i..];
        let pos = {
            let p = find_case_insensitive(remaining, attr_name)?;
            i + p
        };

        // Ensure preceding char is whitespace or '<'
        let prev_ok = if pos == 0 {
            true
        } else {
            let p = tag[pos - 1];
            p == b' ' || p == b'\t' || p == b'\n' || p == b'\r' || p == b'<'
        };

        let end_of_name = pos + attr_name.len();
        if prev_ok && end_of_name <= tag.len() {
            let mut cur = end_of_name;
            while cur < tag.len()
                && (tag[cur] == b' ' || tag[cur] == b'\t' || tag[cur] == b'\n' || tag[cur] == b'\r')
            {
                cur += 1;
            }
            if cur < tag.len() && tag[cur] == b'=' {
                cur += 1; // skip '='
                while cur < tag.len()
                    && (tag[cur] == b' '
                        || tag[cur] == b'\t'
                        || tag[cur] == b'\n'
                        || tag[cur] == b'\r')
                {
                    cur += 1;
                }
                if cur < tag.len() {
                    let quote = tag[cur];
                    if quote == b'"' || quote == b'\'' {
                        let val_start = cur + 1;
                        let mut val_end = val_start;
                        while val_end < tag.len() && tag[val_end] != quote {
                            val_end += 1;
                        }
                        let attr_end = if val_end < tag.len() {
                            val_end + 1
                        } else {
                            val_end
                        };
                        return Some((pos, attr_end, val_start, val_end));
                    } else {
                        // Unquoted attribute value (ends at whitespace, '>', or '/>')
                        let val_start = cur;
                        let mut val_end = val_start;
                        while val_end < tag.len()
                            && tag[val_end] != b' '
                            && tag[val_end] != b'\t'
                            && tag[val_end] != b'\n'
                            && tag[val_end] != b'\r'
                            && tag[val_end] != b'>'
                        {
                            if tag[val_end] == b'/'
                                && val_end + 1 < tag.len()
                                && tag[val_end + 1] == b'>'
                            {
                                break;
                            }
                            val_end += 1;
                        }
                        return Some((pos, val_end, val_start, val_end));
                    }
                }
            }
        }
        i = pos + 1;
    }
    None
}

/// Extracts an attribute value from an HTML tag byte slice.
/// Supports `attr="value"`, `attr='value'`, and unquoted `attr=value`.
pub fn extract_attribute<'a>(tag: &'a [u8], attr_name: &[u8]) -> Option<&'a [u8]> {
    let (_, _, val_start, val_end) = extract_attribute_span(tag, attr_name)?;
    Some(&tag[val_start..val_end])
}

/// Decodes common HTML entities in URL and text slices (`&amp;` -> `&`, `&quot;` -> `"`, etc.).
pub fn decode_html_entities(input: &[u8], output: &mut [u8]) -> usize {
    let mut in_pos = 0;
    let mut out_pos = 0;
    while in_pos < input.len() && out_pos < output.len() {
        if input[in_pos] == b'&' {
            let rem = &input[in_pos..];
            if rem.starts_with(b"&amp;") {
                output[out_pos] = b'&';
                out_pos += 1;
                in_pos += 5;
            } else if rem.starts_with(b"&quot;") {
                output[out_pos] = b'"';
                out_pos += 1;
                in_pos += 6;
            } else if rem.starts_with(b"&apos;") {
                output[out_pos] = b'\'';
                out_pos += 1;
                in_pos += 6;
            } else if rem.starts_with(b"&lt;") {
                output[out_pos] = b'<';
                out_pos += 1;
                in_pos += 4;
            } else if rem.starts_with(b"&gt;") {
                output[out_pos] = b'>';
                out_pos += 1;
                in_pos += 4;
            } else if rem.starts_with(b"&#38;") {
                output[out_pos] = b'&';
                out_pos += 1;
                in_pos += 5;
            } else if rem.starts_with(b"&#x26;") {
                output[out_pos] = b'&';
                out_pos += 1;
                in_pos += 6;
            } else {
                output[out_pos] = input[in_pos];
                out_pos += 1;
                in_pos += 1;
            }
        } else {
            output[out_pos] = input[in_pos];
            out_pos += 1;
            in_pos += 1;
        }
    }
    out_pos
}

#[inline]
pub(crate) fn starts_with_ignore_ascii_case(s: &[u8], prefix: &[u8]) -> bool {
    s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Resolves a relative or path-relative URL against `base_url`, preventing `http(s)://`
/// pages from resolving into `file://`, `exfat://`, `about:`, or `javascript:` schemes.
pub fn resolve_relative_url(base_url: &[u8], rel_href: &[u8], out_url: &mut [u8]) -> usize {
    if rel_href.is_empty() || out_url.is_empty() {
        return 0;
    }
    if starts_with_ignore_ascii_case(rel_href, b"javascript:")
        || starts_with_ignore_ascii_case(rel_href, b"vbscript:")
        || starts_with_ignore_ascii_case(rel_href, b"data:")
    {
        return 0;
    }
    if starts_with_ignore_ascii_case(rel_href, b"http://")
        || starts_with_ignore_ascii_case(rel_href, b"https://")
    {
        let copy_len = rel_href.len().min(out_url.len());
        out_url[..copy_len].copy_from_slice(&rel_href[..copy_len]);
        return copy_len;
    }
    let base_is_local = is_explicit_local_asset_scheme(base_url);
    if is_explicit_local_asset_scheme(rel_href) {
        if !base_is_local {
            return 0;
        }
        let copy_len = rel_href.len().min(out_url.len());
        out_url[..copy_len].copy_from_slice(&rel_href[..copy_len]);
        return copy_len;
    }

    let is_https = starts_with_ignore_ascii_case(base_url, b"https://");
    let scheme_prefix: &[u8] = if is_https { b"https:" } else { b"http:" };
    if rel_href.starts_with(b"//") {
        if base_is_local {
            return 0;
        }
        let p_len = scheme_prefix.len().min(out_url.len());
        out_url[..p_len].copy_from_slice(&scheme_prefix[..p_len]);
        let r_len = rel_href.len().min(out_url.len().saturating_sub(p_len));
        out_url[p_len..p_len + r_len].copy_from_slice(&rel_href[..r_len]);
        return p_len + r_len;
    }

    let host_start = if starts_with_ignore_ascii_case(base_url, b"exfat://") || is_https {
        8
    } else if starts_with_ignore_ascii_case(base_url, b"file://")
        || starts_with_ignore_ascii_case(base_url, b"http://")
    {
        7
    } else if starts_with_ignore_ascii_case(base_url, b"about:") {
        6
    } else {
        0
    };
    let mut host_end = host_start;
    while host_end < base_url.len() && !matches!(base_url[host_end], b'/' | b'?' | b'#') {
        host_end += 1;
    }

    if rel_href.starts_with(b"/") {
        let origin = &base_url[..host_end];
        let o_len = origin.len().min(out_url.len());
        out_url[..o_len].copy_from_slice(&origin[..o_len]);
        let r_len = rel_href.len().min(out_url.len().saturating_sub(o_len));
        out_url[o_len..o_len + r_len].copy_from_slice(&rel_href[..r_len]);
        return o_len + r_len;
    }

    let mut last_slash = host_end;
    let mut i = host_end;
    while i < base_url.len() && base_url[i] != b'?' && base_url[i] != b'#' {
        if base_url[i] == b'/' {
            last_slash = i + 1;
        }
        i += 1;
    }
    let dir_end = last_slash.max(host_end);
    let mut pos = dir_end.min(out_url.len());
    out_url[..pos].copy_from_slice(&base_url[..pos]);
    if pos == host_end && pos < out_url.len() {
        out_url[pos] = b'/';
        pos += 1;
    }
    let r_len = rel_href.len().min(out_url.len().saturating_sub(pos));
    out_url[pos..pos + r_len].copy_from_slice(&rel_href[..r_len]);
    pos + r_len
}

fn push_css_vec(out: &mut alloc::vec::Vec<u8>, src: &[u8]) -> bool {
    let Some(next_len) = out.len().checked_add(src.len()) else {
        return false;
    };
    if next_len > CSS_INLINE_BUF_SIZE {
        return false;
    }
    if let Err(_oom) = out.try_reserve(src.len()) {
        return false;
    }
    out.extend_from_slice(src);
    true
}

fn push_css_safe_url_vec(out: &mut alloc::vec::Vec<u8>, url: &[u8]) -> bool {
    for &b in url {
        let piece: &[u8] = match b {
            b'"' => b"%22",
            b'\\' => b"%5C",
            b'<' => b"%3C",
            b'>' => b"%3E",
            b'\r' | b'\n' | b'\0' => continue,
            _ => core::slice::from_ref(&b),
        };
        if !push_css_vec(out, piece) {
            return false;
        }
    }
    true
}

unsafe fn try_rewrite_single_css_url_vec(
    base_url: &[u8],
    disallow_local_dest: bool,
    rem: &[u8],
    out: &mut alloc::vec::Vec<u8>,
) -> Option<usize> {
    if rem.len() < 5 || !rem[..4].eq_ignore_ascii_case(b"url(") {
        return None;
    }
    let close_idx = rem[4..].iter().position(|&b| b == b')').map(|p| 4 + p)?;
    let inside = &rem[4..close_idx];
    let mut start = 0usize;
    while start < inside.len()
        && matches!(inside[start], b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'')
    {
        start += 1;
    }
    let mut end = inside.len();
    while end > start && matches!(inside[end - 1], b' ' | b'\t' | b'\r' | b'\n' | b'"' | b'\'') {
        end -= 1;
    }
    let raw_url = &inside[start..end];
    if raw_url.is_empty()
        || starts_with_ignore_ascii_case(raw_url, b"data:")
        || raw_url.starts_with(b"#")
    {
        return None;
    }
    let (decoded_url, full_url) = resolve_html_subresource_url(base_url, raw_url)?;
    let target_url = full_url.as_slice();
    let saved_len = out.len();
    if let Some(img_bytes) =
        fetch_or_cache_subresource_owned(target_url, disallow_local_dest, IMG_FETCH_BUF_SIZE)
    {
        let b64_cap = img_bytes
            .len()
            .div_ceil(3)
            .saturating_mul(4)
            .min(IMG_B64_BUF_SIZE);
        let mut b64_buf = alloc::vec::Vec::new();
        if try_reserve_net_vec(&mut b64_buf, b64_cap).is_some() {
            b64_buf.extend(core::iter::repeat_n(0u8, b64_cap));
            let mime = guess_mime_type(&decoded_url, &img_bytes);
            let b64_len = base64_encode(&img_bytes, &mut b64_buf);
            if push_css_vec(out, b"url(\"data:")
                && push_css_vec(out, mime)
                && push_css_vec(out, b";base64,")
                && push_css_vec(out, &b64_buf[..b64_len])
                && push_css_vec(out, b"\")")
            {
                return Some(close_idx + 1);
            }
            out.truncate(saved_len);
            return None;
        }
    }
    if push_css_vec(out, b"url(\"")
        && push_css_safe_url_vec(out, target_url)
        && push_css_vec(out, b"\")")
    {
        Some(close_idx + 1)
    } else {
        out.truncate(saved_len);
        None
    }
}

pub(super) unsafe fn inline_css_urls_with_policy_owned(
    base_url: &[u8],
    disallow_local_dest: bool,
    css_in: &[u8],
) -> Option<alloc::vec::Vec<u8>> {
    let mut out = alloc::vec::Vec::new();
    let init_cap = css_in.len().clamp(256, CSS_INLINE_BUF_SIZE);
    try_reserve_net_vec(&mut out, init_cap)?;
    let mut in_pos = 0usize;
    while in_pos < css_in.len() && out.len() < CSS_INLINE_BUF_SIZE {
        if let Some(consumed) = try_rewrite_single_css_url_vec(
            base_url,
            disallow_local_dest,
            &css_in[in_pos..],
            &mut out,
        ) {
            in_pos += consumed;
            continue;
        }
        if let Err(_oom) = out.try_reserve(1) {
            return None;
        }
        out.push(css_in[in_pos]);
        in_pos += 1;
    }
    Some(out)
}

pub(super) unsafe fn inline_css_urls_with_policy(
    base_url: &[u8],
    disallow_local_dest: bool,
    css_in: &[u8],
    out: &mut [u8],
) -> usize {
    let Some(owned) = inline_css_urls_with_policy_owned(base_url, disallow_local_dest, css_in)
    else {
        let copy_len = css_in.len().min(out.len());
        out[..copy_len].copy_from_slice(&css_in[..copy_len]);
        return copy_len;
    };
    let copy_len = owned.len().min(out.len());
    out[..copy_len].copy_from_slice(&owned[..copy_len]);
    copy_len
}

/// Scans CSS content for `url(...)` declarations, resolves relative URLs against `base_url`,
/// fetches assets strictly via scheme-isolated `fetch_or_cache_subresource_with_policy`, and converts
/// fetched assets to base64 data URIs.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn inline_css_urls(base_url: &[u8], css_in: &[u8], out: &mut [u8]) -> usize {
    let disallow_local_dest = !origin_allows_local_subresources(base_url);
    inline_css_urls_with_policy(base_url, disallow_local_dest, css_in, out)
}

/// Returns body byte count written to `out_buf`, or `0` on failure.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_http_fetch(
    url_ptr: *const u8,
    url_len: usize,
    out_buf: *mut u8,
    out_buf_max: usize,
) -> usize {
    hr_http_fetch_libc(url_ptr, url_len, out_buf, out_buf_max)
}

/// Kernel-callable HTTP/HTTPS fetch over real TCP and TLS 1.3 with subresource CSS inlining.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_http_fetch_libc(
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
    let initial_was_local = match parse_http_or_https_url(url_slice) {
        Some(p) => is_explicit_local_harness_host(p.host),
        None => return 0,
    };
    let (mut current_url, mut current_len) = ([0u8; 512], 0usize);
    let fetch_ptr = core::ptr::addr_of_mut!(HTTP_FETCH_BUF) as *mut u8;
    let mut meta = HttpResponseMeta::new();
    lock_net_fetch();
    for redirect_hop in 0..=MAX_REDIRECT_HOPS {
        meta.reset_hop();
        let active_url = if redirect_hop == 0 {
            url_slice
        } else {
            &current_url[..current_len]
        };
        let spec = HttpExchangeSpec {
            method: b"GET",
            url_slice: active_url,
            extra_headers: &[],
            body: &[],
            preserve_response_headers: false,
            disallow_local_dest: redirect_hop > 0 && !initial_was_local,
        };
        let fetched_len =
            execute_http_exchange_unlocked(&spec, fetch_ptr, HTTP_FETCH_BUF_SIZE, &mut meta);
        if fetched_len == 0 {
            unlock_net_fetch();
            return 0;
        }
        if matches!(meta.status_code, 301 | 302 | 303 | 307 | 308) && meta.redirect_len > 0 {
            let was_https = starts_with_ignore_ascii_case(active_url, b"https://");
            let mut resolved_url = [0u8; 512];
            let Some(rlen) = validate_redirect_hop(
                initial_was_local,
                was_https,
                active_url,
                meta.redirect_slice(),
                &mut resolved_url,
            ) else {
                unlock_net_fetch();
                return 0;
            };
            current_len = rlen;
            current_url[..current_len].copy_from_slice(&resolved_url[..current_len]);
            continue;
        }
        meta.set_final_url(active_url);
        sync_legacy_response_meta(&meta);
        if !should_inline_top_level_html(active_url, &HTTP_FETCH_BUF[..fetched_len]) {
            let copy_len = fetched_len.min(out_buf_max);
            core::ptr::copy_nonoverlapping(fetch_ptr, out_buf, copy_len);
            unlock_net_fetch();
            return copy_len;
        }
        let snap_ptr = crate::memory::bump_alloc(fetched_len, 16);
        if snap_ptr.is_null() {
            let copy_len = fetched_len.min(out_buf_max);
            core::ptr::copy_nonoverlapping(fetch_ptr, out_buf, copy_len);
            if copy_len < out_buf_max {
                *out_buf.add(copy_len) = 0;
            }
            unlock_net_fetch();
            return copy_len;
        }
        core::ptr::copy_nonoverlapping(fetch_ptr, snap_ptr, fetched_len);
        unlock_net_fetch();
        let written = inline_html_subresources(
            active_url,
            core::slice::from_raw_parts(snap_ptr, fetched_len),
            out_buf,
            out_buf_max,
        );
        crate::memory::freelist_free(snap_ptr);
        return written;
    }
    unlock_net_fetch();
    0
}
