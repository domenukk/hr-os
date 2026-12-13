//! Lightweight bare-metal spinlocks and stack-owned per-request HTTP response metadata
//! eliminating shared `static mut` data races across concurrent HTTP/HTTPS/VNET threads.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::{
    try_reserve_net_vec, RESPONSE_FINAL_URL, RESPONSE_FINAL_URL_LEN, RESPONSE_IS_CHUNKED,
    RESPONSE_REDIRECT_LEN, RESPONSE_REDIRECT_URL, RESPONSE_STATUS_CODE,
};

/// Serializes ONLY callers that share the static `HTTP_FETCH_BUF` staging slice (`net_http_assets`).
pub(crate) static NET_FETCH_LOCK: AtomicBool = AtomicBool::new(false);
/// Lock-free counter of concurrent in-flight HTTP/HTTPS exchanges across threads/sockets.
pub(crate) static ACTIVE_NET_FETCH_COUNT: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub(crate) unsafe fn lock_net_fetch() {
    while NET_FETCH_LOCK.load(Ordering::Relaxed) || NET_FETCH_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
        crate::pthread::schedule();
    }
}

#[inline]
pub(crate) unsafe fn unlock_net_fetch() {
    NET_FETCH_LOCK.store(false, Ordering::Release);
}

pub(crate) struct ActiveFetchGuard;
impl ActiveFetchGuard {
    #[inline]
    pub(crate) fn enter() -> Self {
        ACTIVE_NET_FETCH_COUNT.fetch_add(1, Ordering::AcqRel);
        Self
    }
}
impl Drop for ActiveFetchGuard {
    #[inline]
    fn drop(&mut self) {
        ACTIVE_NET_FETCH_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) const HTTP_REDIRECT_URL_CAP: usize = 2048;
pub(crate) const HTTP_FINAL_URL_CAP: usize = 4096;

/// RAII spinlock guard over a static `AtomicBool`.
pub(crate) struct SpinLockGuard {
    lock: &'static AtomicBool,
}

impl SpinLockGuard {
    #[inline]
    pub(crate) fn acquire(lock: &'static AtomicBool) -> Self {
        while lock.load(Ordering::Relaxed) || lock.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Self { lock }
    }
}

impl Drop for SpinLockGuard {
    #[inline]
    fn drop(&mut self) {
        self.lock.store(false, Ordering::Release);
    }
}

/// Strict acyclic lock order:
/// - `DNS_WIRE_LOCK -> NET_SCRATCH_RX_LOCK -> E1000_RX_LOCK -> E1000_TX_LOCK`
/// - `SOCKET_ALLOC_LOCK -> E1000_RX_LOCK`
/// - Pure leaves: `DNS_MAILBOX_LOCK`, `VNET_SOCKETS_LOCK`, `RESPONSE_META_LOCK`, `DHCP_LEASE_LOCK`.
static SOCKET_ALLOC_LOCK: AtomicBool = AtomicBool::new(false);
static DNS_MAILBOX_LOCK: AtomicBool = AtomicBool::new(false);
static VNET_SOCKETS_LOCK: AtomicBool = AtomicBool::new(false);
static RESPONSE_META_LOCK: AtomicBool = AtomicBool::new(false);
#[cfg(not(all(not(test), target_arch = "aarch64", feature = "servo_user")))]
static DNS_WIRE_LOCK: AtomicBool = AtomicBool::new(false);
static NET_SCRATCH_RX_LOCK: AtomicBool = AtomicBool::new(false);
static E1000_TX_LOCK: AtomicBool = AtomicBool::new(false);
static DHCP_LEASE_LOCK: AtomicBool = AtomicBool::new(false);

#[inline]
pub(crate) fn lock_dhcp_lease() -> SpinLockGuard {
    SpinLockGuard::acquire(&DHCP_LEASE_LOCK)
}

#[cfg(not(all(not(test), target_arch = "aarch64", feature = "servo_user")))]
#[inline]
pub(crate) fn lock_dns_wire() -> SpinLockGuard {
    while DNS_WIRE_LOCK.load(Ordering::Relaxed) || DNS_WIRE_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
        unsafe {
            crate::pthread::schedule();
        }
    }
    SpinLockGuard {
        lock: &DNS_WIRE_LOCK,
    }
}

#[inline]
pub(crate) fn lock_net_scratch_rx() -> SpinLockGuard {
    SpinLockGuard::acquire(&NET_SCRATCH_RX_LOCK)
}

#[inline]
pub(crate) fn lock_e1000_tx() -> SpinLockGuard {
    SpinLockGuard::acquire(&E1000_TX_LOCK)
}

#[inline]
pub(crate) fn lock_socket_alloc() -> SpinLockGuard {
    SpinLockGuard::acquire(&SOCKET_ALLOC_LOCK)
}

#[inline]
pub(crate) fn lock_dns_mailbox() -> SpinLockGuard {
    SpinLockGuard::acquire(&DNS_MAILBOX_LOCK)
}

#[inline]
pub(crate) fn lock_vnet_sockets() -> SpinLockGuard {
    SpinLockGuard::acquire(&VNET_SOCKETS_LOCK)
}

#[inline]
pub(crate) fn lock_response_meta() -> SpinLockGuard {
    SpinLockGuard::acquire(&RESPONSE_META_LOCK)
}

pub(crate) const HTTP_COOKIE_PARTITION_CAP: usize = 512;
pub(crate) const HTTP_INITIATOR_SITE_CAP: usize = 256;
pub const HROS_HTTP_FLAG_FOLLOW_REDIRECTS: u32 = 1 << 0;
pub const HROS_HTTP_FLAG_OMIT_CREDENTIALS: u32 = 1 << 1;
pub const HROS_HTTP_FLAG_TOP_LEVEL_SAFE_NAV: u32 = 1 << 2;

/// Per-request stack-owned HTTP response status, framing, redirect target, post-redirect URL,
/// credentials policy, initiator site, and caller-supplied cookie jar partition key (`""` = CLI).
pub struct HttpResponseMeta {
    pub(crate) status_code: u16,
    pub(crate) is_chunked: bool,
    pub(crate) redirect_url: [u8; HTTP_REDIRECT_URL_CAP],
    pub(crate) redirect_len: usize,
    pub(crate) final_url: Vec<u8>,
    pub(crate) cookie_partition: Vec<u8>,
    pub(crate) include_credentials: bool,
    pub(crate) cookie_initiator_site: Vec<u8>,
    pub(crate) top_level_safe_nav_override: Option<bool>,
}

impl HttpResponseMeta {
    pub(crate) const fn new() -> Self {
        Self {
            status_code: 200,
            is_chunked: false,
            redirect_url: [0u8; HTTP_REDIRECT_URL_CAP],
            redirect_len: 0,
            final_url: Vec::new(),
            cookie_partition: Vec::new(),
            include_credentials: true,
            cookie_initiator_site: Vec::new(),
            top_level_safe_nav_override: None,
        }
    }

    pub(crate) fn set_cookie_partition(&mut self, partition: &[u8]) -> bool {
        self.cookie_partition.clear();
        if partition.is_empty() {
            return true;
        }
        if partition.len() > HTTP_COOKIE_PARTITION_CAP
            || try_reserve_net_vec(&mut self.cookie_partition, partition.len()).is_none()
        {
            return false;
        }
        self.cookie_partition.extend_from_slice(partition);
        true
    }

    pub(crate) fn set_cookie_initiator_site(&mut self, site: &[u8]) -> bool {
        self.cookie_initiator_site.clear();
        if site.is_empty() {
            return true;
        }
        if site.len() > HTTP_INITIATOR_SITE_CAP
            || try_reserve_net_vec(&mut self.cookie_initiator_site, site.len()).is_none()
        {
            return false;
        }
        self.cookie_initiator_site.extend_from_slice(site);
        true
    }

    #[inline]
    pub(crate) fn cookie_partition_slice(&self) -> &[u8] {
        &self.cookie_partition
    }

    #[inline]
    pub(crate) fn cookie_initiator_opt(&self) -> Option<&[u8]> {
        (!self.cookie_initiator_site.is_empty()).then_some(self.cookie_initiator_site.as_slice())
    }

    #[inline]
    pub(crate) fn reset_hop(&mut self) {
        self.status_code = 200;
        self.is_chunked = false;
        self.redirect_len = 0;
    }

    #[inline]
    pub(crate) fn set_redirect(&mut self, loc: &[u8]) {
        let copy_len = loc.len().min(HTTP_REDIRECT_URL_CAP);
        self.redirect_url[..copy_len].copy_from_slice(&loc[..copy_len]);
        self.redirect_len = copy_len;
    }

    #[inline]
    pub(crate) fn redirect_slice(&self) -> &[u8] {
        &self.redirect_url[..self.redirect_len.min(HTTP_REDIRECT_URL_CAP)]
    }

    pub(crate) fn set_final_url(&mut self, url: &[u8]) {
        self.final_url.clear();
        let copy_len = url.len().min(HTTP_FINAL_URL_CAP);
        if copy_len > 0 && try_reserve_net_vec(&mut self.final_url, copy_len).is_some() {
            self.final_url.extend_from_slice(&url[..copy_len]);
        }
    }

    #[inline]
    pub(crate) fn final_url_slice(&self) -> &[u8] {
        &self.final_url
    }
}

/// Synchronizes `meta` into legacy C-ABI `RESPONSE_*` globals under `RESPONSE_META_LOCK`.
pub(crate) unsafe fn sync_legacy_response_meta(meta: &HttpResponseMeta) {
    let _guard = lock_response_meta();
    RESPONSE_STATUS_CODE = meta.status_code;
    RESPONSE_IS_CHUNKED = meta.is_chunked;
    let rcap = crate::static_ref(&raw const RESPONSE_REDIRECT_URL).len();
    let rlen = meta.redirect_len.min(rcap);
    RESPONSE_REDIRECT_URL[..rlen].copy_from_slice(&meta.redirect_url[..rlen]);
    RESPONSE_REDIRECT_LEN = rlen;
    if !meta.final_url.is_empty() {
        let fcap = crate::static_ref(&raw const RESPONSE_FINAL_URL).len();
        let flen = meta.final_url.len().min(fcap);
        RESPONSE_FINAL_URL[..flen].copy_from_slice(&meta.final_url[..flen]);
        RESPONSE_FINAL_URL_LEN = flen;
    }
}

/// Copies the last `NetFetchErrorKind` user-facing message into `out_buf` and returns bytes written.
///
/// # Safety
/// If `out_max > 0`, `out_buf` must reference `out_max` writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_net_copy_last_error(out_buf: *mut u8, out_max: usize) -> usize {
    let kind = super::last_net_fetch_err();
    if kind == super::NetFetchErrorKind::None
        || out_buf.is_null()
        || out_max == 0
        || !crate::process::access_ok_write(out_buf as u64, out_max as u64)
    {
        return 0;
    }
    let msg = kind.as_user_message();
    let copy_len = msg.len().min(out_max);
    core::ptr::copy_nonoverlapping(msg.as_ptr(), out_buf, copy_len);
    copy_len
}

/// Partitioned HTTP/HTTPS request entrypoint for per-webpage / per-WebView cookie isolation.
/// `flags`: `HROS_HTTP_FLAG_FOLLOW_REDIRECTS` (1), `HROS_HTTP_FLAG_OMIT_CREDENTIALS` (2),
/// `HROS_HTTP_FLAG_TOP_LEVEL_SAFE_NAV` (4). Fails closed (`0`) on partition overflow or OOM.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_http_request_partitioned(
    method_ptr: *const u8,
    method_len: usize,
    url_ptr: *const u8,
    url_len: usize,
    headers_ptr: *const u8,
    headers_len: usize,
    body_ptr: *const u8,
    body_len: usize,
    partition_ptr: *const u8,
    partition_len: usize,
    initiator_ptr: *const u8,
    initiator_len: usize,
    flags: u32,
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
    let Some(raw_method) =
        super::net_http_fetch::checked_slice_from_nullable(method_ptr, method_len)
    else {
        return 0;
    };
    let initial_method: &[u8] = if raw_method.is_empty() {
        b"GET"
    } else {
        raw_method
    };
    if !super::is_valid_http_method(initial_method) {
        return 0;
    }
    let Some(extra_headers) =
        super::net_http_fetch::checked_slice_from_nullable(headers_ptr, headers_len)
    else {
        return 0;
    };
    let Some(initial_body) = super::net_http_fetch::checked_slice_from_nullable(body_ptr, body_len)
    else {
        return 0;
    };
    let Some(partition) =
        super::net_http_fetch::checked_slice_from_nullable(partition_ptr, partition_len)
    else {
        return 0;
    };
    let Some(initiator) =
        super::net_http_fetch::checked_slice_from_nullable(initiator_ptr, initiator_len)
    else {
        return 0;
    };
    let url_slice = core::slice::from_raw_parts(url_ptr, url_len);
    let _active_guard = ActiveFetchGuard::enter();
    let mut meta = HttpResponseMeta::new();
    if !meta.set_cookie_partition(partition) || !meta.set_cookie_initiator_site(initiator) {
        return 0;
    }
    meta.include_credentials = (flags & HROS_HTTP_FLAG_OMIT_CREDENTIALS) == 0;
    if (flags & HROS_HTTP_FLAG_TOP_LEVEL_SAFE_NAV) != 0 {
        meta.top_level_safe_nav_override = Some(true);
    }
    let written = super::net_http_fetch::hr_http_request_unlocked_ex(
        initial_method,
        url_slice,
        extra_headers,
        initial_body,
        (flags & HROS_HTTP_FLAG_FOLLOW_REDIRECTS) != 0,
        out_buf,
        out_buf_max,
        &mut meta,
    );
    if written > 0 {
        sync_legacy_response_meta(&meta);
    }
    written
}

/// C-ABI hook to wipe a per-tab (`"wv:<id>|"`) or per-site (`"wv:<id>|site:...|"`).
///
/// # Safety
/// If `prefix_len > 0`, `prefix_ptr` must reference `prefix_len` readable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_cookie_jar_clear_partition(
    prefix_ptr: *const u8,
    prefix_len: usize,
) -> usize {
    let Some(prefix) = super::net_http_fetch::checked_slice_from_nullable(prefix_ptr, prefix_len)
    else {
        return 0;
    };
    if prefix.is_empty() {
        return 0;
    }
    super::net_cookies::clear_cookie_partition_prefix(prefix)
}

/// C-ABI hook to count active cookies in a per-tab or per-site cookie jar partition.
///
/// # Safety
/// If `prefix_len > 0`, `prefix_ptr` must reference `prefix_len` readable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_cookie_jar_count_partition(
    prefix_ptr: *const u8,
    prefix_len: usize,
) -> usize {
    let Some(prefix) = super::net_http_fetch::checked_slice_from_nullable(prefix_ptr, prefix_len)
    else {
        return 0;
    };
    if prefix.is_empty() {
        return 0;
    }
    super::net_cookies::count_cookie_partition_prefix(prefix)
}

/// Synchronizes a script-authored `document.cookie` mutation into the partitioned wire cookie jar
/// with `from_non_http_script = true` (cannot set or overwrite `HttpOnly` cookies).
///
/// # Safety
/// All non-null pointers must reference valid readable memory for their specified byte lengths.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_cookie_jar_set_script_cookie(
    partition_ptr: *const u8,
    partition_len: usize,
    host_ptr: *const u8,
    host_len: usize,
    path_ptr: *const u8,
    path_len: usize,
    is_https: i32,
    cookie_ptr: *const u8,
    cookie_len: usize,
) -> i32 {
    let (Some(partition), Some(host), Some(path), Some(cookie)) = (
        super::net_http_fetch::checked_slice_from_nullable(partition_ptr, partition_len),
        super::net_http_fetch::checked_slice_from_nullable(host_ptr, host_len),
        super::net_http_fetch::checked_slice_from_nullable(path_ptr, path_len),
        super::net_http_fetch::checked_slice_from_nullable(cookie_ptr, cookie_len),
    ) else {
        return -1;
    };
    if partition.is_empty()
        || partition.len() > HTTP_COOKIE_PARTITION_CAP
        || host.is_empty()
        || cookie.is_empty()
    {
        return -1;
    }
    super::net_cookies::process_script_cookie_partitioned(
        cookie,
        host,
        if path.is_empty() { b"/" } else { path },
        is_https != 0,
        partition,
    );
    0
}

/// Executes a full HTTP/HTTPS request (`GET`, `POST`, `PUT`, `DELETE`, etc.) in the default jar.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_http_request(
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
) -> usize {
    hr_http_request_partitioned(
        method_ptr,
        method_len,
        url_ptr,
        url_len,
        headers_ptr,
        headers_len,
        body_ptr,
        body_len,
        core::ptr::null(),
        0,
        core::ptr::null(),
        0,
        HROS_HTTP_FLAG_FOLLOW_REDIRECTS,
        out_buf,
        out_buf_max,
    )
}

#[cfg(test)]
mod partitioned_cookie_tests {
    use super::super::{
        clear_cookie_partition_prefix, count_cookie_partition_prefix,
        process_set_cookie_with_partition, reset_cookie_jar, write_cookie_header_with_context,
        write_cookie_header_with_context_partitioned, CookieRequestContext,
    };
    use super::{hr_cookie_jar_set_script_cookie, HttpResponseMeta, HTTP_COOKIE_PARTITION_CAP};

    #[test]
    fn test_per_tab_and_per_top_level_site_cookie_jar_isolation() {
        unsafe {
            reset_cookie_jar();
            let tab1_a = b"wv:1|site:https://site-a.example";
            let tab1_b = b"wv:1|site:https://site-b.example";
            let tab2_a = b"wv:2|site:https://site-a.example";

            process_set_cookie_with_partition(
                b"sid=tab1_first; Path=/; Secure; HttpOnly",
                b"site-a.example",
                b"/",
                true,
                false,
                1_000,
                tab1_a,
            );
            process_set_cookie_with_partition(
                b"trk=seen_on_a; Path=/; Secure; SameSite=None",
                b"tracker.example",
                b"/",
                true,
                false,
                1_000,
                tab1_a,
            );
            process_set_cookie_with_partition(
                b"sid=tab2_first; Path=/; Secure; HttpOnly",
                b"site-a.example",
                b"/",
                true,
                false,
                1_000,
                tab2_a,
            );
            process_set_cookie_with_partition(
                b"cli=global; Path=/; Secure",
                b"site-a.example",
                b"/",
                true,
                false,
                1_000,
                b"",
            );

            assert_eq!(count_cookie_partition_prefix(b"wv:1|"), 2);
            assert_eq!(count_cookie_partition_prefix(b"wv:2|"), 1);

            let mut buf = [0u8; 256];
            let ctx_a = CookieRequestContext {
                req_host: b"site-a.example",
                req_path: b"/dashboard",
                is_https: true,
                site_for_cookies: Some(b"site-a.example"),
                is_top_level_safe_nav: true,
                for_non_http_script: false,
                now_epoch: 1_000,
            };
            let n1 = write_cookie_header_with_context_partitioned(&ctx_a, tab1_a, &mut buf);
            assert_eq!(&buf[..n1], b"Cookie: sid=tab1_first\r\n");

            let n2 = write_cookie_header_with_context_partitioned(&ctx_a, tab2_a, &mut buf);
            assert_eq!(&buf[..n2], b"Cookie: sid=tab2_first\r\n");

            // Third-party tracker embedded on site-b.example MUST NOT see cookie set on site-a.example.
            let ctx_trk = CookieRequestContext {
                req_host: b"tracker.example",
                req_path: b"/pixel",
                is_https: true,
                site_for_cookies: Some(b"site-b.example"),
                is_top_level_safe_nav: false,
                for_non_http_script: false,
                now_epoch: 1_000,
            };
            assert_eq!(
                write_cookie_header_with_context_partitioned(&ctx_trk, tab1_b, &mut buf),
                0
            );
            let nt_a = write_cookie_header_with_context_partitioned(&ctx_trk, tab1_a, &mut buf);
            assert_eq!(&buf[..nt_a], b"Cookie: trk=seen_on_a\r\n");

            // Default CLI jar sees only its own partition.
            let n_cli = write_cookie_header_with_context(&ctx_a, &mut buf);
            assert_eq!(&buf[..n_cli], b"Cookie: cli=global\r\n");

            // Closing tab 1 clears ONLY tab 1's jars.
            assert_eq!(clear_cookie_partition_prefix(b"wv:1|"), 2);
            assert_eq!(count_cookie_partition_prefix(b"wv:1|"), 0);
            assert_eq!(count_cookie_partition_prefix(b"wv:2|"), 1);
            let n2_after = write_cookie_header_with_context_partitioned(&ctx_a, tab2_a, &mut buf);
            assert_eq!(&buf[..n2_after], b"Cookie: sid=tab2_first\r\n");

            // P0 #2: credentials: 'omit' suppresses Cookie: and SameSite=Strict is blocked on
            // cross-site top-level GET via explicit initiator_site even when wire Origin is absent.
            let co_part = b"wv:3|site:https://example.co|";
            let com_part = b"wv:3|site:https://example.com|";
            process_set_cookie_with_partition(
                b"strict_tok=secret; Path=/; Secure; SameSite=Strict",
                b"example.co",
                b"/",
                true,
                false,
                1_000,
                co_part,
            );
            process_set_cookie_with_partition(
                b"lax_tok=ok; Path=/; Secure; SameSite=Lax",
                b"example.co",
                b"/",
                true,
                false,
                1_000,
                co_part,
            );
            process_set_cookie_with_partition(
                b"com_tok=stay; Path=/; Secure",
                b"example.com",
                b"/",
                true,
                false,
                1_000,
                com_part,
            );
            let mut meta_omit = HttpResponseMeta::new();
            assert!(meta_omit.set_cookie_partition(co_part));
            meta_omit.include_credentials = false;
            assert_eq!(
                super::super::net_cookies::write_cookie_header_for_request_partitioned(
                    b"GET",
                    b"example.co",
                    b"/",
                    b"",
                    true,
                    Some(&meta_omit),
                    &mut buf,
                ),
                0
            );
            let mut meta_xsite = HttpResponseMeta::new();
            assert!(meta_xsite.set_cookie_partition(co_part));
            assert!(meta_xsite.set_cookie_initiator_site(b"evil.example"));
            meta_xsite.top_level_safe_nav_override = Some(true);
            let nx = super::super::net_cookies::write_cookie_header_for_request_partitioned(
                b"GET",
                b"example.co",
                b"/",
                b"",
                true,
                Some(&meta_xsite),
                &mut buf,
            );
            let xtxt = core::str::from_utf8(&buf[..nx]).expect("utf8");
            assert!(
                !xtxt.contains("strict_tok"),
                "SameSite=Strict must not leak cross-site: {xtxt}"
            );
            assert!(
                xtxt.contains("lax_tok=ok"),
                "SameSite=Lax allowed on top-level safe GET: {xtxt}"
            );

            // P1 #5: trailing `|` prevents `example.co|` from colliding with `example.com|`.
            assert_eq!(count_cookie_partition_prefix(co_part), 2);
            assert_eq!(count_cookie_partition_prefix(com_part), 1);
            assert_eq!(clear_cookie_partition_prefix(co_part), 2);
            assert_eq!(count_cookie_partition_prefix(com_part), 1);

            // P1 #7: oversized partition fails closed (never falls back to global jar).
            let huge = alloc::vec![b'x'; HTTP_COOKIE_PARTITION_CAP + 1];
            let mut meta_big = HttpResponseMeta::new();
            assert!(!meta_big.set_cookie_partition(&huge));

            // Script-cookie sync rejects HttpOnly and accepts normal cookies.
            let rc = hr_cookie_jar_set_script_cookie(
                com_part.as_ptr(),
                com_part.len(),
                b"example.com".as_ptr(),
                b"example.com".len(),
                b"/".as_ptr(),
                1,
                1,
                b"js_bad=1; Path=/; Secure; HttpOnly".as_ptr(),
                b"js_bad=1; Path=/; Secure; HttpOnly".len(),
            );
            assert_eq!(rc, 0);
            assert_eq!(count_cookie_partition_prefix(com_part), 1);
            assert_eq!(
                hr_cookie_jar_set_script_cookie(
                    com_part.as_ptr(),
                    com_part.len(),
                    b"example.com".as_ptr(),
                    b"example.com".len(),
                    b"/".as_ptr(),
                    1,
                    1,
                    b"js_ok=yes; Path=/; Secure".as_ptr(),
                    b"js_ok=yes; Path=/; Secure".len(),
                ),
                0
            );
            assert_eq!(count_cookie_partition_prefix(com_part), 2);
            reset_cookie_jar();
        }
    }
}
