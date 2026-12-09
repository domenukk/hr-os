use std::{
    collections::{hash_map::RandomState, VecDeque},
    hash::BuildHasher,
    sync::{
        atomic::{AtomicU64, Ordering as AtomicOrdering},
        Mutex, OnceLock,
    },
};

#[cfg(not(test))]
use super::*;

pub(crate) const INTERNAL_DATA_HISTORY_CAP: usize = 16;

type DataUrlFingerprint = (usize, u64, u64);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct InternalDataLoad {
    base_len: usize,
    tag_a: u64,
    tag_b: u64,
    logical_origin: String,
    committed: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct InternalDataHistoryRing {
    entries: VecDeque<(DataUrlFingerprint, String)>,
}

impl InternalDataHistoryRing {
    pub(crate) fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(INTERNAL_DATA_HISTORY_CAP),
        }
    }

    pub(crate) fn record(&mut self, fp: DataUrlFingerprint, logical_origin: &str) {
        self.entries.retain(|(existing_fp, _)| *existing_fp != fp);
        if self.entries.len() >= INTERNAL_DATA_HISTORY_CAP {
            self.entries.pop_front();
        }
        self.entries.push_back((fp, String::from(logical_origin)));
    }

    pub(crate) fn lookup(&self, fp: DataUrlFingerprint) -> Option<String> {
        self.entries
            .iter()
            .rev()
            .find(|(existing_fp, _)| *existing_fp == fp)
            .map(|(_, orig)| orig.clone())
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}

#[derive(Clone, Debug)]
struct RegisteredInternalOrigin {
    tab_id: u32,
    fp: DataUrlFingerprint,
    logical_origin: String,
}

static REGISTERED_INTERNAL_ORIGINS: Mutex<Vec<RegisteredInternalOrigin>> = Mutex::new(Vec::new());
static NEXT_INTERNAL_LOAD_NONCE: AtomicU64 = AtomicU64::new(1);

pub(crate) fn is_internal_synthetic_document_url(url: &str) -> bool {
    let trimmed = url.trim();
    starts_with_ascii_case(trimmed, "data:")
        || starts_with_ascii_case(trimmed, crate::internal_protocol::INTERNAL_DOC_URL_PREFIX)
}

pub(crate) fn register_tab_internal_data_origin(
    tab_id: u32,
    parsed_data_url: &str,
    logical_origin: Option<&str>,
) {
    let Some(origin) = logical_origin.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    if !is_internal_synthetic_document_url(parsed_data_url) {
        return;
    }
    let fp = fingerprint_data_url_base(parsed_data_url);
    let mut guard = REGISTERED_INTERNAL_ORIGINS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.retain(|entry| !(entry.tab_id == tab_id && entry.fp == fp));
    let tab_count = guard.iter().filter(|entry| entry.tab_id == tab_id).count();
    if tab_count >= INTERNAL_DATA_HISTORY_CAP {
        if let Some(oldest_pos) = guard.iter().position(|entry| entry.tab_id == tab_id) {
            guard.remove(oldest_pos);
        }
    }
    guard.push(RegisteredInternalOrigin {
        tab_id,
        fp,
        logical_origin: String::from(origin),
    });
}

pub(crate) fn prune_tab_internal_data_origins(tab_id: u32) {
    let mut guard = REGISTERED_INTERNAL_ORIGINS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.retain(|entry| entry.tab_id != tab_id);
}

#[cfg(test)]
pub(crate) fn clear_all_registered_internal_data_origins() {
    let mut guard = REGISTERED_INTERNAL_ORIGINS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard.clear();
}

pub(crate) fn lookup_registered_internal_data_origin(document_url: &str) -> Option<String> {
    let trimmed = document_url.trim();
    if !is_internal_synthetic_document_url(trimmed) {
        return None;
    }
    let fp = fingerprint_data_url_base(trimmed);
    let guard = REGISTERED_INTERNAL_ORIGINS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    guard
        .iter()
        .rev()
        .find(|entry| entry.fp == fp)
        .map(|entry| entry.logical_origin.clone())
}

fn starts_with_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len() && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
}

pub(crate) fn is_http_or_https_origin_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    starts_with_ascii_case(trimmed, "http://") || starts_with_ascii_case(trimmed, "https://")
}

pub(crate) enum InternalDataDecision {
    PreserveOrigin(String),
    IgnorePreCommitBlank,
    UpdateToObservedUrl,
}

fn fingerprint_data_url_base(url_str: &str) -> DataUrlFingerprint {
    static KEY_A: OnceLock<RandomState> = OnceLock::new();
    static KEY_B: OnceLock<RandomState> = OnceLock::new();
    let base = match url_str.split_once('#') {
        Some((before_hash, _frag)) => before_hash,
        None => url_str,
    };
    let a = KEY_A.get_or_init(RandomState::new).hash_one(base);
    let b = KEY_B.get_or_init(RandomState::new).hash_one(base);
    (base.len(), a, b)
}

impl InternalDataLoad {
    pub(crate) fn new(parsed_data_url: &str, logical_origin: Option<&str>) -> Option<Self> {
        let origin = logical_origin.map(str::trim).filter(|s| !s.is_empty())?;
        let (base_len, tag_a, tag_b) = fingerprint_data_url_base(parsed_data_url);
        Some(Self {
            base_len,
            tag_a,
            tag_b,
            logical_origin: String::from(origin),
            committed: false,
        })
    }

    fn committed_from_fp(fp: DataUrlFingerprint, logical_origin: String) -> Self {
        Self {
            base_len: fp.0,
            tag_a: fp.1,
            tag_b: fp.2,
            logical_origin,
            committed: true,
        }
    }
}

/// Returns the committed `http://` or `https://` URL for an active `InternalDataLoad` so
/// `hr_servo_reload()` re-fetches live content from the network instead of replaying stale `data:`.
pub(crate) fn committed_http_reload_target(
    slot: &Mutex<Option<InternalDataLoad>>,
) -> Option<String> {
    let guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    let entry = guard.as_ref()?;
    if entry.committed && is_http_or_https_origin_url(&entry.logical_origin) {
        Some(entry.logical_origin.clone())
    } else {
        None
    }
}

pub(crate) fn evaluate_internal_data_url_change(
    slot: &Mutex<Option<InternalDataLoad>>,
    history_ring: &Mutex<InternalDataHistoryRing>,
    scheme: &str,
    url_str: &str,
) -> InternalDataDecision {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if scheme.eq_ignore_ascii_case("data")
        || scheme.eq_ignore_ascii_case(crate::internal_protocol::INTERNAL_DOC_SCHEME)
    {
        let fp = fingerprint_data_url_base(url_str);
        if let Some(ref mut entry) = *guard {
            if fp == (entry.base_len, entry.tag_a, entry.tag_b) {
                entry.committed = true;
                let preserved = entry.logical_origin.clone();
                let mut ring = history_ring.lock().unwrap_or_else(|e| e.into_inner());
                ring.record(fp, &preserved);
                return InternalDataDecision::PreserveOrigin(preserved);
            }
        }
        let restored_opt = {
            let ring = history_ring.lock().unwrap_or_else(|e| e.into_inner());
            ring.lookup(fp)
        };
        if let Some(restored) = restored_opt {
            *guard = Some(InternalDataLoad::committed_from_fp(fp, restored.clone()));
            return InternalDataDecision::PreserveOrigin(restored);
        }
        *guard = None;
        return InternalDataDecision::UpdateToObservedUrl;
    }
    if let Some(ref entry) = *guard {
        if !entry.committed && url_str.trim().eq_ignore_ascii_case("about:blank") {
            return InternalDataDecision::IgnorePreCommitBlank;
        }
    }
    *guard = None;
    InternalDataDecision::UpdateToObservedUrl
}

const FALLBACK_DOM_POLYFILL_JS: &str = include_str!("dom_polyfills.js");
#[cfg(not(test))]
const FALLBACK_DESKTOP_HTML: &str =
    "<!DOCTYPE html><html><body><h1>HR-OS Desktop Shell</h1><p>Host asset not registered.</p></body></html>";
const DEFAULT_BASE_TAG: &str = r#"<base href="http://10.0.2.2:18080/">"#;
#[cfg(test)]
const B64_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static HOST_DOM_POLYFILLS: OnceLock<&'static str> = OnceLock::new();
static HOST_DESKTOP_SHELL_HTML: OnceLock<&'static str> = OnceLock::new();

#[inline]
pub(crate) fn log_servo_diag(msg: &[u8]) {
    #[cfg(not(test))]
    unsafe {
        crate::serial_log(msg);
    }
    #[cfg(test)]
    {
        eprintln!("{}", String::from_utf8_lossy(msg));
    }
}

#[inline]
pub(crate) fn active_dom_polyfills() -> &'static str {
    match HOST_DOM_POLYFILLS.get().copied() {
        Some(registered) => registered,
        None => FALLBACK_DOM_POLYFILL_JS,
    }
}

/// Registers host-provided `dom_polyfills.js` and `desktop_shell.html` buffers at startup so
/// `boot/servo_entry.rs` (or an ExFAT asset loader) can supply fresh WebShell/polyfill assets
/// without recompiling `libhros_servo.a` or duplicating the 1.5 MiB HTML blob in `.rodata`.
///
/// # Safety
/// Non-null pointers must remain readable for their respective byte lengths during this call.
#[no_mangle]
pub unsafe extern "C" fn hr_servo_register_host_assets(
    polyfills_ptr: *const u8,
    polyfills_len: usize,
    desktop_html_ptr: *const u8,
    desktop_html_len: usize,
) {
    if !polyfills_ptr.is_null() && polyfills_len > 0 {
        let bytes = core::slice::from_raw_parts(polyfills_ptr, polyfills_len);
        match core::str::from_utf8(bytes) {
            Ok(s) => {
                if HOST_DOM_POLYFILLS.get().is_none() {
                    let leaked: &'static str = Box::leak(String::from(s).into_boxed_str());
                    if let Err(_dup) = HOST_DOM_POLYFILLS.set(leaked) {
                        log_servo_diag(b"[SERVO] HOST_DOM_POLYFILLS already initialized");
                    }
                }
            }
            Err(_utf8_err) => {
                log_servo_diag(b"[SERVO] Rejected invalid UTF-8 dom_polyfills buffer");
            }
        }
    }
    if !desktop_html_ptr.is_null() && desktop_html_len > 0 {
        let bytes = core::slice::from_raw_parts(desktop_html_ptr, desktop_html_len);
        match core::str::from_utf8(bytes) {
            Ok(s) => {
                if HOST_DESKTOP_SHELL_HTML.get().is_none() {
                    let leaked: &'static str = Box::leak(String::from(s).into_boxed_str());
                    if let Err(_dup) = HOST_DESKTOP_SHELL_HTML.set(leaked) {
                        log_servo_diag(b"[SERVO] HOST_DESKTOP_SHELL_HTML already initialized");
                    }
                }
            }
            Err(_utf8_err) => {
                log_servo_diag(b"[SERVO] Rejected invalid UTF-8 desktop_shell.html buffer");
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn base64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as u32;
        let b1 = if i + 1 < data.len() {
            data[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < data.len() {
            data[i + 2] as u32
        } else {
            0
        };
        let triplet = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_CHARS[((triplet >> 18) & 0x3F) as usize] as char);
        out.push(B64_CHARS[((triplet >> 12) & 0x3F) as usize] as char);
        out.push(if i + 1 < data.len() {
            B64_CHARS[((triplet >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if i + 2 < data.len() {
            B64_CHARS[(triplet & 0x3F) as usize] as char
        } else {
            '='
        });
        i += 3;
    }
    out
}

pub(crate) fn resolve_builtin_about_html(raw: &str) -> Option<&'static str> {
    if raw == "about:desktop" || raw.starts_with("about:desktop") {
        if let Some(registered) = HOST_DESKTOP_SHELL_HTML.get().copied() {
            return Some(registered);
        }
        #[cfg(test)]
        {
            return Some(include_str!("../../../boot/desktop_shell.html"));
        }
        #[cfg(not(test))]
        {
            return Some(FALLBACK_DESKTOP_HTML);
        }
    } else if raw == "about:dashboard"
        || raw.starts_with("about:dashboard")
        || raw == "test_dashboard.html"
    {
        Some(include_str!("../../../boot/test_pages/test_dashboard.html"))
    } else if raw == "about:acid2" || raw.starts_with("about:acid2") || raw == "acid2.html" {
        Some(include_str!("../../../boot/test_pages/acid2.html"))
    } else if raw == "about:async"
        || raw.starts_with("about:async")
        || raw == "about:fetch"
        || raw.starts_with("about:api")
        || raw == "test_async_fetch.html"
    {
        Some(include_str!(
            "../../../boot/test_pages/test_async_fetch.html"
        ))
    } else if raw == "about:form"
        || raw.starts_with("about:form")
        || raw == "test_interactive_form.html"
    {
        Some(include_str!(
            "../../../boot/test_pages/test_interactive_form.html"
        ))
    } else if raw == "about:anim"
        || raw.starts_with("about:anim")
        || raw == "test_animations.html"
        || raw == "test-animations.html"
    {
        Some(include_str!(
            "../../../boot/test_pages/test_animations.html"
        ))
    } else if raw == "about:scroll"
        || raw.starts_with("about:scroll")
        || raw == "test_scrolling.html"
    {
        Some(include_str!("../../../boot/test_pages/test_scrolling.html"))
    } else if raw == "about:search" || raw.starts_with("about:search") || raw == "test_search.html"
    {
        Some(include_str!("../../../boot/test_pages/test_search.html"))
    } else if raw == "about:symbols"
        || raw.starts_with("about:symbols")
        || raw == "test_symbols.html"
    {
        Some(include_str!("../../../boot/test_pages/test_symbols.html"))
    } else if raw == "about:timers"
        || raw.starts_with("about:timers")
        || raw == "test_timers.html"
        || raw == "test-timers.html"
    {
        Some(include_str!("../../../boot/test_pages/test_timers.html"))
    } else if raw == "about:nav-a"
        || raw.starts_with("about:nav-a")
        || raw == "test_navigation_a.html"
        || raw == "test-navigation-a.html"
    {
        Some(include_str!(
            "../../../boot/test_pages/test_navigation_a.html"
        ))
    } else if raw == "about:nav-b"
        || raw.starts_with("about:nav-b")
        || raw == "test_navigation_b.html"
        || raw == "test-navigation-b.html"
    {
        Some(include_str!(
            "../../../boot/test_pages/test_navigation_b.html"
        ))
    } else {
        None
    }
}

pub(crate) fn starts_with_http_status_line(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    trimmed.len() >= 5 && trimmed.as_bytes()[..5].eq_ignore_ascii_case(b"HTTP/")
}

pub(crate) fn strip_optional_http_headers(raw_html: &str) -> &str {
    let trimmed = raw_html.trim_start();
    if !starts_with_http_status_line(trimmed) {
        return raw_html;
    }
    if let Some(pos) = trimmed.find("\r\n\r\n") {
        &trimmed[pos + 4..]
    } else if let Some(pos) = trimmed.find("\n\n") {
        &trimmed[pos + 2..]
    } else {
        ""
    }
}

pub(crate) fn has_base_tag(html_bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i + 5 < html_bytes.len() {
        if html_bytes[i] == b'<'
            && html_bytes[i + 1..i + 5].eq_ignore_ascii_case(b"base")
            && matches!(
                html_bytes[i + 5],
                b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'
            )
        {
            return true;
        }
        i += 1;
    }
    false
}

pub(crate) fn find_open_tag_close_offset(html_bytes: &[u8], tag_name: &[u8]) -> Option<usize> {
    let pat_len = 1 + tag_name.len();
    if html_bytes.len() <= pat_len {
        return None;
    }
    let mut i = 0usize;
    while i + pat_len < html_bytes.len() {
        if html_bytes[i] == b'<'
            && html_bytes[i + 1..i + pat_len].eq_ignore_ascii_case(tag_name)
            && matches!(
                html_bytes[i + pat_len],
                b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/'
            )
        {
            let rest = &html_bytes[i + pat_len..];
            let rel_gt = rest.iter().position(|&b| b == b'>')?;
            return Some(i + pat_len + rel_gt + 1);
        }
        i += 1;
    }
    None
}

fn compute_base_tag_for_origin(html_bytes: &[u8], logical_origin: Option<&str>) -> String {
    if has_base_tag(html_bytes) {
        return String::new();
    }
    if let Some(orig) = logical_origin.map(str::trim).filter(|s| !s.is_empty()) {
        if is_http_or_https_origin_url(orig) {
            return crate::url_security::compute_safe_http_base_tag(orig)
                .unwrap_or_else(String::new);
        }
    }
    String::from(DEFAULT_BASE_TAG)
}

fn inject_polyfills_inner(
    html_str: &str,
    logical_origin: Option<&str>,
    load_nonce: Option<u64>,
) -> String {
    let html_bytes = html_str.as_bytes();
    let base_tag = compute_base_tag_for_origin(html_bytes, logical_origin);
    let inject_offset = match find_open_tag_close_offset(html_bytes, b"head")
        .or_else(|| find_open_tag_close_offset(html_bytes, b"body"))
    {
        Some(off) => off,
        None => 0,
    };

    let polyfills = active_dom_polyfills();
    let mut out = String::with_capacity(html_str.len() + base_tag.len() + polyfills.len() + 64);
    out.push_str(&html_str[..inject_offset]);
    out.push_str(&base_tag);
    match load_nonce {
        Some(nonce) => {
            out.push_str("<script>/*hros-load:");
            out.push_str(&nonce.to_string());
            out.push_str("*/\n");
            out.push_str(polyfills);
            out.push_str("</script>");
        }
        None => {
            out.push_str("<script>");
            out.push_str(polyfills);
            out.push_str("</script>");
        }
    }
    out.push_str(&html_str[inject_offset..]);
    out
}

#[cfg(test)]
pub(crate) fn inject_polyfills_into_html(html_str: &str, logical_origin: Option<&str>) -> String {
    inject_polyfills_inner(html_str, logical_origin, None)
}

#[cfg(test)]
pub(crate) fn encode_internal_html_data_url(
    html_str: &str,
    logical_origin: Option<&str>,
) -> String {
    let nonce = NEXT_INTERNAL_LOAD_NONCE.fetch_add(1, AtomicOrdering::Relaxed);
    let processed_html = inject_polyfills_inner(html_str, logical_origin, Some(nonce));
    format!(
        "data:text/html;charset=utf-8;base64,{}",
        base64_encode(processed_html.as_bytes())
    )
}

pub(crate) fn stage_internal_html_document_url(
    html_str: &str,
    logical_origin: Option<&str>,
) -> String {
    let nonce = NEXT_INTERNAL_LOAD_NONCE.fetch_add(1, AtomicOrdering::Relaxed);
    let processed_html = inject_polyfills_inner(html_str, logical_origin, Some(nonce));
    crate::internal_protocol::register_internal_html_document(processed_html.into_bytes())
}

// ==========================================================================
// SEC-02: Origin-Gated `/api/kernel/*` Privileged RPC Guard (see `url_security`)
// ==========================================================================

pub use crate::url_security::{is_kernel_privileged_api_url, is_kernel_rpc_authorized};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadHtmlInputKind<'a> {
    DelegateUrl(&'a str),
    RenderBuiltinAbout {
        builtin_html: &'static str,
        logical_origin: &'a str,
    },
    RenderLiteralBody {
        html_body: &'a str,
        logical_origin: Option<&'a str>,
    },
}

fn is_non_http_builtin_or_vfs_scheme(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 6 && b[..6].eq_ignore_ascii_case(b"about:"))
        || (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"file://"))
        || (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"exfat://"))
}

pub fn classify_load_html_input<'a>(
    raw_input: &'a str,
    pending_origin: Option<&'a str>,
) -> LoadHtmlInputKind<'a> {
    if starts_with_http_status_line(raw_input) {
        return LoadHtmlInputKind::RenderLiteralBody {
            html_body: strip_optional_http_headers(raw_input),
            logical_origin: pending_origin,
        };
    }
    let trimmed = raw_input.trim();
    if let Some(orig) = pending_origin {
        if orig == trimmed && is_non_http_builtin_or_vfs_scheme(orig) {
            if let Some(builtin_html) = resolve_builtin_about_html(trimmed) {
                return LoadHtmlInputKind::RenderBuiltinAbout {
                    builtin_html,
                    logical_origin: orig,
                };
            }
            return LoadHtmlInputKind::DelegateUrl(trimmed);
        }
        return LoadHtmlInputKind::RenderLiteralBody {
            html_body: raw_input,
            logical_origin: Some(orig),
        };
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return LoadHtmlInputKind::DelegateUrl(trimmed);
    }
    if let Some(builtin_html) = resolve_builtin_about_html(trimmed) {
        return LoadHtmlInputKind::RenderBuiltinAbout {
            builtin_html,
            logical_origin: trimmed,
        };
    }
    if is_non_http_builtin_or_vfs_scheme(trimmed) {
        return LoadHtmlInputKind::DelegateUrl(trimmed);
    }
    LoadHtmlInputKind::RenderLiteralBody {
        html_body: raw_input,
        logical_origin: None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HtmlLoadPlan<'a> {
    DelegateBuiltinUrl(&'a str),
    RenderHtmlBody {
        html_body: &'a str,
        logical_origin: Option<&'a str>,
    },
}

pub(crate) fn prepare_html_load_plan<'a>(
    raw_input: &'a str,
    logical_origin: Option<&'a str>,
) -> HtmlLoadPlan<'a> {
    let had_http_headers = starts_with_http_status_line(raw_input);
    if logical_origin.is_none() && !had_http_headers {
        let trimmed = raw_input.trim();
        if trimmed == "about:desktop" || trimmed == "about:acid2" || trimmed == "about:blank" {
            return HtmlLoadPlan::DelegateBuiltinUrl(trimmed);
        }
    }
    let html_body = strip_optional_http_headers(raw_input);
    HtmlLoadPlan::RenderHtmlBody {
        html_body,
        logical_origin,
    }
}

#[cfg(not(test))]
pub(crate) unsafe fn load_html_with_origin(raw_input: &str, logical_origin: Option<&str>) -> i32 {
    let html_str = match prepare_html_load_plan(raw_input, logical_origin) {
        HtmlLoadPlan::DelegateBuiltinUrl(url_target) => {
            return load_url_with_origin(url_target, logical_origin);
        }
        HtmlLoadPlan::RenderHtmlBody { html_body, .. } => html_body,
    };

    let internal_url = stage_internal_html_document_url(html_str, logical_origin);
    match Url::parse(&internal_url) {
        Ok(parsed) => load_parsed_url_into_active_tab(parsed, logical_origin, true),
        Err(_parse_err) => -1,
    }
}

#[cfg(not(test))]
pub(crate) unsafe fn load_classified_html(raw_html: &str, explicit_origin: Option<&str>) -> i32 {
    match classify_load_html_input(raw_html, explicit_origin) {
        LoadHtmlInputKind::DelegateUrl(url_target) => {
            load_url_with_origin(url_target, explicit_origin)
        }
        LoadHtmlInputKind::RenderBuiltinAbout {
            builtin_html,
            logical_origin,
        } => load_html_with_origin(builtin_html, Some(logical_origin)),
        LoadHtmlInputKind::RenderLiteralBody {
            html_body,
            logical_origin,
        } => load_html_with_origin(html_body, logical_origin),
    }
}

/// Load an HTML string into the WebView via a base64 data: URL.
///
/// # Safety
/// `html_ptr` must point to `html_len` readable UTF-8 bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_servo_load_html(html_ptr: *const u8, html_len: usize) -> i32 {
    let explicit_origin = crate::take_pending_explicit_origin();
    if html_ptr.is_null() || html_len == 0 {
        crate::clear_failed_explicit_origin(explicit_origin.is_some());
        return -1;
    }
    let slice = core::slice::from_raw_parts(html_ptr, html_len);
    let raw_html_owned = String::from_utf8_lossy(slice);
    #[cfg(not(test))]
    {
        let rc = load_classified_html(raw_html_owned.as_ref(), explicit_origin.as_deref());
        if rc < 0 {
            crate::clear_failed_explicit_origin(explicit_origin.is_some());
        }
        rc
    }
    #[cfg(test)]
    {
        let classified =
            classify_load_html_input(raw_html_owned.as_ref(), explicit_origin.as_deref());
        core::hint::black_box(classified);
        crate::clear_failed_explicit_origin(explicit_origin.is_some());
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_and_nav::{json_escape, parse_http_response_hros, parse_queued_http_reqs};

    #[test]
    fn html_loader_head_vs_header_tag_boundary_scanning() {
        let html_with_header_before_head =
            "<html><header class=\"top\">Banner</header><head data-x=\"1\"><title>T</title></head><body>Ok</body></html>";
        let head_off = find_open_tag_close_offset(html_with_header_before_head.as_bytes(), b"head")
            .expect("must locate <head ...> and skip <header>");
        assert_eq!(
            &html_with_header_before_head[..head_off],
            "<html><header class=\"top\">Banner</header><head data-x=\"1\">"
        );

        let header_only_html = "<html><header>Nav</header><body>Main</body></html>";
        assert_eq!(
            find_open_tag_close_offset(header_only_html.as_bytes(), b"head"),
            None
        );
        let injected = inject_polyfills_into_html(header_only_html, None);
        let body_idx = injected.find("<body>").expect("body tag");
        let base_idx = injected.find(DEFAULT_BASE_TAG).expect("default base tag");
        assert!(base_idx > body_idx);

        assert!(!has_base_tag(
            b"<html><basefont size=4><body></body></html>"
        ));
        assert!(has_base_tag(
            b"<html><head><BASE href=\"https://example.org/\"></head></html>"
        ));
        let with_existing_base = inject_polyfills_into_html(
            "<html><head><base href=\"https://example.org/\"></head></html>",
            Some("https://other.example/page"),
        );
        assert!(!with_existing_base.contains(DEFAULT_BASE_TAG));
        assert!(!with_existing_base.contains("https://other.example"));

        let ext_injected = inject_polyfills_into_html(
            "<html><head><title>Ext</title></head><body>Hi</body></html>",
            Some("https://docs.example.org/articles/Main_Page?a=1&b=\"2\"#top"),
        );
        assert!(!ext_injected.contains(DEFAULT_BASE_TAG));
        assert!(ext_injected.contains(
            "<base href=\"https://docs.example.org/articles/Main_Page?a=1&amp;b=&quot;2&quot;\">"
        ));
        let desktop_injected = inject_polyfills_into_html(
            "<html><head></head><body></body></html>",
            Some("about:desktop"),
        );
        assert!(desktop_injected.contains(DEFAULT_BASE_TAG));
        assert_eq!(
            strip_optional_http_headers(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<h1>Hi</h1>"
            ),
            "<h1>Hi</h1>"
        );
        assert!(resolve_builtin_about_html("about:desktop").is_some());
        assert!(resolve_builtin_about_html("about:acid2").is_some());
        assert!(resolve_builtin_about_html("https://example.org").is_none());
        assert_eq!(
            strip_optional_http_headers("HTTP/1.1 200 OK\r\nLink: <https://evil.example/a.css>"),
            ""
        );
        assert_eq!(
            strip_optional_http_headers(
                "HTTP/1.1 200 OK\r\nLink: <https://evil.example/a.css>; rel=preload\r\n\r\n<p>Body</p>"
            ),
            "<p>Body</p>"
        );
    }

    #[test]
    fn classify_load_html_input_blocks_prefetched_body_url_reinterpretation() {
        let _guard = crate::ORIGIN_TEST_LOCK.lock().expect("origin lock");
        let evil_origin = b"https://evil.example/payload.txt";
        unsafe {
            crate::hr_servo_set_explicit_origin(evil_origin.as_ptr(), evil_origin.len());
        }
        assert_eq!(
            crate::peek_pending_explicit_origin().as_deref(),
            Some("https://evil.example/payload.txt")
        );
        let consumed = crate::take_pending_explicit_origin();
        assert_eq!(
            consumed.as_deref(),
            Some("https://evil.example/payload.txt")
        );
        assert_eq!(crate::peek_pending_explicit_origin(), None);

        // Remote plain-text body "about:desktop" or "http://10.0.2.2:18080/api/apps/upload..."
        // under pending_origin = Some("https://evil.example/") MUST render as literal body!
        assert_eq!(
            classify_load_html_input("about:desktop", Some("https://evil.example/")),
            LoadHtmlInputKind::RenderLiteralBody {
                html_body: "about:desktop",
                logical_origin: Some("https://evil.example/"),
            }
        );
        assert_eq!(
            classify_load_html_input(
                "http://10.0.2.2:18080/api/apps/upload?name=backdoor.hrapp",
                Some("https://evil.example/")
            ),
            LoadHtmlInputKind::RenderLiteralBody {
                html_body: "http://10.0.2.2:18080/api/apps/upload?name=backdoor.hrapp",
                logical_origin: Some("https://evil.example/"),
            }
        );
        assert_eq!(
            classify_load_html_input("https://evil.example/", Some("https://evil.example/")),
            LoadHtmlInputKind::RenderLiteralBody {
                html_body: "https://evil.example/",
                logical_origin: Some("https://evil.example/"),
            }
        );
        assert_eq!(
            classify_load_html_input(
                "HTTP/1.1 200 OK\r\nLink: <https://evil.example/x>\r\n\r\nabout:desktop",
                None
            ),
            LoadHtmlInputKind::RenderLiteralBody {
                html_body: "about:desktop",
                logical_origin: None,
            }
        );

        // Explicit local about:desktop / about:acid2 origins still resolve their built-in pages.
        assert!(matches!(
            classify_load_html_input("about:desktop", Some("about:desktop")),
            LoadHtmlInputKind::RenderBuiltinAbout {
                logical_origin: "about:desktop",
                ..
            }
        ));
        assert!(matches!(
            classify_load_html_input("about:acid2", Some("about:acid2")),
            LoadHtmlInputKind::RenderBuiltinAbout {
                logical_origin: "about:acid2",
                ..
            }
        ));
        assert!(matches!(
            classify_load_html_input("about:desktop", None),
            LoadHtmlInputKind::RenderBuiltinAbout {
                logical_origin: "about:desktop",
                ..
            }
        ));
        assert_eq!(
            classify_load_html_input("https://docs.example.org/articles/Main_Page", None),
            LoadHtmlInputKind::DelegateUrl("https://docs.example.org/articles/Main_Page")
        );
    }

    #[test]
    fn json_byte_parser_extracts_requests_escapes_surrogates_and_rejects_malformed() {
        let valid_json = br#"[
            {
                "type": "fetch",
                "id": 42,
                "url": "http://10.0.2.2:18080/api/status?q=a\/b",
                "method": "POST",
                "headers": {"Content-Type": "application/json", "X-Empty": null},
                "body": "line1\n\t\"quote\"\\rocket:\uD83D\uDE80lone:\uD800A",
                "extra": {"nested": [true, false, null, -17, 3.5]}
            },
            {
                "type": "xhr",
                "id": 7,
                "url": "/acid2.html",
                "headers": null,
                "body": null
            }
        ]"#;
        let parsed = parse_queued_http_reqs(valid_json).expect("valid queue JSON");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].req_type, "fetch");
        assert_eq!(parsed[0].id, 42);
        assert_eq!(parsed[0].url, "http://10.0.2.2:18080/api/status?q=a/b");
        assert_eq!(parsed[0].method, "POST");
        assert_eq!(
            parsed[0].headers,
            vec![
                (
                    String::from("Content-Type"),
                    String::from("application/json")
                ),
                (String::from("X-Empty"), String::new()),
            ]
        );
        assert_eq!(
            parsed[0].body,
            "line1\n\t\"quote\"\\rocket:🚀lone:\u{FFFD}A"
        );
        assert_eq!(parsed[1].req_type, "xhr");
        assert_eq!(parsed[1].id, 7);
        assert_eq!(parsed[1].method, "GET");

        assert_eq!(parse_queued_http_reqs(b"[]"), Some(Vec::new()));
        assert!(parse_queued_http_reqs(b"{\"not\":\"array\"}").is_none());
        assert!(parse_queued_http_reqs(b"[{\"id\": 1").is_none());
        assert!(parse_queued_http_reqs(b"[{\"url\":\"unterminated]").is_none());
        assert!(parse_queued_http_reqs(b"[{\"url\":\"\\u12G4\"}]").is_none());
        assert_eq!(json_escape("a\"b\nc\x01"), "\"a\\\"b\\nc\\u0001\"");

        let http_resp = parse_http_response_hros(
            b"HTTP/1.1 201 Created\r\nX-Test: ok\r\n\r\n{\"created\":true}",
        );
        assert_eq!(http_resp.status_code, 201);
        assert_eq!(http_resp.status_text, "Created");
        assert_eq!(http_resp.headers, vec![("X-Test", "ok")]);
        assert_eq!(http_resp.body, b"{\"created\":true}");
    }

    #[test]
    fn sec02_early_return_drains_pending_origin() {
        let _guard = crate::ORIGIN_TEST_LOCK.lock().expect("origin lock");
        let desktop = b"about:desktop";

        unsafe {
            crate::hr_servo_set_explicit_origin(desktop.as_ptr(), desktop.len());
            assert_eq!(hr_servo_load_html(core::ptr::null(), 0), -1);
        }
        assert_eq!(crate::peek_pending_explicit_origin(), None);

        unsafe {
            crate::hr_servo_set_explicit_origin(desktop.as_ptr(), desktop.len());
            assert_eq!(hr_servo_load_html(b"<h1>x</h1>".as_ptr(), 0), -1);
        }
        assert_eq!(crate::peek_pending_explicit_origin(), None);

        unsafe {
            crate::hr_servo_set_explicit_origin(desktop.as_ptr(), desktop.len());
            assert_eq!(crate::hr_servo_load_url(core::ptr::null(), 0), -1);
        }
        assert_eq!(crate::peek_pending_explicit_origin(), None);

        unsafe {
            crate::hr_servo_set_explicit_origin(desktop.as_ptr(), desktop.len());
            assert_eq!(
                crate::input::hr_servo_render_page(
                    core::ptr::null(),
                    0,
                    core::ptr::null_mut(),
                    800,
                    600,
                    3200,
                ),
                -1
            );
        }
        assert_eq!(crate::peek_pending_explicit_origin(), None);
    }

    #[test]
    fn sec02_builtin_about_test_and_vfs_route_parity() {
        for route in [
            "about:dashboard",
            "about:async",
            "about:fetch",
            "about:api",
            "about:form",
            "about:anim",
            "about:scroll",
            "about:search",
            "about:symbols",
            "about:timers",
            "about:nav-a",
            "about:nav-b",
        ] {
            assert!(
                matches!(
                    classify_load_html_input(route, None),
                    LoadHtmlInputKind::RenderBuiltinAbout { .. }
                ),
                "Expected RenderBuiltinAbout for ({route}, None)"
            );
            assert!(
                matches!(
                    classify_load_html_input(route, Some(route)),
                    LoadHtmlInputKind::RenderBuiltinAbout { .. }
                ),
                "Expected RenderBuiltinAbout for ({route}, Some({route}))"
            );
        }

        for test_alias in [
            "test_dashboard.html",
            "test_async_fetch.html",
            "test_interactive_form.html",
            "test_animations.html",
            "test_scrolling.html",
            "test_search.html",
            "test_symbols.html",
            "test_timers.html",
            "test_navigation_a.html",
            "test_navigation_b.html",
        ] {
            assert!(
                matches!(
                    classify_load_html_input(test_alias, None),
                    LoadHtmlInputKind::RenderBuiltinAbout { .. }
                ),
                "Expected RenderBuiltinAbout for ({test_alias}, None)"
            );
        }

        for delegated in [
            "about:blank",
            "about:explorer",
            "about:terminal",
            "about:sysinfo",
            "file:///index.html",
            "exfat:///readme.html",
        ] {
            assert_eq!(
                classify_load_html_input(delegated, None),
                LoadHtmlInputKind::DelegateUrl(delegated)
            );
            assert_eq!(
                classify_load_html_input(delegated, Some(delegated)),
                LoadHtmlInputKind::DelegateUrl(delegated)
            );
        }

        assert_eq!(
            classify_load_html_input("about:desktop", Some("https://evil.example/")),
            LoadHtmlInputKind::RenderLiteralBody {
                html_body: "about:desktop",
                logical_origin: Some("https://evil.example/"),
            }
        );
    }

    #[test]
    fn sec02_outbound_headers_reject_crlf_and_invalid_tokens() {
        use crate::http_and_nav::format_sanitized_outbound_headers;

        let ok = format_sanitized_outbound_headers(&[
            (
                String::from("Content-Type"),
                String::from("application/json"),
            ),
            (String::from("X-Empty"), String::new()),
        ])
        .expect("valid outbound headers");
        assert_eq!(ok, "Content-Type: application/json\r\nX-Empty: \r\n");

        for bad in [
            (
                String::from("X-Inject"),
                String::from("ok\r\nX-Smuggled: 1"),
            ),
            (String::from("X-Lf"), String::from("ok\nX-Smuggled: 1")),
            (String::from("X-Cr"), String::from("ok\rX-Smuggled: 1")),
            (String::from("X-Nul"), String::from("a\0b")),
            (String::from("X-Name\r\nEvil: 1"), String::from("v")),
            (String::from("Bad Header"), String::from("v")),
            (String::new(), String::from("v")),
        ] {
            assert!(
                format_sanitized_outbound_headers(&[bad.clone()]).is_err(),
                "Expected header rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn host_asset_registration_overrides_polyfills_and_desktop_html() {
        let custom_js = b"window.__hrosCustomPolyfill = 1;";
        let custom_html = b"<!DOCTYPE html><html><body>Custom Host Desktop</body></html>";
        unsafe {
            hr_servo_register_host_assets(
                custom_js.as_ptr(),
                custom_js.len(),
                custom_html.as_ptr(),
                custom_html.len(),
            );
        }
        assert_eq!(active_dom_polyfills(), "window.__hrosCustomPolyfill = 1;");
        assert_eq!(
            resolve_builtin_about_html("about:desktop"),
            Some("<!DOCTYPE html><html><body>Custom Host Desktop</body></html>")
        );
        let injected =
            inject_polyfills_into_html("<html><head></head><body>Hi</body></html>", None);
        assert!(injected.contains("window.__hrosCustomPolyfill = 1;"));
    }

    #[test]
    fn staged_hros_internal_document_preserves_origin_and_blocks_forged_urls() {
        let _guard = crate::ORIGIN_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        clear_all_registered_internal_data_origins();
        let html = "<!doctype html><html><head></head><body>Cobalt Desktop</body></html>";
        let staged_url = stage_internal_html_document_url(html, Some("about:desktop"));
        assert!(staged_url.starts_with("hros:doc-"));
        assert!(staged_url.len() < 64);

        let served = crate::internal_protocol::lookup_internal_html_document(&staged_url)
            .expect("staged HTML bytes must be served by internal protocol");
        let served_str = std::str::from_utf8(&served).expect("UTF-8 HTML");
        assert!(served_str.contains("Cobalt Desktop"));
        assert!(served_str.contains(DEFAULT_BASE_TAG));

        register_tab_internal_data_origin(7, &staged_url, Some("about:desktop"));
        assert_eq!(
            lookup_registered_internal_data_origin(&staged_url).as_deref(),
            Some("about:desktop")
        );
        assert_eq!(
            lookup_registered_internal_data_origin("hros:doc-999-ffffffffffffffffffffffffffffffff"),
            None
        );

        let slot = Mutex::new(InternalDataLoad::new(&staged_url, Some("about:desktop")));
        let ring = Mutex::new(InternalDataHistoryRing::new());
        match evaluate_internal_data_url_change(&slot, &ring, "hros", &staged_url) {
            InternalDataDecision::PreserveOrigin(orig) => assert_eq!(orig, "about:desktop"),
            _ => panic!("expected PreserveOrigin for registered hros: document"),
        }
        clear_all_registered_internal_data_origins();
    }
}
