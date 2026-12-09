//! Native per-tab embedded Servo `WebView` manager for CosmoBrowse.
//!
//! Each browser tab owns an isolated top-level `servo::WebView` backed by its own offscreen
//! SWGL `HrOsRenderingContext` and its own partitioned `(WebViewId, top-level site)` cookie jar.
//! External websites execute directly in Servo's HTML5/Stylo/WebRender/SpiderMonkey 153 JIT
//! pipeline with real `<html>`/`<body>`/`rem`/`vw`/`vh`/`@media`/`position: fixed|sticky`,
//! zero HTML/CSS rewriting, full `X-Frame-Options: DENY` support, and strict cross-origin
//! isolation from `about:desktop` (`/api/kernel/*` denied by `authorize_subresource_url_for_origin`).

use std::sync::Mutex;

use crate::input::{
    MOD_ALT, MOD_CTRL, MOD_META, NAMED_KEY_ARROW_LEFT, NAMED_KEY_ARROW_RIGHT, NAMED_KEY_F1,
    NAMED_KEY_F12, NAMED_KEY_F5, NAMED_KEY_F6,
};
use crate::json_queue::{json_escape, JsonByteParser};

const MAX_EMBEDDED_BROWSER_TABS: usize = 8;
const MAX_OCCLUDER_RECTS: usize = 32;
const MAX_PENDING_NAV_ERRORS: usize = 32;
pub const MIN_PAGE_ZOOM_PCT: u16 = 25;
pub const MAX_PAGE_ZOOM_PCT: u16 = 300;
pub const DEFAULT_PAGE_ZOOM_PCT: u16 = 100;
pub(crate) const MAX_EMBEDDED_VIEW_DIM: i32 = 4096;
pub(crate) const HROS_HTTP_FLAG_OMIT_CREDENTIALS: u32 = 1 << 1;
pub(crate) const HROS_HTTP_FLAG_TOP_LEVEL_SAFE_NAV: u32 = 1 << 2;

/// Clamps a requested page zoom percentage into [`MIN_PAGE_ZOOM_PCT`]..=[`MAX_PAGE_ZOOM_PCT`].
#[inline]
pub const fn clamp_page_zoom_pct(raw_pct: i32) -> u16 {
    if raw_pct <= MIN_PAGE_ZOOM_PCT as i32 {
        MIN_PAGE_ZOOM_PCT
    } else if raw_pct >= MAX_PAGE_ZOOM_PCT as i32 {
        MAX_PAGE_ZOOM_PCT
    } else {
        raw_pct as u16
    }
}

/// Returns `true` when `origin` names the privileged `about:desktop` shell document.
#[inline]
pub(crate) fn is_desktop_shell_origin(origin: Option<&str>) -> bool {
    origin.is_some_and(|u| u.trim().eq_ignore_ascii_case("about:desktop"))
}

/// Extracts the bare host (without scheme, port, or path) from an `http://` or `https://` origin.
/// Non-tuple origins (`about:desktop`, `"null"`, `""`, `file://`) return `""` so user-typed
/// omnibox navigations allow `SameSite=Strict` while cross-site page requests supply their host.
pub fn extract_http_initiator_host(origin: &str) -> &str {
    let trimmed = origin.trim();
    let rest = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        &trimmed[8..]
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        &trimmed[7..]
    } else {
        return "";
    };
    let Some(authority) = rest.split(['/', '?', '#']).next() else {
        return "";
    };
    let Some(host_port) = authority.rsplit('@').next() else {
        return "";
    };
    if host_port.starts_with('[') {
        match host_port.find(']') {
            Some(end) => &host_port[..=end],
            None => "",
        }
    } else {
        match host_port.split(':').next() {
            Some(h) => h,
            None => "",
        }
    }
}

/// Screen-space rectangle in physical framebuffer pixels (`width > 0 && height > 0` when valid).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ScreenRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl ScreenRect {
    #[inline]
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self {
            x,
            y,
            width,
            height,
        }
    }

    #[inline]
    pub const fn is_valid(&self) -> bool {
        self.width > 0 && self.height > 0
    }

    #[inline]
    pub const fn right(&self) -> i32 {
        self.x.saturating_add(self.width)
    }

    #[inline]
    pub const fn bottom(&self) -> i32 {
        self.y.saturating_add(self.height)
    }

    #[inline]
    pub const fn contains_point(&self, px: i32, py: i32) -> bool {
        self.is_valid() && px >= self.x && py >= self.y && px < self.right() && py < self.bottom()
    }

    #[inline]
    pub const fn intersects(&self, other: &ScreenRect) -> bool {
        self.is_valid()
            && other.is_valid()
            && self.x < other.right()
            && self.right() > other.x
            && self.y < other.bottom()
            && self.bottom() > other.y
    }

    pub const fn clamp_to_bounds(&self, max_w: i32, max_h: i32) -> Option<ScreenRect> {
        if !self.is_valid() || max_w <= 0 || max_h <= 0 {
            return None;
        }
        let x0 = if self.x < 0 { 0 } else { self.x };
        let y0 = if self.y < 0 { 0 } else { self.y };
        let x1 = if self.right() > max_w {
            max_w
        } else {
            self.right()
        };
        let y1 = if self.bottom() > max_h {
            max_h
        } else {
            self.bottom()
        };
        if x1 > x0 && y1 > y0 {
            Some(ScreenRect::new(x0, y0, x1 - x0, y1 - y0))
        } else {
            None
        }
    }
}

/// Computes the sorted, disjoint visible X intervals `[start, end)` remaining from `[x0, x1)`
/// on scanline `y` after subtracting every occluding rectangle covering row `y`.
pub fn subtract_occluders_on_row(
    x0: i32,
    x1: i32,
    y: i32,
    occluders: &[ScreenRect],
) -> Vec<(i32, i32)> {
    if x1 <= x0 {
        return Vec::new();
    }
    let mut blocked: Vec<(i32, i32)> = Vec::new();
    for occ in occluders {
        if !occ.is_valid() || y < occ.y || y >= occ.bottom() {
            continue;
        }
        let bx0 = occ.x.max(x0);
        let bx1 = occ.right().min(x1);
        if bx1 > bx0 {
            blocked.push((bx0, bx1));
        }
    }
    if blocked.is_empty() {
        return vec![(x0, x1)];
    }
    blocked.sort_unstable_by_key(|span| span.0);
    let mut visible = Vec::with_capacity(blocked.len() + 1);
    let mut cursor = x0;
    for (bx0, bx1) in blocked {
        if bx0 > cursor {
            visible.push((cursor, bx0));
        }
        if bx1 > cursor {
            cursor = bx1;
        }
        if cursor >= x1 {
            break;
        }
    }
    if cursor < x1 {
        visible.push((cursor, x1));
    }
    visible
}

/// Returns `true` when `(px, py)` hits the active embedded browser pane without hitting any
/// overlapping higher-z-index desktop window, menu, or popup.
#[inline]
pub fn point_hits_unoccluded_pane(
    visible: bool,
    rect: ScreenRect,
    occluders: &[ScreenRect],
    px: i32,
    py: i32,
) -> bool {
    visible
        && rect.contains_point(px, py)
        && !occluders.iter().any(|occ| occ.contains_point(px, py))
}

/// Returns `true` for global desktop/chrome keyboard shortcuts that must always stay routed to
/// `about:desktop` (`F5`, `F6`, `Alt+F1..F12`, `Alt+Left/Right`, `Alt/Ctrl+Tab`, `Alt+D`,
/// `Ctrl+L/T/W/R/F`, `Ctrl++/=/-/_/0`, `Meta+*`).
pub const fn is_shell_reserved_key(event_type: u32, arg1: i32, arg2: i32) -> bool {
    let has_ctrl = (arg2 & MOD_CTRL) != 0;
    let has_alt = (arg2 & MOD_ALT) != 0;
    let has_meta = (arg2 & MOD_META) != 0;
    if has_meta {
        return true;
    }
    match event_type {
        7 => has_alt || has_ctrl,
        13 => {
            if arg1 == NAMED_KEY_F5 || arg1 == NAMED_KEY_F6 {
                return true;
            }
            if has_alt
                && ((arg1 >= NAMED_KEY_F1 && arg1 <= NAMED_KEY_F12)
                    || arg1 == NAMED_KEY_ARROW_LEFT
                    || arg1 == NAMED_KEY_ARROW_RIGHT)
            {
                return true;
            }
            false
        }
        4 => {
            let lower = (arg1 as u8).to_ascii_lowercase();
            (has_ctrl
                && matches!(
                    lower,
                    b'l' | b't' | b'w' | b'r' | b'f' | b'+' | b'=' | b'-' | b'_' | b'0'
                ))
                || (has_alt && lower == b'd')
        }
        _ => false,
    }
}

/// Returns `true` for reserved shell shortcuts that must transfer keyboard focus back to
/// `about:desktop` (`F6`, `Ctrl+L/F/T`, `Alt+D`, `Alt/Ctrl+Tab`, `Alt+F1..F12`).
pub const fn is_shell_focus_reclaiming_key(event_type: u32, arg1: i32, arg2: i32) -> bool {
    let has_ctrl = (arg2 & MOD_CTRL) != 0;
    let has_alt = (arg2 & MOD_ALT) != 0;
    match event_type {
        7 => has_alt || has_ctrl,
        13 => arg1 == NAMED_KEY_F6 || (has_alt && arg1 >= NAMED_KEY_F1 && arg1 <= NAMED_KEY_F12),
        4 => {
            let lower = (arg1 as u8).to_ascii_lowercase();
            (has_ctrl && matches!(lower, b'l' | b'f' | b't')) || (has_alt && lower == b'd')
        }
        _ => false,
    }
}

/// Strongly-typed command drained from `about:desktop` (`window.__hros_drain_browser_cmds()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeBrowserCmd {
    Navigate {
        tab_id: String,
        url: String,
    },
    SetLayout {
        tab_id: String,
        visible: bool,
        rect: ScreenRect,
        occluders: Vec<ScreenRect>,
    },
    GoBack {
        tab_id: String,
    },
    GoForward {
        tab_id: String,
    },
    Reload {
        tab_id: String,
    },
    Stop {
        tab_id: String,
    },
    CloseTab {
        tab_id: String,
    },
    ClearCookies {
        tab_id: String,
        site_only: bool,
    },
    SetFocus {
        focused: bool,
    },
    SetZoom {
        tab_id: String,
        zoom_pct: u16,
    },
}

fn parse_rect(parser: &mut JsonByteParser<'_>) -> Option<ScreenRect> {
    if parser.peek()? != b'{' {
        return None;
    }
    parser.pos += 1;
    let mut rect = ScreenRect::default();
    if parser.peek()? == b'}' {
        parser.pos += 1;
        return Some(rect);
    }
    loop {
        let key = parser.parse_str()?;
        if parser.peek()? != b':' {
            return None;
        }
        parser.pos += 1;
        match key.as_str() {
            "x" => rect.x = parser.parse_i32()?,
            "y" => rect.y = parser.parse_i32()?,
            "w" | "width" => rect.width = parser.parse_i32()?,
            "h" | "height" => rect.height = parser.parse_i32()?,
            _ => parser.skip_value()?,
        }
        match parser.peek()? {
            b'}' => {
                parser.pos += 1;
                return Some(rect);
            }
            b',' => parser.pos += 1,
            _ => return None,
        }
    }
}

fn parse_rect_array(parser: &mut JsonByteParser<'_>) -> Option<Vec<ScreenRect>> {
    if parser.peek()? != b'[' {
        return None;
    }
    parser.pos += 1;
    let mut rects = Vec::new();
    if parser.peek()? == b']' {
        parser.pos += 1;
        return Some(rects);
    }
    loop {
        let r = parse_rect(parser)?;
        if r.is_valid() && rects.len() < MAX_OCCLUDER_RECTS {
            rects.push(r);
        }
        match parser.peek()? {
            b']' => {
                parser.pos += 1;
                return Some(rects);
            }
            b',' => parser.pos += 1,
            _ => return None,
        }
    }
}

fn parse_single_browser_cmd(parser: &mut JsonByteParser<'_>) -> Option<NativeBrowserCmd> {
    if parser.peek()? != b'{' {
        return None;
    }
    parser.pos += 1;
    let mut op = String::new();
    let mut tab_id = String::new();
    let mut url = String::new();
    let mut visible = false;
    let mut focused = false;
    let mut site_only = false;
    let mut zoom_pct: Option<i32> = None;
    let mut rect = ScreenRect::default();
    let mut occluders = Vec::new();
    if parser.peek()? == b'}' {
        parser.pos += 1;
        return None;
    }
    loop {
        let key = parser.parse_str()?;
        if parser.peek()? != b':' {
            return None;
        }
        parser.pos += 1;
        match key.as_str() {
            "op" => op = parser.parse_optional_str()?,
            "tabId" => tab_id = parser.parse_optional_str()?,
            "url" => url = parser.parse_optional_str()?,
            "visible" => visible = parser.parse_bool()?,
            "focused" => focused = parser.parse_bool()?,
            "siteOnly" => site_only = parser.parse_bool()?,
            "zoomPct" => zoom_pct = Some(parser.parse_i32()?),
            "rect" => rect = parse_rect(parser)?,
            "occluders" => occluders = parse_rect_array(parser)?,
            _ => parser.skip_value()?,
        }
        match parser.peek()? {
            b'}' => {
                parser.pos += 1;
                break;
            }
            b',' => parser.pos += 1,
            _ => return None,
        }
    }
    match op.as_str() {
        "navigate" if !tab_id.is_empty() && !url.is_empty() => {
            Some(NativeBrowserCmd::Navigate { tab_id, url })
        }
        "layout" => Some(NativeBrowserCmd::SetLayout {
            tab_id,
            visible,
            rect,
            occluders,
        }),
        "back" if !tab_id.is_empty() => Some(NativeBrowserCmd::GoBack { tab_id }),
        "forward" if !tab_id.is_empty() => Some(NativeBrowserCmd::GoForward { tab_id }),
        "reload" if !tab_id.is_empty() => Some(NativeBrowserCmd::Reload { tab_id }),
        "stop" if !tab_id.is_empty() => Some(NativeBrowserCmd::Stop { tab_id }),
        "closeTab" if !tab_id.is_empty() => Some(NativeBrowserCmd::CloseTab { tab_id }),
        "clearCookies" if !tab_id.is_empty() => {
            Some(NativeBrowserCmd::ClearCookies { tab_id, site_only })
        }
        "focus" => Some(NativeBrowserCmd::SetFocus { focused }),
        "setZoom" if !tab_id.is_empty() => zoom_pct.map(|raw| NativeBrowserCmd::SetZoom {
            tab_id,
            zoom_pct: clamp_page_zoom_pct(raw),
        }),
        _ => None,
    }
}

/// Parses a JSON array of [`NativeBrowserCmd`]s drained from `about:desktop`.
pub fn parse_native_browser_cmds(raw: &[u8]) -> Option<Vec<NativeBrowserCmd>> {
    let mut parser = JsonByteParser::new(raw);
    if parser.peek()? != b'[' {
        return None;
    }
    parser.pos += 1;
    let mut cmds = Vec::new();
    if parser.peek()? == b']' {
        return Some(cmds);
    }
    loop {
        if let Some(cmd) = parse_single_browser_cmd(&mut parser) {
            cmds.push(cmd);
        }
        match parser.peek()? {
            b']' => return Some(cmds),
            b',' => parser.pos += 1,
            _ => return None,
        }
    }
}

static PENDING_TOP_NAV_ERRORS: Mutex<Vec<(String, String, String)>> = Mutex::new(Vec::new());

/// Records a failed top-level HTTP/HTTPS navigation for `webview_tag` (e.g. TLS cert rejection).
pub(crate) fn record_top_level_nav_error(webview_tag: &str, failed_url: &str, detail: &str) {
    if webview_tag.is_empty() || webview_tag == "wv:none" {
        return;
    }
    let mut guard = crate::lock_mutex_unpoisoned(&PENDING_TOP_NAV_ERRORS);
    if guard.len() >= MAX_PENDING_NAV_ERRORS {
        guard.remove(0);
    }
    guard.push((
        String::from(webview_tag),
        String::from(failed_url),
        String::from(detail),
    ));
}

pub(crate) fn format_native_state_callback_js(
    tab_id: &str,
    url: &str,
    title: &str,
    loading: bool,
    can_back: bool,
    can_fwd: bool,
    cookies: usize,
    error: &str,
) -> String {
    format!(
        "if(typeof window!=='undefined'&&window.__hros_on_native_browser_state){{window.__hros_on_native_browser_state({{\"tabId\":{},\"url\":{},\"title\":{},\"loading\":{},\"canBack\":{},\"canForward\":{},\"cookies\":{},\"error\":{}}});}}",
        json_escape(tab_id),
        json_escape(url),
        json_escape(title),
        loading,
        can_back,
        can_fwd,
        cookies,
        json_escape(error),
    )
}

pub(crate) fn format_native_evicted_callback_js(tab_id: &str) -> String {
    format!(
        "if(typeof window!=='undefined'&&window.__hros_on_native_browser_evicted){{window.__hros_on_native_browser_evicted({});}}",
        json_escape(tab_id),
    )
}

#[cfg(not(test))]
mod runtime;
#[cfg(not(test))]
pub(crate) use runtime::{
    read_last_net_fetch_error_message, read_local_vfs_url, send_raw_http_request_partitioned,
    sync_script_cookie_to_libc, EmbeddedBrowserManager,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtract_occluders_handles_empty_middle_overlap_and_full_cover() {
        let row_empty = subtract_occluders_on_row(100, 800, 200, &[]);
        assert_eq!(row_empty, vec![(100, 800)]);

        let occs = [
            ScreenRect::new(250, 180, 120, 60),
            ScreenRect::new(340, 190, 100, 40),
            ScreenRect::new(600, 150, 80, 30), // does not cover y=200
        ];
        assert_eq!(
            subtract_occluders_on_row(100, 800, 200, &occs),
            vec![(100, 250), (440, 800)]
        );

        let full = [ScreenRect::new(0, 0, 900, 600)];
        assert!(subtract_occluders_on_row(100, 800, 200, &full).is_empty());
    }

    #[test]
    fn point_hit_and_reserved_hotkeys_enforce_chrome_precedence() {
        let pane = ScreenRect::new(80, 140, 700, 420);
        let modal = [ScreenRect::new(200, 200, 200, 150)];
        assert!(point_hits_unoccluded_pane(true, pane, &modal, 120, 160));
        assert!(!point_hits_unoccluded_pane(true, pane, &modal, 250, 250));
        assert!(!point_hits_unoccluded_pane(false, pane, &modal, 120, 160));

        assert!(is_shell_reserved_key(13, NAMED_KEY_F6, 0));
        assert!(is_shell_reserved_key(13, NAMED_KEY_F5, 0));
        assert!(is_shell_reserved_key(13, NAMED_KEY_ARROW_LEFT, MOD_ALT));
        assert!(is_shell_reserved_key(13, NAMED_KEY_F1 + 6, MOD_ALT));
        assert!(is_shell_reserved_key(4, b't' as i32, MOD_CTRL));
        assert!(is_shell_reserved_key(4, b'l' as i32, MOD_CTRL));
        assert!(is_shell_reserved_key(4, b'd' as i32, MOD_ALT));
        assert!(is_shell_reserved_key(7, 0, MOD_ALT));
        assert!(is_shell_reserved_key(7, 0, MOD_CTRL));
        assert!(!is_shell_reserved_key(7, 0, 0));
        assert!(!is_shell_reserved_key(4, b'a' as i32, 0));
        assert!(!is_shell_reserved_key(13, NAMED_KEY_ARROW_LEFT, 0));

        assert!(is_shell_focus_reclaiming_key(13, NAMED_KEY_F6, 0));
        assert!(is_shell_focus_reclaiming_key(13, NAMED_KEY_F1 + 6, MOD_ALT));
        assert!(is_shell_focus_reclaiming_key(4, b'l' as i32, MOD_CTRL));
        assert!(is_shell_focus_reclaiming_key(4, b'f' as i32, MOD_CTRL));
        assert!(is_shell_focus_reclaiming_key(4, b't' as i32, MOD_CTRL));
        assert!(is_shell_focus_reclaiming_key(4, b'd' as i32, MOD_ALT));
        assert!(is_shell_focus_reclaiming_key(7, 0, MOD_ALT));
        assert!(is_shell_focus_reclaiming_key(7, 0, MOD_CTRL));
        assert!(!is_shell_focus_reclaiming_key(13, NAMED_KEY_F5, 0));
        assert!(!is_shell_focus_reclaiming_key(
            13,
            NAMED_KEY_ARROW_LEFT,
            MOD_ALT
        ));

        assert_eq!(
            extract_http_initiator_host("https://Evil.Example:8443/path"),
            "Evil.Example"
        );
        assert_eq!(extract_http_initiator_host("http://[::1]:8080/a"), "[::1]");
        assert_eq!(extract_http_initiator_host("about:desktop"), "");
        assert_eq!(extract_http_initiator_host("null"), "");
        assert_eq!(extract_http_initiator_host("file:///mnt/exfat/a.html"), "");
        assert!(is_desktop_shell_origin(Some("about:desktop")));
        assert!(!is_desktop_shell_origin(Some("https://example.org/")));
        assert!(format_native_evicted_callback_js("tab-9")
            .contains("__hros_on_native_browser_evicted(\"tab-9\")"));
    }

    #[test]
    fn parse_native_browser_cmds_round_trips_all_variants() {
        let raw = br#"[
            {"op":"layout","tabId":"tab-1","visible":true,"rect":{"x":88,"y":142,"w":704,"h":416},"occluders":[{"x":300,"y":100,"w":220,"h":180}]},
            {"op":"navigate","tabId":"tab-1","url":"https://www.rust-lang.org/"},
            {"op":"clearCookies","tabId":"tab-1","siteOnly":true},
            {"op":"back","tabId":"tab-1"},
            {"op":"forward","tabId":"tab-1"},
            {"op":"reload","tabId":"tab-1"},
            {"op":"stop","tabId":"tab-1"},
            {"op":"closeTab","tabId":"tab-1"},
            {"op":"focus","focused":false}
        ]"#;
        let parsed = parse_native_browser_cmds(raw).expect("valid command batch");
        assert_eq!(parsed.len(), 9);
        assert_eq!(
            parsed[0],
            NativeBrowserCmd::SetLayout {
                tab_id: String::from("tab-1"),
                visible: true,
                rect: ScreenRect::new(88, 142, 704, 416),
                occluders: vec![ScreenRect::new(300, 100, 220, 180)],
            }
        );
        assert_eq!(
            parsed[1],
            NativeBrowserCmd::Navigate {
                tab_id: String::from("tab-1"),
                url: String::from("https://www.rust-lang.org/"),
            }
        );
        assert_eq!(
            parsed[2],
            NativeBrowserCmd::ClearCookies {
                tab_id: String::from("tab-1"),
                site_only: true,
            }
        );
        assert_eq!(parsed[8], NativeBrowserCmd::SetFocus { focused: false });
    }

    #[test]
    fn rect_clamp_intersects_nav_errors_and_state_callback_js() {
        assert_eq!(MAX_EMBEDDED_BROWSER_TABS, 8);
        assert_eq!(MAX_EMBEDDED_VIEW_DIM, 4096);
        assert_eq!(HROS_HTTP_FLAG_OMIT_CREDENTIALS, 2);
        assert_eq!(HROS_HTTP_FLAG_TOP_LEVEL_SAFE_NAV, 4);
        let a = ScreenRect::new(-10, 20, 120, 100);
        assert_eq!(
            a.clamp_to_bounds(80, 100),
            Some(ScreenRect::new(0, 20, 80, 80))
        );
        assert_eq!(
            ScreenRect::new(90, 90, 20, 20).clamp_to_bounds(80, 80),
            None
        );
        assert!(a.intersects(&ScreenRect::new(50, 50, 10, 10)));
        assert!(!a.intersects(&ScreenRect::new(200, 200, 10, 10)));

        record_top_level_nav_error("wv:none", "https://ignored.example/", "ignored");
        for i in 0..(MAX_PENDING_NAV_ERRORS + 2) {
            record_top_level_nav_error("wv:test", "https://info.cern.ch/", &format!("err-{i}"));
        }
        let drained = {
            let mut g = crate::lock_mutex_unpoisoned(&PENDING_TOP_NAV_ERRORS);
            core::mem::take(&mut *g)
        };
        assert_eq!(drained.len(), MAX_PENDING_NAV_ERRORS);
        assert_eq!(drained.last().map(|e| e.2.as_str()), Some("err-33"));

        let js = format_native_state_callback_js(
            "tab-1",
            "https://rust-lang.org/",
            "Rust",
            false,
            true,
            false,
            3,
            "",
        );
        assert!(js.contains("\"tabId\":\"tab-1\""));
        assert!(js.contains("\"url\":\"https://rust-lang.org/\""));
        assert!(js.contains("\"cookies\":3"));
    }

    #[test]
    fn set_zoom_cmd_parsing_clamping_rejection_and_reserved_shortcuts() {
        assert_eq!(MIN_PAGE_ZOOM_PCT, 25);
        assert_eq!(MAX_PAGE_ZOOM_PCT, 300);
        assert_eq!(DEFAULT_PAGE_ZOOM_PCT, 100);

        let raw = br#"[
            {"op":"setZoom","tabId":"tab-1","zoomPct":125},
            {"op":"setZoom","tabId":"tab-low","zoomPct":10},
            {"op":"setZoom","tabId":"tab-neg","zoomPct":-50},
            {"op":"setZoom","tabId":"tab-high","zoomPct":500},
            {"op":"setZoom","tabId":"tab-missing-zoom"},
            {"op":"setZoom","zoomPct":150},
            {"op":"setZoom","tabId":"","zoomPct":150}
        ]"#;
        let parsed = parse_native_browser_cmds(raw).expect("valid batch with skipped invalid cmds");
        assert_eq!(
            parsed,
            vec![
                NativeBrowserCmd::SetZoom {
                    tab_id: String::from("tab-1"),
                    zoom_pct: 125,
                },
                NativeBrowserCmd::SetZoom {
                    tab_id: String::from("tab-low"),
                    zoom_pct: MIN_PAGE_ZOOM_PCT,
                },
                NativeBrowserCmd::SetZoom {
                    tab_id: String::from("tab-neg"),
                    zoom_pct: MIN_PAGE_ZOOM_PCT,
                },
                NativeBrowserCmd::SetZoom {
                    tab_id: String::from("tab-high"),
                    zoom_pct: MAX_PAGE_ZOOM_PCT,
                },
            ]
        );
        assert_eq!(
            parse_native_browser_cmds(br#"[{"op":"setZoom","tabId":"tab-1","zoomPct":"bad"}]"#),
            None
        );

        for ch in [b'+', b'=', b'-', b'_', b'0'] {
            assert!(is_shell_reserved_key(4, i32::from(ch), MOD_CTRL));
            assert!(!is_shell_reserved_key(4, i32::from(ch), 0));
            assert!(!is_shell_focus_reclaiming_key(4, i32::from(ch), MOD_CTRL));
        }
    }
}
