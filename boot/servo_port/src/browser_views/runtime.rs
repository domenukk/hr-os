use std::{
    cell::Cell,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use dpi::PhysicalSize;
use servo::{
    Cursor, DeviceIntPoint, DeviceIntRect, DeviceIntSize, DevicePoint, JSValue, LoadStatus,
    NavigationRequest, RenderingContext, ScreenGeometry, WebView, WebViewBuilder, WebViewDelegate,
};
use url::Url;

use super::*;
use crate::{
    ensure_context_current,
    input::dispatch_translated_input_to_webview,
    lock_mutex_unpoisoned,
    rendering_context::{FrameDamageRect, HrOsRenderingContext, MAX_FRAME_DAMAGE_RECTS},
    serial_log, TabData, ACTIVE_CURSOR_KIND, INPUT_ACTIVITY_TICKS,
};

extern "C" {
    fn hr_cookie_jar_clear_partition(prefix_ptr: *const u8, prefix_len: usize) -> usize;
    fn hr_cookie_jar_count_partition(prefix_ptr: *const u8, prefix_len: usize) -> usize;
    fn hr_cookie_jar_set_script_cookie(
        partition_ptr: *const u8,
        partition_len: usize,
        host_ptr: *const u8,
        host_len: usize,
        path_ptr: *const u8,
        path_len: usize,
        is_https: i32,
        cookie_ptr: *const u8,
        cookie_len: usize,
    ) -> i32;
}

fn log_eval_js_error(tag: &'static str, res: Result<JSValue, servo::JavaScriptEvaluationError>) {
    if let Err(err) = res {
        unsafe {
            serial_log(format!("[SERVO-VIEW] {tag} eval error: {err:?}").as_bytes());
        }
    }
}

pub(crate) struct ContentViewDelegate {
    pub(crate) needs_composite: Arc<AtomicBool>,
    pub(crate) load_complete: Arc<AtomicBool>,
    pub(crate) animating: Arc<AtomicBool>,
    pub(crate) viewport: Cell<PhysicalSize<u32>>,
    pub(crate) current_url: Mutex<String>,
    pub(crate) page_title: Mutex<String>,
    pub(crate) display_url_override: Mutex<Option<String>>,
    pub(crate) active_site_partition: Mutex<String>,
}

impl WebViewDelegate for ContentViewDelegate {
    fn screen_geometry(&self, _webview: WebView) -> Option<ScreenGeometry> {
        let vp = self.viewport.get();
        let size = DeviceIntSize::new(vp.width as i32, vp.height as i32);
        Some(ScreenGeometry {
            size,
            available_size: size,
            window_rect: DeviceIntRect::from_origin_and_size(DeviceIntPoint::zero(), size),
        })
    }

    fn request_navigation(&self, _webview: WebView, navigation_request: NavigationRequest) {
        let url_str = navigation_request.url.as_str();
        let scheme = navigation_request.url.scheme();
        let scheme_ok = matches!(scheme, "http" | "https")
            || scheme == crate::internal_protocol::INTERNAL_DOC_SCHEME
            || url_str == "about:blank";
        if scheme_ok && !crate::html_loader::is_kernel_privileged_api_url(url_str) {
            navigation_request.allow();
        } else {
            unsafe {
                serial_log(
                    format!("[SERVO-SEC] Denied embedded WebView navigation: {url_str}").as_bytes(),
                );
            }
            navigation_request.deny();
        }
    }

    fn notify_url_changed(&self, webview: WebView, url: Url) {
        let url_str = url.as_str();
        servo::set_bare_metal_webview_top_url(webview.id(), url_str);
        let site = servo::canonical_bare_metal_cookie_site(url_str);
        *lock_mutex_unpoisoned(&self.active_site_partition) = site;
        if url.scheme() == crate::internal_protocol::INTERNAL_DOC_SCHEME {
            if let Some(ref disp) = *lock_mutex_unpoisoned(&self.display_url_override) {
                *lock_mutex_unpoisoned(&self.current_url) = disp.clone();
                return;
            }
        } else {
            *lock_mutex_unpoisoned(&self.display_url_override) = None;
        }
        *lock_mutex_unpoisoned(&self.current_url) = String::from(url_str);
    }

    fn notify_page_title_changed(&self, _webview: WebView, title: Option<String>) {
        *lock_mutex_unpoisoned(&self.page_title) = match title {
            Some(t) => t,
            None => String::new(),
        };
    }

    fn notify_new_frame_ready(&self, _webview: WebView) {
        self.needs_composite.store(true, Ordering::Release);
    }

    fn notify_animating_changed(&self, _webview: WebView, animating: bool) {
        self.animating.store(animating, Ordering::Release);
    }

    fn notify_cursor_changed(&self, _webview: WebView, cursor: Cursor) {
        ACTIVE_CURSOR_KIND.store(cursor as u8, Ordering::Release);
        self.needs_composite.store(true, Ordering::Release);
    }

    fn notify_load_status_changed(&self, _webview: WebView, status: LoadStatus) {
        self.load_complete
            .store(status == LoadStatus::Complete, Ordering::Release);
        if status == LoadStatus::Complete {
            self.needs_composite.store(true, Ordering::Release);
            let url = lock_mutex_unpoisoned(&self.current_url).clone();
            unsafe {
                serial_log(format!("[SERVO-VIEW] LoadComplete url={url}").as_bytes());
            }
        }
    }
}

pub(crate) struct BrowserContentView {
    pub(crate) tab_key: String,
    pub(crate) webview: WebView,
    pub(crate) webview_tag: String,
    pub(crate) partition_prefix: String,
    pub(crate) rendering_context: Rc<HrOsRenderingContext>,
    pub(crate) delegate: Rc<ContentViewDelegate>,
    pub(crate) last_pushed_url: String,
    pub(crate) last_pushed_title: String,
    pub(crate) last_pushed_loading: bool,
    pub(crate) last_pushed_can_back: bool,
    pub(crate) last_pushed_can_fwd: bool,
    pub(crate) last_pushed_cookies: usize,
    pub(crate) pending_error: String,
    pub(crate) has_painted_frame: bool,
    pub(crate) content_dirty: bool,
    pub(crate) zoom_pct: u16,
}

pub(crate) struct EmbeddedBrowserManager {
    views: Vec<BrowserContentView>,
    pending_zooms: Vec<(String, u16)>,
    active_tab_key: Option<String>,
    visible: bool,
    viewport_rect: ScreenRect,
    prev_visible_rect: Option<ScreenRect>,
    occluders: Vec<ScreenRect>,
    content_focused: bool,
    pointer_captured: bool,
    geometry_dirty: bool,
    evicted_tabs: Vec<String>,
    pending_cmds: Arc<Mutex<Vec<NativeBrowserCmd>>>,
    cmd_drain_in_flight: Arc<AtomicBool>,
}

impl EmbeddedBrowserManager {
    pub(crate) fn new() -> Self {
        Self {
            views: Vec::new(),
            pending_zooms: Vec::new(),
            active_tab_key: None,
            visible: false,
            viewport_rect: ScreenRect::new(0, 0, 716, 430),
            prev_visible_rect: None,
            occluders: Vec::new(),
            content_focused: false,
            pointer_captured: false,
            geometry_dirty: false,
            evicted_tabs: Vec::new(),
            pending_cmds: Arc::new(Mutex::new(Vec::new())),
            cmd_drain_in_flight: Arc::new(AtomicBool::new(false)),
        }
    }

    fn take_pending_zoom(&mut self, tab_id: &str) -> u16 {
        match self.pending_zooms.iter().position(|(id, _)| id == tab_id) {
            Some(idx) => self.pending_zooms.remove(idx).1,
            None => DEFAULT_PAGE_ZOOM_PCT,
        }
    }

    fn set_pending_zoom(&mut self, tab_id: String, zoom_pct: u16) {
        if let Some(entry) = self.pending_zooms.iter_mut().find(|(id, _)| id == &tab_id) {
            entry.1 = zoom_pct;
            return;
        }
        if self.pending_zooms.len() >= MAX_EMBEDDED_BROWSER_TABS * 2 {
            self.pending_zooms.remove(0);
        }
        self.pending_zooms.push((tab_id, zoom_pct));
    }

    fn active_view(&self) -> Option<&BrowserContentView> {
        let key = self.active_tab_key.as_deref()?;
        self.views.iter().find(|v| v.tab_key == key)
    }

    fn active_view_mut(&mut self) -> Option<&mut BrowserContentView> {
        let key = self.active_tab_key.clone()?;
        self.views.iter_mut().find(|v| v.tab_key == key)
    }

    pub(crate) fn is_active_loading_or_animating(&self) -> bool {
        self.active_view().is_some_and(|v| {
            !v.delegate.load_complete.load(Ordering::Acquire)
                || v.webview.animating()
                || v.delegate.animating.load(Ordering::Acquire)
                || v.delegate.needs_composite.load(Ordering::Acquire)
        })
    }

    pub(crate) fn any_needs_composite(&self) -> bool {
        self.geometry_dirty
            || self.active_view().is_some_and(|v| {
                v.delegate.needs_composite.load(Ordering::Acquire) || v.content_dirty
            })
    }

    pub(crate) fn schedule_cmd_drain_if_desktop(
        &self,
        tab0: &TabData,
        active_origin: Option<&str>,
    ) {
        let is_desktop =
            active_origin.is_some_and(|u| u.trim().eq_ignore_ascii_case("about:desktop"));
        if !is_desktop || self.cmd_drain_in_flight.swap(true, Ordering::AcqRel) {
            return;
        }
        let in_flight = Arc::clone(&self.cmd_drain_in_flight);
        let queue = Arc::clone(&self.pending_cmds);
        tab0.webview.evaluate_javascript(
            "if(typeof window!=='undefined'){window.__hros_native_webview_host=true;window.__hros_drain_browser_cmds?window.__hros_drain_browser_cmds():'';}else{'';}",
            move |res| {
                in_flight.store(false, Ordering::Release);
                match res {
                    Ok(JSValue::String(json_str)) => {
                        if !json_str.is_empty() && json_str != "[]" && json_str != "null" {
                            match parse_native_browser_cmds(json_str.as_bytes()) {
                                Some(cmds) if !cmds.is_empty() => {
                                    lock_mutex_unpoisoned(&queue).extend(cmds);
                                }
                                Some(_) => {}
                                None => unsafe {
                                    serial_log(
                                        b"[SERVO-VIEW] malformed native browser command JSON dropped",
                                    );
                                },
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => unsafe {
                        serial_log(
                            format!("[SERVO-VIEW] drain_browser_cmds eval error: {:?}", err)
                                .as_bytes(),
                        );
                    },
                }
            },
        );
    }

    fn ensure_or_spawn_view(
        &mut self,
        servo: &servo::Servo,
        tab_id: &str,
        initial_url: Url,
        display_url: String,
        display_override: Option<String>,
    ) -> (usize, bool) {
        if let Some(idx) = self.views.iter().position(|v| v.tab_key == tab_id) {
            return (idx, false);
        }
        if self.views.len() >= MAX_EMBEDDED_BROWSER_TABS {
            let evict_idx = match self
                .views
                .iter()
                .position(|v| self.active_tab_key.as_deref() != Some(v.tab_key.as_str()))
            {
                Some(idx) => idx,
                None => 0,
            };
            let evicted = self.views.remove(evict_idx);
            self.pending_zooms.retain(|(id, _)| id != &evicted.tab_key);
            Self::purge_cookie_partition(&evicted.partition_prefix, true);
            evicted.webview.hide();
            evicted.webview.set_focused(false);
            if !self.evicted_tabs.contains(&evicted.tab_key) {
                self.evicted_tabs.push(evicted.tab_key);
            }
        }
        let w = self.viewport_rect.width.clamp(320, MAX_EMBEDDED_VIEW_DIM) as u32;
        let h = self.viewport_rect.height.clamp(180, MAX_EMBEDDED_VIEW_DIM) as u32;
        let size = PhysicalSize::new(w, h);
        let ctx = Rc::new(HrOsRenderingContext::new_offscreen(size));
        let site_key = servo::canonical_bare_metal_cookie_site(initial_url.as_str());
        let delegate = Rc::new(ContentViewDelegate {
            needs_composite: Arc::new(AtomicBool::new(false)),
            load_complete: Arc::new(AtomicBool::new(false)),
            animating: Arc::new(AtomicBool::new(false)),
            viewport: Cell::new(size),
            current_url: Mutex::new(display_url),
            page_title: Mutex::new(String::new()),
            display_url_override: Mutex::new(display_override),
            active_site_partition: Mutex::new(site_key),
        });
        let webview = WebViewBuilder::new(servo, ctx.clone() as Rc<dyn RenderingContext>)
            .delegate(delegate.clone())
            .url(initial_url)
            .build();
        webview.resize(size);
        let zoom_pct = self.take_pending_zoom(tab_id);
        if zoom_pct != DEFAULT_PAGE_ZOOM_PCT {
            webview.set_page_zoom(f32::from(zoom_pct) / 100.0);
        }
        let partition_prefix = servo::webview_cookie_partition_prefix(webview.id());
        let webview_tag = partition_prefix.trim_end_matches('|').to_owned();
        unsafe {
            serial_log(
                format!(
                    "[SERVO-VIEW] Spawned isolated WebView tab={} jar={} size={}x{}",
                    tab_id, webview_tag, w, h
                )
                .as_bytes(),
            );
        }
        self.views.push(BrowserContentView {
            tab_key: String::from(tab_id),
            webview,
            webview_tag,
            partition_prefix,
            rendering_context: ctx,
            delegate,
            last_pushed_url: String::new(),
            last_pushed_title: String::new(),
            last_pushed_loading: false,
            last_pushed_can_back: false,
            last_pushed_can_fwd: false,
            last_pushed_cookies: 0,
            pending_error: String::new(),
            has_painted_frame: false,
            content_dirty: false,
            zoom_pct,
        });
        (self.views.len() - 1, true)
    }

    fn purge_cookie_partition(prefix: &str, drop_webview_url: bool) {
        if prefix.is_empty() {
            return;
        }
        let servo_cleared = servo::clear_bare_metal_cookie_partition(prefix, drop_webview_url);
        let libc_cleared = unsafe { hr_cookie_jar_clear_partition(prefix.as_ptr(), prefix.len()) };
        if servo_cleared > 0 || libc_cleared > 0 {
            unsafe {
                serial_log(
                    format!(
                        "[SERVO-COOKIE] Cleared partition={} (servo_jars={}, wire_cookies={})",
                        prefix, servo_cleared, libc_cleared
                    )
                    .as_bytes(),
                );
            }
        }
    }

    fn sync_visibility_flags(&mut self) {
        let active_key = self.active_tab_key.clone();
        let vis = self.visible;
        let focused = self.content_focused;
        for view in &self.views {
            let is_active = vis && active_key.as_deref() == Some(view.tab_key.as_str());
            if is_active {
                view.webview.show();
                view.webview.set_focused(focused);
            } else {
                view.webview.hide();
                view.webview.set_focused(false);
            }
        }
    }

    fn navigate_view(&mut self, servo: &servo::Servo, tab_id: &str, raw_url: &str) {
        let trimmed = raw_url.trim();
        self.active_tab_key = Some(String::from(tab_id));
        INPUT_ACTIVITY_TICKS.store(16, Ordering::Release);

        let record_err = |this: &mut Self, msg: String| {
            let blank = Url::parse("about:blank").expect("static about:blank URL");
            let (idx, _) =
                this.ensure_or_spawn_view(servo, tab_id, blank, String::from(trimmed), None);
            let view = &mut this.views[idx];
            view.pending_error = msg;
            view.delegate.load_complete.store(true, Ordering::Release);
            this.visible = false;
            this.geometry_dirty = true;
        };

        let (target_url, display_url, display_override) = if trimmed.starts_with("file://")
            || trimmed.starts_with("exfat://")
        {
            let Some(file_bytes) = (unsafe { read_local_vfs_url(trimmed) }) else {
                record_err(self, format!("File not found on local disk: {trimmed}"));
                return;
            };
            let hros_str = crate::internal_protocol::register_internal_html_document(file_bytes);
            match Url::parse(&hros_str) {
                Ok(hros_url) => (hros_url, String::from(trimmed), Some(String::from(trimmed))),
                Err(err) => {
                    unsafe {
                        serial_log(
                            format!("[SERVO-VIEW] invalid staged hros URL: {err}").as_bytes(),
                        );
                    }
                    record_err(self, format!("File not found on local disk: {trimmed}"));
                    return;
                }
            }
        } else {
            let Ok(parsed) = Url::parse(trimmed) else {
                record_err(self, format!("Invalid URL: {trimmed}"));
                return;
            };
            if !matches!(parsed.scheme(), "http" | "https") {
                record_err(self, format!("Unsupported scheme: {}", parsed.scheme()));
                return;
            }
            if crate::html_loader::is_kernel_privileged_api_url(parsed.as_str()) {
                record_err(
                    self,
                    String::from("Blocked privileged host API endpoint in CosmoBrowse"),
                );
                return;
            }
            let disp = String::from(parsed.as_str());
            (parsed, disp, None)
        };

        let (idx, freshly_spawned) = self.ensure_or_spawn_view(
            servo,
            tab_id,
            target_url.clone(),
            display_url.clone(),
            display_override.clone(),
        );
        let view = &mut self.views[idx];
        view.pending_error.clear();
        view.delegate.load_complete.store(false, Ordering::Release);
        *lock_mutex_unpoisoned(&view.delegate.page_title) = String::new();
        *lock_mutex_unpoisoned(&view.delegate.display_url_override) = display_override;
        *lock_mutex_unpoisoned(&view.delegate.current_url) = display_url;
        *lock_mutex_unpoisoned(&view.delegate.active_site_partition) =
            servo::canonical_bare_metal_cookie_site(target_url.as_str());
        if !freshly_spawned {
            view.webview.load(target_url);
            if view.zoom_pct != DEFAULT_PAGE_ZOOM_PCT {
                view.webview.set_page_zoom(f32::from(view.zoom_pct) / 100.0);
            }
        }
        self.sync_visibility_flags();
        self.geometry_dirty = true;
    }

    pub(crate) fn apply_pending_cmds(&mut self, servo: &servo::Servo) -> bool {
        let cmds: Vec<NativeBrowserCmd> = {
            let mut q = lock_mutex_unpoisoned(&self.pending_cmds);
            core::mem::take(&mut *q)
        };
        if cmds.is_empty() {
            return false;
        }
        for cmd in cmds {
            match cmd {
                NativeBrowserCmd::Navigate { tab_id, url } => {
                    self.navigate_view(servo, &tab_id, &url);
                }
                NativeBrowserCmd::SetLayout {
                    tab_id,
                    visible,
                    rect,
                    occluders,
                } => {
                    let tab_changed =
                        !tab_id.is_empty() && self.active_tab_key.as_deref() != Some(&tab_id);
                    if !tab_id.is_empty() {
                        self.active_tab_key = Some(tab_id);
                    }
                    let valid_vis = visible && rect.is_valid();
                    let changed = tab_changed
                        || self.visible != valid_vis
                        || self.viewport_rect != rect
                        || self.occluders != occluders;
                    self.visible = valid_vis;
                    if rect.is_valid() {
                        self.viewport_rect = rect;
                    }
                    self.occluders = occluders;
                    if !valid_vis {
                        self.content_focused = false;
                        self.pointer_captured = false;
                    }
                    if let Some(view) = self.active_view_mut() {
                        if rect.is_valid() {
                            let new_sz = PhysicalSize::new(
                                rect.width.clamp(1, MAX_EMBEDDED_VIEW_DIM) as u32,
                                rect.height.clamp(1, MAX_EMBEDDED_VIEW_DIM) as u32,
                            );
                            if view.delegate.viewport.get() != new_sz {
                                view.delegate.viewport.set(new_sz);
                                view.webview.resize(new_sz);
                                view.delegate.needs_composite.store(true, Ordering::Release);
                            }
                        }
                        if tab_changed {
                            view.content_dirty = true;
                        }
                    }
                    if changed {
                        self.sync_visibility_flags();
                        self.geometry_dirty = true;
                    }
                }
                NativeBrowserCmd::GoBack { tab_id } => {
                    if let Some(v) = self.views.iter_mut().find(|v| v.tab_key == tab_id) {
                        if v.webview.can_go_back() {
                            v.pending_error.clear();
                            v.delegate.load_complete.store(false, Ordering::Release);
                            INPUT_ACTIVITY_TICKS.store(12, Ordering::Release);
                            v.webview.go_back(1);
                        }
                    }
                }
                NativeBrowserCmd::GoForward { tab_id } => {
                    if let Some(v) = self.views.iter_mut().find(|v| v.tab_key == tab_id) {
                        if v.webview.can_go_forward() {
                            v.pending_error.clear();
                            v.delegate.load_complete.store(false, Ordering::Release);
                            INPUT_ACTIVITY_TICKS.store(12, Ordering::Release);
                            v.webview.go_forward(1);
                        }
                    }
                }
                NativeBrowserCmd::Reload { tab_id } => {
                    if let Some(v) = self.views.iter_mut().find(|v| v.tab_key == tab_id) {
                        v.pending_error.clear();
                        v.delegate.load_complete.store(false, Ordering::Release);
                        INPUT_ACTIVITY_TICKS.store(12, Ordering::Release);
                        v.webview.reload();
                        if v.zoom_pct != DEFAULT_PAGE_ZOOM_PCT {
                            v.webview.set_page_zoom(f32::from(v.zoom_pct) / 100.0);
                        }
                    }
                }
                NativeBrowserCmd::Stop { tab_id } => {
                    if let Some(v) = self.views.iter_mut().find(|v| v.tab_key == tab_id) {
                        v.delegate.load_complete.store(true, Ordering::Release);
                    }
                }
                NativeBrowserCmd::CloseTab { tab_id } => {
                    self.pending_zooms.retain(|(id, _)| id != &tab_id);
                    if let Some(pos) = self.views.iter().position(|v| v.tab_key == tab_id) {
                        let closed = self.views.remove(pos);
                        Self::purge_cookie_partition(&closed.partition_prefix, true);
                        closed.webview.hide();
                        closed.webview.set_focused(false);
                        if self.active_tab_key.as_deref() == Some(tab_id.as_str()) {
                            self.active_tab_key = None;
                            self.visible = false;
                            self.content_focused = false;
                            self.geometry_dirty = true;
                        }
                    }
                }
                NativeBrowserCmd::ClearCookies { tab_id, site_only } => {
                    if let Some(v) = self.views.iter_mut().find(|v| v.tab_key == tab_id) {
                        let site = lock_mutex_unpoisoned(&v.delegate.active_site_partition).clone();
                        let prefix = if site_only && !site.is_empty() {
                            format!("{}site:{}|", v.partition_prefix, site)
                        } else {
                            v.partition_prefix.clone()
                        };
                        Self::purge_cookie_partition(&prefix, false);
                        v.last_pushed_cookies = usize::MAX;
                    }
                }
                NativeBrowserCmd::SetFocus { focused } => {
                    self.content_focused = focused && self.visible;
                    self.sync_visibility_flags();
                }
                NativeBrowserCmd::SetZoom { tab_id, zoom_pct } => {
                    let clamped = clamp_page_zoom_pct(i32::from(zoom_pct));
                    if let Some(v) = self.views.iter_mut().find(|v| v.tab_key == tab_id) {
                        v.zoom_pct = clamped;
                        v.webview.set_page_zoom(f32::from(clamped) / 100.0);
                        v.delegate.needs_composite.store(true, Ordering::Release);
                        v.content_dirty = true;
                        INPUT_ACTIVITY_TICKS.store(8, Ordering::Release);
                    } else {
                        self.set_pending_zoom(tab_id, clamped);
                    }
                }
            }
        }
        true
    }

    pub(crate) unsafe fn paint_dirty_active_view(&mut self) -> bool {
        let Some(view) = self.active_view_mut() else {
            return self.geometry_dirty;
        };
        if view.delegate.needs_composite.swap(false, Ordering::AcqRel) {
            ensure_context_current(&view.rendering_context);
            view.rendering_context.prepare_for_rendering();
            view.webview.paint();
            view.rendering_context.present();
            view.has_painted_frame = true;
            view.content_dirty = true;
            return true;
        }
        view.content_dirty || self.geometry_dirty
    }

    pub(crate) fn flush_state_updates_to_desktop(&mut self, tab0: &TabData) {
        let nav_errors: Vec<(String, String, String)> = {
            let mut g = lock_mutex_unpoisoned(&PENDING_TOP_NAV_ERRORS);
            core::mem::take(&mut *g)
        };
        for (wv_tag, failed_url, detail) in nav_errors {
            if let Some(v) = self.views.iter_mut().find(|v| v.webview_tag == wv_tag) {
                v.pending_error = if detail.is_empty() {
                    format!("Unable to load {failed_url}")
                } else {
                    detail
                };
                *lock_mutex_unpoisoned(&v.delegate.current_url) = failed_url;
                v.delegate.load_complete.store(true, Ordering::Release);
                if self.active_tab_key.as_deref() == Some(v.tab_key.as_str()) {
                    self.visible = false;
                    self.content_focused = false;
                    self.geometry_dirty = true;
                }
            }
        }
        for evicted_id in core::mem::take(&mut self.evicted_tabs) {
            let js = format_native_evicted_callback_js(&evicted_id);
            tab0.webview
                .evaluate_javascript(js, |res| log_eval_js_error("evicted_tab", res));
        }
        for view in &mut self.views {
            let cur_url = lock_mutex_unpoisoned(&view.delegate.current_url).clone();
            let cur_title = lock_mutex_unpoisoned(&view.delegate.page_title).clone();
            let loading = !view.delegate.load_complete.load(Ordering::Acquire);
            let can_back = view.webview.can_go_back();
            let can_fwd = view.webview.can_go_forward();
            let active_site = lock_mutex_unpoisoned(&view.delegate.active_site_partition).clone();
            let count_prefix = if active_site.is_empty() {
                view.partition_prefix.clone()
            } else {
                format!("{}site:{}|", view.partition_prefix, active_site)
            };
            let cookies =
                unsafe { hr_cookie_jar_count_partition(count_prefix.as_ptr(), count_prefix.len()) };
            let err_msg = core::mem::take(&mut view.pending_error);
            let changed = cur_url != view.last_pushed_url
                || cur_title != view.last_pushed_title
                || loading != view.last_pushed_loading
                || can_back != view.last_pushed_can_back
                || can_fwd != view.last_pushed_can_fwd
                || cookies != view.last_pushed_cookies
                || !err_msg.is_empty();
            if changed {
                view.last_pushed_url = cur_url.clone();
                view.last_pushed_title = cur_title.clone();
                view.last_pushed_loading = loading;
                view.last_pushed_can_back = can_back;
                view.last_pushed_can_fwd = can_fwd;
                view.last_pushed_cookies = cookies;
                let js = format_native_state_callback_js(
                    &view.tab_key,
                    &cur_url,
                    &cur_title,
                    loading,
                    can_back,
                    can_fwd,
                    cookies,
                    &err_msg,
                );
                tab0.webview
                    .evaluate_javascript(js, |res| log_eval_js_error("state_callback", res));
            }
        }
    }

    pub(crate) unsafe fn composite_onto_framebuffer(
        &mut self,
        shell_ctx: &HrOsRenderingContext,
        fb_ptr: *mut u8,
        fb_w: u32,
        fb_h: u32,
        fb_pitch: u32,
        shell_rects: &mut [FrameDamageRect; MAX_FRAME_DAMAGE_RECTS],
        shell_count: &mut usize,
    ) {
        let push_damage = |r: ScreenRect,
                           rects: &mut [FrameDamageRect; MAX_FRAME_DAMAGE_RECTS],
                           cnt: &mut usize| {
            if !r.is_valid() {
                return;
            }
            let fr = FrameDamageRect {
                x: r.x,
                y: r.y,
                width: r.width,
                height: r.height,
            };
            if *cnt < MAX_FRAME_DAMAGE_RECTS {
                rects[*cnt] = fr;
                *cnt += 1;
            } else {
                rects[0] = FrameDamageRect {
                    x: 0,
                    y: 0,
                    width: fb_w as i32,
                    height: fb_h as i32,
                };
                *cnt = 1;
            }
        };

        if self.geometry_dirty {
            if let Some(old_r) = self.prev_visible_rect {
                if let Some(clamped_old) = old_r.clamp_to_bounds(fb_w as i32, fb_h as i32) {
                    shell_ctx.restore_rect_to_framebuffer(
                        clamped_old,
                        fb_ptr,
                        fb_w,
                        fb_h,
                        fb_pitch,
                    );
                    push_damage(clamped_old, shell_rects, shell_count);
                }
            }
        }

        let cur_dst = if self.visible {
            self.viewport_rect.clamp_to_bounds(fb_w as i32, fb_h as i32)
        } else {
            None
        };
        let shell_touched_dst = cur_dst.is_some_and(|dst_r| {
            shell_rects[..(*shell_count).min(MAX_FRAME_DAMAGE_RECTS)]
                .iter()
                .any(|sr| dst_r.intersects(&ScreenRect::new(sr.x, sr.y, sr.width, sr.height)))
        });

        let occ_copy = self.occluders.clone();
        let geom_dirty = self.geometry_dirty;
        let origin_x = self.viewport_rect.x;
        let origin_y = self.viewport_rect.y;
        if let Some(dst_r) = cur_dst {
            if let Some(view) = self.active_view_mut() {
                if view.has_painted_frame && (view.content_dirty || geom_dirty || shell_touched_dst)
                {
                    if let Some((src_ptr, src_w, src_h, src_stride)) =
                        view.rendering_context.color_buffer_view()
                    {
                        let dst_stride = fb_pitch as usize;
                        for y in dst_r.y..dst_r.bottom() {
                            let rel_y_i64 = (y as i64) - (origin_y as i64);
                            if rel_y_i64 < 0 {
                                continue;
                            }
                            let rel_y = rel_y_i64 as usize;
                            if rel_y >= src_h {
                                break;
                            }
                            let src_y = src_h - 1 - rel_y;
                            let src_row = src_ptr.add(src_y * src_stride);
                            let dst_row = fb_ptr.add((y as usize) * dst_stride);
                            for (sx0, sx1) in
                                subtract_occluders_on_row(dst_r.x, dst_r.right(), y, &occ_copy)
                            {
                                let rel_x0_i64 = (sx0 as i64) - (origin_x as i64);
                                let span_i64 = (sx1 as i64) - (sx0 as i64);
                                if rel_x0_i64 < 0 || span_i64 <= 0 {
                                    continue;
                                }
                                let rel_x0 = rel_x0_i64 as usize;
                                if rel_x0 >= src_w {
                                    continue;
                                }
                                let span_px = (span_i64 as usize).min(src_w - rel_x0);
                                if span_px == 0 {
                                    continue;
                                }
                                core::ptr::copy_nonoverlapping(
                                    src_row.add(rel_x0 * 4),
                                    dst_row.add((sx0 as usize) * 4),
                                    span_px * 4,
                                );
                            }
                        }
                        if view.content_dirty || geom_dirty {
                            push_damage(dst_r, shell_rects, shell_count);
                        }
                        view.content_dirty = false;
                    }
                }
            }
        }
        self.prev_visible_rect = cur_dst;
        self.geometry_dirty = false;
    }

    pub(crate) fn try_route_input(
        &mut self,
        event_type: u32,
        arg1: i32,
        arg2: i32,
        arg3: i32,
        last_mouse_point: &Cell<DevicePoint>,
        tab0: &TabData,
    ) -> Option<i32> {
        if !self.visible {
            return None;
        }
        let rect = self.viewport_rect;
        match event_type {
            2 | 9 | 10 => {
                if point_hits_unoccluded_pane(self.visible, rect, &self.occluders, arg1, arg2) {
                    let view_idx = self
                        .active_tab_key
                        .as_deref()
                        .and_then(|k| self.views.iter().position(|v| v.tab_key == k))?;
                    last_mouse_point.set(DevicePoint::new(arg1 as f32, arg2 as f32));
                    self.content_focused = true;
                    self.pointer_captured = true;
                    tab0.webview.set_focused(false);
                    tab0.webview.evaluate_javascript(
                        "if(typeof window!=='undefined'&&window.__hros_on_native_browser_focus){window.__hros_on_native_browser_focus();}",
                        |res| log_eval_js_error("focus_callback", res),
                    );
                    let view = &self.views[view_idx];
                    view.webview.set_focused(true);
                    let local_x = arg1.saturating_sub(rect.x);
                    let local_y = arg2.saturating_sub(rect.y);
                    let local_pt = DevicePoint::new(local_x as f32, local_y as f32);
                    return Some(dispatch_translated_input_to_webview(
                        &view.webview,
                        event_type,
                        local_x,
                        local_y,
                        arg3,
                        local_pt,
                    ));
                }
                self.content_focused = false;
                self.pointer_captured = false;
                if let Some(view) = self.active_view() {
                    view.webview.set_focused(false);
                }
                tab0.webview.set_focused(true);
                None
            }
            3 => {
                if self.pointer_captured
                    || point_hits_unoccluded_pane(self.visible, rect, &self.occluders, arg1, arg2)
                {
                    last_mouse_point.set(DevicePoint::new(arg1 as f32, arg2 as f32));
                    let view = self.active_view()?;
                    let local_pt = DevicePoint::new((arg1 - rect.x) as f32, (arg2 - rect.y) as f32);
                    return Some(dispatch_translated_input_to_webview(
                        &view.webview,
                        event_type,
                        arg1 - rect.x,
                        arg2 - rect.y,
                        arg3,
                        local_pt,
                    ));
                }
                None
            }
            11 => {
                let hit = self.pointer_captured
                    || point_hits_unoccluded_pane(self.visible, rect, &self.occluders, arg1, arg2);
                self.pointer_captured = false;
                if hit {
                    last_mouse_point.set(DevicePoint::new(arg1 as f32, arg2 as f32));
                    let view = self.active_view()?;
                    let local_pt = DevicePoint::new((arg1 - rect.x) as f32, (arg2 - rect.y) as f32);
                    return Some(dispatch_translated_input_to_webview(
                        &view.webview,
                        event_type,
                        arg1 - rect.x,
                        arg2 - rect.y,
                        arg3,
                        local_pt,
                    ));
                }
                None
            }
            1 => {
                let pt = last_mouse_point.get();
                let px = pt.x as i32;
                let py = pt.y as i32;
                if point_hits_unoccluded_pane(self.visible, rect, &self.occluders, px, py) {
                    let view = self.active_view()?;
                    let local_pt = DevicePoint::new(pt.x - rect.x as f32, pt.y - rect.y as f32);
                    return Some(dispatch_translated_input_to_webview(
                        &view.webview,
                        event_type,
                        arg1,
                        arg2,
                        arg3,
                        local_pt,
                    ));
                }
                None
            }
            4..=8 | 13 | 14 => {
                if is_shell_reserved_key(event_type, arg1, arg2) {
                    if is_shell_focus_reclaiming_key(event_type, arg1, arg2) {
                        self.content_focused = false;
                        if let Some(view) = self.active_view() {
                            view.webview.set_focused(false);
                        }
                        tab0.webview.set_focused(true);
                    }
                    return None;
                }
                if !self.content_focused {
                    return None;
                }
                let view = self.active_view()?;
                let pt = last_mouse_point.get();
                let local_pt = DevicePoint::new(pt.x - rect.x as f32, pt.y - rect.y as f32);
                Some(dispatch_translated_input_to_webview(
                    &view.webview,
                    event_type,
                    arg1,
                    arg2,
                    arg3,
                    local_pt,
                ))
            }
            crate::input::INPUT_EVENT_PINCH_ZOOM => {
                if point_hits_unoccluded_pane(self.visible, rect, &self.occluders, arg2, arg3) {
                    let view = self.active_view()?;
                    let local_x = arg2.saturating_sub(rect.x);
                    let local_y = arg3.saturating_sub(rect.y);
                    let local_pt = DevicePoint::new(local_x as f32, local_y as f32);
                    let rc = dispatch_translated_input_to_webview(
                        &view.webview,
                        event_type,
                        arg1,
                        local_x,
                        local_y,
                        local_pt,
                    );
                    if rc == 0 {
                        view.delegate.needs_composite.store(true, Ordering::Release);
                    }
                    return Some(rc);
                }
                None
            }
            _ => None,
        }
    }
}

pub(crate) fn sync_script_cookie_to_libc(
    partition: &str,
    host: &str,
    path: &str,
    is_https: bool,
    cookie: &str,
) {
    let rc = unsafe {
        hr_cookie_jar_set_script_cookie(
            partition.as_ptr(),
            partition.len(),
            host.as_ptr(),
            host.len(),
            path.as_ptr(),
            path.len(),
            i32::from(is_https),
            cookie.as_ptr(),
            cookie.len(),
        )
    };
    if rc < 0 {
        unsafe {
            serial_log(
                format!("[SERVO-COOKIE] script cookie sync rejected (rc={rc}) for {host}")
                    .as_bytes(),
            );
        }
    }
}

pub(crate) unsafe fn send_raw_http_request_partitioned(
    method: &str,
    full_url: &str,
    extra_headers: &str,
    body: &[u8],
    cookie_partition: &[u8],
    initiator_site: &[u8],
    flags: u32,
    buf_ptr: *mut u8,
    buf_cap: usize,
) -> usize {
    extern "C" {
        fn hr_http_request_partitioned(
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
        ) -> usize;
    }
    hr_http_request_partitioned(
        method.as_ptr(),
        method.len(),
        full_url.as_ptr(),
        full_url.len(),
        extra_headers.as_ptr(),
        extra_headers.len(),
        body.as_ptr(),
        body.len(),
        cookie_partition.as_ptr(),
        cookie_partition.len(),
        initiator_site.as_ptr(),
        initiator_site.len(),
        flags,
        buf_ptr,
        buf_cap,
    )
}

pub(crate) unsafe fn read_local_vfs_url(url_str: &str) -> Option<Vec<u8>> {
    let path = if let Some(stripped) = url_str.strip_prefix("file://") {
        stripped
    } else if let Some(stripped) = url_str.strip_prefix("exfat://") {
        stripped
    } else {
        return None;
    };
    if path.is_empty() || path.bytes().any(|b| b == 0) {
        return None;
    }
    let mut c_path = Vec::with_capacity(path.len() + 1);
    c_path.extend_from_slice(path.as_bytes());
    c_path.push(0);
    extern "C" {
        fn open(pathname: *const core::ffi::c_char, flags: i32, ...) -> i32;
        fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
        fn close(fd: i32) -> i32;
    }
    let fd = open(c_path.as_ptr() as *const core::ffi::c_char, 0);
    if fd < 0 {
        return None;
    }
    let mut file_buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut overflowed = false;
    loop {
        let n = read(
            fd,
            chunk.as_mut_ptr() as *mut core::ffi::c_void,
            chunk.len(),
        );
        if n <= 0 {
            break;
        }
        let got = n as usize;
        if file_buf.len().saturating_add(got) > crate::SYNC_NAV_BUF_CAP {
            overflowed = true;
            break;
        }
        file_buf.extend_from_slice(&chunk[..got]);
    }
    close(fd);
    (!overflowed && !file_buf.is_empty()).then_some(file_buf)
}

pub(crate) unsafe fn read_last_net_fetch_error_message() -> String {
    extern "C" {
        fn hr_net_copy_last_error(out_buf: *mut u8, out_max: usize) -> usize;
    }
    let mut buf = [0u8; 256];
    let n = hr_net_copy_last_error(buf.as_mut_ptr(), buf.len());
    if n > 0 {
        String::from_utf8_lossy(&buf[..n.min(buf.len())]).into_owned()
    } else {
        String::from("Network connection failed")
    }
}
