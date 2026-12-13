//! HR-OS Servo Browser Port — Static Library
//!
//! This crate provides the HR-OS integration for the Servo browser engine.
//! It exposes FFI functions for the HR-OS kernel and userspace to render web pages,
//! advance animations, and dispatch in-DOM user input events.

pub(crate) mod browser_views;
pub(crate) mod flm_routes;
pub mod input;
pub mod rendering_context;
pub mod virgl_gl;

use std::sync::Mutex;
#[cfg(not(test))]
use std::{
    cell::Cell,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering},
        Arc,
    },
};

#[cfg(not(test))]
use dpi::PhysicalSize;
#[cfg(not(test))]
use servo::{
    BareMetalHttpRequest, BareMetalHttpResponse, Cursor, DeviceIntPoint, DeviceIntRect,
    DeviceIntSize, DevicePoint, EventLoopWaker, JSValue, LoadStatus, Preferences, RenderingContext,
    ScreenGeometry, ServoBuilder, WebView, WebViewBuilder, WebViewDelegate,
};
#[cfg(not(test))]
use url::Url;

#[cfg(not(test))]
use crate::rendering_context::HrOsRenderingContext;

#[cfg(not(test))]
servo::submit_resource_reader!(&servo_default_resources::DefaultResourceReader);

/// Remaining ticks after user input or navigation during which async JS queue polling runs unthrottled.
#[cfg(not(test))]
pub(crate) static INPUT_ACTIVITY_TICKS: AtomicU32 = AtomicU32::new(0);

#[cfg(not(test))]
static ACTIVE_CURSOR_KIND: AtomicU8 = AtomicU8::new(Cursor::Default as u8);

#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn hr_servo_get_cursor() -> u8 {
    ACTIVE_CURSOR_KIND.load(Ordering::Acquire)
}

/// Thread-safe authoritative origin of the currently active WebView tab (`"about:desktop"`, `"https://..."`, etc.).
pub(crate) static ACTIVE_TAB_ORIGIN: Mutex<Option<String>> = Mutex::new(None);

/// Pending explicit origin set by `hr_servo_set_explicit_origin` prior to `hr_servo_render_page` / `hr_servo_load_html`.
pub(crate) static PENDING_EXPLICIT_ORIGIN: Mutex<Option<String>> = Mutex::new(None);

const FORBIDDEN_SUBRESOURCE_HTTP_RESP: &[u8] = b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n403 Forbidden: Origin denied for /api/kernel/ RPC";

#[inline]
pub(crate) fn lock_mutex_unpoisoned<T>(mtx: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mtx.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn set_active_tab_origin(origin: Option<String>) {
    *lock_mutex_unpoisoned(&ACTIVE_TAB_ORIGIN) = origin;
}

#[cfg(not(test))]
pub(crate) fn get_active_tab_origin() -> Option<String> {
    lock_mutex_unpoisoned(&ACTIVE_TAB_ORIGIN).clone()
}

pub(crate) fn apply_url_change_to_origin_state(
    scheme: &str,
    url_str: &str,
    current_url: &Mutex<Option<String>>,
    internal_data_load: &Mutex<Option<html_loader::InternalDataLoad>>,
    internal_data_history: &Mutex<html_loader::InternalDataHistoryRing>,
    is_active: bool,
) {
    match html_loader::evaluate_internal_data_url_change(
        internal_data_load,
        internal_data_history,
        scheme,
        url_str,
    ) {
        html_loader::InternalDataDecision::PreserveOrigin(orig) => {
            *lock_mutex_unpoisoned(current_url) = Some(orig.clone());
            if is_active {
                set_active_tab_origin(Some(orig));
            }
            return;
        }
        html_loader::InternalDataDecision::IgnorePreCommitBlank => return,
        html_loader::InternalDataDecision::UpdateToObservedUrl => {}
    }
    let allow_update = if url_str.trim().eq_ignore_ascii_case("about:desktop") {
        let guard = lock_mutex_unpoisoned(current_url);
        guard
            .as_deref()
            .is_some_and(|cur| cur.trim().eq_ignore_ascii_case("about:desktop"))
    } else {
        true
    };
    if allow_update {
        let s = url_str.to_string();
        *lock_mutex_unpoisoned(current_url) = Some(s.clone());
        if is_active {
            set_active_tab_origin(Some(s));
        }
    }
}

#[cfg(test)]
pub(crate) fn peek_pending_explicit_origin() -> Option<String> {
    lock_mutex_unpoisoned(&PENDING_EXPLICIT_ORIGIN).clone()
}

pub(crate) fn take_pending_explicit_origin() -> Option<String> {
    lock_mutex_unpoisoned(&PENDING_EXPLICIT_ORIGIN).take()
}

pub(crate) fn clear_failed_explicit_origin(had_explicit: bool) {
    if had_explicit {
        set_active_tab_origin(None);
        #[cfg(not(test))]
        if let Some(state) = unsafe { (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() } {
            if let Some(active_tab) = state.tabs.get(state.active_tab_idx) {
                *lock_mutex_unpoisoned(&active_tab.delegate.internal_data_load) = None;
                *lock_mutex_unpoisoned(&active_tab.delegate.current_url) = None;
            }
        }
    }
}

/// Derives the authoritative serialized initiator origin for a `BareMetalHttpRequest` strictly
/// from the request itself (never from foreground `ACTIVE_TAB_ORIGIN`):
/// - Tuple `http://` / `https://` origins serialize directly (e.g. `"https://evil.example"`).
/// - Opaque (`"null"`) origins upgrade ONLY when `document_url` matches a registered top-level
///   `InternalDataLoad` fingerprint (never for sandboxed/child iframes or untrusted `data:` URLs).
pub(crate) fn resolve_subresource_request_origin(
    request_origin: &str,
    document_url: Option<&str>,
) -> String {
    let trimmed = request_origin.trim();
    if let Some(tuple_origin) = url_security::extract_serialized_http_origin(trimmed) {
        return tuple_origin;
    }
    if trimmed.eq_ignore_ascii_case("null") {
        if let Some(doc_url) = document_url {
            if let Some(logical_origin) =
                html_loader::lookup_registered_internal_data_origin(doc_url)
            {
                return http_and_nav::serialize_document_origin(Some(&logical_origin));
            }
        }
    }
    String::from("null")
}

/// Enforces privileged `/api/{kernel,status,telemetry,apps}` and `/api/jsonp_fetch` origin gates
/// against a request's resolved initiator origin, returning `HTTP/1.1 403 Forbidden` on denial.
pub(crate) fn authorize_subresource_url_for_origin(
    url_str: &str,
    resolved_origin: &str,
) -> Result<(), http_and_nav::OwnedSubresourceHttpResponse> {
    let rpc_ok = is_kernel_rpc_authorized(url_str, Some(resolved_origin));
    let jsonp_ok = !url_security::is_jsonp_proxy_url(url_str)
        || (url_security::is_trusted_jsonp_origin(resolved_origin)
            && url_security::is_local_kernel_target_host(url_str));
    if rpc_ok && jsonp_ok {
        Ok(())
    } else {
        Err(
            http_and_nav::build_subresource_http_response(FORBIDDEN_SUBRESOURCE_HTTP_RESP)
                .expect("static FORBIDDEN_SUBRESOURCE_HTTP_RESP is valid HTTP/1.1 403"),
        )
    }
}

/// Record the authoritative navigation origin before rendering pre-fetched or built-in HTML.
///
/// # Safety
/// If `url_ptr` is non-null and `url_len > 0`, `url_ptr` must reference `url_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_servo_set_explicit_origin(url_ptr: *const u8, url_len: usize) {
    let next_origin = if url_ptr.is_null() || url_len == 0 {
        None
    } else {
        let slice = core::slice::from_raw_parts(url_ptr, url_len);
        let s = String::from_utf8_lossy(slice).trim().to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    };
    *lock_mutex_unpoisoned(&PENDING_EXPLICIT_ORIGIN) = next_origin.clone();
    set_active_tab_origin(next_origin.clone());
    #[cfg(not(test))]
    if let Some(state) = (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
        if let Some(active_tab) = state.tabs.get(state.active_tab_idx) {
            *lock_mutex_unpoisoned(&active_tab.delegate.current_url) = next_origin;
        }
    }
}

#[cfg(not(test))]
mod servo_runtime_glue {
    use super::*;

    // =========================================================================
    // Helpers
    // =========================================================================

    /// Write a single `\r\n`-terminated C string to the serial port for kernel debugging.
    pub(crate) unsafe fn serial_log(msg: &[u8]) {
        extern "C" {
            fn hr_print_str(s: *const u8);
        }
        let mut end = msg.len();
        while end > 0 && (msg[end - 1] == b'\r' || msg[end - 1] == b'\n' || msg[end - 1] == 0) {
            end -= 1;
        }
        let len = end.min(253);
        let mut buf = [0u8; 256];
        buf[..len].copy_from_slice(&msg[..len]);
        buf[len] = b'\r';
        buf[len + 1] = b'\n';
        buf[len + 2] = 0;
        hr_print_str(buf.as_ptr());
    }

    pub(crate) unsafe fn ensure_context_current(ctx: &HrOsRenderingContext) {
        if let Err(err) = ctx.make_current() {
            serial_log(format!("[SERVO] make_current error: {:?}", err).as_bytes());
        }
    }

    fn create_servo_preferences() -> Preferences {
        let mut preferences = Preferences::default();
        preferences.user_agent =
            String::from("CosmoBrowse/0.1 (https://github.com/domenukk/hr-lang) Servo/0.9.0");
        preferences.fonts_default = "sans-serif".to_string();
        preferences.fonts_sans_serif = "DejaVu Sans, sans-serif".to_string();
        preferences.fonts_serif = "DejaVu Serif, serif".to_string();
        preferences.fonts_monospace = "DejaVu Sans Mono, monospace".to_string();
        preferences.fonts_default_size = 16;
        preferences.fonts_default_monospace_size = 13;
        preferences.gfx_text_antialiasing_enabled = true;
        preferences.gfx_subpixel_text_antialiasing_enabled = true;
        preferences.viewport_meta_enabled = false;
        preferences.js_baseline_interpreter_enabled = true;
        preferences.js_baseline_jit_enabled = true;
        preferences.js_ion_enabled = true;
        preferences.js_disable_jit = false;
        preferences.js_wasm_enabled = true;
        preferences.js_wasm_baseline_enabled = true;
        preferences.js_wasm_ion_enabled = true;
        preferences.js_native_regex_enabled = true;
        preferences.js_offthread_compilation_enabled = false;
        preferences
    }

    // =========================================================================
    // EventLoopWaker
    // =========================================================================

    #[derive(Clone)]
    struct HrOsEventLoopWaker {
        pub(crate) flag: Arc<AtomicBool>,
    }

    impl EventLoopWaker for HrOsEventLoopWaker {
        fn clone_box(&self) -> Box<dyn EventLoopWaker> {
            Box::new(self.clone())
        }

        fn wake(&self) {
            self.flag.store(true, Ordering::Release);
        }
    }

    // =========================================================================
    // WebViewDelegate
    // =========================================================================

    pub(crate) struct HrOsDelegate {
        pub(crate) needs_composite: Arc<AtomicBool>,
        pub(crate) load_complete: Arc<AtomicBool>,
        pub(crate) screenshot_done: Arc<AtomicBool>,
        pub(crate) animating: Arc<AtomicBool>,
        pub(crate) screenshot_image: Arc<Mutex<Option<image::RgbaImage>>>,
        pub(crate) _rendering_context: Rc<HrOsRenderingContext>,
        pub(crate) frames_after_load: Arc<AtomicU32>,
        pub(crate) viewport: Cell<PhysicalSize<u32>>,
        pub(crate) current_url: Arc<Mutex<Option<String>>>,
        pub(crate) internal_data_load: Mutex<Option<html_loader::InternalDataLoad>>,
        pub(crate) internal_data_history: Mutex<html_loader::InternalDataHistoryRing>,
        pub(crate) is_active: Arc<AtomicBool>,
        pub(crate) url_changed: Arc<AtomicBool>,
    }

    impl WebViewDelegate for HrOsDelegate {
        fn screen_geometry(&self, _webview: WebView) -> Option<ScreenGeometry> {
            let vp = self.viewport.get();
            let size = DeviceIntSize::new(vp.width as i32, vp.height as i32);
            Some(ScreenGeometry {
                size,
                available_size: size,
                window_rect: DeviceIntRect::from_origin_and_size(DeviceIntPoint::zero(), size),
            })
        }

        fn notify_url_changed(&self, _webview: WebView, url: Url) {
            apply_url_change_to_origin_state(
                url.scheme(),
                url.as_str(),
                &self.current_url,
                &self.internal_data_load,
                &self.internal_data_history,
                self.is_active.load(Ordering::Acquire),
            );
            self.url_changed.store(true, Ordering::Release);
        }

        fn notify_new_frame_ready(&self, _webview: WebView) {
            self.needs_composite.store(true, Ordering::Release);
            let prev = self.frames_after_load.fetch_add(1, Ordering::AcqRel);
            if prev == 0 {
                unsafe {
                    serial_log(b"[SERVO] notify_new_frame_ready");
                }
            }
        }

        fn notify_animating_changed(&self, _webview: WebView, animating: bool) {
            self.animating.store(animating, Ordering::Release);
        }

        fn notify_cursor_changed(&self, _webview: WebView, cursor: Cursor) {
            ACTIVE_CURSOR_KIND.store(cursor as u8, Ordering::Release);
            self.needs_composite.store(true, Ordering::Release);
        }

        fn notify_load_status_changed(&self, _webview: WebView, status: LoadStatus) {
            if status == LoadStatus::Complete {
                unsafe {
                    serial_log(b"[SERVO] LoadStatus ready! Complete");
                }
                self.load_complete.store(true, Ordering::Release);
                self.needs_composite.store(true, Ordering::Release);
            }
        }
    }

    // =========================================================================
    // Global State
    // =========================================================================

    pub(crate) struct TabData {
        pub(crate) id: u32,
        pub(crate) webview: WebView,
        pub(crate) delegate: Rc<HrOsDelegate>,
    }

    pub(crate) struct ServoState {
        pub(crate) servo: servo::Servo,
        pub(crate) rendering_context: Rc<HrOsRenderingContext>,
        pub(crate) waker_flag: Arc<AtomicBool>,
        pub(crate) tabs: Vec<TabData>,
        pub(crate) active_tab_idx: usize,
        pub(crate) next_tab_id: u32,
        pub(crate) last_mouse_point: Cell<DevicePoint>,
        pub(crate) viewport_size: PhysicalSize<u32>,
        pub(crate) browser_pane: crate::browser_views::EmbeddedBrowserManager,
    }

    pub(crate) static mut SERVO_STATE: Option<ServoState> = None;

    fn sync_active_tab_origin_from_delegate(delegate: &HrOsDelegate) {
        let origin = lock_mutex_unpoisoned(&delegate.current_url).clone();
        set_active_tab_origin(origin);
    }

    fn create_tab_data(
        servo: &servo::Servo,
        rendering_context: Rc<HrOsRenderingContext>,
        viewport_size: PhysicalSize<u32>,
        tab_id: u32,
        initial_url: Url,
        is_active: bool,
    ) -> Result<TabData, ()> {
        let delegate = Rc::new(HrOsDelegate {
            needs_composite: Arc::new(AtomicBool::new(false)),
            load_complete: Arc::new(AtomicBool::new(false)),
            screenshot_done: Arc::new(AtomicBool::new(false)),
            animating: Arc::new(AtomicBool::new(false)),
            screenshot_image: Arc::new(Mutex::new(None)),
            _rendering_context: rendering_context.clone(),
            frames_after_load: Arc::new(AtomicU32::new(0)),
            viewport: Cell::new(viewport_size),
            current_url: Arc::new(Mutex::new(Some(initial_url.to_string()))),
            internal_data_load: Mutex::new(None),
            internal_data_history: Mutex::new(html_loader::InternalDataHistoryRing::new()),
            is_active: Arc::new(AtomicBool::new(is_active)),
            url_changed: Arc::new(AtomicBool::new(false)),
        });

        let webview = WebViewBuilder::new(servo, rendering_context as Rc<dyn RenderingContext>)
            .delegate(delegate.clone())
            .url(initial_url)
            .build();

        webview.resize(viewport_size);
        unsafe {
            serial_log(b"[SERVO] WebView object built successfully");
        }

        Ok(TabData {
            id: tab_id,
            webview,
            delegate,
        })
    }

    // =========================================================================
    // Modular C-ABI FFI Entry Points
    // =========================================================================

    use crate::http_and_nav::bare_metal_http_fetch;

    /// Initialise persistent Servo and WebView instances with initial tab 0.
    ///
    /// # Safety
    /// Caller must ensure single-threaded initialization or appropriate locking.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_init(
        width: u32,
        height: u32,
        _fb_ptr: *mut u8,
        _fb_pitch: u32,
    ) -> i32 {
        std::panic::set_hook(Box::new(|info| {
            serial_log(format!("[SERVO-PANIC] {info}").as_bytes());
        }));
        if let Err(_already_set) = servo::BARE_METAL_HTTP_FETCHER.set(bare_metal_http_fetch) {
            serial_log(b"[SERVO] BARE_METAL_HTTP_FETCHER already registered");
        }
        if let Err(_already_set) =
            servo::BARE_METAL_JS_COOKIE_HOOK.set(crate::browser_views::sync_script_cookie_to_libc)
        {
            serial_log(b"[SERVO] BARE_METAL_JS_COOKIE_HOOK already registered");
        }
        if let Err(_already_installed) = rustls::crypto::ring::default_provider().install_default()
        {
            serial_log(b"[SERVO] rustls default provider already installed");
        }
        let w = width.max(1);
        let h = height.max(1);
        let size = PhysicalSize::new(w, h);

        if let Some(state) = (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            state.viewport_size = size;
            if let Some(active_tab) = state.tabs.get(state.active_tab_idx) {
                active_tab.delegate.viewport.set(size);
                active_tab.webview.resize(size);
            } else {
                state.rendering_context.resize(size);
            }
            return 0;
        }
        let rendering_context = Rc::new(HrOsRenderingContext::new(size));
        if let Err(err) = rendering_context.make_current() {
            serial_log(format!("[SERVO] initial make_current failed: {:?}", err).as_bytes());
            return -1;
        }

        let waker_flag = Arc::new(AtomicBool::new(false));
        let waker = Box::new(HrOsEventLoopWaker {
            flag: waker_flag.clone(),
        });

        servo::resources::register_manual_resource_reader(
            &servo_default_resources::DefaultResourceReader,
        );
        let preferences = create_servo_preferences();

        serial_log(b"[SERVO] Full Servo render pipeline starting...");
        let mut protocols = servo::protocol_handler::ProtocolRegistry::default();
        if let Err(_reg_err) = protocols.register(
            crate::internal_protocol::INTERNAL_DOC_SCHEME,
            crate::internal_protocol::HrosInternalProtocolHandler,
        ) {
            serial_log(b"[SERVO] failed to register hros: internal protocol");
        }
        let servo = ServoBuilder::default()
            .preferences(preferences)
            .protocol_registry(protocols)
            .event_loop_waker(waker)
            .build();
        serial_log(b"[SERVO] Servo object built successfully");

        let initial_url = match Url::parse("about:blank") {
            Ok(u) => u,
            Err(_parse_err) => return -1,
        };

        let tab0 = match create_tab_data(
            &servo,
            rendering_context.clone(),
            size,
            0,
            initial_url,
            true,
        ) {
            Ok(t) => t,
            Err(_tab_err) => return -1,
        };

        tab0.webview.set_focused(true);
        tab0.webview.show();

        SERVO_STATE = Some(ServoState {
            servo,
            rendering_context,
            waker_flag,
            tabs: vec![tab0],
            active_tab_idx: 0,
            next_tab_id: 1,
            last_mouse_point: Cell::new(DevicePoint::new(0.0, 0.0)),
            viewport_size: size,
            browser_pane: crate::browser_views::EmbeddedBrowserManager::new(),
        });

        serial_log(b"[SERVO] hr_servo_init completed successfully");
        0
    }

    /// Resize the active Servo WebEngine viewport and swapchain.
    /// Triggers reflow and CSS media query updates across all tabs.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_resize(width: u32, height: u32) -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        let w = width.max(1);
        let h = height.max(1);
        let size = PhysicalSize::new(w, h);
        state.viewport_size = size;
        if state.tabs.is_empty() {
            state.rendering_context.resize(size);
        } else {
            for tab in &state.tabs {
                tab.delegate.viewport.set(size);
                tab.webview.resize(size);
            }
        }
        serial_log(format!("[SERVO] Viewport resized to {}x{}", w, h).as_bytes());
        0
    }

    fn parse_tab_url_or_blank(url_ptr: *const u8, url_len: usize) -> Url {
        let blank = || Url::parse("about:blank").expect("static about:blank URL");
        if url_ptr.is_null() || url_len == 0 {
            return blank();
        }
        let slice = unsafe { core::slice::from_raw_parts(url_ptr, url_len) };
        match core::str::from_utf8(slice) {
            Ok(s) => match Url::parse(s) {
                Ok(parsed) => parsed,
                Err(_parse_err) => blank(),
            },
            Err(_utf8_err) => blank(),
        }
    }

    /// Create a new tab and activate it.
    /// Up to 8 concurrent tabs are supported.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_new_tab(url_ptr: *const u8, url_len: usize) -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        if state.tabs.len() >= 8 {
            return -1;
        }
        let url = parse_tab_url_or_blank(url_ptr, url_len);
        let tab_id = state.next_tab_id;
        state.next_tab_id += 1;

        let new_tab = match create_tab_data(
            &state.servo,
            state.rendering_context.clone(),
            state.viewport_size,
            tab_id,
            url,
            true,
        ) {
            Ok(t) => t,
            Err(_tab_err) => return -1,
        };

        if state.active_tab_idx < state.tabs.len() {
            let old_tab = &state.tabs[state.active_tab_idx];
            old_tab.delegate.is_active.store(false, Ordering::Release);
            old_tab.webview.hide();
            old_tab.webview.set_focused(false);
        }

        let new_idx = state.tabs.len();
        new_tab.webview.show();
        new_tab.webview.set_focused(true);
        new_tab
            .delegate
            .needs_composite
            .store(true, Ordering::Release);
        sync_active_tab_origin_from_delegate(&new_tab.delegate);
        state.tabs.push(new_tab);
        state.active_tab_idx = new_idx;

        new_idx as i32
    }

    /// Close the tab at `tab_idx`.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_close_tab(tab_idx: usize) -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        if tab_idx >= state.tabs.len() {
            return -1;
        }
        if state.tabs.len() <= 1 {
            let dummy_url = Url::parse("about:blank").expect("static about:blank URL");
            html_loader::prune_tab_internal_data_origins(state.tabs[0].id);
            *lock_mutex_unpoisoned(&state.tabs[0].delegate.internal_data_load) = None;
            lock_mutex_unpoisoned(&state.tabs[0].delegate.internal_data_history).clear();
            *lock_mutex_unpoisoned(&state.tabs[0].delegate.current_url) =
                Some(String::from("about:blank"));
            set_active_tab_origin(Some(String::from("about:blank")));
            state.tabs[0].webview.load(dummy_url);
            return 0;
        }

        let closed_tab = state.tabs.remove(tab_idx);
        html_loader::prune_tab_internal_data_origins(closed_tab.id);
        closed_tab
            .delegate
            .is_active
            .store(false, Ordering::Release);
        closed_tab.webview.hide();
        closed_tab.webview.set_focused(false);
        drop(closed_tab);

        if state.active_tab_idx >= state.tabs.len() {
            state.active_tab_idx = state.tabs.len() - 1;
        } else if state.active_tab_idx > tab_idx {
            state.active_tab_idx -= 1;
        }

        let active_tab = &state.tabs[state.active_tab_idx];
        active_tab.delegate.is_active.store(true, Ordering::Release);
        sync_active_tab_origin_from_delegate(&active_tab.delegate);
        active_tab.webview.show();
        active_tab.webview.set_focused(true);
        ensure_context_current(&state.rendering_context);
        state.rendering_context.prepare_for_rendering();
        active_tab.webview.paint();
        active_tab
            .delegate
            .needs_composite
            .store(true, Ordering::Release);

        0
    }

    /// Select and switch focus to the tab at `tab_idx`.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_select_tab(tab_idx: usize) -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        if tab_idx >= state.tabs.len() {
            return -1;
        }
        if tab_idx == state.active_tab_idx {
            return 0;
        }

        if state.active_tab_idx < state.tabs.len() {
            let old_tab = &state.tabs[state.active_tab_idx];
            old_tab.delegate.is_active.store(false, Ordering::Release);
            old_tab.webview.hide();
            old_tab.webview.set_focused(false);
        }

        state.active_tab_idx = tab_idx;
        let new_tab = &state.tabs[state.active_tab_idx];
        new_tab.delegate.is_active.store(true, Ordering::Release);
        sync_active_tab_origin_from_delegate(&new_tab.delegate);
        new_tab.webview.show();
        new_tab.webview.set_focused(true);
        ensure_context_current(&state.rendering_context);
        state.rendering_context.prepare_for_rendering();
        new_tab.webview.paint();
        new_tab
            .delegate
            .needs_composite
            .store(true, Ordering::Release);

        0
    }

    /// Return the index of the currently active tab.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_get_active_tab() -> usize {
        match (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
            Some(s) => s.active_tab_idx,
            None => 0,
        }
    }

    /// Return the total number of open tabs.
    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_get_tab_count() -> usize {
        match (&*core::ptr::addr_of!(SERVO_STATE)).as_ref() {
            Some(s) => s.tabs.len(),
            None => 0,
        }
    }

    pub(crate) unsafe fn load_parsed_url_into_active_tab(
        parsed_url: Url,
        logical_origin: Option<&str>,
        pin_internal_data_url: bool,
    ) -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        let active_tab = match state.tabs.get(state.active_tab_idx) {
            Some(t) => t,
            None => return -1,
        };
        active_tab
            .delegate
            .load_complete
            .store(false, Ordering::Release);
        active_tab
            .delegate
            .frames_after_load
            .store(0, Ordering::Release);
        active_tab
            .delegate
            .screenshot_done
            .store(false, Ordering::Release);
        INPUT_ACTIVITY_TICKS.store(8, Ordering::Release);
        if pin_internal_data_url {
            html_loader::register_tab_internal_data_origin(
                active_tab.id,
                parsed_url.as_str(),
                logical_origin,
            );
        }
        *lock_mutex_unpoisoned(&active_tab.delegate.internal_data_load) = pin_internal_data_url
            .then(|| html_loader::InternalDataLoad::new(parsed_url.as_str(), logical_origin))
            .flatten();
        let recorded_url = logical_origin
            .map(str::to_string)
            .unwrap_or_else(|| parsed_url.to_string());
        *lock_mutex_unpoisoned(&active_tab.delegate.current_url) = Some(recorded_url.clone());
        set_active_tab_origin(Some(recorded_url));
        *lock_mutex_unpoisoned(&active_tab.delegate.screenshot_image) = None;
        active_tab.webview.load(parsed_url);
        0
    }

    pub(crate) unsafe fn load_url_with_origin(url_str: &str, explicit_origin: Option<&str>) -> i32 {
        if url_str.is_empty() {
            return -1;
        }
        let has_tab = (&*core::ptr::addr_of!(SERVO_STATE))
            .as_ref()
            .is_some_and(|s| s.active_tab_idx < s.tabs.len());
        if !has_tab {
            return -1;
        }

        let is_http = url_str.starts_with("http://") || url_str.starts_with("https://");
        if !is_http {
            if let Some(builtin_html) = html_loader::resolve_builtin_about_html(url_str) {
                let origin = match explicit_origin {
                    Some(orig) => orig,
                    None => url_str,
                };
                return html_loader::load_html_with_origin(builtin_html, Some(origin));
            }
        }

        if let Some(file_buf) = crate::browser_views::read_local_vfs_url(url_str) {
            let html_cow = String::from_utf8_lossy(&file_buf);
            let origin = match explicit_origin {
                Some(orig) => orig,
                None => url_str,
            };
            return html_loader::load_html_with_origin(html_cow.as_ref(), Some(origin));
        }

        let parsed_url = match Url::parse(url_str) {
            Ok(u) => u,
            Err(_first_err) => {
                let fallback = format!("http://{}", url_str);
                match Url::parse(&fallback) {
                    Ok(u) => u,
                    Err(_fallback_err) => return -1,
                }
            }
        };

        let scheme = parsed_url.scheme();
        let url_string = parsed_url.to_string();
        let caller_origin = explicit_origin
            .map(str::to_string)
            .or_else(get_active_tab_origin);
        if !is_kernel_rpc_authorized(url_str, caller_origin.as_deref())
            || !is_kernel_rpc_authorized(&url_string, caller_origin.as_deref())
        {
            serial_log(b"[SERVO-SEC] Blocked unauthorized navigation to /api/kernel/ RPC");
            return -1;
        }
        if scheme == "http" || scheme == "https" {
            extern "C" {
                fn hr_http_fetch(
                    url_ptr: *const u8,
                    url_len: usize,
                    out_buf: *mut u8,
                    out_buf_max: usize,
                ) -> usize;
            }
            let prefetched_html = {
                let mut fetch_buf = PooledSyncNavBuf::acquire();
                let url_bytes = url_string.as_bytes();
                let buf_slice = fetch_buf.as_mut_slice();
                let resp_len = hr_http_fetch(
                    url_bytes.as_ptr(),
                    url_bytes.len(),
                    buf_slice.as_mut_ptr(),
                    buf_slice.len(),
                );
                if resp_len > 0 {
                    serial_log(
                        b"[HROS] pre-fetched page via hr_http_fetch; rendering literal HTML",
                    );
                    Some(fetch_buf.decode_and_scrub(resp_len))
                } else {
                    None
                }
            };
            if let Some(fetched_html) = prefetched_html {
                let origin = match explicit_origin {
                    Some(orig) => orig,
                    None => url_string.as_str(),
                };
                return html_loader::load_html_with_origin(&fetched_html, Some(origin));
            }
            serial_log(b"[HROS] hr_http_fetch returned 0; falling back to Servo net");
        }

        load_parsed_url_into_active_tab(parsed_url, explicit_origin, false)
    }
}

pub(crate) const SYNC_NAV_BUF_CAP: usize = 16 * 1024 * 1024;
static SYNC_NAV_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Pooled 16 MiB navigation scratch buffer preventing repeated multi-megabyte heap allocations
/// and full-buffer memsets on every synchronous `http`/`https` navigation.
pub(crate) struct PooledSyncNavBuf(Vec<u8>);

impl PooledSyncNavBuf {
    pub(crate) fn acquire() -> Self {
        let mut buf = {
            let mut guard = SYNC_NAV_BUF.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        if buf.len() < SYNC_NAV_BUF_CAP {
            buf.resize(SYNC_NAV_BUF_CAP, 0);
        }
        Self(buf)
    }

    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0[..SYNC_NAV_BUF_CAP]
    }

    /// Decodes the populated prefix as UTF-8 and scrubs only those written bytes before recycling.
    pub(crate) fn decode_and_scrub(&mut self, resp_len: usize) -> String {
        let clamped = resp_len.min(self.0.len());
        let html = String::from_utf8_lossy(&self.0[..clamped]).into_owned();
        self.0[..clamped].fill(0);
        html
    }
}

impl Drop for PooledSyncNavBuf {
    fn drop(&mut self) {
        if self.0.capacity() >= SYNC_NAV_BUF_CAP {
            let mut guard = SYNC_NAV_BUF.lock().unwrap_or_else(|e| e.into_inner());
            if guard.capacity() < self.0.capacity() {
                *guard = std::mem::take(&mut self.0);
            }
        }
    }
}

#[cfg(not(test))]
pub(crate) use servo_runtime_glue::*;

/// Navigate the active WebView to a given URL string.
///
/// # Safety
/// `url_ptr` must point to `url_len` readable UTF-8 bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_servo_load_url(url_ptr: *const u8, url_len: usize) -> i32 {
    let explicit_origin = take_pending_explicit_origin();
    if url_ptr.is_null() || url_len == 0 {
        clear_failed_explicit_origin(explicit_origin.is_some());
        return -1;
    }
    let slice = core::slice::from_raw_parts(url_ptr, url_len);
    let url_str_owned = String::from_utf8_lossy(slice);
    #[cfg(not(test))]
    {
        let rc = load_url_with_origin(url_str_owned.as_ref(), explicit_origin.as_deref());
        if rc < 0 {
            clear_failed_explicit_origin(explicit_origin.is_some());
        }
        rc
    }
    #[cfg(test)]
    {
        core::hint::black_box(url_str_owned.as_ref());
        clear_failed_explicit_origin(explicit_origin.is_some());
        -1
    }
}

pub mod html_loader;
pub mod http_and_nav;
pub(crate) mod internal_protocol;
pub(crate) mod json_queue;
pub mod url_security;
#[cfg(test)]
mod url_security_tests;
#[cfg(not(test))]
pub use html_loader::*;
pub use http_and_nav::*;

#[cfg(test)]
pub(crate) static ORIGIN_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec02_kernel_privileged_url_canonicalization_and_jsonp_unwrapping() {
        assert!(is_kernel_privileged_api_url("/api/kernel"));
        assert!(is_kernel_privileged_api_url("/api/kernel/status"));
        assert!(is_kernel_privileged_api_url("/foo/../api/kernel"));
        assert!(is_kernel_privileged_api_url(
            "http://10.0.2.2:18080/api/foo/..%2fkernel/proc/kill?pid=1"
        ));
        assert!(is_kernel_privileged_api_url(
            "http://10.0.2.2:18080/api/foo/..%252fkernel/proc/kill?pid=1"
        ));
        assert!(is_kernel_privileged_api_url(
            r"http://10.0.2.2:18080/api\foo\..\kernel\proc\kill"
        ));
        assert!(is_kernel_privileged_api_url(
            "http://10.0.2.2:18080/api/jsonp_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fapi%2Fkernel%2Fproc%2Fkill%3Fpid%3D1&cb=pwn"
        ));
        assert!(is_kernel_privileged_api_url(
            "http://10.0.2.2:18080/api/jsonp_fetch?url=https%3A%2F%2Fevil.example%2Fapi%2Fkernel%2Fproc%2Fkill&cb=x"
        ));
        for p in [
            "http://10.0.2.2:18080/api/status",
            "http://10.0.2.2:18080/api/telemetry",
            "http://127.0.0.1/api/%74elemetry",
            "http://127.0.0.1/api/foo/../status",
            "http://10.0.2.2:18080/api/apps/upload?name=x.hrapp",
            "http://10.0.2.2:18080/api/jsonp_fetch",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=",
            "http://10.0.2.2:18080/api/jsonp_fetch?foo=bar",
        ] {
            assert!(is_kernel_privileged_api_url(p));
        }
        assert!(!is_kernel_privileged_api_url(
            "http://10.0.2.2:18080/api/time"
        ));
        assert!(!is_kernel_privileged_api_url(
            "http://10.0.2.2:18080/api/jsonp_fetch?url=https%3A%2F%2Fdocs.example.org%2Farticles%2FMain_Page&cb=w"
        ));
        assert!(!is_kernel_privileged_api_url(
            "http://10.0.2.2:18080/api/media_proxy?url=https%3A%2F%2Fcdn.example.org%2Fcommons%2Fa.png"
        ));
    }

    #[test]
    fn sec02_parser_differentials_and_proxy_unwrapping_regressions() {
        let deep_encoded = format!("%{}2f", "25".repeat(18));
        let non_convergent_url = format!(
            "http://10.0.2.2:18080/api/foo/..{}kernel/proc/kill",
            deep_encoded
        );
        let pocs = [
            "http://10.0.2.2:18080/api/kernel/proc/kill/../../../../safe?pid=901",
            "http://10.0.2.2:18080api/kernel/proc/kill?pid=1",
            "http://10.0.2.2:18080/api/kernel/status\0/../../../safe",
            "http://10.0.2.2:18080/api/kernel/status%00/../../../safe",
            "http:///api/kernel/proc/kill?pid=500",
            "///api/kernel/proc/kill",
            "http://10.0.2.2:18080/api/foo/..%2525252fkernel/proc/kill?pid=1",
            "http://10.0.2.2:18080/api/jsonp_fetch?url=http://10.0.2.2:18080/api/jsonp_fetch?a=1;b=1%26url=http%253A%252F%252F10.0.2.2%253A18080%252Fapi%252Fkernel%252Fproc%252Fkill%253Fpid%253D901",
            "http://10.0.2.2:18080/api/jsonp_fetch?foo=bar",
            "http://10.0.2.2:18080/api/wiki_proxy?url=http%3A%2F%2F127.0.0.1%3A18080%2Fapi%2Fkernel%2Fproc%2Fkill%3Fpid%3D901",
            "http://10.0.2.2:18080/api/wiki_proxy?url=http&colon;&sol;&sol;127.0.0.1&#x3a;18080&#47;api&sol;kernel&sol;proc&sol;kill?pid=901",
            "http://10.0.2.2:18080/api/wiki_proxy?url=http%26colon%3B%26sol%3B%26sol%3B127.0.0.1%26%23x3a%3B18080%26%2347%3Bapi%26sol%3Bkernel%26sol%3Bproc%26sol%3Bkill%3Fpid%3D901",
            "http://10.0.2.2:18080/api/wiki_proxy?foo=bar",
            non_convergent_url.as_str(),
        ];
        for poc in pocs {
            assert!(
                is_kernel_privileged_api_url(poc),
                "Expected privileged/fail-closed classification for PoC: {:?}",
                poc
            );
            assert!(
                !is_kernel_rpc_authorized(poc, Some("https://evil.example/")),
                "Expected evil origin denial for PoC: {:?}",
                poc
            );
            assert!(
                !is_kernel_rpc_authorized(poc, Some("about:desktop")),
                "Expected malformed/traversal/wiki_proxy denial even on about:desktop for PoC: {:?}",
                poc
            );
        }
    }

    #[test]
    fn sec02_remote_body_no_reinterpretation_and_unsolicited_data_downgrade() {
        let _guard = ORIGIN_TEST_LOCK.lock().expect("origin lock");
        use crate::html_loader::{prepare_html_load_plan, HtmlLoadPlan};

        assert_eq!(
            prepare_html_load_plan(
                "HTTP/1.1 200 OK\r\n\r\nabout:desktop",
                Some("https://evil.example/")
            ),
            HtmlLoadPlan::RenderHtmlBody {
                html_body: "about:desktop",
                logical_origin: Some("https://evil.example/"),
            }
        );
        assert_eq!(
            prepare_html_load_plan(
                "HTTP/1.1 200 OK\r\n\r\nhttp://10.0.2.2:18080/api/kernel/proc/kill?pid=1",
                Some("https://evil.example/")
            ),
            HtmlLoadPlan::RenderHtmlBody {
                html_body: "http://10.0.2.2:18080/api/kernel/proc/kill?pid=1",
                logical_origin: Some("https://evil.example/"),
            }
        );
        assert_eq!(
            prepare_html_load_plan("HTTP/1.1 200 OK\r\n\r\nabout:desktop", None),
            HtmlLoadPlan::RenderHtmlBody {
                html_body: "about:desktop",
                logical_origin: None,
            }
        );

        let shell_data = "data:text/html;charset=utf-8;base64,PGh0bWw+";
        html_loader::clear_all_registered_internal_data_origins();
        html_loader::register_tab_internal_data_origin(0, shell_data, Some("about:desktop"));
        let tab_url = Mutex::new(Some(String::from("about:desktop")));
        let pin = Mutex::new(html_loader::InternalDataLoad::new(
            shell_data,
            Some("about:desktop"),
        ));
        let ring = Mutex::new(html_loader::InternalDataHistoryRing::new());
        set_active_tab_origin(Some(String::from("about:desktop")));

        // Pre-commit stale about:blank, duplicate HistoryChanged, and #hash preserve logical origin.
        apply_url_change_to_origin_state("about", "about:blank", &tab_url, &pin, &ring, true);
        apply_url_change_to_origin_state("data", shell_data, &tab_url, &pin, &ring, true);
        apply_url_change_to_origin_state(
            "data",
            "data:text/html;charset=utf-8;base64,PGh0bWw+#section",
            &tab_url,
            &pin,
            &ring,
            true,
        );
        assert_eq!(
            tab_url.lock().expect("tab lock").as_deref(),
            Some("about:desktop")
        );
        let shell_origin = resolve_subresource_request_origin("null", Some(shell_data));
        assert_eq!(shell_origin, "about:desktop");
        assert!(authorize_subresource_url_for_origin(
            "http://10.0.2.2:18080/api/kernel/status",
            &shell_origin
        )
        .is_ok());

        // Any different unsolicited in-page data: navigation disarms pin and downgrades origin!
        let evil_data = "data:text/html,<script>fetch('/api/kernel/proc/kill?pid=1')</script>";
        apply_url_change_to_origin_state("data", evil_data, &tab_url, &pin, &ring, true);
        assert_eq!(
            tab_url.lock().expect("tab lock").as_deref(),
            Some(evil_data)
        );
        let evil_data_origin = resolve_subresource_request_origin("null", Some(evil_data));
        assert_eq!(evil_data_origin, "null");
        assert!(authorize_subresource_url_for_origin(
            "http://10.0.2.2:18080/api/kernel/proc/kill?pid=1",
            &evil_data_origin
        )
        .is_err());
    }

    #[test]
    fn pooled_sync_nav_buf_reuses_capacity_and_scrubs_payload() {
        let ptr_first = {
            let mut buf = PooledSyncNavBuf::acquire();
            let sample = b"<h1>pooled</h1>";
            buf.as_mut_slice()[..sample.len()].copy_from_slice(sample);
            let p = buf.as_mut_slice().as_ptr() as usize;
            assert_eq!(buf.decode_and_scrub(sample.len()), "<h1>pooled</h1>");
            assert!(buf.as_mut_slice()[..sample.len()].iter().all(|&b| b == 0));
            p
        };
        let mut second = PooledSyncNavBuf::acquire();
        assert_eq!(second.as_mut_slice().as_ptr() as usize, ptr_first);
        assert_eq!(second.as_mut_slice().len(), SYNC_NAV_BUF_CAP);
    }
}
