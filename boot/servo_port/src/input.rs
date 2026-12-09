//! Input event translation and C-ABI injection for the HR-OS Servo port.

pub const MOD_SHIFT: i32 = 0x01;
pub const MOD_CTRL: i32 = 0x02;
pub const MOD_ALT: i32 = 0x04;
pub const MOD_META: i32 = 0x08;

pub const MOD_KEY_SHIFT: i32 = 1;
pub const MOD_KEY_CTRL: i32 = 2;
pub const MOD_KEY_ALT: i32 = 3;
pub const MOD_KEY_META: i32 = 4;

pub const NAMED_KEY_ARROW_UP: i32 = 1;
pub const NAMED_KEY_ARROW_DOWN: i32 = 2;
pub const NAMED_KEY_ARROW_LEFT: i32 = 3;
pub const NAMED_KEY_ARROW_RIGHT: i32 = 4;
pub const NAMED_KEY_HOME: i32 = 5;
pub const NAMED_KEY_END: i32 = 6;
pub const NAMED_KEY_PAGE_UP: i32 = 7;
pub const NAMED_KEY_PAGE_DOWN: i32 = 8;
pub const NAMED_KEY_INSERT: i32 = 9;
pub const NAMED_KEY_DELETE: i32 = 10;
pub const NAMED_KEY_SCROLL_LOCK: i32 = 11;

pub const NAMED_KEY_F1: i32 = 101;
pub const NAMED_KEY_F2: i32 = 102;
pub const NAMED_KEY_F3: i32 = 103;
pub const NAMED_KEY_F4: i32 = 104;
pub const NAMED_KEY_F5: i32 = 105;
pub const NAMED_KEY_F6: i32 = 106;
pub const NAMED_KEY_F7: i32 = 107;
pub const NAMED_KEY_F8: i32 = 108;
pub const NAMED_KEY_F9: i32 = 109;
pub const NAMED_KEY_F10: i32 = 110;
pub const NAMED_KEY_F11: i32 = 111;
pub const NAMED_KEY_F12: i32 = 112;

pub(crate) const INPUT_EVENT_PINCH_ZOOM: u32 = 15;
pub(crate) const PINCH_SCALE_MILLI_UNIT: i32 = 1000;
pub(crate) const MIN_PINCH_SCALE_MILLI: i32 = 250;
pub(crate) const MAX_PINCH_SCALE_MILLI: i32 = 4000;

/// Decodes a fixed-point milli-scale pinch zoom delta (`1000` = `1.0x`), rejecting non-positive
/// values and clamping into [`MIN_PINCH_SCALE_MILLI`]..=[`MAX_PINCH_SCALE_MILLI`].
#[inline]
pub fn decode_pinch_scale_delta(scale_delta_milli: i32) -> Option<f32> {
    if scale_delta_milli <= 0 {
        return None;
    }
    let clamped = scale_delta_milli.clamp(MIN_PINCH_SCALE_MILLI, MAX_PINCH_SCALE_MILLI);
    Some((clamped as f32) / (PINCH_SCALE_MILLI_UNIT as f32))
}

/// Decoded modifier state from the shared `MOD_*` bitmask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedModifiers {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

/// Decode a `MOD_*` bitmask into strongly-typed modifier booleans.
pub const fn decode_modifier_flags(mask: i32) -> DecodedModifiers {
    DecodedModifiers {
        shift: (mask & MOD_SHIFT) != 0,
        ctrl: (mask & MOD_CTRL) != 0,
        alt: (mask & MOD_ALT) != 0,
        meta: (mask & MOD_META) != 0,
    }
}

/// Map a `NAMED_KEY_*` identifier (`event_type = 13`) to its W3C `(NamedKey, Code)` strings.
pub const fn named_key_id_to_w3c_name_and_code(
    key_id: i32,
) -> Option<(&'static str, &'static str)> {
    match key_id {
        NAMED_KEY_ARROW_UP => Some(("ArrowUp", "ArrowUp")),
        NAMED_KEY_ARROW_DOWN => Some(("ArrowDown", "ArrowDown")),
        NAMED_KEY_ARROW_LEFT => Some(("ArrowLeft", "ArrowLeft")),
        NAMED_KEY_ARROW_RIGHT => Some(("ArrowRight", "ArrowRight")),
        NAMED_KEY_HOME => Some(("Home", "Home")),
        NAMED_KEY_END => Some(("End", "End")),
        NAMED_KEY_PAGE_UP => Some(("PageUp", "PageUp")),
        NAMED_KEY_PAGE_DOWN => Some(("PageDown", "PageDown")),
        NAMED_KEY_INSERT => Some(("Insert", "Insert")),
        NAMED_KEY_DELETE => Some(("Delete", "Delete")),
        NAMED_KEY_SCROLL_LOCK => Some(("ScrollLock", "ScrollLock")),
        NAMED_KEY_F1 => Some(("F1", "F1")),
        NAMED_KEY_F2 => Some(("F2", "F2")),
        NAMED_KEY_F3 => Some(("F3", "F3")),
        NAMED_KEY_F4 => Some(("F4", "F4")),
        NAMED_KEY_F5 => Some(("F5", "F5")),
        NAMED_KEY_F6 => Some(("F6", "F6")),
        NAMED_KEY_F7 => Some(("F7", "F7")),
        NAMED_KEY_F8 => Some(("F8", "F8")),
        NAMED_KEY_F9 => Some(("F9", "F9")),
        NAMED_KEY_F10 => Some(("F10", "F10")),
        NAMED_KEY_F11 => Some(("F11", "F11")),
        NAMED_KEY_F12 => Some(("F12", "F12")),
        _ => None,
    }
}

/// Map a `MOD_KEY_*` identifier (`event_type = 14`) to its W3C `(NamedKey, Code)` strings.
pub const fn mod_key_id_to_w3c(mod_key: i32) -> Option<(&'static str, &'static str)> {
    match mod_key {
        MOD_KEY_SHIFT => Some(("Shift", "ShiftLeft")),
        MOD_KEY_CTRL => Some(("Control", "ControlLeft")),
        MOD_KEY_ALT => Some(("Alt", "AltLeft")),
        MOD_KEY_META => Some(("Meta", "MetaLeft")),
        _ => None,
    }
}

/// Map a printable US-QWERTY character (shifted or unshifted) to its W3C physical `Code` string.
pub const fn char_to_w3c_code_name(ch: char) -> &'static str {
    const LETTER_CODES: [&str; 26] = [
        "KeyA", "KeyB", "KeyC", "KeyD", "KeyE", "KeyF", "KeyG", "KeyH", "KeyI", "KeyJ", "KeyK",
        "KeyL", "KeyM", "KeyN", "KeyO", "KeyP", "KeyQ", "KeyR", "KeyS", "KeyT", "KeyU", "KeyV",
        "KeyW", "KeyX", "KeyY", "KeyZ",
    ];
    match ch {
        'a'..='z' => LETTER_CODES[(ch as usize) - ('a' as usize)],
        'A'..='Z' => LETTER_CODES[(ch as usize) - ('A' as usize)],
        '0' | ')' => "Digit0",
        '1' | '!' => "Digit1",
        '2' | '@' => "Digit2",
        '3' | '#' => "Digit3",
        '4' | '$' => "Digit4",
        '5' | '%' => "Digit5",
        '6' | '^' => "Digit6",
        '7' | '&' => "Digit7",
        '8' | '*' => "Digit8",
        '9' | '(' => "Digit9",
        ' ' => "Space",
        '-' | '_' => "Minus",
        '=' | '+' => "Equal",
        '[' | '{' => "BracketLeft",
        ']' | '}' => "BracketRight",
        ';' | ':' => "Semicolon",
        '\'' | '"' => "Quote",
        '`' | '~' => "Backquote",
        '\\' | '|' => "Backslash",
        ',' | '<' => "Comma",
        '.' | '>' => "Period",
        '/' | '?' => "Slash",
        _ => "Unidentified",
    }
}

/// Validates linear 32-bpp framebuffer dimensions and scanline pitch (`fb_pitch >= fb_width * 4`).
#[inline]
pub const fn is_valid_render_fb_geometry(fb_width: i64, fb_height: i64, fb_pitch: i64) -> bool {
    if fb_width <= 0 || fb_height <= 0 || fb_width > 16_384 || fb_height > 16_384 {
        return false;
    }
    let Some(min_pitch) = fb_width.checked_mul(4) else {
        return false;
    };
    fb_pitch >= min_pitch && fb_pitch <= (u32::MAX as i64)
}

#[cfg(not(test))]
mod servo_input_glue {
    use core::str::FromStr;
    use std::sync::atomic::Ordering;

    use dpi::PhysicalSize;
    use servo::{
        Code, DevicePoint, InputEvent, Key, KeyState, KeyboardEvent, Location, Modifiers,
        MouseButton, MouseButtonAction, MouseButtonEvent, MouseLeftViewportEvent, MouseMoveEvent,
        NamedKey, RenderingContext, WebView, WebViewPoint, WheelDelta, WheelEvent, WheelMode,
    };

    use crate::{
        ensure_context_current, hr_servo_init, hr_servo_present_frame, hr_servo_tick,
        rendering_context::HrOsRenderingContext, serial_log, ServoState, TabData,
        INPUT_ACTIVITY_TICKS, SERVO_STATE,
    };

    pub(crate) fn char_to_key_and_code(ch: char) -> (Key, Code) {
        let key = Key::Character(ch.to_string());
        let code = match Code::from_str(super::char_to_w3c_code_name(ch)) {
            Ok(c) => c,
            Err(_unrecognized) => Code::Unidentified,
        };
        (key, code)
    }

    pub(crate) fn decode_modifiers(mask: i32) -> Modifiers {
        let flags = super::decode_modifier_flags(mask);
        let mut mods = Modifiers::empty();
        if flags.shift {
            mods |= Modifiers::SHIFT;
        }
        if flags.ctrl {
            mods |= Modifiers::CONTROL;
        }
        if flags.alt {
            mods |= Modifiers::ALT;
        }
        if flags.meta {
            mods |= Modifiers::META;
        }
        mods
    }

    fn named_key_id_to_servo(key_id: i32) -> Option<(Key, Code)> {
        let (key_name, code_name) = super::named_key_id_to_w3c_name_and_code(key_id)?;
        let named = match NamedKey::from_str(key_name) {
            Ok(k) => k,
            Err(_parse_err) => return None,
        };
        let code = match Code::from_str(code_name) {
            Ok(c) => c,
            Err(_parse_err) => return None,
        };
        Some((Key::Named(named), code))
    }

    fn mod_key_id_to_servo(mod_key: i32) -> Option<(Key, Code)> {
        let (key_name, code_name) = super::mod_key_id_to_w3c(mod_key)?;
        let named = match NamedKey::from_str(key_name) {
            Ok(k) => k,
            Err(_parse_err) => return None,
        };
        let code = match Code::from_str(code_name) {
            Ok(c) => c,
            Err(_parse_err) => return None,
        };
        Some((Key::Named(named), code))
    }

    fn dispatch_key_press(webview: &WebView, key: Key, code: Code, modifiers: Modifiers) {
        webview.notify_input_event(InputEvent::Keyboard(KeyboardEvent::new_without_event(
            KeyState::Down,
            key.clone(),
            code,
            Location::Standard,
            modifiers,
            false,
            false,
        )));
        webview.notify_input_event(InputEvent::Keyboard(KeyboardEvent::new_without_event(
            KeyState::Up,
            key,
            code,
            Location::Standard,
            modifiers,
            false,
            false,
        )));
    }

    fn dispatch_modifier_transition(
        webview: &WebView,
        mod_key: i32,
        modifiers: Modifiers,
        is_down: bool,
    ) -> i32 {
        let Some((key, code)) = mod_key_id_to_servo(mod_key) else {
            return -1;
        };
        let state = if is_down {
            KeyState::Down
        } else {
            KeyState::Up
        };
        webview.notify_input_event(InputEvent::Keyboard(KeyboardEvent::new_without_event(
            state,
            key,
            code,
            Location::Left,
            modifiers,
            false,
            false,
        )));
        0
    }

    fn dispatch_mouse_down(webview: &WebView, pt: DevicePoint, button: MouseButton) {
        let point = WebViewPoint::Device(pt);
        webview.notify_input_event(InputEvent::MouseMove(MouseMoveEvent::new(point)));
        webview.notify_input_event(InputEvent::MouseButton(MouseButtonEvent::new(
            MouseButtonAction::Down,
            button,
            point,
        )));
    }

    fn dispatch_keyboard_inject_event(
        webview: &WebView,
        event_type: u32,
        arg1: i32,
        arg2: i32,
        arg3: i32,
    ) -> i32 {
        match event_type {
            4 => {
                let (key, code) = char_to_key_and_code((arg1 as u8) as char);
                dispatch_key_press(webview, key, code, decode_modifiers(arg2));
                0
            }
            5..=8 => {
                let (key, code) = match event_type {
                    5 => (Key::Named(NamedKey::Enter), Code::Enter),
                    6 => (Key::Named(NamedKey::Backspace), Code::Backspace),
                    7 => (Key::Named(NamedKey::Tab), Code::Tab),
                    _ => (Key::Named(NamedKey::Escape), Code::Escape),
                };
                dispatch_key_press(webview, key, code, decode_modifiers(arg2));
                0
            }
            13 => {
                let Some((key, code)) = named_key_id_to_servo(arg1) else {
                    return -1;
                };
                dispatch_key_press(webview, key, code, decode_modifiers(arg2));
                0
            }
            14 => dispatch_modifier_transition(webview, arg1, decode_modifiers(arg2), arg3 != 0),
            _ => -1,
        }
    }

    /// Translate raw input actions into Servo `InputEvent`s and dispatch to `WebView`.
    ///
    /// Event kinds:
    /// - 0: None
    /// - 1: Scroll (arg1=dx, arg2=dy)
    /// - 2: MouseClick / MouseDown Left (arg1=x, arg2=y)
    /// - 3: MouseMove (arg1=x, arg2=y)
    /// - 4: CharTyped (arg1=char_code, arg2=modifiers)
    /// - 5: Enter (arg2=modifiers)
    /// - 6: Backspace (arg2=modifiers)
    /// - 7: Tab (arg2=modifiers)
    /// - 8: Escape (arg2=modifiers)
    /// - 9: RightClick (arg1=x, arg2=y, arg3=1)
    /// - 10: MiddleClick (arg1=x, arg2=y, arg3=2)
    /// - 11: ButtonUp (arg1=x, arg2=y, arg3=button_idx)
    /// - 12: MouseLeftViewport
    /// - 13: NamedKeyPress (arg1=key_id, arg2=modifiers)
    /// - 14: ModifierTransition (arg1=mod_key, arg2=modifiers, arg3=is_down)
    /// - 15: PinchZoom (arg1=scale_delta_milli, arg2=center_x, arg3=center_y)
    ///
    /// # Safety
    /// Must be called on the main Servo embedder thread when `SERVO_STATE` is not concurrently mutated.
    pub(crate) fn dispatch_translated_input_to_webview(
        webview: &WebView,
        event_type: u32,
        arg1: i32,
        arg2: i32,
        arg3: i32,
        mouse_pt: DevicePoint,
    ) -> i32 {
        match event_type {
            0 => 0,
            1 => {
                let delta = WheelDelta {
                    x: arg1 as f64,
                    y: arg2 as f64,
                    z: 0.0,
                    mode: WheelMode::DeltaPixel,
                };
                webview.notify_input_event(InputEvent::Wheel(WheelEvent::new(
                    delta,
                    WebViewPoint::Device(mouse_pt),
                    Modifiers::empty(),
                )));
                0
            }
            2 => {
                dispatch_mouse_down(webview, mouse_pt, MouseButton::Primary);
                0
            }
            3 => {
                webview.notify_input_event(InputEvent::MouseMove(MouseMoveEvent::new(
                    WebViewPoint::Device(mouse_pt),
                )));
                0
            }
            4..=8 | 13 | 14 => {
                dispatch_keyboard_inject_event(webview, event_type, arg1, arg2, arg3)
            }
            9 | 10 => {
                let btn = if event_type == 9 {
                    MouseButton::Secondary
                } else {
                    MouseButton::Auxiliary
                };
                dispatch_mouse_down(webview, mouse_pt, btn);
                0
            }
            11 => {
                let btn = match arg3 {
                    0 => MouseButton::Primary,
                    1 => MouseButton::Secondary,
                    2 => MouseButton::Auxiliary,
                    other => MouseButton::Other(other as u16),
                };
                webview.notify_input_event(InputEvent::MouseButton(MouseButtonEvent::new(
                    MouseButtonAction::Up,
                    btn,
                    WebViewPoint::Device(mouse_pt),
                )));
                0
            }
            12 => {
                webview.notify_input_event(InputEvent::MouseLeftViewport(
                    MouseLeftViewportEvent::default(),
                ));
                0
            }
            super::INPUT_EVENT_PINCH_ZOOM => {
                let Some(delta) = super::decode_pinch_scale_delta(arg1) else {
                    return -1;
                };
                webview.adjust_pinch_zoom(delta, DevicePoint::new(arg2 as f32, arg3 as f32));
                0
            }
            _ => -1,
        }
    }

    #[no_mangle]
    pub unsafe extern "C" fn hr_servo_inject_event(
        event_type: u32,
        arg1: i32,
        arg2: i32,
        arg3: i32,
    ) -> i32 {
        let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
            Some(s) => s,
            None => return -1,
        };
        let active_tab = match state.tabs.get(state.active_tab_idx) {
            Some(t) => t,
            None => return -1,
        };
        if (1..=super::INPUT_EVENT_PINCH_ZOOM).contains(&event_type) {
            INPUT_ACTIVITY_TICKS.store(8, Ordering::Release);
        }
        if let Some(rc) = state.browser_pane.try_route_input(
            event_type,
            arg1,
            arg2,
            arg3,
            &state.last_mouse_point,
            active_tab,
        ) {
            return rc;
        }
        let mouse_pt = if matches!(event_type, 2 | 3 | 9 | 10 | 11) {
            let pt = DevicePoint::new(arg1 as f32, arg2 as f32);
            state.last_mouse_point.set(pt);
            pt
        } else {
            state.last_mouse_point.get()
        };
        dispatch_translated_input_to_webview(
            &active_tab.webview,
            event_type,
            arg1,
            arg2,
            arg3,
            mouse_pt,
        )
    }

    const MIN_PRESENT_STYLED_PIXELS: usize = 101;
    const MIN_READY_STYLED_PIXELS: usize = 501;

    unsafe fn count_styled_pixels(
        rendering_context: &HrOsRenderingContext,
        layout_width: u32,
        layout_height: u32,
        early_exit_threshold: usize,
    ) -> usize {
        if early_exit_threshold == 0 {
            return 0;
        }
        let context = rendering_context.context();
        let (real_ptr, real_w, real_h, real_stride) = context.get_color_buffer(0, false);
        let src_w = if real_w > 0 {
            real_w as usize
        } else {
            layout_width as usize
        };
        let src_h = if real_h > 0 {
            real_h as usize
        } else {
            layout_height as usize
        };
        let min_row_bytes = src_w.saturating_mul(4);
        let src_stride = if real_stride > 0 && (real_stride as usize) >= min_row_bytes {
            real_stride as usize
        } else {
            min_row_bytes
        };
        let src_buf = rendering_context.buffer.borrow();
        let src_ptr = if !real_ptr.is_null() && (real_stride as usize) >= min_row_bytes {
            real_ptr as *const u8
        } else {
            if src_buf.len() < src_h.saturating_mul(min_row_bytes) {
                return 0;
            }
            src_buf.as_ptr()
        };

        let mut non_white: usize = 0;
        for y in 0..src_h {
            let row_ptr = src_ptr.add(y * src_stride);
            for x in 0..src_w {
                let px = core::ptr::read_unaligned(row_ptr.add(x * 4).cast::<u32>());
                if px != 0xFFFF_FFFF && px != 0 {
                    non_white += 1;
                    if non_white >= early_exit_threshold {
                        return non_white;
                    }
                }
            }
        }
        non_white
    }

    unsafe fn warmup_servo_before_navigation(layout_width: u32, layout_height: u32) {
        let is_new = (&*core::ptr::addr_of!(SERVO_STATE)).is_none();
        if is_new {
            serial_log(b"[SERVO] Initializing persistent Servo instance with about:blank...");
            hr_servo_init(layout_width, layout_height, core::ptr::null_mut(), 0);
            for _ in 0..4 {
                let mut dummy = false;
                hr_servo_tick(&mut dummy);
                let ready = (&*core::ptr::addr_of!(SERVO_STATE))
                    .as_ref()
                    .and_then(|s| s.tabs.get(s.active_tab_idx))
                    .is_some_and(|t| t.delegate.load_complete.load(Ordering::Acquire));
                if ready {
                    break;
                }
            }
        } else {
            for _ in 0..2 {
                let mut dummy = false;
                hr_servo_tick(&mut dummy);
            }
        }
    }

    fn is_desktop_render_target(html: &str, explicit_origin: Option<&str>) -> bool {
        matches!(
            crate::html_loader::classify_load_html_input(html, explicit_origin),
            crate::html_loader::LoadHtmlInputKind::RenderBuiltinAbout {
                logical_origin: "about:desktop",
                ..
            }
        ) || explicit_origin.is_some_and(|o| o.eq_ignore_ascii_case("about:desktop"))
    }

    unsafe fn pump_render_until_ready(
        state: &ServoState,
        active_tab: &TabData,
        is_desktop: bool,
        layout_width: u32,
        layout_height: u32,
        fb_ptr: *mut u8,
        fb_pitch: u32,
    ) {
        const MAX_ITERATIONS: u64 = 40;
        let min_iters = if is_desktop { 4 } else { 2 };
        let mut iterations: u64 = 0;
        let mut non_white: usize = 0;

        loop {
            let mut needs_present = false;
            hr_servo_tick(&mut needs_present);
            iterations += 1;

            let load_done = active_tab.delegate.load_complete.load(Ordering::Acquire);
            let force_final_paint = !needs_present && (load_done || iterations >= MAX_ITERATIONS);
            if force_final_paint {
                ensure_context_current(&state.rendering_context);
                state.rendering_context.prepare_for_rendering();
                active_tab.webview.paint();
                state.rendering_context.present();
            }

            if needs_present || force_final_paint {
                let threshold =
                    if iterations >= min_iters || load_done || iterations >= MAX_ITERATIONS {
                        MIN_READY_STYLED_PIXELS
                    } else {
                        MIN_PRESENT_STYLED_PIXELS
                    };
                non_white = count_styled_pixels(
                    &state.rendering_context,
                    layout_width,
                    layout_height,
                    threshold,
                );
                if !fb_ptr.is_null() && non_white >= MIN_PRESENT_STYLED_PIXELS {
                    hr_servo_present_frame(fb_ptr, layout_width, layout_height, fb_pitch);
                }
            }

            if load_done || (iterations >= min_iters && non_white >= MIN_READY_STYLED_PIXELS) {
                serial_log(
                    format!(
                        "[SERVO] Desktop frame ready with {} styled pixels at iteration {}!",
                        non_white, iterations
                    )
                    .as_bytes(),
                );
                break;
            }
            if iterations >= MAX_ITERATIONS {
                serial_log(
                    format!(
                        "[SERVO] Iteration limit reached ({}). Styled pixels: {}",
                        iterations, non_white
                    )
                    .as_bytes(),
                );
                break;
            }
        }
    }

    pub(crate) fn render_with_servo(
        html: &str,
        explicit_origin: Option<&str>,
        width: u32,
        height: u32,
        fb_ptr: *mut u8,
        fb_pitch: u32,
    ) -> bool {
        let layout_width = if width == 0 { 800 } else { width };
        let layout_height = if height == 0 { 600 } else { height };

        unsafe {
            warmup_servo_before_navigation(layout_width, layout_height);

            let state = match (&mut *core::ptr::addr_of_mut!(SERVO_STATE)).as_mut() {
                Some(s) => s,
                None => return false,
            };
            let size = PhysicalSize::new(layout_width.max(1), layout_height.max(1));
            state.viewport_size = size;
            let active_tab = match state.tabs.get(state.active_tab_idx) {
                Some(t) => t,
                None => return false,
            };
            active_tab.delegate.viewport.set(size);
            active_tab.webview.resize(size);
            active_tab
                .delegate
                .load_complete
                .store(false, Ordering::Release);
            active_tab
                .delegate
                .frames_after_load
                .store(0, Ordering::Release);

            let is_desktop = is_desktop_render_target(html, explicit_origin);

            serial_log(
                b"[SERVO] Loading target HTML/URL into WebView while event loop is active...",
            );
            if crate::html_loader::load_classified_html(html, explicit_origin) < 0 {
                serial_log(b"[SERVO] ERROR: hr_servo_load_html failed");
                return false;
            }

            pump_render_until_ready(
                state,
                active_tab,
                is_desktop,
                layout_width,
                layout_height,
                fb_ptr,
                fb_pitch,
            );

            if !fb_ptr.is_null() {
                serial_log(
                    b"[SERVO] Direct zero-copy blit from SWGL color buffer to VGA framebuffer...",
                );
                if hr_servo_present_frame(fb_ptr, layout_width, layout_height, fb_pitch) == 0 {
                    serial_log(b"[SERVO] Blit complete!");
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(not(test))]
pub use servo_input_glue::*;

/// Render an HTML page to a framebuffer using the Servo browser engine (snapshot compatibility).
///
/// # Safety
/// - `html_ptr` must point to `html_len` valid UTF-8 bytes.
/// - `fb_ptr` must point to a writable framebuffer of at least
///   `fb_height * fb_pitch` bytes in BGRX format.
#[no_mangle]
pub unsafe extern "C" fn hr_servo_render_page(
    html_ptr: *const u8,
    html_len: usize,
    fb_ptr: *mut u8,
    fb_width: i64,
    fb_height: i64,
    fb_pitch: i64,
) -> i64 {
    let explicit_origin = crate::take_pending_explicit_origin();
    if html_ptr.is_null()
        || html_len == 0
        || fb_ptr.is_null()
        || !is_valid_render_fb_geometry(fb_width, fb_height, fb_pitch)
    {
        crate::clear_failed_explicit_origin(explicit_origin.is_some());
        #[cfg(not(test))]
        crate::serial_log(b"[SERVO] Invalid arguments");
        return -1;
    }

    #[cfg(not(test))]
    {
        let html_bytes = core::slice::from_raw_parts(html_ptr, html_len);
        let html_cow = String::from_utf8_lossy(html_bytes);
        if render_with_servo(
            html_cow.as_ref(),
            explicit_origin.as_deref(),
            fb_width as u32,
            fb_height as u32,
            fb_ptr,
            fb_pitch as u32,
        ) {
            0
        } else {
            crate::clear_failed_explicit_origin(explicit_origin.is_some());
            crate::serial_log(b"[SERVO] ERROR: render_with_servo failed");
            -1
        }
    }
    #[cfg(test)]
    {
        core::hint::black_box(fb_pitch);
        crate::clear_failed_explicit_origin(explicit_origin.is_some());
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_named_key_ids_map_all_navigation_and_function_keys() {
        const EXPECTED_NAV: [(i32, &str, &str); 11] = [
            (NAMED_KEY_ARROW_UP, "ArrowUp", "ArrowUp"),
            (NAMED_KEY_ARROW_DOWN, "ArrowDown", "ArrowDown"),
            (NAMED_KEY_ARROW_LEFT, "ArrowLeft", "ArrowLeft"),
            (NAMED_KEY_ARROW_RIGHT, "ArrowRight", "ArrowRight"),
            (NAMED_KEY_HOME, "Home", "Home"),
            (NAMED_KEY_END, "End", "End"),
            (NAMED_KEY_PAGE_UP, "PageUp", "PageUp"),
            (NAMED_KEY_PAGE_DOWN, "PageDown", "PageDown"),
            (NAMED_KEY_INSERT, "Insert", "Insert"),
            (NAMED_KEY_DELETE, "Delete", "Delete"),
            (NAMED_KEY_SCROLL_LOCK, "ScrollLock", "ScrollLock"),
        ];
        for (idx, &(key_id, exp_name, exp_code)) in EXPECTED_NAV.iter().enumerate() {
            assert_eq!(key_id, (idx as i32) + 1);
            assert_eq!(
                named_key_id_to_w3c_name_and_code(key_id),
                Some((exp_name, exp_code))
            );
        }

        const EXPECTED_FN: [(i32, &str, &str); 12] = [
            (NAMED_KEY_F1, "F1", "F1"),
            (NAMED_KEY_F2, "F2", "F2"),
            (NAMED_KEY_F3, "F3", "F3"),
            (NAMED_KEY_F4, "F4", "F4"),
            (NAMED_KEY_F5, "F5", "F5"),
            (NAMED_KEY_F6, "F6", "F6"),
            (NAMED_KEY_F7, "F7", "F7"),
            (NAMED_KEY_F8, "F8", "F8"),
            (NAMED_KEY_F9, "F9", "F9"),
            (NAMED_KEY_F10, "F10", "F10"),
            (NAMED_KEY_F11, "F11", "F11"),
            (NAMED_KEY_F12, "F12", "F12"),
        ];
        for (idx, &(key_id, exp_name, exp_code)) in EXPECTED_FN.iter().enumerate() {
            assert_eq!(key_id, 101 + (idx as i32));
            assert_eq!(
                named_key_id_to_w3c_name_and_code(key_id),
                Some((exp_name, exp_code))
            );
        }

        for invalid_id in [-1, 0, 12, 50, 100, 113, i32::MAX] {
            assert_eq!(named_key_id_to_w3c_name_and_code(invalid_id), None);
        }
    }

    #[test]
    fn test_mod_key_ids_and_modifier_bitmask_combinations() {
        assert_eq!(
            mod_key_id_to_w3c(MOD_KEY_SHIFT),
            Some(("Shift", "ShiftLeft"))
        );
        assert_eq!(
            mod_key_id_to_w3c(MOD_KEY_CTRL),
            Some(("Control", "ControlLeft"))
        );
        assert_eq!(mod_key_id_to_w3c(MOD_KEY_ALT), Some(("Alt", "AltLeft")));
        assert_eq!(mod_key_id_to_w3c(MOD_KEY_META), Some(("Meta", "MetaLeft")));
        for invalid_mod in [-1, 0, 5, 99] {
            assert_eq!(mod_key_id_to_w3c(invalid_mod), None);
        }

        assert_eq!(
            decode_modifier_flags(MOD_SHIFT | MOD_ALT),
            DecodedModifiers {
                shift: true,
                ctrl: false,
                alt: true,
                meta: false,
            }
        );
        assert_eq!(
            decode_modifier_flags(MOD_META),
            DecodedModifiers {
                shift: false,
                ctrl: false,
                alt: false,
                meta: true,
            }
        );

        for mask in 0..16 {
            let decoded = decode_modifier_flags(mask);
            assert_eq!(decoded.shift, (mask & 0x01) != 0);
            assert_eq!(decoded.ctrl, (mask & 0x02) != 0);
            assert_eq!(decoded.alt, (mask & 0x04) != 0);
            assert_eq!(decoded.meta, (mask & 0x08) != 0);
        }
    }

    #[test]
    fn test_char_to_w3c_code_name_shifted_and_unshifted() {
        assert_eq!(char_to_w3c_code_name('a'), "KeyA");
        assert_eq!(char_to_w3c_code_name('Z'), "KeyZ");
        for &(ch, shifted_ch, code) in &[
            ('1', '!', "Digit1"),
            ('2', '@', "Digit2"),
            ('3', '#', "Digit3"),
            ('4', '$', "Digit4"),
            ('5', '%', "Digit5"),
            ('6', '^', "Digit6"),
            ('7', '&', "Digit7"),
            ('8', '*', "Digit8"),
            ('9', '(', "Digit9"),
            ('0', ')', "Digit0"),
            ('-', '_', "Minus"),
            ('=', '+', "Equal"),
            ('[', '{', "BracketLeft"),
            (']', '}', "BracketRight"),
            (';', ':', "Semicolon"),
            ('\'', '"', "Quote"),
            ('`', '~', "Backquote"),
            ('\\', '|', "Backslash"),
            (',', '<', "Comma"),
            ('.', '>', "Period"),
            ('/', '?', "Slash"),
        ] {
            assert_eq!(char_to_w3c_code_name(ch), code);
            assert_eq!(char_to_w3c_code_name(shifted_ch), code);
        }
        assert_eq!(char_to_w3c_code_name(' '), "Space");
        assert_eq!(char_to_w3c_code_name('\x07'), "Unidentified");
    }

    #[test]
    fn test_fb_pitch_validation_and_tagged_request_origin_isolation() {
        assert!(is_valid_render_fb_geometry(800, 600, 3200));
        assert!(is_valid_render_fb_geometry(800, 600, 4096));
        assert!(!is_valid_render_fb_geometry(800, 600, 3199));
        assert!(!is_valid_render_fb_geometry(800, 600, 0));
        assert!(!is_valid_render_fb_geometry(800, 600, -3200));
        assert!(!is_valid_render_fb_geometry(0, 600, 3200));

        let make_tagged =
            |tab_id: u32, orig: &str, url: &str| crate::http_and_nav::TaggedQueuedHttpReq {
                tab_id,
                captured_origin: Some(String::from(orig)),
                req: crate::http_and_nav::QueuedHttpReq {
                    req_type: String::from("fetch"),
                    id: 1,
                    url: String::from(url),
                    method: String::from("GET"),
                    headers: Vec::new(),
                    body: String::new(),
                },
            };

        // Cross-tab TOCTOU: request queued by evil tab 1 must never execute on desktop tab 0!
        assert!(!crate::http_and_nav::authorize_tagged_queued_request(
            &make_tagged(1, "https://evil.example/", "/api/kernel/proc/kill?pid=1"),
            "http://10.0.2.2:18080/api/kernel/proc/kill?pid=1",
            0,
            Some("about:desktop"),
        ));
        // Same-tab TOCTOU: request queued while tab 0 was on evil.example must be denied even if tab 0 later navigated to about:desktop!
        assert!(!crate::http_and_nav::authorize_tagged_queued_request(
            &make_tagged(0, "https://evil.example/", "/api/kernel/proc/kill?pid=1"),
            "http://10.0.2.2:18080/api/kernel/proc/kill?pid=1",
            0,
            Some("about:desktop"),
        ));
        // Legitimate desktop tab 0 request succeeds
        assert!(crate::http_and_nav::authorize_tagged_queued_request(
            &make_tagged(0, "about:desktop", "/api/kernel/status"),
            "http://10.0.2.2:18080/api/kernel/status",
            0,
            Some("about:desktop"),
        ));
    }

    #[test]
    fn test_decode_pinch_scale_delta_bounds_and_invalid_values() {
        assert_eq!(INPUT_EVENT_PINCH_ZOOM, 15);
        assert_eq!(PINCH_SCALE_MILLI_UNIT, 1000);
        assert_eq!(MIN_PINCH_SCALE_MILLI, 250);
        assert_eq!(MAX_PINCH_SCALE_MILLI, 4000);
        assert_eq!(decode_pinch_scale_delta(0), None);
        assert_eq!(decode_pinch_scale_delta(-1), None);
        assert_eq!(decode_pinch_scale_delta(i32::MIN), None);
        assert_eq!(decode_pinch_scale_delta(1), Some(0.25));
        assert_eq!(decode_pinch_scale_delta(250), Some(0.25));
        assert_eq!(decode_pinch_scale_delta(1000), Some(1.0));
        assert_eq!(decode_pinch_scale_delta(1250), Some(1.25));
        assert_eq!(decode_pinch_scale_delta(4000), Some(4.0));
        assert_eq!(decode_pinch_scale_delta(9999), Some(4.0));
    }
}
