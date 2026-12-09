use super::*;

#[derive(Clone, Copy, PartialEq)]
pub enum InputAction {
    None,
    MouseClick {
        x: i32,
        y: i32,
    },
    MouseMove {
        x: i32,
        y: i32,
    },
    CharTyped(u8, i32),
    Enter(i32),
    Backspace(i32),
    Tab(i32),
    Escape(i32),
    NamedKey {
        key_id: i32,
        mods: i32,
    },
    ModifierTransition {
        mod_key: i32,
        mods: i32,
        is_down: bool,
        sync_on_release: bool,
    },
    RightClick {
        x: i32,
        y: i32,
    },
    MiddleClick {
        x: i32,
        y: i32,
    },
    ButtonUp {
        x: i32,
        y: i32,
        button: i32,
    },
    Wheel {
        dx: i32,
        dy: i32,
    },
    PinchZoom {
        scale_milli: i32,
        cx: i32,
        cy: i32,
    },
    Resize {
        width: i32,
        height: i32,
    },
}

pub(crate) static mut LAST_MOUSE_BUTTONS: i64 = 0;
pub(crate) static mut LAST_MOUSE_X: i32 = -1;
pub(crate) static mut LAST_MOUSE_Y: i32 = -1;
pub(crate) static mut CUR_MOUSE_X: i32 = 400;
pub(crate) static mut CUR_MOUSE_Y: i32 = 300;
pub(crate) static mut PREV_MOUSE_X: i32 = 400;
pub(crate) static mut PREV_MOUSE_Y: i32 = 300;
pub(crate) static mut KB_MODIFIERS: i32 = 0;
pub(crate) static mut KB_EXTENDED_PREFIX: bool = false;
pub(crate) static mut ALT_TAB_SESSION_ACTIVE: bool = false;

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

const PS2_EXTENDED_PREFIX: u8 = 0xE0;
const MAX_KB_POLL_DRAIN_STEPS: usize = 8;

pub const INPUT_EVENT_PINCH_ZOOM: u32 = 15;
const PINCH_ZOOM_SCALE_MIN_MILLI: i32 = 250;
const PINCH_ZOOM_SCALE_MAX_MILLI: i32 = 4000;

#[cfg(not(feature = "servo_user"))]
const PS2_WHEEL_PIXELS_PER_NOTCH: i32 = 48;

#[cfg(not(feature = "servo_user"))]
extern "C" {
    #[linkage = "weak"]
    fn hr_mouse_consume_wheel() -> i32;
}

#[cfg(not(feature = "servo_user"))]
#[inline]
pub(crate) unsafe fn pop_ring0_wheel_delta() -> Option<(i32, i32)> {
    if !weak_fn_present(hr_mouse_consume_wheel as *const ()) {
        return None;
    }
    let dz = hr_mouse_consume_wheel();
    if dz == 0 {
        return None;
    }
    Some((0, dz.saturating_mul(PS2_WHEEL_PIXELS_PER_NOTCH)))
}

#[inline]
pub(crate) unsafe fn inject_pinch_zoom(scale_milli: i32, cx: i32, cy: i32) -> bool {
    let clamped = scale_milli.clamp(PINCH_ZOOM_SCALE_MIN_MILLI, PINCH_ZOOM_SCALE_MAX_MILLI);
    weak_fn_present(hr_servo_inject_event as *const ())
        && hr_servo_inject_event(INPUT_EVENT_PINCH_ZOOM, clamped, cx, cy) == 0
}

#[inline]
pub(crate) unsafe fn drain_stale_gesture_state() {
    while hr_pop_wheel_delta().is_some() {}
    while hr_pop_pinch_zoom().is_some() {}
}

unsafe fn clamp_and_update_mouse_coords(dx: i32, dy: i32) -> (i32, i32) {
    let hw_w = hr_fb_width() as i32;
    let dyn_w = if hw_w > 0 {
        hw_w
    } else {
        FB_WIDTH.load(Ordering::Relaxed) as i32
    };
    let hw_h = hr_fb_height() as i32;
    let dyn_h = if hw_h > 0 {
        hw_h
    } else {
        FB_HEIGHT.load(Ordering::Relaxed) as i32
    };
    let max_x = if dyn_w > 0 { dyn_w - 1 } else { 799 };
    let max_y = if dyn_h > 0 { dyn_h - 1 } else { 599 };
    CUR_MOUSE_X = (CUR_MOUSE_X + dx).clamp(0, max_x);
    CUR_MOUSE_Y = (CUR_MOUSE_Y - dy).clamp(0, max_y);
    if cfg!(feature = "servo_user") || (hr_mouse_has_event() == 0 && max_x <= 799 && max_y <= 599) {
        CUR_MOUSE_X = (hr_mouse_x() as i32).clamp(0, max_x);
        CUR_MOUSE_Y = (hr_mouse_y() as i32).clamp(0, max_y);
    }
    (CUR_MOUSE_X, CUR_MOUSE_Y)
}

unsafe fn poll_mouse_action() -> Option<InputAction> {
    if hr_mouse_has_event() == 0 {
        return None;
    }
    let packed = hr_mouse_consume();
    let btns = (packed & 0x07) as i64;
    let dx = ((packed >> 8) as i16) as i32;
    let dy = ((packed >> 24) as i16) as i32;
    let (mx, my) = clamp_and_update_mouse_coords(dx, dy);

    let prev_btns = LAST_MOUSE_BUTTONS;
    LAST_MOUSE_BUTTONS = btns;

    let record_pos = |x: i32, y: i32| unsafe {
        LAST_MOUSE_X = x;
        LAST_MOUSE_Y = y;
    };

    if (btns & 1) != 0 && (prev_btns & 1) == 0 {
        record_pos(mx, my);
        return Some(InputAction::MouseClick { x: mx, y: my });
    }
    if (btns & 1) == 0 && (prev_btns & 1) != 0 {
        record_pos(mx, my);
        return Some(InputAction::ButtonUp {
            x: mx,
            y: my,
            button: 0,
        });
    }
    if (btns & 2) != 0 && (prev_btns & 2) == 0 {
        record_pos(mx, my);
        return Some(InputAction::RightClick { x: mx, y: my });
    }
    if (btns & 2) == 0 && (prev_btns & 2) != 0 {
        record_pos(mx, my);
        return Some(InputAction::ButtonUp {
            x: mx,
            y: my,
            button: 1,
        });
    }
    if (btns & 4) != 0 && (prev_btns & 4) == 0 {
        record_pos(mx, my);
        return Some(InputAction::MiddleClick { x: mx, y: my });
    }
    if (btns & 4) == 0 && (prev_btns & 4) != 0 {
        record_pos(mx, my);
        return Some(InputAction::ButtonUp {
            x: mx,
            y: my,
            button: 2,
        });
    }
    if mx != LAST_MOUSE_X || my != LAST_MOUSE_Y {
        record_pos(mx, my);
        return Some(InputAction::MouseMove { x: mx, y: my });
    }
    None
}

fn decode_modifier_scancode(code: u8, was_extended: bool) -> Option<(i32, i32)> {
    match code {
        0x2A | 0x36 if !was_extended => Some((MOD_SHIFT, MOD_KEY_SHIFT)),
        0x1D => Some((MOD_CTRL, MOD_KEY_CTRL)),
        0x38 => Some((MOD_ALT, MOD_KEY_ALT)),
        0x5B | 0x5C if was_extended => Some((MOD_META, MOD_KEY_META)),
        _ => None,
    }
}

fn decode_nav_or_fn_named_key(code: u8, was_extended: bool) -> Option<i32> {
    match code {
        0x48 => Some(NAMED_KEY_ARROW_UP),
        0x50 => Some(NAMED_KEY_ARROW_DOWN),
        0x4B => Some(NAMED_KEY_ARROW_LEFT),
        0x4D => Some(NAMED_KEY_ARROW_RIGHT),
        0x47 => Some(NAMED_KEY_HOME),
        0x4F => Some(NAMED_KEY_END),
        0x49 => Some(NAMED_KEY_PAGE_UP),
        0x51 => Some(NAMED_KEY_PAGE_DOWN),
        0x52 => Some(NAMED_KEY_INSERT),
        0x53 => Some(NAMED_KEY_DELETE),
        0x46 if !was_extended => Some(NAMED_KEY_SCROLL_LOCK),
        0x3B => Some(NAMED_KEY_F1),
        0x3C => Some(NAMED_KEY_F2),
        0x3D => Some(NAMED_KEY_F3),
        0x3E => Some(NAMED_KEY_F4),
        0x3F => Some(NAMED_KEY_F5),
        0x40 => Some(NAMED_KEY_F6),
        0x41 => Some(NAMED_KEY_F7),
        0x42 => Some(NAMED_KEY_F8),
        0x43 => Some(NAMED_KEY_F9),
        0x44 => Some(NAMED_KEY_F10),
        0x57 if !was_extended => Some(NAMED_KEY_F11),
        0x58 if !was_extended => Some(NAMED_KEY_F12),
        _ => None,
    }
}

unsafe fn poll_keyboard_action() -> InputAction {
    for _ in 0..MAX_KB_POLL_DRAIN_STEPS {
        if hr_kb_has_key() == 0 {
            return InputAction::None;
        }
        let sc = hr_kb_get_key();
        if sc < 0 {
            return InputAction::None;
        }
        let sc_byte = sc as u8;
        if sc_byte == PS2_EXTENDED_PREFIX {
            KB_EXTENDED_PREFIX = true;
            continue;
        }
        let was_extended = KB_EXTENDED_PREFIX;
        KB_EXTENDED_PREFIX = false;

        let is_break = (sc_byte & 0x80) != 0;
        let code = sc_byte & 0x7F;

        if was_extended && (code == 0x2A || code == 0x36) {
            continue;
        }

        if let Some((mod_bit, mod_key)) = decode_modifier_scancode(code, was_extended) {
            if is_break {
                KB_MODIFIERS &= !mod_bit;
            } else {
                KB_MODIFIERS |= mod_bit;
            }
            let sync_on_release = if is_break && mod_key == MOD_KEY_ALT {
                let was_active = ALT_TAB_SESSION_ACTIVE;
                ALT_TAB_SESSION_ACTIVE = false;
                was_active
            } else {
                is_break && mod_key == MOD_KEY_META
            };
            return InputAction::ModifierTransition {
                mod_key,
                mods: KB_MODIFIERS,
                is_down: !is_break,
                sync_on_release,
            };
        }

        if is_break {
            continue;
        }

        if let Some(key_id) = decode_nav_or_fn_named_key(code, was_extended) {
            return InputAction::NamedKey {
                key_id,
                mods: KB_MODIFIERS,
            };
        }

        if was_extended {
            match code {
                0x1C => return InputAction::Enter(KB_MODIFIERS),
                0x35 => return InputAction::CharTyped(b'/', KB_MODIFIERS),
                _ => continue,
            }
        }

        match code {
            0x1C => return InputAction::Enter(KB_MODIFIERS),
            0x0E => return InputAction::Backspace(KB_MODIFIERS),
            0x0F => {
                if (KB_MODIFIERS & MOD_ALT) != 0 {
                    ALT_TAB_SESSION_ACTIVE = true;
                }
                return InputAction::Tab(KB_MODIFIERS);
            }
            0x01 => return InputAction::Escape(KB_MODIFIERS),
            _ => {
                let ascii = hr_scancode_to_ascii(code as i64);
                if ascii > 0 {
                    return InputAction::CharTyped(ascii as u8, KB_MODIFIERS);
                }
            }
        }
    }
    InputAction::None
}

/// Poll input events directly from HR-OS hardware drivers in `runtime_nostd`.
pub(crate) unsafe fn poll_input() -> InputAction {
    if let Some((width, height)) = hr_pop_viewport_resize() {
        return InputAction::Resize { width, height };
    }
    if let Some((scale_milli, cx, cy)) = hr_pop_pinch_zoom() {
        return InputAction::PinchZoom {
            scale_milli,
            cx,
            cy,
        };
    }
    if let Some((dx, dy)) = hr_pop_wheel_delta() {
        return InputAction::Wheel { dx, dy };
    }
    if let Some(mouse_act) = poll_mouse_action() {
        return mouse_act;
    }
    if let Some(ch) = hr_pop_direct_char() {
        return InputAction::CharTyped(ch, KB_MODIFIERS);
    }
    let kb_act = poll_keyboard_action();
    if kb_act != InputAction::None {
        return kb_act;
    }
    InputAction::None
}

/// Height of the URL bar in pixels.
pub(crate) const URL_BAR_HEIGHT: u64 = 32;

/// URL bar background color (dark blue: #16213e in BGRA).
pub(crate) const URL_BAR_BG: u32 = 0x003E2116;
/// URL bar text color (white).
pub(crate) const URL_BAR_TEXT: u32 = 0x00FFFFFF;
/// URL bar border color (accent red: #e94560 in BGRA).
pub(crate) const URL_BAR_BORDER: u32 = 0x006045E9;
/// Status indicator color (green: #00ff88 in BGRA).
pub(crate) const STATUS_COLOR: u32 = 0x0088FF00;
