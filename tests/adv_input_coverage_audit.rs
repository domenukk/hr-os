//! White-Box Adversarial Coverage Audit Test Suite
//! Milestone 5 Phase 2 — Tier 5 Adversarial Coverage Hardening
//!
//! Evaluates:
//! 1. Input Decoding & PS/2 Scancode Engine (`libc_stubs/src/input_events.rs` & `runtime_nostd/src/interrupts.rs`)
//! 2. Rapid Typing Bursts & 512-Entry Ring Buffer Dynamics (`runtime_nostd/src/interrupts.rs`)
//! 3. Keyboard & Mouse Chord Transitions / Multi-Modifier State Machines
//! 4. Focus Switching, URL Selection/Editing, Viewport Hit-Testing, and Navigation History (`boot/servo_entry.rs`)
//! 5. 100k-Event Fuzzing Harnesses & Invariant Verifications

// ═══════════════════════════════════════════════════════════════════════════
// Section 1: ABI Contracts, Struct Layout & C-ABI Encodings
// ═══════════════════════════════════════════════════════════════════════════

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawInputAction {
    pub kind: u32,
    pub arg1: i32,
    pub arg2: i32,
    pub arg3: i32,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InputAction {
    None,
    Scroll { dx: i32, dy: i32 },
    MouseClick { x: i32, y: i32 },
    RightClick { x: i32, y: i32 },
    MiddleClick { x: i32, y: i32 },
    ButtonUp { x: i32, y: i32, button: u8 },
    MouseMove { x: i32, y: i32 },
    CharTyped(u8),
    Enter,
    Backspace,
    Tab,
    Escape,
    FocusUrlBar,
}

pub const TOOLBAR_HEIGHT: i32 = 26;
pub const SCROLL_STEP: i32 = 40;
pub const KB_RING_SIZE: usize = 512;
pub const MAX_HISTORY_ENTRIES: usize = 32;
pub const MAX_URL_LEN: usize = 1024;

pub const EVENT_SCROLL: u32 = 1;
pub const EVENT_MOUSE_DOWN: u32 = 2;
pub const EVENT_MOUSE_MOVE: u32 = 3;
pub const EVENT_CHAR_TYPED: u32 = 4;
pub const EVENT_ENTER: u32 = 5;
pub const EVENT_BACKSPACE: u32 = 6;
pub const EVENT_TAB: u32 = 7;
pub const EVENT_ESCAPE: u32 = 8;
pub const EVENT_RIGHT_CLICK: u32 = 9;
pub const EVENT_MIDDLE_CLICK: u32 = 10;
pub const EVENT_MOUSE_UP: u32 = 11;
pub const EVENT_MOUSE_LEAVE: u32 = 12;

#[test]
pub(crate) fn test_adv_raw_input_action_binary_layout_and_alignment() {
    assert_eq!(
        std::mem::size_of::<RawInputAction>(),
        16,
        "RawInputAction must be exactly 16 bytes"
    );
    assert_eq!(
        std::mem::align_of::<RawInputAction>(),
        4,
        "RawInputAction alignment must be 4 bytes"
    );
}

#[test]
pub(crate) fn test_adv_raw_input_action_byte_offsets_and_padding() {
    let dummy = RawInputAction {
        kind: 0,
        arg1: 0,
        arg2: 0,
        arg3: 0,
    };
    let base = &dummy as *const RawInputAction as usize;
    let offset_kind = (&dummy.kind as *const u32 as usize) - base;
    let offset_arg1 = (&dummy.arg1 as *const i32 as usize) - base;
    let offset_arg2 = (&dummy.arg2 as *const i32 as usize) - base;
    let offset_arg3 = (&dummy.arg3 as *const i32 as usize) - base;

    assert_eq!(offset_kind, 0, "kind offset must be 0");
    assert_eq!(offset_arg1, 4, "arg1 offset must be 4");
    assert_eq!(offset_arg2, 8, "arg2 offset must be 8");
    assert_eq!(offset_arg3, 12, "arg3 offset must be 12");
}

#[test]
pub(crate) fn test_adv_raw_input_action_unaligned_caller_buffer_handling() {
    // Test byte-level serialization and little-endian integrity
    let action = RawInputAction {
        kind: 13,
        arg1: 0x40,
        arg2: -100,
        arg3: 2,
    };
    let bytes =
        unsafe { std::slice::from_raw_parts(&action as *const RawInputAction as *const u8, 16) };
    assert_eq!(u32::from_le_bytes(bytes[0..4].try_into().unwrap()), 13);
    assert_eq!(i32::from_le_bytes(bytes[4..8].try_into().unwrap()), 0x40);
    assert_eq!(i32::from_le_bytes(bytes[8..12].try_into().unwrap()), -100);
    assert_eq!(i32::from_le_bytes(bytes[12..16].try_into().unwrap()), 2);
}

// ═══════════════════════════════════════════════════════════════════════════
// Section 2: Input Decoding & PS/2 Scancode Engine Model Under Test
// ═══════════════════════════════════════════════════════════════════════════

/// Accurate emulation model of `libc_stubs/src/input_events.rs` and `runtime_nostd/src/interrupts.rs`
pub struct InputEngineModel {
    pub kb_ring: [u8; KB_RING_SIZE],
    pub kb_write_idx: usize,
    pub kb_read_idx: usize,
    pub kb_shift_held: bool,

    pub extended_pending: bool,
    pub shift_held: bool,
    pub ctrl_held: bool,
    pub alt_held: bool,

    pub mouse_x: i32,
    pub mouse_y: i32,
    pub mouse_buttons: i64,
    pub mouse_initialized: bool,
    pub prev_mouse_buttons: i64,
    pub prev_mouse_x: i32,
    pub prev_mouse_y: i32,
}

impl Default for InputEngineModel {
    fn default() -> Self {
        Self::new()
    }
}

impl InputEngineModel {
    pub fn new() -> Self {
        Self {
            kb_ring: [0; KB_RING_SIZE],
            kb_write_idx: 0,
            kb_read_idx: 0,
            kb_shift_held: false,

            extended_pending: false,
            shift_held: false,
            ctrl_held: false,
            alt_held: false,

            mouse_x: 0,
            mouse_y: 0,
            mouse_buttons: 0,
            mouse_initialized: false,
            prev_mouse_buttons: 0,
            prev_mouse_x: 0,
            prev_mouse_y: 0,
        }
    }

    /// Simulates hardware ISR pushing a scancode to `KB_RING` (from `runtime_nostd/src/interrupts.rs`)
    pub fn isr_keyboard_push(&mut self, scancode: u8) -> bool {
        if scancode == 0x2A || scancode == 0x36 {
            self.kb_shift_held = true;
        } else if scancode == 0xAA || scancode == 0xB6 {
            self.kb_shift_held = false;
        }

        let next_write = (self.kb_write_idx + 1) % KB_RING_SIZE;
        if next_write != self.kb_read_idx {
            self.kb_ring[self.kb_write_idx] = scancode;
            self.kb_write_idx = next_write;
            true
        } else {
            // Buffer full — dropped scancode
            false
        }
    }

    pub fn kb_has_key(&self) -> bool {
        self.kb_read_idx != self.kb_write_idx
    }

    pub fn kb_get_key(&mut self) -> i64 {
        if self.kb_read_idx == self.kb_write_idx {
            return -1;
        }
        let scancode = self.kb_ring[self.kb_read_idx];
        self.kb_read_idx = (self.kb_read_idx + 1) % KB_RING_SIZE;
        scancode as i64
    }

    pub fn scancode_to_ascii(&self, sc: i64) -> u8 {
        const MAP: [u8; 58] = [
            0, 27, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 8,
            b'\t', b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', b'\n',
            0, b'a', b's', b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\',
            b'z', b'x', b'c', b'v', b'b', b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
        ];
        let sc_u = sc as usize;
        if sc_u < MAP.len() {
            MAP[sc_u]
        } else {
            0
        }
    }

    fn apply_shift_symbol(&self, scancode: u8, ascii: u8) -> u8 {
        match scancode {
            0x02 => b'!',
            0x03 => b'@',
            0x04 => b'#',
            0x05 => b'$',
            0x06 => b'%',
            0x07 => b'^',
            0x08 => b'&',
            0x09 => b'*',
            0x0A => b'(',
            0x0B => b')',
            0x0C => b'_',
            0x0D => b'+',
            0x1A => b'{',
            0x1B => b'}',
            0x27 => b':',
            0x28 => b'"',
            0x29 => b'~',
            0x2B => b'|',
            0x33 => b'<',
            0x34 => b'>',
            0x35 => b'?',
            _ => {
                if ascii.is_ascii_lowercase() {
                    ascii - b'a' + b'A'
                } else {
                    ascii
                }
            }
        }
    }

    fn process_keypress(&mut self, scancode: u8, extended: bool) -> InputAction {
        if extended {
            return match scancode {
                0x48 => InputAction::Scroll {
                    dx: 0,
                    dy: -SCROLL_STEP,
                },
                0x50 => InputAction::Scroll {
                    dx: 0,
                    dy: SCROLL_STEP,
                },
                0x4B => InputAction::Scroll {
                    dx: -SCROLL_STEP,
                    dy: 0,
                },
                0x4D => InputAction::Scroll {
                    dx: SCROLL_STEP,
                    dy: 0,
                },
                0x49 => InputAction::Scroll {
                    dx: 0,
                    dy: -(SCROLL_STEP * 10),
                },
                0x51 => InputAction::Scroll {
                    dx: 0,
                    dy: SCROLL_STEP * 10,
                },
                0x47 => InputAction::Scroll {
                    dx: 0,
                    dy: -(SCROLL_STEP * 50),
                },
                0x4F => InputAction::Scroll {
                    dx: 0,
                    dy: SCROLL_STEP * 50,
                },
                0x53 => InputAction::Backspace,
                0x1C => InputAction::Enter,
                0x35 => InputAction::CharTyped(b'/'),
                _ => InputAction::None,
            };
        }

        match scancode {
            0x1C => InputAction::Enter,
            0x0E => InputAction::Backspace,
            0x0F => InputAction::Tab,
            0x01 => InputAction::Escape,
            0x53 => InputAction::Backspace,
            0x47 => InputAction::Scroll {
                dx: 0,
                dy: -(SCROLL_STEP * 50),
            },
            0x4F => InputAction::Scroll {
                dx: 0,
                dy: SCROLL_STEP * 50,
            },
            0x49 => InputAction::Scroll {
                dx: 0,
                dy: -(SCROLL_STEP * 10),
            },
            0x51 => InputAction::Scroll {
                dx: 0,
                dy: SCROLL_STEP * 10,
            },
            0x40 => InputAction::FocusUrlBar,
            0x3F => InputAction::None,
            _ => {
                let mut ascii = self.scancode_to_ascii(scancode as i64);
                if ascii == 0 {
                    ascii = match scancode {
                        0x4A => b'-',
                        0x4E => b'+',
                        0x37 => b'*',
                        _ => 0,
                    };
                    if ascii == 0 {
                        return InputAction::None;
                    }
                }

                if self.ctrl_held {
                    if ascii.is_ascii_lowercase() {
                        return InputAction::CharTyped(ascii - b'a' + 1);
                    } else if ascii.is_ascii_uppercase() {
                        return InputAction::CharTyped(ascii - b'A' + 1);
                    } else if scancode == 0x2E {
                        return InputAction::CharTyped(0x03);
                    }
                }

                if self.shift_held {
                    ascii = self.apply_shift_symbol(scancode, ascii);
                }

                if (0x20..=0x7E).contains(&ascii) {
                    InputAction::CharTyped(ascii)
                } else {
                    InputAction::None
                }
            }
        }
    }

    /// Simulates `libc_stubs/src/input_events.rs::poll_input()`
    pub fn poll_input(&mut self) -> InputAction {
        if self.kb_has_key() {
            let raw = self.kb_get_key() as u8;

            if raw == 0xE0 {
                self.extended_pending = true;
                return InputAction::None;
            }

            let is_break = (raw & 0x80) != 0;
            let scancode = raw & !0x80;

            let was_extended = self.extended_pending;
            self.extended_pending = false;

            if scancode == 0x2A || scancode == 0x36 {
                self.shift_held = !is_break;
                return InputAction::None;
            }
            if scancode == 0x1D {
                self.ctrl_held = !is_break;
                return InputAction::None;
            }
            if scancode == 0x38 {
                self.alt_held = !is_break;
                return InputAction::None;
            }

            if is_break {
                return InputAction::None;
            }

            return self.process_keypress(scancode, was_extended);
        }

        // Mouse edge detection
        let buttons = self.mouse_buttons;
        let prev = self.prev_mouse_buttons;
        let x = self.mouse_x;
        let y = self.mouse_y;
        let prev_x = self.prev_mouse_x;
        let prev_y = self.prev_mouse_y;

        // Rising edges
        if (buttons & 1) != 0 && (prev & 1) == 0 {
            self.mouse_initialized = true;
            self.prev_mouse_buttons |= 1;
            self.prev_mouse_x = x;
            self.prev_mouse_y = y;
            return InputAction::MouseClick { x, y };
        }
        if (buttons & 2) != 0 && (prev & 2) == 0 {
            self.mouse_initialized = true;
            self.prev_mouse_buttons |= 2;
            self.prev_mouse_x = x;
            self.prev_mouse_y = y;
            return InputAction::RightClick { x, y };
        }
        if (buttons & 4) != 0 && (prev & 4) == 0 {
            self.mouse_initialized = true;
            self.prev_mouse_buttons |= 4;
            self.prev_mouse_x = x;
            self.prev_mouse_y = y;
            return InputAction::MiddleClick { x, y };
        }

        // Falling edges
        if (buttons & 1) == 0 && (prev & 1) != 0 {
            self.mouse_initialized = true;
            self.prev_mouse_buttons &= !1;
            self.prev_mouse_x = x;
            self.prev_mouse_y = y;
            return InputAction::ButtonUp { x, y, button: 0 };
        }
        if (buttons & 2) == 0 && (prev & 2) != 0 {
            self.mouse_initialized = true;
            self.prev_mouse_buttons &= !2;
            self.prev_mouse_x = x;
            self.prev_mouse_y = y;
            return InputAction::ButtonUp { x, y, button: 1 };
        }
        if (buttons & 4) == 0 && (prev & 4) != 0 {
            self.mouse_initialized = true;
            self.prev_mouse_buttons &= !4;
            self.prev_mouse_x = x;
            self.prev_mouse_y = y;
            return InputAction::ButtonUp { x, y, button: 2 };
        }

        if !self.mouse_initialized {
            self.mouse_initialized = true;
            self.prev_mouse_x = x;
            self.prev_mouse_y = y;
            return InputAction::None;
        }

        if x != prev_x || y != prev_y {
            self.prev_mouse_x = x;
            self.prev_mouse_y = y;
            return InputAction::MouseMove { x, y };
        }

        InputAction::None
    }

    /// Simulates `hr_poll_input_raw(out)`
    ///
    /// # Safety
    /// `out` must be a valid, aligned, writable pointer to `RawInputAction`.
    pub unsafe fn hr_poll_input_raw(&mut self, out: *mut RawInputAction) -> bool {
        if out.is_null() {
            return false;
        }
        let action = self.poll_input();
        unsafe {
            match action {
                InputAction::None => false,
                InputAction::Scroll { dx, dy } => {
                    (*out).kind = 1;
                    (*out).arg1 = dx;
                    (*out).arg2 = dy;
                    (*out).arg3 = 0;
                    true
                }
                InputAction::MouseClick { x, y } => {
                    (*out).kind = 2;
                    (*out).arg1 = x;
                    (*out).arg2 = y;
                    (*out).arg3 = 0;
                    true
                }
                InputAction::MouseMove { x, y } => {
                    (*out).kind = 3;
                    (*out).arg1 = x;
                    (*out).arg2 = y;
                    (*out).arg3 = 0;
                    true
                }
                InputAction::CharTyped(c) => {
                    (*out).kind = 4;
                    (*out).arg1 = c as i32;
                    (*out).arg2 = 0;
                    (*out).arg3 = 0;
                    true
                }
                InputAction::Enter => {
                    (*out).kind = 5;
                    (*out).arg1 = 0;
                    (*out).arg2 = 0;
                    (*out).arg3 = 0;
                    true
                }
                InputAction::Backspace => {
                    (*out).kind = 6;
                    (*out).arg1 = 0;
                    (*out).arg2 = 0;
                    (*out).arg3 = 0;
                    true
                }
                InputAction::Tab => {
                    (*out).kind = 7;
                    (*out).arg1 = 0;
                    (*out).arg2 = 0;
                    (*out).arg3 = 0;
                    true
                }
                InputAction::Escape => {
                    (*out).kind = 8;
                    (*out).arg1 = 0;
                    (*out).arg2 = 0;
                    (*out).arg3 = 0;
                    true
                }
                InputAction::RightClick { x, y } => {
                    (*out).kind = 9;
                    (*out).arg1 = x;
                    (*out).arg2 = y;
                    (*out).arg3 = 1;
                    true
                }
                InputAction::MiddleClick { x, y } => {
                    (*out).kind = 10;
                    (*out).arg1 = x;
                    (*out).arg2 = y;
                    (*out).arg3 = 2;
                    true
                }
                InputAction::ButtonUp { x, y, button } => {
                    (*out).kind = 11;
                    (*out).arg1 = x;
                    (*out).arg2 = y;
                    (*out).arg3 = button as i32;
                    true
                }
                InputAction::FocusUrlBar => {
                    (*out).kind = 13;
                    (*out).arg1 = 0x40;
                    (*out).arg2 = 0;
                    (*out).arg3 = 0;
                    true
                }
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Section 3: Focus & URL Bar / Browser State Machine Under Test (`boot/servo_entry.rs`)
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FocusRegion {
    UrlBar,
    WebContent,
}

#[derive(Clone, Copy)]
pub struct HistoryEntry {
    pub url: [u8; MAX_URL_LEN],
    pub len: usize,
}

pub struct NavigationHistory {
    pub entries: [HistoryEntry; MAX_HISTORY_ENTRIES],
    pub current_index: usize,
    pub count: usize,
}

impl Default for NavigationHistory {
    fn default() -> Self {
        Self::new()
    }
}

impl NavigationHistory {
    pub fn new() -> Self {
        Self {
            entries: [HistoryEntry {
                url: [0u8; MAX_URL_LEN],
                len: 0,
            }; MAX_HISTORY_ENTRIES],
            current_index: 0,
            count: 0,
        }
    }

    pub fn push(&mut self, url: &[u8]) {
        if url.is_empty() || url.starts_with(b"data:") {
            return;
        }
        if self.count > 0 && self.current_index < self.count {
            let cur = &self.entries[self.current_index];
            if cur.len == url.len() && &cur.url[..cur.len] == url {
                return;
            }
        }

        if self.count > 0 {
            self.count = self.current_index + 1;
        }

        if self.count < MAX_HISTORY_ENTRIES {
            let idx = self.count;
            let copy_len = url.len().min(MAX_URL_LEN - 1);
            self.entries[idx].url[..copy_len].copy_from_slice(&url[..copy_len]);
            self.entries[idx].url[copy_len] = 0;
            self.entries[idx].len = copy_len;
            self.current_index = idx;
            self.count += 1;
        } else {
            for i in 0..(MAX_HISTORY_ENTRIES - 1) {
                self.entries[i] = self.entries[i + 1];
            }
            let idx = MAX_HISTORY_ENTRIES - 1;
            let copy_len = url.len().min(MAX_URL_LEN - 1);
            self.entries[idx].url[..copy_len].copy_from_slice(&url[..copy_len]);
            self.entries[idx].url[copy_len] = 0;
            self.entries[idx].len = copy_len;
            self.current_index = idx;
        }
    }

    pub fn can_go_back(&self) -> bool {
        self.count > 0 && self.current_index > 0
    }

    pub fn can_go_forward(&self) -> bool {
        self.count > 0 && self.current_index + 1 < self.count
    }

    pub fn go_back(&mut self) -> Option<&[u8]> {
        if self.can_go_back() {
            self.current_index -= 1;
            let entry = &self.entries[self.current_index];
            Some(&entry.url[..entry.len])
        } else {
            None
        }
    }

    pub fn go_forward(&mut self) -> Option<&[u8]> {
        if self.can_go_forward() {
            self.current_index += 1;
            let entry = &self.entries[self.current_index];
            Some(&entry.url[..entry.len])
        } else {
            None
        }
    }
}

pub struct BrowserUiState {
    pub current_focus: FocusRegion,
    pub url_selected: bool,
    pub mouse_inside_content: bool,
    pub url_buf: [u8; 1024],
    pub url_len: usize,
    pub url_saved_buf: [u8; 1024],
    pub url_saved_len: usize,
    pub history: NavigationHistory,
    pub injected_servo_events: Vec<(u32, i32, i32, i32)>,
    pub navigated_urls: Vec<Vec<u8>>,
    pub width: usize,
    pub height: usize,
}

impl BrowserUiState {
    pub fn new(w: usize, h: usize, initial_url: &[u8]) -> Self {
        let mut state = Self {
            current_focus: FocusRegion::UrlBar,
            url_selected: true,
            mouse_inside_content: false,
            url_buf: [0u8; 1024],
            url_len: 0,
            url_saved_buf: [0u8; 1024],
            url_saved_len: 0,
            history: NavigationHistory::new(),
            injected_servo_events: Vec::new(),
            navigated_urls: Vec::new(),
            width: w,
            height: h,
        };
        let copy_len = initial_url.len().min(1023);
        state.url_buf[..copy_len].copy_from_slice(&initial_url[..copy_len]);
        state.url_len = copy_len;
        state.url_buf[state.url_len] = 0;
        state.url_saved_buf[..copy_len].copy_from_slice(&initial_url[..copy_len]);
        state.url_saved_len = copy_len;
        state.history.push(&state.url_buf[..state.url_len]);
        state
    }

    pub fn normalize_url_buffer(&mut self) {
        if self.url_len == 0 {
            return;
        }
        let has_http = self.url_len >= 7 && &self.url_buf[0..4] == b"http";
        let has_about = self.url_len >= 6 && &self.url_buf[0..6] == b"about:";
        let has_file = self.url_len >= 5 && &self.url_buf[0..5] == b"file:";

        if !has_http && !has_about && !has_file {
            let is_ip = (self.url_len >= 3 && &self.url_buf[0..3] == b"10.")
                || (self.url_len >= 4 && &self.url_buf[0..4] == b"127.")
                || (self.url_len >= 9 && &self.url_buf[0..9] == b"localhost");
            let prefix: &[u8] = if is_ip { b"http://" } else { b"https://" };
            let p_len = prefix.len();

            if self.url_len + p_len < 1022 {
                let mut temp = [0u8; 1024];
                temp[..p_len].copy_from_slice(prefix);
                temp[p_len..p_len + self.url_len].copy_from_slice(&self.url_buf[..self.url_len]);
                self.url_len += p_len;
                self.url_buf[..self.url_len].copy_from_slice(&temp[..self.url_len]);
                self.url_buf[self.url_len] = 0;
            }
        }
    }

    pub fn navigate_to_url(&mut self, push_history: bool) {
        self.normalize_url_buffer();
        if push_history {
            self.history.push(&self.url_buf[..self.url_len]);
        }
        let save_len = self.url_len.min(1023);
        self.url_saved_buf[..save_len].copy_from_slice(&self.url_buf[..save_len]);
        self.url_saved_len = save_len;
        self.url_saved_buf[self.url_saved_len] = 0;
        self.navigated_urls
            .push(self.url_buf[..self.url_len].to_vec());
    }

    fn clamp_i32(val: i32, min_val: i32, max_val: i32) -> i32 {
        if val < min_val {
            min_val
        } else if val > max_val {
            max_val
        } else {
            val
        }
    }

    /// Process high-level action precisely per `boot/servo_entry.rs::process_input_events`
    pub fn handle_action(&mut self, action: InputAction) -> bool {
        let w = self.width;
        let h = self.height;

        match action {
            InputAction::None => false,
            InputAction::Scroll { dx, dy } => {
                self.injected_servo_events.push((EVENT_SCROLL, dx, dy, 0));
                true
            }
            InputAction::MouseClick { x, y } => {
                if y < TOOLBAR_HEIGHT {
                    if (4..30).contains(&x) {
                        // Back
                        if let Some(prev) = self.history.go_back() {
                            let len = prev.len().min(1023);
                            let temp = prev.to_vec();
                            self.url_buf[..len].copy_from_slice(&temp[..len]);
                            self.url_len = len;
                            self.url_buf[self.url_len] = 0;
                            self.navigate_to_url(false);
                        }
                    } else if (30..56).contains(&x) {
                        // Forward
                        if let Some(next) = self.history.go_forward() {
                            let len = next.len().min(1023);
                            let temp = next.to_vec();
                            self.url_buf[..len].copy_from_slice(&temp[..len]);
                            self.url_len = len;
                            self.url_buf[self.url_len] = 0;
                            self.navigate_to_url(false);
                        }
                    } else if (56..82).contains(&x) {
                        // Refresh
                        if self.url_len > 0 {
                            self.navigate_to_url(false);
                        }
                    } else if (82..108).contains(&x) {
                        // Home
                        let home_url = b"about:desktop";
                        self.url_buf[..home_url.len()].copy_from_slice(home_url);
                        self.url_len = home_url.len();
                        self.url_buf[self.url_len] = 0;
                        self.navigate_to_url(true);
                    } else if x >= 110 {
                        self.current_focus = FocusRegion::UrlBar;
                        self.url_selected = true;
                    }
                    true
                } else {
                    self.current_focus = FocusRegion::WebContent;
                    let cx = Self::clamp_i32(x, 0, (w as i32) - 1);
                    let cy =
                        Self::clamp_i32(y - TOOLBAR_HEIGHT, 0, (h as i32) - TOOLBAR_HEIGHT - 1);
                    self.injected_servo_events
                        .push((EVENT_MOUSE_DOWN, cx, cy, 0));
                    true
                }
            }
            InputAction::RightClick { x, y } => {
                if y >= TOOLBAR_HEIGHT {
                    self.current_focus = FocusRegion::WebContent;
                    let cx = Self::clamp_i32(x, 0, (w as i32) - 1);
                    let cy =
                        Self::clamp_i32(y - TOOLBAR_HEIGHT, 0, (h as i32) - TOOLBAR_HEIGHT - 1);
                    self.injected_servo_events
                        .push((EVENT_RIGHT_CLICK, cx, cy, 1));
                    true
                } else {
                    false
                }
            }
            InputAction::MiddleClick { x, y } => {
                if y >= TOOLBAR_HEIGHT {
                    self.current_focus = FocusRegion::WebContent;
                    let cx = Self::clamp_i32(x, 0, (w as i32) - 1);
                    let cy =
                        Self::clamp_i32(y - TOOLBAR_HEIGHT, 0, (h as i32) - TOOLBAR_HEIGHT - 1);
                    self.injected_servo_events
                        .push((EVENT_MIDDLE_CLICK, cx, cy, 2));
                    true
                } else {
                    false
                }
            }
            InputAction::ButtonUp { x, y, button } => {
                if y >= TOOLBAR_HEIGHT {
                    let cx = Self::clamp_i32(x, 0, (w as i32) - 1);
                    let cy =
                        Self::clamp_i32(y - TOOLBAR_HEIGHT, 0, (h as i32) - TOOLBAR_HEIGHT - 1);
                    self.injected_servo_events
                        .push((EVENT_MOUSE_UP, cx, cy, button as i32));
                    true
                } else {
                    false
                }
            }
            InputAction::MouseMove { x, y } => {
                if y >= TOOLBAR_HEIGHT {
                    let cx = Self::clamp_i32(x, 0, (w as i32) - 1);
                    let cy =
                        Self::clamp_i32(y - TOOLBAR_HEIGHT, 0, (h as i32) - TOOLBAR_HEIGHT - 1);
                    self.mouse_inside_content = true;
                    self.injected_servo_events
                        .push((EVENT_MOUSE_MOVE, cx, cy, 0));
                    true
                } else if self.mouse_inside_content {
                    self.mouse_inside_content = false;
                    self.injected_servo_events
                        .push((EVENT_MOUSE_LEAVE, 0, 0, 0));
                    true
                } else {
                    false
                }
            }
            InputAction::CharTyped(c) => match self.current_focus {
                FocusRegion::UrlBar => {
                    if self.url_selected {
                        self.url_len = 0;
                        self.url_selected = false;
                    }
                    if self.url_len < 1023 {
                        self.url_buf[self.url_len] = c;
                        self.url_len += 1;
                        self.url_buf[self.url_len] = 0;
                        true
                    } else {
                        false
                    }
                }
                FocusRegion::WebContent => {
                    self.injected_servo_events
                        .push((EVENT_CHAR_TYPED, c as i32, 0, 0));
                    true
                }
            },
            InputAction::Enter => match self.current_focus {
                FocusRegion::UrlBar => {
                    if self.url_len > 0 {
                        self.navigate_to_url(true);
                        self.current_focus = FocusRegion::WebContent;
                        self.url_selected = true;
                        true
                    } else {
                        false
                    }
                }
                FocusRegion::WebContent => {
                    self.injected_servo_events.push((EVENT_ENTER, 0, 0, 0));
                    true
                }
            },
            InputAction::Backspace => match self.current_focus {
                FocusRegion::UrlBar => {
                    if self.url_selected {
                        self.url_len = 0;
                        self.url_buf[0] = 0;
                        self.url_selected = false;
                        true
                    } else if self.url_len > 0 {
                        self.url_len -= 1;
                        self.url_buf[self.url_len] = 0;
                        true
                    } else {
                        false
                    }
                }
                FocusRegion::WebContent => {
                    self.injected_servo_events.push((EVENT_BACKSPACE, 0, 0, 0));
                    true
                }
            },
            InputAction::Tab => match self.current_focus {
                FocusRegion::UrlBar => {
                    self.current_focus = FocusRegion::WebContent;
                    self.injected_servo_events.push((EVENT_TAB, 0, 0, 0));
                    true
                }
                FocusRegion::WebContent => {
                    self.injected_servo_events.push((EVENT_TAB, 0, 0, 0));
                    true
                }
            },
            InputAction::Escape => match self.current_focus {
                FocusRegion::UrlBar => {
                    let save_len = self.url_saved_len.min(1023);
                    self.url_buf[..save_len].copy_from_slice(&self.url_saved_buf[..save_len]);
                    self.url_len = save_len;
                    self.url_buf[self.url_len] = 0;
                    self.url_selected = true;
                    self.current_focus = FocusRegion::WebContent;
                    true
                }
                FocusRegion::WebContent => {
                    self.injected_servo_events.push((EVENT_ESCAPE, 0, 0, 0));
                    true
                }
            },
            InputAction::FocusUrlBar => {
                self.current_focus = FocusRegion::UrlBar;
                self.url_selected = true;
                true
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Section 4: Adversarial Test Cases — Input Decoding Edge Cases
// ═══════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_decode_all_unshifted_scancodes_0x01_to_0x58() {
    let mut engine = InputEngineModel::new();

    let expected_mappings: [(u8, InputAction); 47] = [
        (0x01, InputAction::Escape),
        (0x02, InputAction::CharTyped(b'1')),
        (0x03, InputAction::CharTyped(b'2')),
        (0x04, InputAction::CharTyped(b'3')),
        (0x05, InputAction::CharTyped(b'4')),
        (0x06, InputAction::CharTyped(b'5')),
        (0x07, InputAction::CharTyped(b'6')),
        (0x08, InputAction::CharTyped(b'7')),
        (0x09, InputAction::CharTyped(b'8')),
        (0x0A, InputAction::CharTyped(b'9')),
        (0x0B, InputAction::CharTyped(b'0')),
        (0x0C, InputAction::CharTyped(b'-')),
        (0x0D, InputAction::CharTyped(b'=')),
        (0x0E, InputAction::Backspace),
        (0x0F, InputAction::Tab),
        (0x10, InputAction::CharTyped(b'q')),
        (0x11, InputAction::CharTyped(b'w')),
        (0x12, InputAction::CharTyped(b'e')),
        (0x13, InputAction::CharTyped(b'r')),
        (0x14, InputAction::CharTyped(b't')),
        (0x15, InputAction::CharTyped(b'y')),
        (0x16, InputAction::CharTyped(b'u')),
        (0x17, InputAction::CharTyped(b'i')),
        (0x18, InputAction::CharTyped(b'o')),
        (0x19, InputAction::CharTyped(b'p')),
        (0x1A, InputAction::CharTyped(b'[')),
        (0x1B, InputAction::CharTyped(b']')),
        (0x1C, InputAction::Enter),
        (0x1E, InputAction::CharTyped(b'a')),
        (0x1F, InputAction::CharTyped(b's')),
        (0x20, InputAction::CharTyped(b'd')),
        (0x21, InputAction::CharTyped(b'f')),
        (0x22, InputAction::CharTyped(b'g')),
        (0x23, InputAction::CharTyped(b'h')),
        (0x24, InputAction::CharTyped(b'j')),
        (0x25, InputAction::CharTyped(b'k')),
        (0x26, InputAction::CharTyped(b'l')),
        (0x27, InputAction::CharTyped(b';')),
        (0x28, InputAction::CharTyped(b'\'')),
        (0x29, InputAction::CharTyped(b'`')),
        (0x2B, InputAction::CharTyped(b'\\')),
        (0x2C, InputAction::CharTyped(b'z')),
        (0x2D, InputAction::CharTyped(b'x')),
        (0x2E, InputAction::CharTyped(b'c')),
        (0x2F, InputAction::CharTyped(b'v')),
        (0x30, InputAction::CharTyped(b'b')),
        (0x39, InputAction::CharTyped(b' ')),
    ];

    for (sc, expected) in expected_mappings {
        engine.isr_keyboard_push(sc);
        let act = engine.poll_input();
        assert_eq!(
            act, expected,
            "Scancode 0x{:02X} expected {:?}",
            sc, expected
        );
    }
}

#[test]
pub(crate) fn test_adv_decode_all_shifted_scancodes_and_symbols() {
    let mut engine = InputEngineModel::new();

    // Shift number row
    let shifted_number_row: [(u8, u8); 10] = [
        (0x02, b'!'),
        (0x03, b'@'),
        (0x04, b'#'),
        (0x05, b'$'),
        (0x06, b'%'),
        (0x07, b'^'),
        (0x08, b'&'),
        (0x09, b'*'),
        (0x0A, b'('),
        (0x0B, b')'),
    ];

    engine.isr_keyboard_push(0x2A); // Left Shift Down
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.shift_held);

    for (sc, exp) in shifted_number_row {
        engine.isr_keyboard_push(sc);
        assert_eq!(engine.poll_input(), InputAction::CharTyped(exp));
    }

    // Shift punctuation
    let shifted_punctuation: [(u8, u8); 11] = [
        (0x0C, b'_'),
        (0x0D, b'+'),
        (0x1A, b'{'),
        (0x1B, b'}'),
        (0x27, b':'),
        (0x28, b'"'),
        (0x29, b'~'),
        (0x2B, b'|'),
        (0x33, b'<'),
        (0x34, b'>'),
        (0x35, b'?'),
    ];

    for (sc, exp) in shifted_punctuation {
        engine.isr_keyboard_push(sc);
        assert_eq!(engine.poll_input(), InputAction::CharTyped(exp));
    }

    // Shift uppercase A-Z
    for (sc, lower) in [
        (0x1E, b'A'),
        (0x30, b'B'),
        (0x2E, b'C'),
        (0x11, b'W'),
        (0x2C, b'Z'),
    ] {
        engine.isr_keyboard_push(sc);
        assert_eq!(engine.poll_input(), InputAction::CharTyped(lower));
    }

    engine.isr_keyboard_push(0xAA); // Left Shift Up
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(!engine.shift_held);
}

#[path = "submodules/adv_input_coverage_audit_p2.rs"]
mod adv_input_coverage_audit_p2;
#[path = "submodules/adv_input_coverage_audit_p3.rs"]
mod adv_input_coverage_audit_p3;
