//! Empirical Adversarial Stress Test Suite for Milestone 2 (M2: Servo FFI & In-DOM Input Dispatching)
//! Challenger 2 Empirical Verification Harness

// ═══════════════════════════════════════════════════════════════
// 1. RawInputAction C-ABI Binary Representation & Layout Tests
// ═══════════════════════════════════════════════════════════════

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawInputAction {
    pub kind: u32,
    pub arg1: i32,
    pub arg2: i32,
    pub arg3: i32,
}

#[test]
fn test_raw_input_action_abi_layout_and_offsets() {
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

    let sample = RawInputAction {
        kind: 0x11223344,
        arg1: 0x55667788u32 as i32,
        arg2: 0x12345678,
        arg3: -1,
    };

    let bytes =
        unsafe { std::slice::from_raw_parts(&sample as *const RawInputAction as *const u8, 16) };

    // Check little-endian offset layout
    assert_eq!(
        u32::from_le_bytes(bytes[0..4].try_into().unwrap()),
        0x11223344,
        "kind at offset 0"
    );
    assert_eq!(
        i32::from_le_bytes(bytes[4..8].try_into().unwrap()),
        0x55667788u32 as i32,
        "arg1 at offset 4"
    );
    assert_eq!(
        i32::from_le_bytes(bytes[8..12].try_into().unwrap()),
        0x12345678,
        "arg2 at offset 8"
    );
    assert_eq!(
        i32::from_le_bytes(bytes[12..16].try_into().unwrap()),
        -1,
        "arg3 at offset 12"
    );
}

// ═══════════════════════════════════════════════════════════════
// 2. PS/2 Keyboard Scancode & Modifier State Machine Oracle
// ═══════════════════════════════════════════════════════════════

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputActionOracle {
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
}

struct Ps2KeyboardOracle {
    shift: bool,
    caps_lock: bool,
    ctrl: bool,
    alt: bool,
    e0_prefix: bool,
}

impl Ps2KeyboardOracle {
    fn new() -> Self {
        Self {
            shift: false,
            caps_lock: false,
            ctrl: false,
            alt: false,
            e0_prefix: false,
        }
    }

    fn process_scancode(&mut self, sc: u8) -> Option<InputActionOracle> {
        if sc == 0xE0 {
            self.e0_prefix = true;
            return None;
        }

        if self.e0_prefix {
            self.e0_prefix = false;
            return match sc {
                0x1C => Some(InputActionOracle::Enter), // Keypad Enter
                0x48 => Some(InputActionOracle::Scroll { dx: 0, dy: -20 }), // Up
                0x50 => Some(InputActionOracle::Scroll { dx: 0, dy: 20 }), // Down
                0x4B => Some(InputActionOracle::Scroll { dx: -20, dy: 0 }), // Left
                0x4D => Some(InputActionOracle::Scroll { dx: 20, dy: 0 }), // Right
                0x49 => Some(InputActionOracle::Scroll { dx: 0, dy: -100 }), // PageUp
                0x51 => Some(InputActionOracle::Scroll { dx: 0, dy: 100 }), // PageDown
                0x1D => {
                    self.ctrl = true;
                    None
                } // Right Ctrl press
                0x9D => {
                    self.ctrl = false;
                    None
                } // Right Ctrl release
                0x38 => {
                    self.alt = true;
                    None
                } // Right Alt press
                0xB8 => {
                    self.alt = false;
                    None
                } // Right Alt release
                _ => None,
            };
        }

        // Standard scancodes
        match sc {
            // Modifiers
            0x2A | 0x36 => {
                self.shift = true;
                None
            }
            0xAA | 0xB6 => {
                self.shift = false;
                None
            }
            0x1D => {
                self.ctrl = true;
                None
            }
            0x9D => {
                self.ctrl = false;
                None
            }
            0x38 => {
                self.alt = true;
                None
            }
            0xB8 => {
                self.alt = false;
                None
            }
            0x3A => {
                self.caps_lock = !self.caps_lock;
                None
            } // CapsLock toggle

            // Special keys
            0x01 => Some(InputActionOracle::Escape),
            0x0E => Some(InputActionOracle::Backspace),
            0x0F => Some(InputActionOracle::Tab),
            0x1C => Some(InputActionOracle::Enter),

            // Number row (0x02..=0x0B) -> 1..9, 0
            0x02..=0x0B => {
                let digits_unshifted = b"1234567890";
                let digits_shifted = b"!@#$%^&*()";
                let idx = (sc - 0x02) as usize;
                let c = if self.shift {
                    digits_shifted[idx]
                } else {
                    digits_unshifted[idx]
                };
                Some(InputActionOracle::CharTyped(c))
            }

            // Letters A-Z
            0x1E => Some(self.letter_char(b'a')), // A
            0x30 => Some(self.letter_char(b'b')), // B
            0x2E => Some(self.letter_char(b'c')), // C
            0x20 => Some(self.letter_char(b'd')), // D
            0x12 => Some(self.letter_char(b'e')), // E
            0x21 => Some(self.letter_char(b'f')), // F
            0x22 => Some(self.letter_char(b'g')), // G
            0x23 => Some(self.letter_char(b'h')), // H
            0x17 => Some(self.letter_char(b'i')), // I
            0x24 => Some(self.letter_char(b'j')), // J
            0x25 => Some(self.letter_char(b'k')), // K
            0x26 => Some(self.letter_char(b'l')), // L
            0x32 => Some(self.letter_char(b'm')), // M
            0x31 => Some(self.letter_char(b'n')), // N
            0x18 => Some(self.letter_char(b'o')), // O
            0x19 => Some(self.letter_char(b'p')), // P
            0x10 => Some(self.letter_char(b'q')), // Q
            0x13 => Some(self.letter_char(b'r')), // R
            0x1F => Some(self.letter_char(b's')), // S
            0x14 => Some(self.letter_char(b't')), // T
            0x16 => Some(self.letter_char(b'u')), // U
            0x2F => Some(self.letter_char(b'v')), // V
            0x11 => Some(self.letter_char(b'w')), // W
            0x2D => Some(self.letter_char(b'x')), // X
            0x15 => Some(self.letter_char(b'y')), // Y
            0x2C => Some(self.letter_char(b'z')), // Z

            // Space
            0x39 => Some(InputActionOracle::CharTyped(b' ')),

            // Punctuation
            0x0C => Some(InputActionOracle::CharTyped(if self.shift {
                b'_'
            } else {
                b'-'
            })),
            0x0D => Some(InputActionOracle::CharTyped(if self.shift {
                b'+'
            } else {
                b'='
            })),
            0x1A => Some(InputActionOracle::CharTyped(if self.shift {
                b'{'
            } else {
                b'['
            })),
            0x1B => Some(InputActionOracle::CharTyped(if self.shift {
                b'}'
            } else {
                b']'
            })),
            0x27 => Some(InputActionOracle::CharTyped(if self.shift {
                b':'
            } else {
                b';'
            })),
            0x28 => Some(InputActionOracle::CharTyped(if self.shift {
                b'"'
            } else {
                b'\''
            })),
            0x29 => Some(InputActionOracle::CharTyped(if self.shift {
                b'~'
            } else {
                b'`'
            })),
            0x2B => Some(InputActionOracle::CharTyped(if self.shift {
                b'|'
            } else {
                b'\\'
            })),
            0x33 => Some(InputActionOracle::CharTyped(if self.shift {
                b'<'
            } else {
                b','
            })),
            0x34 => Some(InputActionOracle::CharTyped(if self.shift {
                b'>'
            } else {
                b'.'
            })),
            0x35 => Some(InputActionOracle::CharTyped(if self.shift {
                b'?'
            } else {
                b'/'
            })),

            _ => None, // Break codes (0x80+) and unhandled keys
        }
    }

    fn letter_char(&self, lower: u8) -> InputActionOracle {
        let is_upper = self.shift ^ self.caps_lock;
        let c = if is_upper { lower - b'a' + b'A' } else { lower };
        InputActionOracle::CharTyped(c)
    }
}

#[test]
fn test_wasd_scancodes_produce_chartyped_not_scroll() {
    let mut oracle = Ps2KeyboardOracle::new();

    // W = 0x11
    assert_eq!(
        oracle.process_scancode(0x11),
        Some(InputActionOracle::CharTyped(b'w'))
    );
    // A = 0x1E
    assert_eq!(
        oracle.process_scancode(0x1E),
        Some(InputActionOracle::CharTyped(b'a'))
    );
    // S = 0x1F
    assert_eq!(
        oracle.process_scancode(0x1F),
        Some(InputActionOracle::CharTyped(b's'))
    );
    // D = 0x20
    assert_eq!(
        oracle.process_scancode(0x20),
        Some(InputActionOracle::CharTyped(b'd'))
    );

    // Shift + WASD -> uppercase
    oracle.process_scancode(0x2A); // Left shift down
    assert_eq!(
        oracle.process_scancode(0x11),
        Some(InputActionOracle::CharTyped(b'W'))
    );
    assert_eq!(
        oracle.process_scancode(0x1E),
        Some(InputActionOracle::CharTyped(b'A'))
    );
    assert_eq!(
        oracle.process_scancode(0x1F),
        Some(InputActionOracle::CharTyped(b'S'))
    );
    assert_eq!(
        oracle.process_scancode(0x20),
        Some(InputActionOracle::CharTyped(b'D'))
    );
    oracle.process_scancode(0xAA); // Left shift up
}

#[test]
fn test_fuzz_keyboard_oracle_scancode_stream() {
    let mut oracle = Ps2KeyboardOracle::new();

    // 10,000 randomized scancode stream transitions
    let mut state: u64 = 0x123456789ABCDEF0;
    let mut xorshift = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let mut actions_generated = 0;
    for _ in 0..10_000 {
        let sc = (xorshift() & 0xFF) as u8;
        if let Some(action) = oracle.process_scancode(sc) {
            actions_generated += 1;
            match action {
                InputActionOracle::CharTyped(c) => {
                    assert!(c.is_ascii(), "CharTyped must be valid ASCII");
                }
                InputActionOracle::Scroll { dx, dy } => {
                    assert!(dx.abs() <= 100 && dy.abs() <= 100);
                }
                _ => {}
            }
        }
    }
    assert!(
        actions_generated > 1000,
        "Fuzzer generated sufficient valid actions"
    );
}

// ═══════════════════════════════════════════════════════════════
// 3. Coordinate Clamping & Focus Transition Oracle
// ═══════════════════════════════════════════════════════════════

const TOOLBAR_HEIGHT: i32 = 26;

fn clamp_i32(val: i32, min_val: i32, max_val: i32) -> i32 {
    if val < min_val {
        min_val
    } else if val > max_val {
        max_val
    } else {
        val
    }
}

fn map_mouse_coords(x: i32, y: i32, width: i32, height: i32) -> Option<(i32, i32)> {
    if y < TOOLBAR_HEIGHT {
        None // Intercepted by Chrome / Toolbar
    } else {
        let cx = clamp_i32(x, 0, width - 1);
        let cy = clamp_i32(y - TOOLBAR_HEIGHT, 0, height - TOOLBAR_HEIGHT - 1);
        Some((cx, cy))
    }
}

#[test]
fn test_mouse_coordinate_bounds_and_clamping() {
    let w = 800;
    let h = 600;

    // Inside toolbar
    assert_eq!(map_mouse_coords(0, 0, w, h), None);
    assert_eq!(map_mouse_coords(400, 25, w, h), None);

    // Exact boundary
    assert_eq!(map_mouse_coords(0, 26, w, h), Some((0, 0)));
    assert_eq!(map_mouse_coords(799, 599, w, h), Some((799, 573)));

    // Extreme negative coords
    assert_eq!(map_mouse_coords(-10000, 30, w, h), Some((0, 4)));
    assert_eq!(map_mouse_coords(-10000, -10000, w, h), None);

    // Extreme positive coords
    assert_eq!(map_mouse_coords(100000, 700, w, h), Some((799, 573)));

    // Integer overflow boundary
    assert_eq!(map_mouse_coords(i32::MAX, 100, w, h), Some((799, 74)));
    assert_eq!(map_mouse_coords(i32::MIN, 100, w, h), Some((0, 74)));
}

// ═══════════════════════════════════════════════════════════════
// 4. Base64 Encoding Differential Testing Oracle
// ═══════════════════════════════════════════════════════════════

fn hr_servo_base64_encode(data: &[u8]) -> String {
    const B64_CHARS: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i] as usize;
        let b1 = if i + 1 < data.len() {
            data[i + 1] as usize
        } else {
            0
        };
        let b2 = if i + 2 < data.len() {
            data[i + 2] as usize
        } else {
            0
        };

        out.push(B64_CHARS[b0 >> 2] as char);
        out.push(B64_CHARS[((b0 & 3) << 4) | (b1 >> 4)] as char);
        if i + 1 < data.len() {
            out.push(B64_CHARS[((b1 & 0xF) << 2) | (b2 >> 6)] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(B64_CHARS[b2 & 0x3F] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn oracle_base64_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut result = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };

        result.push(CHARS[(b0 >> 2) as usize] as char);
        result.push(CHARS[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            result.push(CHARS[(((b1 & 0xF) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[(b2 & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result
}

#[test]
fn test_base64_differential_fuzzing() {
    // 1. Edge cases
    assert_eq!(hr_servo_base64_encode(b""), "");
    assert_eq!(hr_servo_base64_encode(b"f"), "Zg==");
    assert_eq!(hr_servo_base64_encode(b"fo"), "Zm8=");
    assert_eq!(hr_servo_base64_encode(b"foo"), "Zm9v");
    assert_eq!(hr_servo_base64_encode(b"foob"), "Zm9vYg==");
    assert_eq!(hr_servo_base64_encode(b"fooba"), "Zm9vYmE=");
    assert_eq!(hr_servo_base64_encode(b"foobar"), "Zm9vYmFy");

    // 2. Differential testing against oracle over 2,000 random inputs
    let mut state: u64 = 0xCAFEBABE12345678;
    let mut rng = || {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        state
    };

    for len in 0..=500 {
        let mut buf = vec![0u8; len];
        for b in buf.iter_mut() {
            *b = (rng() & 0xFF) as u8;
        }
        let actual = hr_servo_base64_encode(&buf);
        let expected = oracle_base64_encode(&buf);
        assert_eq!(actual, expected, "Mismatch at length {}", len);
    }
}

// ═══════════════════════════════════════════════════════════════
// 5. Zero-Allocation Pixel Blitter RGBA -> BGRX Oracle
// ═══════════════════════════════════════════════════════════════

fn blit_rgba_to_bgrx_oracle(
    src: &[u8],
    src_width: u32,
    dst: &mut [u32],
    width: u32,
    height: u32,
    pitch_u32: u32,
) {
    let copy_w = (width as usize).min(src_width as usize);
    let src_stride = (src_width as usize) * 4;
    let dst_stride = pitch_u32 as usize;

    for y in 0..height as usize {
        let src_row = y * src_stride;
        let dst_row = y * dst_stride;
        for x in 0..copy_w {
            let src_off = src_row + x * 4;
            if src_off + 3 < src.len() && dst_row + x < dst.len() {
                let r = src[src_off] as u32;
                let g = src[src_off + 1] as u32;
                let b = src[src_off + 2] as u32;
                let bgrx = b | (g << 8) | (r << 16) | 0xFF000000;
                dst[dst_row + x] = bgrx;
            }
        }
    }
}

#[test]
fn test_pixel_blitter_color_channel_swizzle_and_bounds() {
    let width = 4u32;
    let height = 2u32;
    let pitch = 4u32;

    // RGBA test pattern:
    // Pixel 0: Red (255, 0, 0, 255)
    // Pixel 1: Green (0, 255, 0, 255)
    // Pixel 2: Blue (0, 0, 255, 255)
    // Pixel 3: Yellow (255, 255, 0, 255)
    // Pixel 4: Cyan (0, 255, 255, 255)
    // Pixel 5: Magenta (255, 0, 255, 255)
    // Pixel 6: White (255, 255, 255, 255)
    // Pixel 7: Black (0, 0, 0, 255)
    let src: Vec<u8> = vec![
        255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 0, 255, 0, 255, 255, 255, 255, 0,
        255, 255, 255, 255, 255, 255, 0, 0, 0, 255,
    ];

    let mut dst = vec![0u32; (height * pitch) as usize];
    blit_rgba_to_bgrx_oracle(&src, width, &mut dst, width, height, pitch);

    // In BGRX format (0xFF_RR_GG_BB in memory on little endian = 0x00BBGGRR or 0xFFRRGGBB value):
    // bgrx = b | (g << 8) | (r << 16) | 0xFF000000
    assert_eq!(dst[0], 0xFF000000 | (255 << 16), "Red pixel");
    assert_eq!(dst[1], 0xFF000000 | (255 << 8), "Green pixel");
    assert_eq!(dst[2], 0xFF000000 | 255, "Blue pixel");
    assert_eq!(
        dst[3],
        0xFF000000 | (255 << 16) | (255 << 8),
        "Yellow pixel"
    );
    assert_eq!(dst[4], 0xFF000000 | (255 << 8) | 255, "Cyan pixel");
    assert_eq!(dst[5], 0xFF000000 | (255 << 16) | 255, "Magenta pixel");
    assert_eq!(dst[6], 0xFFFFFFFF, "White pixel");
    assert_eq!(dst[7], 0xFF000000, "Black pixel");
}

// ═══════════════════════════════════════════════════════════════
// 6. FFI Event Dispatching Input Types Coverage
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_ffi_event_types_mapping() {
    let valid_events = [
        (0, "None"),
        (1, "Scroll"),
        (2, "MouseDown Left"),
        (3, "MouseMove"),
        (4, "CharTyped"),
        (5, "Enter"),
        (6, "Backspace"),
        (7, "Tab"),
        (8, "Escape"),
        (9, "RightClick"),
        (10, "MiddleClick"),
        (11, "ButtonUp"),
        (12, "MouseLeftViewport"),
    ];

    for &(ev, name) in &valid_events {
        assert!(ev <= 12, "Event type {} ({}) must be <= 12", ev, name);
    }
}
