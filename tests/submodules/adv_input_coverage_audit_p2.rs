use super::*;

#[test]
fn test_adv_decode_all_extended_scancodes() {
    let mut engine = InputEngineModel::new();

    let extended_tests = [
        (
            0x48,
            InputAction::Scroll {
                dx: 0,
                dy: -SCROLL_STEP,
            },
        ),
        (
            0x50,
            InputAction::Scroll {
                dx: 0,
                dy: SCROLL_STEP,
            },
        ),
        (
            0x4B,
            InputAction::Scroll {
                dx: -SCROLL_STEP,
                dy: 0,
            },
        ),
        (
            0x4D,
            InputAction::Scroll {
                dx: SCROLL_STEP,
                dy: 0,
            },
        ),
        (
            0x49,
            InputAction::Scroll {
                dx: 0,
                dy: -(SCROLL_STEP * 10),
            },
        ),
        (
            0x51,
            InputAction::Scroll {
                dx: 0,
                dy: SCROLL_STEP * 10,
            },
        ),
        (
            0x47,
            InputAction::Scroll {
                dx: 0,
                dy: -(SCROLL_STEP * 50),
            },
        ),
        (
            0x4F,
            InputAction::Scroll {
                dx: 0,
                dy: SCROLL_STEP * 50,
            },
        ),
        (0x53, InputAction::Backspace),
        (0x1C, InputAction::Enter),
        (0x35, InputAction::CharTyped(b'/')),
    ];

    for (sc, expected) in extended_tests {
        engine.isr_keyboard_push(0xE0);
        assert_eq!(engine.poll_input(), InputAction::None);
        assert!(engine.extended_pending);
        engine.isr_keyboard_push(sc);
        assert_eq!(engine.poll_input(), expected);
        assert!(!engine.extended_pending);
    }
}

#[test]
fn test_adv_decode_keypad_operators() {
    let mut engine = InputEngineModel::new();

    // Keypad '+' (0x4E)
    engine.isr_keyboard_push(0x4E);
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'+'));

    // Keypad '-' (0x4A)
    engine.isr_keyboard_push(0x4A);
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'-'));

    // Keypad '*' (0x37)
    engine.isr_keyboard_push(0x37);
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'*'));

    // Keypad '/' (0xE0, 0x35)
    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0x35);
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'/'));
}

#[test]
fn test_adv_decode_orphaned_and_consecutive_extended_prefixes() {
    let mut engine = InputEngineModel::new();

    // 1. Triple 0xE0 prefix before key
    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0x48); // Up Arrow
    assert_eq!(
        engine.poll_input(),
        InputAction::Scroll {
            dx: 0,
            dy: -SCROLL_STEP
        }
    );

    // 2. 0xE0 followed by break code 0xC8 (Up Arrow release)
    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0xC8); // 0x48 | 0x80
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(
        !engine.extended_pending,
        "Extended state must be cleared after break code"
    );

    // 3. Next regular key is NOT corrupted
    engine.isr_keyboard_push(0x1E); // 'a'
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'a'));
}

#[test]
fn test_adv_decode_unmapped_and_out_of_bounds_scancodes() {
    let mut engine = InputEngineModel::new();

    // Out-of-bounds scancodes: 0x00, 0x3A (CapsLock), 0x3B..0x3E (F1..F4), 0x59..0xFF
    let out_of_bounds = [
        0x00, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x41, 0x42, 0x43, 0x44, 0x57, 0x58, 0x59, 0x7F, 0x80,
        0xFF,
    ];

    for sc in out_of_bounds {
        engine.isr_keyboard_push(sc);
        let res = engine.poll_input();
        assert_eq!(
            res,
            InputAction::None,
            "Scancode 0x{:02X} must safely return None",
            sc
        );
    }
}

#[test]
fn test_adv_decode_ctrl_character_shortcuts_a_to_z() {
    let mut engine = InputEngineModel::new();

    engine.isr_keyboard_push(0x1D); // Left Ctrl Down
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.ctrl_held);

    let ctrl_keys: [(u8, u8); 7] = [
        (0x1E, 1),  // Ctrl+A
        (0x30, 2),  // Ctrl+B
        (0x2E, 3),  // Ctrl+C
        (0x2F, 22), // Ctrl+V
        (0x2D, 24), // Ctrl+X
        (0x2C, 26), // Ctrl+Z
        (0x18, 15), // Ctrl+O
    ];

    for (sc, exp) in ctrl_keys {
        engine.isr_keyboard_push(sc);
        assert_eq!(engine.poll_input(), InputAction::CharTyped(exp));
    }

    // Ctrl + Non-letter passes through
    engine.isr_keyboard_push(0x02); // '1'
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'1'));

    // Ctrl + Enter -> Enter
    engine.isr_keyboard_push(0x1C);
    assert_eq!(engine.poll_input(), InputAction::Enter);

    // Ctrl + F6 -> FocusUrlBar
    engine.isr_keyboard_push(0x40);
    assert_eq!(engine.poll_input(), InputAction::FocusUrlBar);

    engine.isr_keyboard_push(0x9D); // Left Ctrl Up
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(!engine.ctrl_held);
}

// ═══════════════════════════════════════════════════════════════════════════
// Section 5: Rapid Typing Bursts & 512-Entry Ring Buffer Dynamics
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adv_burst_500_alphanumeric_keystrokes_fifo_order() {
    let mut engine = InputEngineModel::new();

    let letters = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut expected_actions = Vec::new();

    // Push 500 characters into ring buffer
    for i in 0..500 {
        let ch = letters[i % letters.len()];
        let sc = match ch {
            b'a' => 0x1E,
            b'b' => 0x30,
            b'c' => 0x2E,
            b'd' => 0x20,
            b'e' => 0x12,
            b'f' => 0x21,
            b'g' => 0x22,
            b'h' => 0x23,
            b'i' => 0x17,
            b'j' => 0x24,
            b'k' => 0x25,
            b'l' => 0x26,
            b'm' => 0x32,
            b'n' => 0x31,
            b'o' => 0x18,
            b'p' => 0x19,
            b'q' => 0x10,
            b'r' => 0x13,
            b's' => 0x1F,
            b't' => 0x14,
            b'u' => 0x16,
            b'v' => 0x2F,
            b'w' => 0x11,
            b'x' => 0x2D,
            b'y' => 0x15,
            b'z' => 0x2C,
            b'1' => 0x02,
            b'2' => 0x03,
            b'3' => 0x04,
            b'4' => 0x05,
            b'5' => 0x06,
            b'6' => 0x07,
            b'7' => 0x08,
            b'8' => 0x09,
            b'9' => 0x0A,
            b'0' => 0x0B,
            _ => 0x39,
        };
        let pushed = engine.isr_keyboard_push(sc);
        assert!(pushed, "500 keystrokes must fit within 512-entry buffer");
        expected_actions.push(InputAction::CharTyped(ch));
    }

    // Drain and verify exact FIFO order
    for exp in expected_actions {
        assert_eq!(engine.poll_input(), exp);
    }
    assert_eq!(engine.poll_input(), InputAction::None);
}

#[test]
fn test_adv_burst_512_ring_buffer_exact_capacity_saturation_and_drop() {
    let mut engine = InputEngineModel::new();

    // Capacity of KB_RING is 512, which can store up to 511 unread elements (since next_write == read_idx indicates full)
    for i in 0..511 {
        let sc = ((i % 10) + 0x02) as u8;
        assert!(engine.isr_keyboard_push(sc), "Push {} must succeed", i);
    }

    // 512th push must be dropped gracefully
    let overfill_sc = 0x1E; // 'a'
    let pushed_512 = engine.isr_keyboard_push(overfill_sc);
    assert!(
        !pushed_512,
        "512th push must be dropped to prevent overwriting unread buffer data"
    );

    // Verify ring buffer state remained consistent
    assert_eq!(engine.kb_write_idx, 511);
    assert_eq!(engine.kb_read_idx, 0);

    // Read 1 element to open up a slot
    let first = engine.poll_input();
    assert_eq!(first, InputAction::CharTyped(b'1'));
    assert_eq!(engine.kb_read_idx, 1);

    // Now push must succeed
    assert!(
        engine.isr_keyboard_push(0x1E),
        "Push must succeed once slot is opened"
    );
    assert_eq!(engine.kb_write_idx, 0, "Write index must wrap around to 0");
}

#[test]
fn test_adv_burst_ring_buffer_continuous_100k_wraparound() {
    let mut engine = InputEngineModel::new();

    struct Prng(u64);
    impl Prng {
        fn next_u32(&mut self) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 32) as u32
        }
        fn next_scancode(&mut self) -> u8 {
            ((self.next_u32() % 26) as u8) + 0x1E
        }
    }

    let mut prng = Prng(0x9876_5432_10FE_DCBA);
    let total_events = 100_000;
    let mut pushed_count = 0;
    let mut consumed_scancodes = 0;
    let mut char_actions_count = 0;

    for _ in 0..total_events {
        let push_batch = (prng.next_u32() % 8) + 1;
        for _ in 0..push_batch {
            let sc = prng.next_scancode();
            if engine.isr_keyboard_push(sc) {
                pushed_count += 1;
            }
        }

        let poll_batch = (prng.next_u32() % 8) + 1;
        for _ in 0..poll_batch {
            if engine.kb_has_key() {
                consumed_scancodes += 1;
                let act = engine.poll_input();
                if act != InputAction::None {
                    char_actions_count += 1;
                }
            }
        }
    }

    // Drain all remaining
    while engine.kb_has_key() {
        consumed_scancodes += 1;
        let act = engine.poll_input();
        if act != InputAction::None {
            char_actions_count += 1;
        }
    }

    assert_eq!(
        pushed_count, consumed_scancodes,
        "All non-dropped scancodes must be cleanly consumed"
    );
    assert!(
        char_actions_count > 300_000,
        "Must produce substantial printable character actions"
    );
    assert!(!engine.kb_has_key(), "Ring buffer must be completely empty");
    assert_eq!(engine.kb_read_idx, engine.kb_write_idx);
}

#[test]
fn test_adv_burst_interleaved_keyboard_and_mouse_priority() {
    let mut engine = InputEngineModel::new();

    // Queue 5 keystrokes
    for &sc in &[0x1E, 0x30, 0x2E, 0x20, 0x12] {
        // 'a', 'b', 'c', 'd', 'e'
        engine.isr_keyboard_push(sc);
    }

    // Set mouse event
    engine.mouse_x = 350;
    engine.mouse_y = 450;
    engine.mouse_buttons = 1; // Left click

    // Keystrokes must be completely drained before mouse event is emitted
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'a'));
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'b'));
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'c'));
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'd'));
    assert_eq!(engine.poll_input(), InputAction::CharTyped(b'e'));

    // Now mouse click is delivered
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseClick { x: 350, y: 450 }
    );
    assert_eq!(engine.poll_input(), InputAction::None);
}

// ═══════════════════════════════════════════════════════════════════════════
// Section 6: Chord Transitions & Modifier State Machines
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adv_chord_rapid_alternating_shift_camel_case() {
    let mut engine = InputEngineModel::new();

    // Type "HelloWorld" with Shift make/break:
    // Shift down (0x2A) -> 'h' (0x23) -> Shift up (0xAA) -> 'e' (0x12) -> 'l' (0x26) -> 'l' (0x26) -> 'o' (0x18)
    // -> Shift down (0x2A) -> 'w' (0x11) -> Shift up (0xAA) -> 'o' (0x18) -> 'r' (0x13) -> 'l' (0x26) -> 'd' (0x20)
    let sequence: [u8; 14] = [
        0x2A, 0x23, 0xAA, 0x12, 0x26, 0x26, 0x18, 0x2A, 0x11, 0xAA, 0x18, 0x13, 0x26, 0x20,
    ];

    let expected_str = b"HelloWorld";
    let mut result_chars = Vec::new();

    for sc in sequence {
        engine.isr_keyboard_push(sc);
        let act = engine.poll_input();
        if let InputAction::CharTyped(c) = act {
            result_chars.push(c);
        }
    }

    assert_eq!(result_chars.as_slice(), expected_str);
}

#[test]
fn test_adv_chord_left_and_right_modifier_interleaving() {
    let mut engine = InputEngineModel::new();

    // 1. Left Shift down -> Right Shift down -> Left Shift up -> 'a' -> Right Shift up
    engine.isr_keyboard_push(0x2A); // Left Shift down
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.shift_held);

    engine.isr_keyboard_push(0x36); // Right Shift down
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.shift_held);

    engine.isr_keyboard_push(0xAA); // Left Shift up -> resets shift_held
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(
        !engine.shift_held,
        "Current model resets shift on break code"
    );

    // 2. Right Ctrl (0xE0, 0x1D) -> 'c' -> Right Ctrl up (0xE0, 0x9D)
    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0x1D);
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.ctrl_held);

    engine.isr_keyboard_push(0x2E); // 'c'
    assert_eq!(engine.poll_input(), InputAction::CharTyped(3)); // Ctrl+C = 3

    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0x9D); // Right Ctrl up
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(!engine.ctrl_held);

    // 3. Right Alt (0xE0, 0x38) -> Right Alt up (0xE0, 0xB8)
    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0x38);
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.alt_held);

    engine.isr_keyboard_push(0xE0);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0xB8);
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(!engine.alt_held);
}

#[test]
fn test_adv_chord_mouse_multi_button_staggered_transitions() {
    let mut engine = InputEngineModel::new();
    engine.mouse_x = 100;
    engine.mouse_y = 200;

    // 1. Initial poll sets baseline
    assert_eq!(engine.poll_input(), InputAction::None);

    // 2. Press Left button (buttons = 1)
    engine.mouse_buttons = 1;
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseClick { x: 100, y: 200 }
    );

    // 3. Press Right button while Left held (buttons = 3)
    engine.mouse_buttons = 3;
    assert_eq!(
        engine.poll_input(),
        InputAction::RightClick { x: 100, y: 200 }
    );

    // 4. Press Middle button while Left+Right held (buttons = 7)
    engine.mouse_buttons = 7;
    assert_eq!(
        engine.poll_input(),
        InputAction::MiddleClick { x: 100, y: 200 }
    );

    // 5. Release Left button while Right+Middle held (buttons = 6)
    engine.mouse_buttons = 6;
    assert_eq!(
        engine.poll_input(),
        InputAction::ButtonUp {
            x: 100,
            y: 200,
            button: 0
        }
    );

    // 6. Release Right button while Middle held (buttons = 4)
    engine.mouse_buttons = 4;
    assert_eq!(
        engine.poll_input(),
        InputAction::ButtonUp {
            x: 100,
            y: 200,
            button: 1
        }
    );

    // 7. Release Middle button (buttons = 0)
    engine.mouse_buttons = 0;
    assert_eq!(
        engine.poll_input(),
        InputAction::ButtonUp {
            x: 100,
            y: 200,
            button: 2
        }
    );

    // 8. Subsequent poll with no change is None
    assert_eq!(engine.poll_input(), InputAction::None);
}

#[test]
fn test_adv_chord_mouse_drag_move_sequence() {
    let mut engine = InputEngineModel::new();
    engine.mouse_x = 50;
    engine.mouse_y = 50;
    assert_eq!(engine.poll_input(), InputAction::None); // Init

    // Left button down at (50, 50)
    engine.mouse_buttons = 1;
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseClick { x: 50, y: 50 }
    );

    // Drag move to (80, 100)
    engine.mouse_x = 80;
    engine.mouse_y = 100;
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseMove { x: 80, y: 100 }
    );

    // Drag move to (120, 160)
    engine.mouse_x = 120;
    engine.mouse_y = 160;
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseMove { x: 120, y: 160 }
    );

    // Release at (120, 160)
    engine.mouse_buttons = 0;
    assert_eq!(
        engine.poll_input(),
        InputAction::ButtonUp {
            x: 120,
            y: 160,
            button: 0
        }
    );
}

// ═══════════════════════════════════════════════════════════════════════════
// Section 7: Focus Switching & Window/Toolbar State Dynamics
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adv_focus_initial_state_urlbar_and_selected() {
    let ui = BrowserUiState::new(800, 600, b"http://10.0.2.2:18080/test_search.html");
    assert_eq!(ui.current_focus, FocusRegion::UrlBar);
    assert!(ui.url_selected);
    assert_eq!(
        &ui.url_buf[..ui.url_len],
        b"http://10.0.2.2:18080/test_search.html"
    );
}

#[test]
fn test_adv_focus_click_web_content_and_url_bar_transitions() {
    let mut ui = BrowserUiState::new(800, 600, b"http://10.0.2.2:18080/page1.html");

    // Click inside web content at (400, 300) -> y >= 26
    let handled = ui.handle_action(InputAction::MouseClick { x: 400, y: 300 });
    assert!(handled);
    assert_eq!(ui.current_focus, FocusRegion::WebContent);
    assert_eq!(
        ui.injected_servo_events.last(),
        Some(&(EVENT_MOUSE_DOWN, 400, 300 - TOOLBAR_HEIGHT, 0))
    );

    // Now type 'a' in WebContent -> should inject EVENT_CHAR_TYPED into Servo
    ui.handle_action(InputAction::CharTyped(b'a'));
    assert_eq!(
        ui.injected_servo_events.last(),
        Some(&(EVENT_CHAR_TYPED, b'a' as i32, 0, 0))
    );
    assert_eq!(
        &ui.url_buf[..ui.url_len],
        b"http://10.0.2.2:18080/page1.html",
        "URL bar must not be modified when web content is focused"
    );

    // Click back on URL bar at (200, 10) -> y < 26, x >= 110
    ui.handle_action(InputAction::MouseClick { x: 200, y: 10 });
    assert_eq!(ui.current_focus, FocusRegion::UrlBar);
    assert!(ui.url_selected, "Clicking URL bar must select URL text");

    // First char typed in URL bar replaces entire URL
    ui.handle_action(InputAction::CharTyped(b'h'));
    assert_eq!(&ui.url_buf[..ui.url_len], b"h");
    assert!(
        !ui.url_selected,
        "URL is no longer selected after first char typed"
    );

    // Subsequent chars append
    ui.handle_action(InputAction::CharTyped(b't'));
    ui.handle_action(InputAction::CharTyped(b't'));
    ui.handle_action(InputAction::CharTyped(b'p'));
    assert_eq!(&ui.url_buf[..ui.url_len], b"http");
}

#[test]
fn test_adv_focus_f6_key_and_escape_reversion_lifecycle() {
    let mut ui = BrowserUiState::new(800, 600, b"http://10.0.2.2:18080/origin.html");

    // Focus Web Content via click
    ui.handle_action(InputAction::MouseClick { x: 500, y: 200 });
    assert_eq!(ui.current_focus, FocusRegion::WebContent);

    // Press F6 -> Focus URL bar and select all text
    ui.handle_action(InputAction::FocusUrlBar);
    assert_eq!(ui.current_focus, FocusRegion::UrlBar);
    assert!(ui.url_selected);

    // Type new URL text
    ui.handle_action(InputAction::CharTyped(b'w'));
    ui.handle_action(InputAction::CharTyped(b'a'));
    ui.handle_action(InputAction::CharTyped(b's'));
    ui.handle_action(InputAction::CharTyped(b'm'));
    assert_eq!(&ui.url_buf[..ui.url_len], b"wasm");

    // Press Escape -> Revert edit to saved URL and switch focus to WebContent
    ui.handle_action(InputAction::Escape);
    assert_eq!(ui.current_focus, FocusRegion::WebContent);
    assert_eq!(
        &ui.url_buf[..ui.url_len],
        b"http://10.0.2.2:18080/origin.html",
        "Escape must revert to saved URL"
    );
}

#[test]
fn test_adv_focus_tab_key_navigation_between_regions() {
    let mut ui = BrowserUiState::new(800, 600, b"http://10.0.2.2:18080/form.html");
    assert_eq!(ui.current_focus, FocusRegion::UrlBar);

    // Tab in UrlBar switches focus to WebContent and injects EVENT_TAB into Servo
    ui.handle_action(InputAction::Tab);
    assert_eq!(ui.current_focus, FocusRegion::WebContent);
    assert_eq!(ui.injected_servo_events.last(), Some(&(EVENT_TAB, 0, 0, 0)));

    // Second Tab stays in WebContent and injects another EVENT_TAB
    ui.handle_action(InputAction::Tab);
    assert_eq!(ui.current_focus, FocusRegion::WebContent);
    assert_eq!(ui.injected_servo_events.last(), Some(&(EVENT_TAB, 0, 0, 0)));
}

#[test]
fn test_adv_focus_enter_navigation_and_focus_handoff() {
    let mut ui = BrowserUiState::new(800, 600, b"http://10.0.2.2:18080/page1.html");

    // Modify URL
    ui.handle_action(InputAction::CharTyped(b'1'));
    ui.handle_action(InputAction::CharTyped(b'0'));
    ui.handle_action(InputAction::CharTyped(b'.'));
    ui.handle_action(InputAction::CharTyped(b'0'));
    ui.handle_action(InputAction::CharTyped(b'.'));
    ui.handle_action(InputAction::CharTyped(b'2'));
    ui.handle_action(InputAction::CharTyped(b'.'));
    ui.handle_action(InputAction::CharTyped(b'2'));
    ui.handle_action(InputAction::CharTyped(b':'));
    ui.handle_action(InputAction::CharTyped(b'8'));
    ui.handle_action(InputAction::CharTyped(b'0'));
    ui.handle_action(InputAction::CharTyped(b'0'));
    ui.handle_action(InputAction::CharTyped(b'0'));

    // Press Enter in URL bar
    ui.handle_action(InputAction::Enter);
    assert_eq!(
        ui.current_focus,
        FocusRegion::WebContent,
        "Enter in URL bar must transfer focus to WebContent"
    );
    assert_eq!(
        ui.navigated_urls.last().unwrap().as_slice(),
        b"http://10.0.2.2:8000",
        "IP URL must be normalized with http://"
    );

    // Now press Enter in WebContent -> should inject EVENT_ENTER into Servo
    ui.handle_action(InputAction::Enter);
    assert_eq!(
        ui.injected_servo_events.last(),
        Some(&(EVENT_ENTER, 0, 0, 0))
    );
}

#[test]
fn test_adv_focus_backspace_selected_vs_unselected() {
    let mut ui = BrowserUiState::new(800, 600, b"http://10.0.2.2:18080/search.html");
    assert!(ui.url_selected);

    // Backspace when URL is selected clears the entire buffer
    ui.handle_action(InputAction::Backspace);
    assert_eq!(ui.url_len, 0);
    assert!(!ui.url_selected);

    // Type 3 chars
    ui.handle_action(InputAction::CharTyped(b'd'));
    ui.handle_action(InputAction::CharTyped(b'e'));
    ui.handle_action(InputAction::CharTyped(b'v'));
    assert_eq!(&ui.url_buf[..ui.url_len], b"dev");

    // Backspace deletes 1 char
    ui.handle_action(InputAction::Backspace);
    assert_eq!(&ui.url_buf[..ui.url_len], b"de");
}

#[test]
fn test_adv_focus_mouse_enter_leave_viewport_events() {
    let mut ui = BrowserUiState::new(800, 600, b"about:desktop");

    // Move cursor into web content at (400, 100) -> y >= 26
    ui.handle_action(InputAction::MouseMove { x: 400, y: 100 });
    assert!(ui.mouse_inside_content);
    assert_eq!(
        ui.injected_servo_events.last(),
        Some(&(EVENT_MOUSE_MOVE, 400, 100 - TOOLBAR_HEIGHT, 0))
    );

    // Move cursor up into toolbar at (400, 10) -> y < 26
    ui.handle_action(InputAction::MouseMove { x: 400, y: 10 });
    assert!(!ui.mouse_inside_content);
    assert_eq!(
        ui.injected_servo_events.last(),
        Some(&(EVENT_MOUSE_LEAVE, 0, 0, 0)),
        "Crossing into toolbar must emit EVENT_MOUSE_LEAVE"
    );

    // Move within toolbar at (500, 10) -> should NOT emit further leave events
    let event_count_before = ui.injected_servo_events.len();
    ui.handle_action(InputAction::MouseMove { x: 500, y: 10 });
    assert_eq!(
        ui.injected_servo_events.len(),
        event_count_before,
        "MouseMove within toolbar must not inject Servo events"
    );
}

#[test]
fn test_adv_focus_coordinate_clamping_to_content_viewport() {
    let mut ui = BrowserUiState::new(800, 600, b"about:desktop");

    // Click at boundary x = 850 (out of bounds) -> clamp to 799
    ui.handle_action(InputAction::MouseClick { x: 850, y: 650 });
    let expected_cx = 799;
    let expected_cy = 600 - TOOLBAR_HEIGHT - 1; // 600 - 26 - 1 = 573
    assert_eq!(
        ui.injected_servo_events.last(),
        Some(&(EVENT_MOUSE_DOWN, expected_cx, expected_cy, 0))
    );

    // Click at negative boundary x = -10, y = 26
    ui.handle_action(InputAction::MouseClick { x: -10, y: 26 });
    assert_eq!(
        ui.injected_servo_events.last(),
        Some(&(EVENT_MOUSE_DOWN, 0, 0, 0))
    );
}

#[test]
fn test_adv_focus_url_buffer_max_length_1023_overflow_protection() {
    let mut ui = BrowserUiState::new(800, 600, b"");
    ui.url_selected = false;

    // Type 1500 characters
    for _ in 0..1500 {
        ui.handle_action(InputAction::CharTyped(b'x'));
    }

    assert_eq!(
        ui.url_len, 1023,
        "URL length must be capped at 1023 bytes (leaving 1 byte for null terminator)"
    );
    assert_eq!(ui.url_buf[1023], 0, "Null terminator must be preserved");
}

#[test]
fn test_adv_focus_url_normalization_schemes() {
    let mut ui = BrowserUiState::new(800, 600, b"");

    // Domain without scheme
    let set_url = |ui: &mut BrowserUiState, u: &[u8]| {
        ui.url_buf[..u.len()].copy_from_slice(u);
        ui.url_len = u.len();
        ui.url_buf[ui.url_len] = 0;
    };

    set_url(&mut ui, b"example.org");
    ui.normalize_url_buffer();
    assert_eq!(&ui.url_buf[..ui.url_len], b"https://example.org");

    set_url(&mut ui, b"10.0.2.2:18080/test.html");
    ui.normalize_url_buffer();
    assert_eq!(
        &ui.url_buf[..ui.url_len],
        b"http://10.0.2.2:18080/test.html"
    );

    set_url(&mut ui, b"localhost:8080");
    ui.normalize_url_buffer();
    assert_eq!(&ui.url_buf[..ui.url_len], b"http://localhost:8080");

    set_url(&mut ui, b"about:desktop");
    ui.normalize_url_buffer();
    assert_eq!(&ui.url_buf[..ui.url_len], b"about:desktop");

    set_url(&mut ui, b"file:///exfat/page.html");
    ui.normalize_url_buffer();
    assert_eq!(&ui.url_buf[..ui.url_len], b"file:///exfat/page.html");
}

// ═══════════════════════════════════════════════════════════════════════════
// Section 8: Navigation History Ring Buffer Audit
// ═══════════════════════════════════════════════════════════════════════════
