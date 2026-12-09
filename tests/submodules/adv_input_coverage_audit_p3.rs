use super::*;

#[test]
fn test_adv_history_push_back_forward_and_branching() {
    let mut hist = NavigationHistory::new();

    // Push Page 1, Page 2, Page 3
    hist.push(b"http://page1.com");
    assert_eq!(hist.count, 1);
    assert_eq!(hist.current_index, 0);

    hist.push(b"http://page2.com");
    assert_eq!(hist.count, 2);
    assert_eq!(hist.current_index, 1);

    hist.push(b"http://page3.com");
    assert_eq!(hist.count, 3);
    assert_eq!(hist.current_index, 2);

    // Duplicate push must be ignored
    hist.push(b"http://page3.com");
    assert_eq!(hist.count, 3);
    assert_eq!(hist.current_index, 2);

    // Data URI push must be ignored
    hist.push(b"data:text/html,<h1>Hello</h1>");
    assert_eq!(hist.count, 3);

    // Back to Page 2
    assert!(hist.can_go_back());
    assert_eq!(hist.go_back(), Some(b"http://page2.com".as_slice()));
    assert_eq!(hist.current_index, 1);

    // Back to Page 1
    assert!(hist.can_go_back());
    assert_eq!(hist.go_back(), Some(b"http://page1.com".as_slice()));
    assert_eq!(hist.current_index, 0);

    // Cannot go back further
    assert!(!hist.can_go_back());
    assert_eq!(hist.go_back(), None);

    // Branch navigation from Page 1 -> Page 4 (truncates forward history)
    hist.push(b"http://page4.com");
    assert_eq!(hist.count, 2);
    assert_eq!(hist.current_index, 1);
    assert!(
        !hist.can_go_forward(),
        "Forward history must be truncated after branching push"
    );

    // Go back -> Page 1
    assert_eq!(hist.go_back(), Some(b"http://page1.com".as_slice()));
    // Go forward -> Page 4
    assert_eq!(hist.go_forward(), Some(b"http://page4.com".as_slice()));
}

#[test]
fn test_adv_history_32_entry_saturation_shift_left() {
    let mut hist = NavigationHistory::new();

    // Push 40 distinct URLs
    for i in 0..40 {
        let url_str = format!("http://test-page-{:03}.com", i);
        hist.push(url_str.as_bytes());
    }

    assert_eq!(hist.count, 32, "History count must be capped at 32");
    assert_eq!(
        hist.current_index, 31,
        "Current index must be at 31 (latest entry)"
    );

    // Latest entry is test-page-039
    let latest = &hist.entries[hist.current_index];
    assert_eq!(&latest.url[..latest.len], b"http://test-page-039.com");

    // Can go back 31 times to oldest retained entry (test-page-008)
    for _ in 0..31 {
        assert!(hist.can_go_back());
        hist.go_back();
    }
    assert_eq!(hist.current_index, 0);
    let oldest = &hist.entries[0];
    assert_eq!(&oldest.url[..oldest.len], b"http://test-page-008.com");
}

// ═══════════════════════════════════════════════════════════════════════════
// Section 9: Randomized Fuzzing Harnesses & Invariant Verifications
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adv_fuzz_100k_randomized_input_engine_invariants() {
    let mut engine = InputEngineModel::new();
    let mut out_action = RawInputAction {
        kind: 0,
        arg1: 0,
        arg2: 0,
        arg3: 0,
    };

    let mut prng_state: u64 = 0xFEED_FACE_CAFE_BABE;
    let mut next_u32 = || -> u32 {
        prng_state = prng_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (prng_state >> 32) as u32
    };

    let iterations = 100_000;
    let mut total_actions = 0;

    for _ in 0..iterations {
        let op = next_u32() % 6;
        match op {
            0 => {
                // Keyboard make scancode (0x01..0x58)
                let sc = ((next_u32() % 0x58) + 1) as u8;
                engine.isr_keyboard_push(sc);
            }
            1 => {
                // Extended sequence (0xE0 + scancode)
                engine.isr_keyboard_push(0xE0);
                let ext_sc = match next_u32() % 6 {
                    0 => 0x48,
                    1 => 0x50,
                    2 => 0x4B,
                    3 => 0x4D,
                    4 => 0x49,
                    _ => 0x51,
                };
                engine.isr_keyboard_push(ext_sc);
            }
            2 => {
                // Break scancode (release)
                let sc = ((next_u32() % 0x58) + 0x81) as u8;
                engine.isr_keyboard_push(sc);
            }
            3 => {
                // Mouse position & button update
                let x = ((next_u32() % 1920) as i32) - 100;
                let y = ((next_u32() % 1080) as i32) - 100;
                let buttons = (next_u32() % 8) as i64;
                engine.mouse_x = x;
                engine.mouse_y = y;
                engine.mouse_buttons = buttons;
            }
            4 => {
                // Poll raw
                while unsafe { engine.hr_poll_input_raw(&mut out_action) } {
                    total_actions += 1;
                    assert!(
                        out_action.kind <= 13,
                        "RawInputAction kind must be in 1..=13"
                    );
                }
            }
            _ => {
                // Empty poll
                let has = unsafe { engine.hr_poll_input_raw(&mut out_action) };
                if has {
                    total_actions += 1;
                }
            }
        }
    }

    assert!(
        total_actions > 10_000,
        "100k fuzzing iterations must produce substantial events"
    );
}

#[test]
fn test_adv_fuzz_100k_focus_and_navigation_invariants() {
    let mut ui = BrowserUiState::new(800, 600, b"about:desktop");

    let mut state: u64 = 0xCAFE_BABE_DEAD_BEEF;
    let mut next_u32 = || -> u32 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 32) as u32
    };

    let actions = [
        InputAction::Tab,
        InputAction::Escape,
        InputAction::Enter,
        InputAction::FocusUrlBar,
        InputAction::Backspace,
        InputAction::CharTyped(b'a'),
        InputAction::CharTyped(b'/'),
        InputAction::CharTyped(b':'),
        InputAction::CharTyped(b'.'),
        InputAction::MouseClick { x: 200, y: 10 }, // Url bar
        InputAction::MouseClick { x: 10, y: 10 },  // Back btn
        InputAction::MouseClick { x: 40, y: 10 },  // Forward btn
        InputAction::MouseClick { x: 70, y: 10 },  // Refresh btn
        InputAction::MouseClick { x: 90, y: 10 },  // Home btn
        InputAction::MouseClick { x: 400, y: 300 }, // Web content
        InputAction::MouseMove { x: 400, y: 300 },
        InputAction::MouseMove { x: 400, y: 10 },
        InputAction::Scroll { dx: 0, dy: 40 },
    ];

    for _ in 0..100_000 {
        let idx = (next_u32() as usize) % actions.len();
        ui.handle_action(actions[idx]);

        // Invariants:
        assert!(ui.url_len < 1024, "URL len must never exceed 1023");
        assert_eq!(
            ui.url_buf[ui.url_len], 0,
            "URL buffer must always be null-terminated"
        );
        assert!(
            ui.history.count <= MAX_HISTORY_ENTRIES,
            "History count <= 32"
        );
        if ui.history.count > 0 {
            assert!(
                ui.history.current_index < ui.history.count,
                "Current index must be < count"
            );
        }
    }
}

#[test]
fn test_adv_chord_triple_modifier_permutations() {
    let mut engine = InputEngineModel::new();

    // 1. Shift (0x2A) -> Ctrl (0x1D) -> Alt (0x38)
    engine.isr_keyboard_push(0x2A);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0x1D);
    assert_eq!(engine.poll_input(), InputAction::None);
    engine.isr_keyboard_push(0x38);
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.shift_held && engine.ctrl_held && engine.alt_held);

    // Release Alt (0xB8) -> Ctrl (0x9D) -> Shift (0xAA)
    engine.isr_keyboard_push(0xB8);
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.shift_held && engine.ctrl_held && !engine.alt_held);

    engine.isr_keyboard_push(0x9D);
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(engine.shift_held && !engine.ctrl_held && !engine.alt_held);

    engine.isr_keyboard_push(0xAA);
    assert_eq!(engine.poll_input(), InputAction::None);
    assert!(!engine.shift_held && !engine.ctrl_held && !engine.alt_held);
}

#[test]
fn test_adv_chord_ctrl_shift_uppercase_control_codes() {
    let mut engine = InputEngineModel::new();

    // Hold Ctrl + Shift
    engine.isr_keyboard_push(0x1D); // Ctrl
    engine.poll_input();
    engine.isr_keyboard_push(0x2A); // Shift
    engine.poll_input();

    // Ctrl+Shift+A (0x1E) -> CharTyped(1)
    engine.isr_keyboard_push(0x1E);
    assert_eq!(engine.poll_input(), InputAction::CharTyped(1));

    // Ctrl+Shift+C (0x2E) -> CharTyped(3)
    engine.isr_keyboard_push(0x2E);
    assert_eq!(engine.poll_input(), InputAction::CharTyped(3));

    // Release
    engine.isr_keyboard_push(0x9D);
    engine.poll_input();
    engine.isr_keyboard_push(0xAA);
    engine.poll_input();
}

#[test]
fn test_adv_chord_mouse_extreme_velocity_and_boundary_sentinel() {
    let mut engine = InputEngineModel::new();

    // Baseline init at (100, 100)
    engine.mouse_x = 100;
    engine.mouse_y = 100;
    assert_eq!(engine.poll_input(), InputAction::None);

    // Extreme jump to (1920, 1080)
    engine.mouse_x = 1920;
    engine.mouse_y = 1080;
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseMove { x: 1920, y: 1080 }
    );

    // Negative sentinel (-1, 100)
    engine.mouse_x = -1;
    engine.mouse_y = 100;
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseMove { x: -1, y: 100 }
    );

    // Move away from sentinel to (200, 100)
    engine.mouse_x = 200;
    engine.mouse_y = 100;
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseMove { x: 200, y: 100 }
    );

    // Extreme negative coordinates
    engine.mouse_x = -9999;
    engine.mouse_y = -9999;
    assert_eq!(
        engine.poll_input(),
        InputAction::MouseMove { x: -9999, y: -9999 }
    );
}

#[test]
fn test_adv_focus_rapid_focus_thrashing_10k() {
    let mut ui = BrowserUiState::new(800, 600, b"http://10.0.2.2:18080/origin.html");

    for i in 0..10_000 {
        match i % 4 {
            0 => {
                ui.handle_action(InputAction::FocusUrlBar);
                assert_eq!(ui.current_focus, FocusRegion::UrlBar);
                assert!(ui.url_selected);
            }
            1 => {
                ui.handle_action(InputAction::Tab);
                assert_eq!(ui.current_focus, FocusRegion::WebContent);
            }
            2 => {
                ui.handle_action(InputAction::MouseClick { x: 400, y: 300 });
                assert_eq!(ui.current_focus, FocusRegion::WebContent);
            }
            _ => {
                ui.handle_action(InputAction::MouseClick { x: 200, y: 10 });
                assert_eq!(ui.current_focus, FocusRegion::UrlBar);
                assert!(ui.url_selected);
            }
        }
    }
}

#[test]
fn test_adv_focus_arrow_keys_scroll_regardless_of_focus() {
    let mut ui = BrowserUiState::new(800, 600, b"about:desktop");
    assert_eq!(ui.current_focus, FocusRegion::UrlBar);

    // Scroll action while UrlBar is focused
    let handled = ui.handle_action(InputAction::Scroll { dx: 0, dy: 40 });
    assert!(handled);
    assert_eq!(
        ui.injected_servo_events.last(),
        Some(&(EVENT_SCROLL, 0, 40, 0))
    );
    assert_eq!(
        ui.current_focus,
        FocusRegion::UrlBar,
        "Scroll must not change focus region"
    );
}

#[test]
fn test_adv_focus_toolbar_gap_hit_testing() {
    let mut ui = BrowserUiState::new(800, 600, b"about:desktop");
    ui.current_focus = FocusRegion::WebContent;

    // Click at x = 2 (< 4) in toolbar -> gap / margin before Back button
    let handled_gap_left = ui.handle_action(InputAction::MouseClick { x: 2, y: 10 });
    assert!(handled_gap_left);
    assert_eq!(
        ui.current_focus,
        FocusRegion::WebContent,
        "Click in toolbar gap must not steal focus"
    );

    // Click at x = 109 (between Home button 82..108 and UrlBar >= 110)
    let handled_gap_mid = ui.handle_action(InputAction::MouseClick { x: 109, y: 10 });
    assert!(handled_gap_mid);
    assert_eq!(
        ui.current_focus,
        FocusRegion::WebContent,
        "Click in toolbar gap 109 must not steal focus"
    );

    // Click at x = 110 -> URL Bar!
    ui.handle_action(InputAction::MouseClick { x: 110, y: 10 });
    assert_eq!(ui.current_focus, FocusRegion::UrlBar);
    assert!(ui.url_selected);
}

#[test]
fn test_adv_decode_all_256_scancodes_exhaustion_sweep() {
    let mut engine = InputEngineModel::new();

    // Test all 256 make and break byte values in both non-extended and extended modes
    for byte in 0u8..=255 {
        // 1. Non-extended
        engine.isr_keyboard_push(byte);
        engine.poll_input();

        // 2. Extended
        engine.isr_keyboard_push(0xE0);
        engine.poll_input();
        engine.isr_keyboard_push(byte);
        engine.poll_input();
    }
}

#[test]
fn test_adv_freelist_coalescing_10k_cycles_zero_memory_leak() {
    const ARENA_BYTES: usize = 65_536;
    const ALIGN: usize = 16;
    const CYCLES: usize = 10_000;

    struct CoalescingFreelist {
        free: Vec<(usize, usize)>,
        capacity: usize,
    }

    impl CoalescingFreelist {
        fn new(capacity: usize) -> Self {
            Self {
                free: vec![(0, capacity)],
                capacity,
            }
        }

        fn alloc(&mut self, raw_size: usize) -> Option<usize> {
            let size = raw_size.max(ALIGN).next_multiple_of(ALIGN);
            let idx = self.free.iter().position(|&(_, len)| len >= size)?;
            let (off, len) = self.free[idx];
            if len == size {
                self.free.remove(idx);
            } else {
                self.free[idx] = (off + size, len - size);
            }
            Some(off)
        }

        fn dealloc(&mut self, offset: usize, raw_size: usize) {
            let size = raw_size.max(ALIGN).next_multiple_of(ALIGN);
            assert!(offset + size <= self.capacity, "dealloc out of bounds");
            let pos = self.free.partition_point(|&(off, _)| off < offset);
            if pos > 0 {
                let (prev_off, prev_len) = self.free[pos - 1];
                assert!(prev_off + prev_len <= offset, "double-free overlap");
            }
            if pos < self.free.len() {
                assert!(offset + size <= self.free[pos].0, "forward overlap");
            }
            self.free.insert(pos, (offset, size));
            self.coalesce();
        }

        fn coalesce(&mut self) {
            let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.free.len());
            for &(off, len) in &self.free {
                if let Some(last) = merged.last_mut() {
                    if last.0 + last.1 == off {
                        last.1 += len;
                        continue;
                    }
                }
                merged.push((off, len));
            }
            self.free = merged;
        }

        fn total_free_bytes(&self) -> usize {
            self.free.iter().map(|&(_, len)| len).sum()
        }
    }

    let mut alloc = CoalescingFreelist::new(ARENA_BYTES);
    let mut live: Vec<(usize, usize)> = Vec::with_capacity(32);
    let mut rng_state: u64 = 0x517C_C1B7_2722_0A95;

    for cycle in 0..CYCLES {
        rng_state = rng_state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let req_size = (((rng_state >> 32) as usize) % 1024) + 16;

        if live.len() < 24 && (live.is_empty() || (rng_state & 1) == 0) {
            let off = alloc
                .alloc(req_size)
                .unwrap_or_else(|| panic!("arena allocation failed on cycle {cycle}"));
            live.push((off, req_size));
        } else {
            let victim = ((rng_state >> 16) as usize) % live.len();
            let (off, sz) = live.swap_remove(victim);
            alloc.dealloc(off, sz);
        }

        let live_bytes: usize = live
            .iter()
            .map(|&(_, sz)| sz.max(ALIGN).next_multiple_of(ALIGN))
            .sum();
        assert_eq!(
            alloc.total_free_bytes() + live_bytes,
            ARENA_BYTES,
            "byte conservation violated at cycle {cycle}"
        );
    }

    // Drain remaining allocations in reverse/interleaved order and assert 100% coalescing.
    while let Some((off, sz)) = live.pop() {
        alloc.dealloc(off, sz);
    }
    assert_eq!(alloc.total_free_bytes(), ARENA_BYTES);
    assert_eq!(
        alloc.free,
        vec![(0, ARENA_BYTES)],
        "all adjacent free blocks must coalesce back into a single contiguous span"
    );
}
