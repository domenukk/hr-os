use super::*;

#[test]
fn test_adv_history_stack_exact_capacity_32_entries() {
    let mut hist = NavigationHistory::new();

    // Push exactly 32 distinct URLs
    for i in 0..32 {
        let url = format!("https://site.org/page_{}", i);
        hist.push(url.as_bytes());
        assert_eq!(hist.count, i + 1);
        assert_eq!(hist.current_index, i);
    }

    assert_eq!(hist.count, 32);
    assert_eq!(hist.current_index, 31);
    assert!(hist.can_go_back());
    assert!(!hist.can_go_forward());

    // Walk all 31 steps back
    for step in 1..=31 {
        let expected_i = 31 - step;
        let expected_url = format!("https://site.org/page_{}", expected_i);
        let back_url = hist.go_back().unwrap();
        assert_eq!(
            back_url,
            expected_url.as_bytes(),
            "Step {} back mismatch",
            step
        );
        assert_eq!(hist.current_index, expected_i);
    }

    // Now at index 0
    assert_eq!(hist.current_index, 0);
    assert!(!hist.can_go_back());
    assert!(hist.can_go_forward());
    assert!(hist.go_back().is_none());

    // Walk all 31 steps forward
    for step in 1..=31 {
        let expected_url = format!("https://site.org/page_{}", step);
        let fwd_url = hist.go_forward().unwrap();
        assert_eq!(
            fwd_url,
            expected_url.as_bytes(),
            "Step {} forward mismatch",
            step
        );
        assert_eq!(hist.current_index, step);
    }

    assert_eq!(hist.current_index, 31);
    assert!(!hist.can_go_forward());
}

#[test]
fn test_adv_history_stack_overflow_and_ring_eviction_stress() {
    let mut hist = NavigationHistory::new();

    // Push 1,000 URLs
    for i in 0..1_000 {
        let url = format!("https://stream.net/item_{}", i);
        hist.push(url.as_bytes());
        assert_eq!(hist.count, (i + 1).min(32));
        assert_eq!(hist.current_index, (i).min(31));
    }

    assert_eq!(hist.count, 32);
    assert_eq!(hist.current_index, 31);

    // Oldest entry should be item_968 (1000 - 32 = 968)
    // Latest entry should be item_999
    assert_eq!(
        hist.current_url(),
        Some(b"https://stream.net/item_999".as_slice())
    );

    // Walk back 31 steps and verify sequence from 998 down to 968
    for step in 1..=31 {
        let expected_idx = 999 - step;
        let expected_url = format!("https://stream.net/item_{}", expected_idx);
        let prev = hist.go_back().unwrap();
        assert_eq!(prev, expected_url.as_bytes());
    }

    assert_eq!(hist.current_index, 0);
    assert_eq!(
        hist.current_url(),
        Some(b"https://stream.net/item_968".as_slice())
    );
    assert!(!hist.can_go_back());
}

#[test]
fn test_adv_history_stack_intermediate_branching_and_truncation() {
    let mut hist = NavigationHistory::new();

    // Push [0, 1, 2, 3, 4]
    for i in 0..5 {
        let u = format!("https://tree.io/node_{}", i);
        hist.push(u.as_bytes());
    }
    assert_eq!(hist.count, 5);
    assert_eq!(hist.current_index, 4);

    // Go back 2 steps to node_2 (index 2)
    hist.go_back(); // node_3
    hist.go_back(); // node_2
    assert_eq!(hist.current_index, 2);
    assert_eq!(
        hist.current_url(),
        Some(b"https://tree.io/node_2".as_slice())
    );

    // Now branch: push new URL
    hist.push(b"https://tree.io/branch_new");
    assert_eq!(hist.count, 4, "Count should be truncated: 2 + 1 + 1 = 4");
    assert_eq!(hist.current_index, 3);
    assert_eq!(
        hist.current_url(),
        Some(b"https://tree.io/branch_new".as_slice())
    );
    assert!(!hist.can_go_forward(), "Forward history must be purged");

    // Walk back: should see node_2, node_1, node_0
    assert_eq!(hist.go_back(), Some(b"https://tree.io/node_2".as_slice()));
    assert_eq!(hist.go_back(), Some(b"https://tree.io/node_1".as_slice()));
    assert_eq!(hist.go_back(), Some(b"https://tree.io/node_0".as_slice()));
    assert!(!hist.can_go_back());
}

#[test]
fn test_adv_history_stack_data_url_and_empty_url_filtering() {
    let mut hist = NavigationHistory::new();

    hist.push(b"https://legit.com");
    assert_eq!(hist.count, 1);

    // Empty URL
    hist.push(b"");
    assert_eq!(hist.count, 1, "Empty URL must be ignored");

    // Data URLs
    hist.push(b"data:text/html;base64,PGgxPkhlbGxvPC9oMT4=");
    assert_eq!(hist.count, 1, "data: base64 URL must be ignored");

    hist.push(b"data:,raw_text");
    assert_eq!(hist.count, 1, "data: raw URL must be ignored");

    // System about: URLs SHOULD be accepted in history
    hist.push(b"about:desktop");
    assert_eq!(hist.count, 2);
    assert_eq!(hist.current_url(), Some(b"about:desktop".as_slice()));

    hist.push(b"about:explorer");
    assert_eq!(hist.count, 3);
    assert_eq!(hist.current_url(), Some(b"about:explorer".as_slice()));
}

#[test]
fn test_adv_history_url_length_1024_byte_overflow_safety() {
    let mut hist = NavigationHistory::new();

    // 1. Exactly 1023 bytes (max allowed without truncation)
    let url_1023 = "https://example.com/".to_string() + &"a".repeat(1003);
    assert_eq!(url_1023.len(), 1023);
    hist.push(url_1023.as_bytes());
    assert_eq!(hist.entries[0].len, 1023);
    assert_eq!(hist.entries[0].url[1023], 0, "Must be null terminated");

    // 2. Exactly 1024 bytes (should be truncated to 1023)
    let url_1024 = "https://example.com/".to_string() + &"b".repeat(1004);
    assert_eq!(url_1024.len(), 1024);
    hist.push(url_1024.as_bytes());
    assert_eq!(hist.entries[1].len, 1023, "Truncated to MAX_URL_LEN - 1");
    assert_eq!(hist.entries[1].url[1023], 0);

    // 3. Extreme 64KB URL
    let huge_url = "https://example.com/".to_string() + &"c".repeat(65000);
    hist.push(huge_url.as_bytes());
    assert_eq!(hist.entries[2].len, 1023);
    assert_eq!(hist.entries[2].url[1023], 0);
}

#[test]
fn test_adv_history_stack_randomized_fuzz_invariants() {
    let mut hist = NavigationHistory::new();
    let mut rng_state: u64 = 0x123456789ABCDEF0;
    let mut next_rand = || {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    for step in 0..10_000 {
        let op = next_rand() % 4;
        match op {
            0 => {
                // Push random URL
                let id = next_rand() % 200;
                let url = format!("https://domain.com/path_{}", id);
                hist.push(url.as_bytes());
            }
            1 => {
                // Go back
                hist.go_back();
            }
            2 => {
                // Go forward
                hist.go_forward();
            }
            _ => {
                // Query current
                hist.current_url();
            }
        }

        // Check strict invariants after every single operation:
        assert!(
            hist.count <= MAX_HISTORY_ENTRIES,
            "Count must never exceed 32 at step {}",
            step
        );
        if hist.count == 0 {
            assert_eq!(hist.current_index, 0);
            assert!(!hist.can_go_back());
            assert!(!hist.can_go_forward());
        } else {
            assert!(
                hist.current_index < hist.count,
                "current_index ({}) must be < count ({}) at step {}",
                hist.current_index,
                hist.count,
                step
            );
            assert_eq!(
                hist.can_go_back(),
                hist.current_index > 0,
                "can_go_back invariant failed at step {}",
                step
            );
            assert_eq!(
                hist.can_go_forward(),
                hist.current_index + 1 < hist.count,
                "can_go_forward invariant failed at step {}",
                step
            );

            // Check null termination and length bounds
            let entry = &hist.entries[hist.current_index];
            assert!(entry.len < MAX_URL_LEN);
            assert_eq!(entry.url[entry.len], 0);
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// 5. Input Event Dispatching & Modifiers Decoding Tests
// ═══════════════════════════════════════════════════════════════

fn decode_modifiers_mask(mask: i32) -> (bool, bool, bool, bool) {
    let shift = mask & 0x01 != 0;
    let ctrl = mask & 0x02 != 0;
    let alt = mask & 0x04 != 0;
    let meta = mask & 0x08 != 0;
    (shift, ctrl, alt, meta)
}

fn clamp_coord(val: i32, min_val: i32, max_val: i32) -> i32 {
    if val < min_val {
        min_val
    } else if val > max_val {
        max_val
    } else {
        val
    }
}

#[test]
fn test_adv_input_event_injection_and_modifier_combinations() {
    // 1. Modifier bitmask combinations (0..16)
    for mask in 0..16 {
        let (shift, ctrl, alt, meta) = decode_modifiers_mask(mask);
        assert_eq!(shift, mask & 1 != 0);
        assert_eq!(ctrl, mask & 2 != 0);
        assert_eq!(alt, mask & 4 != 0);
        assert_eq!(meta, mask & 8 != 0);
    }

    // Negative / overflow mask
    let (shift, ctrl, alt, meta) = decode_modifiers_mask(-1);
    assert!(shift && ctrl && alt && meta);

    // 2. Coordinate clamping in WebContent viewport (e.g. 800x574)
    let w = 800i32;
    let h = 574i32;
    assert_eq!(clamp_coord(-100, 0, w - 1), 0);
    assert_eq!(clamp_coord(5000, 0, w - 1), 799);
    assert_eq!(clamp_coord(400, 0, w - 1), 400);

    assert_eq!(clamp_coord(-50, 0, h - 1), 0);
    assert_eq!(clamp_coord(1000, 0, h - 1), 573);
    assert_eq!(clamp_coord(300, 0, h - 1), 300);
}

// ═══════════════════════════════════════════════════════════════
// 6. Direct SWGL Blit Pixel Differential with PRNG Noise
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_adv_blitter_pixel_differential_fuzzing_prng() {
    let mut rng_state: u64 = 0xCAFEBABE12345678;
    let mut next_rand = || {
        rng_state ^= rng_state << 13;
        rng_state ^= rng_state >> 7;
        rng_state ^= rng_state << 17;
        rng_state
    };

    for iter in 0..30 {
        let sw = ((next_rand() % 200) + 1) as usize;
        let sh = ((next_rand() % 150) + 1) as usize;
        let dw = ((next_rand() % 200) + 1) as usize;
        let dh = ((next_rand() % 150) + 1) as usize;

        let src_stride = sw * 4 + ((next_rand() % 16) as usize) * 4;
        let dst_pitch = dw * 4 + ((next_rand() % 16) as usize) * 4;

        let mut src = vec![0u8; sh * src_stride];
        let mut dst = vec![0u8; dh * dst_pitch];

        // Fill src with random bytes
        for b in src.iter_mut() {
            *b = (next_rand() & 0xFF) as u8;
        }

        let ok = unsafe {
            simulated_blit_to_framebuffer(
                BlitBuffer {
                    ptr: src.as_ptr(),
                    width: sw as i32,
                    height: sh as i32,
                    stride: src_stride as i32,
                },
                FramebufferTarget {
                    ptr: dst.as_mut_ptr(),
                    width: dw as u32,
                    height: dh as u32,
                    pitch: dst_pitch as u32,
                },
            )
        };
        assert!(
            ok,
            "Iter {} failed for {}x{} -> {}x{}",
            iter, sw, sh, dw, dh
        );

        let copy_w = dw.min(sw);
        let copy_h = dh.min(sh);

        // Verify every pixel in copy region matches OpenGL Y-inversion
        for y in 0..copy_h {
            let src_y = sh - 1 - y;
            for x in 0..copy_w {
                let src_off = src_y * src_stride + x * 4;
                let dst_off = y * dst_pitch + x * 4;
                assert_eq!(
                    &dst[dst_off..dst_off + 4],
                    &src[src_off..src_off + 4],
                    "Pixel mismatch at iter {}, x={}, y={}",
                    iter,
                    x,
                    y
                );
            }
        }
    }
}
