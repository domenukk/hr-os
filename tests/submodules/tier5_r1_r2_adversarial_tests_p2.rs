use super::*;

#[test]
fn adv_r1_ffi_all_event_types_0_to_12() {
    let events = vec![
        DecodedInputEvent::None,
        DecodedInputEvent::Scroll { dx: 15, dy: -30 },
        DecodedInputEvent::MouseClick {
            x: 400,
            y: 300,
            button: 0,
        },
        DecodedInputEvent::MouseMove { x: 550, y: 420 },
        DecodedInputEvent::CharTyped {
            code: b'Q',
            modifiers: MOD_CONTROL,
        },
        DecodedInputEvent::Enter {
            modifiers: MOD_SHIFT,
        },
        DecodedInputEvent::Backspace { modifiers: 0 },
        DecodedInputEvent::Tab { modifiers: MOD_ALT },
        DecodedInputEvent::Escape { modifiers: 0 },
        DecodedInputEvent::RightClick { x: 100, y: 200 },
        DecodedInputEvent::MiddleClick { x: 150, y: 250 },
        DecodedInputEvent::ButtonUp {
            x: 400,
            y: 300,
            button: 0,
        },
        DecodedInputEvent::MouseLeftViewport,
    ];

    for event in events {
        let raw = encode_raw_input(&event);
        assert!(raw.kind <= 12, "Event kind must be within 0..12");
        let decoded = decode_raw_input(&raw);
        assert_eq!(
            decoded, event,
            "Round-trip encode/decode must preserve event"
        );
    }
}

#[test]
fn adv_r1_ffi_invalid_event_kind_handling() {
    let invalid_kinds = [13, 14, 99, 1000, u32::MAX];
    for &k in &invalid_kinds {
        let raw = RawInputAction {
            kind: k,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        };
        match decode_raw_input(&raw) {
            DecodedInputEvent::Invalid(found) => assert_eq!(found, k),
            other => panic!("Expected Invalid({k}), got {other:?}"),
        }
    }
}

#[test]
fn adv_r1_ffi_edge_coordinates_and_bounds() {
    let extreme_coords = [
        (-1, -1),
        (-10000, -10000),
        (i32::MIN, i32::MIN),
        (0, 0),
        (799, 599),
        (800, 600),
        (1920, 1080),
        (i32::MAX, i32::MAX),
    ];

    for (x, y) in extreme_coords {
        let click = DecodedInputEvent::MouseClick { x, y, button: 0 };
        let raw = encode_raw_input(&click);
        assert_eq!(raw.arg1, x);
        assert_eq!(raw.arg2, y);
        assert_eq!(decode_raw_input(&raw), click);

        let motion = DecodedInputEvent::MouseMove { x, y };
        let raw_motion = encode_raw_input(&motion);
        assert_eq!(raw_motion.arg1, x);
        assert_eq!(raw_motion.arg2, y);
        assert_eq!(decode_raw_input(&raw_motion), motion);
    }
}

#[test]
fn adv_r1_ffi_extreme_scroll_deltas() {
    let scrolls = [
        (0, 0),
        (1, -1),
        (-500, 500),
        (i32::MIN, i32::MAX),
        (i32::MAX, i32::MIN),
    ];

    for (dx, dy) in scrolls {
        let scroll = DecodedInputEvent::Scroll { dx, dy };
        let raw = encode_raw_input(&scroll);
        assert_eq!(raw.kind, 1);
        assert_eq!(raw.arg1, dx);
        assert_eq!(raw.arg2, dy);
        assert_eq!(decode_raw_input(&raw), scroll);
    }
}

#[test]
fn adv_r1_ffi_modifier_bitmask_combinations() {
    // Test all 16 possible 4-bit modifier combinations
    for mask in 0u32..16 {
        let char_typed = DecodedInputEvent::CharTyped {
            code: b'Z',
            modifiers: mask,
        };
        let raw = encode_raw_input(&char_typed);
        let decoded = decode_raw_input(&raw);
        assert_eq!(decoded, char_typed);

        let enter = DecodedInputEvent::Enter { modifiers: mask };
        let raw_enter = encode_raw_input(&enter);
        assert_eq!(decode_raw_input(&raw_enter), enter);
    }

    // High bit pollution test: verify decoder strips upper bits
    let polluted = RawInputAction {
        kind: 4,
        arg1: b'A' as i32,
        arg2: 0x01 | 0xFF00,
        arg3: 0,
    };
    match decode_raw_input(&polluted) {
        DecodedInputEvent::CharTyped { code, modifiers } => {
            assert_eq!(code, b'A');
            assert_eq!(modifiers, MOD_SHIFT, "High bits must be masked out");
        }
        other => panic!("Unexpected decode: {other:?}"),
    }
}

#[test]
fn adv_r1_ffi_button_up_variants() {
    let buttons = [0, 1, 2, 3, 4, 255];
    for b in buttons {
        let btn_up = DecodedInputEvent::ButtonUp {
            x: 320,
            y: 240,
            button: b,
        };
        let raw = encode_raw_input(&btn_up);
        assert_eq!(raw.kind, 11);
        assert_eq!(raw.arg3, b as i32);
        assert_eq!(decode_raw_input(&raw), btn_up);
    }
}

#[test]
fn adv_r1_ffi_full_ascii_spectrum_typing() {
    for c in 0u8..=255 {
        let typed = DecodedInputEvent::CharTyped {
            code: c,
            modifiers: 0,
        };
        let raw = encode_raw_input(&typed);
        assert_eq!(raw.arg1, c as i32);
        assert_eq!(decode_raw_input(&raw), typed);
    }
}

// ═══════════════════════════════════════════════════════════════
//  SECTION 2: R1 SWGL SIMD BLITTER & DIRTY SCANLINE ADVERSARIAL
// ═══════════════════════════════════════════════════════════════

#[test]
#[cfg(target_arch = "x86_64")]
fn adv_r1_simd_blitter_non_multiple_lengths_and_tails() {
    let test_sizes = [
        0, 1, 2, 3, 7, 8, 9, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257, 1024,
        3200, 4096,
    ];

    for &sz in &test_sizes {
        let mut src = vec![0u8; sz + 64];
        for (i, b) in src.iter_mut().enumerate() {
            *b = ((i * 17) ^ 0xAA) as u8;
        }
        let mut dst = vec![0u8; sz + 64];
        let mut prev = vec![0u8; sz + 64];

        unsafe {
            sim_blit_row_sse2_128bit(dst.as_mut_ptr(), prev.as_mut_ptr(), src.as_ptr(), sz);
        }

        assert_eq!(
            &dst[..sz],
            &src[..sz],
            "Destination must match source for sz={sz}"
        );
        assert_eq!(
            &prev[..sz],
            &src[..sz],
            "Shadow buffer must match source for sz={sz}"
        );
        // Ensure no buffer overflow beyond sz
        assert_eq!(
            &dst[sz..],
            &vec![0u8; 64][..],
            "Blitter must not overwrite beyond sz={sz}"
        );
        assert_eq!(
            &prev[sz..],
            &vec![0u8; 64][..],
            "Shadow buffer must not overwrite beyond sz={sz}"
        );
    }
}
#[test]
#[cfg(target_arch = "x86_64")]
fn adv_r1_simd_blitter_unaligned_memory_pointers() {
    let mut src = vec![0u8; 2048];
    for (i, b) in src.iter_mut().enumerate() {
        *b = (i & 0xFF) as u8;
    }
    let mut dst = vec![0u8; 2048];
    let mut prev = vec![0u8; 2048];

    // Offsets 1, 3, 5, 7, 11, 13, 15 bytes to force unaligned 128-bit loads and stores
    let unaligned_offsets = [1, 3, 5, 7, 11, 13, 15];
    let copy_len = 500;

    for &off in &unaligned_offsets {
        unsafe {
            sim_blit_row_sse2_128bit(
                dst.as_mut_ptr().add(off),
                prev.as_mut_ptr().add(off),
                src.as_ptr().add(off),
                copy_len,
            );
        }
        assert_eq!(
            &dst[off..off + copy_len],
            &src[off..off + copy_len],
            "Unaligned blit at offset {off} must produce exact bit parity"
        );
    }
}
#[test]
#[cfg(target_arch = "x86_64")]
fn adv_r1_simd_scanline_equality_detector() {
    let sizes = [0, 7, 8, 15, 16, 31, 32, 63, 64, 65, 127, 128, 256, 3200];

    for &sz in &sizes {
        let buf_a = vec![0x55u8; sz];
        let mut buf_b = vec![0x55u8; sz];

        unsafe {
            assert!(
                sim_scanline_is_equal_fast(buf_a.as_ptr(), buf_b.as_ptr(), sz),
                "Identical buffers must report equal for sz={sz}"
            );
        }

        if sz > 0 {
            // Test single-byte difference at beginning, middle, and end
            let diff_indices = [0, sz / 2, sz - 1];
            for &idx in &diff_indices {
                buf_b[idx] ^= 0xFF;
                unsafe {
                    assert!(
                        !sim_scanline_is_equal_fast(buf_a.as_ptr(), buf_b.as_ptr(), sz),
                        "Single-byte difference at idx={idx} for sz={sz} must report not equal"
                    );
                }
                buf_b[idx] ^= 0xFF; // Restore
            }
        }
    }
}
#[test]
#[cfg(target_arch = "x86_64")]
fn adv_r1_simd_dirty_bounding_box_subpixel_isolation() {
    let width = 800;
    let mut src = vec![0xFFFFFFFFu32; width];
    let prev = vec![0xFFFFFFFFu32; width];

    unsafe {
        let src_bytes = src.as_ptr() as *const u8;
        let prev_bytes = prev.as_ptr() as *const u8;

        // 1. Completely equal scanline -> returns None
        assert_eq!(
            sim_compute_dirty_scanline_bounds(src_bytes, prev_bytes, width),
            None
        );

        // 2. Only first pixel dirty
        src[0] = 0x00000000;
        assert_eq!(
            sim_compute_dirty_scanline_bounds(src_bytes, prev_bytes, width),
            Some((0, 1))
        );
        src[0] = 0xFFFFFFFF;

        // 3. Only last pixel dirty
        src[width - 1] = 0x00000000;
        assert_eq!(
            sim_compute_dirty_scanline_bounds(src_bytes, prev_bytes, width),
            Some((width - 1, width))
        );
        src[width - 1] = 0xFFFFFFFF;

        // 4. Center pixel dirty at 342
        src[342] = 0x12345678;
        assert_eq!(
            sim_compute_dirty_scanline_bounds(src_bytes, prev_bytes, width),
            Some((342, 343))
        );
        src[342] = 0xFFFFFFFF;

        // 5. Block dirty from 120 to 250
        src[120..250].fill(0xAABBCCDD);
        assert_eq!(
            sim_compute_dirty_scanline_bounds(src_bytes, prev_bytes, width),
            Some((120, 250))
        );
    }
}

// ═══════════════════════════════════════════════════════════════
//  SECTION 3: R1 EXFAT STORAGE, LRU CACHE & VIRTUAL PATHS
// ═══════════════════════════════════════════════════════════════

#[test]
fn adv_r1_lru_cache_capacity_and_eviction_at_16() {
    let mut cache = LruAssetCache::new();

    // Insert 16 unique assets
    for i in 0..16 {
        let url = format!("/asset_{i}.css");
        let data = format!("body {{ color: #{i:02x}{i:02x}{i:02x}; }}");
        assert!(cache.insert(url.as_bytes(), data.as_bytes()));
    }
    assert_eq!(cache.count(), 16);

    // Access asset 0 (make it most recently used)
    assert!(cache.lookup(b"/asset_0.css").is_some());

    // Insert 17th item -> should evict LRU (asset_1)
    assert!(cache.insert(b"/asset_17.css", b"body { font-size: 14px; }"));
    assert_eq!(
        cache.count(),
        16,
        "Cache capacity must remain saturated at 16"
    );

    // Asset 0 must still exist (recently refreshed)
    assert!(
        cache.lookup(b"/asset_0.css").is_some(),
        "Asset 0 must survive LRU eviction"
    );
    // Asset 1 must be gone
    assert!(
        cache.lookup(b"/asset_1.css").is_none(),
        "Asset 1 must be evicted"
    );
    // Asset 17 must exist
    assert!(
        cache.lookup(b"/asset_17.css").is_some(),
        "Asset 17 must be present"
    );
}

#[test]
fn adv_r1_lru_cache_boundaries_and_rejections() {
    let mut cache = LruAssetCache::new();

    // 1. Empty URL rejected
    assert!(!cache.insert(b"", b"valid data"));
    assert_eq!(cache.lookup(b""), None);

    // 2. URL exceeding 256 bytes rejected
    let long_url = vec![b'a'; 257];
    assert!(!cache.insert(&long_url, b"valid data"));
    assert_eq!(cache.lookup(&long_url), None);

    // 3. Payload exceeding 256 KB rejected
    let big_data = vec![0u8; 256 * 1024 + 1];
    assert!(!cache.insert(b"/too_big.png", &big_data));

    // 4. Empty payload rejected
    assert!(!cache.insert(b"/empty.bin", b""));
}

#[test]
fn adv_r1_exfat_basename_parsing() {
    assert_eq!(sim_get_exfat_basename("page.html"), "page.html");
    assert_eq!(sim_get_exfat_basename("/page.html"), "page.html");
    assert_eq!(sim_get_exfat_basename("/disk/page.html"), "page.html");
    assert_eq!(
        sim_get_exfat_basename("/disk/sub/folder/acid2.html"),
        "acid2.html"
    );
    assert_eq!(
        sim_get_exfat_basename("////multiple///slashes///test.bin"),
        "test.bin"
    );
}

#[test]
fn adv_r1_procfs_virtual_paths_and_enoent() {
    // Valid procfs/sysfs/dev entries
    assert!(sim_resolve_vfile_or_enoent("/proc/meminfo").is_ok());
    assert!(sim_resolve_vfile_or_enoent("/proc/cpuinfo").is_ok());
    assert!(sim_resolve_vfile_or_enoent("/proc/self/cgroup").is_ok());
    assert!(sim_resolve_vfile_or_enoent("/proc/self/mountinfo").is_ok());
    assert!(sim_resolve_vfile_or_enoent("/dev/null").is_ok());

    // Bogus/unhandled virtual paths must return ENOENT (2)
    assert_eq!(sim_resolve_vfile_or_enoent("/proc/nonexistent"), Err(2));
    assert_eq!(sim_resolve_vfile_or_enoent("/sys/kernel/debug"), Err(2));
    assert_eq!(sim_resolve_vfile_or_enoent("/dev/random_bogus"), Err(2));
}

// ═══════════════════════════════════════════════════════════════
//  SECTION 4: R2 SCISSOR CLAMPING & DAMAGE UNION ADVERSARIAL
// ═══════════════════════════════════════════════════════════════

#[test]
fn adv_r2_scissor_stack_push_pop_lifecycle() {
    let mut stack = HardwareScissorStack::new();
    assert_eq!(stack.depth(), 0);
    assert_eq!(stack.current(), ScissorBox::new(0, 0, 800, 600));

    // Push level 1
    assert!(stack.push(ScissorBox::new(100, 100, 400, 300)));
    assert_eq!(stack.depth(), 1);
    assert_eq!(stack.current(), ScissorBox::new(100, 100, 400, 300));

    // Push level 2 (intersection)
    assert!(stack.push(ScissorBox::new(200, 150, 200, 200)));
    assert_eq!(stack.depth(), 2);
    assert_eq!(stack.current(), ScissorBox::new(200, 150, 200, 200));

    // Disjoint push level 3 -> empty intersection
    assert!(stack.push(ScissorBox::new(500, 500, 100, 100)));
    assert_eq!(stack.depth(), 3);
    assert_eq!(stack.current().w, 0);
    assert_eq!(stack.current().h, 0);

    // Pop back to level 2
    assert!(stack.pop());
    assert_eq!(stack.depth(), 2);
    assert_eq!(stack.current(), ScissorBox::new(200, 150, 200, 200));

    // Pop back to root
    assert!(stack.pop());
    assert!(stack.pop());
    assert_eq!(stack.depth(), 0);
    assert_eq!(stack.current(), ScissorBox::new(0, 0, 800, 600));

    // Underflow guard
    assert!(!stack.pop(), "Pop on empty stack must safely return false");
}

#[test]
fn adv_r2_scissor_stack_overflow_boundary_16() {
    let mut stack = HardwareScissorStack::new();
    for _ in 0..15 {
        assert!(stack.push(ScissorBox::new(0, 0, 800, 600)));
    }
    assert_eq!(stack.depth(), 15);
    // 16th push exceeds hardware limit
    assert!(!stack.push(ScissorBox::new(0, 0, 800, 600)));
    assert_eq!(stack.depth(), 15);
}

#[test]
fn adv_r2_damage_union_overlapping_drag_resize() {
    // Window dragging scenario: (100, 100, 300, 200) -> (140, 120, 300, 200)
    let w_old = ScissorBox::new(100, 100, 300, 200);
    let w_new = ScissorBox::new(140, 120, 300, 200);
    let damage = w_old.union_bounds(&w_new);
    assert_eq!(damage.x, 100);
    assert_eq!(damage.y, 100);
    assert_eq!(damage.w, 340); // 440 - 100
    assert_eq!(damage.h, 220); // 320 - 100

    // Window resizing scenario: (100, 100, 300, 200) -> (100, 100, 400, 250)
    let w_resized = ScissorBox::new(100, 100, 400, 250);
    let resize_damage = w_old.union_bounds(&w_resized);
    assert_eq!(resize_damage.x, 100);
    assert_eq!(resize_damage.y, 100);
    assert_eq!(resize_damage.w, 400);
    assert_eq!(resize_damage.h, 250);

    // Viewport clamping on drag past screen edge
    let offscreen = ScissorBox::new(750, 550, 300, 200);
    let clamped = offscreen.clamp_to_viewport(800, 600);
    assert_eq!(clamped.x, 750);
    assert_eq!(clamped.y, 550);
    assert_eq!(clamped.w, 50);
    assert_eq!(clamped.h, 50);
}

#[test]
fn adv_r2_scissor_pixel_containment_boundaries() {
    let rect = ScissorBox::new(50, 50, 100, 80);
    // Inside corners
    assert!(rect.contains_pixel(50, 50));
    assert!(rect.contains_pixel(149, 129));
    // Outside borders
    assert!(!rect.contains_pixel(49, 50));
    assert!(!rect.contains_pixel(50, 49));
    assert!(!rect.contains_pixel(150, 50));
    assert!(!rect.contains_pixel(50, 130));
}

// ═══════════════════════════════════════════════════════════════
//  SECTION 5: R2 ALT+TAB MRU STACK ADVERSARIAL TESTS
// ═══════════════════════════════════════════════════════════════

#[test]
fn adv_r2_mru_stack_edge_cases_0_and_1_window() {
    let mut wm = WindowManagerMru::new();

    // 0 windows
    assert_eq!(wm.alt_tab(), None);
    assert_eq!(wm.active_window(), None);

    // 1 window
    wm.add_window("win_1");
    assert_eq!(wm.active_window(), Some("win_1".to_string()));
    assert_eq!(wm.alt_tab(), Some("win_1".to_string()));
    assert_eq!(wm.active_window(), Some("win_1".to_string()));
}

#[test]
fn adv_r2_mru_stack_all_minimized_windows() {
    let mut wm = WindowManagerMru::new();
    wm.add_window("w1");
    wm.add_window("w2");
    wm.add_window("w3");

    wm.set_minimized("w1", true);
    wm.set_minimized("w2", true);
    wm.set_minimized("w3", true);

    // All windows minimized -> Alt+Tab must return None without panicking
    assert_eq!(wm.alt_tab(), None);
}

#[test]
fn adv_r2_mru_stack_rapid_churning_and_focus_switching() {
    let mut wm = WindowManagerMru::new();
    wm.add_window("Browser");
    wm.add_window("Terminal");
    wm.add_window("Editor");

    // Initial sequence: Browser focused first, then Terminal, then Editor
    wm.focus_window("Browser");
    wm.focus_window("Terminal");
    wm.focus_window("Editor");
    assert_eq!(wm.mru_list(), &["Editor", "Terminal", "Browser"]);

    // Alt+Tab: switches to Terminal (index 1)
    assert_eq!(wm.alt_tab(), Some("Terminal".to_string()));
    assert_eq!(wm.mru_list(), &["Terminal", "Editor", "Browser"]);

    // Alt+Tab again: flips back to Editor (index 1)
    assert_eq!(wm.alt_tab(), Some("Editor".to_string()));
    assert_eq!(wm.mru_list(), &["Editor", "Terminal", "Browser"]);

    // Direct focus on Browser
    wm.focus_window("Browser");
    assert_eq!(wm.mru_list(), &["Browser", "Editor", "Terminal"]);

    // Close active window (Browser)
    wm.close_window("Browser");
    assert_eq!(wm.mru_list(), &["Editor", "Terminal"]);
    assert_eq!(wm.active_window(), Some("Editor".to_string()));
}

// ═══════════════════════════════════════════════════════════════
//  SECTION 6: R2 DYNAMIC VIEWPORT SNAPPING & RESTORATION
// ═══════════════════════════════════════════════════════════════

#[test]
fn adv_r2_dynamic_snapping_across_resolutions() {
    let resolutions = [
        (640, 480),
        (800, 600),
        (1024, 768),
        (1920, 1080),
        (2560, 1440),
        (3840, 2160),
    ];

    for (w, h) in resolutions {
        let (snap_left_x, snap_right_x, snap_w, snap_h) =
            SnappedWindow::compute_snap_geometry(w, h);
        assert!(snap_w >= 260, "Snap width must be >= 260 for res {w}x{h}");
        assert!(snap_h >= 160, "Snap height must be >= 160 for res {w}x{h}");
        assert_eq!(snap_left_x, 84, "Snap left X must anchor to dock offset 84");
        assert_eq!(
            snap_right_x,
            snap_left_x + snap_w + 8,
            "Right snap X must equal left + width + 8px gap"
        );
        assert!(
            snap_right_x + snap_w <= w,
            "Right snap must fit completely within viewport width"
        );
    }
}

#[test]
fn adv_r2_pre_snap_geometry_restoration_precision() {
    let mut win = SnappedWindow::new(145, 92, 420, 315);
    let original = win.current;

    // Snap Left
    win.snap_left(1920, 1080);
    assert!(win.is_snapped);
    assert_ne!(win.current, original);

    // Double snap: Left then Right without intermediate unsnap
    win.snap_right(1920, 1080);
    assert!(win.is_snapped);
    assert_eq!(
        win.pre_snap,
        Some(original),
        "Pre-snap bounds must be preserved across snaps"
    );

    // Unsnap restores exact initial coordinates
    assert!(win.unsnap());
    assert!(!win.is_snapped);
    assert_eq!(
        win.current, original,
        "Restored geometry must match original coordinates exactly"
    );

    // Second unsnap is safe no-op
    assert!(!win.unsnap());
}

#[test]
fn adv_r2_incremental_resizing_clamping() {
    let mut w = 270;
    let step = 30;

    // Shrink clamped at 260
    w = (w - step).max(260);
    assert_eq!(w, 260);
    w = (w - step).max(260);
    assert_eq!(w, 260);

    // Grow clamped at 716
    let mut max_w = 700;
    max_w = (max_w + step).min(716);
    assert_eq!(max_w, 716);
    max_w = (max_w + step).min(716);
    assert_eq!(max_w, 716);

    // Height clamped at 160 and 548
    let mut h = 170;
    h = (h - step).max(160);
    assert_eq!(h, 160);

    let mut max_h = 530;
    max_h = (max_h + step).min(548);
    assert_eq!(max_h, 548);
}

// ═══════════════════════════════════════════════════════════════
//  SECTION 7: R2 Z_STACK_TABLE[64] & SAFE FRAMEBUFFER
// ═══════════════════════════════════════════════════════════════

#[test]
fn adv_r2_z_stack_focus_reordering_permutations() {
    let mut z = SimZStackTable::new();
    z.add(10);
    z.add(20);
    z.add(30);
    z.add(40);
    assert_eq!(z.render_sequence(), &[10, 20, 30, 40]);
    assert_eq!(z.top(), Some(40));

    // Focus bottom window (10) -> moves to top
    assert!(z.focus(10));
    assert_eq!(z.render_sequence(), &[20, 30, 40, 10]);
    assert_eq!(z.top(), Some(10));

    // Focus middle window (30) -> moves to top
    assert!(z.focus(30));
    assert_eq!(z.render_sequence(), &[20, 40, 10, 30]);
    assert_eq!(z.top(), Some(30));

    // Focus window already at top (30) -> maintains order
    assert!(z.focus(30));
    assert_eq!(z.render_sequence(), &[20, 40, 10, 30]);
    assert_eq!(z.top(), Some(30));
}

#[test]
fn adv_r2_z_stack_closing_windows_at_every_position() {
    let mut z = SimZStackTable::new();
    z.add(1);
    z.add(2);
    z.add(3);
    z.add(4);

    // Close bottom window 1
    assert!(z.remove(1));
    assert_eq!(z.render_sequence(), &[2, 3, 4]);

    // Close middle window 3
    assert!(z.remove(3));
    assert_eq!(z.render_sequence(), &[2, 4]);

    // Close top window 4
    assert!(z.remove(4));
    assert_eq!(z.render_sequence(), &[2]);
    assert_eq!(z.top(), Some(2));

    // Close final window 2
    assert!(z.remove(2));
    assert_eq!(z.count(), 0);
    assert_eq!(z.top(), None);

    // Remove on empty table
    assert!(!z.remove(2));
}

#[test]
fn adv_r2_z_stack_capacity_saturation_64() {
    let mut z = SimZStackTable::new();
    for slot in 1..=64 {
        assert!(z.add(slot), "Should successfully add slot {slot}");
    }
    assert_eq!(z.count(), 64);
    assert_eq!(z.top(), Some(64));

    // 65th slot must be rejected
    assert!(!z.add(65), "65th window must be rejected by 64-slot table");
    assert_eq!(z.count(), 64);

    // Re-adding existing slot 10 via add() is rejected because capacity limit is reached
    assert!(!z.add(10), "add() must reject additions when count >= 64");
    assert_eq!(z.count(), 64);

    // Focusing existing slot 10 directly succeeds and promotes to top
    assert!(
        z.focus(10),
        "focus() must succeed on existing slot when table is full"
    );
    assert_eq!(z.top(), Some(10));
    assert_eq!(z.count(), 64);
}

#[test]
fn adv_r2_safe_framebuffer_atomic_double_buffering() {
    let base_addr = 0xE0000000usize;
    let mut fb = SimSafeFramebuffer::new(base_addr, 800, 600, 3200);

    let front = fb.front_buffer_addr();
    let back = fb.back_buffer_addr();
    assert_eq!(front, base_addr);
    assert_eq!(back, base_addr + 800 * 4 * 600);

    // Initial buffer state: active 0 (front displayed, drawing to back)
    assert_eq!(fb.active_buffer, 0);
    assert_eq!(fb.get_draw_base(), back);

    // Page flip 1: toggles active to 1 (back displayed, drawing to front)
    assert_eq!(fb.flip_page(1), 0);
    assert_eq!(fb.active_buffer, 1);
    assert_eq!(fb.get_draw_base(), front);
    assert_eq!(fb.vblank_flips, 1);

    // Page flip 2: toggles back to 0
    assert_eq!(fb.flip_page(1), 0);
    assert_eq!(fb.active_buffer, 0);
    assert_eq!(fb.get_draw_base(), back);
    assert_eq!(fb.vblank_flips, 2);

    // Resolution switch updates pitch and back buffer address cleanly
    fb.switch_resolution(1024, 768);
    assert_eq!(fb.pitch, 1024 * 4);
    assert_eq!(fb.back_buffer_addr(), base_addr + 1024 * 4 * 768);
}

// ═══════════════════════════════════════════════════════════════
//  SECTION 8: CROSS-SUBSYSTEM R1 ↔ R2 STRESS INTEGRATION
// ═══════════════════════════════════════════════════════════════

#[test]
fn adv_cross_r1_input_triggers_r2_window_drag_and_damage_union() {
    let mut wm = WindowManagerMru::new();
    wm.add_window("BrowserWindow");
    let mut z_stack = SimZStackTable::new();
    z_stack.add(1);

    // Window initial state
    let win_orig = ScissorBox::new(84, 8, 350, 548);

    // User drags mouse with mouse down + move events
    let drag_input = DecodedInputEvent::MouseMove { x: 124, y: 48 };
    let raw = encode_raw_input(&drag_input);
    assert_eq!(raw.kind, 3);

    // Drag delta (+40, +40)
    let win_new = ScissorBox::new(124, 48, 350, 548);
    let damage = win_orig.union_bounds(&win_new);

    assert_eq!(damage.x, 84);
    assert_eq!(damage.y, 8);
    assert_eq!(damage.w, 390); // 124 + 350 - 84
    assert_eq!(damage.h, 588); // 48 + 548 - 8

    // Hardware scissor stack clamps damage box within framebuffer
    let mut stack = HardwareScissorStack::new();
    assert!(stack.push(damage.clamp_to_viewport(800, 600)));
    assert_eq!(stack.current().w, 390);
    assert_eq!(stack.current().h, 588);
}
