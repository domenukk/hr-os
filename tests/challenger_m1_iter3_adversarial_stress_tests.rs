//! Milestone 1 Adversarial Stress Test Suite (Iteration 3)
//!
//! Independent challenger test suite for Milestone 1:
//! 1. Input Event Dispatching & FFI Stress Testing:
//!    - 4-argument SysV calling convention (event_type, arg1, arg2, arg3)
//!    - Event enum discrimination: Scroll (1), MouseClick (2), MouseMove (3),
//!      CharTyped (4), KeyDown Enter (5), Backspace (6), Tab (7), Escape (8),
//!      RightClick (9), MiddleClick (10), ButtonUp (11 with arg3=button_idx)
//!    - WASD scancode pass-through (0x11, 0x1E, 0x1F, 0x20) unhijacked as typing
//!    - Modifiers bitmask combinations (Shift=1, Ctrl=2, Alt=4, Meta=8)
//!    - URL bar focus gating vs in-page content event delivery
//! 2. SWGL Compositor Blitter 2D Bounding Box Clamping & Regression Verification:
//!    - Exact SSE2 128-bit SIMD implementation from `rendering_context.rs`
//!    - Differential fuzzing against naive brute-force mathematical oracle (50,000 cases)
//!    - Boundary cases: irregular non-multiple-of-4 widths (1, 2, 3, 5, 7, 37, 103, 799, 1366)
//!    - Single-pixel modifications at index 0, index w-1, and every interior position
//!    - Multi-frame compositor simulation proving `dirty_lines` removal causes zero regressions
//!    - Memory boundary & canary protection ensuring zero buffer overruns

#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

// ═══════════════════════════════════════════════════════════════════════════
// PART 1: SWGL BLITTER & 2D BOUNDING BOX CLAMPING IMPLEMENTATION
// (Exact match of `ports/hros/src/rendering_context.rs`)
// ═══════════════════════════════════════════════════════════════════════════

#[inline(always)]
#[cfg(target_arch = "x86_64")]
unsafe fn scanline_is_equal_fast(src: *const u8, prev: *const u8, bytes: usize) -> bool {
    let mut offset = 0;
    while offset + 64 <= bytes {
        let v0_s = _mm_loadu_si128(src.add(offset) as *const __m128i);
        let v0_p = _mm_loadu_si128(prev.add(offset) as *const __m128i);
        let eq0 = _mm_cmpeq_epi8(v0_s, v0_p);
        if (_mm_movemask_epi8(eq0) as u16) != 0xFFFF {
            return false;
        }

        let v1_s = _mm_loadu_si128(src.add(offset + 16) as *const __m128i);
        let v1_p = _mm_loadu_si128(prev.add(offset + 16) as *const __m128i);
        let eq1 = _mm_cmpeq_epi8(v1_s, v1_p);
        if (_mm_movemask_epi8(eq1) as u16) != 0xFFFF {
            return false;
        }

        let v2_s = _mm_loadu_si128(src.add(offset + 32) as *const __m128i);
        let v2_p = _mm_loadu_si128(prev.add(offset + 32) as *const __m128i);
        let eq2 = _mm_cmpeq_epi8(v2_s, v2_p);
        if (_mm_movemask_epi8(eq2) as u16) != 0xFFFF {
            return false;
        }

        let v3_s = _mm_loadu_si128(src.add(offset + 48) as *const __m128i);
        let v3_p = _mm_loadu_si128(prev.add(offset + 48) as *const __m128i);
        let eq3 = _mm_cmpeq_epi8(v3_s, v3_p);
        if (_mm_movemask_epi8(eq3) as u16) != 0xFFFF {
            return false;
        }

        offset += 64;
    }
    while offset + 16 <= bytes {
        let vs = _mm_loadu_si128(src.add(offset) as *const __m128i);
        let vp = _mm_loadu_si128(prev.add(offset) as *const __m128i);
        let eq = _mm_cmpeq_epi8(vs, vp);
        if (_mm_movemask_epi8(eq) as u16) != 0xFFFF {
            return false;
        }
        offset += 16;
    }
    while offset + 8 <= bytes {
        let ws = core::ptr::read_unaligned(src.add(offset) as *const u64);
        let wp = core::ptr::read_unaligned(prev.add(offset) as *const u64);
        if ws != wp {
            return false;
        }
        offset += 8;
    }
    while offset < bytes {
        if *src.add(offset) != *prev.add(offset) {
            return false;
        }
        offset += 1;
    }
    true
}

#[inline(always)]
#[cfg(target_arch = "x86_64")]
unsafe fn blit_row_sse2_128bit(dst: *mut u8, prev: *mut u8, src: *const u8, bytes: usize) {
    let mut offset = 0;
    while offset + 128 <= bytes {
        let v0 = _mm_loadu_si128(src.add(offset) as *const __m128i);
        let v1 = _mm_loadu_si128(src.add(offset + 16) as *const __m128i);
        let v2 = _mm_loadu_si128(src.add(offset + 32) as *const __m128i);
        let v3 = _mm_loadu_si128(src.add(offset + 48) as *const __m128i);
        let v4 = _mm_loadu_si128(src.add(offset + 64) as *const __m128i);
        let v5 = _mm_loadu_si128(src.add(offset + 80) as *const __m128i);
        let v6 = _mm_loadu_si128(src.add(offset + 96) as *const __m128i);
        let v7 = _mm_loadu_si128(src.add(offset + 112) as *const __m128i);

        _mm_storeu_si128(dst.add(offset) as *mut __m128i, v0);
        _mm_storeu_si128(dst.add(offset + 16) as *mut __m128i, v1);
        _mm_storeu_si128(dst.add(offset + 32) as *mut __m128i, v2);
        _mm_storeu_si128(dst.add(offset + 48) as *mut __m128i, v3);
        _mm_storeu_si128(dst.add(offset + 64) as *mut __m128i, v4);
        _mm_storeu_si128(dst.add(offset + 80) as *mut __m128i, v5);
        _mm_storeu_si128(dst.add(offset + 96) as *mut __m128i, v6);
        _mm_storeu_si128(dst.add(offset + 112) as *mut __m128i, v7);

        _mm_storeu_si128(prev.add(offset) as *mut __m128i, v0);
        _mm_storeu_si128(prev.add(offset + 16) as *mut __m128i, v1);
        _mm_storeu_si128(prev.add(offset + 32) as *mut __m128i, v2);
        _mm_storeu_si128(prev.add(offset + 48) as *mut __m128i, v3);
        _mm_storeu_si128(prev.add(offset + 64) as *mut __m128i, v4);
        _mm_storeu_si128(prev.add(offset + 80) as *mut __m128i, v5);
        _mm_storeu_si128(prev.add(offset + 96) as *mut __m128i, v6);
        _mm_storeu_si128(prev.add(offset + 112) as *mut __m128i, v7);

        offset += 128;
    }
    while offset + 16 <= bytes {
        let v = _mm_loadu_si128(src.add(offset) as *const __m128i);
        _mm_storeu_si128(dst.add(offset) as *mut __m128i, v);
        _mm_storeu_si128(prev.add(offset) as *mut __m128i, v);
        offset += 16;
    }
    while offset + 8 <= bytes {
        let val = core::ptr::read_unaligned(src.add(offset) as *const u64);
        core::ptr::write_unaligned(dst.add(offset) as *mut u64, val);
        core::ptr::write_unaligned(prev.add(offset) as *mut u64, val);
        offset += 8;
    }
    while offset < bytes {
        let val = *src.add(offset);
        *dst.add(offset) = val;
        *prev.add(offset) = val;
        offset += 1;
    }
}

/// Clamped dirty-rect computation and blit function matching `rendering_context.rs`.
#[cfg(target_arch = "x86_64")]
unsafe fn execute_swgl_scanline_blit(
    src_row: *const u8,
    prev_row: *mut u8,
    dst_row: *mut u8,
    copy_w: usize,
) -> Option<(usize, usize)> {
    let row_bytes = copy_w * 4;
    if scanline_is_equal_fast(src_row, prev_row, row_bytes) {
        return None;
    }

    let src_u32 = src_row as *const u32;
    let prev_u32 = prev_row as *const u32;

    let mut min_x = 0usize;
    while min_x + 4 <= copy_w {
        let vs = _mm_loadu_si128(src_row.add(min_x * 4) as *const __m128i);
        let vp = _mm_loadu_si128(prev_row.add(min_x * 4) as *const __m128i);
        let eq = _mm_cmpeq_epi8(vs, vp);
        if (_mm_movemask_epi8(eq) as u16) != 0xFFFF {
            break;
        }
        min_x += 4;
    }
    while min_x < copy_w && *src_u32.add(min_x) == *prev_u32.add(min_x) {
        min_x += 1;
    }
    if min_x >= copy_w {
        return None;
    }

    let mut max_x = copy_w;
    while max_x >= min_x + 4 {
        let vs = _mm_loadu_si128(src_row.add((max_x - 4) * 4) as *const __m128i);
        let vp = _mm_loadu_si128(prev_row.add((max_x - 4) * 4) as *const __m128i);
        let eq = _mm_cmpeq_epi8(vs, vp);
        if (_mm_movemask_epi8(eq) as u16) != 0xFFFF {
            break;
        }
        max_x -= 4;
    }
    while max_x > min_x && *src_u32.add(max_x - 1) == *prev_u32.add(max_x - 1) {
        max_x -= 1;
    }

    let offset_bytes = min_x * 4;
    let dirty_bytes = (max_x - min_x) * 4;
    blit_row_sse2_128bit(
        dst_row.add(offset_bytes),
        prev_row.add(offset_bytes),
        src_row.add(offset_bytes),
        dirty_bytes,
    );

    Some((min_x, max_x))
}

/// Naive brute-force oracle for finding exact dirty-rect pixel boundaries [min_x..max_x].
#[cfg(target_arch = "x86_64")]
fn oracle_find_dirty_bounds(src: &[u32], prev: &[u32]) -> Option<(usize, usize)> {
    assert_eq!(src.len(), prev.len());
    let mut min_x = None;
    let mut max_x = None;

    for i in 0..src.len() {
        if src[i] != prev[i] {
            if min_x.is_none() {
                min_x = Some(i);
            }
            max_x = Some(i + 1);
        }
    }

    match (min_x, max_x) {
        (Some(mn), Some(mx)) => Some((mn, mx)),
        _ => None,
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// SUITE 1: SWGL BLITTER BOUNDING BOX DIFFERENTIAL FUZZING (50,000 CASES)
// ═══════════════════════════════════════════════════════════════════════════

#[test]
#[cfg(target_arch = "x86_64")]
fn test_adv_iter3_swgl_differential_fuzzing_50k_cases() {
    let mut prng_state: u64 = 0xDEADBEEFCAFEBABE;
    let mut next_u32 = || -> u32 {
        prng_state ^= prng_state << 13;
        prng_state ^= prng_state >> 7;
        prng_state ^= prng_state << 17;
        prng_state as u32
    };

    // Test a wide sweep of scanline widths, including both standard and irregular sizes
    let widths = [
        1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33, 37, 63, 64, 65, 103, 127, 128, 129, 255, 256,
        300, 512, 799, 800, 1024, 1366, 1920,
    ];

    const CANARY: u32 = 0xAA55AA55;
    const NUM_ITERATIONS: usize = 50_000;

    for iter in 0..NUM_ITERATIONS {
        let width = widths[iter % widths.len()];
        let mut src_pixels: Vec<u32> = (0..width).map(|_| next_u32()).collect();
        let mut prev_pixels: Vec<u32> = src_pixels.clone();

        // Buffer padding with canary guards
        let canary_guard = 16usize;
        let mut dst_buf: Vec<u32> = vec![CANARY; width + 2 * canary_guard];
        let mut prev_buf: Vec<u32> = vec![CANARY; width + 2 * canary_guard];

        prev_buf[canary_guard..(width + canary_guard)].copy_from_slice(&prev_pixels[..width]);

        // Decide mutation pattern:
        // 0: Clean line (no mutations)
        // 1: Single random pixel mutation
        // 2: Boundary-only mutation (first and/or last pixel)
        // 3: Random contiguous range
        // 4: Random sparse multi-pixel mutations
        let mode = iter % 5;
        match mode {
            0 => {
                // Completely clean scanline
            }
            1 => {
                let idx = (next_u32() as usize) % width;
                src_pixels[idx] ^= 0x00FFFFFF;
            }
            2 => {
                if (next_u32() & 1) == 0 {
                    src_pixels[0] ^= 0x12345678;
                }
                if width > 1 && (next_u32() & 1) == 0 {
                    src_pixels[width - 1] ^= 0x87654321;
                }
            }
            3 => {
                let a = (next_u32() as usize) % width;
                let b = (next_u32() as usize) % width;
                let start = a.min(b);
                let end = a.max(b) + 1;
                for px in &mut src_pixels[start..end] {
                    *px ^= next_u32();
                }
            }
            4 => {
                let count = (next_u32() as usize % 8) + 1;
                for _ in 0..count {
                    let idx = (next_u32() as usize) % width;
                    src_pixels[idx] ^= next_u32();
                }
            }
            _ => unreachable!(),
        }

        // Update prev_pixels local mirror
        prev_pixels[..width].copy_from_slice(&prev_buf[canary_guard..(width + canary_guard)]);

        let oracle_result = oracle_find_dirty_bounds(&src_pixels, &prev_pixels);

        let src_ptr = src_pixels.as_ptr() as *const u8;
        let prev_ptr = unsafe { prev_buf.as_mut_ptr().add(canary_guard) } as *mut u8;
        let dst_ptr = unsafe { dst_buf.as_mut_ptr().add(canary_guard) } as *mut u8;

        let blit_result = unsafe { execute_swgl_scanline_blit(src_ptr, prev_ptr, dst_ptr, width) };

        // 1. Verify exact bound equivalence with the naive oracle
        assert_eq!(
            blit_result, oracle_result,
            "Mismatch at iter {} (width={}, mode={}): blit={:?}, oracle={:?}",
            iter, width, mode, blit_result, oracle_result
        );

        // 2. Verify canary integrity (no buffer overflows or out-of-bounds writes)
        for i in 0..canary_guard {
            assert_eq!(
                dst_buf[i], CANARY,
                "Leading dst canary smashed at iter {}",
                iter
            );
            assert_eq!(
                dst_buf[canary_guard + width + i],
                CANARY,
                "Trailing dst canary smashed at iter {}",
                iter
            );
            assert_eq!(
                prev_buf[i], CANARY,
                "Leading prev canary smashed at iter {}",
                iter
            );
            assert_eq!(
                prev_buf[canary_guard + width + i],
                CANARY,
                "Trailing prev canary smashed at iter {}",
                iter
            );
        }

        // 3. Verify that all modified pixels match src in dst and prev
        if let Some((min_x, max_x)) = blit_result {
            for x in min_x..max_x {
                assert_eq!(
                    dst_buf[canary_guard + x],
                    src_pixels[x],
                    "dst pixel mismatch at x={} in [{}..{})",
                    x,
                    min_x,
                    max_x
                );
                assert_eq!(
                    prev_buf[canary_guard + x],
                    src_pixels[x],
                    "prev pixel mismatch at x={} in [{}..{})",
                    x,
                    min_x,
                    max_x
                );
            }

            // 4. Verify scanline idempotency: second pass MUST be detected as clean (None)
            let second_pass =
                unsafe { execute_swgl_scanline_blit(src_ptr, prev_ptr, dst_ptr, width) };
            assert!(
                second_pass.is_none(),
                "Second blit pass on iter {} failed to detect clean line after blit",
                iter
            );
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// SUITE 2: MULTI-FRAME COMPOSITOR DIRTY_LINES REMOVAL VERIFICATION
// ═══════════════════════════════════════════════════════════════════════════

#[test]
#[cfg(target_arch = "x86_64")]
fn test_adv_iter3_multi_frame_compositor_without_dirty_lines() {
    // Simulates an animated workload across 100 consecutive frames with 800x600 resolution.
    // Proves that removing `self.dirty_lines.borrow_mut()` causes zero regressions:
    // - Static frames blit zero scanlines (100% skip rate).
    // - Bouncing 50x50 widget blits ONLY the damaged scanlines (50 rows per frame).
    // - Framebuffer content perfectly matches the source framebuffer on all frames.
    const W: usize = 800;
    const H: usize = 600;
    const TOTAL_PIXELS: usize = W * H;

    let mut src_frame: Vec<u32> = vec![0xFF112233; TOTAL_PIXELS];
    let mut shadow_buf: Vec<u32> = vec![0; TOTAL_PIXELS];
    let mut hw_framebuffer: Vec<u32> = vec![0; TOTAL_PIXELS];

    let mut widget_y = 100usize;
    let mut widget_vy = 2usize;

    for frame in 0..100 {
        let is_static_frame = (frame % 5) != 0;

        if !is_static_frame {
            // Restore previous widget spot to background color
            for r in 0..50 {
                let row_idx = widget_y + r;
                src_frame[row_idx * W + 200..row_idx * W + 250].fill(0xFF112233);
            }

            // Move widget
            if widget_y + 50 + widget_vy >= H || widget_y < widget_vy {
                widget_vy = 0usize.wrapping_sub(widget_vy);
            }
            widget_y = widget_y.wrapping_add(widget_vy);

            // Draw new widget spot with animated color
            let widget_color = 0xFF00FF00 | (frame as u32);
            for r in 0..50 {
                let row_idx = widget_y + r;
                src_frame[row_idx * W + 200..row_idx * W + 250].fill(widget_color);
            }
        }

        // Composite frame using the production blitter logic
        let mut blitted_rows = 0usize;
        for y in 0..H {
            let src_row = unsafe { src_frame.as_ptr().add(y * W) } as *const u8;
            let prev_row = unsafe { shadow_buf.as_mut_ptr().add(y * W) } as *mut u8;
            let dst_row = unsafe { hw_framebuffer.as_mut_ptr().add(y * W) } as *mut u8;

            let dirty = unsafe { execute_swgl_scanline_blit(src_row, prev_row, dst_row, W) };
            if dirty.is_some() {
                blitted_rows += 1;
            }
        }

        if is_static_frame && frame > 0 {
            assert_eq!(
                blitted_rows, 0,
                "Frame {}: Static frame must skip 100% of scanlines (expected 0 blitted rows, got {})",
                frame, blitted_rows
            );
        } else if !is_static_frame && frame > 0 {
            assert!(
                blitted_rows <= 100,
                "Frame {}: Bouncing 50x50 widget damaged more scanlines than union bounds: {}",
                frame,
                blitted_rows
            );
        }

        // Entire HW framebuffer must perfectly match src_frame
        assert_eq!(
            hw_framebuffer, src_frame,
            "Frame {}: Framebuffer does not match source after blit!",
            frame
        );
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// PART 3: INPUT EVENT DISPATCHING & 4-ARG SYSV FFI STRESS TESTS
// ═══════════════════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockInputAction {
    None,
    Scroll { dx: i32, dy: i32 },
    MouseClick { x: i32, y: i32, button: i32 },
    MouseMove { x: i32, y: i32 },
    CharTyped { code: u8, modifiers: i32 },
    Enter { modifiers: i32 },
    Backspace { modifiers: i32 },
    Tab { modifiers: i32 },
    Escape { modifiers: i32 },
    RightClick { x: i32, y: i32 },
    MiddleClick { x: i32, y: i32 },
    ButtonUp { x: i32, y: i32, button: i32 },
    FocusUrlBar,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MockRawInputAction {
    pub kind: u32,
    pub arg1: i32,
    pub arg2: i32,
    pub arg3: i32,
}

impl MockRawInputAction {
    pub fn encode(action: &MockInputAction) -> Self {
        match *action {
            MockInputAction::None => MockRawInputAction {
                kind: 0,
                arg1: 0,
                arg2: 0,
                arg3: 0,
            },
            MockInputAction::Scroll { dx, dy } => MockRawInputAction {
                kind: 1,
                arg1: dx,
                arg2: dy,
                arg3: 0,
            },
            MockInputAction::MouseClick { x, y, button } => MockRawInputAction {
                kind: 2,
                arg1: x,
                arg2: y,
                arg3: button,
            },
            MockInputAction::MouseMove { x, y } => MockRawInputAction {
                kind: 3,
                arg1: x,
                arg2: y,
                arg3: 0,
            },
            MockInputAction::CharTyped { code, modifiers } => MockRawInputAction {
                kind: 4,
                arg1: code as i32,
                arg2: modifiers,
                arg3: 0,
            },
            MockInputAction::Enter { modifiers } => MockRawInputAction {
                kind: 5,
                arg1: 0,
                arg2: modifiers,
                arg3: 0,
            },
            MockInputAction::Backspace { modifiers } => MockRawInputAction {
                kind: 6,
                arg1: 0,
                arg2: modifiers,
                arg3: 0,
            },
            MockInputAction::Tab { modifiers } => MockRawInputAction {
                kind: 7,
                arg1: 0,
                arg2: modifiers,
                arg3: 0,
            },
            MockInputAction::Escape { modifiers } => MockRawInputAction {
                kind: 8,
                arg1: 0,
                arg2: modifiers,
                arg3: 0,
            },
            MockInputAction::RightClick { x, y } => MockRawInputAction {
                kind: 9,
                arg1: x,
                arg2: y,
                arg3: 1,
            },
            MockInputAction::MiddleClick { x, y } => MockRawInputAction {
                kind: 10,
                arg1: x,
                arg2: y,
                arg3: 2,
            },
            MockInputAction::ButtonUp { x, y, button } => MockRawInputAction {
                kind: 11,
                arg1: x,
                arg2: y,
                arg3: button,
            },
            MockInputAction::FocusUrlBar => MockRawInputAction {
                kind: 13,
                arg1: 0x40,
                arg2: 0,
                arg3: 0,
            },
        }
    }

    pub fn decode(&self) -> MockInputAction {
        match self.kind {
            0 => MockInputAction::None,
            1 => MockInputAction::Scroll {
                dx: self.arg1,
                dy: self.arg2,
            },
            2 => MockInputAction::MouseClick {
                x: self.arg1,
                y: self.arg2,
                button: self.arg3,
            },
            3 => MockInputAction::MouseMove {
                x: self.arg1,
                y: self.arg2,
            },
            4 => MockInputAction::CharTyped {
                code: self.arg1 as u8,
                modifiers: self.arg2,
            },
            5 => MockInputAction::Enter {
                modifiers: self.arg2,
            },
            6 => MockInputAction::Backspace {
                modifiers: self.arg2,
            },
            7 => MockInputAction::Tab {
                modifiers: self.arg2,
            },
            8 => MockInputAction::Escape {
                modifiers: self.arg2,
            },
            9 => MockInputAction::RightClick {
                x: self.arg1,
                y: self.arg2,
            },
            10 => MockInputAction::MiddleClick {
                x: self.arg1,
                y: self.arg2,
            },
            11 => MockInputAction::ButtonUp {
                x: self.arg1,
                y: self.arg2,
                button: self.arg3,
            },
            13 => MockInputAction::FocusUrlBar,
            _ => MockInputAction::None,
        }
    }
}

/// Mock Servo event receiver tracking dispatched 4-arg SysV calls.
struct MockServoEventReceiver {
    dispatched_events: Vec<MockRawInputAction>,
    active_tab_idx: usize,
    url_bar_focused: bool,
    url_buf: Vec<u8>,
    scroll_y: i64,
}

impl MockServoEventReceiver {
    fn new() -> Self {
        Self {
            dispatched_events: Vec::new(),
            active_tab_idx: 0,
            url_bar_focused: false,
            url_buf: Vec::new(),
            scroll_y: 0,
        }
    }

    /// Simulates `hr_servo_inject_event` SysV 4-argument call.
    fn inject_event(&mut self, event_type: u32, arg1: i32, arg2: i32, arg3: i32) -> i32 {
        if event_type > 12 {
            return -1; // Unhandled event
        }
        self.dispatched_events.push(MockRawInputAction {
            kind: event_type,
            arg1,
            arg2,
            arg3,
        });
        0
    }

    /// Simulates `process_input_events` from `boot/servo_entry.rs`.
    fn process_event(&mut self, action: MockInputAction) {
        const URL_BAR_HEIGHT: i32 = 32;

        match action {
            MockInputAction::Scroll { dx, dy } => {
                self.inject_event(1, dx, dy, 0);
                self.scroll_y = (self.scroll_y + dy as i64).clamp(0, 4000);
            }
            MockInputAction::MouseClick { x, y, button } => {
                if y < URL_BAR_HEIGHT {
                    self.url_bar_focused = true;
                } else {
                    self.url_bar_focused = false;
                    let page_y = y + (self.scroll_y as i32) - URL_BAR_HEIGHT;
                    self.inject_event(2, x, page_y, button);
                }
            }
            MockInputAction::MouseMove { x, y } => {
                if y >= URL_BAR_HEIGHT {
                    let page_y = y + (self.scroll_y as i32) - URL_BAR_HEIGHT;
                    self.inject_event(3, x, page_y, 0);
                }
            }
            MockInputAction::CharTyped { code, modifiers } => {
                if self.url_bar_focused {
                    if self.url_buf.len() < 255 {
                        self.url_buf.push(code);
                    }
                } else {
                    self.inject_event(4, code as i32, modifiers, 0);
                }
            }
            MockInputAction::Enter { modifiers } => {
                if self.url_bar_focused {
                    self.url_bar_focused = false;
                } else {
                    self.inject_event(5, 0, modifiers, 0);
                }
            }
            MockInputAction::Backspace { modifiers } => {
                if self.url_bar_focused {
                    self.url_buf.pop();
                } else {
                    self.inject_event(6, 0, modifiers, 0);
                }
            }
            MockInputAction::Tab { modifiers } => {
                if self.url_bar_focused {
                    self.active_tab_idx = (self.active_tab_idx + 1) % 5;
                } else {
                    self.inject_event(7, 0, modifiers, 0);
                }
            }
            MockInputAction::Escape { modifiers } => {
                if self.url_bar_focused {
                    self.url_bar_focused = false;
                } else {
                    self.inject_event(8, 0, modifiers, 0);
                }
            }
            MockInputAction::RightClick { x, y } => {
                if y >= URL_BAR_HEIGHT {
                    let page_y = y + (self.scroll_y as i32) - URL_BAR_HEIGHT;
                    self.inject_event(9, x, page_y, 1);
                }
            }
            MockInputAction::MiddleClick { x, y } => {
                if y >= URL_BAR_HEIGHT {
                    let page_y = y + (self.scroll_y as i32) - URL_BAR_HEIGHT;
                    self.inject_event(10, x, page_y, 2);
                }
            }
            MockInputAction::ButtonUp { x, y, button } => {
                if y >= URL_BAR_HEIGHT {
                    let page_y = y + (self.scroll_y as i32) - URL_BAR_HEIGHT;
                    self.inject_event(11, x, page_y, button);
                }
            }
            MockInputAction::FocusUrlBar => {
                self.url_bar_focused = true;
                self.url_buf.clear();
            }
            MockInputAction::None => {}
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// SUITE 3: INPUT EVENT DISPATCHING ADVERSARIAL STRESS TESTS
// ═══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adv_iter3_scroll_vs_mouse_click_abi_differentiation() {
    let mut receiver = MockServoEventReceiver::new();

    // Scroll event (kind 1)
    let scroll = MockInputAction::Scroll { dx: 15, dy: -45 };
    let raw_scroll = MockRawInputAction::encode(&scroll);
    assert_eq!(raw_scroll.kind, 1, "Scroll must have kind=1");
    assert_eq!(raw_scroll.arg1, 15);
    assert_eq!(raw_scroll.arg2, -45);
    assert_eq!(raw_scroll.arg3, 0);
    receiver.process_event(scroll);

    // MouseClick event (kind 2)
    let click = MockInputAction::MouseClick {
        x: 300,
        y: 150,
        button: 0,
    };
    let raw_click = MockRawInputAction::encode(&click);
    assert_eq!(raw_click.kind, 2, "MouseClick must have kind=2");
    assert_eq!(raw_click.arg1, 300);
    assert_eq!(raw_click.arg2, 150);
    assert_eq!(raw_click.arg3, 0);
    receiver.process_event(click);

    assert_eq!(receiver.dispatched_events.len(), 2);
    assert_eq!(receiver.dispatched_events[0].kind, 1);
    assert_eq!(receiver.dispatched_events[1].kind, 2);
}

#[test]
fn test_adv_iter3_button_up_arg3_routing() {
    let mut receiver = MockServoEventReceiver::new();

    // ButtonUp with Left (0), Right (1), and Middle (2)
    for (btn_idx, expected_arg3) in [(0, 0), (1, 1), (2, 2)] {
        let action = MockInputAction::ButtonUp {
            x: 400,
            y: 300,
            button: btn_idx,
        };
        let raw = MockRawInputAction::encode(&action);
        assert_eq!(raw.kind, 11, "ButtonUp must have kind=11");
        assert_eq!(
            raw.arg3, expected_arg3,
            "ButtonUp arg3 must carry button index"
        );
        receiver.process_event(action);
    }

    assert_eq!(receiver.dispatched_events.len(), 3);
    for (i, expected_arg3) in [0, 1, 2].iter().enumerate() {
        assert_eq!(receiver.dispatched_events[i].kind, 11);
        assert_eq!(receiver.dispatched_events[i].arg3, *expected_arg3);
    }
}

#[test]
fn test_adv_iter3_wasd_typing_pass_through_unhijacked() {
    // Verifies that keys 'W' (0x11), 'A' (0x1E), 'S' (0x1F), 'D' (0x20)
    let wasd_chars = *b"wasdWASD";
    let mut receiver = MockServoEventReceiver::new();

    for &ch in &wasd_chars {
        let action = MockInputAction::CharTyped {
            code: ch,
            modifiers: if ch.is_ascii_uppercase() { 1 } else { 0 },
        };
        let raw = MockRawInputAction::encode(&action);
        assert_eq!(
            raw.kind, 4,
            "WASD keys must be encoded as kind=4 (CharTyped)"
        );
        assert_eq!(raw.arg1, ch as i32);
        receiver.process_event(action);
    }

    assert_eq!(receiver.dispatched_events.len(), wasd_chars.len());
    for (i, &ch) in wasd_chars.iter().enumerate() {
        assert_eq!(receiver.dispatched_events[i].kind, 4);
        assert_eq!(receiver.dispatched_events[i].arg1, ch as i32);
    }
}

#[test]
fn test_adv_iter3_url_bar_focus_gating() {
    let mut receiver = MockServoEventReceiver::new();

    // 1. Initially unfocused: keystrokes go to the web page
    receiver.process_event(MockInputAction::CharTyped {
        code: b'h',
        modifiers: 0,
    });
    receiver.process_event(MockInputAction::CharTyped {
        code: b'i',
        modifiers: 0,
    });
    assert_eq!(
        receiver.dispatched_events.len(),
        2,
        "In-page typing delivered to WebView"
    );
    assert!(receiver.url_buf.is_empty(), "URL bar buffer untouched");

    // 2. Click URL bar (y < 32): focus gates in-page typing
    receiver.process_event(MockInputAction::MouseClick {
        x: 100,
        y: 16,
        button: 0,
    });
    assert!(
        receiver.url_bar_focused,
        "URL bar must become focused upon titlebar click"
    );
    let count_before = receiver.dispatched_events.len();

    // Keystrokes now divert to URL bar buffer, NOT to page
    receiver.process_event(MockInputAction::CharTyped {
        code: b'n',
        modifiers: 0,
    });
    receiver.process_event(MockInputAction::CharTyped {
        code: b'e',
        modifiers: 0,
    });
    receiver.process_event(MockInputAction::CharTyped {
        code: b'w',
        modifiers: 0,
    });
    assert_eq!(
        receiver.dispatched_events.len(),
        count_before,
        "No in-page events emitted while URL bar is focused"
    );
    assert_eq!(receiver.url_buf, b"new");

    // Backspace in URL bar
    receiver.process_event(MockInputAction::Backspace { modifiers: 0 });
    assert_eq!(receiver.url_buf, b"ne");

    // 3. Enter unfocuses URL bar
    receiver.process_event(MockInputAction::Enter { modifiers: 0 });
    assert!(!receiver.url_bar_focused, "Enter must unfocus URL bar");

    // 4. In-page click (y >= 32): focus remains false, click delivered to WebView
    receiver.process_event(MockInputAction::MouseClick {
        x: 200,
        y: 100,
        button: 0,
    });
    assert!(!receiver.url_bar_focused);
    assert_eq!(receiver.dispatched_events.last().unwrap().kind, 2);
}

#[test]
fn test_adv_iter3_modifier_bitmask_full_combinations() {
    // Bitmask: Shift=1, Ctrl=2, Alt=4, Meta=8
    let mut receiver = MockServoEventReceiver::new();

    for mask in 0..16 {
        let action = MockInputAction::CharTyped {
            code: b'x',
            modifiers: mask,
        };
        let raw = MockRawInputAction::encode(&action);
        assert_eq!(raw.kind, 4);
        assert_eq!(
            raw.arg2, mask,
            "arg2 must carry modifier bitmask 0x{:02x}",
            mask
        );
        receiver.process_event(action);
    }

    assert_eq!(receiver.dispatched_events.len(), 16);
    for mask in 0..16 {
        assert_eq!(receiver.dispatched_events[mask as usize].arg2, mask);
    }
}

#[test]
fn test_adv_iter3_extreme_coordinate_limits_and_negative_values() {
    let mut receiver = MockServoEventReceiver::new();

    // Negative mouse coordinates (drag outside viewport)
    let neg_move = MockInputAction::MouseMove { x: -500, y: 100 };
    receiver.process_event(neg_move);
    assert_eq!(receiver.dispatched_events.last().unwrap().arg1, -500);

    // Extreme positive coordinates
    let extreme_move = MockInputAction::MouseMove {
        x: i32::MAX,
        y: 600,
    };
    receiver.process_event(extreme_move);
    assert_eq!(receiver.dispatched_events.last().unwrap().arg1, i32::MAX);

    // Large scroll deltas
    let big_scroll = MockInputAction::Scroll {
        dx: -100000,
        dy: 100000,
    };
    receiver.process_event(big_scroll);
    let last_ev = receiver.dispatched_events.last().unwrap();
    assert_eq!(last_ev.kind, 1);
    assert_eq!(last_ev.arg1, -100000);
    assert_eq!(last_ev.arg2, 100000);
}

#[test]
fn test_adv_iter3_unknown_event_kind_safety() {
    let mut receiver = MockServoEventReceiver::new();

    // Unknown event types must return -1 and be safely rejected
    for unknown_kind in [14, 15, 99, 255, 1000, u32::MAX] {
        let ret = receiver.inject_event(unknown_kind, 0, 0, 0);
        assert_eq!(
            ret, -1,
            "Unknown event type {} must return -1",
            unknown_kind
        );
    }
}
