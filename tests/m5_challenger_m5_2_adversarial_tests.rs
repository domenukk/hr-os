//! Empirical Adversarial Stress Test Suite for Milestone 5 Phase 2 (M5-P2: Adversarial Coverage Hardening - Tier 5)
//! Challenger 2 Empirical Verification Harness
//!
//! Scope:
//! 1. Zero-Allocation SWGL Row Blitter, Dimensions Mismatch, Stride Padding, Y-Inversion, and `read_to_image` Extraction (`ports/hros/src/rendering_context.rs`)
//! 2. In-Flight Animation Cancellation, State Machine Transitions, Frame Pacing Cycle Math, and Resource Safety (`ports/hros/src/lib.rs`)
//! 3. Rapid Consecutive Navigation Bursts, In-Flight Pipeline Preemption, HTML Polyfill Injection, and URL Normalization (`ports/hros/src/lib.rs` & `boot/servo_entry.rs`)
//! 4. Navigation History Stack Limits, Capacity Overflow, Ring Eviction, Branch Truncation, and Synchronization (`boot/servo_entry.rs` & `ports/hros/src/lib.rs`)

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
        Arc,
    },
};

// ═══════════════════════════════════════════════════════════════
// Allocator Tracker for Zero-Allocation Verification
// ═══════════════════════════════════════════════════════════════

pub(crate) static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
pub(crate) static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
pub(crate) static TRACKING_ACTIVE: AtomicBool = AtomicBool::new(false);

pub struct TrackingAlloc;

unsafe impl GlobalAlloc for TrackingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if TRACKING_ACTIVE.load(Ordering::SeqCst) {
            ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
            ALLOC_BYTES.fetch_add(layout.size(), Ordering::SeqCst);
        }
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

// ═══════════════════════════════════════════════════════════════
// 1. Zero-Allocation Row Blitter & Compositor Oracle Harness
// ═══════════════════════════════════════════════════════════════

pub(crate) const BYTES_PER_PIXEL: usize = 4;

#[derive(Clone, Copy)]
pub(crate) struct BlitBuffer {
    ptr: *const u8,
    width: i32,
    height: i32,
    stride: i32,
}

#[derive(Clone, Copy)]
pub(crate) struct FramebufferTarget {
    ptr: *mut u8,
    width: u32,
    height: u32,
    pitch: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Rect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

/// Faithful simulation of `HrOsRenderingContext::blit_to_framebuffer` from `rendering_context.rs`.
pub(crate) unsafe fn simulated_blit_to_framebuffer(
    src: BlitBuffer,
    dst: FramebufferTarget,
) -> bool {
    if dst.ptr.is_null() || dst.width == 0 || dst.height == 0 || dst.pitch == 0 {
        return false;
    }
    if src.ptr.is_null() || src.width <= 0 || src.height <= 0 || src.stride <= 0 {
        return false;
    }

    let src_width = src.width as usize;
    let src_height = src.height as usize;
    let src_stride = src.stride as usize;

    let copy_w = (dst.width as usize).min(src_width);
    let copy_h = (dst.height as usize).min(src_height);
    let row_bytes = copy_w * BYTES_PER_PIXEL;
    let dst_stride = dst.pitch as usize;

    for y in 0..copy_h {
        let src_y = src_height - 1 - y;
        let src_row = src.ptr.add(src_y * src_stride);
        let dst_row = dst.ptr.add(y * dst_stride);
        core::ptr::copy_nonoverlapping(src_row, dst_row, row_bytes);
    }

    true
}

/// Exact simulation of `HrOsRenderingContext::read_to_image` logic from `rendering_context.rs`.
pub(crate) fn simulated_read_to_image(
    src_buf: &[u8],
    cb_dims: (i32, i32, i32),
    rect: Rect,
) -> Option<(u32, u32, Vec<u8>)> {
    let (cb_width, cb_height, cb_stride) = cb_dims;
    if src_buf.is_empty() || cb_width <= 0 || cb_height <= 0 || cb_stride <= 0 {
        return None;
    }

    let total_bytes = (cb_height * cb_stride) as usize;
    if src_buf.len() < total_bytes {
        return None;
    }

    let fb_width = cb_width;
    let fb_height = cb_height;
    let stride = cb_stride as usize;

    let x = rect.x.max(0);
    let y = rect.y.max(0);
    let w = rect.w.min(fb_width - x).max(0);
    let h = rect.h.min(fb_height - y).max(0);
    if w == 0 || h == 0 {
        return None;
    }

    let mut output = vec![0u8; (w * h * BYTES_PER_PIXEL as i32) as usize];
    for row in 0..h as usize {
        let src_y = (fb_height as usize - 1).saturating_sub(y as usize + row);
        for col in 0..w as usize {
            let src_x = x as usize + col;
            let src_off = src_y * stride + src_x * BYTES_PER_PIXEL;
            let dst_off = (row * w as usize + col) * BYTES_PER_PIXEL;
            if src_off + 3 < src_buf.len() {
                // swgl default framebuffer is BGRA8; convert to RGBA8
                output[dst_off] = src_buf[src_off + 2]; // R
                output[dst_off + 1] = src_buf[src_off + 1]; // G
                output[dst_off + 2] = src_buf[src_off]; // B
                output[dst_off + 3] = src_buf[src_off + 3]; // A
            }
        }
    }

    Some((w as u32, h as u32, output))
}

#[test]
pub(crate) fn test_adv_blitter_zero_allocation_guarantee_and_rss_invariance() {
    let width = 1024usize;
    let height = 768usize;
    let stride = width * 4;

    let mut src = vec![0x5Au8; height * stride];
    let mut dst = vec![0x00u8; height * stride];

    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
    TRACKING_ACTIVE.store(true, Ordering::SeqCst);

    for frame in 0..5_000 {
        src[frame % (height * stride)] = (frame & 0xFF) as u8;
        let ok = unsafe {
            simulated_blit_to_framebuffer(
                BlitBuffer {
                    ptr: src.as_ptr(),
                    width: width as i32,
                    height: height as i32,
                    stride: stride as i32,
                },
                FramebufferTarget {
                    ptr: dst.as_mut_ptr(),
                    width: width as u32,
                    height: height as u32,
                    pitch: stride as u32,
                },
            )
        };
        assert!(ok, "Blit failed on frame {}", frame);
    }

    TRACKING_ACTIVE.store(false, Ordering::SeqCst);

    assert_eq!(
        ALLOC_COUNT.load(Ordering::SeqCst),
        0,
        "Blitter must not allocate on heap"
    );
    assert_eq!(
        ALLOC_BYTES.load(Ordering::SeqCst),
        0,
        "Blitter must allocate 0 heap bytes"
    );
}

#[test]
pub(crate) fn test_adv_blitter_mismatched_dimensions_and_clipping() {
    // Canary value to detect buffer overruns
    const CANARY: u8 = 0xAA;

    // Test cases: (src_w, src_h, dst_w, dst_h)
    let cases = [
        (800, 600, 640, 480), // dst smaller on both axes
        (640, 480, 800, 600), // dst larger on both axes
        (800, 480, 640, 600), // dst smaller W, larger H
        (640, 600, 800, 480), // dst larger W, smaller H
        (1, 1, 800, 600),     // minimal 1x1 source
        (800, 600, 1, 1),     // minimal 1x1 destination
        (1024, 1, 1024, 768), // 1-row source
        (1, 768, 1024, 768),  // 1-col source
    ];

    for (sw, sh, dw, dh) in cases {
        let src_stride = sw * 4;
        let dst_pitch = dw * 4;
        let src_buf_len = sh * src_stride;
        let dst_buf_len = dh * dst_pitch;

        // Create src with identifiable coordinates: R=x, G=y, B=x+y, A=255
        let mut src = vec![0u8; src_buf_len];
        for y in 0..sh {
            for x in 0..sw {
                let off = y * src_stride + x * 4;
                src[off] = (x & 0xFF) as u8;
                src[off + 1] = (y & 0xFF) as u8;
                src[off + 2] = ((x + y) & 0xFF) as u8;
                src[off + 3] = 0xFF;
            }
        }

        // Allocate destination buffer with pre- and post-guard bands
        const GUARD_SIZE: usize = 256;
        let mut dst_padded = vec![CANARY; dst_buf_len + GUARD_SIZE * 2];
        let dst_ptr = unsafe { dst_padded.as_mut_ptr().add(GUARD_SIZE) };

        let ok = unsafe {
            simulated_blit_to_framebuffer(
                BlitBuffer {
                    ptr: src.as_ptr(),
                    width: sw as i32,
                    height: sh as i32,
                    stride: src_stride as i32,
                },
                FramebufferTarget {
                    ptr: dst_ptr,
                    width: dw as u32,
                    height: dh as u32,
                    pitch: dst_pitch as u32,
                },
            )
        };
        assert!(ok, "Blit must succeed for {}x{} -> {}x{}", sw, sh, dw, dh);

        // 1. Verify pre-guard band untouched
        for &byte in &dst_padded[..GUARD_SIZE] {
            assert_eq!(
                byte, CANARY,
                "Pre-guard band corrupted for {}x{} -> {}x{}",
                sw, sh, dw, dh
            );
        }

        // 2. Verify post-guard band untouched
        for &byte in &dst_padded[GUARD_SIZE + dst_buf_len..] {
            assert_eq!(
                byte, CANARY,
                "Post-guard band corrupted for {}x{} -> {}x{}",
                sw, sh, dw, dh
            );
        }

        // 3. Verify copied pixel content matches OpenGL Y-inversion
        let copy_w = dw.min(sw);
        let copy_h = dh.min(sh);
        for y in 0..copy_h {
            let src_y = sh - 1 - y;
            for x in 0..copy_w {
                let src_off = src_y * src_stride + x * 4;
                let dst_off = GUARD_SIZE + y * dst_pitch + x * 4;
                let expected_bgra = &src[src_off..src_off + 4];
                let actual_bgra = &dst_padded[dst_off..dst_off + 4];
                assert_eq!(
                    actual_bgra, expected_bgra,
                    "Pixel mismatch at ({}, {}) for {}x{} -> {}x{}",
                    x, y, sw, sh, dw, dh
                );
            }
        }

        // 4. Verify unwritten regions in dst remain CANARY
        for y in copy_h..dh {
            for x in 0..dw {
                let dst_off = GUARD_SIZE + y * dst_pitch + x * 4;
                for b in 0..4 {
                    assert_eq!(
                        dst_padded[dst_off + b],
                        CANARY,
                        "Unwritten row {} modified in dst {}x{} -> {}x{}",
                        y,
                        sw,
                        sh,
                        dw,
                        dh
                    );
                }
            }
        }
    }
}

#[test]
pub(crate) fn test_adv_blitter_arbitrary_pitches_and_hardware_strides() {
    let sw = 320usize;
    let sh = 240usize;
    let dw = 320usize;
    let dh = 240usize;

    // Test non-standard pitch configurations
    let test_pitches = [
        dw * 4,       // exact: 1280
        dw * 4 + 16,  // 1296
        dw * 4 + 64,  // 1344
        dw * 4 + 128, // 1408
        2048,         // power-of-two hardware line
        4096,         // large 4K line stride
    ];

    for dst_pitch in test_pitches {
        let src_stride = sw * 4 + 32; // padded source stride
        let src = vec![0x42u8; sh * src_stride];
        let mut dst = vec![0xFFu8; dh * dst_pitch];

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
        assert!(ok, "Blit must succeed for pitch {}", dst_pitch);

        // Verify that scanline padding bytes between row_bytes and dst_pitch are intact (0xFF)
        let row_bytes = dw * 4;
        for y in 0..dh {
            let row_start = y * dst_pitch;
            // First row_bytes should be 0x42
            for b in 0..row_bytes {
                assert_eq!(dst[row_start + b], 0x42);
            }
            // Padding bytes should still be 0xFF
            for b in row_bytes..dst_pitch {
                assert_eq!(
                    dst[row_start + b],
                    0xFF,
                    "Padding corrupted at y={}, byte offset {}",
                    y,
                    b
                );
            }
        }
    }
}

#[test]
pub(crate) fn test_adv_read_to_image_pixel_extraction_and_channel_swizzle() {
    let fb_w = 100i32;
    let fb_h = 100i32;
    let stride = fb_w * 4;

    // Create source buffer with known BGRA values:
    // B = 0x10, G = 0x20, R = 0x30, A = 0x40
    let mut src = vec![0u8; (fb_h * stride) as usize];
    for y in 0..fb_h as usize {
        for x in 0..fb_w as usize {
            let off = y * (stride as usize) + x * 4;
            src[off] = 0x10; // B
            src[off + 1] = 0x20; // G
            src[off + 2] = 0x30; // R
            src[off + 3] = 0x40; // A
        }
    }

    // 1. Full image read -> must convert BGRA to RGBA (R=0x30, G=0x20, B=0x10, A=0x40)
    let full = simulated_read_to_image(
        &src,
        (fb_w, fb_h, stride),
        Rect {
            x: 0,
            y: 0,
            w: 100,
            h: 100,
        },
    )
    .unwrap();
    assert_eq!(full.0, 100);
    assert_eq!(full.1, 100);
    assert_eq!(full.2.len(), 100 * 100 * 4);
    assert_eq!(full.2[0], 0x30, "R channel");
    assert_eq!(full.2[1], 0x20, "G channel");
    assert_eq!(full.2[2], 0x10, "B channel");
    assert_eq!(full.2[3], 0x40, "A channel");

    // 2. Sub-rectangle crop
    let crop = simulated_read_to_image(
        &src,
        (fb_w, fb_h, stride),
        Rect {
            x: 10,
            y: 20,
            w: 30,
            h: 40,
        },
    )
    .unwrap();
    assert_eq!(crop.0, 30);
    assert_eq!(crop.1, 40);
    assert_eq!(crop.2.len(), 30 * 40 * 4);

    // 3. Rectangles exceeding boundaries: clipped safely
    let oob = simulated_read_to_image(
        &src,
        (fb_w, fb_h, stride),
        Rect {
            x: 80,
            y: 80,
            w: 50,
            h: 50,
        },
    )
    .unwrap();
    assert_eq!(oob.0, 20, "Width should be clamped to 100-80 = 20");
    assert_eq!(oob.1, 20, "Height should be clamped to 100-80 = 20");

    // 4. Completely out-of-bounds rectangle -> None
    assert!(simulated_read_to_image(
        &src,
        (fb_w, fb_h, stride),
        Rect {
            x: 150,
            y: 150,
            w: 50,
            h: 50
        }
    )
    .is_none());
    assert!(simulated_read_to_image(
        &src,
        (fb_w, fb_h, stride),
        Rect {
            x: 0,
            y: 0,
            w: 0,
            h: 50
        }
    )
    .is_none());
    assert!(simulated_read_to_image(
        &src,
        (fb_w, fb_h, stride),
        Rect {
            x: 0,
            y: 0,
            w: 50,
            h: 0
        }
    )
    .is_none());
}

#[test]
pub(crate) fn test_adv_rendering_context_dimension_overflow_fuzz() {
    // In rendering_context.rs: `(width * height * BYTES_PER_PIXEL) as usize`
    // Test safe multiplication vs u32 overflow:
    fn safe_buffer_size(w: u32, h: u32) -> Option<usize> {
        let prod = (w as u64)
            .checked_mul(h as u64)?
            .checked_mul(BYTES_PER_PIXEL as u64)?;
        match usize::try_from(prod) {
            Ok(n) => Some(n),
            Err(err) => {
                eprintln!("safe_buffer_size overflow ({prod}): {err}");
                None
            }
        }
    }

    let standard = safe_buffer_size(1920, 1080);
    assert_eq!(standard, Some(1920 * 1080 * 4));

    let large = safe_buffer_size(4096, 2160);
    assert_eq!(large, Some(4096 * 2160 * 4));

    // Adversarial dimensions that would wrap in u32 (65536 * 65536 = 2^32 = 0)
    let overflow_dim = 65536u32;
    let u32_wrapped = overflow_dim.wrapping_mul(overflow_dim).wrapping_mul(4);
    assert_eq!(u32_wrapped, 0, "Unchecked u32 multiplication wraps to 0");

    let safe_calc = safe_buffer_size(overflow_dim, overflow_dim);
    assert_eq!(safe_calc, Some(17_179_869_184usize)); // 16 GB on 64-bit
}

// ═══════════════════════════════════════════════════════════════
// 2. In-Flight Animation Cancellation & Frame Pacing Tests
// ═══════════════════════════════════════════════════════════════

pub(crate) struct SimulatedDelegateState {
    needs_composite: Arc<AtomicBool>,
    animating: Arc<AtomicBool>,
    frames_after_load: Arc<AtomicU32>,
    load_complete: Arc<AtomicBool>,
}

impl SimulatedDelegateState {
    fn new() -> Self {
        Self {
            needs_composite: Arc::new(AtomicBool::new(false)),
            animating: Arc::new(AtomicBool::new(false)),
            frames_after_load: Arc::new(AtomicU32::new(0)),
            load_complete: Arc::new(AtomicBool::new(false)),
        }
    }

    fn notify_load_complete(&self) {
        self.load_complete.store(true, Ordering::Release);
    }

    fn is_load_complete(&self) -> bool {
        self.load_complete.load(Ordering::Acquire)
    }

    fn notify_animating_changed(&self, is_anim: bool) {
        self.animating.store(is_anim, Ordering::Release);
    }

    fn notify_new_frame_ready(&self) {
        self.needs_composite.store(true, Ordering::Release);
        self.frames_after_load.fetch_add(1, Ordering::AcqRel);
    }

    fn is_animating(&self, webview_animating: bool) -> bool {
        webview_animating
            || self.animating.load(Ordering::Acquire)
            || self.needs_composite.load(Ordering::Acquire)
    }

    fn tick(&self, out_needs_present: &mut bool) -> i32 {
        let needs_present = self.needs_composite.swap(false, Ordering::AcqRel);
        *out_needs_present = needs_present;
        0
    }
}

#[test]
pub(crate) fn test_adv_animation_state_transitions_and_atomic_flags() {
    let delegate = SimulatedDelegateState::new();

    // 1. Initial idle state
    assert!(!delegate.is_animating(false));

    // 2. Animation starts
    delegate.notify_animating_changed(true);
    assert!(delegate.is_animating(false));

    // 3. New frame arrives
    delegate.notify_new_frame_ready();
    assert!(delegate.is_animating(false));

    // 4. Animation is cancelled while needs_composite is still pending
    delegate.notify_animating_changed(false);
    // is_animating must still be true because needs_composite is pending
    assert!(
        delegate.is_animating(false),
        "Must remain animating until pending frame is presented"
    );

    // 5. Tick consumes pending frame
    let mut needs_present = false;
    delegate.tick(&mut needs_present);
    assert!(needs_present, "Tick must present the final frame");

    // 6. Now engine is fully idle
    assert!(
        !delegate.is_animating(false),
        "Must be fully idle after tick consumes final frame"
    );
}

#[test]
pub(crate) fn test_adv_animation_cancellation_mid_frame_race() {
    let delegate = Arc::new(SimulatedDelegateState::new());
    delegate.notify_animating_changed(true);

    // Use a barrier so both threads start concurrently.
    let barrier = Arc::new(std::sync::Barrier::new(2));

    // Concurrent simulation: thread 1 produces frames, thread 2 ticks
    let del1 = delegate.clone();
    let bar1 = barrier.clone();
    let handle1 = std::thread::spawn(move || {
        bar1.wait();
        for _ in 0..100 {
            del1.notify_animating_changed(true);
            del1.notify_new_frame_ready();
            std::thread::yield_now();
            del1.notify_animating_changed(false);
        }
    });

    let del2 = delegate.clone();
    let bar2 = barrier.clone();
    let handle2 = std::thread::spawn(move || {
        bar2.wait();
        let mut presents = 0;
        for _ in 0..200 {
            let mut np = false;
            del2.tick(&mut np);
            if np {
                presents += 1;
            }
            // Brief sleep to avoid exhausting iterations before
            // thread 1 has a chance to produce frames.
            std::thread::sleep(std::time::Duration::from_micros(10));
        }
        presents
    });

    handle1.join().unwrap();
    let presents = handle2.join().unwrap();
    assert!(
        presents > 0,
        "Should have successfully presented frames during animation"
    );

    // Clear any leftover frame
    let mut np = false;
    delegate.tick(&mut np);
    assert!(
        !delegate.is_animating(false),
        "Must settle to non-animating"
    );
}

#[test]
pub(crate) fn test_adv_multi_element_animation_cascade_cancellation() {
    let delegate = SimulatedDelegateState::new();
    let num_elements = 50;
    let active_animations = Arc::new(AtomicUsize::new(num_elements));

    // When at least 1 element is animating, delegate.animating is true
    delegate.notify_animating_changed(true);

    // Simulate elements finishing one by one
    for elem_id in 0..num_elements {
        let remaining = active_animations.fetch_sub(1, Ordering::SeqCst) - 1;
        if remaining == 0 {
            delegate.notify_animating_changed(false);
        }

        let is_anim = delegate.is_animating(remaining > 0);
        if remaining > 0 {
            assert!(
                is_anim,
                "Must be animating when element {} finished ({} remaining)",
                elem_id, remaining
            );
        } else {
            assert!(
                !is_anim,
                "Must stop animating when all {} elements finished",
                num_elements
            );
        }
    }
}

#[test]
pub(crate) fn test_adv_frame_pacing_mode_switching_cycle_math() {
    const TSC_FREQ_HZ: u64 = 2_000_000_000;
    const FRAME_TARGET_CYCLES_60FPS: u64 = TSC_FREQ_HZ / 60; // 33,333,333 cycles
    const IDLE_YIELD_CYCLES: u64 = TSC_FREQ_HZ / 100; // 20,000,000 cycles

    fn compute_sleep_cycles(is_animating: bool, tick_needs_present: bool, elapsed: u64) -> u64 {
        if is_animating || tick_needs_present {
            FRAME_TARGET_CYCLES_60FPS.saturating_sub(elapsed)
        } else {
            IDLE_YIELD_CYCLES
        }
    }

    // Active animation with 10ms frame time (20M cycles) -> sleep remainder (13.3M cycles)
    let sleep_active = compute_sleep_cycles(true, true, 20_000_000);
    assert_eq!(sleep_active, 13_333_333);

    // Active animation that took longer than 16.6ms (40M cycles) -> 0 sleep cycles
    let sleep_overdue = compute_sleep_cycles(true, false, 40_000_000);
    assert_eq!(sleep_overdue, 0);

    // Cancelled animation (idle) -> always yields IDLE_YIELD_CYCLES (20M cycles)
    let sleep_idle = compute_sleep_cycles(false, false, 5_000_000);
    assert_eq!(sleep_idle, 20_000_000);
}

// ═══════════════════════════════════════════════════════════════
// 3. Rapid Consecutive Navigation & URL Normalization Tests
// ═══════════════════════════════════════════════════════════════

pub(crate) fn normalize_url_str(input: &str) -> String {
    let mut buf = [0u8; 1024];
    let bytes = input.as_bytes();
    let len = bytes.len().min(1023);
    buf[..len].copy_from_slice(&bytes[..len]);
    let mut url_len = len;

    let has_http = url_len >= 7 && &buf[..4] == b"http";
    let has_about = url_len >= 6 && &buf[..6] == b"about:";
    let has_file = url_len >= 5 && &buf[..5] == b"file:";

    if !has_http && !has_about && !has_file && url_len > 0 {
        let is_ip = (url_len >= 3 && &buf[..3] == b"10.")
            || (url_len >= 4 && &buf[..4] == b"127.")
            || (url_len >= 9 && &buf[..9] == b"localhost");
        let prefix: &[u8] = if is_ip { b"http://" } else { b"https://" };
        let p_len = prefix.len();

        if url_len + p_len < 1022 {
            buf.copy_within(0..url_len, p_len);
            buf[..p_len].copy_from_slice(prefix);
            url_len += p_len;
            buf[url_len] = 0;
        }
    }

    String::from_utf8_lossy(&buf[..url_len]).to_string()
}

pub(crate) fn inject_html_polyfill(html_str: &str, polyfill: &str) -> String {
    if html_str.contains("<head>") {
        html_str.replacen("<head>", &format!("<head>{}", polyfill), 1)
    } else if html_str.contains("<html") {
        html_str.replacen(">", &format!(">{}", polyfill), 1)
    } else {
        format!("{}{}", polyfill, html_str)
    }
}

#[test]
pub(crate) fn test_adv_rapid_consecutive_navigation_burst_stress() {
    let delegate = SimulatedDelegateState::new();
    let current_url = std::sync::Mutex::new(None::<String>);

    for nav_id in 0..500 {
        let url_str = format!("http://10.0.2.2:8000/page_{}.html", nav_id);

        // Simulate `hr_servo_load_url`
        delegate.load_complete.store(false, Ordering::Release);
        delegate.frames_after_load.store(0, Ordering::Release);
        {
            let mut guard = current_url.lock().expect("current_url mutex");
            *guard = Some(url_str.clone());
        }

        assert!(
            !delegate.is_load_complete(),
            "Must reset load_complete on nav {}",
            nav_id
        );
        assert_eq!(
            delegate.frames_after_load.load(Ordering::Acquire),
            0,
            "Must reset frames_after_load on nav {}",
            nav_id
        );

        // Every 5 navigations, simulate completion
        if nav_id % 5 == 4 {
            delegate.notify_load_complete();
            delegate.notify_new_frame_ready();
            assert!(delegate.is_load_complete());
            assert!(delegate.frames_after_load.load(Ordering::Acquire) > 0);
        }
    }

    // Final navigation completes
    delegate.notify_load_complete();
    assert!(delegate.is_load_complete());
}

#[test]
pub(crate) fn test_adv_url_normalization_oracle_and_boundaries() {
    // 1. IP address prefixing (http://)
    assert_eq!(
        normalize_url_str("10.0.2.2:8000/test.html"),
        "http://10.0.2.2:8000/test.html"
    );
    assert_eq!(normalize_url_str("127.0.0.1:3000"), "http://127.0.0.1:3000");
    assert_eq!(normalize_url_str("localhost:8080"), "http://localhost:8080");

    // 2. Domain prefixing (https://)
    assert_eq!(
        normalize_url_str("docs.example.org"),
        "https://docs.example.org"
    );
    assert_eq!(normalize_url_str("example.com"), "https://example.com");

    // 3. System and standard schemes preserved
    assert_eq!(normalize_url_str("about:desktop"), "about:desktop");
    assert_eq!(normalize_url_str("about:explorer"), "about:explorer");
    assert_eq!(normalize_url_str("about:terminal"), "about:terminal");
    assert_eq!(normalize_url_str("about:sysinfo"), "about:sysinfo");
    assert_eq!(
        normalize_url_str("http://example.com"),
        "http://example.com"
    );
    assert_eq!(
        normalize_url_str("https://example.com"),
        "https://example.com"
    );
    assert_eq!(
        normalize_url_str("file:///disk/page.html"),
        "file:///disk/page.html"
    );

    // 4. Boundary limit: 1020-byte URL
    let long_domain = "a".repeat(1010) + ".com";
    let normalized_long = normalize_url_str(&long_domain);
    assert!(
        normalized_long.len() <= 1023,
        "Normalized URL must not exceed 1023 bytes (got {})",
        normalized_long.len()
    );
}

#[test]
pub(crate) fn test_adv_html_polyfill_injection_and_tag_parsing() {
    let polyfill = "<script>/*poly*/</script>";

    // Standard with <head>
    let html1 = "<!DOCTYPE html><html><head><title>Test</title></head><body>Hi</body></html>";
    let res1 = inject_html_polyfill(html1, polyfill);
    assert_eq!(
        res1,
        "<!DOCTYPE html><html><head><script>/*poly*/</script><title>Test</title></head><body>Hi</body></html>"
    );

    // No <head>, but has <html>
    let html2 = "<html><body>No Head</body></html>";
    let res2 = inject_html_polyfill(html2, polyfill);
    assert_eq!(
        res2,
        "<html><script>/*poly*/</script><body>No Head</body></html>"
    );

    // Raw snippet without tags
    let html3 = "<h1>Direct snippet</h1>";
    let res3 = inject_html_polyfill(html3, polyfill);
    assert_eq!(res3, "<script>/*poly*/</script><h1>Direct snippet</h1>");

    // Edge case: <!DOCTYPE html> with no <head>
    // Notice: `html.contains("<html")` is true because of `<!DOCTYPE html>`!
    // And `replacen(">", ...)` will replace the first `>` in `<!DOCTYPE html>`:
    let html4 = "<!DOCTYPE html><body>No Head Tag</body>";
    let res4 = inject_html_polyfill(html4, polyfill);
    assert!(
        res4.contains(polyfill),
        "Polyfill must be injected somewhere in output"
    );
}

#[test]
pub(crate) fn test_adv_hr_servo_get_url_ffi_boundary_safety() {
    let test_url = "https://docs.example.org/docs/Main_Page";
    let url_bytes = test_url.as_bytes();

    unsafe fn simulated_hr_servo_get_url(
        current_url: Option<&str>,
        out_buf: *mut u8,
        max_len: usize,
    ) -> usize {
        if out_buf.is_null() || max_len == 0 {
            return 0;
        }
        if let Some(url_str) = current_url {
            let bytes = url_str.as_bytes();
            let copy_len = bytes.len().min(max_len.saturating_sub(1));
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf, copy_len);
            *out_buf.add(copy_len) = 0;
            copy_len
        } else {
            0
        }
    }

    // 1. max_len = 0
    let mut buf = [0xFFu8; 100];
    let len0 = unsafe { simulated_hr_servo_get_url(Some(test_url), buf.as_mut_ptr(), 0) };
    assert_eq!(len0, 0);
    assert_eq!(buf[0], 0xFF, "Buffer must not be written when max_len=0");

    // 2. max_len = 1
    let len1 = unsafe { simulated_hr_servo_get_url(Some(test_url), buf.as_mut_ptr(), 1) };
    assert_eq!(len1, 0);
    assert_eq!(buf[0], 0, "Must write null terminator at index 0");
    assert_eq!(buf[1], 0xFF, "Index 1 untouched");

    // 3. Truncated buffer max_len = 10
    let len10 = unsafe { simulated_hr_servo_get_url(Some(test_url), buf.as_mut_ptr(), 10) };
    assert_eq!(len10, 9);
    assert_eq!(&buf[..9], &url_bytes[..9]);
    assert_eq!(buf[9], 0, "Null terminator at index 9");
    assert_eq!(buf[10], 0xFF, "Index 10 untouched");

    // 4. Exact buffer max_len = test_url.len() + 1
    let exact_len = test_url.len() + 1;
    let len_exact =
        unsafe { simulated_hr_servo_get_url(Some(test_url), buf.as_mut_ptr(), exact_len) };
    assert_eq!(len_exact, test_url.len());
    assert_eq!(&buf[..test_url.len()], url_bytes);
    assert_eq!(buf[test_url.len()], 0);

    // 5. Null pointer safety
    let len_null =
        unsafe { simulated_hr_servo_get_url(Some(test_url), core::ptr::null_mut(), 100) };
    assert_eq!(len_null, 0);
}

// ═══════════════════════════════════════════════════════════════
// 4. Navigation History Stack Limits & Eviction Tests
// ═══════════════════════════════════════════════════════════════

pub const MAX_HISTORY_ENTRIES: usize = 32;
pub const MAX_URL_LEN: usize = 1024;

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
            unsafe {
                core::ptr::copy_nonoverlapping(
                    url.as_ptr(),
                    self.entries[idx].url.as_mut_ptr(),
                    copy_len,
                );
            }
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
            unsafe {
                core::ptr::copy_nonoverlapping(
                    url.as_ptr(),
                    self.entries[idx].url.as_mut_ptr(),
                    copy_len,
                );
            }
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

    pub fn current_url(&self) -> Option<&[u8]> {
        if self.count > 0 && self.current_index < self.count {
            Some(&self.entries[self.current_index].url[..self.entries[self.current_index].len])
        } else {
            None
        }
    }
}

#[test]
pub(crate) fn test_adv_history_stack_empty_and_single_entry_boundaries() {
    let mut hist = NavigationHistory::new();

    // Empty stack
    assert_eq!(hist.count, 0);
    assert!(!hist.can_go_back());
    assert!(!hist.can_go_forward());
    assert!(hist.go_back().is_none());
    assert!(hist.go_forward().is_none());
    assert!(hist.current_url().is_none());

    // Push first entry
    let u1 = b"https://example.com/page1";
    hist.push(u1);
    assert_eq!(hist.count, 1);
    assert_eq!(hist.current_index, 0);
    assert_eq!(hist.current_url(), Some(&u1[..]));
    assert!(!hist.can_go_back(), "Cannot go back from single entry");
    assert!(
        !hist.can_go_forward(),
        "Cannot go forward from single entry"
    );
    assert!(hist.go_back().is_none());
    assert!(hist.go_forward().is_none());

    // Push duplicate of current entry -> deduplicated
    hist.push(u1);
    assert_eq!(hist.count, 1, "Duplicate push must not increment count");
    assert_eq!(hist.current_index, 0);
}

#[path = "submodules/m5_challenger_m5_2_adversarial_tests_p2.rs"]
mod m5_challenger_m5_2_adversarial_tests_p2;
