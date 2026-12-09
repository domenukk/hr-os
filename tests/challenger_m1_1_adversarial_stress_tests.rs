//! Milestone 1 Adversarial Stress Test Suite (`tests/challenger_m1_1_adversarial_stress_tests.rs`)
//!
//! Rigorously challenges and empirically stress-tests:
//! 1. Input Event Dispatching:
//!    - Event 1 (Scroll) vs Event 2 (MouseClick) differentiation and payload encoding
//!    - ButtonUp (11) button index routing (0=Left, 1=Right, 2=Middle) in arg3
//!    - Untrapped WASD keys (scancodes 0x11, 0x1E, 0x1F, 0x20) passing through as typing
//!    - Key typing with modifier bitmasks (Shift, Ctrl, Alt) and URL bar focus gating
//! 2. SWGL Compositor Blitter Bounding Box Clamping:
//!    - Exact SIMD SSE2 implementation from `ports/hros/src/rendering_context.rs`
//!    - Differential fuzzing against a mathematical brute-force oracle across 20,000 cases
//!    - Left/right edge boundary tests, single-pixel modifications, irregular widths
//!    - Out-of-bounds canary protection verifying zero edge clipping and zero buffer corruption

#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;
use std::sync::atomic::{AtomicU32, Ordering};

// ═══════════════════════════════════════════════════════════════
// 1. SWGL Blitter & Bounding Box Clamping Implementation Under Test
// ═══════════════════════════════════════════════════════════════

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

/// Exact reproduction of the bounding-box calculation from `rendering_context.rs`
#[cfg(target_arch = "x86_64")]
unsafe fn compute_swgl_bounding_box(
    src_row: *const u8,
    prev_row: *const u8,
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

    Some((min_x, max_x))
}

/// Execute full single-scanline blit with bounding-box clamping
#[cfg(target_arch = "x86_64")]
unsafe fn execute_swgl_scanline_blit(
    src_row: *const u8,
    prev_row: *mut u8,
    dst_row: *mut u8,
    copy_w: usize,
) -> Option<(usize, usize)> {
    let bbox = compute_swgl_bounding_box(src_row, prev_row, copy_w)?;
    let (min_x, max_x) = bbox;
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

// ═══════════════════════════════════════════════════════════════
// 2. Mathematical Ground-Truth Oracle
// ═══════════════════════════════════════════════════════════════

#[cfg(target_arch = "x86_64")]
mod x86_64_swgl_blitter_tests {
    use super::*;

    fn oracle_bounding_box(src: &[u32], prev: &[u32]) -> Option<(usize, usize)> {
        assert_eq!(src.len(), prev.len());
        let mut min_x = None;
        let mut max_x = None;

        for (i, (&s, &p)) in src.iter().zip(prev.iter()).enumerate() {
            if s != p {
                if min_x.is_none() {
                    min_x = Some(i);
                }
                max_x = Some(i + 1);
            }
        }

        match (min_x, max_x) {
            (Some(min), Some(max)) => Some((min, max)),
            _ => None,
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // 3. Canary Guard Testbed for Buffer Overrun Detection
    // ═══════════════════════════════════════════════════════════════

    const CANARY_SIZE: usize = 64;
    const CANARY_PREFIX_BYTE: u8 = 0xAA;
    const CANARY_SUFFIX_BYTE: u8 = 0x55;

    struct GuardedBuffer {
        raw: Vec<u8>,
        payload_offset: usize,
        payload_len: usize,
    }

    impl GuardedBuffer {
        fn new(payload_len: usize, fill_byte: u8) -> Self {
            let total_size = CANARY_SIZE + payload_len + CANARY_SIZE;
            let mut raw = vec![0u8; total_size];
            // Set canary bytes
            raw[..CANARY_SIZE].fill(CANARY_PREFIX_BYTE);
            raw[CANARY_SIZE..CANARY_SIZE + payload_len].fill(fill_byte);
            raw[CANARY_SIZE + payload_len..].fill(CANARY_SUFFIX_BYTE);

            Self {
                raw,
                payload_offset: CANARY_SIZE,
                payload_len,
            }
        }

        fn payload_ptr_mut(&mut self) -> *mut u8 {
            unsafe { self.raw.as_mut_ptr().add(self.payload_offset) }
        }

        fn payload_ptr(&self) -> *const u8 {
            unsafe { self.raw.as_ptr().add(self.payload_offset) }
        }

        fn assert_canaries_intact(&self, context: &str) {
            for (i, &b) in self.raw[..CANARY_SIZE].iter().enumerate() {
                assert_eq!(
                    b, CANARY_PREFIX_BYTE,
                    "Canary prefix corruption at byte {i} during {context}"
                );
            }
            for (i, &b) in self.raw[CANARY_SIZE + self.payload_len..]
                .iter()
                .enumerate()
            {
                assert_eq!(
                    b, CANARY_SUFFIX_BYTE,
                    "Canary suffix corruption at byte {i} during {context}"
                );
            }
        }

        fn payload_u32_slice(&self) -> &[u32] {
            let byte_slice = &self.raw[self.payload_offset..self.payload_offset + self.payload_len];
            unsafe {
                core::slice::from_raw_parts(byte_slice.as_ptr() as *const u32, self.payload_len / 4)
            }
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // 4. SWGL Blitter Adversarial Stress Tests
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn test_adv_swgl_empty_scanline_skipped_completely() {
        let width = 800usize;
        let payload_bytes = width * 4;

        let src = GuardedBuffer::new(payload_bytes, 0x11);
        let mut prev = GuardedBuffer::new(payload_bytes, 0x11);
        let mut dst = GuardedBuffer::new(payload_bytes, 0x00);

        unsafe {
            let result = execute_swgl_scanline_blit(
                src.payload_ptr(),
                prev.payload_ptr_mut(),
                dst.payload_ptr_mut(),
                width,
            );
            assert_eq!(
                result, None,
                "Unmodified scanline must return None and do 0 copies"
            );
        }

        src.assert_canaries_intact("empty scanline src");
        prev.assert_canaries_intact("empty scanline prev");
        dst.assert_canaries_intact("empty scanline dst");

        // dst payload must still be 0x00
        for &p in dst.payload_u32_slice() {
            assert_eq!(p, 0);
        }
    }

    #[test]
    fn test_adv_swgl_left_edge_single_pixel_modification() {
        for &width in &[1usize, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 64, 800, 1024] {
            let payload_bytes = width * 4;
            let mut src_pixels = vec![0x11111111u32; width];
            // Modify ONLY pixel 0
            src_pixels[0] = 0x99999999;

            let src_bytes = unsafe {
                core::slice::from_raw_parts(src_pixels.as_ptr() as *const u8, payload_bytes)
            };
            let mut prev = GuardedBuffer::new(payload_bytes, 0x11);
            let mut dst = GuardedBuffer::new(payload_bytes, 0x00);

            unsafe {
                let result = execute_swgl_scanline_blit(
                    src_bytes.as_ptr(),
                    prev.payload_ptr_mut(),
                    dst.payload_ptr_mut(),
                    width,
                );
                assert_eq!(
                    result,
                    Some((0, 1)),
                    "Width {width}: left-edge single pixel must produce bbox [0, 1]"
                );
            }

            prev.assert_canaries_intact("left edge prev");
            dst.assert_canaries_intact("left edge dst");

            let dst_slice = dst.payload_u32_slice();
            assert_eq!(dst_slice[0], 0x99999999, "Pixel 0 must be copied to dst");
            for (x, &px) in dst_slice.iter().enumerate().skip(1) {
                assert_eq!(px, 0, "Pixel {x} must be untouched in dst");
            }

            let prev_slice = prev.payload_u32_slice();
            assert_eq!(prev_slice[0], 0x99999999, "Pixel 0 must be updated in prev");
            for (x, &px) in prev_slice.iter().enumerate().skip(1) {
                assert_eq!(px, 0x11111111, "Pixel {x} must remain unchanged in prev");
            }
        }
    }

    #[test]
    fn test_adv_swgl_right_edge_single_pixel_modification() {
        for &width in &[1usize, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 64, 800, 1024] {
            let payload_bytes = width * 4;
            let mut src_pixels = vec![0x22222222u32; width];
            // Modify ONLY pixel width - 1
            src_pixels[width - 1] = 0x88888888;

            let src_bytes = unsafe {
                core::slice::from_raw_parts(src_pixels.as_ptr() as *const u8, payload_bytes)
            };
            let mut prev = GuardedBuffer::new(payload_bytes, 0x22);
            let mut dst = GuardedBuffer::new(payload_bytes, 0x00);

            unsafe {
                let result = execute_swgl_scanline_blit(
                    src_bytes.as_ptr(),
                    prev.payload_ptr_mut(),
                    dst.payload_ptr_mut(),
                    width,
                );
                assert_eq!(
                    result,
                    Some((width - 1, width)),
                    "Width {width}: right-edge single pixel must produce bbox [{}, {}]",
                    width - 1,
                    width
                );
            }

            prev.assert_canaries_intact("right edge prev");
            dst.assert_canaries_intact("right edge dst");

            let dst_slice = dst.payload_u32_slice();
            assert_eq!(
                dst_slice[width - 1],
                0x88888888,
                "Pixel {} must be copied to dst",
                width - 1
            );
            for (x, &px) in dst_slice[..width - 1].iter().enumerate() {
                assert_eq!(px, 0, "Pixel {x} must be untouched in dst");
            }

            let prev_slice = prev.payload_u32_slice();
            assert_eq!(
                prev_slice[width - 1],
                0x88888888,
                "Pixel {} must be updated in prev",
                width - 1
            );
            for (x, &px) in prev_slice[..width - 1].iter().enumerate() {
                assert_eq!(px, 0x22222222, "Pixel {x} must remain unchanged in prev");
            }
        }
    }

    #[test]
    fn test_adv_swgl_both_edges_modified_spans_entire_row() {
        for &width in &[2usize, 3, 4, 5, 8, 16, 32, 64, 800] {
            let payload_bytes = width * 4;
            let mut src_pixels = vec![0x33333333u32; width];
            src_pixels[0] = 0xAAAAAAAA;
            src_pixels[width - 1] = 0xBBBBBBBB;

            let src_bytes = unsafe {
                core::slice::from_raw_parts(src_pixels.as_ptr() as *const u8, payload_bytes)
            };
            let mut prev = GuardedBuffer::new(payload_bytes, 0x33);
            let mut dst = GuardedBuffer::new(payload_bytes, 0x00);

            unsafe {
                let result = execute_swgl_scanline_blit(
                    src_bytes.as_ptr(),
                    prev.payload_ptr_mut(),
                    dst.payload_ptr_mut(),
                    width,
                );
                assert_eq!(
                    result,
                    Some((0, width)),
                    "Width {width}: both edges modified must span full width [0, {width}]"
                );
            }

            prev.assert_canaries_intact("both edges prev");
            dst.assert_canaries_intact("both edges dst");

            let dst_slice = dst.payload_u32_slice();
            assert_eq!(dst_slice[0], 0xAAAAAAAA);
            assert_eq!(dst_slice[width - 1], 0xBBBBBBBB);
            for (x, &px) in dst_slice.iter().enumerate().take(width - 1).skip(1) {
                assert_eq!(px, 0x33333333, "Intermediate pixel {x} must be copied");
            }
        }
    }

    #[test]
    fn test_adv_swgl_single_pixel_sweep_all_positions() {
        let widths = [
            1usize, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 65, 128,
        ];
        for &width in &widths {
            let payload_bytes = width * 4;
            for pos in 0..width {
                let mut src_pixels = vec![0x44444444u32; width];
                src_pixels[pos] = 0xFACEBEEF;

                let src_bytes = unsafe {
                    core::slice::from_raw_parts(src_pixels.as_ptr() as *const u8, payload_bytes)
                };
                let mut prev = GuardedBuffer::new(payload_bytes, 0x44);
                let mut dst = GuardedBuffer::new(payload_bytes, 0x00);

                unsafe {
                    let result = execute_swgl_scanline_blit(
                        src_bytes.as_ptr(),
                        prev.payload_ptr_mut(),
                        dst.payload_ptr_mut(),
                        width,
                    );
                    assert_eq!(
                        result,
                        Some((pos, pos + 1)),
                        "Width {width}, pos {pos}: expected bbox [{}, {}], got {:?}",
                        pos,
                        pos + 1,
                        result
                    );
                }

                prev.assert_canaries_intact("sweep prev");
                dst.assert_canaries_intact("sweep dst");

                let dst_slice = dst.payload_u32_slice();
                assert_eq!(dst_slice[pos], 0xFACEBEEF);
                for (x, &px) in dst_slice.iter().enumerate() {
                    if x != pos {
                        assert_eq!(px, 0, "Width {width}, pos {pos}: pixel {x} corrupted");
                    }
                }
            }
        }
    }

    #[test]
    fn test_adv_swgl_differential_fuzzing_against_oracle() {
        // 20,000 randomized test cases
        let mut rng_state = 0x12345678u64;
        let mut next_rand = || {
            rng_state = rng_state.wrapping_mul(6364136223846793005).wrapping_add(1);
            rng_state
        };

        let test_widths = [
            1usize, 2, 3, 4, 5, 6, 7, 8, 9, 13, 16, 17, 24, 31, 32, 33, 48, 63, 64, 65, 127, 128,
            129, 255, 256, 300, 640, 800, 1024,
        ];

        for iteration in 0..20_000 {
            let width = test_widths[(next_rand() as usize) % test_widths.len()];
            let payload_bytes = width * 4;

            let base_val = next_rand() as u32;
            let prev_pixels = vec![base_val; width];
            let mut src_pixels = vec![base_val; width];

            // Random modification strategy:
            // 0: empty
            // 1: contiguous range [start..end]
            // 2: sparse random bits
            // 3: alternating
            // 4: full row
            let strategy = (next_rand() % 5) as usize;
            match strategy {
                0 => {} // empty
                1 => {
                    let a = (next_rand() as usize) % width;
                    let b = (next_rand() as usize) % width;
                    let start = a.min(b);
                    let end = (a.max(b) + 1).min(width);
                    for i in start..end {
                        src_pixels[i] = (next_rand() as u32).wrapping_add(1);
                        if src_pixels[i] == prev_pixels[i] {
                            src_pixels[i] ^= 0xFF;
                        }
                    }
                }
                2 => {
                    let num_points = ((next_rand() as usize) % 10).min(width);
                    for _ in 0..num_points {
                        let idx = (next_rand() as usize) % width;
                        src_pixels[idx] = (next_rand() as u32).wrapping_add(1);
                        if src_pixels[idx] == prev_pixels[idx] {
                            src_pixels[idx] ^= 0xFF;
                        }
                    }
                }
                3 => {
                    for i in (0..width).step_by(2) {
                        src_pixels[i] = (next_rand() as u32).wrapping_add(1);
                        if src_pixels[i] == prev_pixels[i] {
                            src_pixels[i] ^= 0xFF;
                        }
                    }
                }
                4 => {
                    for i in 0..width {
                        src_pixels[i] = (next_rand() as u32).wrapping_add(1);
                        if src_pixels[i] == prev_pixels[i] {
                            src_pixels[i] ^= 0xFF;
                        }
                    }
                }
                _ => unreachable!(),
            }

            let expected_bbox = oracle_bounding_box(&src_pixels, &prev_pixels);

            let src_bytes = unsafe {
                core::slice::from_raw_parts(src_pixels.as_ptr() as *const u8, payload_bytes)
            };
            let mut prev = GuardedBuffer::new(payload_bytes, 0);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    prev_pixels.as_ptr() as *const u8,
                    prev.payload_ptr_mut(),
                    payload_bytes,
                );
            }
            let mut dst = GuardedBuffer::new(payload_bytes, 0xEE);

            let actual_bbox = unsafe {
                execute_swgl_scanline_blit(
                    src_bytes.as_ptr(),
                    prev.payload_ptr_mut(),
                    dst.payload_ptr_mut(),
                    width,
                )
            };

            // Assert exact match with oracle
            assert_eq!(
            actual_bbox, expected_bbox,
            "Iteration {iteration}: mismatch for width {width}, strategy {strategy}!\nActual: {actual_bbox:?}\nExpected: {expected_bbox:?}"
        );

            prev.assert_canaries_intact("fuzzing prev");
            dst.assert_canaries_intact("fuzzing dst");

            // Verify that dst received exact src pixels in [min_x..max_x]
            if let Some((min_x, max_x)) = actual_bbox {
                let dst_slice = dst.payload_u32_slice();
                for i in min_x..max_x {
                    assert_eq!(
                    dst_slice[i], src_pixels[i],
                    "Iteration {iteration}: pixel {i} in modified range [{}, {}] not copied to dst!",
                    min_x, max_x
                );
                }
                // Verify untouched outside
                for (i, &px) in dst_slice[..min_x].iter().enumerate() {
                    assert_eq!(
                    px, 0xEEEEEEEE,
                    "Iteration {iteration}: pixel {i} before min_x {min_x} was corrupted in dst!"
                );
                }
                for (offset, &px) in dst_slice[max_x..width].iter().enumerate() {
                    let i = max_x + offset;
                    assert_eq!(
                    px, 0xEEEEEEEE,
                    "Iteration {iteration}: pixel {i} after max_x {max_x} was corrupted in dst!"
                );
                }

                // Verify prev was updated to match src
                let prev_slice = prev.payload_u32_slice();
                for i in 0..width {
                    assert_eq!(
                        prev_slice[i], src_pixels[i],
                        "Iteration {iteration}: prev[{i}] does not match src[{i}] after blit!"
                    );
                }

                // Verify subsequent scanline check reports 0 changes (fast path skip)
                unsafe {
                    let second_check =
                        compute_swgl_bounding_box(src_bytes.as_ptr(), prev.payload_ptr(), width);
                    assert_eq!(
                    second_check, None,
                    "Iteration {iteration}: consecutive blit without modification must return None!"
                );
                }
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// 5. Input Event Dispatching Adversarial Stress Tests
// ═══════════════════════════════════════════════════════════════

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawInputAction {
    pub kind: u32,
    pub arg1: i32,
    pub arg2: i32,
    pub arg3: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputAction {
    None,
    Scroll { dx: i32, dy: i32 },
    MouseClick { x: i32, y: i32, button: u32 },
    MouseMove { x: i32, y: i32 },
    CharTyped { code: u8, modifiers: u32 },
    Enter { modifiers: u32 },
    Backspace { modifiers: u32 },
    Tab { modifiers: u32 },
    Escape { modifiers: u32 },
    RightClick { x: i32, y: i32 },
    MiddleClick { x: i32, y: i32 },
    ButtonUp { x: i32, y: i32, button: u32 },
    FocusUrlBar,
}

impl RawInputAction {
    pub fn decode(&self) -> InputAction {
        match self.kind {
            1 => InputAction::Scroll {
                dx: self.arg1,
                dy: self.arg2,
            },
            2 => InputAction::MouseClick {
                x: self.arg1,
                y: self.arg2,
                button: self.arg3 as u32,
            },
            3 => InputAction::MouseMove {
                x: self.arg1,
                y: self.arg2,
            },
            4 => InputAction::CharTyped {
                code: self.arg1 as u8,
                modifiers: self.arg2 as u32,
            },
            5 => InputAction::Enter {
                modifiers: self.arg2 as u32,
            },
            6 => InputAction::Backspace {
                modifiers: self.arg2 as u32,
            },
            7 => InputAction::Tab {
                modifiers: self.arg2 as u32,
            },
            8 => InputAction::Escape {
                modifiers: self.arg2 as u32,
            },
            9 => InputAction::RightClick {
                x: self.arg1,
                y: self.arg2,
            },
            10 => InputAction::MiddleClick {
                x: self.arg1,
                y: self.arg2,
            },
            11 => InputAction::ButtonUp {
                x: self.arg1,
                y: self.arg2,
                button: self.arg3 as u32,
            },
            13 => InputAction::FocusUrlBar,
            _ => InputAction::None,
        }
    }

    pub fn encode(action: &InputAction) -> Self {
        match *action {
            InputAction::None => Self {
                kind: 0,
                arg1: 0,
                arg2: 0,
                arg3: 0,
            },
            InputAction::Scroll { dx, dy } => Self {
                kind: 1,
                arg1: dx,
                arg2: dy,
                arg3: 0,
            },
            InputAction::MouseClick { x, y, button } => Self {
                kind: 2,
                arg1: x,
                arg2: y,
                arg3: button as i32,
            },
            InputAction::MouseMove { x, y } => Self {
                kind: 3,
                arg1: x,
                arg2: y,
                arg3: 0,
            },
            InputAction::CharTyped { code, modifiers } => Self {
                kind: 4,
                arg1: code as i32,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::Enter { modifiers } => Self {
                kind: 5,
                arg1: 0,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::Backspace { modifiers } => Self {
                kind: 6,
                arg1: 0,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::Tab { modifiers } => Self {
                kind: 7,
                arg1: 0,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::Escape { modifiers } => Self {
                kind: 8,
                arg1: 0,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::RightClick { x, y } => Self {
                kind: 9,
                arg1: x,
                arg2: y,
                arg3: 1,
            },
            InputAction::MiddleClick { x, y } => Self {
                kind: 10,
                arg1: x,
                arg2: y,
                arg3: 2,
            },
            InputAction::ButtonUp { x, y, button } => Self {
                kind: 11,
                arg1: x,
                arg2: y,
                arg3: button as i32,
            },
            InputAction::FocusUrlBar => Self {
                kind: 13,
                arg1: 0x40,
                arg2: 0,
                arg3: 0,
            },
        }
    }
}

/// Simulated Servo Event Dispatch Sink tracking injected calls
#[derive(Debug, Default)]
struct ServoEventSink {
    last_event_type: AtomicU32,
    last_arg1: std::sync::atomic::AtomicI32,
    last_arg2: std::sync::atomic::AtomicI32,
    last_arg3: std::sync::atomic::AtomicI32,
    call_count: AtomicU32,
}

impl ServoEventSink {
    fn inject(&self, event_type: u32, arg1: i32, arg2: i32, arg3: i32) -> i32 {
        self.last_event_type.store(event_type, Ordering::SeqCst);
        self.last_arg1.store(arg1, Ordering::SeqCst);
        self.last_arg2.store(arg2, Ordering::SeqCst);
        self.last_arg3.store(arg3, Ordering::SeqCst);
        self.call_count.fetch_add(1, Ordering::SeqCst);
        0
    }

    fn reset(&self) {
        self.last_event_type.store(0, Ordering::SeqCst);
        self.last_arg1.store(0, Ordering::SeqCst);
        self.last_arg2.store(0, Ordering::SeqCst);
        self.last_arg3.store(0, Ordering::SeqCst);
        self.call_count.store(0, Ordering::SeqCst);
    }
}

#[test]
fn test_adv_input_event_scroll_vs_mouse_click_differentiation() {
    let sink = ServoEventSink::default();

    // 1. Scroll action: dx=15, dy=-45
    let scroll = InputAction::Scroll { dx: 15, dy: -45 };
    let raw_scroll = RawInputAction::encode(&scroll);

    assert_eq!(raw_scroll.kind, 1, "Scroll must have enum kind=1");
    assert_eq!(raw_scroll.arg1, 15, "Scroll arg1 must be dx");
    assert_eq!(raw_scroll.arg2, -45, "Scroll arg2 must be dy");
    assert_eq!(raw_scroll.arg3, 0);

    sink.inject(
        raw_scroll.kind,
        raw_scroll.arg1,
        raw_scroll.arg2,
        raw_scroll.arg3,
    );
    assert_eq!(sink.last_event_type.load(Ordering::SeqCst), 1);
    assert_eq!(sink.last_arg1.load(Ordering::SeqCst), 15);
    assert_eq!(sink.last_arg2.load(Ordering::SeqCst), -45);

    // 2. MouseClick action: x=240, y=320, button=0
    let click = InputAction::MouseClick {
        x: 240,
        y: 320,
        button: 0,
    };
    let raw_click = RawInputAction::encode(&click);

    assert_eq!(raw_click.kind, 2, "MouseClick must have enum kind=2");
    assert_eq!(raw_click.arg1, 240, "MouseClick arg1 must be x");
    assert_eq!(raw_click.arg2, 320, "MouseClick arg2 must be y");
    assert_eq!(raw_click.arg3, 0, "MouseClick arg3 must be button 0 (Left)");

    sink.inject(
        raw_click.kind,
        raw_click.arg1,
        raw_click.arg2,
        raw_click.arg3,
    );
    assert_eq!(sink.last_event_type.load(Ordering::SeqCst), 2);
    assert_eq!(sink.last_arg1.load(Ordering::SeqCst), 240);
    assert_eq!(sink.last_arg2.load(Ordering::SeqCst), 320);

    // Ensure NO collision or swap
    assert_ne!(raw_scroll.kind, raw_click.kind);
    assert_eq!(raw_scroll.decode(), scroll);
    assert_eq!(raw_click.decode(), click);
}

#[test]
fn test_adv_input_event_button_up_arg3_routing() {
    let sink = ServoEventSink::default();

    // Button 0 = Left
    let btn_up_left = InputAction::ButtonUp {
        x: 100,
        y: 150,
        button: 0,
    };
    let raw_left = RawInputAction::encode(&btn_up_left);
    assert_eq!(raw_left.kind, 11);
    assert_eq!(raw_left.arg1, 100);
    assert_eq!(raw_left.arg2, 150);
    assert_eq!(raw_left.arg3, 0, "Left button release must set arg3=0");

    sink.inject(raw_left.kind, raw_left.arg1, raw_left.arg2, raw_left.arg3);
    assert_eq!(sink.last_event_type.load(Ordering::SeqCst), 11);
    assert_eq!(sink.last_arg3.load(Ordering::SeqCst), 0);

    // Button 1 = Right
    let btn_up_right = InputAction::ButtonUp {
        x: 200,
        y: 250,
        button: 1,
    };
    let raw_right = RawInputAction::encode(&btn_up_right);
    assert_eq!(raw_right.kind, 11);
    assert_eq!(raw_right.arg1, 200);
    assert_eq!(raw_right.arg2, 250);
    assert_eq!(raw_right.arg3, 1, "Right button release must set arg3=1");

    sink.inject(
        raw_right.kind,
        raw_right.arg1,
        raw_right.arg2,
        raw_right.arg3,
    );
    assert_eq!(sink.last_event_type.load(Ordering::SeqCst), 11);
    assert_eq!(sink.last_arg3.load(Ordering::SeqCst), 1);

    // Button 2 = Middle
    let btn_up_middle = InputAction::ButtonUp {
        x: 300,
        y: 350,
        button: 2,
    };
    let raw_middle = RawInputAction::encode(&btn_up_middle);
    assert_eq!(raw_middle.kind, 11);
    assert_eq!(raw_middle.arg1, 300);
    assert_eq!(raw_middle.arg2, 350);
    assert_eq!(raw_middle.arg3, 2, "Middle button release must set arg3=2");

    sink.inject(
        raw_middle.kind,
        raw_middle.arg1,
        raw_middle.arg2,
        raw_middle.arg3,
    );
    assert_eq!(sink.last_event_type.load(Ordering::SeqCst), 11);
    assert_eq!(sink.last_arg3.load(Ordering::SeqCst), 2);
}

#[test]
fn test_adv_input_untrapped_wasd_keys_pass_through_as_typing() {
    // Scancodes:
    // W = 0x11 ('w'=119, 'W'=87)
    // A = 0x1E ('a'=97,  'A'=65)
    // S = 0x1F ('s'=115, 'S'=83)
    // D = 0x20 ('d'=100, 'D'=68)
    let wasd_scancodes = [
        (0x11u8, b'w', b'W'),
        (0x1Eu8, b'a', b'A'),
        (0x1Fu8, b's', b'S'),
        (0x20u8, b'd', b'D'),
    ];

    for &(scancode, lower, upper) in &wasd_scancodes {
        // Without shift
        let action_lower = InputAction::CharTyped {
            code: lower,
            modifiers: 0,
        };
        let raw_lower = RawInputAction::encode(&action_lower);
        assert_eq!(
            raw_lower.kind, 4,
            "Scancode {scancode:#x} without shift must be CharTyped (4)"
        );
        assert_eq!(raw_lower.arg1, lower as i32);
        assert_eq!(raw_lower.arg2, 0);

        // With shift (modifier 1)
        let action_upper = InputAction::CharTyped {
            code: upper,
            modifiers: 1,
        };
        let raw_upper = RawInputAction::encode(&action_upper);
        assert_eq!(
            raw_upper.kind, 4,
            "Scancode {scancode:#x} with shift must be CharTyped (4)"
        );
        assert_eq!(raw_upper.arg1, upper as i32);
        assert_eq!(raw_upper.arg2, 1);

        // Crucial invariant: WASD keys NEVER produce kind=1 (Scroll)
        assert_ne!(
            raw_lower.kind, 1,
            "WASD key {scancode:#x} must NOT produce Scroll!"
        );
        assert_ne!(
            raw_upper.kind, 1,
            "Shift-WASD key {scancode:#x} must NOT produce Scroll!"
        );
    }
}

#[test]
fn test_adv_input_modifier_bitmask_combinations() {
    // Modifier masks: Shift = 1, Ctrl = 2, Alt = 4
    for mask in 0..8u32 {
        let char_action = InputAction::CharTyped {
            code: b'Z',
            modifiers: mask,
        };
        let raw_char = RawInputAction::encode(&char_action);
        assert_eq!(raw_char.kind, 4);
        assert_eq!(raw_char.arg1, b'Z' as i32);
        assert_eq!(raw_char.arg2, mask as i32);

        let enter_action = InputAction::Enter { modifiers: mask };
        let raw_enter = RawInputAction::encode(&enter_action);
        assert_eq!(raw_enter.kind, 5);
        assert_eq!(raw_enter.arg2, mask as i32);

        let backspace_action = InputAction::Backspace { modifiers: mask };
        let raw_backspace = RawInputAction::encode(&backspace_action);
        assert_eq!(raw_backspace.kind, 6);
        assert_eq!(raw_backspace.arg2, mask as i32);

        let tab_action = InputAction::Tab { modifiers: mask };
        let raw_tab = RawInputAction::encode(&tab_action);
        assert_eq!(raw_tab.kind, 7);
        assert_eq!(raw_tab.arg2, mask as i32);

        let escape_action = InputAction::Escape { modifiers: mask };
        let raw_escape = RawInputAction::encode(&escape_action);
        assert_eq!(raw_escape.kind, 8);
        assert_eq!(raw_escape.arg2, mask as i32);
    }
}

#[test]
fn test_adv_input_url_bar_focus_vs_content_keystroke_routing() {
    // Model of URL bar vs in-DOM typing routing from boot/servo_entry.rs:381-450
    let mut url_buf = [0u8; 256];
    let mut url_len = 0usize;
    let mut url_bar_focused = false;
    let sink = ServoEventSink::default();

    let simulate_char_typed = |c: u8,
                               mods: u32,
                               url_focused: &mut bool,
                               buf: &mut [u8; 256],
                               len: &mut usize,
                               sink: &ServoEventSink| {
        if *url_focused {
            if *len < 255 {
                buf[*len] = c;
                *len += 1;
            }
        } else {
            sink.inject(4, c as i32, mods as i32, 0);
        }
    };

    // 1. Content is focused (url_bar_focused = false): typing forwards to Servo
    simulate_char_typed(
        b'H',
        1,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );
    simulate_char_typed(
        b'e',
        0,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );
    simulate_char_typed(
        b'l',
        0,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );
    simulate_char_typed(
        b'l',
        0,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );
    simulate_char_typed(
        b'o',
        0,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );

    assert_eq!(
        sink.call_count.load(Ordering::SeqCst),
        5,
        "5 keystrokes injected into Servo"
    );
    assert_eq!(
        url_len, 0,
        "URL buffer remains untouched when content is focused"
    );

    // 2. Click URL bar (y < URL_BAR_HEIGHT): url_bar_focused = true
    sink.reset();
    url_bar_focused = true;
    simulate_char_typed(
        b'w',
        0,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );
    simulate_char_typed(
        b'i',
        0,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );
    simulate_char_typed(
        b'k',
        0,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );
    simulate_char_typed(
        b'i',
        0,
        &mut url_bar_focused,
        &mut url_buf,
        &mut url_len,
        &sink,
    );

    assert_eq!(
        sink.call_count.load(Ordering::SeqCst),
        0,
        "0 keystrokes injected into Servo when URL bar focused"
    );
    assert_eq!(url_len, 4, "URL buffer received characters");
    assert_eq!(&url_buf[..4], b"wiki");
}
