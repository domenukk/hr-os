//! 16-Region Occlusion-Aware Damage Grid for HR-OS Framebuffer.

use crate::{
    fb_blend::{blit_dirty_rect_nofence, copy_row_avx2_stream},
    framebuffer::{FB, FB_HEIGHT, FB_WIDTH},
};

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct DamageRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

pub struct DamageGrid16 {
    pub rects: [DamageRect; 16],
    pub count: usize,
    pub is_full: bool,
}

static mut DAMAGE_TRACKER: DamageGrid16 = DamageGrid16 {
    rects: [DamageRect {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    }; 16],
    count: 0,
    is_full: false,
};

/// Reset all dirty damage regions.
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_damage_reset() {
    DAMAGE_TRACKER.count = 0;
    DAMAGE_TRACKER.is_full = false;
}

/// Register a rectangular dirty region with automatic merging and bounds clamping.
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_damage_add(x: i64, y: i64, width: i64, height: i64) {
    if width <= 0 || height <= 0 {
        return;
    }
    let fb_w = if FB.width > 0 {
        FB.width as i32
    } else {
        FB_WIDTH as i32
    };
    let fb_h = if FB.height > 0 {
        FB.height as i32
    } else {
        FB_HEIGHT as i32
    };

    let max_w = i64::from(fb_w);
    let max_h = i64::from(fb_h);
    let x0 = x.clamp(0, max_w) as i32;
    let y0 = y.clamp(0, max_h) as i32;
    let x1 = x.saturating_add(width).clamp(0, max_w) as i32;
    let y1 = y.saturating_add(height).clamp(0, max_h) as i32;

    let w = x1 - x0;
    let h = y1 - y0;
    if w <= 0 || h <= 0 {
        return;
    }

    if w >= (fb_w * 3 / 4) && h >= (fb_h * 3 / 4) {
        DAMAGE_TRACKER.is_full = true;
        return;
    }

    if DAMAGE_TRACKER.is_full {
        return;
    }

    for i in 0..DAMAGE_TRACKER.count {
        let r = &mut DAMAGE_TRACKER.rects[i];
        let rx0 = r.x;
        let ry0 = r.y;
        let rx1 = r.x + r.width;
        let ry1 = r.y + r.height;

        if x0 <= rx1 + 8 && x1 >= rx0 - 8 && y0 <= ry1 + 8 && y1 >= ry0 - 8 {
            let nx0 = x0.min(rx0);
            let ny0 = y0.min(ry0);
            let nx1 = x1.max(rx1);
            let ny1 = y1.max(ry1);
            r.x = nx0;
            r.y = ny0;
            r.width = nx1 - nx0;
            r.height = ny1 - ny0;
            return;
        }
    }

    if DAMAGE_TRACKER.count < 16 {
        let idx = DAMAGE_TRACKER.count;
        DAMAGE_TRACKER.rects[idx] = DamageRect {
            x: x0,
            y: y0,
            width: w,
            height: h,
        };
        DAMAGE_TRACKER.count += 1;
    } else {
        DAMAGE_TRACKER.is_full = true;
    }
}

#[cfg(test)]
pub(crate) unsafe fn snapshot_damage_rect_for_test(idx: usize) -> Option<DamageRect> {
    let count = core::ptr::read_volatile(&raw const DAMAGE_TRACKER.count);
    if idx < count {
        Some(core::ptr::read_volatile(
            &raw const DAMAGE_TRACKER.rects[idx],
        ))
    } else {
        None
    }
}

#[cfg(target_arch = "x86_64")]
const CPUID_ECX_OSXSAVE: u32 = 1 << 27;
#[cfg(target_arch = "x86_64")]
const CPUID_ECX_AVX: u32 = 1 << 28;
#[cfg(target_arch = "x86_64")]
const CPUID_EBX_AVX2: u32 = 1 << 5;
#[cfg(target_arch = "x86_64")]
const XCR0_SSE_AVX_MASK: u64 = 0x6;

/// Pure feature-bit verifier for OS-enabled AVX2 (`OSXSAVE && AVX && XCR0[2:1]==0b11 && AVX2`).
#[inline]
pub const fn avx2_feature_bits_usable(
    _max_basic_leaf: u32,
    _cpuid1_ecx: u32,
    _xcr0: u64,
    _cpuid7_ebx: u32,
) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        _max_basic_leaf >= 7
            && (_cpuid1_ecx & (CPUID_ECX_OSXSAVE | CPUID_ECX_AVX))
                == (CPUID_ECX_OSXSAVE | CPUID_ECX_AVX)
            && (_xcr0 & XCR0_SSE_AVX_MASK) == XCR0_SSE_AVX_MASK
            && (_cpuid7_ebx & CPUID_EBX_AVX2) != 0
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Cached runtime check confirming both CPU and OS (`CR4.OSXSAVE` + `XCR0.SSE|YMM`) support AVX2.
#[cfg(target_arch = "x86_64")]
#[inline]
pub fn has_usable_avx2() -> bool {
    use core::sync::atomic::{AtomicU8, Ordering};
    const UNPROBED: u8 = 0;
    const UNAVAILABLE: u8 = 1;
    const AVAILABLE: u8 = 2;
    static CACHED: AtomicU8 = AtomicU8::new(UNPROBED);

    let cached = CACHED.load(Ordering::Relaxed);
    if cached != UNPROBED {
        return cached == AVAILABLE;
    }
    // SAFETY: `cpuid` is always available on `x86_64`, and `xgetbv(0)` is gated on `ECX.OSXSAVE[27]`.
    let usable = unsafe {
        let leaf0 = core::arch::x86_64::__cpuid(0);
        let leaf1 = core::arch::x86_64::__cpuid(1);
        let has_osxsave_avx = (leaf1.ecx & (CPUID_ECX_OSXSAVE | CPUID_ECX_AVX))
            == (CPUID_ECX_OSXSAVE | CPUID_ECX_AVX);
        if leaf0.eax >= 7 && has_osxsave_avx {
            let eax: u32;
            let edx: u32;
            core::arch::asm!(
                "xgetbv",
                in("ecx") 0u32,
                out("eax") eax,
                out("edx") edx,
                options(nomem, nostack, preserves_flags),
            );
            let xcr0 = ((edx as u64) << 32) | (eax as u64);
            let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
            avx2_feature_bits_usable(leaf0.eax, leaf1.ecx, xcr0, leaf7.ebx)
        } else {
            false
        }
    };
    CACHED.store(
        if usable { AVAILABLE } else { UNAVAILABLE },
        Ordering::Relaxed,
    );
    usable
}

/// Scalar fallback scanline diff-and-update safe on non-AVX2 CPUs (e.g. `-cpu qemu64`) and AArch64.
#[inline]
pub fn diff_and_update_scanline_scalar(src_row: &[u32], shadow_row: &mut [u32]) -> bool {
    let len = src_row.len().min(shadow_row.len());
    let mut row_dirty = false;
    for col in 0..len {
        if src_row[col] != shadow_row[col] {
            shadow_row[col] = src_row[col];
            row_dirty = true;
        }
    }
    row_dirty
}

/// Portable 64-bit chunked scanline diff-and-update comparing 4 pixels (16 bytes) per unrolled
/// iteration via unaligned `u64` loads, writing back only changed 8-byte lanes and finishing any
/// trailing odd pixel via scalar `u32` comparison.
#[inline]
pub fn diff_and_update_scanline_u64(src_row: &[u32], shadow_row: &mut [u32]) -> bool {
    const PAIR_PIXELS: usize = 2;
    const QUAD_PIXELS: usize = 4;
    let len = src_row.len().min(shadow_row.len());
    let mut row_dirty = false;
    let mut col = 0usize;
    let src_ptr = src_row.as_ptr();
    let shd_ptr = shadow_row.as_mut_ptr();
    while col + QUAD_PIXELS <= len {
        // SAFETY: `col + 4 <= len <= src_row.len().min(shadow_row.len())`.
        unsafe {
            let s0 = src_ptr.add(col).cast::<u64>().read_unaligned();
            let d0 = shd_ptr.add(col).cast::<u64>().read_unaligned();
            let s1 = src_ptr
                .add(col + PAIR_PIXELS)
                .cast::<u64>()
                .read_unaligned();
            let d1 = shd_ptr
                .add(col + PAIR_PIXELS)
                .cast::<u64>()
                .read_unaligned();
            if s0 != d0 {
                shd_ptr.add(col).cast::<u64>().write_unaligned(s0);
                row_dirty = true;
            }
            if s1 != d1 {
                shd_ptr
                    .add(col + PAIR_PIXELS)
                    .cast::<u64>()
                    .write_unaligned(s1);
                row_dirty = true;
            }
        }
        col += QUAD_PIXELS;
    }
    while col + PAIR_PIXELS <= len {
        // SAFETY: `col + 2 <= len <= src_row.len().min(shadow_row.len())`.
        unsafe {
            let s0 = src_ptr.add(col).cast::<u64>().read_unaligned();
            let d0 = shd_ptr.add(col).cast::<u64>().read_unaligned();
            if s0 != d0 {
                shd_ptr.add(col).cast::<u64>().write_unaligned(s0);
                row_dirty = true;
            }
        }
        col += PAIR_PIXELS;
    }
    if col < len && src_row[col] != shadow_row[col] {
        shadow_row[col] = src_row[col];
        row_dirty = true;
    }
    row_dirty
}

/// Compare `src_row` and `shadow_row` in a single pass using 256-bit AVX2 vector chunks when
/// `has_usable_avx2()` confirms OS+CPU support, 128-bit baseline SSE2 chunks on all other
/// `x86_64` CPUs (e.g. `-cpu qemu64` TCG), 128-bit ARMv8-A NEON vectors (`vld1q_u32` /
/// `vceqq_u32` / `vminvq_u32` / `vst1q_u32`) on AArch64 with NEON enabled, and 64-bit `u64`
/// unrolled chunking on soft-float/portable targets.
#[inline]
pub fn diff_and_update_scanline(src_row: &[u32], shadow_row: &mut [u32]) -> bool {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        #[target_feature(enable = "avx2")]
        unsafe fn diff_and_update_scanline_avx2(
            src_row: &[u32],
            shadow_row: &mut [u32],
            len: usize,
        ) -> bool {
            use core::arch::x86_64::{
                __m256i, _mm256_cmpeq_epi8, _mm256_loadu_si256, _mm256_movemask_epi8,
                _mm256_storeu_si256,
            };
            const AVX2_PIXELS: usize = 8;
            const AVX2_ALL_EQ_MASK: i32 = -1;
            let mut row_dirty = false;
            let mut col = 0usize;
            let src_ptr = src_row.as_ptr();
            let shd_ptr = shadow_row.as_mut_ptr();
            while col + AVX2_PIXELS <= len {
                let v_src = _mm256_loadu_si256(src_ptr.add(col) as *const __m256i);
                let v_shd = _mm256_loadu_si256(shd_ptr.add(col) as *const __m256i);
                let cmp = _mm256_cmpeq_epi8(v_src, v_shd);
                if _mm256_movemask_epi8(cmp) != AVX2_ALL_EQ_MASK {
                    _mm256_storeu_si256(shd_ptr.add(col) as *mut __m256i, v_src);
                    row_dirty = true;
                }
                col += AVX2_PIXELS;
            }
            if col < len
                && diff_and_update_scanline_u64(&src_row[col..len], &mut shadow_row[col..len])
            {
                row_dirty = true;
            }
            row_dirty
        }

        let len = src_row.len().min(shadow_row.len());
        if has_usable_avx2() {
            // SAFETY: `has_usable_avx2()` verified `OSXSAVE`, `AVX`, `XCR0[2:1]==0b11`, and `AVX2`,
            // and `len <= src_row.len().min(shadow_row.len())`.
            unsafe { diff_and_update_scanline_avx2(src_row, shadow_row, len) }
        } else {
            // SAFETY: `target_feature = "sse2"` is guaranteed on 64-bit `x86_64` and bounds are clamped to `len`.
            unsafe { diff_and_update_scanline_sse2(src_row, shadow_row, len) }
        }
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        let len = src_row.len().min(shadow_row.len());
        // SAFETY: `target_feature = "neon"` is mandatory on AArch64 and bounds are clamped to `len`.
        unsafe { diff_and_update_scanline_neon(src_row, shadow_row, len) }
    }
    #[cfg(not(any(
        all(target_arch = "x86_64", target_feature = "sse2"),
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        diff_and_update_scanline_u64(src_row, shadow_row)
    }
}

/// 128-bit ARMv8-A NEON scanline diff-and-update (8 pixels / 32 B per unrolled iteration),
/// writing back only modified 128-bit vectors so clean cache lines remain untouched.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn diff_and_update_scanline_neon(
    src_row: &[u32],
    shadow_row: &mut [u32],
    len: usize,
) -> bool {
    use core::arch::aarch64::{vceqq_u32, vld1q_u32, vminvq_u32, vst1q_u32};
    const NEON_VEC_PIXELS: usize = 4;
    const NEON_UNROLL_PIXELS: usize = 8;
    const NEON_ALL_EQ: u32 = u32::MAX;
    let mut row_dirty = false;
    let mut col = 0usize;
    let src_ptr = src_row.as_ptr();
    let shd_ptr = shadow_row.as_mut_ptr();
    while col + NEON_UNROLL_PIXELS <= len {
        let s0 = vld1q_u32(src_ptr.add(col));
        let d0 = vld1q_u32(shd_ptr.add(col));
        let s1 = vld1q_u32(src_ptr.add(col + NEON_VEC_PIXELS));
        let d1 = vld1q_u32(shd_ptr.add(col + NEON_VEC_PIXELS));
        if vminvq_u32(vceqq_u32(s0, d0)) != NEON_ALL_EQ {
            vst1q_u32(shd_ptr.add(col), s0);
            row_dirty = true;
        }
        if vminvq_u32(vceqq_u32(s1, d1)) != NEON_ALL_EQ {
            vst1q_u32(shd_ptr.add(col + NEON_VEC_PIXELS), s1);
            row_dirty = true;
        }
        col += NEON_UNROLL_PIXELS;
    }
    while col + NEON_VEC_PIXELS <= len {
        let s0 = vld1q_u32(src_ptr.add(col));
        let d0 = vld1q_u32(shd_ptr.add(col));
        if vminvq_u32(vceqq_u32(s0, d0)) != NEON_ALL_EQ {
            vst1q_u32(shd_ptr.add(col), s0);
            row_dirty = true;
        }
        col += NEON_VEC_PIXELS;
    }
    if col < len && diff_and_update_scanline_scalar(&src_row[col..len], &mut shadow_row[col..len]) {
        row_dirty = true;
    }
    row_dirty
}

/// Baseline 128-bit SSE2 scanline diff-and-update (4 pixels / 16 B per iteration) writing back
/// only modified vectors so non-AVX2 `x86_64` guests (`-cpu qemu64` TCG) avoid per-pixel loops.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline]
unsafe fn diff_and_update_scanline_sse2(
    src_row: &[u32],
    shadow_row: &mut [u32],
    len: usize,
) -> bool {
    use core::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_storeu_si128,
    };
    const SSE2_PIXELS: usize = 4;
    const SSE2_ALL_EQ_MASK: i32 = 0xFFFF;
    let mut row_dirty = false;
    let mut col = 0usize;
    let src_ptr = src_row.as_ptr();
    let shd_ptr = shadow_row.as_mut_ptr();
    while col + SSE2_PIXELS <= len {
        let v_src = _mm_loadu_si128(src_ptr.add(col) as *const __m128i);
        let v_shd = _mm_loadu_si128(shd_ptr.add(col) as *const __m128i);
        if _mm_movemask_epi8(_mm_cmpeq_epi8(v_src, v_shd)) != SSE2_ALL_EQ_MASK {
            _mm_storeu_si128(shd_ptr.add(col) as *mut __m128i, v_src);
            row_dirty = true;
        }
        col += SSE2_PIXELS;
    }
    if col < len && diff_and_update_scanline_scalar(&src_row[col..len], &mut shadow_row[col..len]) {
        row_dirty = true;
    }
    row_dirty
}

/// Partition a `width × height` framebuffer into horizontal bands of `band_height` scanlines,
/// compare `src[row_start..row_end]` against `shadow[row_start..row_end]`, copy modified
/// scanlines into `shadow` in place, and merge adjacent dirty bands into `DamageRect`s.
pub fn compute_dirty_scanline_bands(
    src: &[u32],
    shadow: &mut [u32],
    width: usize,
    height: usize,
    band_height: usize,
) -> ([DamageRect; 16], usize, bool) {
    let mut rects = [DamageRect::default(); 16];
    if width == 0 || height == 0 || band_height == 0 {
        return (rects, 0, false);
    }
    let total_pixels = width.saturating_mul(height);
    if src.len() < total_pixels || shadow.len() < total_pixels {
        return (rects, 0, false);
    }

    let mut count = 0usize;
    let mut is_full = false;
    let mut changed_rows = 0usize;
    let mut band_y0 = 0usize;

    while band_y0 < height {
        let band_y1 = (band_y0 + band_height).min(height);
        let mut band_dirty = false;

        for row in band_y0..band_y1 {
            let row_start = row * width;
            let row_end = row_start + width;
            if diff_and_update_scanline(&src[row_start..row_end], &mut shadow[row_start..row_end]) {
                band_dirty = true;
                changed_rows += 1;
            }
        }

        if band_dirty {
            let band_h = (band_y1 - band_y0) as i32;
            if count > 0 && (rects[count - 1].y + rects[count - 1].height) == band_y0 as i32 {
                rects[count - 1].height += band_h;
            } else if count < 16 {
                rects[count] = DamageRect {
                    x: 0,
                    y: band_y0 as i32,
                    width: width as i32,
                    height: band_h,
                };
                count += 1;
            } else {
                is_full = true;
            }
        }

        band_y0 = band_y1;
    }

    if changed_rows * 4 >= height * 3 {
        is_full = true;
    }

    (rects, count, is_full)
}

/// Alias helper for `compute_dirty_scanline_bands` with the default 16-scanline band height.
pub fn compute_dirty_scanline_rects(
    src: &[u32],
    shadow: &mut [u32],
    width: usize,
    height: usize,
) -> ([DamageRect; 16], usize, bool) {
    compute_dirty_scanline_bands(src, shadow, width, height, 16)
}

/// Compare `src_backbuffer` against `shadow_backbuffer` in 16-scanline horizontal bands,
/// copy changed scanlines into `shadow_backbuffer`, register dirty `DamageRect`s via
/// `hr_fb_damage_add`, and return the number of dirty bands (`0` when no pixels changed).
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_damage_detect_bands(
    src_backbuffer: i64,
    shadow_backbuffer: i64,
    width: i64,
    height: i64,
    pitch_bytes: i64,
) -> i64 {
    if src_backbuffer == 0 || shadow_backbuffer == 0 || width <= 0 || height <= 0 {
        return 0;
    }
    let w = width as usize;
    let h = height as usize;
    let stride_u32 = if pitch_bytes >= width * 4 {
        (pitch_bytes as usize) / 4
    } else {
        w
    };
    let total_len = stride_u32.saturating_mul(h);
    let src = core::slice::from_raw_parts(src_backbuffer as *const u32, total_len);
    let shadow = core::slice::from_raw_parts_mut(shadow_backbuffer as *mut u32, total_len);

    let (rects, count, is_full) = compute_dirty_scanline_bands(src, shadow, stride_u32, h, 16);
    if is_full {
        hr_fb_damage_add(0, 0, width, height);
        return if count > 0 { count as i64 } else { 1 };
    }
    for r in rects.iter().take(count) {
        hr_fb_damage_add(r.x as i64, r.y as i64, r.width as i64, r.height as i64);
    }
    count as i64
}

/// Blit all dirty damage regions from DRAM Backbuffer to Hardware VRAM Framebuffer
/// using AVX2 non-temporal streaming stores with VBLANK synchronization.
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_damage_blit(src_backbuffer: i64, src_pitch: i64) {
    if !FB.ready || src_backbuffer == 0 {
        return;
    }

    if DAMAGE_TRACKER.count == 0 && !DAMAGE_TRACKER.is_full {
        return;
    }

    let fb_w = FB.width as i32;
    let fb_h = FB.height as i32;

    if DAMAGE_TRACKER.is_full {
        let vram_pitch = FB.pitch as u64;
        let vram_base = FB.addr;
        let ram_pitch = src_pitch as u64;
        let ram_base = src_backbuffer as u64;

        for row in 0..fb_h {
            let dst_ptr = (vram_base + (row as u64) * vram_pitch) as *mut u32;
            let src_ptr = (ram_base + (row as u64) * ram_pitch) as *const u32;
            copy_row_avx2_stream(dst_ptr, src_ptr, fb_w as usize);
        }

        #[cfg(target_arch = "x86_64")]
        {
            core::arch::x86_64::_mm_sfence();
        }
        crate::virtio_gpu::flush_dirty_rect_if_active(0, 0, fb_w as u32, fb_h as u32);
        DAMAGE_TRACKER.count = 0;
        DAMAGE_TRACKER.is_full = false;
        return;
    }

    let rects_ptr = &raw const DAMAGE_TRACKER.rects;
    let mut union_x0 = i32::MAX;
    let mut union_y0 = i32::MAX;
    let mut union_x1 = 0i32;
    let mut union_y1 = 0i32;
    let mut blitted_any = false;

    for r in (*rects_ptr).iter().copied().take(DAMAGE_TRACKER.count) {
        if r.width > 0
            && r.height > 0
            && blit_dirty_rect_nofence(
                src_backbuffer,
                src_pitch,
                r.x as i64,
                r.y as i64,
                r.width as i64,
                r.height as i64,
            )
        {
            blitted_any = true;
            union_x0 = union_x0.min(r.x);
            union_y0 = union_y0.min(r.y);
            union_x1 = union_x1.max(r.x.saturating_add(r.width));
            union_y1 = union_y1.max(r.y.saturating_add(r.height));
        }
    }

    if blitted_any && union_x0 < union_x1 && union_y0 < union_y1 {
        #[cfg(target_arch = "x86_64")]
        core::arch::x86_64::_mm_sfence();
        let x0 = union_x0.clamp(0, fb_w);
        let y0 = union_y0.clamp(0, fb_h);
        let x1 = union_x1.clamp(x0, fb_w);
        let y1 = union_y1.clamp(y0, fb_h);
        if x1 > x0 && y1 > y0 {
            crate::virtio_gpu::flush_dirty_rect_if_active(
                x0 as u32,
                y0 as u32,
                (x1 - x0) as u32,
                (y1 - y0) as u32,
            );
        }
    }

    DAMAGE_TRACKER.count = 0;
    DAMAGE_TRACKER.is_full = false;
}

/// Pixel bounds passed to [`copy_user_rect_diff_vram`].
#[derive(Clone, Copy)]
pub struct DiffCopyRect {
    pub x: usize,
    pub y: usize,
    pub width_px: usize,
    pub height: usize,
}

/// Copies a user-space backbuffer rect into VRAM using `diff_and_update_scanline` (NEON/AVX2/u64),
/// returning `Ok(Some((first_dirty_abs_y, dirty_height)))` or `Ok(None)` when 0 pixels changed.
///
/// # Safety
/// `dst_base` must point to a mapped 32-bpp framebuffer covering `rect.y..rect.y + rect.height`.
pub unsafe fn copy_user_rect_diff_vram(
    src_ptr: u64,
    src_pitch: usize,
    dst_base: *mut u8,
    fb_pitch: usize,
    rect: DiffCopyRect,
) -> Result<Option<(usize, usize)>, i64> {
    const MAX_DIFF_ROW_PIXELS: usize = 2048;
    let clamped_px = rect.width_px.min(MAX_DIFF_ROW_PIXELS);
    let row_bytes = clamped_px * 4;
    let x_bytes = rect.x.saturating_mul(4);
    let mut row_stage = [0u32; MAX_DIFF_ROW_PIXELS];
    let mut first_dirty: Option<usize> = None;
    let mut last_dirty: usize = 0;

    for row in 0..rect.height {
        let abs_y = rect.y.saturating_add(row);
        let Some(src_row) = src_ptr
            .checked_add((abs_y as u64).saturating_mul(src_pitch as u64))
            .and_then(|p| p.checked_add(x_bytes as u64))
        else {
            return Err(-libhr_common::syscall::EFAULT);
        };
        if crate::paging::hr_copy_from_user(
            row_stage.as_mut_ptr().cast::<u8>() as i64,
            src_row as i64,
            row_bytes as i64,
        ) < 0
        {
            return Err(-libhr_common::syscall::EFAULT);
        }
        let dst_ptr = dst_base
            .add(abs_y.saturating_mul(fb_pitch).saturating_add(x_bytes))
            .cast::<u32>();
        let dst_slice = core::slice::from_raw_parts_mut(dst_ptr, clamped_px);
        if diff_and_update_scanline(&row_stage[..clamped_px], dst_slice) {
            if first_dirty.is_none() {
                first_dirty = Some(abs_y);
            }
            last_dirty = abs_y;
        }
    }
    Ok(first_dirty.map(|first| (first, last_dirty - first + 1)))
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    const TEST_ARENA_SIZE: usize = 32 * 1024 * 1024;
    #[repr(align(64))]
    struct AlignedTestArena([u8; TEST_ARENA_SIZE]);
    static mut TEST_ARENA: AlignedTestArena = AlignedTestArena([0u8; TEST_ARENA_SIZE]);
    static TEST_ARENA_OFFSET: AtomicUsize = AtomicUsize::new(0);

    /// # Safety
    /// Test-only bump allocator; `align` must be zero or a power of two.
    #[no_mangle]
    pub unsafe extern "C" fn hr_bump_aligned_alloc(size: usize, align: usize) -> *mut u8 {
        let eff_align = align.max(16);
        let align_mask = eff_align - 1;
        let alloc_size = size.max(1);
        let mut cur = TEST_ARENA_OFFSET.load(Ordering::Relaxed);
        loop {
            let aligned = ((cur + 8) + align_mask) & !align_mask;
            let next = aligned.saturating_add(alloc_size);
            if next > TEST_ARENA_SIZE {
                return core::ptr::null_mut();
            }
            match TEST_ARENA_OFFSET.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_prev) => {
                    let base = core::ptr::addr_of_mut!(TEST_ARENA.0) as *mut u8;
                    let user_ptr = base.add(aligned);
                    core::ptr::write_unaligned(user_ptr.sub(8) as *mut usize, alloc_size);
                    return user_ptr;
                }
                Err(observed) => cur = observed,
            }
        }
    }

    /// # Safety
    /// Test-only bump allocator forwarding to `hr_bump_aligned_alloc`.
    #[no_mangle]
    pub unsafe extern "C" fn hr_bump_malloc(size: usize) -> *mut u8 {
        hr_bump_aligned_alloc(size, 16)
    }

    /// # Safety
    /// Test-only bump allocator no-op free.
    #[no_mangle]
    pub unsafe extern "C" fn hr_bump_free(_ptr: *mut u8) {}

    /// # Safety
    /// Test-only bump reallocator; `ptr` must be null or returned by `hr_bump_aligned_alloc`.
    #[no_mangle]
    pub unsafe extern "C" fn hr_bump_aligned_realloc(
        ptr: *mut u8,
        align: usize,
        new_size: usize,
    ) -> *mut u8 {
        let new_ptr = hr_bump_aligned_alloc(new_size, align);
        if !ptr.is_null() && !new_ptr.is_null() {
            let base = core::ptr::addr_of!(TEST_ARENA.0) as usize;
            let end = base + TEST_ARENA_SIZE;
            let p = ptr as usize;
            if p >= base + 8 && p < end {
                let old_size = core::ptr::read_unaligned(ptr.sub(8) as *const usize);
                let copy_len = old_size.min(new_size).min(end - p);
                core::ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
            }
        }
        new_ptr
    }

    /// # Safety
    /// Test-only bump reallocator forwarding to `hr_bump_aligned_realloc`.
    #[no_mangle]
    pub unsafe extern "C" fn hr_bump_realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
        hr_bump_aligned_realloc(ptr, 16, new_size)
    }

    #[test]
    fn test_compute_dirty_scanline_bands_identical_returns_zero() {
        let width = 80;
        let height = 64;
        let src = [0xFF112233u32; 80 * 64];
        let mut shadow = [0xFF112233u32; 80 * 64];

        let (rects, count, is_full) =
            compute_dirty_scanline_bands(&src, &mut shadow, width, height, 16);
        assert_eq!(count, 0);
        assert!(!is_full);
        assert_eq!(rects[0], DamageRect::default());
    }

    #[test]
    fn test_compute_dirty_scanline_bands_single_and_merged_bands() {
        let width = 64;
        let height = 128;
        let mut src = [0xFF000000u32; 64 * 128];
        let mut shadow = [0xFF000000u32; 64 * 128];

        // Dirty row 5 (in band 0..16), rows 32..40 (in band 32..48), and row 50 (in adjacent band 48..64)
        src[5 * width + 10] = 0xFFFF0000;
        src[35 * width + 3] = 0xFF00FF00;
        src[50 * width + 7] = 0xFF0000FF;

        let (rects, count, is_full) =
            compute_dirty_scanline_rects(&src, &mut shadow, width, height);
        assert_eq!(count, 2);
        assert!(!is_full);
        assert_eq!(
            rects[0],
            DamageRect {
                x: 0,
                y: 0,
                width: width as i32,
                height: 16,
            }
        );
        // Bands 32..48 and 48..64 are adjacent and must merge into 32..64 (height 32)
        assert_eq!(
            rects[1],
            DamageRect {
                x: 0,
                y: 32,
                width: width as i32,
                height: 32,
            }
        );
    }

    #[test]
    fn test_compute_dirty_scanline_bands_updates_shadow_in_place() {
        let _guard = crate::framebuffer::lock_fb_test();
        let width = 32;
        let height = 64;
        let mut src = [0xFF102030u32; 32 * 64];
        let mut shadow = [0xFF102030u32; 32 * 64];

        src[20 * width + 4] = 0xFFAABBCC;
        src[21 * width + 8] = 0xFFDDEEFF;

        let dirty = unsafe {
            hr_fb_damage_reset();
            hr_fb_damage_detect_bands(
                src.as_ptr() as i64,
                shadow.as_mut_ptr() as i64,
                width as i64,
                height as i64,
                (width * 4) as i64,
            )
        };
        assert_eq!(dirty, 1);
        assert_eq!(shadow[20 * width + 4], 0xFFAABBCC);
        assert_eq!(shadow[21 * width + 8], 0xFFDDEEFF);
        assert_eq!(src, shadow);

        // Second pass over now-synchronized shadow backbuffer must report 0 dirty bands
        let dirty_second = unsafe {
            hr_fb_damage_detect_bands(
                src.as_ptr() as i64,
                shadow.as_mut_ptr() as i64,
                width as i64,
                height as i64,
                (width * 4) as i64,
            )
        };
        assert_eq!(dirty_second, 0);
    }

    #[test]
    fn test_diff_and_update_scanline_avx2_chunks_and_unaligned_tail() {
        let mut src_row = [0xFF224466u32; 37];
        let mut shadow_row = [0xFF224466u32; 37];

        assert!(!diff_and_update_scanline(&src_row, &mut shadow_row));

        // Modify pixel 5 (first 8-pixel AVX2 chunk) and pixel 35 (5-pixel scalar tail)
        src_row[5] = 0xFFFF1122;
        src_row[35] = 0xFF33AA77;

        assert!(diff_and_update_scanline(&src_row, &mut shadow_row));
        assert_eq!(shadow_row[5], 0xFFFF1122);
        assert_eq!(shadow_row[35], 0xFF33AA77);
        assert_eq!(src_row, shadow_row);

        assert!(!diff_and_update_scanline(&src_row, &mut shadow_row));

        #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
        {
            let mut sse_src = [0xFF0A0B0Cu32; 19];
            let mut sse_shadow = sse_src;
            assert!(unsafe { !diff_and_update_scanline_sse2(&sse_src, &mut sse_shadow, 19) });
            sse_src[3] = 0xFF998877;
            sse_src[18] = 0xFF112233;
            assert!(unsafe { diff_and_update_scanline_sse2(&sse_src, &mut sse_shadow, 19) });
            assert_eq!(sse_src, sse_shadow);
            assert!(unsafe { !diff_and_update_scanline_sse2(&sse_src, &mut sse_shadow, 19) });
        }

        // Verify portable 64-bit unrolled chunked differ matches scalar across all lengths 0..=23
        // and unaligned sub-slices (offset 1).
        for len in 0..=23usize {
            let mut src_buf = [0xFF55_6677u32; 25];
            let mut shd_u64 = src_buf;
            let mut shd_ref = src_buf;
            assert!(!diff_and_update_scanline_u64(
                &src_buf[1..1 + len],
                &mut shd_u64[1..1 + len],
            ));
            for pos in 0..len {
                src_buf[1 + pos] ^= 0x0012_3456;
                let dirty_u64 =
                    diff_and_update_scanline_u64(&src_buf[1..1 + len], &mut shd_u64[1..1 + len]);
                let dirty_ref =
                    diff_and_update_scanline_scalar(&src_buf[1..1 + len], &mut shd_ref[1..1 + len]);
                assert!(dirty_u64 && dirty_ref);
                assert_eq!(shd_u64, shd_ref);
                assert!(!diff_and_update_scanline_u64(
                    &src_buf[1..1 + len],
                    &mut shd_u64[1..1 + len],
                ));
            }
        }
    }
}
