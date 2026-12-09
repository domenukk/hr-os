//! SIMD-accelerated blitting, alpha blending, and glyph rasterization pipelines.

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
use core::arch::x86_64::*;

#[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
use crate::framebuffer::copy_row_fast;
use crate::framebuffer::{div_255_fast, FB};

/// SIMD-03: High-throughput AVX2 256-bit non-temporal streaming row copy with 32-byte alignment.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn copy_row_avx2_stream_ymm(mut dst: *mut u32, mut src: *const u32, mut count: usize) {
    while count > 0 && ((dst as usize) & 31) != 0 {
        core::ptr::write_volatile(dst, core::ptr::read_volatile(src));
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }

    while count >= 16 {
        let v0 = _mm256_loadu_si256(src as *const __m256i);
        let v1 = _mm256_loadu_si256(src.add(8) as *const __m256i);
        _mm256_stream_si256(dst as *mut __m256i, v0);
        _mm256_stream_si256(dst.add(8) as *mut __m256i, v1);
        src = src.add(16);
        dst = dst.add(16);
        count -= 16;
    }

    if count >= 8 {
        let v0 = _mm256_loadu_si256(src as *const __m256i);
        _mm256_stream_si256(dst as *mut __m256i, v0);
        src = src.add(8);
        dst = dst.add(8);
        count -= 8;
    }

    while count > 0 {
        core::ptr::write_volatile(dst, core::ptr::read_volatile(src));
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

/// Baseline x86_64 SSE2 128-bit non-temporal streaming row copy (16-byte aligned).
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
unsafe fn copy_row_sse2_stream(mut dst: *mut u32, mut src: *const u32, mut count: usize) {
    while count > 0 && ((dst as usize) & 15) != 0 {
        core::ptr::write_volatile(dst, core::ptr::read_volatile(src));
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }

    while count >= 8 {
        let v0 = _mm_loadu_si128(src as *const __m128i);
        let v1 = _mm_loadu_si128(src.add(4) as *const __m128i);
        _mm_stream_si128(dst as *mut __m128i, v0);
        _mm_stream_si128(dst.add(4) as *mut __m128i, v1);
        src = src.add(8);
        dst = dst.add(8);
        count -= 8;
    }

    if count >= 4 {
        let v0 = _mm_loadu_si128(src as *const __m128i);
        _mm_stream_si128(dst as *mut __m128i, v0);
        src = src.add(4);
        dst = dst.add(4);
        count -= 4;
    }

    while count > 0 {
        core::ptr::write_volatile(dst, core::ptr::read_volatile(src));
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

/// Runtime-dispatched SIMD row copy (AVX2 -> SSE2 on `x86_64`, NEON on `aarch64`).
///
/// # Safety
/// `dst` and `src` must be valid for `count` non-overlapping `u32` elements.
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
pub unsafe fn copy_row_avx2_stream(dst: *mut u32, src: *const u32, count: usize) {
    if crate::fb_damage::has_usable_avx2() {
        copy_row_avx2_stream_ymm(dst, src, count);
    } else {
        copy_row_sse2_stream(dst, src, count);
    }
}

/// 128-bit ARMv8-A NEON 64-byte unrolled row copy (16 pixels / 64 B per loop iteration).
///
/// # Safety
/// `dst` and `src` must be valid for `count` non-overlapping `u32` elements.
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
pub unsafe fn copy_row_avx2_stream(mut dst: *mut u32, mut src: *const u32, mut count: usize) {
    use core::arch::aarch64::{vld1q_u32, vst1q_u32};
    while count >= 16 {
        let v0 = vld1q_u32(src);
        let v1 = vld1q_u32(src.add(4));
        let v2 = vld1q_u32(src.add(8));
        let v3 = vld1q_u32(src.add(12));
        vst1q_u32(dst, v0);
        vst1q_u32(dst.add(4), v1);
        vst1q_u32(dst.add(8), v2);
        vst1q_u32(dst.add(12), v3);
        src = src.add(16);
        dst = dst.add(16);
        count -= 16;
    }
    while count >= 4 {
        let v0 = vld1q_u32(src);
        vst1q_u32(dst, v0);
        src = src.add(4);
        dst = dst.add(4);
        count -= 4;
    }
    if count > 0 {
        copy_row_fast(dst, src, count);
    }
}

/// # Safety
/// `dst` and `src` must be valid for `count` non-overlapping `u32` elements.
#[cfg(not(any(
    all(target_arch = "x86_64", target_feature = "sse2"),
    all(target_arch = "aarch64", target_feature = "neon")
)))]
pub unsafe fn copy_row_avx2_stream(dst: *mut u32, src: *const u32, count: usize) {
    copy_row_fast(dst, src, count);
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const CPUID_MIN_STRUCTURED_EXT_LEAF: u32 = 7;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const CPUID_ECX_OSXSAVE: u32 = 1 << 27;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const CPUID_EBX_AVX512F: u32 = 1 << 16;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const XCR0_AVX512_REQUIRED: u64 = 0xE6;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline]
const fn avx512_hw_and_os_enabled(
    max_basic_leaf: u32,
    cpuid1_ecx: u32,
    cpuid7_ebx: u32,
    xcr0: u64,
) -> bool {
    max_basic_leaf >= CPUID_MIN_STRUCTURED_EXT_LEAF
        && (cpuid1_ecx & CPUID_ECX_OSXSAVE) != 0
        && (cpuid7_ebx & CPUID_EBX_AVX512F) != 0
        && (xcr0 & XCR0_AVX512_REQUIRED) == XCR0_AVX512_REQUIRED
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline]
unsafe fn read_xcr0() -> u64 {
    let lo: u32;
    let hi: u32;
    core::arch::asm!(
        "xgetbv",
        in("ecx") 0u32,
        out("eax") lo,
        out("edx") hi,
        options(nomem, nostack, preserves_flags)
    );
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
static CACHED_AVX512_FLAG: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const ISA_FLAG_PROBED: u8 = 1 << 0;
#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
const ISA_FLAG_AVX512F: u8 = 1 << 1;

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[inline]
unsafe fn has_avx512f() -> bool {
    use core::sync::atomic::Ordering;
    let cached = CACHED_AVX512_FLAG.load(Ordering::Relaxed);
    if (cached & ISA_FLAG_PROBED) != 0 {
        return (cached & ISA_FLAG_AVX512F) != 0;
    }
    let supported = probe_avx512f_once();
    let encoded = ISA_FLAG_PROBED | if supported { ISA_FLAG_AVX512F } else { 0 };
    CACHED_AVX512_FLAG.store(encoded, Ordering::Relaxed);
    supported
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
unsafe fn probe_avx512f_once() -> bool {
    let max_basic_leaf = core::arch::x86_64::__cpuid(0).eax;
    if max_basic_leaf < CPUID_MIN_STRUCTURED_EXT_LEAF {
        return false;
    }
    let leaf1 = core::arch::x86_64::__cpuid(1);
    if (leaf1.ecx & CPUID_ECX_OSXSAVE) == 0 {
        return false;
    }
    let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
    if (leaf7.ebx & CPUID_EBX_AVX512F) == 0 {
        return false;
    }
    avx512_hw_and_os_enabled(max_basic_leaf, leaf1.ecx, leaf7.ebx, read_xcr0())
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx512f")]
unsafe fn copy_row_avx512_stream_zmm(mut dst: *mut u32, mut src: *const u32, mut count: usize) {
    while count > 0 && ((dst as usize) & 63) != 0 {
        core::ptr::write_volatile(dst, core::ptr::read_volatile(src));
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }

    while count >= 64 {
        let v0 = _mm512_loadu_si512(src as *const __m512i);
        let v1 = _mm512_loadu_si512(src.add(16) as *const __m512i);
        let v2 = _mm512_loadu_si512(src.add(32) as *const __m512i);
        let v3 = _mm512_loadu_si512(src.add(48) as *const __m512i);
        _mm512_stream_si512(dst as *mut __m512i, v0);
        _mm512_stream_si512(dst.add(16) as *mut __m512i, v1);
        _mm512_stream_si512(dst.add(32) as *mut __m512i, v2);
        _mm512_stream_si512(dst.add(48) as *mut __m512i, v3);
        src = src.add(64);
        dst = dst.add(64);
        count -= 64;
    }

    while count >= 16 {
        let v0 = _mm512_loadu_si512(src as *const __m512i);
        _mm512_stream_si512(dst as *mut __m512i, v0);
        src = src.add(16);
        dst = dst.add(16);
        count -= 16;
    }

    while count > 0 {
        core::ptr::write_volatile(dst, core::ptr::read_volatile(src));
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

/// # Safety
/// `dst` and `src` must be valid for `count` non-overlapping `u32` elements.
pub unsafe fn copy_row_avx512_stream(dst: *mut u32, src: *const u32, count: usize) {
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if has_avx512f() {
            copy_row_avx512_stream_zmm(dst, src, count);
            return;
        }
    }
    copy_row_avx2_stream(dst, src, count);
}

/// # Safety
/// If non-null and `count > 0`, `dst` and `src` must be valid for `count` non-overlapping `u32` elements.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_avx512_stream_copy(dst: *mut u32, src: *const u32, count: usize) {
    if dst.is_null() || src.is_null() || count == 0 {
        return;
    }
    copy_row_avx512_stream(dst, src, count);
}

#[inline(always)]
unsafe fn blend_pixel_scalar(dst: *mut u32, src: *const u32, global_alpha: u8) {
    let s = core::ptr::read_volatile(src);
    let d = core::ptr::read_volatile(dst);
    let ga = u32::from(global_alpha) * 257;
    let inv_ga = 65535 - ga;
    let a = ((((s >> 24) & 0xFF) * ga) >> 16) + ((((d >> 24) & 0xFF) * inv_ga) >> 16);
    let r = ((((s >> 16) & 0xFF) * ga) >> 16) + ((((d >> 16) & 0xFF) * inv_ga) >> 16);
    let g = ((((s >> 8) & 0xFF) * ga) >> 16) + ((((d >> 8) & 0xFF) * inv_ga) >> 16);
    let b = (((s & 0xFF) * ga) >> 16) + (((d & 0xFF) * inv_ga) >> 16);
    core::ptr::write_volatile(
        dst,
        (a.min(255) << 24) | (r.min(255) << 16) | (g.min(255) << 8) | b.min(255),
    );
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn blend_row_avx2_ymm(
    mut dst: *mut u32,
    mut src: *const u32,
    mut count: usize,
    global_alpha: u8,
) {
    let zero = _mm256_setzero_si256();
    let max_16 = _mm256_set1_epi16(-1);
    let g_alpha_scaled = (global_alpha as u16 * 257) as i16;
    let g_alpha_vec = _mm256_set1_epi16(g_alpha_scaled);
    let inv_g_alpha_vec = _mm256_sub_epi16(max_16, g_alpha_vec);

    while count > 0 && ((dst as usize) & 31) != 0 {
        blend_pixel_scalar(dst, src, global_alpha);
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }

    while count >= 8 {
        let v_src = _mm256_loadu_si256(src as *const __m256i);
        let v_dst = _mm256_loadu_si256(dst as *const __m256i);

        let src_lo = _mm256_unpacklo_epi8(v_src, zero);
        let dst_lo = _mm256_unpacklo_epi8(v_dst, zero);
        let src_hi = _mm256_unpackhi_epi8(v_src, zero);
        let dst_hi = _mm256_unpackhi_epi8(v_dst, zero);

        let blended_lo = _mm256_add_epi16(
            _mm256_mulhi_epu16(src_lo, g_alpha_vec),
            _mm256_mulhi_epu16(dst_lo, inv_g_alpha_vec),
        );
        let blended_hi = _mm256_add_epi16(
            _mm256_mulhi_epu16(src_hi, g_alpha_vec),
            _mm256_mulhi_epu16(dst_hi, inv_g_alpha_vec),
        );
        let v_result = _mm256_packus_epi16(blended_lo, blended_hi);

        if ((dst as usize) & 31) == 0 {
            _mm256_stream_si256(dst as *mut __m256i, v_result);
        } else {
            _mm256_storeu_si256(dst as *mut __m256i, v_result);
        }
        src = src.add(8);
        dst = dst.add(8);
        count -= 8;
    }

    while count > 0 {
        blend_pixel_scalar(dst, src, global_alpha);
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
unsafe fn blend_row_sse2(
    mut dst: *mut u32,
    mut src: *const u32,
    mut count: usize,
    global_alpha: u8,
) {
    let zero = _mm_setzero_si128();
    let max_16 = _mm_set1_epi16(-1);
    let g_alpha_scaled = (global_alpha as u16 * 257) as i16;
    let g_alpha_vec = _mm_set1_epi16(g_alpha_scaled);
    let inv_g_alpha_vec = _mm_sub_epi16(max_16, g_alpha_vec);

    while count > 0 && ((dst as usize) & 15) != 0 {
        blend_pixel_scalar(dst, src, global_alpha);
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }

    while count >= 4 {
        let v_src = _mm_loadu_si128(src as *const __m128i);
        let v_dst = _mm_loadu_si128(dst as *const __m128i);

        let src_lo = _mm_unpacklo_epi8(v_src, zero);
        let dst_lo = _mm_unpacklo_epi8(v_dst, zero);
        let src_hi = _mm_unpackhi_epi8(v_src, zero);
        let dst_hi = _mm_unpackhi_epi8(v_dst, zero);

        let blended_lo = _mm_add_epi16(
            _mm_mulhi_epu16(src_lo, g_alpha_vec),
            _mm_mulhi_epu16(dst_lo, inv_g_alpha_vec),
        );
        let blended_hi = _mm_add_epi16(
            _mm_mulhi_epu16(src_hi, g_alpha_vec),
            _mm_mulhi_epu16(dst_hi, inv_g_alpha_vec),
        );
        let v_result = _mm_packus_epi16(blended_lo, blended_hi);

        if ((dst as usize) & 15) == 0 {
            _mm_stream_si128(dst as *mut __m128i, v_result);
        } else {
            _mm_storeu_si128(dst as *mut __m128i, v_result);
        }
        src = src.add(4);
        dst = dst.add(4);
        count -= 4;
    }

    while count > 0 {
        blend_pixel_scalar(dst, src, global_alpha);
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

/// # Safety
/// `dst` and `src` must be valid for `count` `u32` pixels.
pub unsafe fn blend_row_avx2(dst: *mut u32, src: *const u32, count: usize, global_alpha: u8) {
    if global_alpha == 0 {
        return;
    }
    if global_alpha == 255 {
        copy_row_avx2_stream(dst, src, count);
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::fb_damage::has_usable_avx2() {
            blend_row_avx2_ymm(dst, src, count, global_alpha);
        } else {
            blend_row_sse2(dst, src, count, global_alpha);
        }
        return;
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    {
        let (mut d, mut s, mut rem) = (dst, src, count);
        while rem > 0 {
            blend_pixel_scalar(d, s, global_alpha);
            d = d.add(1);
            s = s.add(1);
            rem -= 1;
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
#[target_feature(enable = "avx2")]
unsafe fn draw_glyph_row_avx2_ymm(dst: *mut u32, row_mask: u8, fg_color: u32, bg_color: u32) {
    let zero = _mm256_setzero_si256();
    let fg_vec = _mm256_set1_epi32(fg_color as i32);
    let bit_masks = _mm256_set_epi32(0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80);
    let broadcast_mask = _mm256_set1_epi32(row_mask as i32);
    let mask = _mm256_cmpgt_epi32(_mm256_and_si256(broadcast_mask, bit_masks), zero);

    let bg_vec = if bg_color == 0xFFFFFFFF {
        _mm256_loadu_si256(dst as *const __m256i)
    } else {
        _mm256_set1_epi32(bg_color as i32)
    };
    let blended = _mm256_blendv_epi8(bg_vec, fg_vec, mask);

    if ((dst as usize) & 31) == 0 {
        _mm256_stream_si256(dst as *mut __m256i, blended);
    } else {
        _mm256_storeu_si256(dst as *mut __m256i, blended);
    }
}

#[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
unsafe fn draw_glyph_row_sse2(dst: *mut u32, row_mask: u8, fg_color: u32, bg_color: u32) {
    let zero = _mm_setzero_si128();
    let fg_vec = _mm_set1_epi32(fg_color as i32);
    let bcast = _mm_set1_epi32(row_mask as i32);
    let masks_lo = _mm_set_epi32(0x10, 0x20, 0x40, 0x80);
    let masks_hi = _mm_set_epi32(0x01, 0x02, 0x04, 0x08);
    let cmp_lo = _mm_cmpgt_epi32(_mm_and_si128(bcast, masks_lo), zero);
    let cmp_hi = _mm_cmpgt_epi32(_mm_and_si128(bcast, masks_hi), zero);
    let (bg_lo, bg_hi) = if bg_color == 0xFFFFFFFF {
        (
            _mm_loadu_si128(dst as *const __m128i),
            _mm_loadu_si128(dst.add(4) as *const __m128i),
        )
    } else {
        let solid = _mm_set1_epi32(bg_color as i32);
        (solid, solid)
    };
    let res_lo = _mm_or_si128(
        _mm_and_si128(cmp_lo, fg_vec),
        _mm_andnot_si128(cmp_lo, bg_lo),
    );
    let res_hi = _mm_or_si128(
        _mm_and_si128(cmp_hi, fg_vec),
        _mm_andnot_si128(cmp_hi, bg_hi),
    );
    _mm_storeu_si128(dst as *mut __m128i, res_lo);
    _mm_storeu_si128(dst.add(4) as *mut __m128i, res_hi);
}

/// # Safety
/// If non-null, `dst` must be valid for writing 8 `u32` pixels.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_draw_glyph_row_avx2(
    dst: *mut u32,
    row_mask: u8,
    fg_color: u32,
    bg_color: u32,
) {
    if dst.is_null() {
        return;
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "sse2"))]
    {
        if crate::fb_damage::has_usable_avx2() {
            draw_glyph_row_avx2_ymm(dst, row_mask, fg_color, bg_color);
        } else {
            draw_glyph_row_sse2(dst, row_mask, fg_color, bg_color);
        }
        return;
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "sse2")))]
    for col in 0..8 {
        let bit = (row_mask & (128 >> col)) != 0;
        if bit {
            core::ptr::write_volatile(dst.add(col), fg_color);
        } else if bg_color != 0xFFFFFFFF {
            core::ptr::write_volatile(dst.add(col), bg_color);
        }
    }
}

#[derive(Clone, Copy)]
struct ValidatedBlitSpan {
    vram_base: u64,
    vram_pitch: u64,
    ram_base: u64,
    ram_pitch: u64,
    aligned_x0: u64,
    y0: u64,
    y1: u64,
    blit_w: usize,
}

/// Validates and clips dirty/blend rectangle coordinates, pitches, and pointer arithmetic with
/// zero integer wraparound and strict `FB_BAR_SIZE_BYTES` bounds checking.
unsafe fn validate_blit_span(
    src_backbuffer: i64,
    src_pitch: i64,
    dst_x: i64,
    dst_y: i64,
    width: i64,
    height: i64,
) -> Option<ValidatedBlitSpan> {
    if !FB.ready
        || FB.addr == 0
        || src_backbuffer <= 0
        || src_pitch <= 0
        || width <= 0
        || height <= 0
    {
        return None;
    }
    let fb_w = i64::from(FB.width);
    let fb_h = i64::from(FB.height);
    let vram_pitch = u64::from(FB.pitch);
    let fb_bar_bytes = crate::framebuffer::active_fb_bar_size_bytes();
    if vram_pitch.checked_mul(u64::from(FB.height))? > fb_bar_bytes {
        return None;
    }

    let x0 = dst_x.max(0);
    let y0 = dst_y.max(0);
    let x1 = dst_x.saturating_add(width).min(fb_w);
    let y1 = dst_y.saturating_add(height).min(fb_h);
    if x0 >= x1 || y0 >= y1 {
        return None;
    }

    let aligned_x0 = (x0 & !7) as u64;
    let ux1 = x1 as u64;
    let blit_w = (ux1 - aligned_x0) as usize;
    let row_end_bytes = ux1.checked_mul(4)?;
    let ram_pitch = src_pitch as u64;
    if (ram_pitch & 3) != 0 || row_end_bytes > ram_pitch || row_end_bytes > vram_pitch {
        return None;
    }

    let last_row = (y1 - 1) as u64;
    let vram_last_end = last_row
        .checked_mul(vram_pitch)?
        .checked_add(row_end_bytes)?;
    if vram_last_end > fb_bar_bytes {
        return None;
    }
    let vram_base = FB.addr;
    let ram_base = src_backbuffer as u64;
    let _vram_end = vram_base.checked_add(vram_last_end)?;
    let ram_last_end = last_row
        .checked_mul(ram_pitch)?
        .checked_add(row_end_bytes)?;
    let _ram_end = ram_base.checked_add(ram_last_end)?;

    Some(ValidatedBlitSpan {
        vram_base,
        vram_pitch,
        ram_base,
        ram_pitch,
        aligned_x0,
        y0: y0 as u64,
        y1: y1 as u64,
        blit_w,
    })
}

/// Blits a validated dirty rectangle without emitting a trailing store fence (used by
/// `hr_fb_damage_blit` to batch multiple dirty rects under a single `_mm_sfence()`).
pub(crate) unsafe fn blit_dirty_rect_nofence(
    src_backbuffer: i64,
    src_pitch: i64,
    dst_x: i64,
    dst_y: i64,
    width: i64,
    height: i64,
) -> bool {
    let Some(span) = validate_blit_span(src_backbuffer, src_pitch, dst_x, dst_y, width, height)
    else {
        return false;
    };
    let x_bytes = span.aligned_x0 * 4;
    let mut row = span.y0;
    while row < span.y1 {
        let dst_ptr = (span.vram_base + row * span.vram_pitch + x_bytes) as *mut u32;
        let src_ptr = (span.ram_base + row * span.ram_pitch + x_bytes) as *const u32;
        copy_row_avx2_stream(dst_ptr, src_ptr, span.blit_w);
        row += 1;
    }
    true
}

/// # Safety
/// `src_backbuffer` must address a valid pixel buffer with stride `src_pitch` covering the clipped rectangle.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_blit_dirty(
    src_backbuffer: i64,
    src_pitch: i64,
    dst_x: i64,
    dst_y: i64,
    width: i64,
    height: i64,
) {
    if blit_dirty_rect_nofence(src_backbuffer, src_pitch, dst_x, dst_y, width, height) {
        #[cfg(target_arch = "x86_64")]
        core::arch::x86_64::_mm_sfence();
    }
}

/// # Safety
/// `src_backbuffer` must address a valid pixel buffer with stride `src_pitch` covering the clipped rectangle.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_blend_rect(
    src_backbuffer: i64,
    src_pitch: i64,
    dst_x: i64,
    dst_y: i64,
    width: i64,
    height: i64,
    alpha: i64,
) {
    let Some(span) = validate_blit_span(src_backbuffer, src_pitch, dst_x, dst_y, width, height)
    else {
        return;
    };
    let global_alpha = (alpha & 0xFF) as u8;
    let x_bytes = span.aligned_x0 * 4;
    let mut row = span.y0;
    while row < span.y1 {
        let dst_ptr = (span.vram_base + row * span.vram_pitch + x_bytes) as *mut u32;
        let src_ptr = (span.ram_base + row * span.ram_pitch + x_bytes) as *const u32;
        #[cfg(target_arch = "x86_64")]
        blend_row_avx2(dst_ptr, src_ptr, span.blit_w, global_alpha);
        #[cfg(not(target_arch = "x86_64"))]
        {
            let a = u32::from(global_alpha);
            let inv_a = 255 - a;
            for col in 0..span.blit_w {
                let s = core::ptr::read_volatile(src_ptr.add(col));
                let d = core::ptr::read_volatile(dst_ptr.add(col));
                let r = div_255_fast(((s >> 16) & 0xFF) * a + ((d >> 16) & 0xFF) * inv_a);
                let g = div_255_fast(((s >> 8) & 0xFF) * a + ((d >> 8) & 0xFF) * inv_a);
                let b = div_255_fast((s & 0xFF) * a + (d & 0xFF) * inv_a);
                core::ptr::write_volatile(dst_ptr.add(col), (a << 24) | (r << 16) | (g << 8) | b);
            }
        }
        row += 1;
    }
    #[cfg(target_arch = "x86_64")]
    core::arch::x86_64::_mm_sfence();
}

/// # Safety
/// `dst` and `src` must be valid for `count` `u32` pixels.
#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
pub unsafe fn chromakey_blend_row_avx2(
    mut dst: *mut u32,
    mut src: *const u32,
    mut count: usize,
    key_color: u32,
    bg_color: u32,
    global_alpha: u8,
) {
    if count == 0 {
        return;
    }

    let key_vec = _mm256_set1_epi32(key_color as i32);
    let bg_vec = _mm256_set1_epi32(bg_color as i32);
    let zero = _mm256_setzero_si256();

    while count > 0 && ((dst as usize) & 31) != 0 {
        let s = core::ptr::read_volatile(src);
        if (s & 0x00FFFFFF) == (key_color & 0x00FFFFFF) {
            core::ptr::write_volatile(dst, bg_color);
        } else if global_alpha == 255 {
            core::ptr::write_volatile(dst, s);
        } else if global_alpha > 0 {
            let d = core::ptr::read_volatile(dst);
            let a = global_alpha as u32;
            let inv_a = 255 - a;
            let r = div_255_fast(((s >> 16) & 0xFF) * a + ((d >> 16) & 0xFF) * inv_a);
            let g = div_255_fast(((s >> 8) & 0xFF) * a + ((d >> 8) & 0xFF) * inv_a);
            let b = div_255_fast((s & 0xFF) * a + (d & 0xFF) * inv_a);
            core::ptr::write_volatile(dst, (a << 24) | (r << 16) | (g << 8) | b);
        }
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }

    let g_alpha_scaled = (global_alpha as u16 * 257) as u16 as i16;
    let g_alpha_vec = _mm256_set1_epi16(g_alpha_scaled);
    let max_16 = _mm256_set1_epi16(-1);
    let inv_g_alpha_vec = _mm256_sub_epi16(max_16, g_alpha_vec);

    while count >= 8 {
        let v_src = _mm256_loadu_si256(src as *const __m256i);
        let v_dst = _mm256_loadu_si256(dst as *const __m256i);

        let key_mask = _mm256_cmpeq_epi32(v_src, key_vec);

        let v_pixels = if global_alpha == 255 {
            v_src
        } else {
            let src_lo = _mm256_unpacklo_epi8(v_src, zero);
            let dst_lo = _mm256_unpacklo_epi8(v_dst, zero);
            let src_hi = _mm256_unpackhi_epi8(v_src, zero);
            let dst_hi = _mm256_unpackhi_epi8(v_dst, zero);

            let src_lo_b = _mm256_mulhi_epu16(src_lo, g_alpha_vec);
            let dst_lo_b = _mm256_mulhi_epu16(dst_lo, inv_g_alpha_vec);
            let blended_lo = _mm256_add_epi16(src_lo_b, dst_lo_b);

            let src_hi_b = _mm256_mulhi_epu16(src_hi, g_alpha_vec);
            let dst_hi_b = _mm256_mulhi_epu16(dst_hi, inv_g_alpha_vec);
            let blended_hi = _mm256_add_epi16(src_hi_b, dst_hi_b);

            _mm256_packus_epi16(blended_lo, blended_hi)
        };

        let result = _mm256_blendv_epi8(v_pixels, bg_vec, key_mask);

        if ((dst as usize) & 31) == 0 {
            _mm256_stream_si256(dst as *mut __m256i, result);
        } else {
            _mm256_storeu_si256(dst as *mut __m256i, result);
        }

        src = src.add(8);
        dst = dst.add(8);
        count -= 8;
    }

    while count > 0 {
        let s = core::ptr::read_volatile(src);
        if (s & 0x00FFFFFF) == (key_color & 0x00FFFFFF) {
            core::ptr::write_volatile(dst, bg_color);
        } else if global_alpha == 255 {
            core::ptr::write_volatile(dst, s);
        } else if global_alpha > 0 {
            let d = core::ptr::read_volatile(dst);
            let a = global_alpha as u32;
            let inv_a = 255 - a;
            let r = div_255_fast(((s >> 16) & 0xFF) * a + ((d >> 16) & 0xFF) * inv_a);
            let g = div_255_fast(((s >> 8) & 0xFF) * a + ((d >> 8) & 0xFF) * inv_a);
            let b = div_255_fast((s & 0xFF) * a + (d & 0xFF) * inv_a);
            core::ptr::write_volatile(dst, (a << 24) | (r << 16) | (g << 8) | b);
        }
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

/// # Safety
/// `dst` and `src` must be valid for `count` `u32` pixels.
#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
pub unsafe fn chromakey_blend_row_avx2(
    mut dst: *mut u32,
    mut src: *const u32,
    mut count: usize,
    key_color: u32,
    bg_color: u32,
    global_alpha: u8,
) {
    let a = global_alpha as u32;
    let inv_a = 255 - a;
    while count > 0 {
        let s = core::ptr::read_volatile(src);
        if (s & 0x00FFFFFF) == (key_color & 0x00FFFFFF) {
            core::ptr::write_volatile(dst, bg_color);
        } else if a == 255 {
            core::ptr::write_volatile(dst, s);
        } else if a > 0 {
            let d = core::ptr::read_volatile(dst);
            let r = div_255_fast(((s >> 16) & 0xFF) * a + ((d >> 16) & 0xFF) * inv_a);
            let g = div_255_fast(((s >> 8) & 0xFF) * a + ((d >> 8) & 0xFF) * inv_a);
            let b = div_255_fast((s & 0xFF) * a + (d & 0xFF) * inv_a);
            core::ptr::write_volatile(dst, (a << 24) | (r << 16) | (g << 8) | b);
        }
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

/// # Safety
/// `src_backbuffer` must address a valid pixel buffer with stride `src_pitch` covering the clipped rectangle.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_chromakey_blend_rect(
    src_backbuffer: i64,
    src_pitch: i64,
    dst_x: i64,
    dst_y: i64,
    width: i64,
    height: i64,
    key_color: i64,
    bg_color: i64,
    alpha: i64,
) {
    let Some(span) = validate_blit_span(src_backbuffer, src_pitch, dst_x, dst_y, width, height)
    else {
        return;
    };
    let global_alpha = (alpha & 0xFF) as u8;
    let key_c = key_color as u32;
    let bg_c = bg_color as u32;
    let x_bytes = span.aligned_x0 * 4;

    let mut row = span.y0;
    while row < span.y1 {
        let dst_ptr = (span.vram_base + row * span.vram_pitch + x_bytes) as *mut u32;
        let src_ptr = (span.ram_base + row * span.ram_pitch + x_bytes) as *const u32;
        chromakey_blend_row_avx2(dst_ptr, src_ptr, span.blit_w, key_c, bg_c, global_alpha);
        row += 1;
    }

    #[cfg(target_arch = "x86_64")]
    {
        core::arch::x86_64::_mm_sfence();
    }
}

/// # Safety
/// `dst` and `src` must be valid for `count` `u32` pixels.
#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
pub unsafe fn alpha_blend_shadow_row_avx2(
    mut dst: *mut u32,
    mut src: *const u32,
    mut count: usize,
    global_alpha: u8,
) {
    if global_alpha == 0 {
        return;
    }

    let zero = _mm256_setzero_si256();
    let max_16 = _mm256_set1_epi16(-1);
    let g_alpha_scaled = (global_alpha as u16 * 257) as u16 as i16;
    let g_alpha_vec = _mm256_set1_epi16(g_alpha_scaled);
    let scale_257 = _mm256_set1_epi16(257);

    while count >= 8 {
        let v_src = _mm256_loadu_si256(src as *const __m256i);
        let v_dst = _mm256_loadu_si256(dst as *const __m256i);

        let src_lo = _mm256_unpacklo_epi8(v_src, zero);
        let dst_lo = _mm256_unpacklo_epi8(v_dst, zero);
        let src_hi = _mm256_unpackhi_epi8(v_src, zero);
        let dst_hi = _mm256_unpackhi_epi8(v_dst, zero);

        let alpha_lo_0 = _mm256_shufflelo_epi16::<0xFF>(src_lo);
        let alpha_lo_px = _mm256_shufflehi_epi16::<0xFF>(alpha_lo_0);
        let alpha_hi_0 = _mm256_shufflelo_epi16::<0xFF>(src_hi);
        let alpha_hi_px = _mm256_shufflehi_epi16::<0xFF>(alpha_hi_0);

        let mut alpha_lo_scaled = _mm256_mullo_epi16(alpha_lo_px, scale_257);
        let mut alpha_hi_scaled = _mm256_mullo_epi16(alpha_hi_px, scale_257);

        if global_alpha < 255 {
            alpha_lo_scaled = _mm256_mulhi_epu16(alpha_lo_scaled, g_alpha_vec);
            alpha_hi_scaled = _mm256_mulhi_epu16(alpha_hi_scaled, g_alpha_vec);
        }

        let inv_alpha_lo = _mm256_sub_epi16(max_16, alpha_lo_scaled);
        let inv_alpha_hi = _mm256_sub_epi16(max_16, alpha_hi_scaled);

        let src_lo_blend = _mm256_mulhi_epu16(src_lo, alpha_lo_scaled);
        let dst_lo_blend = _mm256_mulhi_epu16(dst_lo, inv_alpha_lo);
        let blended_lo = _mm256_add_epi16(src_lo_blend, dst_lo_blend);

        let src_hi_blend = _mm256_mulhi_epu16(src_hi, alpha_hi_scaled);
        let dst_hi_blend = _mm256_mulhi_epu16(dst_hi, inv_alpha_hi);
        let blended_hi = _mm256_add_epi16(src_hi_blend, dst_hi_blend);

        let v_result = _mm256_packus_epi16(blended_lo, blended_hi);

        if ((dst as usize) & 31) == 0 {
            _mm256_stream_si256(dst as *mut __m256i, v_result);
        } else {
            _mm256_storeu_si256(dst as *mut __m256i, v_result);
        }

        src = src.add(8);
        dst = dst.add(8);
        count -= 8;
    }

    while count > 0 {
        let s = core::ptr::read_volatile(src);
        let d = core::ptr::read_volatile(dst);
        let s_a_px = (s >> 24) & 0xFF;
        let s_a = div_255_fast(s_a_px * global_alpha as u32);
        if s_a == 255 {
            core::ptr::write_volatile(dst, s);
        } else if s_a > 0 {
            let inv_a = 255 - s_a;
            let r = div_255_fast(((s >> 16) & 0xFF) * s_a + ((d >> 16) & 0xFF) * inv_a);
            let g = div_255_fast(((s >> 8) & 0xFF) * s_a + ((d >> 8) & 0xFF) * inv_a);
            let b = div_255_fast((s & 0xFF) * s_a + (d & 0xFF) * inv_a);
            let out_a = div_255_fast(s_a * s_a + ((d >> 24) & 0xFF) * inv_a).max(s_a);
            core::ptr::write_volatile(dst, (out_a << 24) | (r << 16) | (g << 8) | b);
        }
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

/// # Safety
/// `dst` and `src` must be valid for `count` `u32` pixels.
#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
pub unsafe fn alpha_blend_shadow_row_avx2(
    mut dst: *mut u32,
    mut src: *const u32,
    mut count: usize,
    global_alpha: u8,
) {
    if global_alpha == 0 {
        return;
    }
    while count > 0 {
        let s = core::ptr::read_volatile(src);
        let d = core::ptr::read_volatile(dst);
        let s_a_px = (s >> 24) & 0xFF;
        let s_a = div_255_fast(s_a_px * global_alpha as u32);
        if s_a == 255 {
            core::ptr::write_volatile(dst, s);
        } else if s_a > 0 {
            let inv_a = 255 - s_a;
            let r = div_255_fast(((s >> 16) & 0xFF) * s_a + ((d >> 16) & 0xFF) * inv_a);
            let g = div_255_fast(((s >> 8) & 0xFF) * s_a + ((d >> 8) & 0xFF) * inv_a);
            let b = div_255_fast((s & 0xFF) * s_a + (d & 0xFF) * inv_a);
            let out_a = div_255_fast(s_a * s_a + ((d >> 24) & 0xFF) * inv_a).max(s_a);
            core::ptr::write_volatile(dst, (out_a << 24) | (r << 16) | (g << 8) | b);
        }
        dst = dst.add(1);
        src = src.add(1);
        count -= 1;
    }
}

/// # Safety
/// `src_backbuffer` must address a valid pixel buffer with stride `src_pitch` covering the clipped rectangle.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_alpha_blend_shadow_avx2(
    src_backbuffer: i64,
    src_pitch: i64,
    dst_x: i64,
    dst_y: i64,
    width: i64,
    height: i64,
    alpha: i64,
) {
    let Some(span) = validate_blit_span(src_backbuffer, src_pitch, dst_x, dst_y, width, height)
    else {
        return;
    };
    let global_alpha = (alpha & 0xFF) as u8;
    let x_bytes = span.aligned_x0 * 4;

    let mut row = span.y0;
    while row < span.y1 {
        let dst_ptr = (span.vram_base + row * span.vram_pitch + x_bytes) as *mut u32;
        let src_ptr = (span.ram_base + row * span.ram_pitch + x_bytes) as *const u32;
        alpha_blend_shadow_row_avx2(dst_ptr, src_ptr, span.blit_w, global_alpha);
        row += 1;
    }

    #[cfg(target_arch = "x86_64")]
    {
        core::arch::asm!("sfence", options(nostack, preserves_flags));
    }
}

mod fb_glyph_avx2;
pub use fb_glyph_avx2::*;

#[cfg(all(test, target_arch = "x86_64", target_feature = "sse2"))]
mod tests {
    use super::avx512_hw_and_os_enabled;

    #[test]
    fn test_avx512_requires_leaf7_osxsave_and_xcr0_opmask_zmm_bits() {
        const OSXSAVE: u32 = 1 << 27;
        const AVX512F: u32 = 1 << 16;
        assert!(
            !avx512_hw_and_os_enabled(0, OSXSAVE, AVX512F, 0xE7),
            "AVX-512 must be disabled when CPUID.0:EAX < 7"
        );
        assert!(
            !avx512_hw_and_os_enabled(6, OSXSAVE, AVX512F, 0xE7),
            "AVX-512 must be disabled when CPUID.0:EAX is 6 (< 7)"
        );
        assert!(
            !avx512_hw_and_os_enabled(7, OSXSAVE, AVX512F, 0x07),
            "AVX-512 must be disabled when OS XCR0 only enables x87+SSE+AVX (0x07)"
        );
        assert!(
            !avx512_hw_and_os_enabled(7, 0, AVX512F, 0xE7),
            "AVX-512 must be disabled when CPUID.1:ECX.OSXSAVE is 0"
        );
        assert!(!avx512_hw_and_os_enabled(7, OSXSAVE, 0, 0xE7));
        assert!(!avx512_hw_and_os_enabled(7, OSXSAVE, AVX512F, 0xC6));
        assert!(avx512_hw_and_os_enabled(7, OSXSAVE, AVX512F, 0xE6));
        assert!(avx512_hw_and_os_enabled(0x16, OSXSAVE, AVX512F, 0xE7));
    }

    #[test]
    fn test_simd_copy_blend_and_glyph_row_sse2_avx2_parity() {
        let src: [u32; 25] = core::array::from_fn(|i| 0xFF00_0000 | ((i as u32) * 0x0007_0503));
        let mut dst_sse = [0u32; 25];
        let mut dst_rt = [0u32; 25];
        unsafe {
            super::copy_row_sse2_stream(dst_sse.as_mut_ptr(), src.as_ptr(), src.len());
            super::copy_row_avx2_stream(dst_rt.as_mut_ptr(), src.as_ptr(), src.len());
        }
        assert_eq!(dst_sse, src);
        assert_eq!(dst_rt, src);

        let mut blend_sse = [0xFF20_4060u32; 25];
        let mut blend_rt = [0xFF20_4060u32; 25];
        unsafe {
            super::blend_row_sse2(blend_sse.as_mut_ptr(), src.as_ptr(), src.len(), 128);
            super::blend_row_avx2(blend_rt.as_mut_ptr(), src.as_ptr(), src.len(), 128);
        }
        assert_eq!(blend_sse, blend_rt);

        let fg = 0xFFAA_BBCCu32;
        let bg = 0xFF11_2233u32;
        for mask in [0x00u8, 0xFF, 0xA5, 0x81, 0x3C] {
            let mut g_sse = [0xDEAD_BEEFu32; 8];
            let mut g_rt = [0xDEAD_BEEFu32; 8];
            unsafe {
                super::draw_glyph_row_sse2(g_sse.as_mut_ptr(), mask, fg, bg);
                super::hr_fb_draw_glyph_row_avx2(g_rt.as_mut_ptr(), mask, fg, bg);
            }
            assert_eq!(g_sse, g_rt);
            for col in 0..8 {
                let expect = if (mask & (128 >> col)) != 0 { fg } else { bg };
                assert_eq!(g_rt[col], expect);
            }
        }
    }
}
