//! Anti-aliased alpha glyph rasterization (`AVX2` 256-bit SIMD + scalar fallback).

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
use core::arch::x86_64::*;

use super::*;

/// # Safety
/// If non-null and positive dimensions, `dst` and `alpha_ptr` must be valid for `width` x `height` pixels.
#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
pub unsafe fn draw_aa_glyph_avx2(
    dst: *mut u32,
    alpha_ptr: *const u8,
    width: i64,
    height: i64,
    pitch: i64,
    fg_color: u32,
) {
    if dst.is_null() || alpha_ptr.is_null() || width <= 0 || height <= 0 {
        return;
    }

    let w = width as usize;
    let h = height as usize;
    let pitch_bytes = if pitch <= 0 {
        w * 4
    } else if (pitch as usize) >= w * 4 {
        pitch as usize
    } else {
        (pitch as usize) * 4
    };

    let fg_vec = _mm256_set1_epi32(fg_color as i32);
    let zero = _mm256_setzero_si256();
    let max_16 = _mm256_set1_epi16(-1);

    for row in 0..h {
        let dst_row = (dst as *mut u8).add(row * pitch_bytes) as *mut u32;
        let alpha_row = alpha_ptr.add(row * w);
        let mut col = 0;

        while col + 8 <= w {
            let alpha_bytes_ptr = alpha_row.add(col);
            let a0 = (*alpha_bytes_ptr.add(0) as u16) * 257;
            let a1 = (*alpha_bytes_ptr.add(1) as u16) * 257;
            let a2 = (*alpha_bytes_ptr.add(2) as u16) * 257;
            let a3 = (*alpha_bytes_ptr.add(3) as u16) * 257;
            let a4 = (*alpha_bytes_ptr.add(4) as u16) * 257;
            let a5 = (*alpha_bytes_ptr.add(5) as u16) * 257;
            let a6 = (*alpha_bytes_ptr.add(6) as u16) * 257;
            let a7 = (*alpha_bytes_ptr.add(7) as u16) * 257;

            let sum_a = a0 as u32
                + a1 as u32
                + a2 as u32
                + a3 as u32
                + a4 as u32
                + a5 as u32
                + a6 as u32
                + a7 as u32;
            if sum_a == 0 {
                col += 8;
                continue;
            }

            let cur_dst_ptr = dst_row.add(col);

            if sum_a == 8 * 65535 {
                if ((cur_dst_ptr as usize) & 31) == 0 {
                    _mm256_stream_si256(cur_dst_ptr as *mut __m256i, fg_vec);
                } else {
                    _mm256_storeu_si256(cur_dst_ptr as *mut __m256i, fg_vec);
                }
                col += 8;
                continue;
            }

            let alpha_lo = _mm256_set_epi16(
                a5 as i16, a5 as i16, a5 as i16, a5 as i16, a4 as i16, a4 as i16, a4 as i16,
                a4 as i16, a1 as i16, a1 as i16, a1 as i16, a1 as i16, a0 as i16, a0 as i16,
                a0 as i16, a0 as i16,
            );

            let alpha_hi = _mm256_set_epi16(
                a7 as i16, a7 as i16, a7 as i16, a7 as i16, a6 as i16, a6 as i16, a6 as i16,
                a6 as i16, a3 as i16, a3 as i16, a3 as i16, a3 as i16, a2 as i16, a2 as i16,
                a2 as i16, a2 as i16,
            );

            let v_dst = _mm256_loadu_si256(cur_dst_ptr as *const __m256i);

            let src_lo = _mm256_unpacklo_epi8(fg_vec, zero);
            let dst_lo = _mm256_unpacklo_epi8(v_dst, zero);
            let src_hi = _mm256_unpackhi_epi8(fg_vec, zero);
            let dst_hi = _mm256_unpackhi_epi8(v_dst, zero);

            let inv_alpha_lo = _mm256_sub_epi16(max_16, alpha_lo);
            let inv_alpha_hi = _mm256_sub_epi16(max_16, alpha_hi);

            let src_lo_b = _mm256_mulhi_epu16(src_lo, alpha_lo);
            let dst_lo_b = _mm256_mulhi_epu16(dst_lo, inv_alpha_lo);
            let blended_lo = _mm256_add_epi16(src_lo_b, dst_lo_b);

            let src_hi_b = _mm256_mulhi_epu16(src_hi, alpha_hi);
            let dst_hi_b = _mm256_mulhi_epu16(dst_hi, inv_alpha_hi);
            let blended_hi = _mm256_add_epi16(src_hi_b, dst_hi_b);

            let v_result = _mm256_packus_epi16(blended_lo, blended_hi);

            if ((cur_dst_ptr as usize) & 31) == 0 {
                _mm256_stream_si256(cur_dst_ptr as *mut __m256i, v_result);
            } else {
                _mm256_storeu_si256(cur_dst_ptr as *mut __m256i, v_result);
            }

            col += 8;
        }

        while col < w {
            let a = *alpha_row.add(col);
            let cur_dst_ptr = dst_row.add(col);
            if a == 255 {
                core::ptr::write_volatile(cur_dst_ptr, fg_color);
            } else if a > 0 {
                let d = core::ptr::read_volatile(cur_dst_ptr);
                let a32 = a as u32;
                let inv_a = 255 - a32;
                let fg_r = (fg_color >> 16) & 0xFF;
                let fg_g = (fg_color >> 8) & 0xFF;
                let fg_b = fg_color & 0xFF;
                let fg_a = (fg_color >> 24) & 0xFF;

                let dst_r = (d >> 16) & 0xFF;
                let dst_g = (d >> 8) & 0xFF;
                let dst_b = d & 0xFF;
                let dst_a = (d >> 24) & 0xFF;

                let r = div_255_fast(fg_r * a32 + dst_r * inv_a);
                let g = div_255_fast(fg_g * a32 + dst_g * inv_a);
                let b = div_255_fast(fg_b * a32 + dst_b * inv_a);
                let out_a = if fg_a == 0 {
                    255
                } else {
                    div_255_fast(fg_a * a32 + dst_a * inv_a)
                };

                core::ptr::write_volatile(cur_dst_ptr, (out_a << 24) | (r << 16) | (g << 8) | b);
            }
            col += 1;
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        core::arch::x86_64::_mm_sfence();
    }
}

/// # Safety
/// If non-null and positive dimensions, `dst` and `alpha_ptr` must be valid for `width` x `height` pixels.
#[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
pub unsafe fn draw_aa_glyph_avx2(
    dst: *mut u32,
    alpha_ptr: *const u8,
    width: i64,
    height: i64,
    pitch: i64,
    fg_color: u32,
) {
    if dst.is_null() || alpha_ptr.is_null() || width <= 0 || height <= 0 {
        return;
    }

    let w = width as usize;
    let h = height as usize;
    let pitch_bytes = if pitch <= 0 {
        w * 4
    } else if (pitch as usize) >= w * 4 {
        pitch as usize
    } else {
        (pitch as usize) * 4
    };

    for row in 0..h {
        let dst_row = (dst as *mut u8).add(row * pitch_bytes) as *mut u32;
        let alpha_row = alpha_ptr.add(row * w);

        for col in 0..w {
            let a = *alpha_row.add(col);
            let cur_dst_ptr = dst_row.add(col);
            if a == 255 {
                core::ptr::write_volatile(cur_dst_ptr, fg_color);
            } else if a > 0 {
                let d = core::ptr::read_volatile(cur_dst_ptr);
                let a32 = a as u32;
                let inv_a = 255 - a32;
                let fg_r = (fg_color >> 16) & 0xFF;
                let fg_g = (fg_color >> 8) & 0xFF;
                let fg_b = fg_color & 0xFF;
                let fg_a = (fg_color >> 24) & 0xFF;

                let dst_r = (d >> 16) & 0xFF;
                let dst_g = (d >> 8) & 0xFF;
                let dst_b = d & 0xFF;
                let dst_a = (d >> 24) & 0xFF;

                let r = div_255_fast(fg_r * a32 + dst_r * inv_a);
                let g = div_255_fast(fg_g * a32 + dst_g * inv_a);
                let b = div_255_fast(fg_b * a32 + dst_b * inv_a);
                let out_a = if fg_a == 0 {
                    255
                } else {
                    div_255_fast(fg_a * a32 + dst_a * inv_a)
                };

                core::ptr::write_volatile(cur_dst_ptr, (out_a << 24) | (r << 16) | (g << 8) | b);
            }
        }
    }
}

/// # Safety
/// If non-null and positive dimensions, `dst` and `alpha_ptr` must be valid for `width` x `height` pixels.
#[no_mangle]
pub unsafe extern "C" fn hr_fb_draw_aa_glyph_avx2(
    dst: *mut u32,
    alpha_ptr: *const u8,
    width: i64,
    height: i64,
    pitch: i64,
    fg_color: u32,
) {
    draw_aa_glyph_avx2(dst, alpha_ptr, width, height, pitch, fg_color);
}
