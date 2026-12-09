//! Navigation, HTTP/HTTPS fetching, mouse-click/scroll routing, and AVX2 + scalar
//! framebuffer post-processing for the standalone HR-OS Servo ELF (`boot/servo_entry.rs`).

#[cfg(target_feature = "sse2")]
use core::arch::x86_64::{
    __cpuid, __cpuid_count, __m256i, _mm256_and_si256, _mm256_cmpeq_epi32, _mm256_loadu_si256,
    _mm256_movemask_epi8, _mm256_set1_epi32,
};
use core::{hint::spin_loop, sync::atomic::Ordering};

use crate::{
    hr_clear_exception_recovery, hr_debug_log_arena, hr_fb_damage_add, hr_fb_damage_reset,
    hr_http_fetch_libc, hr_mouse_has_event, hr_servo_inject_event, hr_servo_present_frame,
    hr_servo_render_page, hr_servo_tick, hr_set_exception_recovery, is_desktop_shell, log,
    log_hardware_wx_aslr_attestation, log_hex, present_dram_to_vram, set_servo_explicit_origin,
    weak_fn_present, ACID2_HTML, DESKTOP_SHELL_HTML, DRAM_BACKBUFFER, FIRST_FRAME_PRESENTED,
    MAX_SCREEN_HEIGHT, MAX_SCREEN_WIDTH, SCROLL_Y, URL_BAR_FOCUSED, URL_BAR_HEIGHT, URL_BUF,
    URL_LEN,
};

/// Maximum HTTP navigation payload size (8 MiB), matching `servo_port::http_and_nav`.
const HTTP_FETCH_CAP: usize = 8 * 1024 * 1024;

extern "C" {
    #[linkage = "weak"]
    fn hr_http_fetch(
        url_ptr: *const u8,
        url_len: usize,
        out_buf: *mut u8,
        out_buf_max: usize,
    ) -> usize;
    fn malloc(size: usize) -> *mut u8;
    fn free(ptr: *mut u8);
}

/// Adjust scroll position by `delta` pixels. Returns `true` if changed.
pub unsafe fn scroll_by(delta: i64, screen_h: usize) -> bool {
    if is_desktop_shell() {
        return false;
    }
    let top_offset = URL_BAR_HEIGHT as i64;
    let max_scroll = (MAX_SCREEN_HEIGHT as i64) - (screen_h as i64) + top_offset;
    let new_y = SCROLL_Y + delta;
    let clamped = new_y.clamp(0, max_scroll);
    if clamped != SCROLL_Y {
        SCROLL_Y = clamped;
        true
    } else {
        false
    }
}

/// Handle a mouse click at screen coordinates `(mx, my)`.
pub(crate) unsafe fn handle_mouse_click(
    mx: i32,
    my: i32,
    fb: *mut u8,
    w: usize,
    h: usize,
    stride: usize,
    fb_addr: u64,
    fb_width: u64,
    fb_height: u64,
    fb_pitch: u64,
) -> bool {
    let top_offset = if is_desktop_shell() {
        0
    } else {
        URL_BAR_HEIGHT
    };
    if (my as u64) < top_offset {
        URL_BAR_FOCUSED = true;
        return false;
    }
    URL_BAR_FOCUSED = false;
    let page_y = my as i64 + SCROLL_Y - top_offset as i64;

    let mut injected = false;
    if weak_fn_present(hr_servo_inject_event as *const ())
        && hr_servo_inject_event(2, mx, page_y as i32, 0) == 0
    {
        injected = true;
        if hr_mouse_has_event() == 0 {
            for _ in 0..8 {
                spin_loop();
            }
        }
    }

    if !injected {
        if URL_LEN > 0 {
            navigate_to_url(fb, w, h, stride, fb_addr, fb_width, fb_height, fb_pitch);
        }
        false
    } else {
        true
    }
}

/// Fetch a URL over HTTP/HTTPS into a caller-supplied buffer via `libc_stubs::hr_http_fetch`.
unsafe fn fetch_into_buffer(url: *const u8, url_len: usize, buf: *mut u8, cap: usize) -> usize {
    log(b"[NET-FETCH] Starting network fetch via libc_stubs...");
    let fetched_len = if weak_fn_present(hr_http_fetch as *const ()) {
        hr_http_fetch(url, url_len, buf, cap)
    } else {
        hr_http_fetch_libc(url, url_len, buf, cap)
    };
    if fetched_len > 0 {
        log_hex(
            b"[NET-FETCH] Network fetch succeeded, bytes: ",
            fetched_len as u64,
        );
        fetched_len
    } else {
        log(b"[NET-FETCH] Network fetch returned 0 bytes");
        0
    }
}

unsafe fn sync_full_dram_to_vram(fb: *mut u8, w: usize, h: usize, stride: usize) {
    let backbuf_ptr = &raw mut DRAM_BACKBUFFER.0 as *mut u8;
    post_process_framebuffer(backbuf_ptr, w, h, w * 4);
    SCROLL_Y = 0;
    hr_fb_damage_add(0, 0, w as i64, h as i64);
    FIRST_FRAME_PRESENTED.store(true, Ordering::Release);
    present_dram_to_vram(fb, w, h, stride);
}

const NET_ERROR_HTML: &[u8] = b"<!DOCTYPE html><html><body style=\"background:#0f172a;color:#f8fafc;font-family:sans-serif;padding:24px\"><h2>Network Navigation Failed</h2><p>Unable to fetch remote document.</p></body></html>";

unsafe fn resolve_navigation_payload<'a>(
    url_slice: &'a [u8],
    out_heap_buf: &mut *mut u8,
) -> (*const u8, usize, &'a [u8]) {
    *out_heap_buf = core::ptr::null_mut();
    let is_desktop = url_slice.is_empty() || url_slice.starts_with(b"about:desktop");
    let is_acid2 = url_slice.starts_with(b"about:acid2") || url_slice == b"acid2.html";
    let is_net = url_slice.starts_with(b"http://") || url_slice.starts_with(b"https://");

    if is_acid2 {
        (ACID2_HTML.as_ptr(), ACID2_HTML.len(), b"about:acid2")
    } else if is_desktop {
        (
            DESKTOP_SHELL_HTML.as_ptr(),
            DESKTOP_SHELL_HTML.len(),
            b"about:desktop",
        )
    } else if is_net {
        let heap_ptr = malloc(HTTP_FETCH_CAP);
        if !heap_ptr.is_null() {
            let fetched = fetch_into_buffer(
                url_slice.as_ptr(),
                url_slice.len(),
                heap_ptr,
                HTTP_FETCH_CAP,
            );
            if fetched > 0 {
                *out_heap_buf = heap_ptr;
                return (
                    heap_ptr as *const u8,
                    fetched.min(HTTP_FETCH_CAP),
                    url_slice,
                );
            }
            free(heap_ptr);
        }
        (NET_ERROR_HTML.as_ptr(), NET_ERROR_HTML.len(), url_slice)
    } else {
        (url_slice.as_ptr(), url_slice.len(), b"")
    }
}

unsafe fn drain_post_navigation_ticks(backbuf_ptr: *mut u8, w: usize, h: usize) {
    if !weak_fn_present(hr_servo_tick as *const ()) {
        return;
    }
    let mut any_np = false;
    let mut idle_streak = 0u32;
    for _ in 0..8 {
        let mut np = false;
        hr_servo_tick(&mut np);
        if np {
            any_np = true;
            idle_streak = 0;
        } else {
            idle_streak += 1;
            if (any_np && idle_streak >= 2) || idle_streak >= 3 {
                break;
            }
        }
    }
    if any_np && weak_fn_present(hr_servo_present_frame as *const ()) {
        hr_servo_present_frame(backbuf_ptr, w as u32, h as u32, (w * 4) as u32);
    }
}

/// Navigate to the URL currently in `URL_BUF` by re-rendering into `DRAM_BACKBUFFER`.
pub unsafe fn navigate_to_url(
    fb: *mut u8,
    w: usize,
    h: usize,
    stride: usize,
    _fb_addr: u64,
    _fb_width: u64,
    _fb_height: u64,
    _fb_pitch: u64,
) {
    static mut ACTIVE_NAV_HEAP_BUF: *mut u8 = core::ptr::null_mut();

    let w = w.min(MAX_SCREEN_WIDTH);
    let h = h.min(MAX_SCREEN_HEIGHT);
    log(b"[SERVO-ELF] Navigating to URL...");

    let url_len_val = URL_LEN.min(255);
    let url_raw_mut = &raw mut URL_BUF as *mut u8;
    *url_raw_mut.add(url_len_val) = 0;

    let url_ptr = &raw const URL_BUF as *const u8;
    let url_slice = core::slice::from_raw_parts(url_ptr, url_len_val);
    let mut heap_buf: *mut u8 = core::ptr::null_mut();
    let (html_ptr, html_len, explicit_origin) =
        resolve_navigation_payload(url_slice, &mut heap_buf);
    ACTIVE_NAV_HEAP_BUF = heap_buf;

    log(b"[SERVO-ELF] Using HTML for native Servo rendering");

    hr_fb_damage_reset();
    if hr_set_exception_recovery() != 0 {
        let leaked = core::ptr::replace(&raw mut ACTIVE_NAV_HEAP_BUF, core::ptr::null_mut());
        if !leaked.is_null() {
            free(leaked);
        }
        set_servo_explicit_origin(b"");
        log(b"[SERVO-ELF] RECOVERED from jemalloc abort via longjmp!");
        sync_full_dram_to_vram(fb, w, h, stride);
        return;
    }

    set_servo_explicit_origin(explicit_origin);
    let backbuf_ptr = &raw mut DRAM_BACKBUFFER.0 as *mut u8;
    let result = hr_servo_render_page(
        html_ptr,
        html_len,
        backbuf_ptr,
        w as i64,
        h as i64,
        (w * 4) as i64,
    );
    hr_clear_exception_recovery();
    let used_heap = core::ptr::replace(&raw mut ACTIVE_NAV_HEAP_BUF, core::ptr::null_mut());
    if !used_heap.is_null() {
        free(used_heap);
    }

    drain_post_navigation_ticks(backbuf_ptr, w, h);

    log(b"[SERVO-ELF] Navigation render complete, HTML rendered to DRAM Backbuffer");
    log_hex(b"[SERVO-ELF]   result=", result as u64);
    sync_full_dram_to_vram(fb, w, h, stride);
    log(b"[SERVO-ELF] PRESENT_FRAME");
    log_hardware_wx_aslr_attestation();
    if weak_fn_present(hr_debug_log_arena as *const ()) {
        hr_debug_log_arena();
    }
}

#[cfg(target_feature = "sse2")]
#[inline]
unsafe fn cpu_has_usable_avx2() -> bool {
    let cp1 = __cpuid(1);
    if (cp1.ecx & ((1 << 27) | (1 << 28))) != ((1 << 27) | (1 << 28)) {
        return false;
    }
    let eax: u32;
    let edx: u32;
    core::arch::asm!(
        "xgetbv",
        in("ecx") 0u32,
        out("eax") eax,
        out("edx") edx,
        options(nomem, nostack, preserves_flags)
    );
    let xcr0 = ((edx as u64) << 32) | (eax as u64);
    if (xcr0 & 0x6) != 0x6 {
        return false;
    }
    let cp7 = __cpuid_count(7, 0);
    (cp7.ebx & (1 << 5)) != 0
}

#[cfg(target_feature = "sse2")]
#[target_feature(enable = "avx2")]
unsafe fn count_non_uniform_pixels_avx2(
    fb: *const u8,
    w: usize,
    h: usize,
    stride: usize,
    first_pixel: u32,
) -> u64 {
    let mut non_uniform_count: u64 = 0;
    let first_vec = _mm256_set1_epi32(first_pixel as i32);
    let mask_vec = _mm256_set1_epi32(0x00FF_FFFF);

    for row in 0..h {
        let row_ptr = fb.add(row * stride) as *const u32;
        let mut col = 0usize;

        while col + 8 <= w {
            let px_vec = _mm256_loadu_si256(row_ptr.add(col) as *const __m256i);
            let masked = _mm256_and_si256(px_vec, mask_vec);
            let eq = _mm256_cmpeq_epi32(masked, first_vec);
            let mask = _mm256_movemask_epi8(eq) as u32;
            if mask != 0xFFFF_FFFF {
                let diff_bits = !mask;
                non_uniform_count += (diff_bits.count_ones() / 4) as u64;
            }
            col += 8;
        }

        while col < w {
            let p = core::ptr::read_volatile(row_ptr.add(col)) & 0x00FF_FFFF;
            if p != first_pixel {
                non_uniform_count += 1;
            }
            col += 1;
        }
    }
    non_uniform_count
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
unsafe fn count_non_uniform_pixels_neon(
    fb: *const u8,
    w: usize,
    h: usize,
    stride: usize,
    first_pixel: u32,
) -> u64 {
    use core::arch::aarch64::{
        vaddvq_u32, vandq_u32, vceqq_u32, vdupq_n_u32, vld1q_u32, vmvnq_u32, vshrq_n_u32,
    };

    let mask = vdupq_n_u32(0x00FF_FFFF);
    let first_v = vdupq_n_u32(first_pixel);
    let mut non_uniform_count: u64 = 0;

    for row in 0..h {
        let row_ptr = fb.add(row * stride) as *const u32;
        let mut col = 0usize;
        while col + 4 <= w {
            let px = vandq_u32(vld1q_u32(row_ptr.add(col)), mask);
            let neq = vmvnq_u32(vceqq_u32(px, first_v));
            non_uniform_count += u64::from(vaddvq_u32(vshrq_n_u32::<31>(neq)));
            col += 4;
        }
        while col < w {
            let p = core::ptr::read_volatile(row_ptr.add(col)) & 0x00FF_FFFF;
            if p != first_pixel {
                non_uniform_count += 1;
            }
            col += 1;
        }
    }
    non_uniform_count
}

#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
unsafe fn count_non_uniform_pixels_scalar(
    fb: *const u8,
    w: usize,
    h: usize,
    stride: usize,
    first_pixel: u32,
) -> u64 {
    let mut non_uniform_count: u64 = 0;
    for row in 0..h {
        let row_ptr = fb.add(row * stride) as *const u32;
        for col in 0..w {
            let p = core::ptr::read_volatile(row_ptr.add(col)) & 0x00FF_FFFF;
            if p != first_pixel {
                non_uniform_count += 1;
            }
        }
    }
    non_uniform_count
}

/// SIMD-02: AVX2 256-bit / AArch64 NEON 128-bit vectorized pixel diversity verification.
pub(crate) unsafe fn post_process_framebuffer(fb: *mut u8, w: usize, h: usize, stride: usize) {
    let w = w.min(MAX_SCREEN_WIDTH);
    let h = h.min(MAX_SCREEN_HEIGHT);
    if fb.is_null() || w == 0 || h == 0 {
        return;
    }

    let total_pixels = w * h;
    let first_pixel = core::ptr::read_volatile(fb as *const u32) & 0x00FF_FFFF;
    #[cfg(target_feature = "sse2")]
    let non_uniform_count = if cpu_has_usable_avx2() {
        log(b"[SERVO-ELF] post_process_framebuffer entered (AVX2 SIMD accelerated)");
        count_non_uniform_pixels_avx2(fb, w, h, stride, first_pixel)
    } else {
        log(b"[SERVO-ELF] post_process_framebuffer entered (scalar fallback)");
        count_non_uniform_pixels_scalar(fb, w, h, stride, first_pixel)
    };
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    let non_uniform_count = {
        log(b"[SERVO-ELF] post_process_framebuffer entered (NEON SIMD accelerated)");
        count_non_uniform_pixels_neon(fb, w, h, stride, first_pixel)
    };
    #[cfg(not(any(
        target_feature = "sse2",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    let non_uniform_count = {
        log(b"[SERVO-ELF] post_process_framebuffer entered (scalar fallback)");
        count_non_uniform_pixels_scalar(fb, w, h, stride, first_pixel)
    };

    log_hex(
        b"[SERVO-ELF] post_process: total_pixels=",
        total_pixels as u64,
    );
    log_hex(b"[SERVO-ELF] post_process: non_uniform=", non_uniform_count);

    if non_uniform_count > 0 {
        log(b"[SERVO-ELF] RENDERING DETECTED: framebuffer has non-uniform pixels!");
    } else {
        log(b"[SERVO-ELF] WARNING: framebuffer is uniform (blank render?)");
    }

    log(b"[SERVO-ELF] post_process_framebuffer finished!");
}
