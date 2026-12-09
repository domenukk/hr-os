//! C Runtime (libc) primitive implementations, string manipulation, and `#![no_std]` image decoders.

use core::ffi::{c_char, c_int, c_void};

use crate::allocator::{hr_free, hr_malloc};

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn memcpy(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    libhr_common::mem::c_memcpy(dest.cast::<u8>(), src.cast::<u8>(), n).cast::<c_void>()
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn memset(dest: *mut c_void, val: c_int, n: usize) -> *mut c_void {
    libhr_common::mem::c_memset(dest.cast::<u8>(), val, n).cast::<c_void>()
}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn memmove(dest: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
    libhr_common::mem::c_memmove(dest.cast::<u8>(), src.cast::<u8>(), n).cast::<c_void>()
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn memcmp(s1: *const c_void, s2: *const c_void, n: usize) -> c_int {
    libhr_common::mem::c_memcmp(s1.cast::<u8>(), s2.cast::<u8>(), n)
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn strlen(s: *const c_char) -> usize {
    libhr_common::str::c_strlen(s.cast::<u8>())
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn strcmp(s1: *const c_char, s2: *const c_char) -> c_int {
    libhr_common::str::c_strcmp(s1.cast::<u8>(), s2.cast::<u8>())
}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[no_mangle]
pub unsafe extern "C" fn hr_memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if dst.is_null() || src.is_null() || n == 0 {
        return dst;
    }
    let t_dst = crate::hw_io::translate_addr(dst as usize as i64) as *mut u8;
    let t_src = crate::hw_io::translate_addr(src as usize as i64) as *const u8;
    libhr_common::mem::c_memcpy(t_dst, t_src, n)
}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[no_mangle]
pub unsafe extern "C" fn hr_avx2_stream_copy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    if dst.is_null() || src.is_null() || n == 0 {
        return dst;
    }
    let t_dst = crate::hw_io::translate_addr(dst as usize as i64) as *mut u8;
    let t_src = crate::hw_io::translate_addr(src as usize as i64) as *const u8;
    libhr_common::mem::c_memcpy(t_dst, t_src, n)
}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[no_mangle]
pub unsafe extern "C" fn hr_str_dup(s: *const u8) -> *mut u8 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let len = libhr_common::str::c_strlen(s);
    let Some(alloc_len) = len.checked_add(1) else {
        return core::ptr::null_mut();
    };
    let new_s = hr_malloc(alloc_len);
    if new_s.is_null() {
        return core::ptr::null_mut();
    }
    libhr_common::mem::c_memcpy(new_s, s, len);
    *new_s.add(len) = 0;
    new_s
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_str_free(s: *mut u8) {
    hr_free(s);
}

static KERNEL_TIMER_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Default weak kernel timer tick counter invoked on timer IRQs when no kernel-specific
/// `hr_kernel_timer_tick` hook overrides it, guaranteeing the symbol is defined in all ELFs.
#[cfg_attr(target_os = "none", linkage = "weak")]
#[inline(never)]
#[no_mangle]
pub extern "C" fn hr_kernel_timer_tick() {
    KERNEL_TIMER_TICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn hr_core_panic_bounds_check(_index: usize, _len: usize) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_init(_width: i64, _height: i64) -> i64 {
    crate::framebuffer::hr_fb_init()
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_addr() -> i64 {
    crate::framebuffer::hr_fb_addr()
}

/// # Safety
/// Caller must execute at the required hardware privilege level with valid port, MSR, or physical/MMIO addresses.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_width() -> i64 {
    crate::framebuffer::hr_fb_width()
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_height() -> i64 {
    crate::framebuffer::hr_fb_height()
}

/// # Safety
/// Caller must execute at the required hardware privilege level with valid port, MSR, or physical/MMIO addresses.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_pitch() -> i64 {
    crate::framebuffer::hr_fb_pitch()
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_present(src_addr: i64, x: i64, y: i64, w: i64, h: i64) -> i64 {
    let Some(pitch) = w.checked_mul(4) else {
        return -1;
    };
    crate::fb_blend::hr_fb_blit_dirty(src_addr, pitch, x, y, w, h);
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_clear(color: i64) {
    crate::framebuffer::hr_fb_clear(color);
}

#[no_mangle]
pub extern "C" fn hr_host_gfx_flip() -> i64 {
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_read_pixel(x: i64, y: i64) -> i64 {
    let fb_ptr = &raw const crate::framebuffer::FB;
    let fb = &*fb_ptr;
    if !fb.ready || x < 0 || y < 0 || (x as u32) >= fb.width || (y as u32) >= fb.height {
        return 0;
    }
    let offset = (y as u64) * (fb.pitch as u64) + (x as u64) * 4;
    core::ptr::read_volatile((fb.addr + offset) as *const u32) as i64
}

/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_host_gfx_write_pixel(x: i64, y: i64, color: i64) {
    crate::framebuffer::hr_fb_put_pixel(x, y, color);
}

#[no_mangle]
pub extern "C" fn hr_host_input_poll(_out_addr: i64) -> i64 {
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_input_has_event() -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        if crate::interrupts::hr_kb_has_key() != 0 || crate::mouse::hr_mouse_has_event() != 0 {
            1
        } else {
            0
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if crate::hw_io::hr_kb_has_key() != 0 || crate::hw_io::hr_mouse_has_event() != 0 {
            1
        } else {
            0
        }
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

#[no_mangle]
pub extern "C" fn hr_host_inject_key(_scancode: i64, _pressed: i64) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hr_host_inject_mouse(_x: i64, _y: i64, _buttons: i64) -> i64 {
    0
}

#[no_mangle]
pub extern "C" fn hr_host_inject_scroll(_dx: i64, _dy: i64) -> i64 {
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_vblank_wait() -> i64 {
    crate::framebuffer::hr_fb_wait_vblank();
    0
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_host_vblank_count() -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        crate::interrupts::hr_get_ticks()
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::hw_io::hr_get_ticks()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

#[no_mangle]
pub extern "C" fn hr_host_gfx_reset() -> i64 {
    0
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_str_len(s: *const u8) -> i64 {
    libhr_common::str::c_strlen(s) as i64
}

/// Return the Unicode scalar codepoint (`i64`) at character index `idx` of `s`, or `0` if out of bounds.
///
/// # Safety
/// `s` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_str_char_code_at(s: *const u8, idx: i64) -> i64 {
    if s.is_null() || idx < 0 {
        return 0;
    }
    let len = libhr_common::str::c_strlen(s);
    let bytes = core::slice::from_raw_parts(s, len);
    let target = idx as usize;
    let byte_at = if target < bytes.len() {
        bytes[target] as i64
    } else {
        0
    };
    if bytes.is_ascii() {
        return byte_at;
    }
    match core::str::from_utf8(bytes) {
        Ok(text) => match text.chars().nth(target) {
            Some(c) => c as i64,
            None => 0,
        },
        Err(_utf8_err) => byte_at,
    }
}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[no_mangle]
pub unsafe extern "C" fn hr_str_concat(a: *const u8, b: *const u8) -> *mut u8 {
    if a.is_null() && b.is_null() {
        return core::ptr::null_mut();
    }
    if a.is_null() {
        return hr_str_dup(b);
    }
    if b.is_null() {
        return hr_str_dup(a);
    }
    let len_a = libhr_common::str::c_strlen(a);
    let len_b = libhr_common::str::c_strlen(b);
    let Some(total_len) = len_a.checked_add(len_b) else {
        return core::ptr::null_mut();
    };
    let Some(alloc_len) = total_len.checked_add(1) else {
        return core::ptr::null_mut();
    };
    let new_s = hr_malloc(alloc_len);
    if new_s.is_null() {
        return core::ptr::null_mut();
    }
    libhr_common::mem::c_memcpy(new_s, a, len_a);
    libhr_common::mem::c_memcpy(new_s.add(len_a), b, len_b);
    *new_s.add(total_len) = 0;
    new_s
}

pub(crate) unsafe fn hr_str_cmp(a: *const u8, b: *const u8) -> bool {
    libhr_common::str::hr_str_eq(a, b)
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_str_eq(a: *const u8, b: *const u8) -> i64 {
    i64::from(libhr_common::str::hr_str_eq(a, b))
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_int_to_str(val: i64) -> *mut u8 {
    let mut buf = [0u8; 32];
    let digits = libhr_common::str::format_i64_into(val, &mut buf);
    let len = digits.len();
    let s = hr_malloc(len + 1);
    if s.is_null() {
        return core::ptr::null_mut();
    }
    libhr_common::mem::c_memcpy(s, digits.as_ptr(), len);
    *s.add(len) = 0;
    s
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_bool_to_str(val: i64) -> *mut u8 {
    if val != 0 {
        hr_str_dup(c"love".as_ptr().cast())
    } else {
        hr_str_dup(c"nah".as_ptr().cast())
    }
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn aws_lc_0_41_0_OPENSSL_cpuid_setup() {}

mod image;
pub use image::{
    hr_image_decode_bmp, hr_image_decode_png, hr_image_draw, hr_image_free, hr_render_named_image,
    MAX_BMP_DIMENSION,
};
