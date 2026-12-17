//! Servo entry point for HR-OS bare-metal desktop builds (Ring-0 kernel & Ring-3 `servo_user`).
//! Entry signature: `(fb_addr, fb_width, fb_height, fb_pitch)`; dependencies bind via `extern "C"`.

#![no_std]
#![no_main]
#![feature(linkage)]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[inline(always)]
pub(crate) fn weak_fn_present(addr: *const ()) -> bool {
    // SAFETY: Reading the pointer value from a stack slot via `read_volatile` prevents
    // LLVM `-O3` from assuming `extern "C" fn` items are non-null when linked weakly.
    unsafe { core::ptr::read_volatile(&addr) as usize != 0 }
}

static FB_ADDR: AtomicU64 = AtomicU64::new(0);
static FB_WIDTH: AtomicU64 = AtomicU64::new(0);
static FB_HEIGHT: AtomicU64 = AtomicU64::new(0);
static FB_PITCH: AtomicU64 = AtomicU64::new(0);
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct EmbedderDamageRect {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
}

const MAX_EMBEDDER_DAMAGE_RECTS: usize = 16;

extern "C" {
    /// Run .init_array constructors (provided by runtime_nostd in Ring-0 kernel builds).
    #[cfg(not(feature = "servo_user"))]
    fn hr_runtime_init();

    #[cfg(not(feature = "servo_user"))]
    fn aws_lc_0_41_0_OPENSSL_cpuid_setup();

    /// Servo's FFI entry: render HTML to a framebuffer.
    /// Provided by libhros_servo.a.
    fn hr_servo_render_page(
        html_ptr: *const u8,
        html_len: usize,
        fb_ptr: *mut u8,
        fb_width: i64,
        fb_height: i64,
        fb_pitch: i64,
    ) -> i64;

    // Exception recovery (provided by libc_stubs)
    fn hr_set_exception_recovery() -> u64;
    fn hr_clear_exception_recovery();

    fn hr_http_fetch_libc(
        url_ptr: *const u8,
        url_len: usize,
        out_buf: *mut u8,
        out_buf_max: usize,
    ) -> usize;

    #[linkage = "weak"]
    fn hr_net_fetch_active() -> i32;
    #[linkage = "weak"]
    fn hr_servo_inject_event(event_type: u32, arg1: i32, arg2: i32, arg3: i32) -> i32;
    #[linkage = "weak"]
    fn hr_servo_resize(width: u32, height: u32) -> i32;
    #[linkage = "weak"]
    fn hr_servo_tick(out_needs_present: *mut bool) -> i32;
    #[linkage = "weak"]
    fn hr_servo_present_frame(fb_ptr: *mut u8, width: u32, height: u32, pitch: u32) -> i32;
    #[linkage = "weak"]
    fn hr_servo_present_frame_damage(
        fb_ptr: *mut u8,
        width: u32,
        height: u32,
        pitch: u32,
        out_rects: *mut EmbedderDamageRect,
        max_rects: usize,
    ) -> i32;

    #[linkage = "weak"]
    fn hr_servo_set_explicit_origin(url_ptr: *const u8, url_len: usize);
    #[linkage = "weak"]
    fn hr_servo_register_host_assets(
        polyfills_ptr: *const u8,
        polyfills_len: usize,
        desktop_html_ptr: *const u8,
        desktop_html_len: usize,
    );

    // Framebuffer hardware acceleration & VBLANK synchronization (runtime_nostd in Ring-0 builds)
    #[cfg(not(feature = "servo_user"))]
    fn hr_fb_width() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_fb_height() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_fb_pitch() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_fb_set_mode(width: i64, height: i64, pitch: i64, bpp: i64) -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_fb_wait_vblank();
    #[cfg(not(feature = "servo_user"))]
    fn hr_fb_damage_reset();
    #[cfg(not(feature = "servo_user"))]
    fn hr_fb_damage_add(x: i64, y: i64, width: i64, height: i64);
    #[cfg(not(feature = "servo_user"))]
    fn hr_fb_damage_blit(src_backbuffer: i64, src_pitch: i64);

    // Keyboard FFI (provided by runtime_nostd in Ring-0 builds)
    #[cfg(not(feature = "servo_user"))]
    fn hr_kb_has_key() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_kb_get_key() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_kb_clear();
    #[cfg(not(feature = "servo_user"))]
    fn hr_scancode_to_ascii(sc: i64) -> i64;

    // Mouse & PIT FFI (provided by runtime_nostd in Ring-0 builds)
    #[cfg(not(feature = "servo_user"))]
    fn hr_mouse_init() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_pit_init(freq_hz: i64);
    #[cfg(not(feature = "servo_user"))]
    fn hr_mouse_has_event() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_mouse_x() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_mouse_y() -> i64;
    #[cfg(not(feature = "servo_user"))]
    fn hr_mouse_consume() -> i64;

    // Cooperative scheduler yield (provided by libc_stubs)
    fn sched_yield() -> i32;

    #[linkage = "weak"]
    fn hr_has_runnable_threads() -> i32;

    #[linkage = "weak"]
    fn hr_net_packet_count() -> u64;

    #[linkage = "weak"]
    fn hr_debug_log_arena();

    #[cfg(not(feature = "servo_user"))]
    #[linkage = "weak"]
    fn hr_count_rwx_pages(pml4: i64) -> u64;

    #[cfg(not(feature = "servo_user"))]
    #[linkage = "weak"]
    fn hr_get_vma_mutation_epoch() -> u64;

    #[cfg(not(feature = "servo_user"))]
    #[linkage = "weak"]
    fn hr_get_vma_aslr_base() -> u64;

    // Non-blocking Microkernel IPC & Daemon Service Pump (provided by kernel_full.hr)
    #[linkage = "weak"]
    fn microkernel_service_tick() -> i64;
}

// =========================================================================
// Input constants and event loop state
// =========================================================================

#[cfg(feature = "servo_user")]
mod servo_user_shims;
#[cfg(feature = "servo_user")]
pub(crate) use servo_user_shims::*;

#[cfg(not(feature = "servo_user"))]
#[inline]
pub(crate) unsafe fn hr_pop_wheel_delta() -> Option<(i32, i32)> {
    servo_input::pop_ring0_wheel_delta()
}

#[cfg(not(feature = "servo_user"))]
#[inline]
pub(crate) unsafe fn hr_pop_pinch_zoom() -> Option<(i32, i32, i32)> {
    None
}

#[cfg(not(feature = "servo_user"))]
#[inline]
pub(crate) unsafe fn hr_pop_viewport_resize() -> Option<(i32, i32)> {
    None
}

#[cfg(not(feature = "servo_user"))]
#[inline]
pub(crate) unsafe fn hr_pop_direct_char() -> Option<u8> {
    None
}

mod servo_cursor;

mod servo_input;
pub use servo_input::*;

mod servo_nav;
pub use servo_nav::*;

// ExFAT file I/O is routed through standard syscalls in `libc_stubs`.

// =========================================================================
// Helper: privilege-aware serial log (Ring-0 port 0x3f8 / Ring-3 SYS_WRITE)
// =========================================================================

#[cfg(not(feature = "servo_user"))]
#[inline(always)]
unsafe fn is_ring0_cpl() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        let cs_sel: u16;
        core::arch::asm!("mov {0:x}, cs", out(reg) cs_sel, options(nomem, nostack, preserves_flags));
        (cs_sel & 3) == 0
    }
    #[cfg(target_arch = "aarch64")]
    {
        let el: u64;
        core::arch::asm!("mrs {}, CurrentEL", out(reg) el, options(nomem, nostack, preserves_flags));
        ((el >> 2) & 3) >= 1
    }
}

#[cfg(not(target_arch = "aarch64"))]
const SYS_POSIX_WRITE: i64 = 1;
#[cfg(target_arch = "aarch64")]
const SYS_POSIX_WRITE: i64 = 64;
const POSIX_STDOUT_FD: i64 = 1;
#[cfg(all(feature = "servo_user", not(target_arch = "aarch64")))]
const SYS_POSIX_SCHED_YIELD: i64 = 24;
#[cfg(all(feature = "servo_user", target_arch = "aarch64"))]
const SYS_POSIX_SCHED_YIELD: i64 = 124;

#[inline]
unsafe fn sys_write_serial(buf: &[u8]) {
    let mut _ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        inlateout("rax") SYS_POSIX_WRITE => _ret,
        inout("rdi") POSIX_STDOUT_FD => _,
        inout("rsi") buf.as_ptr() as i64 => _,
        inout("rdx") buf.len() as i64 => _,
        clobber_abi("C"),
        options(nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") SYS_POSIX_WRITE,
        inlateout("x0") POSIX_STDOUT_FD => _ret,
        in("x1") buf.as_ptr() as i64,
        in("x2") buf.len() as i64,
        options(nostack)
    );
}

#[cfg(feature = "servo_user")]
#[inline]
unsafe fn sys_sched_yield() {
    let mut _ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        inlateout("rax") SYS_POSIX_SCHED_YIELD => _ret,
        lateout("rcx") _,
        lateout("r11") _,
        options(nomem, nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") SYS_POSIX_SCHED_YIELD,
        lateout("x0") _ret,
        options(nomem, nostack)
    );
}

/// Write bytes to serial via COM1/PL011 in Ring-0/EL1 or `SYS_WRITE` syscall in Ring-3/EL0.
#[inline(never)]
pub(crate) unsafe fn serial_out(buf: &[u8]) {
    if buf.is_empty() {
        return;
    }
    #[cfg(not(feature = "servo_user"))]
    if is_ring0_cpl() {
        #[cfg(target_arch = "x86_64")]
        const X86_COM1_PORT: u16 = 0x3F8;
        #[cfg(target_arch = "aarch64")]
        const AA64_PL011_UARTDR: usize = 0x0900_0000;
        for &b in buf {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!(
                "out dx, al",
                in("al") b,
                in("dx") X86_COM1_PORT,
                options(nostack, nomem, preserves_flags)
            );
            #[cfg(target_arch = "aarch64")]
            core::ptr::write_volatile(AA64_PL011_UARTDR as *mut u32, u32::from(b));
        }
        return;
    }
    sys_write_serial(buf);
}

// =========================================================================
// Entry point
// =========================================================================

/// Standalone Servo entry point. Called by kernel's main entry point.
///
/// Arguments (SysV x86-64 ABI):
///   rdi = fb_addr  — physical/virtual address of the framebuffer
///   rsi = fb_width — framebuffer width in pixels
///   rdx = fb_height — framebuffer height in pixels
///   rcx = fb_pitch — framebuffer pitch (bytes per scanline)
#[no_mangle]
pub extern "C" fn _servo_start(fb_addr: u64, fb_width: u64, fb_height: u64, fb_pitch: u64) -> ! {
    unsafe {
        log(b"[SERVO-ELF] _servo_start entered");

        // 1. Preserve live framebuffer geometry (incl. folded portrait < 800px); default only if unset.
        let (live_w, live_h, live_p) = (hr_fb_width(), hr_fb_height(), hr_fb_pitch());
        let fallback_w = if live_w > 0 { live_w as u64 } else { 800 };
        let fallback_h = if live_h > 0 { live_h as u64 } else { 600 };
        let eff_width = u64::min(
            if fb_width > 0 { fb_width } else { fallback_w },
            MAX_SCREEN_WIDTH as u64,
        );
        let eff_height = u64::min(
            if fb_height > 0 { fb_height } else { fallback_h },
            MAX_SCREEN_HEIGHT as u64,
        );
        let min_pitch = eff_width * 4;
        let fallback_p = if live_p >= min_pitch as i64 {
            live_p as u64
        } else {
            min_pitch
        };
        let eff_pitch = if fb_pitch >= min_pitch {
            fb_pitch
        } else {
            fallback_p
        };
        if ((fb_width > 0 && fb_height > 0) || live_w <= 0 || live_h <= 0)
            && hr_fb_set_mode(eff_width as i64, eff_height as i64, eff_pitch as i64, 32) < 0
        {
            log(b"[SERVO-ELF] WARNING: hr_fb_set_mode rejected dimensions");
        }
        FB_ADDR.store(fb_addr, Ordering::SeqCst);
        FB_WIDTH.store(eff_width, Ordering::SeqCst);
        FB_HEIGHT.store(eff_height, Ordering::SeqCst);
        FB_PITCH.store(eff_pitch, Ordering::SeqCst);
        #[cfg(not(feature = "servo_user"))]
        if fb_addr != 0 && eff_width > 0 && eff_height > 0 && eff_pitch == eff_width * 4 {
            let total_bytes = (eff_width as usize * eff_height as usize * 4)
                .min(MAX_SCREEN_WIDTH * MAX_SCREEN_HEIGHT * 4);
            core::ptr::copy_nonoverlapping(
                fb_addr as *const u8,
                core::ptr::addr_of_mut!(DRAM_BACKBUFFER.0) as *mut u8,
                total_bytes,
            );
        }

        log_hex(b"[SERVO-ELF] fb_addr=", fb_addr);
        log_hex(b"[SERVO-ELF] fb_width=", eff_width);
        log_hex(b"[SERVO-ELF] fb_height=", eff_height);
        log_hex(b"[SERVO-ELF] fb_pitch=", eff_pitch);

        log(b"[SERVO-ELF] Running runtime initialization...");
        hr_runtime_init();
        #[cfg(not(feature = "servo_user"))]
        aws_lc_0_41_0_OPENSSL_cpuid_setup();
        if weak_fn_present(hr_servo_register_host_assets as *const ()) {
            hr_servo_register_host_assets(
                DOM_POLYFILLS_JS.as_ptr(),
                DOM_POLYFILLS_JS.len(),
                DESKTOP_SHELL_HTML.as_ptr(),
                DESKTOP_SHELL_HTML.len(),
            );
        }
        #[cfg(not(feature = "servo_user"))]
        {
            hr_pit_init(100);
            hr_mouse_init();
        }
        log(b"[SERVO-ELF] Runtime init done");

        event_loop(fb_addr, eff_width, eff_height, eff_pitch);
    }
}

// =========================================================================
// HTML5/CSS3 Native Desktop Shell & System Apps
// =========================================================================

pub(crate) static DOM_POLYFILLS_JS: &[u8] = include_bytes!("servo_port/src/dom_polyfills.js");

pub(crate) static DESKTOP_SHELL_HTML: &[u8] = include_bytes!("desktop_shell.html");

pub(crate) static ACID2_HTML: &[u8] = include_bytes!("test_pages/acid2.html");

static mut ACTIVE_TAB: usize = 0;
static TAB_URLS: [&[u8]; 5] = [
    b"about:desktop",
    b"http://10.0.2.2:8000/page.html",
    b"about:explorer",
    b"about:terminal",
    b"about:sysinfo",
];

pub(crate) const MAX_SCREEN_WIDTH: usize = 1920;
pub(crate) const MAX_SCREEN_HEIGHT: usize = 1080;

#[repr(align(64))]
pub(crate) struct AlignedDramBackbuffer(pub(crate) [u32; MAX_SCREEN_WIDTH * MAX_SCREEN_HEIGHT]);

pub(crate) static FIRST_FRAME_PRESENTED: AtomicBool = AtomicBool::new(false);

pub(crate) static mut DRAM_BACKBUFFER: AlignedDramBackbuffer =
    AlignedDramBackbuffer([0u32; MAX_SCREEN_WIDTH * MAX_SCREEN_HEIGHT]);

pub const DEFAULT_URL: &str = "about:desktop";
pub(crate) static mut URL_BUF: [u8; 256] = [0u8; 256];
pub(crate) static mut URL_LEN: usize = 0;
pub(crate) static mut URL_BAR_FOCUSED: bool = false;
pub(crate) static mut SCROLL_Y: i64 = 0;

#[inline(always)]
pub(crate) unsafe fn is_desktop_shell() -> bool {
    let url_ptr = &raw const URL_BUF as *const u8;
    URL_LEN >= 13 && core::slice::from_raw_parts(url_ptr, 13) == b"about:desktop"
}

#[cfg(feature = "servo_user")]
#[inline]
unsafe fn mark_cursor_damage(x0: i32, y0: i32, x1: i32, y1: i32, w: usize, h: usize) {
    let min_x = (x0.min(x1) - 10).clamp(0, (w as i32).saturating_sub(1));
    let min_y = (y0.min(y1) - 10).clamp(0, (h as i32).saturating_sub(1));
    let max_x = (x0.max(x1) + 20).clamp(min_x + 1, w as i32);
    let max_y = (y0.max(y1) + 24).clamp(min_y + 1, h as i32);
    hr_fb_damage_add(
        i64::from(min_x),
        i64::from(min_y),
        i64::from(max_x - min_x),
        i64::from(max_y - min_y),
    );
}

/// GUI-03: Hardware VBLANK synchronized non-temporal streaming blit from DRAM Backbuffer to VRAM Framebuffer.
#[inline(always)]
pub(crate) unsafe fn present_dram_to_vram(
    #[cfg(not(feature = "servo_user"))] fb: *mut u8,
    #[cfg(feature = "servo_user")] _fb: *mut u8,
    w: usize,
    h: usize,
    #[cfg(not(feature = "servo_user"))] stride: usize,
    #[cfg(feature = "servo_user")] _stride: usize,
) {
    #[cfg(not(feature = "servo_user"))]
    {
        hr_fb_wait_vblank();
        let backbuf_raw = core::ptr::addr_of!(DRAM_BACKBUFFER.0) as *const u32;
        servo_cursor::restore_cursor_from_dram(
            fb,
            backbuf_raw,
            PREV_MOUSE_X,
            PREV_MOUSE_Y,
            w,
            h,
            stride,
        );
        hr_fb_damage_blit(backbuf_raw as i64, (w * 4) as i64);
        servo_cursor::draw_cursor_to_vram(fb, CUR_MOUSE_X, CUR_MOUSE_Y, w, h, stride);
    }
    #[cfg(feature = "servo_user")]
    {
        // Composite software arrow cursor inside userspace `DRAM_BACKBUFFER` around the Ring-3
        // `HROS_SYS_FB_PRESENT` syscall so Ring-3 never writes supervisor VRAM directly.
        if PREV_MOUSE_X != CUR_MOUSE_X
            || PREV_MOUSE_Y != CUR_MOUSE_Y
            || servo_cursor::cursor_kind_changed()
        {
            mark_cursor_damage(PREV_MOUSE_X, PREV_MOUSE_Y, CUR_MOUSE_X, CUR_MOUSE_Y, w, h);
        }
        let dram_bytes = core::ptr::addr_of_mut!(DRAM_BACKBUFFER.0) as *mut u8;
        let dram_pitch = w.saturating_mul(4);
        let saved_patch =
            servo_cursor::save_and_draw_cursor_in_dram(dram_bytes, CUR_MOUSE_X, CUR_MOUSE_Y, w, h);
        hr_fb_damage_blit(dram_bytes as i64, dram_pitch as i64);
        servo_cursor::restore_saved_cursor_in_dram(
            dram_bytes,
            &saved_patch,
            CUR_MOUSE_X,
            CUR_MOUSE_Y,
            w,
            h,
        );
    }
    PREV_MOUSE_X = CUR_MOUSE_X;
    PREV_MOUSE_Y = CUR_MOUSE_Y;
}

#[inline]
unsafe fn present_servo_backbuffer_if_dirty(fb: *mut u8, w: usize, h: usize, stride: usize) {
    let backbuf_ptr = core::ptr::addr_of_mut!(DRAM_BACKBUFFER.0) as *mut u8;
    let pitch = (w * 4) as u32;
    let mut dirty = if weak_fn_present(hr_servo_present_frame_damage as *const ()) {
        let mut rects = [EmbedderDamageRect::default(); MAX_EMBEDDER_DAMAGE_RECTS];
        let rc = hr_servo_present_frame_damage(
            backbuf_ptr,
            w as u32,
            h as u32,
            pitch,
            rects.as_mut_ptr(),
            MAX_EMBEDDER_DAMAGE_RECTS,
        );
        if rc < 0 {
            return;
        }
        let count = (rc as usize).min(MAX_EMBEDDER_DAMAGE_RECTS);
        for r in rects.iter().take(count) {
            hr_fb_damage_add(
                i64::from(r.x),
                i64::from(r.y),
                i64::from(r.width),
                i64::from(r.height),
            );
        }
        count as i64
    } else if weak_fn_present(hr_servo_present_frame as *const ()) {
        if hr_servo_present_frame(backbuf_ptr, w as u32, h as u32, pitch) != 0 {
            return;
        }
        hr_fb_damage_add(0, 0, w as i64, h as i64);
        1
    } else {
        return;
    };
    if !FIRST_FRAME_PRESENTED.swap(true, Ordering::AcqRel) && dirty == 0 {
        hr_fb_damage_add(0, 0, w as i64, h as i64);
        dirty = 1;
    }
    if dirty > 0 {
        present_dram_to_vram(fb, w, h, stride);
        log(b"[SERVO-ELF] PRESENT_FRAME");
        log_hardware_wx_aslr_attestation();
        if weak_fn_present(hr_debug_log_arena as *const ()) {
            hr_debug_log_arena();
        }
    } else if servo_cursor::cursor_kind_changed() {
        present_dram_to_vram(fb, w, h, stride);
    }
}

#[inline]
unsafe fn pump_runnable_servo_workers(max_slices: u32) {
    if !weak_fn_present(hr_has_runnable_threads as *const ()) {
        return;
    }
    for _ in 0..max_slices {
        if hr_has_runnable_threads() == 0 {
            break;
        }
        sched_yield();
    }
}

#[inline]
unsafe fn sync_servo_to_fb(fb: *mut u8, w: usize, h: usize, stride: usize) {
    if weak_fn_present(hr_servo_tick as *const ()) {
        for _ in 0..4 {
            pump_runnable_servo_workers(8);
            let mut np = false;
            hr_servo_tick(&mut np);
            if np {
                present_servo_backbuffer_if_dirty(fb, w, h, stride);
                break;
            }
            if servo_cursor::cursor_kind_changed() {
                present_dram_to_vram(fb, w, h, stride);
            }
        }
    }
}

// =========================================================================
// Interactive event loop — handles scrolling, clicks, URL bar
// =========================================================================

unsafe fn reset_input_state_after_boot() {
    hr_kb_clear();
    KB_MODIFIERS = 0;
    KB_EXTENDED_PREFIX = false;
    ALT_TAB_SESSION_ACTIVE = false;
    while hr_kb_has_key() != 0 {
        hr_kb_get_key();
    }
    hr_kb_clear();
    while hr_mouse_has_event() != 0 {
        hr_mouse_consume();
    }
    servo_input::drain_stale_gesture_state();
    let init_w = if hr_fb_width() > 0 {
        hr_fb_width() as i32
    } else {
        FB_WIDTH.load(Ordering::Relaxed) as i32
    };
    let init_h = if hr_fb_height() > 0 {
        hr_fb_height() as i32
    } else {
        FB_HEIGHT.load(Ordering::Relaxed) as i32
    };
    CUR_MOUSE_X = (hr_mouse_x() as i32).clamp(0, if init_w > 0 { init_w - 1 } else { 799 });
    CUR_MOUSE_Y = (hr_mouse_y() as i32).clamp(0, if init_h > 0 { init_h - 1 } else { 599 });
    LAST_MOUSE_BUTTONS = 0;
}

#[inline]
pub(crate) unsafe fn set_servo_explicit_origin(origin: &[u8]) {
    if weak_fn_present(hr_servo_set_explicit_origin as *const ()) {
        hr_servo_set_explicit_origin(origin.as_ptr(), origin.len());
    }
}

/// Main event loop: polls keyboard/mouse, batches inputs, and presents frames.
unsafe fn event_loop(fb_addr: u64, fb_width: u64, fb_height: u64, fb_pitch: u64) -> ! {
    let fb = fb_addr as *mut u8;
    let mut w = fb_width as usize;
    let mut h = fb_height as usize;
    let mut stride = fb_pitch as usize;

    let default_url = DEFAULT_URL.as_bytes();
    let copy_len = default_url.len().min(255);
    core::ptr::copy_nonoverlapping(
        default_url.as_ptr(),
        core::ptr::addr_of_mut!(URL_BUF) as *mut u8,
        copy_len,
    );
    URL_LEN = copy_len;

    // Clear stale boot-time PS/2 scan codes BEFORE initial first-frame presentation so test
    // harnesses watching `[SERVO-ELF] PRESENT_FRAME` / `[SERVO-ELF] INPUT_READY` never have a
    // post-boot `Alt+J` shortcut wiped by a late `hr_kb_clear()`.
    reset_input_state_after_boot();

    set_servo_explicit_origin(default_url);
    navigate_to_url(fb, w, h, stride, fb_addr, fb_width, fb_height, fb_pitch);
    if !is_desktop_shell() {
        draw_url_bar(fb, w, stride);
    }

    log(b"[SERVO-ELF] INPUT_READY");
    log(b"[SERVO-ELF] Event loop active. Consuming poll_input().");

    const IDLE_HLT_SPIN_THRESHOLD: u32 = 512;
    let mut idle_spins: u32 = 0;
    let mut prev_net_pkts: u64 = 0;

    loop {
        let fetch_busy =
            weak_fn_present(hr_net_fetch_active as *const ()) && hr_net_fetch_active() != 0;
        if !fetch_busy && weak_fn_present(microkernel_service_tick as *const ()) {
            if microkernel_service_tick() > 0 {
                idle_spins = 0;
            }
        }
        let needs_redraw = process_batched_input_events(
            fb,
            &mut w,
            &mut h,
            &mut stride,
            fb_addr,
            fb_width,
            fb_height,
            fb_pitch,
        );

        pump_runnable_servo_workers(24);
        let mut np = false;
        if weak_fn_present(hr_servo_tick as *const ()) {
            hr_servo_tick(&mut np);
        }
        if np {
            idle_spins = 0;
            present_servo_backbuffer_if_dirty(fb, w, h, stride);
        } else if servo_cursor::cursor_kind_changed() {
            idle_spins = 0;
            present_dram_to_vram(fb, w, h, stride);
        }

        if needs_redraw {
            idle_spins = 0;
            if !is_desktop_shell() {
                draw_url_bar(fb, w, stride);
            }
        } else if !np {
            sched_yield();
            let has_runnable = weak_fn_present(hr_has_runnable_threads as *const ())
                && hr_has_runnable_threads() != 0;
            let cur_net_pkts = if weak_fn_present(hr_net_packet_count as *const ()) {
                hr_net_packet_count()
            } else {
                0
            };
            let net_busy = cur_net_pkts != prev_net_pkts;
            prev_net_pkts = cur_net_pkts;
            if has_runnable || net_busy {
                idle_spins = 0;
                core::hint::spin_loop();
            } else {
                idle_spins = idle_spins.saturating_add(1);
                #[cfg(not(feature = "servo_user"))]
                if idle_spins >= IDLE_HLT_SPIN_THRESHOLD && is_ring0_cpl() {
                    #[cfg(target_arch = "x86_64")]
                    core::arch::asm!("sti", "hlt", options(nomem, nostack));
                    #[cfg(target_arch = "aarch64")]
                    core::arch::asm!("msr daifclr, #2", "wfi", options(nomem, nostack));
                } else {
                    core::hint::spin_loop();
                }
                #[cfg(feature = "servo_user")]
                if idle_spins >= IDLE_HLT_SPIN_THRESHOLD {
                    sys_sched_yield();
                } else {
                    core::hint::spin_loop();
                }
            }
        }
    }
}

unsafe fn handle_scroll_action(dx: i32, dy: i32, screen_h: usize) -> bool {
    if is_desktop_shell() {
        return false;
    }
    let mut changed = false;
    if weak_fn_present(hr_servo_inject_event as *const ()) {
        let ret = hr_servo_inject_event(1, dx, dy, 0); // 1 = Scroll
        if ret == 0 {
            changed = true;
        }
    }
    if scroll_by(dy as i64, screen_h) {
        changed = true;
    }
    changed
}

#[inline]
unsafe fn dispatch_mouse_move(
    x: i32,
    y: i32,
    buttons: i64,
    fb: *mut u8,
    w: usize,
    h: usize,
    stride: usize,
) -> bool {
    let top_offset = if is_desktop_shell() {
        0
    } else {
        URL_BAR_HEIGHT
    };
    if (y as u64) >= top_offset {
        let dyn_w = if hr_fb_width() > 0 {
            hr_fb_width() as i32
        } else {
            FB_WIDTH.load(Ordering::Relaxed) as i32
        };
        let dyn_h = if hr_fb_height() > 0 {
            hr_fb_height() as i32
        } else {
            FB_HEIGHT.load(Ordering::Relaxed) as i32
        };
        let x = x.clamp(0, if dyn_w > 0 { dyn_w - 1 } else { 799 });
        let y = y.clamp(0, if dyn_h > 0 { dyn_h - 1 } else { 599 });
        let page_y = (y as i64 + SCROLL_Y - top_offset as i64) as i32;
        CUR_MOUSE_X = x;
        CUR_MOUSE_Y = y;

        #[cfg(not(feature = "servo_user"))]
        {
            // Restore clean backbuffer pixels under previous cursor position in VRAM
            let backbuf_raw = core::ptr::addr_of!(DRAM_BACKBUFFER.0) as *const u32;
            servo_cursor::restore_cursor_from_dram(
                fb,
                backbuf_raw,
                PREV_MOUSE_X,
                PREV_MOUSE_Y,
                w,
                h,
                stride,
            );
        }

        let mut servo_changed = false;
        let moved = x != PREV_MOUSE_X || y != PREV_MOUSE_Y;
        if weak_fn_present(hr_servo_inject_event as *const ())
            && hr_servo_inject_event(3, x, page_y, buttons as i32) == 0
            && (buttons != 0 || moved)
        {
            servo_changed = true;
        }
        #[cfg(not(feature = "servo_user"))]
        {
            servo_cursor::draw_cursor_to_vram(fb, x, y, w, h, stride);
            PREV_MOUSE_X = x;
            PREV_MOUSE_Y = y;
        }
        #[cfg(feature = "servo_user")]
        if moved {
            mark_cursor_damage(PREV_MOUSE_X, PREV_MOUSE_Y, x, y, w, h);
            present_dram_to_vram(fb, w, h, stride);
        }
        servo_changed
    } else {
        false
    }
}

unsafe fn process_batched_input_events(
    fb: *mut u8,
    w: &mut usize,
    h: &mut usize,
    stride: &mut usize,
    fb_addr: u64,
    fb_width: u64,
    fb_height: u64,
    fb_pitch: u64,
) -> bool {
    let mut needs_redraw = false;
    let mut needs_servo_sync = false;
    let mut pending_mouse_x = -1;
    let mut pending_mouse_y = -1;
    let mut pending_mouse_btns = 0i64;
    let mut has_pending_mouse = false;

    loop {
        let action = poll_input();
        if action == InputAction::None {
            break;
        }
        match action {
            InputAction::Resize { width, height } => {
                let nw = (width.clamp(320, MAX_SCREEN_WIDTH as i32)) as usize;
                let nh = (height.clamp(200, MAX_SCREEN_HEIGHT as i32)) as usize;
                if nw != *w || nh != *h {
                    *w = nw;
                    *h = nh;
                    *stride = nw * 4;
                    FB_WIDTH.store(nw as u64, Ordering::Release);
                    FB_HEIGHT.store(nh as u64, Ordering::Release);
                    CUR_MOUSE_X = CUR_MOUSE_X.clamp(0, nw as i32 - 1);
                    CUR_MOUSE_Y = CUR_MOUSE_Y.clamp(0, nh as i32 - 1);
                    PREV_MOUSE_X = CUR_MOUSE_X;
                    PREV_MOUSE_Y = CUR_MOUSE_Y;
                    if weak_fn_present(hr_servo_resize as *const ()) {
                        hr_servo_resize(nw as u32, nh as u32);
                    }
                    hr_fb_damage_add(0, 0, nw as i64, nh as i64);
                    for _ in 0..8 {
                        sync_servo_to_fb(fb, nw, nh, nw * 4);
                    }
                    needs_servo_sync = true;
                    needs_redraw = true;
                }
            }
            InputAction::MouseMove { x, y } => {
                pending_mouse_x = x;
                pending_mouse_y = y;
                pending_mouse_btns = LAST_MOUSE_BUTTONS;
                has_pending_mouse = true;
            }
            other => {
                if has_pending_mouse {
                    if dispatch_mouse_move(
                        pending_mouse_x,
                        pending_mouse_y,
                        pending_mouse_btns,
                        fb,
                        *w,
                        *h,
                        *stride,
                    ) {
                        needs_servo_sync = true;
                    }
                    has_pending_mouse = false;
                    needs_redraw = true;
                }
                if dispatch_single_input(
                    other, fb, *w, *h, *stride, fb_addr, fb_width, fb_height, fb_pitch,
                ) {
                    needs_servo_sync = true;
                    needs_redraw = true;
                }
            }
        }
    }

    if has_pending_mouse {
        if dispatch_mouse_move(
            pending_mouse_x,
            pending_mouse_y,
            pending_mouse_btns,
            fb,
            *w,
            *h,
            *stride,
        ) {
            needs_servo_sync = true;
        }
        needs_redraw = true;
    }

    if needs_servo_sync {
        sync_servo_to_fb(fb, *w, *h, *stride);
    }

    needs_redraw
}

unsafe fn inject_servo_pointer_event(event_type: u32, x: i32, y: i32, arg3: i32) -> bool {
    let top_offset = if is_desktop_shell() {
        0
    } else {
        URL_BAR_HEIGHT
    };
    if (y as u64) < top_offset || !weak_fn_present(hr_servo_inject_event as *const ()) {
        return false;
    }
    let page_y = (y as i64 + SCROLL_Y - top_offset as i64) as i32;
    hr_servo_inject_event(event_type, x, page_y, arg3) == 0
}

unsafe fn set_url_buf_and_navigate(
    target_url: &[u8],
    fb: *mut u8,
    w: usize,
    h: usize,
    stride: usize,
    fb_addr: u64,
    fb_width: u64,
    fb_height: u64,
    fb_pitch: u64,
) {
    let copy_len = target_url.len().min(255);
    core::ptr::copy_nonoverlapping(
        target_url.as_ptr(),
        core::ptr::addr_of_mut!(URL_BUF) as *mut u8,
        copy_len,
    );
    URL_LEN = copy_len;
    navigate_to_url(fb, w, h, stride, fb_addr, fb_width, fb_height, fb_pitch);
}

#[inline]
unsafe fn inject_servo_key_event(event_type: u32, arg1: i32, modifiers: i32) -> bool {
    weak_fn_present(hr_servo_inject_event as *const ())
        && hr_servo_inject_event(event_type, arg1, modifiers, 0) == 0
}

unsafe fn handle_focused_url_bar_key(
    action: InputAction,
    fb: *mut u8,
    w: usize,
    h: usize,
    stride: usize,
    fb_addr: u64,
    fb_width: u64,
    fb_height: u64,
    fb_pitch: u64,
) -> bool {
    match action {
        InputAction::CharTyped(c, _) => {
            if URL_LEN < 255 {
                let url_ptr = core::ptr::addr_of_mut!(URL_BUF) as *mut u8;
                *url_ptr.add(URL_LEN) = c;
                URL_LEN += 1;
                true
            } else {
                false
            }
        }
        InputAction::Enter(_) => {
            URL_BAR_FOCUSED = false;
            if URL_LEN > 0 {
                navigate_to_url(fb, w, h, stride, fb_addr, fb_width, fb_height, fb_pitch);
            }
            false
        }
        InputAction::Backspace(_) => {
            if URL_LEN > 0 {
                URL_LEN -= 1;
                let url_ptr = core::ptr::addr_of_mut!(URL_BUF) as *mut u8;
                *url_ptr.add(URL_LEN) = 0;
                true
            } else {
                false
            }
        }
        InputAction::Tab(_) => {
            ACTIVE_TAB = (ACTIVE_TAB + 1) % 5;
            set_url_buf_and_navigate(
                TAB_URLS[ACTIVE_TAB],
                fb,
                w,
                h,
                stride,
                fb_addr,
                fb_width,
                fb_height,
                fb_pitch,
            );
            false
        }
        InputAction::Escape(_) => {
            URL_BAR_FOCUSED = false;
            ACTIVE_TAB = 0;
            set_url_buf_and_navigate(
                DEFAULT_URL.as_bytes(),
                fb,
                w,
                h,
                stride,
                fb_addr,
                fb_width,
                fb_height,
                fb_pitch,
            );
            false
        }
        _ => false,
    }
}

unsafe fn dispatch_named_key_input(
    key_id: i32,
    mods: i32,
    url_bar_active: bool,
    fb: *mut u8,
    w: usize,
    h: usize,
    stride: usize,
) -> bool {
    if !is_desktop_shell() {
        if key_id == NAMED_KEY_F6 && mods == 0 {
            URL_BAR_FOCUSED = true;
            URL_LEN = 0;
            let url_ptr = core::ptr::addr_of_mut!(URL_BUF) as *mut u8;
            *url_ptr = 0;
            draw_url_bar(fb, w, stride);
            return false;
        }
        if mods == 0 {
            let scroll_delta = match key_id {
                NAMED_KEY_ARROW_UP => Some((0, -40)),
                NAMED_KEY_ARROW_DOWN => Some((0, 40)),
                NAMED_KEY_ARROW_LEFT => Some((-40, 0)),
                NAMED_KEY_ARROW_RIGHT => Some((40, 0)),
                _ => None,
            };
            if let Some((dx, dy)) = scroll_delta {
                return handle_scroll_action(dx, dy, h);
            }
        }
    }
    if url_bar_active {
        false
    } else {
        inject_servo_key_event(13, key_id, mods)
    }
}

#[inline]
unsafe fn dispatch_modifier_transition(
    mod_key: i32,
    mods: i32,
    is_down: bool,
    sync_on_release: bool,
    url_bar_active: bool,
) -> bool {
    if url_bar_active {
        return false;
    }
    let injected = weak_fn_present(hr_servo_inject_event as *const ())
        && hr_servo_inject_event(14, mod_key, mods, i32::from(is_down)) == 0;
    injected && sync_on_release
}

unsafe fn dispatch_single_input(
    action: InputAction,
    fb: *mut u8,
    w: usize,
    h: usize,
    stride: usize,
    fb_addr: u64,
    fb_width: u64,
    fb_height: u64,
    fb_pitch: u64,
) -> bool {
    let url_bar_active = URL_BAR_FOCUSED && !is_desktop_shell();
    match action {
        InputAction::MouseClick { x, y } => handle_mouse_click(
            x, y, fb, w, h, stride, fb_addr, fb_width, fb_height, fb_pitch,
        ),
        InputAction::MouseMove { x, y } => {
            dispatch_mouse_move(x, y, LAST_MOUSE_BUTTONS, fb, w, h, stride)
        }
        InputAction::CharTyped(c, modifiers) => {
            if url_bar_active {
                handle_focused_url_bar_key(
                    action, fb, w, h, stride, fb_addr, fb_width, fb_height, fb_pitch,
                )
            } else {
                inject_servo_key_event(4, c as i32, modifiers)
            }
        }
        InputAction::Enter(modifiers)
        | InputAction::Backspace(modifiers)
        | InputAction::Tab(modifiers)
        | InputAction::Escape(modifiers) => {
            if url_bar_active {
                handle_focused_url_bar_key(
                    action, fb, w, h, stride, fb_addr, fb_width, fb_height, fb_pitch,
                )
            } else {
                let evt_code = match action {
                    InputAction::Enter(_) => 5,
                    InputAction::Backspace(_) => 6,
                    InputAction::Tab(_) => 7,
                    _ => 8,
                };
                inject_servo_key_event(evt_code, 0, modifiers)
            }
        }
        InputAction::NamedKey { key_id, mods } => {
            dispatch_named_key_input(key_id, mods, url_bar_active, fb, w, h, stride)
        }
        InputAction::ModifierTransition {
            mod_key,
            mods,
            is_down,
            sync_on_release,
        } => dispatch_modifier_transition(mod_key, mods, is_down, sync_on_release, url_bar_active),
        InputAction::ButtonUp { x, y, button } => inject_servo_pointer_event(11, x, y, button),
        InputAction::RightClick { x, y } => inject_servo_pointer_event(9, x, y, 1),
        InputAction::MiddleClick { x, y } => inject_servo_pointer_event(10, x, y, 2),
        InputAction::Wheel { dx, dy } => {
            weak_fn_present(hr_servo_inject_event as *const ())
                && hr_servo_inject_event(1, dx, dy, 0) == 0
        }
        InputAction::PinchZoom {
            scale_milli,
            cx,
            cy,
        } => servo_input::inject_pinch_zoom(scale_milli, cx, cy),
        InputAction::Resize { .. } | InputAction::None => false,
    }
}

// =========================================================================
// URL bar rendering (minimal bitmap font) — see boot/servo_font.rs
// =========================================================================

mod servo_font;
pub(crate) use servo_font::*;

// =========================================================================
// Panic handler — required for #![no_std] compilation.
// libc_stubs also provides one; the linker's --allow-multiple-definition
// resolves the duplicate.
// =========================================================================

#[panic_handler]
#[linkage = "weak"]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    unsafe {
        serial_out(b"[SERVO-ELF] PANIC!\r\n");
    }
    loop {
        core::hint::spin_loop();
    }
}

#[export_name = "_RNvNtCseXhZXiahup2_4core9panicking18panic_bounds_check"]
pub extern "C" fn rust_v0_panic_bounds_check() -> ! {
    loop {}
}

#[export_name = "_RNvNtNtCseXhZXiahup2_4core5slice5index16slice_index_fail"]
pub extern "C" fn rust_v0_slice_index_fail() -> ! {
    loop {}
}
