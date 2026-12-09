//! Pure Ring-3 userspace entry, runtime init, framebuffer, and HID syscall shims for
//! `boot/servo_user.elf`.
//!
//! Keeps `servo_user.elf` 100% free of Ring-0 `runtime_nostd` objects, I/O port instructions,
//! MSRs, and raw physical VRAM/MMIO dereferences while guaranteeing 16-byte ABI stack alignment,
//! early TLS (`save_pristine_tdata`) + `.init_array` constructor execution, and Ring-3 syscall
//! presentation/input (`HROS_SYS_FB_INFO`, `HROS_SYS_FB_PRESENT`, `HROS_SYS_HID_POLL`).

use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};

use crate::{weak_fn_present, FB_HEIGHT, FB_WIDTH};

const HROS_SYS_FB_INFO: i64 = 0x1000;
const HROS_SYS_FB_PRESENT: i64 = 0x1001;
const HROS_SYS_HID_POLL: i64 = 0x1002;
const HROS_SYS_TICKS: i64 = 0x1003;
const HROS_SYS_NET_SEND: i64 = 0x1004;
const HROS_SYS_NET_RECV: i64 = 0x1005;
const HROS_SYS_EXFAT_OP: i64 = 0x1006;
const HROS_SYS_GPU_INFO: i64 = 0x1007;
const HROS_SYS_GPU_CREATE_CTX: i64 = 0x1008;
const HROS_SYS_GPU_IMPORT_VMO: i64 = 0x1009;
const HROS_SYS_GPU_SUBMIT: i64 = 0x100A;
const HROS_SYS_GPU_WAIT_FENCE: i64 = 0x100B;
const HROS_SYS_GPU_DESTROY: i64 = 0x100C;
const HROS_SYS_GPU_TRANSFER: i64 = 0x100D;
const HROS_SYS_FB_PRESENT_RECT: i64 = 0x100F;
const HROS_SYS_BLK_OP: i64 = 0x1011;
const HROS_SYS_DRV_INFO: i64 = 0x1012;
const HROS_SYS_DEV_MAP: i64 = 0x1013;
const HROS_SYS_DMA_ALLOC: i64 = 0x1014;

const BLK_OP_INFO: usize = 1;
const BLK_OP_READ_SECTORS: usize = 2;
const BLK_OP_WRITE_SECTORS: usize = 3;
const BLK_OP_FLUSH: usize = 4;

const EXFAT_OP_MOUNT: usize = 1;
const EXFAT_OP_FIND: usize = 2;
const EXFAT_OP_FOUND_SIZE: usize = 3;
const EXFAT_OP_READ: usize = 4;
const EXFAT_OP_WRITE: usize = 5;
const EXFAT_OP_SYNC: usize = 6;
const RING3_NET_FRAME_CAP: usize = 2048;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENOSYS: i64 = -38;
#[cfg(target_arch = "aarch64")]
const POSIX_SYS_WRITE: i64 = 64;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_WRITE: i64 = 1;

const HID_EVENT_KEY: u32 = 1;
const HID_EVENT_MOUSE: u32 = 2;
const HID_EVENT_WHEEL: u32 = 3;
const HID_EVENT_RESIZE: u32 = 4;
const HID_EVENT_CHAR: u32 = 5;
const HID_EVENT_PINCH_ZOOM: u32 = 6;
const PINCH_ZOOM_SCALE_NEUTRAL_MILLI: i32 = 1000;
const PINCH_ZOOM_SCALE_MIN_MILLI: i32 = 250;
const PINCH_ZOOM_SCALE_MAX_MILLI: i32 = 4000;
const CHAR_RING_CAP: usize = 2048;

static mut CHAR_QUEUE: [u8; CHAR_RING_CAP] = [0; CHAR_RING_CAP];
static mut CHAR_HEAD: usize = 0;
static mut CHAR_TAIL: usize = 0;

static mut PENDING_WHEEL_DX: i32 = 0;
static mut PENDING_WHEEL_DY: i32 = 0;
static mut PENDING_WHEEL_VALID: bool = false;
static mut PENDING_PINCH_SCALE_MILLI: i32 = PINCH_ZOOM_SCALE_NEUTRAL_MILLI;
static mut PENDING_PINCH_CX: i32 = 0;
static mut PENDING_PINCH_CY: i32 = 0;
static mut PENDING_PINCH_VALID: bool = false;
static mut PENDING_RESIZE_W: i32 = 0;
static mut PENDING_RESIZE_H: i32 = 0;
static mut PENDING_RESIZE_VALID: bool = false;

pub(crate) const HID_RING_CAP: usize = 512;
pub(crate) const MOUSE_RING_CAP: usize = 256;
const HID_PUMP_BUDGET: usize = 64;

const EXTENDED_SCANCODE_PREFIX: i64 = 0xE0;
const SCANCODE_LEFT_SHIFT_MAKE: i64 = 0x2A;
const SCANCODE_RIGHT_SHIFT_MAKE: i64 = 0x36;
const SCANCODE_LEFT_SHIFT_BREAK: i64 = 0xAA;
const SCANCODE_RIGHT_SHIFT_BREAK: i64 = 0xB6;

const US_QWERTY_UNSHIFTED: [u8; 58] = [
    0, 27, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 8, b'\t', b'q',
    b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', b'\n', 0, b'a', b's', b'd',
    b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\', b'z', b'x', b'c', b'v', b'b',
    b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
];

const US_QWERTY_SHIFTED: [u8; 58] = [
    0, 27, b'!', b'@', b'#', b'$', b'%', b'^', b'&', b'*', b'(', b')', b'_', b'+', 8, b'\t', b'Q',
    b'W', b'E', b'R', b'T', b'Y', b'U', b'I', b'O', b'P', b'{', b'}', b'\n', 0, b'A', b'S', b'D',
    b'F', b'G', b'H', b'J', b'K', b'L', b':', b'"', b'~', 0, b'|', b'Z', b'X', b'C', b'V', b'B',
    b'N', b'M', b'<', b'>', b'?', 0, b'*', 0, b' ',
];

core::arch::global_asm!(
    ".weak __init_array_start",
    ".weak __init_array_end",
    ".weak save_pristine_tdata",
);

extern "C" {
    #[linkage = "weak"]
    fn save_pristine_tdata();
    static __init_array_start: u8;
    static __init_array_end: u8;
}

/// Naked Ring-3 ELF entry point (`ENTRY(_servo_user_start)`): clears frame pointer, enforces strict
/// 16-byte stack alignment immediately before `call _servo_start` (SysV x86-64 & AAPCS64 compliant),
/// and zeroes raw VRAM arguments so Ring-3 queries dimensions exclusively via `HROS_SYS_FB_INFO`.
///
/// # Safety
/// Invoked once by the kernel Ring-3 ELF loader (`hr_ring3_run_elf`) at `CPL=3` / `EL0t`.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "C" fn _servo_user_start() -> ! {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(
        "xor ebp, ebp",
        "and rsp, -16",
        "xor edi, edi",
        "xor esi, esi",
        "xor edx, edx",
        "xor ecx, ecx",
        "call {entry}",
        "ud2",
        entry = sym crate::_servo_start,
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(
        "mov x29, #0",
        "mov x30, #0",
        "mov x0, sp",
        "and x0, x0, #-16",
        "mov sp, x0",
        "mov x0, #0",
        "mov x1, #0",
        "mov x2, #0",
        "mov x3, #0",
        "bl {entry}",
        "brk #0",
        entry = sym crate::_servo_start,
    );
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Ring3FbInfo {
    width: i64,
    height: i64,
    pitch: i64,
    bpp: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Ring3FbPresentReq {
    src_ptr: u64,
    src_pitch: i64,
    width: i64,
    height: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Ring3FbDirtyPresentReq {
    src_ptr: u64,
    src_pitch: i64,
    x: i64,
    y: i64,
    width: i64,
    height: i64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Ring3GpuInfo {
    backend: u32,
    width: u32,
    height: u32,
    num_scanouts: u32,
    num_capsets: u32,
    max_cmd_bytes: u32,
    features: u64,
    capset_mask: u64,
    last_completed_fence: u64,
    active_scanout_res_id: u32,
    double_buffered: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Ring3HidEvent {
    kind: u32,
    reserved: u32,
    code_or_buttons: i64,
    x: i64,
    y: i64,
}

#[derive(Clone, Copy, Default)]
struct QueuedMouseEvent {
    x: i64,
    y: i64,
    buttons: i64,
}

const EMPTY_MOUSE_EVENT: QueuedMouseEvent = QueuedMouseEvent {
    x: 0,
    y: 0,
    buttons: 0,
};

static USER_RUNTIME_INIT_DONE: AtomicBool = AtomicBool::new(false);
static USER_FB_INIT: AtomicBool = AtomicBool::new(false);
static USER_FB_W: AtomicI64 = AtomicI64::new(800);
static USER_FB_H: AtomicI64 = AtomicI64::new(600);
static USER_FB_PITCH: AtomicI64 = AtomicI64::new(3200);
static USER_DAMAGE_COUNT: AtomicU64 = AtomicU64::new(0);
static USER_DAMAGE_MIN_X: AtomicI64 = AtomicI64::new(i64::MAX);
static USER_DAMAGE_MIN_Y: AtomicI64 = AtomicI64::new(i64::MAX);
static USER_DAMAGE_MAX_X: AtomicI64 = AtomicI64::new(0);
static USER_DAMAGE_MAX_Y: AtomicI64 = AtomicI64::new(0);
static USER_GPU_BACKEND_CACHED: AtomicI64 = AtomicI64::new(-1);

static mut KB_QUEUE: [i64; HID_RING_CAP] = [0; HID_RING_CAP];
static mut KB_HEAD: usize = 0;
static mut KB_TAIL: usize = 0;
static mut KB_LSHIFT_HELD: bool = false;
static mut KB_RSHIFT_HELD: bool = false;
static mut KB_EXTENDED_PREFIX: bool = false;

static mut MOUSE_QUEUE: [QueuedMouseEvent; MOUSE_RING_CAP] = [EMPTY_MOUSE_EVENT; MOUSE_RING_CAP];
static mut MOUSE_HEAD: usize = 0;
static mut MOUSE_TAIL: usize = 0;
static mut MOUSE_CUR_X: i64 = 0;
static mut MOUSE_CUR_Y: i64 = 0;

#[inline(always)]
unsafe fn raw_syscall1(nr: i64, arg1: usize) -> i64 {
    let mut ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") arg1,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") arg1 as i64 => ret,
        options(nostack),
    );
    ret
}

#[inline(always)]
unsafe fn raw_syscall3(nr: i64, arg1: usize, arg2: usize, arg3: usize) -> i64 {
    let mut ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") arg1,
        in("rsi") arg2,
        in("rdx") arg3,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") arg1 as i64 => ret,
        in("x1") arg2,
        in("x2") arg3,
        options(nostack),
    );
    ret
}

unsafe fn ensure_fb_info_loaded() {
    if !USER_FB_INIT.swap(true, Ordering::AcqRel) {
        let mut info = Ring3FbInfo::default();
        if raw_syscall1(HROS_SYS_FB_INFO, (&raw mut info) as usize) == 0
            && info.width > 0
            && info.height > 0
            && info.pitch >= info.width.saturating_mul(4)
        {
            USER_FB_W.store(info.width, Ordering::Relaxed);
            USER_FB_H.store(info.height, Ordering::Relaxed);
            USER_FB_PITCH.store(info.pitch, Ordering::Relaxed);
        }
    }
}

unsafe fn pump_hid_events() {
    for _ in 0..HID_PUMP_BUDGET {
        let mut ev = Ring3HidEvent::default();
        let rc = raw_syscall1(HROS_SYS_HID_POLL, (&raw mut ev) as usize);
        if rc <= 0 {
            break;
        }
        if ev.kind == HID_EVENT_KEY {
            let next_tail = (KB_TAIL + 1) & (HID_RING_CAP - 1);
            if next_tail != KB_HEAD {
                KB_QUEUE[KB_TAIL] = ev.code_or_buttons;
                KB_TAIL = next_tail;
            }
        } else if ev.kind == HID_EVENT_MOUSE {
            let next_tail = (MOUSE_TAIL + 1) & (MOUSE_RING_CAP - 1);
            if next_tail != MOUSE_HEAD {
                MOUSE_QUEUE[MOUSE_TAIL] = QueuedMouseEvent {
                    x: ev.x,
                    y: ev.y,
                    buttons: ev.code_or_buttons,
                };
                MOUSE_TAIL = next_tail;
            }
        } else if ev.kind == HID_EVENT_WHEEL {
            PENDING_WHEEL_DX = PENDING_WHEEL_DX.saturating_add(ev.x as i32);
            PENDING_WHEEL_DY = PENDING_WHEEL_DY.saturating_add(ev.y as i32);
            PENDING_WHEEL_VALID = true;
        } else if ev.kind == HID_EVENT_RESIZE {
            if ev.x >= 320 && ev.y >= 200 {
                PENDING_RESIZE_W = ev.x as i32;
                PENDING_RESIZE_H = ev.y as i32;
                PENDING_RESIZE_VALID = true;
            }
        } else if ev.kind == HID_EVENT_CHAR {
            let next_tail = (CHAR_TAIL + 1) & (CHAR_RING_CAP - 1);
            if next_tail != CHAR_HEAD {
                CHAR_QUEUE[CHAR_TAIL] = (ev.code_or_buttons & 0xFF) as u8;
                CHAR_TAIL = next_tail;
            }
        } else if ev.kind == HID_EVENT_PINCH_ZOOM {
            if ev.code_or_buttons > 0 {
                let incoming = (ev.code_or_buttons as i32)
                    .clamp(PINCH_ZOOM_SCALE_MIN_MILLI, PINCH_ZOOM_SCALE_MAX_MILLI);
                if incoming != PINCH_ZOOM_SCALE_NEUTRAL_MILLI {
                    let base = if PENDING_PINCH_VALID {
                        PENDING_PINCH_SCALE_MILLI
                    } else {
                        PINCH_ZOOM_SCALE_NEUTRAL_MILLI
                    };
                    let denom = i64::from(PINCH_ZOOM_SCALE_NEUTRAL_MILLI);
                    let combined = ((i64::from(base) * i64::from(incoming) + denom / 2) / denom)
                        .clamp(
                            i64::from(PINCH_ZOOM_SCALE_MIN_MILLI),
                            i64::from(PINCH_ZOOM_SCALE_MAX_MILLI),
                        ) as i32;
                    PENDING_PINCH_SCALE_MILLI = combined;
                    PENDING_PINCH_CX = ev.x as i32;
                    PENDING_PINCH_CY = ev.y as i32;
                    PENDING_PINCH_VALID = combined != PINCH_ZOOM_SCALE_NEUTRAL_MILLI;
                }
            }
        } else {
            break;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn hr_get_ticks() -> i64 {
    raw_syscall1(HROS_SYS_TICKS, 0)
}

#[no_mangle]
pub unsafe extern "C" fn hr_print_str(s: *const u8) {
    if s.is_null() {
        return;
    }
    let mut len = 0usize;
    while len < 4096 && *s.add(len) != 0 {
        len += 1;
    }
    if len > 0 {
        let written = raw_syscall3(POSIX_SYS_WRITE, 1, s as usize, len);
        core::hint::black_box(written);
    }
}

/// Initializes thread-0 TLS (`save_pristine_tdata`) before spawning any worker threads, invokes
/// `.init_array` static constructors exactly once, and caches framebuffer geometry via syscall.
pub(crate) unsafe fn hr_runtime_init() {
    if !USER_RUNTIME_INIT_DONE.swap(true, Ordering::AcqRel) {
        if weak_fn_present(save_pristine_tdata as *const ()) {
            save_pristine_tdata();
        }
        let start_addr = core::ptr::addr_of!(__init_array_start) as usize;
        let end_addr = core::ptr::addr_of!(__init_array_end) as usize;
        let s = core::ptr::read_volatile(&start_addr);
        let e = core::ptr::read_volatile(&end_addr);
        if s != 0 && e > s {
            let mut cur = s as *const Option<unsafe extern "C" fn()>;
            let end = e as *const Option<unsafe extern "C" fn()>;
            while cur < end {
                if let Some(ctor) = core::ptr::read_volatile(cur) {
                    ctor();
                }
                cur = cur.add(1);
            }
        }
    }
    ensure_fb_info_loaded();
}

#[no_mangle]
pub unsafe extern "C" fn hr_fb_width() -> i64 {
    ensure_fb_info_loaded();
    USER_FB_W.load(Ordering::Relaxed)
}

#[no_mangle]
pub unsafe extern "C" fn hr_fb_height() -> i64 {
    ensure_fb_info_loaded();
    USER_FB_H.load(Ordering::Relaxed)
}

#[no_mangle]
pub unsafe extern "C" fn hr_fb_pitch() -> i64 {
    ensure_fb_info_loaded();
    USER_FB_PITCH.load(Ordering::Relaxed)
}

#[inline]
pub(crate) unsafe fn hr_fb_set_mode(width: i64, height: i64, pitch: i64, _bpp: i64) -> i64 {
    if width <= 0 || height <= 0 || pitch < width.saturating_mul(4) {
        return -1;
    }
    USER_FB_W.store(width, Ordering::Relaxed);
    USER_FB_H.store(height, Ordering::Relaxed);
    USER_FB_PITCH.store(pitch, Ordering::Relaxed);
    USER_FB_INIT.store(true, Ordering::Release);
    0
}

/// Query active GPU backend kind from Ring 3 via `HROS_SYS_GPU_INFO` (zero Ring-0 access).
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_backend_kind() -> i64 {
    let cached = USER_GPU_BACKEND_CACHED.load(Ordering::Acquire);
    if cached >= 0 {
        return cached;
    }
    let mut info = Ring3GpuInfo::default();
    let rc = raw_syscall1(HROS_SYS_GPU_INFO, (&raw mut info) as usize);
    let backend = if rc >= 0 { i64::from(info.backend) } else { 0 };
    USER_GPU_BACKEND_CACHED.store(backend, Ordering::Release);
    backend
}

#[inline]
pub(crate) unsafe fn hr_fb_damage_reset() {
    USER_DAMAGE_COUNT.store(0, Ordering::Relaxed);
    USER_DAMAGE_MIN_X.store(i64::MAX, Ordering::Relaxed);
    USER_DAMAGE_MIN_Y.store(i64::MAX, Ordering::Relaxed);
    USER_DAMAGE_MAX_X.store(0, Ordering::Relaxed);
    USER_DAMAGE_MAX_Y.store(0, Ordering::Relaxed);
}

#[inline]
pub(crate) unsafe fn hr_fb_damage_add(x: i64, y: i64, width: i64, height: i64) {
    if width <= 0 || height <= 0 {
        return;
    }
    let x0 = x.max(0);
    let y0 = y.max(0);
    let x1 = x.saturating_add(width).max(x0);
    let y1 = y.saturating_add(height).max(y0);
    if x1 <= x0 || y1 <= y0 {
        return;
    }
    USER_DAMAGE_MIN_X.fetch_min(x0, Ordering::Relaxed);
    USER_DAMAGE_MIN_Y.fetch_min(y0, Ordering::Relaxed);
    USER_DAMAGE_MAX_X.fetch_max(x1, Ordering::Relaxed);
    USER_DAMAGE_MAX_Y.fetch_max(y1, Ordering::Relaxed);
    USER_DAMAGE_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub(crate) unsafe fn hr_fb_damage_blit(src_backbuffer: i64, src_pitch: i64) {
    let w = FB_WIDTH
        .load(Ordering::Acquire)
        .max(USER_FB_W.load(Ordering::Relaxed) as u64) as i64;
    let h = FB_HEIGHT
        .load(Ordering::Acquire)
        .max(USER_FB_H.load(Ordering::Relaxed) as u64) as i64;
    if src_backbuffer == 0 || w <= 0 || h <= 0 || src_pitch <= 0 {
        return;
    }
    let dmg_count = USER_DAMAGE_COUNT.load(Ordering::Relaxed);
    let min_x = USER_DAMAGE_MIN_X.load(Ordering::Relaxed).clamp(0, w);
    let min_y = USER_DAMAGE_MIN_Y.load(Ordering::Relaxed).clamp(0, h);
    let max_x = USER_DAMAGE_MAX_X.load(Ordering::Relaxed).clamp(min_x, w);
    let max_y = USER_DAMAGE_MAX_Y.load(Ordering::Relaxed).clamp(min_y, h);
    let dw = max_x - min_x;
    let dh = max_y - min_y;

    let rc = if dmg_count > 0 && dw > 0 && dh > 0 && (dw < w || dh < h) {
        let dirty = Ring3FbDirtyPresentReq {
            src_ptr: src_backbuffer as u64,
            src_pitch,
            x: min_x,
            y: min_y,
            width: dw,
            height: dh,
        };
        let sub_rc = raw_syscall1(HROS_SYS_FB_PRESENT_RECT, (&raw const dirty) as usize);
        if sub_rc == ERRNO_ENOSYS {
            let full = Ring3FbPresentReq {
                src_ptr: src_backbuffer as u64,
                src_pitch,
                width: w,
                height: h,
            };
            raw_syscall1(HROS_SYS_FB_PRESENT, (&raw const full) as usize)
        } else {
            sub_rc
        }
    } else {
        let req = Ring3FbPresentReq {
            src_ptr: src_backbuffer as u64,
            src_pitch,
            width: w,
            height: h,
        };
        raw_syscall1(HROS_SYS_FB_PRESENT, (&raw const req) as usize)
    };
    if rc < 0 {
        hr_print_str(
            c"[SERVO-USER] WARN: HROS_SYS_FB_PRESENT failed\r\n"
                .as_ptr()
                .cast(),
        );
    }
    hr_fb_damage_reset();
}

#[inline]
pub(crate) unsafe fn hr_kb_has_key() -> i64 {
    if KB_HEAD == KB_TAIL {
        pump_hid_events();
    }
    i64::from(KB_HEAD != KB_TAIL)
}

#[inline]
pub(crate) unsafe fn hr_kb_get_key() -> i64 {
    if KB_HEAD == KB_TAIL {
        pump_hid_events();
    }
    if KB_HEAD == KB_TAIL {
        return -1;
    }
    let sc = KB_QUEUE[KB_HEAD];
    KB_HEAD = (KB_HEAD + 1) & (HID_RING_CAP - 1);
    if sc == EXTENDED_SCANCODE_PREFIX {
        KB_EXTENDED_PREFIX = true;
        return sc;
    }
    if KB_EXTENDED_PREFIX {
        KB_EXTENDED_PREFIX = false;
        return sc;
    }
    match sc {
        SCANCODE_LEFT_SHIFT_MAKE => KB_LSHIFT_HELD = true,
        SCANCODE_RIGHT_SHIFT_MAKE => KB_RSHIFT_HELD = true,
        SCANCODE_LEFT_SHIFT_BREAK => KB_LSHIFT_HELD = false,
        SCANCODE_RIGHT_SHIFT_BREAK => KB_RSHIFT_HELD = false,
        _ => {}
    }
    sc
}

#[inline]
pub(crate) unsafe fn hr_kb_clear() {
    KB_HEAD = 0;
    KB_TAIL = 0;
    CHAR_HEAD = 0;
    CHAR_TAIL = 0;
    KB_LSHIFT_HELD = false;
    KB_RSHIFT_HELD = false;
    KB_EXTENDED_PREFIX = false;
}

/// US QWERTY Set-1 make scancode -> ASCII decoder honoring Left and Right Shift modifiers.
#[inline]
pub(crate) unsafe fn hr_scancode_to_ascii(sc: i64) -> i64 {
    if sc < 0 || (sc as usize) >= US_QWERTY_UNSHIFTED.len() {
        return 0;
    }
    let idx = sc as usize;
    let shifted = KB_LSHIFT_HELD || KB_RSHIFT_HELD;
    let byte = if shifted {
        US_QWERTY_SHIFTED[idx]
    } else {
        US_QWERTY_UNSHIFTED[idx]
    };
    i64::from(byte)
}

#[inline]
pub(crate) unsafe fn hr_mouse_has_event() -> i64 {
    if MOUSE_HEAD == MOUSE_TAIL {
        pump_hid_events();
    }
    if MOUSE_HEAD != MOUSE_TAIL {
        let front = MOUSE_QUEUE[MOUSE_HEAD];
        MOUSE_CUR_X = front.x;
        MOUSE_CUR_Y = front.y;
        1
    } else {
        0
    }
}

#[inline]
pub(crate) unsafe fn hr_mouse_x() -> i64 {
    MOUSE_CUR_X
}

#[inline]
pub(crate) unsafe fn hr_mouse_y() -> i64 {
    MOUSE_CUR_Y
}

#[inline(always)]
unsafe fn raw_syscall2(nr: i64, arg1: usize, arg2: usize) -> i64 {
    let mut ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") arg1,
        in("rsi") arg2,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") arg1 as i64 => ret,
        in("x1") arg2,
        options(nostack),
    );
    ret
}

#[inline(always)]
unsafe fn raw_syscall4(nr: i64, arg1: usize, arg2: usize, arg3: usize, arg4: usize) -> i64 {
    let mut ret: i64;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "syscall",
        inlateout("rax") nr => ret,
        in("rdi") arg1,
        in("rsi") arg2,
        in("rdx") arg3,
        in("r10") arg4,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "svc #0",
        in("x8") nr,
        inlateout("x0") arg1 as i64 => ret,
        in("x1") arg2,
        in("x2") arg3,
        in("x3") arg4,
        options(nostack),
    );
    ret
}

// ─── Ring-3 Syscall Bridges for E1000 Network, ExFAT, and Unprivileged Kernel Hooks ──

#[no_mangle]
pub unsafe extern "C" fn e1000_send(buf: i64, len: i64) -> i64 {
    if buf <= 0 || len <= 0 {
        return -1;
    }
    raw_syscall2(HROS_SYS_NET_SEND, buf as usize, len as usize)
}

#[no_mangle]
pub unsafe extern "C" fn e1000_recv(buf: i64) -> i64 {
    if buf <= 0 {
        return 0;
    }
    raw_syscall2(HROS_SYS_NET_RECV, buf as usize, RING3_NET_FRAME_CAP)
}

#[no_mangle]
pub unsafe extern "C" fn vfs_mount_exfat() -> i64 {
    raw_syscall4(HROS_SYS_EXFAT_OP, EXFAT_OP_MOUNT, 0, 0, 0)
}

#[no_mangle]
pub unsafe extern "C" fn exfat_find_file(name_ptr: *const u8) -> i64 {
    if name_ptr.is_null() {
        return -1;
    }
    raw_syscall4(HROS_SYS_EXFAT_OP, EXFAT_OP_FIND, name_ptr as usize, 0, 0)
}

#[no_mangle]
pub unsafe extern "C" fn exfat_get_found_size() -> i64 {
    raw_syscall4(HROS_SYS_EXFAT_OP, EXFAT_OP_FOUND_SIZE, 0, 0, 0)
}

#[no_mangle]
pub unsafe extern "C" fn exfat_read_file(
    name_ptr: *const u8,
    buf_addr: usize,
    max_len: usize,
) -> usize {
    if name_ptr.is_null() || buf_addr == 0 || max_len == 0 {
        return 0;
    }
    let rc = raw_syscall4(
        HROS_SYS_EXFAT_OP,
        EXFAT_OP_READ,
        name_ptr as usize,
        buf_addr,
        max_len,
    );
    if rc > 0 {
        rc as usize
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn exfat_write_file(name_ptr: *const u8, buf_addr: usize, len: usize) -> i64 {
    if name_ptr.is_null() {
        return -1;
    }
    raw_syscall4(
        HROS_SYS_EXFAT_OP,
        EXFAT_OP_WRITE,
        name_ptr as usize,
        buf_addr,
        len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn exfat_bcache_sync() -> i64 {
    raw_syscall4(HROS_SYS_EXFAT_OP, EXFAT_OP_SYNC, 0, 0, 0)
}

#[repr(C)]
struct Ring3BlkIoReqShim {
    lba: u64,
    sector_count: u32,
    flags: u32,
    buf_ptr: u64,
}

#[no_mangle]
pub unsafe extern "C" fn hr_blk_info(out_info: *mut u8) -> i64 {
    if out_info.is_null() {
        return ERRNO_EFAULT;
    }
    raw_syscall2(HROS_SYS_BLK_OP, BLK_OP_INFO, out_info as usize)
}

#[no_mangle]
pub unsafe extern "C" fn hr_blk_read_sectors(lba: u64, sector_count: u32, dst: *mut u8) -> i64 {
    if dst.is_null() {
        return ERRNO_EFAULT;
    }
    if sector_count == 0 {
        return ERRNO_EINVAL;
    }
    let req = Ring3BlkIoReqShim {
        lba,
        sector_count,
        flags: 0,
        buf_ptr: dst as u64,
    };
    raw_syscall2(
        HROS_SYS_BLK_OP,
        BLK_OP_READ_SECTORS,
        (&raw const req) as usize,
    )
}

#[no_mangle]
pub unsafe extern "C" fn hr_blk_write_sectors(lba: u64, sector_count: u32, src: *const u8) -> i64 {
    if src.is_null() {
        return ERRNO_EFAULT;
    }
    if sector_count == 0 {
        return ERRNO_EINVAL;
    }
    let req = Ring3BlkIoReqShim {
        lba,
        sector_count,
        flags: 0,
        buf_ptr: src as u64,
    };
    raw_syscall2(
        HROS_SYS_BLK_OP,
        BLK_OP_WRITE_SECTORS,
        (&raw const req) as usize,
    )
}

#[no_mangle]
pub unsafe extern "C" fn hr_blk_flush() -> i64 {
    raw_syscall2(HROS_SYS_BLK_OP, BLK_OP_FLUSH, 0)
}

#[no_mangle]
pub unsafe extern "C" fn hr_drv_list(out_entries: *mut u8, max_entries: usize) -> i64 {
    if out_entries.is_null() {
        return ERRNO_EFAULT;
    }
    raw_syscall2(HROS_SYS_DRV_INFO, out_entries as usize, max_entries)
}

#[no_mangle]
pub unsafe extern "C" fn hr_dev_map(dev_kind: i64, out_info: *mut u8) -> i64 {
    if out_info.is_null() {
        return ERRNO_EFAULT;
    }
    raw_syscall2(HROS_SYS_DEV_MAP, dev_kind as usize, out_info as usize)
}

#[no_mangle]
pub unsafe extern "C" fn hr_dma_alloc(byte_len: usize, out_info: *mut u8) -> i64 {
    if out_info.is_null() {
        return ERRNO_EFAULT;
    }
    if byte_len == 0 {
        return ERRNO_EINVAL;
    }
    raw_syscall2(HROS_SYS_DMA_ALLOC, byte_len, out_info as usize)
}

#[no_mangle]
pub unsafe extern "C" fn tcp_send_response(
    _pkt: i64,
    _src: i64,
    _dst: i64,
    _sport: i64,
    _dport: i64,
    _seq: i64,
    _ack: i64,
    _flags: i64,
    _data: i64,
    _dlen: i64,
) -> i64 {
    ERRNO_ENOSYS
}

#[no_mangle]
pub unsafe extern "C" fn vs6_toggle_breakpoint(_line_num: i64) -> i64 {
    ERRNO_ENOSYS
}

#[no_mangle]
pub unsafe extern "C" fn vs6_dispatch_form_event(_handler_start_line: i64, _delta: i64) -> i64 {
    ERRNO_ENOSYS
}

#[no_mangle]
pub unsafe extern "C" fn vs6_debug_step() -> i64 {
    ERRNO_ENOSYS
}

#[no_mangle]
pub unsafe extern "C" fn vs6_debug_continue() -> i64 {
    ERRNO_ENOSYS
}

#[no_mangle]
pub unsafe extern "C" fn usb_msd_handle_ipc(_msg_type: i64, _p0: i64, _p1: i64) -> i64 {
    ERRNO_ENOSYS
}

#[no_mangle]
pub unsafe extern "C" fn virtio_snd_pcm_write_tone(
    _stream_id: i64,
    _freq_hz: i64,
    _dur_ms: i64,
    _vol: i64,
) -> i64 {
    ERRNO_ENOSYS
}

#[no_mangle]
pub unsafe extern "C" fn microkernel_service_tick() -> i64 {
    0
}

#[inline]
pub(crate) unsafe fn hr_mouse_consume() -> i64 {
    if MOUSE_HEAD == MOUSE_TAIL {
        return 0;
    }
    let ev = MOUSE_QUEUE[MOUSE_HEAD];
    MOUSE_HEAD = (MOUSE_HEAD + 1) & (MOUSE_RING_CAP - 1);
    MOUSE_CUR_X = ev.x;
    MOUSE_CUR_Y = ev.y;
    ev.buttons
}

#[inline]
pub(crate) unsafe fn hr_pop_direct_char() -> Option<u8> {
    if CHAR_HEAD == CHAR_TAIL {
        pump_hid_events();
    }
    if CHAR_HEAD == CHAR_TAIL {
        return None;
    }
    let ch = CHAR_QUEUE[CHAR_HEAD];
    CHAR_HEAD = (CHAR_HEAD + 1) & (CHAR_RING_CAP - 1);
    Some(ch)
}

#[inline]
pub(crate) unsafe fn hr_pop_wheel_delta() -> Option<(i32, i32)> {
    if !PENDING_WHEEL_VALID {
        pump_hid_events();
    }
    if !PENDING_WHEEL_VALID {
        return None;
    }
    let out = (PENDING_WHEEL_DX, PENDING_WHEEL_DY);
    PENDING_WHEEL_DX = 0;
    PENDING_WHEEL_DY = 0;
    PENDING_WHEEL_VALID = false;
    Some(out)
}

#[inline]
pub(crate) unsafe fn hr_pop_pinch_zoom() -> Option<(i32, i32, i32)> {
    if !PENDING_PINCH_VALID {
        pump_hid_events();
    }
    if !PENDING_PINCH_VALID {
        return None;
    }
    let out = (
        PENDING_PINCH_SCALE_MILLI,
        PENDING_PINCH_CX,
        PENDING_PINCH_CY,
    );
    PENDING_PINCH_SCALE_MILLI = PINCH_ZOOM_SCALE_NEUTRAL_MILLI;
    PENDING_PINCH_VALID = false;
    Some(out)
}

#[inline]
pub(crate) unsafe fn hr_pop_viewport_resize() -> Option<(i32, i32)> {
    if !PENDING_RESIZE_VALID {
        pump_hid_events();
    }
    if !PENDING_RESIZE_VALID {
        return None;
    }
    let out = (PENDING_RESIZE_W, PENDING_RESIZE_H);
    PENDING_RESIZE_VALID = false;
    USER_FB_W.store(i64::from(out.0), Ordering::Relaxed);
    USER_FB_H.store(i64::from(out.1), Ordering::Relaxed);
    USER_FB_PITCH.store(i64::from(out.0) * 4, Ordering::Relaxed);
    Some(out)
}

#[repr(C)]
struct Ring3GpuCtxReq {
    capset_id: u32,
    flags: u32,
    name_len: u32,
    out_ctx_id: u32,
    debug_name: [u8; 64],
}

#[repr(C)]
#[derive(Default)]
struct Ring3GpuImportVmoReq {
    kind: u32,
    ctx_id: u32,
    target: u32,
    format: u32,
    bind: u32,
    width: u32,
    height: u32,
    depth: u32,
    array_size: u32,
    last_level: u32,
    nr_samples: u32,
    flags: u32,
    user_ptr: u64,
    byte_len: u64,
    blob_mem: u32,
    blob_flags: u32,
    blob_id: u64,
    out_res_id: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Default)]
struct Ring3GpuSubmitReq {
    op: u32,
    ctx_id: u32,
    resource_id: u32,
    scanout_id: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    cmd_ptr: u64,
    cmd_len: u32,
    flags: u32,
    out_fence_id: u64,
}

#[repr(C)]
#[derive(Default)]
struct Ring3GpuTransferReq {
    direction: u32,
    ctx_id: u32,
    resource_id: u32,
    level: u32,
    stride: u32,
    layer_stride: u32,
    x: u32,
    y: u32,
    z: u32,
    width: u32,
    height: u32,
    depth: u32,
    offset: u64,
    out_fence_id: u64,
}

#[repr(C)]
struct Ring3GpuDestroyReq {
    kind: u32,
    id: u32,
}

/// Ring-3 FFI bridge for `Virgl3dSurfaceBridge` (`HROS_SYS_GPU_CREATE_CTX`).
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_ctx_create(capset: u32, name: *const u8, len: usize) -> i64 {
    let mut req = Ring3GpuCtxReq {
        capset_id: capset,
        flags: 0,
        name_len: 0,
        out_ctx_id: 0,
        debug_name: [0; 64],
    };
    if !name.is_null() && len > 0 {
        let copy_len = len.min(req.debug_name.len());
        core::ptr::copy_nonoverlapping(name, req.debug_name.as_mut_ptr(), copy_len);
        req.name_len = copy_len as u32;
    }
    let rc = raw_syscall1(HROS_SYS_GPU_CREATE_CTX, (&raw mut req) as usize);
    if rc < 0 {
        rc
    } else {
        i64::from(req.out_ctx_id)
    }
}

/// Ring-3 FFI bridge importing a user surface buffer into a VirtIO-GPU 3D resource.
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_import_3d(
    ctx: u32,
    tgt: u32,
    fmt: u32,
    bind: u32,
    w: u32,
    h: u32,
    p: *mut u8,
    n: usize,
) -> i64 {
    let mut req = Ring3GpuImportVmoReq {
        kind: 2,
        ctx_id: ctx,
        target: tgt,
        format: fmt,
        bind,
        width: w,
        height: h,
        depth: 1,
        array_size: 1,
        user_ptr: p as u64,
        byte_len: n as u64,
        ..Ring3GpuImportVmoReq::default()
    };
    let rc = raw_syscall1(HROS_SYS_GPU_IMPORT_VMO, (&raw mut req) as usize);
    if rc < 0 {
        rc
    } else {
        i64::from(req.out_res_id)
    }
}

/// Ring-3 FFI bridge submitting an encoded Virgl3D command buffer (`HROS_SYS_GPU_SUBMIT`).
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_submit_3d(ctx: u32, cmd: *const u8, len: usize) -> i64 {
    if cmd.is_null() || len == 0 || len > 65_536 {
        return ERRNO_EINVAL;
    }
    let mut req = Ring3GpuSubmitReq {
        op: 2,
        ctx_id: ctx,
        cmd_ptr: cmd as u64,
        cmd_len: len as u32,
        ..Ring3GpuSubmitReq::default()
    };
    let rc = raw_syscall1(HROS_SYS_GPU_SUBMIT, (&raw mut req) as usize);
    if rc < 0 {
        rc
    } else {
        req.out_fence_id as i64
    }
}

/// Ring-3 FFI bridge issuing a 3D guest<->host resource transfer (`HROS_SYS_GPU_TRANSFER`).
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_transfer_3d(
    ctx: u32,
    res: u32,
    to_h: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    stride: u32,
) -> i64 {
    let mut req = Ring3GpuTransferReq {
        direction: if to_h != 0 { 1 } else { 2 },
        ctx_id: ctx,
        resource_id: res,
        stride,
        x,
        y,
        width: w,
        height: h,
        depth: 1,
        ..Ring3GpuTransferReq::default()
    };
    let rc = raw_syscall1(HROS_SYS_GPU_TRANSFER, (&raw mut req) as usize);
    if rc < 0 {
        rc
    } else {
        req.out_fence_id as i64
    }
}

/// Ring-3 FFI bridge waiting on a VirtIO-GPU completion fence (`HROS_SYS_GPU_WAIT_FENCE`).
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_wait_fence(fence_id: u64) -> i64 {
    raw_syscall1(HROS_SYS_GPU_WAIT_FENCE, fence_id as usize)
}

/// Ring-3 FFI bridge releasing an owned VirtIO-GPU resource (`HROS_SYS_GPU_DESTROY`).
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_destroy_resource(res_id: u32) -> i64 {
    let req = Ring3GpuDestroyReq {
        kind: 2,
        id: res_id,
    };
    raw_syscall1(HROS_SYS_GPU_DESTROY, (&raw const req) as usize)
}

/// Ring-3 FFI bridge releasing an owned VirtIO-GPU context (`HROS_SYS_GPU_DESTROY`).
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_destroy_ctx(ctx_id: u32) -> i64 {
    let req = Ring3GpuDestroyReq {
        kind: 1,
        id: ctx_id,
    };
    raw_syscall1(HROS_SYS_GPU_DESTROY, (&raw const req) as usize)
}
