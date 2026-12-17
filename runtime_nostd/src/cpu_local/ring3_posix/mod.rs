//! SMAP-safe Ring-3 POSIX-compat & HR-OS GUI/HID syscall dispatcher (`ABI_POSIX_COMPAT`).
//!
//! Invoked exclusively when `CpuLocal.ring3_depth > 0` and `CpuLocal.abi_mode == ABI_POSIX_COMPAT`
//! (e.g. standalone Ring-3 `boot/servo_user.elf`), guaranteeing:
//! - Hardware `W^X` enforcement on all `SYS_MMAP`/`SYS_MPROTECT` calls (`!(W && X)`).
//! - SMAP/PAN-validated copies (`hr_copy_from_user` / `hr_copy_to_user`) on all user pointers.
//! - Zero exposure of raw physical VRAM/MMIO addresses to Ring 3.

use core::{
    mem::size_of,
    sync::atomic::{AtomicU32, Ordering},
};

use libhr_common::{
    gpu::Ring3FbDirtyPresentReq,
    kernel_layout::MAX_PROCS,
    syscall::{
        Ring3AvfHttpReq, Ring3FbInfo, Ring3FbPresentReq, Ring3HidEvent, ARCH_GET_FS, ARCH_SET_FS,
        EBADF, EFAULT, EINVAL, ENOMEM, ENOSYS, EPERM, HID_EVENT_KEY, HID_EVENT_MOUSE,
        HID_EVENT_NONE, HID_EVENT_WHEEL, HROS_SYS_AVF_HTTP_FETCH, HROS_SYS_BLK_OP,
        HROS_SYS_DEV_MAP, HROS_SYS_DMA_ALLOC, HROS_SYS_DRV_INFO, HROS_SYS_EXFAT_OP,
        HROS_SYS_FB_INFO, HROS_SYS_FB_PRESENT, HROS_SYS_FB_PRESENT_RECT, HROS_SYS_GPU_CAPSET,
        HROS_SYS_GPU_CREATE_CTX, HROS_SYS_GPU_DESTROY, HROS_SYS_GPU_IMPORT_VMO, HROS_SYS_GPU_INFO,
        HROS_SYS_GPU_MAP_BLOB, HROS_SYS_GPU_SUBMIT, HROS_SYS_GPU_TRANSFER, HROS_SYS_GPU_UNMAP_BLOB,
        HROS_SYS_GPU_WAIT_FENCE, HROS_SYS_HID_POLL, HROS_SYS_NET_RECV, HROS_SYS_NET_SEND,
        HROS_SYS_TICKS, MAX_RING3_AVF_URL_BYTES, MAX_RING3_NET_FRAME_BYTES, RING3_IO_CAP_ALL_VALID,
        RING3_IO_CAP_BLK, RING3_IO_CAP_DEV_DMA, RING3_IO_CAP_DISPLAY, RING3_IO_CAP_FS,
        RING3_IO_CAP_HID, RING3_IO_CAP_NET, SYS_ARCH_PRCTL,
    },
};

/// Per-PID hardware-I/O capability bitmask (`RING3_IO_CAP_*`) restricting Ring-3 / EL0t access to
/// display scanout, HID input, raw network frames, and ExFAT storage.
static RING3_IO_CAPS: [AtomicU32; MAX_PROCS] = [const { AtomicU32::new(0) }; MAX_PROCS];

/// Grants `caps_mask` (subset of `RING3_IO_CAP_ALL_VALID`) to `pid` (`1 <= pid < MAX_PROCS`).
/// Rejects unknown upper capability bits with `-EINVAL` and never escalates narrower bundles.
/// Note: `RING3_IO_CAP_DESKTOP_ALL` (`0x1F`) intentionally excludes `RING3_IO_CAP_DEV_DMA` (`0x20`).
#[no_mangle]
pub extern "C" fn hr_grant_ring3_io_caps(pid: i64, caps_mask: i64) -> i64 {
    if pid <= 0
        || (pid as usize) >= MAX_PROCS
        || caps_mask < 0
        || ((caps_mask as u64) & !u64::from(RING3_IO_CAP_ALL_VALID)) != 0
    {
        return -EINVAL;
    }
    let clean = caps_mask as u32;
    RING3_IO_CAPS[pid as usize].fetch_or(clean, Ordering::AcqRel);
    0
}

/// Revokes all Ring-3 hardware-I/O capabilities for `pid` (invoked automatically on process exit).
#[no_mangle]
pub extern "C" fn hr_revoke_ring3_io_caps(pid: i64) {
    if pid > 0 && (pid as usize) < MAX_PROCS {
        RING3_IO_CAPS[pid as usize].store(0, Ordering::Release);
    }
}

#[inline]
fn require_ring3_io_cap(cap_bit: u32) -> Result<(), i64> {
    let pid = super::hr_get_current_pid();
    if pid <= 0 || (pid as usize) >= MAX_PROCS {
        return Err(-EPERM);
    }
    if (RING3_IO_CAPS[pid as usize].load(Ordering::Acquire) & cap_bit) == cap_bit {
        Ok(())
    } else {
        Err(-EPERM)
    }
}

#[inline]
fn require_any_ring3_io_cap() -> Result<(), i64> {
    let pid = super::hr_get_current_pid();
    if pid <= 0 || (pid as usize) >= MAX_PROCS {
        return Err(-EPERM);
    }
    if (RING3_IO_CAPS[pid as usize].load(Ordering::Acquire) & RING3_IO_CAP_ALL_VALID) != 0 {
        Ok(())
    } else {
        Err(-EPERM)
    }
}

#[cfg(target_os = "none")]
core::arch::global_asm!(".weak e1000_send",);

#[cfg(target_os = "none")]
extern "C" {
    #[linkage = "weak"]
    static e1000_send: *const u8;
}

#[cfg(target_os = "none")]
#[inline]
unsafe fn call_e1000_send(buf: i64, len: i64) -> i64 {
    let addr = core::ptr::read_volatile(&raw const e1000_send) as usize;
    if addr == 0 {
        return -ENOSYS;
    }
    let f: unsafe extern "C" fn(i64, i64) -> i64 = core::mem::transmute(addr);
    f(buf, len)
}

#[cfg(not(target_os = "none"))]
#[inline]
unsafe fn call_e1000_send(_buf: i64, _len: i64) -> i64 {
    -ENOSYS
}

#[inline]
unsafe fn call_e1000_recv(buf: i64) -> i64 {
    crate::net::e1000_recv(buf)
}

use super::{
    current_active_user_pml4, current_cpu_local_ptr, fill_csprng_bytes, hr_get_user_fs_base,
    hr_set_user_fs_base,
};

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_WRITE: i64 = 64;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_WRITE: i64 = 1;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_MMAP: i64 = 222;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_MMAP: i64 = 9;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_MPROTECT: i64 = 226;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_MPROTECT: i64 = 10;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_MUNMAP: i64 = 215;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_MUNMAP: i64 = 11;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_SCHED_YIELD: i64 = 124;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_SCHED_YIELD: i64 = 24;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_MADVISE: i64 = 233;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_MADVISE: i64 = 28;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_EXIT: i64 = 93;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_EXIT: i64 = 60;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_EXIT_GROUP: i64 = 94;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_EXIT_GROUP: i64 = 231;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_CLOCK_GETTIME: i64 = 113;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_CLOCK_GETTIME: i64 = 228;
#[cfg(target_arch = "aarch64")]
const POSIX_SYS_GETTIMEOFDAY: i64 = 169;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_GETTIMEOFDAY: i64 = 96;
#[cfg(target_arch = "aarch64")]
const POSIX_SYS_SYSINFO: i64 = 179;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_SYSINFO: i64 = 99;

#[cfg(target_arch = "aarch64")]
const POSIX_SYS_GETRANDOM: i64 = 278;
#[cfg(not(target_arch = "aarch64"))]
const POSIX_SYS_GETRANDOM: i64 = 318;

const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const PROT_EXEC: i32 = 0x4;
const PROT_ALL_VALID: i32 = PROT_READ | PROT_WRITE | PROT_EXEC;
const MADV_DONTNEED: i32 = 4;
const MAX_PRESENT_ROW_BYTES: usize = 8192;
const PRESENT_BATCH_BYTES: usize = 16384;

#[inline]
const fn is_valid_wx_prot(prot: i32) -> bool {
    (prot & !PROT_ALL_VALID) == 0 && (prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC)
}

unsafe fn handle_ring3_write(fd: usize, buf_uaddr: usize, count: usize) -> i64 {
    if fd != 1 && fd != 2 {
        return -EBADF;
    }
    if count == 0 {
        return 0;
    }
    let to_write = count.min(isize::MAX as usize);
    let mut chunk = [0u8; 256];
    let mut done = 0usize;
    while done < to_write {
        let take = (to_write - done).min(chunk.len());
        let Some(src_uaddr) = buf_uaddr.checked_add(done) else {
            return if done > 0 { done as i64 } else { -EFAULT };
        };
        let rc = crate::paging::hr_copy_from_user(
            chunk.as_mut_ptr() as i64,
            src_uaddr as i64,
            take as i64,
        );
        if rc < 0 {
            return if done > 0 { done as i64 } else { -EFAULT };
        }
        for &b in &chunk[..take] {
            crate::hw_io::serial_putchar(b);
        }
        done += take;
    }
    done as i64
}

unsafe fn handle_ring3_fb_info(out_uaddr: usize) -> i64 {
    let (w, h, pitch) = crate::framebuffer::active_dimensions();
    let info = Ring3FbInfo {
        width: i64::from(w),
        height: i64::from(h),
        pitch: i64::from(pitch),
        bpp: 32,
    };
    let rc = crate::paging::hr_copy_to_user(
        out_uaddr as i64,
        (&raw const info).cast::<u8>() as i64,
        size_of::<Ring3FbInfo>() as i64,
    );
    if rc < 0 {
        -EFAULT
    } else {
        0
    }
}

struct PresentCopyRect {
    x: usize,
    y: usize,
    width: usize,
    height: usize,
}

/// Zero-allocation, page-batched Ring-3 -> VRAM rectangle copy (`0` `BUMP_LOCK` heap hits).
/// When `x == 0` and user/VRAM pitches match `row_bytes`, batches 16 KiB contiguous chunks per
/// `hr_copy_from_user` call, cutting `PT_LOCK` + `STAC`/`CLAC` (`PAN`) round-trips by 5x.
unsafe fn copy_user_rect_to_vram(
    src_ptr: u64,
    src_pitch: usize,
    dst_base: *mut u8,
    fb_pitch: usize,
    rect: PresentCopyRect,
) -> Result<usize, i64> {
    let PresentCopyRect {
        x,
        y,
        width: copy_w,
        height: copy_h,
    } = rect;
    let x_bytes = x.saturating_mul(4);
    let row_bytes = copy_w
        .saturating_mul(4)
        .min(src_pitch.saturating_sub(x_bytes))
        .min(fb_pitch.saturating_sub(x_bytes))
        .min(MAX_PRESENT_ROW_BYTES);
    if row_bytes == 0 || copy_h == 0 {
        return Ok(0);
    }

    if crate::virtio_vsock::is_avf_platform() {
        let width_px = row_bytes / 4;
        if let Some((dirty_y, dirty_h)) = crate::fb_damage::copy_user_rect_diff_vram(
            src_ptr,
            src_pitch,
            dst_base,
            fb_pitch,
            crate::fb_damage::DiffCopyRect {
                x,
                y,
                width_px,
                height: copy_h,
            },
        )? {
            crate::virtio_vsock::flush_dirty_rect_if_active(
                x as u32,
                dirty_y as u32,
                width_px as u32,
                dirty_h as u32,
            );
        }
        return Ok(copy_h.saturating_mul(row_bytes));
    }

    if x == 0 && src_pitch == row_bytes && fb_pitch == row_bytes {
        let total = copy_h.saturating_mul(row_bytes);
        let Some(band_src) = src_ptr.checked_add((y as u64).saturating_mul(src_pitch as u64))
        else {
            return Err(-EFAULT);
        };
        let band_dst = dst_base.add(y.saturating_mul(fb_pitch));
        let mut stage = [0u8; PRESENT_BATCH_BYTES];
        let mut off = 0usize;
        while off < total {
            let chunk = (total - off).min(PRESENT_BATCH_BYTES);
            let Some(uaddr) = band_src.checked_add(off as u64) else {
                return Err(-EFAULT);
            };
            if crate::paging::hr_copy_from_user(
                stage.as_mut_ptr() as i64,
                uaddr as i64,
                chunk as i64,
            ) < 0
            {
                return Err(-EFAULT);
            }
            crate::fb_blend::copy_row_avx2_stream(
                band_dst.add(off).cast::<u32>(),
                stage.as_ptr().cast::<u32>(),
                chunk / 4,
            );
            off += chunk;
        }
        crate::virtio_gpu::flush_dirty_rect_if_active(
            0,
            y as u32,
            (row_bytes / 4) as u32,
            copy_h as u32,
        );
        return Ok(total);
    }

    let mut row_stage = [0u8; MAX_PRESENT_ROW_BYTES];
    for row in 0..copy_h {
        let abs_y = y.saturating_add(row);
        let Some(src_row) = src_ptr
            .checked_add((abs_y as u64).saturating_mul(src_pitch as u64))
            .and_then(|p| p.checked_add(x_bytes as u64))
        else {
            return Err(-EFAULT);
        };
        if crate::paging::hr_copy_from_user(
            row_stage.as_mut_ptr() as i64,
            src_row as i64,
            row_bytes as i64,
        ) < 0
        {
            return Err(-EFAULT);
        }
        let dst_row = dst_base.add(abs_y.saturating_mul(fb_pitch).saturating_add(x_bytes));
        crate::fb_blend::copy_row_avx2_stream(
            dst_row.cast::<u32>(),
            row_stage.as_ptr().cast::<u32>(),
            row_bytes / 4,
        );
    }
    crate::virtio_gpu::flush_dirty_rect_if_active(
        x as u32,
        y as u32,
        (row_bytes / 4) as u32,
        copy_h as u32,
    );
    Ok(copy_h.saturating_mul(row_bytes))
}

unsafe fn handle_ring3_fb_present(req_uaddr: usize) -> i64 {
    let mut req = Ring3FbPresentReq::default();
    if crate::paging::hr_copy_from_user(
        (&raw mut req).cast::<u8>() as i64,
        req_uaddr as i64,
        size_of::<Ring3FbPresentReq>() as i64,
    ) < 0
    {
        return -EFAULT;
    }
    let fb_addr = crate::framebuffer::hr_fb_addr() as u64;
    let fb_w = crate::framebuffer::hr_fb_width();
    let fb_h = crate::framebuffer::hr_fb_height();
    let fb_pitch = crate::framebuffer::hr_fb_pitch();
    if req.width <= 0
        || req.height <= 0
        || req.src_pitch < req.width.saturating_mul(4)
        || req.src_ptr == 0
    {
        return -EINVAL;
    }
    if fb_addr == 0 || fb_w <= 0 || fb_h <= 0 || fb_pitch <= 0 {
        return 0;
    }
    match copy_user_rect_to_vram(
        req.src_ptr,
        req.src_pitch as usize,
        fb_addr as *mut u8,
        fb_pitch as usize,
        PresentCopyRect {
            x: 0,
            y: 0,
            width: req.width.min(fb_w) as usize,
            height: req.height.min(fb_h) as usize,
        },
    ) {
        Ok(bytes) => bytes as i64,
        Err(e) => e,
    }
}

unsafe fn handle_ring3_fb_present_rect(req_uaddr: usize) -> i64 {
    let mut req = Ring3FbDirtyPresentReq::default();
    if crate::paging::hr_copy_from_user(
        (&raw mut req).cast::<u8>() as i64,
        req_uaddr as i64,
        size_of::<Ring3FbDirtyPresentReq>() as i64,
    ) < 0
    {
        return -EFAULT;
    }
    if req.src_ptr == 0
        || req.src_pitch <= 0
        || req.x < 0
        || req.y < 0
        || req.width <= 0
        || req.height <= 0
    {
        return -EINVAL;
    }
    let fb_addr = crate::framebuffer::hr_fb_addr() as u64;
    let fb_w = crate::framebuffer::hr_fb_width();
    let fb_h = crate::framebuffer::hr_fb_height();
    let fb_pitch = crate::framebuffer::hr_fb_pitch();
    if fb_addr == 0 || fb_w <= 0 || fb_h <= 0 || fb_pitch <= 0 || req.x >= fb_w || req.y >= fb_h {
        return 0;
    }
    match copy_user_rect_to_vram(
        req.src_ptr,
        req.src_pitch as usize,
        fb_addr as *mut u8,
        fb_pitch as usize,
        PresentCopyRect {
            x: req.x as usize,
            y: req.y as usize,
            width: req.width.min(fb_w - req.x) as usize,
            height: req.height.min(fb_h - req.y) as usize,
        },
    ) {
        Ok(bytes) => bytes as i64,
        Err(e) => e,
    }
}

#[inline]
const fn make_hid_event(kind: u32, code_or_buttons: i64, x: i64, y: i64) -> Ring3HidEvent {
    Ring3HidEvent {
        kind,
        reserved: 0,
        code_or_buttons,
        x,
        y,
    }
}

#[inline]
unsafe fn poll_arch_hid_event() -> Ring3HidEvent {
    #[cfg(target_arch = "x86_64")]
    {
        const PS2_WHEEL_PIXELS_PER_NOTCH: i32 = 48;
        if crate::scancodes::hr_kb_has_key() != 0 {
            return make_hid_event(HID_EVENT_KEY, crate::scancodes::hr_kb_get_key(), 0, 0);
        }
        let wheel_dz = crate::mouse::hr_mouse_consume_wheel();
        if wheel_dz != 0 {
            let dy = wheel_dz.saturating_mul(PS2_WHEEL_PIXELS_PER_NOTCH);
            return make_hid_event(HID_EVENT_WHEEL, 0, 0, i64::from(dy));
        }
        if crate::mouse::hr_mouse_has_event() != 0 {
            let (x, y) = (crate::mouse::hr_mouse_x(), crate::mouse::hr_mouse_y());
            return make_hid_event(HID_EVENT_MOUSE, crate::mouse::hr_mouse_consume(), x, y);
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        use libhr_common::syscall::{HID_EVENT_CHAR, HID_EVENT_PINCH_ZOOM, HID_EVENT_RESIZE};
        #[cfg(target_os = "none")]
        crate::virtio_vsock::poll_and_tick_desktop();
        if let Some((rw, rh)) = crate::virtio_vsock::hid::pop_viewport_resize() {
            return make_hid_event(HID_EVENT_RESIZE, 0, rw, rh);
        }
        if let Some((scale_milli, cx, cy)) = crate::virtio_vsock::hid::pop_pinch_zoom() {
            return make_hid_event(HID_EVENT_PINCH_ZOOM, i64::from(scale_milli), cx, cy);
        }
        if let Some((wdx, wdy)) = crate::virtio_vsock::hid::pop_wheel_delta() {
            return make_hid_event(HID_EVENT_WHEEL, 0, wdx, wdy);
        }
        if crate::hw_io::hr_kb_has_key() != 0 {
            return make_hid_event(HID_EVENT_KEY, crate::hw_io::hr_kb_get_key(), 0, 0);
        }
        if let Some(ch) = crate::virtio_vsock::hid::pop_direct_char() {
            return make_hid_event(HID_EVENT_CHAR, ch, 0, 0);
        }
        if crate::hw_io::hr_mouse_has_event() != 0 {
            let (x, y) = (crate::hw_io::hr_mouse_x(), crate::hw_io::hr_mouse_y());
            return make_hid_event(HID_EVENT_MOUSE, crate::hw_io::hr_mouse_consume(), x, y);
        }
    }
    make_hid_event(HID_EVENT_NONE, 0, 0, 0)
}

#[inline]
unsafe fn read_arch_ticks() -> i64 {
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

#[inline]
pub(crate) unsafe fn read_monotonic_clock_ns() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        crate::platform::hr_platform_clock_monotonic()
    }
    #[cfg(target_arch = "x86_64")]
    {
        const NS_PER_SEC: u64 = 1_000_000_000;
        let ticks = crate::interrupts::hr_get_ticks().max(0) as u64;
        let hz = crate::interrupts::idt_pic_pit::active_pit_hz();
        ((u128::from(ticks) * u128::from(NS_PER_SEC)) / u128::from(hz)) as u64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

unsafe fn handle_ring3_hid_poll(out_uaddr: usize) -> i64 {
    let ev = poll_arch_hid_event();
    let rc = crate::paging::hr_copy_to_user(
        out_uaddr as i64,
        (&raw const ev).cast::<u8>() as i64,
        size_of::<Ring3HidEvent>() as i64,
    );
    if rc < 0 {
        -EFAULT
    } else {
        ev.kind as i64
    }
}

unsafe fn handle_ring3_getrandom(out_uaddr: usize, len: usize) -> i64 {
    if len == 0 {
        return 0;
    }
    let count = len.min(isize::MAX as usize);
    let mut chunk = [0u8; 256];
    let mut done = 0usize;
    while done < count {
        let take = (count - done).min(chunk.len());
        let Some(dst_uaddr) = out_uaddr.checked_add(done) else {
            return if done > 0 { done as i64 } else { -EFAULT };
        };
        fill_csprng_bytes(&mut chunk[..take]);
        if crate::paging::hr_copy_to_user(dst_uaddr as i64, chunk.as_ptr() as i64, take as i64) < 0
        {
            return if done > 0 { done as i64 } else { -EFAULT };
        }
        done += take;
    }
    done as i64
}

unsafe fn handle_ring3_net_send(buf_uaddr: usize, len: usize) -> i64 {
    if len == 0 || len > MAX_RING3_NET_FRAME_BYTES {
        return -EINVAL;
    }
    if buf_uaddr == 0 {
        return -EFAULT;
    }
    let mut frame = [0u8; MAX_RING3_NET_FRAME_BYTES];
    if crate::paging::hr_copy_from_user(frame.as_mut_ptr() as i64, buf_uaddr as i64, len as i64) < 0
    {
        return -EFAULT;
    }
    call_e1000_send(frame.as_ptr() as i64, len as i64)
}

unsafe fn handle_ring3_net_recv(buf_uaddr: usize, cap: usize) -> i64 {
    if cap == 0 || cap > MAX_RING3_NET_FRAME_BYTES {
        return -EINVAL;
    }
    if buf_uaddr == 0 {
        return -EFAULT;
    }
    let mut frame = [0u8; MAX_RING3_NET_FRAME_BYTES];
    let n = call_e1000_recv(frame.as_mut_ptr() as i64);
    if n <= 0 {
        return n;
    }
    let copy_len = (n as usize).min(cap).min(MAX_RING3_NET_FRAME_BYTES);
    if crate::paging::hr_copy_to_user(buf_uaddr as i64, frame.as_ptr() as i64, copy_len as i64) < 0
    {
        return -EFAULT;
    }
    copy_len as i64
}

const HTTP_HEADER_BODY_DELIM: &[u8] = b"\r\n\r\n";
const MIN_HTTP_URL_BYTES: u64 = 7;

unsafe fn handle_ring3_avf_http_fetch(req_uaddr: usize) -> i64 {
    if req_uaddr == 0 {
        return -EFAULT;
    }
    let mut req = Ring3AvfHttpReq::default();
    if crate::paging::hr_copy_from_user(
        (&raw mut req).cast::<u8>() as i64,
        req_uaddr as i64,
        size_of::<Ring3AvfHttpReq>() as i64,
    ) < 0
    {
        return -EFAULT;
    }
    if req.url_ptr == 0
        || req.url_len < MIN_HTTP_URL_BYTES
        || req.url_len > MAX_RING3_AVF_URL_BYTES as u64
        || req.out_ptr == 0
        || req.out_cap == 0
    {
        return -EINVAL;
    }
    if !crate::virtio_vsock::is_avf_platform() {
        return -ENOSYS;
    }
    let ulen = match usize::try_from(req.url_len) {
        Ok(v) => v,
        Err(_conv_err) => return -EINVAL,
    };
    const URL_COPY_CHUNK: usize = 256;
    let mut url_buf = alloc::vec::Vec::new();
    let mut copied = 0usize;
    while copied < ulen {
        let step = (ulen - copied).min(URL_COPY_CHUNK);
        let Some(src_va) = req.url_ptr.checked_add(copied as u64) else {
            return -EFAULT;
        };
        let mut chunk = [0u8; URL_COPY_CHUNK];
        if crate::paging::hr_copy_from_user(chunk.as_mut_ptr() as i64, src_va as i64, step as i64)
            < 0
        {
            return -EFAULT;
        }
        if let Err(_oom) = url_buf.try_reserve(step) {
            return -ENOMEM;
        }
        url_buf.extend_from_slice(&chunk[..step]);
        copied += step;
    }
    let (status, raw_bytes) = match crate::virtio_vsock::avf_raw_http_fetch(&url_buf) {
        Ok(res) => res,
        Err(e) => return e,
    };
    let delim_len = HTTP_HEADER_BODY_DELIM.len();
    let slice: &[u8] = if req.preserve_headers != 0 {
        &raw_bytes
    } else if let Some(split) = raw_bytes
        .windows(delim_len)
        .position(|w| w == HTTP_HEADER_BODY_DELIM)
    {
        &raw_bytes[split + delim_len..]
    } else {
        &raw_bytes
    };
    let copy_len = slice.len().min(req.out_cap as usize);
    if copy_len > 0
        && crate::paging::hr_copy_to_user(
            req.out_ptr as i64,
            slice.as_ptr() as i64,
            copy_len as i64,
        ) < 0
    {
        return -EFAULT;
    }
    req.out_status_code = u32::from(status);
    if crate::paging::hr_copy_to_user(
        req_uaddr as i64,
        (&raw const req).cast::<u8>() as i64,
        size_of::<Ring3AvfHttpReq>() as i64,
    ) < 0
    {
        return -EFAULT;
    }
    copy_len as i64
}

/// Dispatches Ring-3 POSIX + HR-OS GUI/HID/Net/ExFAT syscalls with strict SMAP, W^X, & per-PID caps.
pub(crate) unsafe fn dispatch_ring3_posix_syscall(
    num: i64,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    _a5: usize,
    _a6: usize,
) -> Option<i64> {
    let pml4 = current_active_user_pml4() as i64;
    match num {
        POSIX_SYS_WRITE => Some(handle_ring3_write(a1, a2, a3)),
        POSIX_SYS_MMAP => {
            let prot = a3 as i32;
            if pml4 == 0 || a1 == 0 || a2 == 0 || !is_valid_wx_prot(prot) {
                return Some(-EINVAL);
            }
            let rc = crate::paging::hr_vma_commit_pages_ext(pml4, a1 as u64, a2, prot, true, true);
            Some(if rc == 0 { a1 as i64 } else { -ENOMEM })
        }
        POSIX_SYS_MPROTECT => {
            let prot = a3 as i32;
            if pml4 == 0 || a1 == 0 || a2 == 0 || !is_valid_wx_prot(prot) {
                return Some(-EINVAL);
            }
            let vaddr = a1 as u64;
            if (vaddr & 0xFFF) != 0 {
                return Some(-EINVAL);
            }
            let Some(aligned_len) = a2.checked_add(4095).map(|v| v & !4095) else {
                return Some(-EINVAL);
            };
            let Some(end_va) = vaddr.checked_add(aligned_len as u64) else {
                return Some(-EINVAL);
            };
            if vaddr >= crate::paging::VMA_PML4_BASE && end_va <= crate::paging::VMA_PML4_END {
                let rc = crate::paging::hr_vma_commit_pages_ext(
                    pml4,
                    vaddr,
                    aligned_len,
                    prot,
                    false,
                    true,
                );
                return Some(if rc == 0 { 0 } else { -ENOMEM });
            }
            if !crate::paging::alias_wx::is_ring3_user_va_range(vaddr, end_va)
                || !crate::paging::alias_wx::check_ring3_mprotect_range(
                    pml4,
                    vaddr,
                    aligned_len,
                    prot,
                )
            {
                return Some(-EFAULT);
            }
            let rc = crate::paging::hr_protect_pages(pml4, vaddr, aligned_len, prot);
            Some(if rc == 0 { 0 } else { -EINVAL })
        }
        POSIX_SYS_MUNMAP => {
            if pml4 == 0 || a1 == 0 || a2 == 0 {
                return Some(-EINVAL);
            }
            let rc = crate::paging::hr_vma_unmap_pages(pml4, a1 as u64, a2);
            Some(if rc == 0 { 0 } else { -EINVAL })
        }
        POSIX_SYS_MADVISE => {
            if pml4 == 0 || a1 == 0 || a2 == 0 {
                return Some(-EINVAL);
            }
            if (a3 as i32) == MADV_DONTNEED {
                let vaddr = a1 as u64;
                if (vaddr & 0xFFF) != 0 {
                    return Some(-EINVAL);
                }
                let Some(aligned_len) = a2.checked_add(4095).map(|v| v & !4095) else {
                    return Some(-EINVAL);
                };
                let Some(end_va) = vaddr.checked_add(aligned_len as u64) else {
                    return Some(-EINVAL);
                };
                if !crate::paging::alias_wx::is_ring3_user_va_range(vaddr, end_va)
                    || !crate::paging::hr_check_user_range(pml4, vaddr, aligned_len, true, true)
                {
                    return Some(-EFAULT);
                }
                let rc = crate::paging::hr_madvise_dontneed_pages(pml4, vaddr, aligned_len);
                Some(if rc == 0 { 0 } else { -EINVAL })
            } else {
                Some(0)
            }
        }
        POSIX_SYS_SCHED_YIELD => {
            #[cfg(all(target_os = "none", target_arch = "aarch64"))]
            {
                const YIELD_SLICES_PER_SEC: u64 = 500;
                const FALLBACK_CNTFRQ: u64 = 62_500_000;
                let (mut freq, start_cnt): (u64, u64);
                core::arch::asm!(
                    "mrs {0}, cntfrq_el0",
                    "mrs {1}, cntvct_el0",
                    out(reg) freq,
                    out(reg) start_cnt,
                    options(nomem, nostack, preserves_flags),
                );
                if freq == 0 {
                    freq = FALLBACK_CNTFRQ;
                }
                let budget = (freq / YIELD_SLICES_PER_SEC).max(1);
                loop {
                    crate::virtio_vsock::poll_and_tick_desktop();
                    if crate::hw_io::hr_kb_has_key() != 0
                        || crate::hw_io::hr_mouse_has_event() != 0
                        || crate::virtio_vsock::hid::has_pending_gesture_or_resize()
                    {
                        break;
                    }
                    let now_cnt: u64;
                    core::arch::asm!(
                        "mrs {0}, cntvct_el0",
                        out(reg) now_cnt,
                        options(nomem, nostack, preserves_flags),
                    );
                    if now_cnt.wrapping_sub(start_cnt) >= budget {
                        break;
                    }
                    core::hint::spin_loop();
                }
            }
            Some(0)
        }
        POSIX_SYS_EXIT | POSIX_SYS_EXIT_GROUP => {
            let local = current_cpu_local_ptr();
            let code = (a1 as i64) & 0xFFFF_FFFF;
            if core::ptr::read_volatile(&raw const (*local).blob_jmp_armed) != 0 {
                crate::paging::ring3_blob_exit_unwind(code, false);
            }
            Some(code)
        }
        SYS_ARCH_PRCTL => match a1 as i64 {
            ARCH_SET_FS => Some(hr_set_user_fs_base(a2 as i64)),
            ARCH_GET_FS => {
                let fs = hr_get_user_fs_base();
                let rc = crate::paging::hr_copy_to_user(
                    a2 as i64,
                    (&raw const fs).cast::<u8>() as i64,
                    size_of::<i64>() as i64,
                );
                Some(if rc < 0 { -EFAULT } else { 0 })
            }
            _ => Some(-EINVAL),
        },
        POSIX_SYS_CLOCK_GETTIME => Some(crate::virtio_vsock::hid::handle_ring3_clock_gettime(
            a1 as i64,
            a2,
            read_monotonic_clock_ns(),
        )),
        POSIX_SYS_GETTIMEOFDAY => Some(crate::virtio_vsock::hid::handle_ring3_gettimeofday(
            a1,
            a2,
            read_monotonic_clock_ns(),
        )),
        POSIX_SYS_SYSINFO => Some(crate::virtio_vsock::hid::handle_ring3_sysinfo(
            a1,
            read_monotonic_clock_ns(),
        )),
        POSIX_SYS_GETRANDOM => Some(handle_ring3_getrandom(a1, a2)),
        crate::signal_aarch64::POSIX_SYS_RT_SIGACTION => {
            Some(crate::signal_aarch64::register_el0_sigaction(
                a1 as i32, a2 as u64, a3 as u64, a4 as u64,
            ))
        }
        crate::signal_aarch64::POSIX_SYS_RT_SIGPROCMASK => {
            Some(crate::signal_aarch64::clear_el0_signal_loop_breaker())
        }
        HROS_SYS_FB_INFO => Some(handle_ring3_fb_info(a1)),
        HROS_SYS_FB_PRESENT => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => handle_ring3_fb_present(a1),
            Err(e) => e,
        }),
        HROS_SYS_FB_PRESENT_RECT => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => handle_ring3_fb_present_rect(a1),
            Err(e) => e,
        }),
        HROS_SYS_HID_POLL => Some(match require_ring3_io_cap(RING3_IO_CAP_HID) {
            Ok(()) => handle_ring3_hid_poll(a1),
            Err(e) => e,
        }),
        HROS_SYS_TICKS => Some(read_arch_ticks()),
        HROS_SYS_NET_SEND => Some(match require_ring3_io_cap(RING3_IO_CAP_NET) {
            Ok(()) => handle_ring3_net_send(a1, a2),
            Err(e) => e,
        }),
        HROS_SYS_NET_RECV => Some(match require_ring3_io_cap(RING3_IO_CAP_NET) {
            Ok(()) => handle_ring3_net_recv(a1, a2),
            Err(e) => e,
        }),
        HROS_SYS_AVF_HTTP_FETCH => Some(match require_ring3_io_cap(RING3_IO_CAP_NET) {
            Ok(()) => handle_ring3_avf_http_fetch(a1),
            Err(e) => e,
        }),
        HROS_SYS_EXFAT_OP => Some(match require_ring3_io_cap(RING3_IO_CAP_FS) {
            Ok(()) => super::ring3_fs_drv::handle_ring3_exfat_op(a1 as i64, a2, a3, a4),
            Err(e) => e,
        }),
        HROS_SYS_BLK_OP => Some(match require_ring3_io_cap(RING3_IO_CAP_BLK) {
            Ok(()) => super::ring3_fs_drv::handle_ring3_blk_op(a1 as i64, a2),
            Err(e) => e,
        }),
        HROS_SYS_DRV_INFO => Some(match require_any_ring3_io_cap() {
            Ok(()) => super::ring3_fs_drv::handle_ring3_drv_info(a1, a2),
            Err(e) => e,
        }),
        HROS_SYS_DEV_MAP => Some(match require_ring3_io_cap(RING3_IO_CAP_DEV_DMA) {
            Ok(()) => super::ring3_fs_drv::handle_ring3_dev_map(pml4, a1 as i64, a2),
            Err(e) => e,
        }),
        HROS_SYS_DMA_ALLOC => Some(match require_ring3_io_cap(RING3_IO_CAP_DEV_DMA) {
            Ok(()) => super::ring3_fs_drv::handle_ring3_dma_alloc(pml4, a1, a2),
            Err(e) => e,
        }),
        HROS_SYS_GPU_INFO => Some(crate::virtio_gpu::syscall_handlers::handle_ring3_gpu_info(
            a1,
        )),
        HROS_SYS_GPU_CREATE_CTX => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => crate::virtio_gpu::syscall_handlers::handle_ring3_gpu_create_ctx(a1),
            Err(e) => e,
        }),
        HROS_SYS_GPU_IMPORT_VMO => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => crate::virtio_gpu::syscall_handlers::handle_ring3_gpu_import_vmo(pml4, a1),
            Err(e) => e,
        }),
        HROS_SYS_GPU_SUBMIT => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => crate::virtio_gpu::syscall_handlers::handle_ring3_gpu_submit(a1),
            Err(e) => e,
        }),
        HROS_SYS_GPU_WAIT_FENCE => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => crate::virtio_gpu::syscall_handlers::handle_ring3_gpu_wait_fence(a1 as u64),
            Err(e) => e,
        }),
        HROS_SYS_GPU_DESTROY => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => crate::virtio_gpu::syscall_handlers::handle_ring3_gpu_destroy(a1),
            Err(e) => e,
        }),
        HROS_SYS_GPU_TRANSFER => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => crate::virtio_gpu::syscall_handlers::handle_ring3_gpu_transfer(a1),
            Err(e) => e,
        }),
        HROS_SYS_GPU_CAPSET => {
            Some(crate::virtio_gpu::syscall_handlers::handle_ring3_gpu_capset(a1))
        }
        HROS_SYS_GPU_MAP_BLOB => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => crate::virtio_gpu::blob_map::handle_ring3_gpu_map_blob(pml4, a1),
            Err(e) => e,
        }),
        HROS_SYS_GPU_UNMAP_BLOB => Some(match require_ring3_io_cap(RING3_IO_CAP_DISPLAY) {
            Ok(()) => crate::virtio_gpu::blob_map::handle_ring3_gpu_unmap_blob(a1),
            Err(e) => e,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests;

#[cfg(all(test, target_arch = "x86_64"))]
mod hid_wheel_tests {
    use super::*;

    #[test]
    fn test_ring3_x86_ps2_wheel_poll_delivers_hid_event_wheel() {
        const INTELLIMOUSE_DEV_ID: u8 = 3;
        const EXPECTED_PIXELS_PER_NOTCH: i64 = 48;
        let _guard = crate::mouse::MouseTestGuard::acquire(INTELLIMOUSE_DEV_ID);
        unsafe {
            crate::interrupts::hr_kb_clear();
            // Feed two 4-byte IntelliMouse scroll-down packets (+2 notches, then -1 notch => net +1).
            for &byte in &[0x08u8, 0, 0, 0x02, 0x08, 0, 0, 0xFF] {
                crate::mouse::mouse_process_byte(byte);
            }
            let ev = poll_arch_hid_event();
            assert_eq!(ev.kind, HID_EVENT_WHEEL);
            assert_eq!(ev.code_or_buttons, 0);
            assert_eq!(ev.x, 0);
            assert_eq!(ev.y, EXPECTED_PIXELS_PER_NOTCH);

            // Wheel accumulator must now be drained; next poll yields the queued mouse packet.
            let next_ev = poll_arch_hid_event();
            assert_eq!(next_ev.kind, HID_EVENT_MOUSE);
        }
    }
}
