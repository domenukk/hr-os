//! Framebuffer initialization and access for HR-OS graphics stack.
//!
//! Supports two backends:
//! - x86_64: Bochs VBE (BGA) — standard QEMU VGA extension
//! - aarch64: QEMU ramfb — firmware framebuffer via fw_cfg
//!
//! Resolution: 800x600 @ 32bpp (BGRX8888)

#[cfg(target_arch = "x86_64")]
use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

pub use crate::fb_blend::{copy_row_avx512_stream, hr_fb_avx512_stream_copy};

// ─── Framebuffer State ───────────────────────────────────────────────────────

/// Framebuffer metadata, filled by init.
pub(crate) struct FbState {
    pub addr: u64,
    pub width: u32,
    pub height: u32,
    pub pitch: u32, // bytes per scanline
    pub bpp: u32,   // bits per pixel (32)
    pub ready: bool,
}

pub(crate) static mut FB: FbState = FbState {
    addr: 0,
    width: 0,
    height: 0,
    pitch: 0,
    bpp: 0,
    ready: false,
};

const FB_GEOM_WIDTH_SHIFT: u32 = 48;
const FB_GEOM_HEIGHT_SHIFT: u32 = 32;
const FB_GEOM_DIM_MASK: u64 = 0xFFFF;
const FB_GEOM_PITCH_MASK: u64 = 0xFFFF_FFFF;

/// Lock-free packed framebuffer geometry: `(width: u16 << 48) | (height: u16 << 32) | (pitch: u32)`.
/// Guarantees torn-free SMP reads across concurrent AVF `SET_VIEWPORT` resizes and `HROS_SYS_FB_INFO`.
static FB_GEOMETRY_PACKED: AtomicU64 = AtomicU64::new(0);

#[inline]
const fn pack_fb_geometry(width: u32, height: u32, pitch: u32) -> u64 {
    (((width as u64) & FB_GEOM_DIM_MASK) << FB_GEOM_WIDTH_SHIFT)
        | (((height as u64) & FB_GEOM_DIM_MASK) << FB_GEOM_HEIGHT_SHIFT)
        | ((pitch as u64) & FB_GEOM_PITCH_MASK)
}

#[inline]
pub(crate) unsafe fn store_fb_geometry(width: u32, height: u32, pitch: u32) {
    FB.width = width;
    FB.height = height;
    FB.pitch = pitch;
    FB_GEOMETRY_PACKED.store(pack_fb_geometry(width, height, pitch), Ordering::Release);
}

/// Atomically loads `(width, height, pitch)` in a single `Acquire` load.
#[inline]
pub(crate) fn active_dimensions() -> (u32, u32, u32) {
    let packed = FB_GEOMETRY_PACKED.load(Ordering::Acquire);
    (
        ((packed >> FB_GEOM_WIDTH_SHIFT) & FB_GEOM_DIM_MASK) as u32,
        ((packed >> FB_GEOM_HEIGHT_SHIFT) & FB_GEOM_DIM_MASK) as u32,
        (packed & FB_GEOM_PITCH_MASK) as u32,
    )
}

// ─── Target Resolution ──────────────────────────────────────────────────────

pub(crate) const FB_WIDTH: u32 = 800;
pub(crate) const FB_HEIGHT: u32 = 600;
pub(crate) const FB_BPP: u32 = 32;

/// Maximum mapped linear framebuffer BAR aperture in bytes (`16 MiB` Bochs VBE BGA on `x86_64`;
/// `2 MiB` reserved `ramfb` window `0x4200_0000..0x4220_0000` on `aarch64`).
#[cfg(target_arch = "aarch64")]
pub const FB_BAR_SIZE_BYTES: u64 = 2 * 1024 * 1024;
#[cfg(not(target_arch = "aarch64"))]
pub const FB_BAR_SIZE_BYTES: u64 = 16 * 1024 * 1024;

const VIRTIO_FB_BUFFER_STRIDE: u64 = 8 * 1024 * 1024;

#[inline]
pub(crate) fn active_fb_bar_size_bytes() -> u64 {
    if crate::virtio_gpu::is_active() {
        return VIRTIO_FB_BUFFER_STRIDE;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if crate::virtio_vsock::is_avf_platform() {
            return crate::virtio_vsock::AVF_FB_MAX_BYTES as u64;
        }
    }
    FB_BAR_SIZE_BYTES
}

/// Ultra-fast exact integer division by 255 for fixed-point color blend products (v <= 65535).
#[inline(always)]
pub const fn div_255_fast(v: u32) -> u32 {
    (v + 1 + (v >> 8)) >> 8
}

// ─── Bochs VBE (x86_64 QEMU) ────────────────────────────────────────────────

#[cfg(target_arch = "x86_64")]
mod bga {
    use super::*;

    const VBE_DISPI_IOPORT_INDEX: u16 = 0x01CE;
    const VBE_DISPI_IOPORT_DATA: u16 = 0x01CF;

    const VBE_DISPI_INDEX_ID: u16 = 0;
    const VBE_DISPI_INDEX_XRES: u16 = 1;
    const VBE_DISPI_INDEX_YRES: u16 = 2;
    const VBE_DISPI_INDEX_BPP: u16 = 3;
    const VBE_DISPI_INDEX_ENABLE: u16 = 4;
    const VBE_DISPI_INDEX_VIRT_WIDTH: u16 = 6;
    const VBE_DISPI_INDEX_VIRT_HEIGHT: u16 = 7;
    const VBE_DISPI_INDEX_X_OFFSET: u16 = 8;
    const VBE_DISPI_INDEX_Y_OFFSET: u16 = 9;

    const VBE_DISPI_DISABLED: u16 = 0x00;
    const VBE_DISPI_ENABLED: u16 = 0x01;
    const VBE_DISPI_LFB_ENABLED: u16 = 0x40;

    const BGA_LFB_ADDR: u64 = 0xFD000000;

    #[inline(always)]
    unsafe fn bga_write(index: u16, value: u16) {
        asm!(
            "out dx, ax",
            in("dx") VBE_DISPI_IOPORT_INDEX,
            in("ax") index,
            options(nomem, nostack, preserves_flags)
        );
        asm!(
            "out dx, ax",
            in("dx") VBE_DISPI_IOPORT_DATA,
            in("ax") value,
            options(nomem, nostack, preserves_flags)
        );
    }

    #[inline(always)]
    unsafe fn bga_read(index: u16) -> u16 {
        asm!(
            "out dx, ax",
            in("dx") VBE_DISPI_IOPORT_INDEX,
            in("ax") index,
            options(nomem, nostack, preserves_flags)
        );
        let result: u16;
        asm!(
            "in ax, dx",
            in("dx") VBE_DISPI_IOPORT_DATA,
            out("ax") result,
            options(nomem, nostack, preserves_flags)
        );
        result
    }

    /// # Safety
    /// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
    pub unsafe fn init() -> bool {
        let id = bga_read(VBE_DISPI_INDEX_ID);
        if !(0xB0C0..=0xB0CF).contains(&id) {
            return false;
        }

        bga_write(VBE_DISPI_INDEX_ENABLE, VBE_DISPI_DISABLED);
        bga_write(VBE_DISPI_INDEX_XRES, FB_WIDTH as u16);
        bga_write(VBE_DISPI_INDEX_YRES, FB_HEIGHT as u16);
        bga_write(VBE_DISPI_INDEX_BPP, FB_BPP as u16);
        bga_write(VBE_DISPI_INDEX_VIRT_WIDTH, FB_WIDTH as u16);
        bga_write(VBE_DISPI_INDEX_VIRT_HEIGHT, FB_HEIGHT as u16);
        bga_write(VBE_DISPI_INDEX_X_OFFSET, 0);
        bga_write(VBE_DISPI_INDEX_Y_OFFSET, 0);
        bga_write(
            VBE_DISPI_INDEX_ENABLE,
            VBE_DISPI_ENABLED | VBE_DISPI_LFB_ENABLED,
        );

        FB.addr = BGA_LFB_ADDR;
        store_fb_geometry(FB_WIDTH, FB_HEIGHT, FB_WIDTH * (FB_BPP / 8));
        FB.bpp = FB_BPP;
        FB.ready = true;

        // Paint initial Cobalt Blue desktop sky (0x003A6EA5), bottom taskbar (0x00245EDB), and Start button (0x003C9A2E)
        hr_fb_fill_rect(0, 0, FB_WIDTH as i64, (FB_HEIGHT - 30) as i64, 0x003A6EA5);
        hr_fb_fill_rect(0, (FB_HEIGHT - 30) as i64, FB_WIDTH as i64, 30, 0x00245EDB);
        hr_fb_fill_rect(0, (FB_HEIGHT - 30) as i64, 96, 30, 0x003C9A2E);

        true
    }
}

// ─── aarch64: QEMU ramfb or PL111 ───────────────────────────────────────────

#[cfg(target_arch = "aarch64")]
mod aarch64_fb {
    use super::*;

    const AARCH64_FB_ADDR: u64 = 0x42000000;

    /// # Safety
    /// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
    pub unsafe fn init() -> bool {
        let is_avf = crate::virtio_vsock::is_avf_platform();
        FB.addr = if is_avf {
            crate::virtio_vsock::AVF_FB_ADDR
        } else {
            AARCH64_FB_ADDR
        };
        store_fb_geometry(FB_WIDTH, FB_HEIGHT, FB_WIDTH * (FB_BPP / 8));
        FB.bpp = FB_BPP;
        FB.ready = true;

        let fb_ptr = FB.addr as *mut u32;
        let total_pixels = (FB.width * FB.height) as usize;
        for i in 0..total_pixels {
            core::ptr::write_volatile(fb_ptr.add(i), 0x00000000);
        }

        if is_avf && crate::virtio_vsock::hr_avf_init() <= 0 {
            for &b in b"[FB] WARN: virtio_vsock AVF init inactive\r\n" {
                crate::hw_io::serial_putchar(b);
            }
        }

        true
    }
}

// ─── Public FFI API ──────────────────────────────────────────────────────────

/// Initialize the framebuffer. Returns 1 on success, 0 on failure.
#[no_mangle]
/// # Safety
/// Caller must ensure hardware PCI bus or memory controller has completed probe initialization.
pub unsafe extern "C" fn hr_fb_init() -> i64 {
    if crate::virtio_gpu::hr_gpu_init() > 0 {
        if let Some((addr, width, height)) = crate::virtio_gpu::active_geometry() {
            FB.addr = addr;
            store_fb_geometry(width, height, width * (FB_BPP / 8));
            FB.bpp = FB_BPP;
            FB.ready = true;
            return 1;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if bga::init() {
            1
        } else {
            0
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if aarch64_fb::init() {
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

/// Get framebuffer base address.
#[no_mangle]
/// # Safety
/// Caller must ensure the framebuffer subsystem was initialized via `hr_fb_init`.
pub unsafe extern "C" fn hr_fb_addr() -> i64 {
    FB.addr as i64
}

/// Get framebuffer width in pixels.
#[no_mangle]
/// # Safety
/// Caller must ensure the framebuffer subsystem was initialized via `hr_fb_init`.
pub unsafe extern "C" fn hr_fb_width() -> i64 {
    active_dimensions().0 as i64
}

/// Get framebuffer height in pixels.
#[no_mangle]
/// # Safety
/// Caller must ensure the framebuffer subsystem was initialized via `hr_fb_init`.
pub unsafe extern "C" fn hr_fb_height() -> i64 {
    active_dimensions().1 as i64
}

/// Get framebuffer pitch (bytes per scanline).
#[no_mangle]
/// # Safety
/// Caller must ensure the framebuffer subsystem was initialized via `hr_fb_init`.
pub unsafe extern "C" fn hr_fb_pitch() -> i64 {
    active_dimensions().2 as i64
}

/// Dynamically configure the active framebuffer geometry (`width`, `height`, `pitch`, `bpp`).
/// Validates `width` (`320..=1920`), `height` (`200..=1080`), and `bpp == 32`,
/// updating the active dimensions returned by `hr_fb_width()`, `hr_fb_height()`, and `hr_fb_pitch()`.
/// Returns `0` on success and `-1` on out-of-range dimensions or unsupported `bpp`.
#[no_mangle]
pub extern "C" fn hr_fb_set_mode(width: i64, height: i64, pitch: i64, bpp: i64) -> i64 {
    if !(320..=1920).contains(&width) || !(200..=1080).contains(&height) || bpp != 32 || pitch < 0 {
        return -1;
    }
    let Some(min_pitch) = (width as u64).checked_mul(4) else {
        return -1;
    };
    let resolved_pitch = if pitch == 0 {
        min_pitch
    } else {
        let upitch = pitch as u64;
        if upitch < min_pitch || (upitch & 3) != 0 || upitch > u32::MAX as u64 {
            return -1;
        }
        upitch
    };
    let Some(total_bytes) = resolved_pitch.checked_mul(height as u64) else {
        return -1;
    };
    if total_bytes > active_fb_bar_size_bytes() {
        return -1;
    }
    if crate::virtio_vsock::is_avf_platform()
        && (resolved_pitch != min_pitch
            || total_bytes > crate::virtio_vsock::AVF_FB_MAX_BYTES as u64)
    {
        return -1;
    }
    if crate::virtio_gpu::is_active() {
        if resolved_pitch != min_pitch || total_bytes > VIRTIO_FB_BUFFER_STRIDE {
            return -1;
        }
        if let Err(_resize_err) = crate::virtio_gpu::resize_if_active(width as u32, height as u32) {
            return -1;
        }
        if let Some((addr, _, _)) = crate::virtio_gpu::active_geometry() {
            unsafe {
                FB.addr = addr;
            }
        }
    }
    unsafe {
        store_fb_geometry(width as u32, height as u32, resolved_pitch as u32);
        FB.bpp = 32;
    }
    0
}

#[inline(always)]
pub(crate) unsafe fn copy_row_fast(dst: *mut u32, src: *const u32, count: usize) {
    core::ptr::copy_nonoverlapping(src, dst, count);
}

unsafe fn fill_row_fast(mut dst: *mut u32, mut count: usize, color: u32) {
    let color64 = (color as u64) | ((color as u64) << 32);

    while count > 0 && ((dst as usize) & 0x7) != 0 {
        core::ptr::write_volatile(dst, color);
        dst = dst.add(1);
        count -= 1;
    }

    let mut dst64 = dst as *mut u64;
    while count >= 8 {
        core::ptr::write_volatile(dst64, color64);
        core::ptr::write_volatile(dst64.add(1), color64);
        core::ptr::write_volatile(dst64.add(2), color64);
        core::ptr::write_volatile(dst64.add(3), color64);
        dst64 = dst64.add(4);
        count -= 8;
    }
    while count >= 2 {
        core::ptr::write_volatile(dst64, color64);
        dst64 = dst64.add(1);
        count -= 2;
    }
    dst = dst64 as *mut u32;

    while count > 0 {
        core::ptr::write_volatile(dst, color);
        dst = dst.add(1);
        count -= 1;
    }
}

/// Write a 32-bit pixel at (x, y). Color is 0x00RRGGBB.
#[no_mangle]
/// # Safety
/// Caller must ensure coordinates reside within the linear framebuffer boundaries.
pub unsafe extern "C" fn hr_fb_put_pixel(x: i64, y: i64, color: i64) {
    if !FB.ready || FB.addr == 0 || x < 0 || y < 0 {
        return;
    }
    if x >= i64::from(FB.width) || y >= i64::from(FB.height) {
        return;
    }
    let Some(offset) = (y as u64)
        .checked_mul(FB.pitch as u64)
        .and_then(|r| r.checked_add((x as u64).saturating_mul(4)))
    else {
        return;
    };
    if offset
        .checked_add(4)
        .is_none_or(|end| end > active_fb_bar_size_bytes())
    {
        return;
    }
    let Some(addr) = FB.addr.checked_add(offset) else {
        return;
    };
    core::ptr::write_volatile(addr as *mut u32, color as u32);
}

/// Fill a rectangle with checked coordinate clipping and `FB_BAR_SIZE_BYTES` verification.
#[no_mangle]
/// # Safety
/// Caller must ensure coordinates and dimensions target an initialized framebuffer.
pub unsafe extern "C" fn hr_fb_fill_rect(x: i64, y: i64, w: i64, h: i64, color: i64) {
    if !FB.ready || FB.addr == 0 || w <= 0 || h <= 0 {
        return;
    }
    let color32 = color as u32;
    let fb_w = i64::from(FB.width);
    let fb_h = i64::from(FB.height);

    let x0 = x.max(0);
    let y0 = y.max(0);
    let x1 = x.saturating_add(w).min(fb_w);
    let y1 = y.saturating_add(h).min(fb_h);
    if x0 >= x1 || y0 >= y1 {
        return;
    }

    let bar_bytes = active_fb_bar_size_bytes();
    let pitch = u64::from(FB.pitch);
    if pitch
        .checked_mul(u64::from(FB.height))
        .is_none_or(|sz| sz > bar_bytes)
    {
        return;
    }
    let base = FB.addr;
    let count = (x1 - x0) as usize;
    let span_bytes = (count as u64) * 4;

    let mut row = y0;
    while row < y1 {
        let Some(row_off) = (row as u64)
            .checked_mul(pitch)
            .and_then(|r| r.checked_add((x0 as u64) * 4))
        else {
            return;
        };
        if row_off
            .checked_add(span_bytes)
            .is_none_or(|e| e > bar_bytes)
        {
            return;
        }
        let Some(row_start) = base.checked_add(row_off) else {
            return;
        };
        fill_row_fast(row_start as *mut u32, count, color32);
        row += 1;
    }
}

/// Clear the entire framebuffer to a color.
#[no_mangle]
/// # Safety
/// Caller must ensure the framebuffer memory is initialized and mapped.
pub unsafe extern "C" fn hr_fb_clear(color: i64) {
    if !FB.ready {
        return;
    }
    hr_fb_fill_rect(0, 0, FB.width as i64, FB.height as i64, color);
}

/// Clips a 1D copy span `(src_pos, dst_pos)` of length `len` against `[0, limit)` without overflow.
#[inline]
const fn clip_copy_span_1d(
    src_pos: i64,
    dst_pos: i64,
    len: i64,
    limit: i64,
) -> Option<(usize, usize, usize)> {
    if len <= 0 || limit <= 0 {
        return None;
    }
    let s = src_pos as i128;
    let d = dst_pos as i128;
    let n = len as i128;
    let lim = limit as i128;

    let mut k_min = 0i128;
    if -s > k_min {
        k_min = -s;
    }
    if -d > k_min {
        k_min = -d;
    }

    let mut k_max = n;
    if lim - s < k_max {
        k_max = lim - s;
    }
    if lim - d < k_max {
        k_max = lim - d;
    }

    if k_min >= k_max {
        return None;
    }
    Some((
        (s + k_min) as usize,
        (d + k_min) as usize,
        (k_max - k_min) as usize,
    ))
}

#[derive(Clone, Copy)]
struct ScanlineSurface {
    base: usize,
    pitch: usize,
    bytes_per_px: usize,
}

#[inline]
unsafe fn copy_clipped_scanline(
    surf: ScanlineSurface,
    src_row: usize,
    dst_row: usize,
    src_col: usize,
    dst_col: usize,
    pixel_count: usize,
) {
    let src_off = src_row * surf.pitch + src_col * surf.bytes_per_px;
    let dst_off = dst_row * surf.pitch + dst_col * surf.bytes_per_px;
    if surf.bytes_per_px == 4 {
        let src_ptr = (surf.base + src_off) as *const u32;
        let dst_ptr = (surf.base + dst_off) as *mut u32;
        if src_row == dst_row {
            core::ptr::copy(src_ptr, dst_ptr, pixel_count);
        } else {
            copy_row_fast(dst_ptr, src_ptr, pixel_count);
        }
    } else {
        let byte_len = pixel_count * surf.bytes_per_px;
        let src_ptr = (surf.base + src_off) as *const u8;
        let dst_ptr = (surf.base + dst_off) as *mut u8;
        core::ptr::copy(src_ptr, dst_ptr, byte_len);
    }
}

/// Copy a scanline-aligned block (for scrolling, blitting, etc.) with full bounds clipping.
#[no_mangle]
/// # Safety
/// Caller must ensure framebuffer memory is mapped across `FB.height * FB.pitch` bytes when `FB.ready`.
pub unsafe extern "C" fn hr_fb_copy_rect(
    src_x: i64,
    src_y: i64,
    dst_x: i64,
    dst_y: i64,
    w: i64,
    h: i64,
) {
    if !FB.ready || FB.addr == 0 || w <= 0 || h <= 0 {
        return;
    }
    let bytes_per_px = (FB.bpp / 8) as usize;
    if bytes_per_px != 3 && bytes_per_px != 4 {
        return;
    }
    if u64::from(FB.pitch)
        .checked_mul(u64::from(FB.height))
        .is_none_or(|sz| sz > active_fb_bar_size_bytes())
    {
        return;
    }
    let Some((sx, dx, cw)) = clip_copy_span_1d(src_x, dst_x, w, FB.width as i64) else {
        return;
    };
    let Some((sy, dy, ch)) = clip_copy_span_1d(src_y, dst_y, h, FB.height as i64) else {
        return;
    };
    if sx == dx && sy == dy {
        return;
    }

    let surf = ScanlineSurface {
        base: FB.addr as usize,
        pitch: FB.pitch as usize,
        bytes_per_px,
    };
    if dy <= sy {
        for row in 0..ch {
            copy_clipped_scanline(surf, sy + row, dy + row, sx, dx, cw);
        }
    } else {
        for row in (0..ch).rev() {
            copy_clipped_scanline(surf, sy + row, dy + row, sx, dx, cw);
        }
    }
}

/// Read a pixel at (x, y). Returns 0x00RRGGBB.
#[no_mangle]
/// # Safety
/// Caller must ensure x and y are within display dimensions.
pub unsafe extern "C" fn hr_fb_read_pixel(x: i64, y: i64) -> i64 {
    if !FB.ready || FB.addr == 0 || x < 0 || y < 0 {
        return 0;
    }
    if x >= i64::from(FB.width) || y >= i64::from(FB.height) {
        return 0;
    }
    let Some(offset) = (y as u64)
        .checked_mul(u64::from(FB.pitch))
        .and_then(|r| r.checked_add((x as u64) * 4))
    else {
        return 0;
    };
    if offset
        .checked_add(4)
        .is_none_or(|e| e > active_fb_bar_size_bytes())
    {
        return 0;
    }
    let Some(addr) = FB.addr.checked_add(offset) else {
        return 0;
    };
    core::ptr::read_volatile(addr as *const u32) as i64
}

/// GUI-03: Hardware VBLANK synchronization via Bochs VBE / VGA port 0x03DA (Input Status Register 1).
#[no_mangle]
/// # Safety
/// Caller must be executing in a context where I/O ports or MMIO registers can be polled.
pub unsafe extern "C" fn hr_fb_wait_vblank() {
    if crate::virtio_gpu::is_active() {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // Under QEMU TCG software emulation, excessive port 0x03DA reads trap and stall the CPU.
        // Keep polling loop tight (at most 4 iterations) to prevent sluggishness while synchronizing.
        let mut timeout = 4usize;
        while timeout > 0 {
            let status: u8;
            asm!(
                "in al, dx",
                in("dx") 0x03DAu16,
                out("al") status,
                options(nomem, nostack, preserves_flags)
            );
            if (status & 0x08) == 0 {
                break;
            }
            core::arch::x86_64::_mm_pause();
            timeout -= 1;
        }

        timeout = 4usize;
        while timeout > 0 {
            let status: u8;
            asm!(
                "in al, dx",
                in("dx") 0x03DAu16,
                out("al") status,
                options(nomem, nostack, preserves_flags)
            );
            if (status & 0x08) != 0 {
                break;
            }
            core::arch::x86_64::_mm_pause();
            timeout -= 1;
        }
    }
}

#[cfg(test)]
static FB_TEST_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(crate) struct FbTestGuard;

#[cfg(test)]
impl Drop for FbTestGuard {
    fn drop(&mut self) {
        FB_TEST_LOCK.store(false, core::sync::atomic::Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) fn lock_fb_test() -> FbTestGuard {
    use core::sync::atomic::Ordering;
    while FB_TEST_LOCK.load(Ordering::Relaxed) || FB_TEST_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
    FbTestGuard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hr_fb_set_mode_dynamic_geometry() {
        let _guard = lock_fb_test();
        unsafe {
            assert_eq!(hr_fb_set_mode(1024, 768, 4096, 32), 0);
            assert_eq!(hr_fb_width(), 1024);
            assert_eq!(hr_fb_height(), 768);
            assert_eq!(hr_fb_pitch(), 4096);

            // 24-bpp must be rejected so 32-bit pixel/rect writers never overflow scanline stride
            assert_eq!(hr_fb_set_mode(1280, 720, 3840, 24), -1);
            assert_eq!(hr_fb_width(), 1024);
            assert_eq!(hr_fb_height(), 768);
            assert_eq!(hr_fb_pitch(), 4096);

            assert_eq!(hr_fb_set_mode(1920, 1080, 7680, 32), 0);
            assert_eq!(hr_fb_width(), 1920);
            assert_eq!(hr_fb_height(), 1080);
            assert_eq!(hr_fb_pitch(), 7680);

            // Out-of-range dimensions or unsupported bpp must be rejected without mutating state
            assert_eq!(hr_fb_set_mode(319, 600, 1276, 32), -1);
            assert_eq!(hr_fb_set_mode(1921, 600, 7684, 32), -1);
            assert_eq!(hr_fb_set_mode(800, 199, 3200, 32), -1);
            assert_eq!(hr_fb_set_mode(800, 1081, 3200, 32), -1);
            assert_eq!(hr_fb_set_mode(800, 600, 3200, 16), -1);
            // Oversized pitch overflowing FB_BAR_SIZE_BYTES (16 MiB) or misaligned pitch rejected!
            assert_eq!(hr_fb_set_mode(1920, 1080, 32_768, 32), -1);
            assert_eq!(hr_fb_set_mode(800, 600, i64::MAX, 32), -1);
            assert_eq!(hr_fb_set_mode(800, 600, 3202, 32), -1);
            assert_eq!(hr_fb_set_mode(800, 600, -4, 32), -1);
            assert_eq!(hr_fb_width(), 1920);
            assert_eq!(hr_fb_height(), 1080);
            assert_eq!(hr_fb_pitch(), 7680);

            // Restore default 800x600x32 mode
            assert_eq!(hr_fb_set_mode(800, 600, 3200, 32), 0);
            assert_eq!(hr_fb_width(), 800);
            assert_eq!(hr_fb_height(), 600);
            assert_eq!(hr_fb_pitch(), 3200);
        }
    }

    #[test]
    fn test_hr_fb_copy_rect_clips_negative_and_out_of_screen_spans() {
        let _guard = lock_fb_test();
        unsafe {
            const W: usize = 8;
            const H: usize = 6;
            const GUARD: usize = 32;
            const CANARY: u32 = 0xCAFE_BABE;
            let mut backing = [CANARY; GUARD + (W * H) + GUARD];
            let fb_slice_ptr = backing.as_mut_ptr().add(GUARD);
            for y in 0..H {
                for x in 0..W {
                    *fb_slice_ptr.add(y * W + x) = ((y as u32 + 1) << 8) | (x as u32 + 1);
                }
            }

            let saved_addr = FB.addr;
            let saved_w = FB.width;
            let saved_h = FB.height;
            let saved_pitch = FB.pitch;
            let saved_bpp = FB.bpp;
            let saved_ready = FB.ready;

            FB.addr = fb_slice_ptr as u64;
            store_fb_geometry(W as u32, H as u32, (W * 4) as u32);
            FB.bpp = 32;
            FB.ready = true;

            hr_fb_copy_rect(0, 0, 0, 0, -4, 2);
            hr_fb_copy_rect(0, 0, 0, 0, 4, -2);
            hr_fb_copy_rect(i64::MIN, i64::MIN, 0, 0, i64::MAX, i64::MAX);
            hr_fb_copy_rect(-3, -2, 5, 4, 5, 4);
            hr_fb_copy_rect(6, 5, 7, 5, 20, 1);
            // Same-row overlapping shift right: row 2 cols [1..5] -> cols [2..6]
            hr_fb_copy_rect(1, 2, 2, 2, 4, 1);

            FB.addr = saved_addr;
            store_fb_geometry(saved_w, saved_h, saved_pitch);
            FB.bpp = saved_bpp;
            FB.ready = saved_ready;

            for &g in &backing[..GUARD] {
                assert_eq!(g, CANARY, "Leading framebuffer canary corrupted!");
            }
            for &g in &backing[GUARD + W * H..] {
                assert_eq!(
                    g, CANARY,
                    "Trailing framebuffer canary corrupted by unclipped copy!"
                );
            }
            // (-3, -2) -> (5, 4) of 5x4 clips to src (0, 0) -> dst (8? clipped out since sx=0, dx=8 == W!)
            // Verify overlapping horizontal copy on row 2 preserved exact sequence [col1..col4]:
            assert_eq!(*fb_slice_ptr.add(2 * W + 2), (3 << 8) | 2);
            assert_eq!(*fb_slice_ptr.add(2 * W + 5), (3 << 8) | 5);
            assert_eq!(*fb_slice_ptr.add(5 * W + 7), (6 << 8) | 7);
        }
    }

    #[test]
    fn fb_geometry_packed_roundtrips_portrait_and_landscape_modes() {
        let saved = active_dimensions();
        let cases: [(u32, u32, u32); 3] = [(512, 992, 2048), (776, 648, 3104), (1920, 1080, 8192)];
        unsafe {
            for (w, h, pitch) in cases {
                assert_eq!(
                    hr_fb_set_mode(i64::from(w), i64::from(h), i64::from(pitch), 32),
                    0
                );
                assert_eq!(active_dimensions(), (w, h, pitch));
                assert_eq!(hr_fb_width(), i64::from(w));
                assert_eq!(hr_fb_height(), i64::from(h));
                assert_eq!(hr_fb_pitch(), i64::from(pitch));
            }
            store_fb_geometry(saved.0, saved.1, saved.2);
        }
    }
}
