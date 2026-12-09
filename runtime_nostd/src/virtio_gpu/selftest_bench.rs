//! VirtIO-GPU Virgl3D hardware triangle self-test and 2D/3D frame microbenchmarks.

use libhr_common::syscall::{EINVAL, ENODEV};

use super::{
    log_gpu_result, serial_write_hex, serial_write_str, serial_write_u64, with_gpu_locked,
    SELFTEST_SENTINEL, SELFTEST_TEX_DIM, SELFTEST_TEX_PIXELS, SELFTEST_VBO_FLOATS,
};

const SELFTEST_BADGE_SCALE: u32 = 3;
const SELFTEST_BADGE_POS_X: u32 = 32;
const SELFTEST_BADGE_POS_Y: u32 = 32;
const BENCH_ITERS: u32 = 30;
const BENCH_DIRTY_TILE: u32 = 64;

#[repr(C, align(4096))]
struct AlignedSelftestRt([u32; SELFTEST_TEX_PIXELS]);

#[repr(C, align(4096))]
struct AlignedSelftestVbo([f32; SELFTEST_VBO_FLOATS]);

static mut SELFTEST_RT_BUF: AlignedSelftestRt =
    AlignedSelftestRt([SELFTEST_SENTINEL; SELFTEST_TEX_PIXELS]);
static mut SELFTEST_VBO_BUF: AlignedSelftestVbo = AlignedSelftestVbo([0.0; SELFTEST_VBO_FLOATS]);

#[inline]
fn read_hw_cycles() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: `rdtsc` is always available on x86_64.
        unsafe { core::arch::x86_64::_rdtsc() }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let cnt: u64;
        // SAFETY: `cntvct_el0` is readable at EL1.
        unsafe {
            core::arch::asm!(
                "mrs {}, cntvct_el0",
                out(reg) cnt,
                options(nomem, nostack, preserves_flags)
            );
        }
        cnt
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

unsafe fn blit_selftest_badge_to_scanout(
    fb_addr: u64,
    fb_w: u32,
    fb_h: u32,
    rt_buf: &[u32; SELFTEST_TEX_PIXELS],
) -> (u32, u32, u32, u32) {
    let badge_w = SELFTEST_TEX_DIM * SELFTEST_BADGE_SCALE;
    let badge_h = SELFTEST_TEX_DIM * SELFTEST_BADGE_SCALE;
    if SELFTEST_BADGE_POS_X + badge_w + 2 > fb_w || SELFTEST_BADGE_POS_Y + badge_h + 2 > fb_h {
        return (0, 0, 0, 0);
    }
    let ptr = fb_addr as *mut u32;
    let bx = SELFTEST_BADGE_POS_X;
    let by = SELFTEST_BADGE_POS_Y;
    for y in (by - 2)..(by + badge_h + 2) {
        for x in (bx - 2)..(bx + badge_w + 2) {
            let border = x < bx || x >= bx + badge_w || y < by || y >= by + badge_h;
            let color = if border {
                0x00FF_FFFF
            } else {
                let sx = (x - bx) / SELFTEST_BADGE_SCALE;
                let sy = (y - by) / SELFTEST_BADGE_SCALE;
                rt_buf[(sy * SELFTEST_TEX_DIM + sx) as usize] & 0x00FF_FFFF
            };
            core::ptr::write_volatile(ptr.add((y * fb_w + x) as usize), color);
        }
    }
    (bx - 2, by - 2, badge_w + 4, badge_h + 4)
}

/// Runs the live Virgl3D shader-triangle hardware self-test, verifies `TRANSFER_FROM_HOST_3D`
/// pixel readback, blits the hardware-shaded badge onto scanout 0, and emits `[HROS-GPU]`.
///
/// # Safety
/// Must be invoked in supervisor context after `hr_gpu_init()`.
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_selftest_virgl() -> i64 {
    with_gpu_locked(|slot| {
        let Some(mgr) = slot.as_mut() else {
            return -ENODEV;
        };
        if !mgr.backend.has_3d() {
            serial_write_str("[HROS-GPU] virgl_selftest=SKIP backend=2d\r\n");
            return 0;
        }
        let rt_buf = crate::static_mut(&raw mut SELFTEST_RT_BUF.0);
        let vbo_buf = crate::static_mut(&raw mut SELFTEST_VBO_BUF.0);
        match mgr.run_virgl_triangle_selftest(rt_buf, vbo_buf) {
            Ok((corner, center, fence_id)) => {
                let corner_b = corner & 0xFF;
                let corner_g = (corner >> 8) & 0xFF;
                let corner_r = (corner >> 16) & 0xFF;
                let center_b = center & 0xFF;
                let center_g = (center >> 8) & 0xFF;
                let center_r = (center >> 16) & 0xFF;

                let corner_ok = corner != SELFTEST_SENTINEL
                    && corner_b > corner_r
                    && (25..=60).contains(&corner_b)
                    && corner_r <= 30
                    && corner_g <= 35;
                let center_ok = center != SELFTEST_SENTINEL
                    && center != corner
                    && center_r >= 40
                    && center_g >= 40
                    && center_b >= 90;

                if corner_ok && center_ok {
                    let (bx, by, bw, bh) = blit_selftest_badge_to_scanout(
                        mgr.active_front_addr(),
                        mgr.width,
                        mgr.height,
                        rt_buf,
                    );
                    if bw > 0 && bh > 0 {
                        log_gpu_result("selftest.badge_flush", mgr.flush_rect(bx, by, bw, bh));
                    }
                    serial_write_str("[HROS-GPU] virgl_selftest=PASS corner=");
                    serial_write_hex(u64::from(corner));
                    serial_write_str(" center=");
                    serial_write_hex(u64::from(center));
                    serial_write_str(" fence=");
                    serial_write_u64(fence_id);
                    serial_write_str("\r\n");
                    0
                } else {
                    serial_write_str("[HROS-GPU] virgl_selftest=FAIL corner=");
                    serial_write_hex(u64::from(corner));
                    serial_write_str(" center=");
                    serial_write_hex(u64::from(center));
                    serial_write_str("\r\n");
                    -EINVAL
                }
            }
            Err(err) => {
                serial_write_str("[HROS-GPU] virgl_selftest=ERR code=");
                crate::hw_io::print_num_serial(err);
                serial_write_str("\r\n");
                err
            }
        }
    })
}

/// Prints structured `[HROS-GPU-BENCH]` microbenchmark measurements for full-frame 2D flush,
/// tight dirty-rect 2D flush, double-buffered page flip, and (if available) Virgl3D draw+readback.
///
/// # Safety
/// Must be invoked in supervisor context.
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_bench_report() -> i64 {
    with_gpu_locked(|slot| {
        let Some(mgr) = slot.as_mut() else {
            // Measure Bochs VGA / software framebuffer memcpy baseline when VirtIO-GPU is absent.
            let fb = crate::static_ref(&raw const crate::framebuffer::FB);
            if !fb.ready || fb.addr == 0 {
                serial_write_str("[HROS-GPU-BENCH] backend=none\r\n");
                return -ENODEV;
            }
            let total_px = (fb.width as usize) * (fb.height as usize);
            let t0 = read_hw_cycles();
            for iter in 0..BENCH_ITERS {
                let c = 0x0010_2030u32.wrapping_add(iter);
                let ptr = fb.addr as *mut u32;
                for i in 0..total_px {
                    core::ptr::write_volatile(ptr.add(i), c);
                }
            }
            let full_cycles = read_hw_cycles().saturating_sub(t0);
            let tile_px = (BENCH_DIRTY_TILE as usize) * (BENCH_DIRTY_TILE as usize);
            let t1 = read_hw_cycles();
            for iter in 0..BENCH_ITERS {
                let c = 0x0030_4050u32.wrapping_add(iter);
                let ptr = fb.addr as *mut u32;
                for i in 0..tile_px {
                    core::ptr::write_volatile(ptr.add(i), c);
                }
            }
            let dirty_cycles = read_hw_cycles().saturating_sub(t1);
            serial_write_str("[HROS-GPU-BENCH] backend=vga mode=");
            serial_write_u64(u64::from(fb.width));
            serial_write_str("x");
            serial_write_u64(u64::from(fb.height));
            serial_write_str(" iters=");
            serial_write_u64(u64::from(BENCH_ITERS));
            serial_write_str(" full_cycles=");
            serial_write_u64(full_cycles);
            serial_write_str(" dirty64_cycles=");
            serial_write_u64(dirty_cycles);
            serial_write_str("\r\n");
            return 0;
        };

        let w = mgr.width;
        let h = mgr.height;
        let t0 = read_hw_cycles();
        for _ in 0..BENCH_ITERS {
            log_gpu_result("bench.full_flush", mgr.flush_rect(0, 0, w, h));
        }
        let full_cycles = read_hw_cycles().saturating_sub(t0);

        let t1 = read_hw_cycles();
        for _ in 0..BENCH_ITERS {
            log_gpu_result(
                "bench.dirty_flush",
                mgr.flush_rect(0, 0, BENCH_DIRTY_TILE, BENCH_DIRTY_TILE),
            );
        }
        let dirty_cycles = read_hw_cycles().saturating_sub(t1);

        let t2 = read_hw_cycles();
        for _ in 0..BENCH_ITERS {
            log_gpu_result("bench.page_flip", mgr.page_flip());
        }
        let flip_cycles = read_hw_cycles().saturating_sub(t2);
        crate::framebuffer::FB.addr = mgr.active_front_addr();

        let mut virgl_cycles = 0u64;
        if mgr.backend.has_3d() {
            let rt_buf = crate::static_mut(&raw mut SELFTEST_RT_BUF.0);
            let vbo_buf = crate::static_mut(&raw mut SELFTEST_VBO_BUF.0);
            let t3 = read_hw_cycles();
            for _ in 0..5u32 {
                log_gpu_result(
                    "bench.virgl_selftest",
                    mgr.run_virgl_triangle_selftest(rt_buf, vbo_buf),
                );
            }
            virgl_cycles = read_hw_cycles().saturating_sub(t3);
        }

        serial_write_str("[HROS-GPU-BENCH] backend=");
        serial_write_u64(mgr.backend as u64);
        serial_write_str(" mode=");
        serial_write_u64(u64::from(w));
        serial_write_str("x");
        serial_write_u64(u64::from(h));
        serial_write_str(" iters=");
        serial_write_u64(u64::from(BENCH_ITERS));
        serial_write_str(" full_cycles=");
        serial_write_u64(full_cycles);
        serial_write_str(" dirty64_cycles=");
        serial_write_u64(dirty_cycles);
        serial_write_str(" flip_cycles=");
        serial_write_u64(flip_cycles);
        serial_write_str(" virgl5_cycles=");
        serial_write_u64(virgl_cycles);
        serial_write_str("\r\n");
        0
    })
}
