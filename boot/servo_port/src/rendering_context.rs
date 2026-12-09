//! HR-OS Software Rendering Context for Servo (swgl-backed).
//!
//! On bare-metal HR-OS there is no display server (no Wayland/X11) and no
//! system OpenGL/OSMesa, so Servo's upstream `SoftwareRenderingContext`
//! (which goes through `surfman` -> a real GL connection) cannot be used --
//! `surfman::Connection::new()` aborts.
//!
//! Instead we back the `RenderingContext` with **swgl**, Servo's own pure
//! software OpenGL rasterizer. swgl implements `gleam::gl::Gl`, needs no
//! display server, and renders directly into a caller-provided pixel buffer:
//!
//!   WebRender -> gleam GL calls -> swgl -> our buffer -> framebuffer
//!
//! The compositor (`components/paint/painter.rs`) drives WebRender purely
//! through `gleam_gl_api()`, which is exactly what swgl provides. `glow_gl_api`
//! is only exercised by the WebGL / offscreen paths, which HR-OS does not use.

const BYTES_PER_PIXEL_USIZE: usize = 4;
pub const MAX_FRAME_DAMAGE_RECTS: usize = 16;
const DAMAGE_BAND_HEIGHT: usize = 16;

/// Runtime-detected display/GPU acceleration backend shared across Servo and HR-OS.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RenderBackendKind {
    #[default]
    Swgl = 0,
    VirtioGpu2d = 3,
    VirtioGpuVirgl = 4,
    VirtioGpuVenus = 5,
}

impl RenderBackendKind {
    /// Convert a raw kernel `hr_gpu_backend_kind()` / `Ring3GpuInfo.backend` value.
    #[inline]
    pub const fn from_raw(raw: i64) -> Self {
        match raw {
            3 => Self::VirtioGpu2d,
            4 => Self::VirtioGpuVirgl,
            5 => Self::VirtioGpuVenus,
            _ => Self::Swgl,
        }
    }

    #[inline]
    pub const fn has_hardware_scanout(self) -> bool {
        !matches!(self, Self::Swgl)
    }

    #[inline]
    pub const fn has_hardware_3d(self) -> bool {
        matches!(self, Self::VirtioGpuVirgl | Self::VirtioGpuVenus)
    }
}

/// Detect the active HR-OS GPU backend at runtime (Ring-3 syscall or kernel FFI),
/// falling back cleanly to `RenderBackendKind::Swgl` when unlinked or on Bochs VGA.
pub fn detect_active_render_backend() -> RenderBackendKind {
    #[cfg(all(not(test), target_os = "none"))]
    {
        extern "C" {
            fn hr_gpu_backend_kind() -> i64;
        }
        // SAFETY: Provided by `runtime_nostd` (Ring 0) or `servo_user_shims` (Ring 3).
        return RenderBackendKind::from_raw(unsafe { hr_gpu_backend_kind() });
    }
    #[cfg(any(test, not(target_os = "none")))]
    {
        RenderBackendKind::Swgl
    }
}

/// C-ABI 2D dirty rectangle emitted directly during single-pass SWGL->DRAM frame presentation.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct FrameDamageRect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

/// Accumulates per-scanline `(min_x, max_x)` spans into up to 16 merged 2D dirty rectangles,
/// eliminating any secondary full-frame `SHADOW_BACKBUFFER` diff pass in the embedder.
pub struct FrameDamageAccumulator {
    rects: [FrameDamageRect; MAX_FRAME_DAMAGE_RECTS],
    count: usize,
    full_w: i32,
    full_h: i32,
    overflowed: bool,
    cur_band_y0: usize,
    cur_min_x: usize,
    cur_max_x: usize,
}

impl FrameDamageAccumulator {
    pub const fn new(width: usize, height: usize) -> Self {
        Self {
            rects: [FrameDamageRect {
                x: 0,
                y: 0,
                width: 0,
                height: 0,
            }; MAX_FRAME_DAMAGE_RECTS],
            count: 0,
            full_w: width as i32,
            full_h: height as i32,
            overflowed: false,
            cur_band_y0: 0,
            cur_min_x: usize::MAX,
            cur_max_x: 0,
        }
    }

    pub fn full_frame(
        width: usize,
        height: usize,
    ) -> ([FrameDamageRect; MAX_FRAME_DAMAGE_RECTS], usize) {
        let mut rects = [FrameDamageRect::default(); MAX_FRAME_DAMAGE_RECTS];
        if width > 0 && height > 0 {
            rects[0] = FrameDamageRect {
                x: 0,
                y: 0,
                width: width as i32,
                height: height as i32,
            };
            (rects, 1)
        } else {
            (rects, 0)
        }
    }

    fn flush_band(&mut self, band_y1: usize) {
        if self.cur_min_x >= self.cur_max_x || self.overflowed {
            self.cur_band_y0 = band_y1;
            self.cur_min_x = usize::MAX;
            self.cur_max_x = 0;
            return;
        }
        let y0 = self.cur_band_y0 as i32;
        let band_h = (band_y1 - self.cur_band_y0) as i32;
        let rx0 = self.cur_min_x as i32;
        let rx1 = self.cur_max_x as i32;
        if self.count > 0 {
            let prev = &mut self.rects[self.count - 1];
            let px1 = prev.x + prev.width;
            if prev.y + prev.height == y0 && rx0 <= px1 + 32 && rx1 >= prev.x - 32 {
                let nx0 = prev.x.min(rx0);
                let nx1 = px1.max(rx1);
                prev.x = nx0;
                prev.width = nx1 - nx0;
                prev.height += band_h;
                self.cur_band_y0 = band_y1;
                self.cur_min_x = usize::MAX;
                self.cur_max_x = 0;
                return;
            }
        }
        if self.count < MAX_FRAME_DAMAGE_RECTS {
            self.rects[self.count] = FrameDamageRect {
                x: rx0,
                y: y0,
                width: rx1 - rx0,
                height: band_h,
            };
            self.count += 1;
        } else {
            self.overflowed = true;
        }
        self.cur_band_y0 = band_y1;
        self.cur_min_x = usize::MAX;
        self.cur_max_x = 0;
    }

    #[inline]
    pub fn record_row_span(&mut self, y: usize, min_x: usize, max_x: usize) {
        let band_start = (y / DAMAGE_BAND_HEIGHT) * DAMAGE_BAND_HEIGHT;
        if band_start != self.cur_band_y0 {
            let flush_end = (self.cur_band_y0 + DAMAGE_BAND_HEIGHT).min(self.full_h as usize);
            self.flush_band(flush_end);
            self.cur_band_y0 = band_start;
        }
        if min_x < max_x {
            self.cur_min_x = self.cur_min_x.min(min_x);
            self.cur_max_x = self.cur_max_x.max(max_x);
        }
    }

    pub fn finish(mut self) -> ([FrameDamageRect; MAX_FRAME_DAMAGE_RECTS], usize) {
        let flush_end = (self.cur_band_y0 + DAMAGE_BAND_HEIGHT).min(self.full_h as usize);
        self.flush_band(flush_end);
        if self.overflowed {
            Self::full_frame(self.full_w.max(0) as usize, self.full_h.max(0) as usize)
        } else {
            (self.rects, self.count)
        }
    }
}
const PIXELS_PER_U64: usize = core::mem::size_of::<u64>() / BYTES_PER_PIXEL_USIZE;

/// Single-pass `u64` (2-pixel) horizontal dirty-span finder returning `Some((min_x, max_x))`
/// when any pixel in `[0..copy_w)` differs between `src_row` and `prev_row`, or `None` when the
/// scanline is identical (avoiding a separate full-row `memcmp` followed by scalar re-scan).
#[inline(always)]
unsafe fn find_dirty_pixel_span(
    src_row: *const u8,
    prev_row: *const u8,
    copy_w: usize,
) -> Option<(usize, usize)> {
    let mut x = 0usize;
    let mut min_x: Option<usize> = None;
    while x + PIXELS_PER_U64 <= copy_w {
        let off = x * BYTES_PER_PIXEL_USIZE;
        let sw = core::ptr::read_unaligned(src_row.add(off).cast::<u64>());
        let pw = core::ptr::read_unaligned(prev_row.add(off).cast::<u64>());
        if sw != pw {
            let diff = u64::from_le(sw ^ pw);
            let first_px = if (diff as u32) != 0 { x } else { x + 1 };
            min_x = Some(first_px);
            break;
        }
        x += PIXELS_PER_U64;
    }
    if min_x.is_none() {
        while x < copy_w {
            let off = x * BYTES_PER_PIXEL_USIZE;
            if core::ptr::read_unaligned(src_row.add(off).cast::<u32>())
                != core::ptr::read_unaligned(prev_row.add(off).cast::<u32>())
            {
                min_x = Some(x);
                break;
            }
            x += 1;
        }
    }
    let start_x = min_x?;

    let mut end_x = copy_w;
    while end_x >= start_x + PIXELS_PER_U64 {
        let base_x = end_x - PIXELS_PER_U64;
        let off = base_x * BYTES_PER_PIXEL_USIZE;
        let sw = core::ptr::read_unaligned(src_row.add(off).cast::<u64>());
        let pw = core::ptr::read_unaligned(prev_row.add(off).cast::<u64>());
        if sw != pw {
            let diff = u64::from_le(sw ^ pw);
            let last_end = if (diff >> 32) != 0 { end_x } else { end_x - 1 };
            return Some((start_x, last_end));
        }
        end_x = base_x;
    }
    while end_x > start_x {
        let off = (end_x - 1) * BYTES_PER_PIXEL_USIZE;
        if core::ptr::read_unaligned(src_row.add(off).cast::<u32>())
            != core::ptr::read_unaligned(prev_row.add(off).cast::<u32>())
        {
            break;
        }
        end_x -= 1;
    }
    Some((start_x, end_x))
}

/// Converts up to [`MAX_FRAME_DAMAGE_RECTS`] positive-area [`FrameDamageRect`] entries into
/// [`crate::virgl_gl::VirglRect`] entries for hardware Virgl3D damage submission.
pub fn frame_damage_to_virgl_rects(
    rects: &[FrameDamageRect],
) -> ([crate::virgl_gl::VirglRect; MAX_FRAME_DAMAGE_RECTS], usize) {
    let mut out = [crate::virgl_gl::VirglRect::default(); MAX_FRAME_DAMAGE_RECTS];
    let mut count = 0usize;
    for r in rects {
        if count >= MAX_FRAME_DAMAGE_RECTS {
            break;
        }
        if r.x >= 0 && r.y >= 0 && r.width > 0 && r.height > 0 {
            out[count] = crate::virgl_gl::VirglRect::new(
                r.x as u32,
                r.y as u32,
                r.width as u32,
                r.height as u32,
            );
            count += 1;
        }
    }
    (out, count)
}

/// Computes `(merged_damage, transfer_sync_rect)` matching `Virgl3dSurfaceBridge::present_damage`.
pub fn compute_virgl_sync_rect(
    rects: &[FrameDamageRect],
    slot_synced: bool,
    prev_damage: Option<crate::virgl_gl::VirglRect>,
    bw: u32,
    bh: u32,
) -> Option<(crate::virgl_gl::VirglRect, crate::virgl_gl::VirglRect)> {
    if bw == 0 || bh == 0 {
        return None;
    }
    let (virgl_rects, vcount) = frame_damage_to_virgl_rects(rects);
    let merged = crate::virgl_gl::merge_damage_rects(&virgl_rects[..vcount], bw, bh)?;
    let sync = if !slot_synced {
        crate::virgl_gl::VirglRect::new(0, 0, bw, bh)
    } else {
        prev_damage.map_or(merged, |p| p.union(merged))
    };
    Some((merged, sync))
}

/// Copies a top-down BGRA `rect` from the final composited framebuffer `fb_ptr` into a tightly
/// packed Virgl3D DMA backing slot (`virgl_w * virgl_h * 4` bytes).
///
/// # Safety
/// `fb_ptr` must be readable for at least `fb_h * fb_pitch` bytes.
pub unsafe fn copy_fb_rect_to_virgl_backing(
    fb_ptr: *const u8,
    fb_w: u32,
    fb_h: u32,
    fb_pitch: u32,
    backing: &mut [u8],
    virgl_w: u32,
    virgl_h: u32,
    rect: crate::virgl_gl::VirglRect,
) -> bool {
    if fb_ptr.is_null()
        || fb_w == 0
        || fb_h == 0
        || virgl_w == 0
        || virgl_h == 0
        || (fb_pitch as u64) < (fb_w as u64) * (BYTES_PER_PIXEL_USIZE as u64)
    {
        return false;
    }
    let virgl_stride = (virgl_w as usize).saturating_mul(BYTES_PER_PIXEL_USIZE);
    if backing.len() < virgl_stride.saturating_mul(virgl_h as usize) {
        return false;
    }
    let Some(clamped) = rect.clamp_to(virgl_w.min(fb_w), virgl_h.min(fb_h)) else {
        return false;
    };
    let fb_stride = fb_pitch as usize;
    let x0_bytes = (clamped.x as usize).saturating_mul(BYTES_PER_PIXEL_USIZE);
    let span_bytes = (clamped.width as usize).saturating_mul(BYTES_PER_PIXEL_USIZE);
    let y0 = clamped.y as usize;
    let y1 = y0.saturating_add(clamped.height as usize);
    let dst_base = backing.as_mut_ptr();
    for y in y0..y1 {
        core::ptr::copy_nonoverlapping(
            fb_ptr.add(y * fb_stride + x0_bytes),
            dst_base.add(y * virgl_stride + x0_bytes),
            span_bytes,
        );
    }
    true
}

/// Copies `[src..src+bytes)` into both `dst` (framebuffer) and `prev` (shadow buffer).
#[cfg(not(test))]
#[inline(always)]
unsafe fn blit_row_and_shadow(dst: *mut u8, prev: *mut u8, src: *const u8, bytes: usize) {
    core::ptr::copy_nonoverlapping(src, dst, bytes);
    core::ptr::copy_nonoverlapping(src, prev, bytes);
}

#[cfg(not(test))]
mod swgl_context {
    use std::{
        cell::{Cell, RefCell},
        ffi::c_void,
        rc::Rc,
        sync::Arc,
    };

    use dpi::PhysicalSize;
    use gleam::gl::{self, Gl};
    use image::RgbaImage;
    use servo::RenderingContext;
    use surfman::Error;
    use webrender_api::units::DeviceIntRect;

    use super::*;
    use crate::serial_log;

    const BYTES_PER_PIXEL: u32 = 4;

    /// A software `RenderingContext` for HR-OS backed by swgl with zero-allocation
    /// single-pass scanline dirty tracking.
    pub struct HrOsRenderingContext {
        size: Cell<PhysicalSize<u32>>,
        /// Raw swgl context pointer. swgl's `Context` is a thin `*mut c_void`
        /// wrapper with manual reference counting and no `Drop`, so duplicating the
        /// pointer to build several `Context` handles is safe and does not
        /// double-free.
        swgl_raw: *mut c_void,
        /// The swgl context exposed as the gleam GL API that WebRender consumes.
        gleam_gl: Rc<dyn Gl>,
        /// Glow OpenGL context backed by HR-OS `eglGetProcAddress` symbol lookup.
        glow_gl: Arc<glow::Context>,
        /// Detected HR-OS hardware/software GPU backend (`Swgl`, `VirtioGpu2d`, `VirtioGpuVirgl`, `VirtioGpuVenus`).
        backend_kind: RenderBackendKind,
        /// Optional double-buffered Virgl3D hardware command bridge when `VirtioGpuVirgl`/`Venus` is active.
        /// Declared strictly BEFORE `virgl_backings` so DMA backings outlive the bridge.
        virgl_bridge: RefCell<
            Option<crate::virgl_gl::Virgl3dSurfaceBridge<crate::virgl_gl::HrosGpuFfiTransport>>,
        >,
        /// Dedicated top-down BGRA DMA scanout backings populated from the final composited
        /// framebuffer (including child `WebView` spans); empty (`0` bytes) on SWGL / 2D backends.
        virgl_backings: RefCell<[Vec<u8>; 2]>,
        virgl_slot_synced: Cell<[bool; 2]>,
        virgl_prev_damage: Cell<Option<crate::virgl_gl::VirglRect>>,
        /// The BGRA backing store that swgl renders into (row-major, tightly
        /// packed: `width * height * 4` bytes).
        pub buffer: RefCell<Vec<u8>>,
        /// Pre-sized shadow buffer for dirty scanline detection.
        pub prev_buffer: RefCell<Vec<u8>>,
        /// `(dst_ptr, copy_w, copy_h, dst_pitch)` reflected in `prev_buffer` (`0` = uninitialized).
        last_dst_target: Cell<(usize, usize, usize, usize)>,
    }

    impl Drop for HrOsRenderingContext {
        fn drop(&mut self) {
            if let Some(mut bridge) = self.virgl_bridge.get_mut().take() {
                bridge.teardown_all();
            }
        }
    }

    impl HrOsRenderingContext {
        /// Create a new primary scanout rendering context, probing VirtIO-GPU 2D/Virgl3D.
        pub fn new(size: PhysicalSize<u32>) -> Self {
            Self::new_with_virgl(size, true)
        }

        /// Create a pure-SWGL offscreen rendering context for embedded child `WebView`s
        /// (never claims a second VirtIO-GPU Virgl3D hardware scanout).
        pub fn new_offscreen(size: PhysicalSize<u32>) -> Self {
            Self::new_with_virgl(size, false)
        }

        fn new_with_virgl(size: PhysicalSize<u32>, enable_virgl: bool) -> Self {
            let backend_kind = if enable_virgl {
                super::detect_active_render_backend()
            } else {
                RenderBackendKind::Swgl
            };
            let width = size.width.max(1);
            let height = size.height.max(1);
            let total_bytes = (width as usize)
                .saturating_mul(height as usize)
                .saturating_mul(BYTES_PER_PIXEL_USIZE);
            let init_byte = if enable_virgl { 0u8 } else { 0xFFu8 };
            let buffer = vec![init_byte; total_bytes];
            let prev_buffer = vec![init_byte; total_bytes];

            // Create the swgl context and point its default framebuffer (fbo 0) at
            // our backing store.
            let context = swgl::Context::create();
            context.make_current();
            let buffer_cell = RefCell::new(buffer);
            let prev_buffer_cell = RefCell::new(prev_buffer);

            let buf_ptr = buffer_cell.borrow_mut().as_mut_ptr() as *mut c_void;
            unsafe {
                serial_log(
                    format!(
                        "[RENDER-CTX] new: buffer ptr = {:p}, bytes = {}",
                        buf_ptr, total_bytes
                    )
                    .as_bytes(),
                );
            }
            context.init_default_framebuffer(
                0,
                0,
                width as i32,
                height as i32,
                (width * BYTES_PER_PIXEL) as i32,
                buf_ptr,
            );

            let swgl_raw: *mut c_void = context.into();
            let gleam_gl: Rc<dyn Gl> = Rc::new(swgl::Context::from(swgl_raw));
            let glow_gl = Arc::new(unsafe {
                extern "C" {
                    fn eglGetProcAddress(procname: *const u8) -> *const c_void;
                }
                glow::Context::from_loader_function(|function_name| {
                    let mut c_name = Vec::with_capacity(function_name.len() + 1);
                    c_name.extend_from_slice(function_name.as_bytes());
                    c_name.push(0);
                    eglGetProcAddress(c_name.as_ptr())
                })
            });

            let ctx = Self {
                size: Cell::new(size),
                swgl_raw,
                gleam_gl,
                glow_gl,
                backend_kind,
                virgl_bridge: RefCell::new(None),
                virgl_backings: RefCell::new([Vec::new(), Vec::new()]),
                virgl_slot_synced: Cell::new([false, false]),
                virgl_prev_damage: Cell::new(None),
                buffer: buffer_cell,
                prev_buffer: prev_buffer_cell,
                last_dst_target: Cell::new((0, 0, 0, 0)),
            };
            ctx.attach_virgl_bridge(width, height);
            ctx
        }

        fn detach_virgl_bridge(&self) {
            if let Some(mut bridge) = self.virgl_bridge.borrow_mut().take() {
                bridge.teardown_all();
            }
            let mut backings = self.virgl_backings.borrow_mut();
            backings[0].clear();
            backings[1].clear();
            self.virgl_slot_synced.set([false, false]);
            self.virgl_prev_damage.set(None);
        }

        fn attach_virgl_bridge(&self, width: u32, height: u32) {
            if !self.backend_kind.has_hardware_3d() {
                return;
            }
            let total_bytes = (width as usize)
                .saturating_mul(height as usize)
                .saturating_mul(BYTES_PER_PIXEL_USIZE);
            if total_bytes == 0 {
                return;
            }
            let mut backings = self.virgl_backings.borrow_mut();
            backings[0] = vec![0u8; total_bytes];
            backings[1] = vec![0u8; total_bytes];
            let pair = [
                (backings[0].as_mut_ptr(), total_bytes),
                (backings[1].as_mut_ptr(), total_bytes),
            ];
            let created = match crate::virgl_gl::Virgl3dSurfaceBridge::init(
                crate::virgl_gl::HrosGpuFfiTransport,
                width,
                height,
                pair,
            ) {
                Ok(bridge) => Some(bridge),
                Err(err) => {
                    unsafe {
                        serial_log(
                            format!(
                                "[RENDER-CTX] Virgl3D bridge init returned {err}; using SWGL/2D"
                            )
                            .as_bytes(),
                        );
                    }
                    backings[0].clear();
                    backings[1].clear();
                    None
                }
            };
            drop(backings);
            self.virgl_slot_synced.set([false, false]);
            self.virgl_prev_damage.set(None);
            *self.virgl_bridge.borrow_mut() = created;
        }

        unsafe fn present_virgl_damage_from_fb(
            &self,
            fb_ptr: *const u8,
            fb_w: u32,
            fb_h: u32,
            fb_pitch: u32,
            rects: &[super::FrameDamageRect],
        ) {
            let mut bridge_slot = self.virgl_bridge.borrow_mut();
            let Some(bridge) = bridge_slot.as_mut() else {
                return;
            };
            let (bw, bh) = bridge.dimensions();
            let back = bridge.front_slot() ^ 1;
            let mut synced = self.virgl_slot_synced.get();
            let Some((merged, sync)) = super::compute_virgl_sync_rect(
                rects,
                synced[back],
                self.virgl_prev_damage.get(),
                bw,
                bh,
            ) else {
                return;
            };
            {
                let mut backings = self.virgl_backings.borrow_mut();
                if !super::copy_fb_rect_to_virgl_backing(
                    fb_ptr,
                    fb_w,
                    fb_h,
                    fb_pitch,
                    &mut backings[back],
                    bw,
                    bh,
                    sync,
                ) {
                    return;
                }
            }
            let (virgl_rects, vcount) = super::frame_damage_to_virgl_rects(rects);
            if vcount == 0 {
                return;
            }
            match bridge.present_damage(&virgl_rects[..vcount], false) {
                Ok(Some(_fence)) => {
                    synced[back] = true;
                    self.virgl_slot_synced.set(synced);
                    self.virgl_prev_damage.set(Some(merged));
                }
                Ok(None) => {}
                Err(err) => {
                    serial_log(
                        format!("[RENDER-CTX] Virgl3D present_damage failed ({err})").as_bytes(),
                    );
                }
            }
        }

        /// Returns the runtime-detected display/GPU backend (`Swgl`, `VirtioGpu2d`, `VirtioGpuVirgl`, `VirtioGpuVenus`).
        #[inline]
        pub fn render_backend(&self) -> RenderBackendKind {
            self.backend_kind
        }

        /// Returns `true` when an active Virgl3D hardware double-buffered surface bridge is attached.
        #[inline]
        pub fn has_active_virgl_bridge(&self) -> bool {
            self.virgl_bridge.borrow().is_some()
        }

        /// Rebuild a swgl `Context` handle from the stored raw pointer.
        pub fn context(&self) -> swgl::Context {
            swgl::Context::from(self.swgl_raw)
        }

        /// Returns a raw read-only view `(ptr, width, height, stride_bytes)` of the bottom-up
        /// SWGL color buffer for sub-rect compositing.
        pub unsafe fn color_buffer_view(&self) -> Option<(*const u8, usize, usize, usize)> {
            let context = self.context();
            context.make_current();
            let (real_ptr, real_w, real_h, real_stride) = context.get_color_buffer(0, false);
            if !real_ptr.is_null()
                && real_w > 0
                && real_h > 0
                && (real_stride as i64) >= (real_w as i64) * 4
            {
                return Some((
                    real_ptr as *const u8,
                    real_w as usize,
                    real_h as usize,
                    real_stride as usize,
                ));
            }
            let sz = self.size.get();
            let w = sz.width as usize;
            let h = sz.height as usize;
            let buf = self.buffer.borrow();
            if w > 0 && h > 0 && buf.len() >= w.saturating_mul(h).saturating_mul(4) {
                Some((buf.as_ptr(), w, h, w * 4))
            } else {
                None
            }
        }

        /// Restores `rect` from this context's SWGL color buffer directly into `dst_ptr`.
        pub unsafe fn restore_rect_to_framebuffer(
            &self,
            rect: crate::browser_views::ScreenRect,
            dst_ptr: *mut u8,
            dst_width: u32,
            dst_height: u32,
            dst_pitch: u32,
        ) {
            if dst_ptr.is_null()
                || dst_width == 0
                || dst_height == 0
                || (dst_pitch as u64) < (dst_width as u64) * 4
            {
                return;
            }
            let Some(clamped) = rect.clamp_to_bounds(dst_width as i32, dst_height as i32) else {
                return;
            };
            let Some((src_ptr, src_w, src_h, src_stride)) = self.color_buffer_view() else {
                return;
            };
            let dst_stride = dst_pitch as usize;
            for y in clamped.y..clamped.bottom() {
                let uy = y as usize;
                if uy >= src_h {
                    break;
                }
                let ux0 = clamped.x as usize;
                if ux0 >= src_w {
                    continue;
                }
                let span_px = (clamped.width as usize).min(src_w - ux0);
                if span_px == 0 {
                    continue;
                }
                let src_y = src_h - 1 - uy;
                core::ptr::copy_nonoverlapping(
                    src_ptr.add(src_y * src_stride + ux0 * 4),
                    dst_ptr.add(uy * dst_stride + ux0 * 4),
                    span_px * 4,
                );
            }
        }

        /// Zero-allocation SIMD direct blitter from SWGL color buffer to destination framebuffer.
        ///
        /// # Safety
        /// `dst_ptr` must point to at least `dst_height * dst_pitch` writable bytes.
        pub unsafe fn blit_to_framebuffer(
            &self,
            dst_ptr: *mut u8,
            dst_width: u32,
            dst_height: u32,
            dst_pitch: u32,
        ) -> bool {
            self.blit_to_framebuffer_with_damage(dst_ptr, dst_width, dst_height, dst_pitch)
                .is_some()
        }

        /// Syncs the active Virgl3D back slot from `fb_ptr` and submits merged damage rects if active.
        ///
        /// # Safety
        /// `fb_ptr` must be readable for at least `fb_h * fb_pitch` bytes.
        pub unsafe fn flush_virgl_damage(
            &self,
            fb_ptr: *const u8,
            fb_w: u32,
            fb_h: u32,
            fb_pitch: u32,
            rects: &[super::FrameDamageRect],
        ) {
            if !rects.is_empty() {
                self.present_virgl_damage_from_fb(fb_ptr, fb_w, fb_h, fb_pitch, rects);
            }
        }

        /// Single-pass SIMD blitter returning up to [`MAX_FRAME_DAMAGE_RECTS`] tight 2D dirty
        /// rectangles (`count == 0` when frame pixels are unchanged), eliminating redundant
        /// secondary shadow-buffer scans.
        ///
        /// # Safety
        /// `dst_ptr` must point to at least `dst_height * dst_pitch` writable bytes.
        pub unsafe fn blit_to_framebuffer_with_damage(
            &self,
            dst_ptr: *mut u8,
            dst_width: u32,
            dst_height: u32,
            dst_pitch: u32,
        ) -> Option<(
            [super::FrameDamageRect; super::MAX_FRAME_DAMAGE_RECTS],
            usize,
        )> {
            self.blit_to_framebuffer_with_damage_ex(dst_ptr, dst_width, dst_height, dst_pitch, true)
        }

        /// Variant allowing callers to defer `present_virgl_damage` until after child `WebView`
        /// panes composite their damage rects into `dst_ptr`.
        pub unsafe fn blit_to_framebuffer_with_damage_ex(
            &self,
            dst_ptr: *mut u8,
            dst_width: u32,
            dst_height: u32,
            dst_pitch: u32,
            submit_virgl: bool,
        ) -> Option<(
            [super::FrameDamageRect; super::MAX_FRAME_DAMAGE_RECTS],
            usize,
        )> {
            if dst_ptr.is_null()
                || dst_width == 0
                || dst_height == 0
                || (dst_pitch as u64) < (dst_width as u64) * 4
            {
                return None;
            }

            let Some((src_ptr, src_w, src_h, src_stride)) = self.color_buffer_view() else {
                return None;
            };
            if src_w == 0 || src_h == 0 || src_stride < src_w * BYTES_PER_PIXEL_USIZE {
                return None;
            }

            let copy_w = src_w.min(dst_width as usize);
            let copy_h = src_h.min(dst_height as usize);
            let row_bytes = copy_w * BYTES_PER_PIXEL_USIZE;
            let dst_stride = dst_pitch as usize;
            let required_shadow = copy_h.saturating_mul(row_bytes);
            let cur_target = (dst_ptr as usize, copy_w, copy_h, dst_stride);
            let shadow_synced = self.last_dst_target.get() == cur_target;

            let need_grow_shadow = self.prev_buffer.borrow().len() < required_shadow;
            if need_grow_shadow {
                self.prev_buffer.borrow_mut().resize(required_shadow, 0);
            }

            let (rects, count) = {
                let mut prev_buf = self.prev_buffer.borrow_mut();
                let prev_buf_ptr = prev_buf.as_mut_ptr();
                let force_full_copy = !shadow_synced || need_grow_shadow;
                if force_full_copy {
                    for y in 0..copy_h {
                        let src_y = src_h - 1 - y;
                        let src_row = src_ptr.add(src_y * src_stride);
                        let dst_row = dst_ptr.add(y * dst_stride);
                        let prev_row = prev_buf_ptr.add(y * row_bytes);
                        blit_row_and_shadow(dst_row, prev_row, src_row, row_bytes);
                    }
                    self.last_dst_target.set(cur_target);
                    super::FrameDamageAccumulator::full_frame(copy_w, copy_h)
                } else {
                    let mut damage = super::FrameDamageAccumulator::new(copy_w, copy_h);
                    for y in 0..copy_h {
                        let src_y = src_h - 1 - y;
                        let src_row = src_ptr.add(src_y * src_stride);
                        let prev_row = prev_buf_ptr.add(y * row_bytes);

                        if let Some((min_x, max_x)) =
                            find_dirty_pixel_span(src_row, prev_row, copy_w)
                        {
                            let offset_bytes = min_x * BYTES_PER_PIXEL_USIZE;
                            let dirty_bytes = (max_x - min_x) * BYTES_PER_PIXEL_USIZE;
                            let dst_row = dst_ptr.add(y * dst_stride);
                            blit_row_and_shadow(
                                dst_row.add(offset_bytes),
                                prev_row.add(offset_bytes),
                                src_row.add(offset_bytes),
                                dirty_bytes,
                            );
                            damage.record_row_span(y, min_x, max_x);
                        }
                    }
                    damage.finish()
                }
            };
            if submit_virgl && count > 0 {
                self.present_virgl_damage_from_fb(
                    dst_ptr,
                    dst_width,
                    dst_height,
                    dst_pitch,
                    &rects[..count],
                );
            }
            Some((rects, count))
        }
    }

    impl RenderingContext for HrOsRenderingContext {
        fn prepare_for_rendering(&self) {
            let context = self.context();
            context.make_current();
            // WebRender renders to the default framebuffer (fbo 0).
            self.gleam_gl.bind_framebuffer(gl::FRAMEBUFFER, 0);
        }

        fn read_to_image(&self, rect: DeviceIntRect) -> Option<RgbaImage> {
            let width = rect.width() as u32;
            let height = rect.height() as u32;
            if width == 0 || height == 0 {
                return None;
            }

            self.gleam_gl.finish();

            let src_buf = self.buffer.borrow();
            let pixel_bytes = (width as usize) * (height as usize) * 4;
            if src_buf.len() < pixel_bytes {
                return None;
            }

            let mut rgba = vec![0u8; pixel_bytes];
            let (src_px, _) = src_buf[..pixel_bytes].as_chunks::<4>();
            let (dst_px, _) = rgba.as_chunks_mut::<4>();
            for (dst, &[b, g, r, a]) in dst_px.iter_mut().zip(src_px.iter()) {
                *dst = [r, g, b, a];
            }

            RgbaImage::from_raw(width, height, rgba)
        }

        fn size(&self) -> PhysicalSize<u32> {
            self.size.get()
        }

        fn resize(&self, size: PhysicalSize<u32>) {
            if self.size.get() == size {
                return;
            }
            let width = size.width.max(1);
            let height = size.height.max(1);
            let total_bytes = (width as usize)
                .saturating_mul(height as usize)
                .saturating_mul(BYTES_PER_PIXEL_USIZE);

            // Detach Virgl3D DMA surfaces BEFORE freeing/replacing `buffer` and `prev_buffer`.
            self.detach_virgl_bridge();

            let buffer = vec![0xFFu8; total_bytes];
            let prev_buffer = vec![0xFFu8; total_bytes];
            *self.buffer.borrow_mut() = buffer;
            *self.prev_buffer.borrow_mut() = prev_buffer;
            self.last_dst_target.set((0, 0, 0, 0));
            self.size.set(size);
            self.rebind_default_framebuffer();
            unsafe {
                let buf_ptr = self.buffer.borrow().as_ptr();
                serial_log(
                    format!(
                        "[RENDER-CTX] resize: buffer ptr = {:p}, bytes = {}",
                        buf_ptr, total_bytes
                    )
                    .as_bytes(),
                );
            }
            self.attach_virgl_bridge(width, height);
        }

        fn rebind_default_framebuffer(&self) {
            let size = self.size.get();
            let width = size.width.max(1);
            let height = size.height.max(1);
            let context = self.context();
            context.make_current();
            let buf_ptr = self.buffer.borrow_mut().as_mut_ptr() as *mut c_void;
            context.init_default_framebuffer(
                0,
                0,
                width as i32,
                height as i32,
                (width * BYTES_PER_PIXEL) as i32,
                buf_ptr,
            );
        }

        fn present(&self) {
            self.gleam_gl.finish();
            let context = self.context();
            let (buf_ptr, width, height, _stride) = context.get_color_buffer(0, false);
            if buf_ptr.is_null() || width <= 0 || height <= 0 {
                unsafe {
                    serial_log(b"[RENDER-CTX] WARNING: present observed unbound SWGL color buffer");
                }
            }
        }

        fn make_current(&self) -> Result<(), Error> {
            self.context().make_current();
            Ok(())
        }

        fn gleam_gl_api(&self) -> Rc<dyn Gl> {
            self.gleam_gl.clone()
        }

        fn glow_gl_api(&self) -> Arc<glow::Context> {
            self.glow_gl.clone()
        }
    }
}

#[cfg(not(test))]
pub use swgl_context::HrOsRenderingContext;

#[cfg(not(test))]
unsafe fn present_composited_frame(
    fb_ptr: *mut u8,
    width: u32,
    height: u32,
    pitch: u32,
) -> Option<([FrameDamageRect; MAX_FRAME_DAMAGE_RECTS], usize)> {
    if fb_ptr.is_null() || width == 0 || height == 0 || pitch == 0 {
        return None;
    }
    let state = (&mut *core::ptr::addr_of_mut!(crate::SERVO_STATE)).as_mut()?;
    let (mut rects, mut count) = state
        .rendering_context
        .blit_to_framebuffer_with_damage_ex(fb_ptr, width, height, pitch, false)?;
    state.browser_pane.composite_onto_framebuffer(
        &state.rendering_context,
        fb_ptr,
        width,
        height,
        pitch,
        &mut rects,
        &mut count,
    );
    state
        .rendering_context
        .flush_virgl_damage(fb_ptr, width, height, pitch, &rects[..count]);
    Some((rects, count))
}

/// Presents the latest SWGL frame into `fb_ptr`. Returns `0` on success, `-1` on error.
///
/// # Safety
/// `fb_ptr` must point to at least `height * pitch` writable bytes.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "C" fn hr_servo_present_frame(
    fb_ptr: *mut u8,
    width: u32,
    height: u32,
    pitch: u32,
) -> i32 {
    if present_composited_frame(fb_ptr, width, height, pitch).is_some() {
        0
    } else {
        -1
    }
}

/// Single-pass SWGL->DRAM frame presenter returning `-1` on error, `0` when no pixels changed,
/// or `1..=max_rects` tight 2D [`FrameDamageRect`] entries (eliminating a second shadow buffer).
///
/// # Safety
/// `fb_ptr` must hold `height * pitch` writable bytes and `out_rects` `max_rects` entries.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "C" fn hr_servo_present_frame_damage(
    fb_ptr: *mut u8,
    width: u32,
    height: u32,
    pitch: u32,
    out_rects: *mut FrameDamageRect,
    max_rects: usize,
) -> i32 {
    let Some((rects, count)) = present_composited_frame(fb_ptr, width, height, pitch) else {
        return -1;
    };
    if count == 0 {
        return 0;
    }
    if out_rects.is_null() || max_rects == 0 {
        return 1;
    }
    if count <= max_rects {
        core::ptr::copy_nonoverlapping(rects.as_ptr(), out_rects, count);
        count as i32
    } else {
        core::ptr::write(
            out_rects,
            FrameDamageRect {
                x: 0,
                y: 0,
                width: width as i32,
                height: height as i32,
            },
        );
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_dirty_pixel_span_skips_clean_rows_and_bounds_even_odd_spans() {
        let prev = [0x1122_3344u32; 19];
        let mut src = prev;
        let span_of = |s: &[u32], p: &[u32]| unsafe {
            find_dirty_pixel_span(s.as_ptr().cast::<u8>(), p.as_ptr().cast::<u8>(), s.len())
        };

        assert_eq!(span_of(&src, &prev), None);

        // Single even-index pixel
        src[4] = 0xAABB_CCDD;
        assert_eq!(span_of(&src, &prev), Some((4, 5)));
        src[4] = prev[4];

        // Single odd-index pixel inside a u64 pair
        src[5] = 0xFF00_00EE;
        assert_eq!(span_of(&src, &prev), Some((5, 6)));
        src[5] = prev[5];

        // Odd trailing tail pixel (index 18 of 19)
        src[18] = 0xDEAD_BEEF;
        assert_eq!(span_of(&src, &prev), Some((18, 19)));

        // Interior span from odd start (3) to odd tail (19)
        src[3] = 0x0102_0304;
        assert_eq!(span_of(&src, &prev), Some((3, 19)));
        src[18] = prev[18];

        // Span from odd start (3) to even end (12 -> pixel 11 changed)
        src[11] = 0x5566_7788;
        assert_eq!(span_of(&src, &prev), Some((3, 12)));
    }

    const fn dmg_rect(x: i32, y: i32, width: i32, height: i32) -> FrameDamageRect {
        FrameDamageRect {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn frame_damage_accumulator_tracks_tight_rects_merges_bands_and_handles_clean_frames() {
        let (_, clean_count) = FrameDamageAccumulator::new(1280, 720).finish();
        assert_eq!(clean_count, 0);

        let mut acc = FrameDamageAccumulator::new(1280, 720);
        acc.record_row_span(4, 100, 140);
        acc.record_row_span(18, 96, 150);
        acc.record_row_span(400, 900, 920);
        let (rects, count) = acc.finish();
        assert_eq!(count, 2);
        assert_eq!(rects[0], dmg_rect(96, 0, 54, 32));
        assert_eq!(rects[1], dmg_rect(900, 400, 20, 16));
    }

    #[test]
    fn render_backend_kind_maps_virtio_gpu_and_swgl_fallbacks() {
        assert_eq!(RenderBackendKind::from_raw(0), RenderBackendKind::Swgl);
        assert_eq!(RenderBackendKind::from_raw(1), RenderBackendKind::Swgl);
        assert_eq!(
            RenderBackendKind::from_raw(3),
            RenderBackendKind::VirtioGpu2d
        );
        assert!(RenderBackendKind::VirtioGpu2d.has_hardware_scanout());
        assert!(!RenderBackendKind::VirtioGpu2d.has_hardware_3d());
        assert_eq!(
            RenderBackendKind::from_raw(4),
            RenderBackendKind::VirtioGpuVirgl
        );
        assert!(RenderBackendKind::VirtioGpuVirgl.has_hardware_3d());
        assert_eq!(
            RenderBackendKind::from_raw(5),
            RenderBackendKind::VirtioGpuVenus
        );
        assert!(RenderBackendKind::VirtioGpuVenus.has_hardware_3d());
        assert_eq!(detect_active_render_backend(), RenderBackendKind::Swgl);
    }

    #[test]
    fn frame_damage_to_virgl_rects_filters_invalid_and_preserves_bounds() {
        let input = [
            dmg_rect(-1, 0, 10, 10),
            dmg_rect(4, 8, 0, 12),
            dmg_rect(10, 20, 64, 32),
        ];
        let (out, count) = frame_damage_to_virgl_rects(&input);
        assert_eq!(count, 1);
        assert_eq!(out[0], crate::virgl_gl::VirglRect::new(10, 20, 64, 32));
    }

    #[test]
    fn virgl_backing_sync_copies_composited_child_webview_spans() {
        let child_dmg = [dmg_rect(2, 1, 3, 2)];
        let (m0, s0) = compute_virgl_sync_rect(&child_dmg, false, None, 8, 4).expect("first sync");
        assert_eq!(m0, crate::virgl_gl::VirglRect::new(2, 1, 3, 2));
        assert_eq!(s0, crate::virgl_gl::VirglRect::new(0, 0, 8, 4));
        let next_dmg = [dmg_rect(6, 2, 2, 2)];
        let (m1, s1) = compute_virgl_sync_rect(&next_dmg, true, Some(m0), 8, 4).expect("next sync");
        assert_eq!(m1, crate::virgl_gl::VirglRect::new(6, 2, 2, 2));
        assert_eq!(s1, crate::virgl_gl::VirglRect::new(2, 1, 6, 3));

        // Padded framebuffer (`pitch = 40` for `w = 8`) containing composited child pixels at `(2..5, 1..3)`.
        let mut fb = vec![0x11u8; 4 * 40];
        for y in 1..3usize {
            for x in 2..5usize {
                fb[y * 40 + x * 4..y * 40 + x * 4 + 4].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xFF]);
            }
        }
        let mut backing = vec![0u8; 8 * 4 * 4];
        let copied =
            unsafe { copy_fb_rect_to_virgl_backing(fb.as_ptr(), 8, 4, 40, &mut backing, 8, 4, m0) };
        assert!(copied);
        assert_eq!(&backing[32 + 8..32 + 12], &[0xAA, 0xBB, 0xCC, 0xFF]);
        assert_eq!(&backing[64 + 16..64 + 20], &[0xAA, 0xBB, 0xCC, 0xFF]);
        assert_eq!(&backing[0..4], &[0, 0, 0, 0]);
    }
}
