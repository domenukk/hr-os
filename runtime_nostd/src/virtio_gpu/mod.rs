//! Modern OASIS VirtIO 1.2 GPU kernel driver (`0x1AF4:0x1050`) with double-buffered zero-copy
//! scanout presentation, tight dirty-rectangle flushes, Gallium/Virgl3D hardware rendering,
//! Venus/blob discovery, and per-PID microkernel client isolation.

pub(crate) mod client_table;
pub(crate) mod pci_transport;
pub mod protocol;
pub mod selftest_bench;
pub(crate) mod syscall_handlers;
#[cfg(test)]
mod tests;

pub use selftest_bench::{hr_gpu_bench_report, hr_gpu_selftest_virgl};

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use libhr_common::{
    gpu::{
        GpuBackendKind, Ring3GpuInfo, VirtioGpuBox, VirtioGpuMemEntry, VirtioGpuRect,
        VirtioGpuResourceCreate3d, MAX_RING3_GPU_CMD_BYTES, MAX_RING3_GPU_RESOURCE_BYTES,
        MEM_VIRTIO_GPU_FB_BASE, MEM_VIRTIO_GPU_FB_BUFFER_STRIDE, PIPE_BUFFER, PIPE_MASK_RGBA,
        PIPE_PRIM_TRIANGLES, PIPE_TEXTURE_2D, VIRGL_BIND_RENDER_TARGET, VIRGL_BIND_SAMPLER_VIEW,
        VIRGL_BIND_SCANOUT, VIRGL_BIND_VERTEX_BUFFER, VIRGL_OBJECT_BLEND, VIRGL_OBJECT_DSA,
        VIRGL_OBJECT_RASTERIZER, VIRGL_OBJECT_SHADER, VIRGL_OBJECT_SURFACE,
        VIRGL_OBJECT_VERTEX_ELEMENTS, VIRGL_SHADER_FRAGMENT, VIRGL_SHADER_VERTEX,
        VIRTIO_GPU_CAPSET_VENUS, VIRTIO_GPU_CAPSET_VIRGL, VIRTIO_GPU_CAPSET_VIRGL2,
        VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
        VIRTIO_GPU_FORMAT_R32G32B32A32_FLOAT, VIRTIO_GPU_FORMAT_R8_UNORM,
        VIRTIO_GPU_F_CONTEXT_INIT, VIRTIO_GPU_F_RESOURCE_BLOB, VIRTIO_GPU_F_VIRGL,
    },
    syscall::{EFAULT, EINVAL, ENODEV, ENOSYS},
};

use client_table::{
    GpuClientTable, KERNEL_SCANOUT_BACK_RES_ID, KERNEL_SCANOUT_FRONT_RES_ID,
    KERNEL_SELFTEST_CTX_ID, KERNEL_SELFTEST_RT_RES_ID, KERNEL_SELFTEST_VBO_RES_ID,
};
use pci_transport::{PciVirtioTransport, VirtioTransport};
use protocol::{Transfer3dParams, VirglCmdBuilder, VirglVertexElement};

const DEFAULT_SCANOUT_WIDTH: u32 = 800;
const DEFAULT_SCANOUT_HEIGHT: u32 = 600;
const MIN_SCANOUT_WIDTH: u32 = 320;
const MAX_SCANOUT_WIDTH: u32 = 1920;
const MIN_SCANOUT_HEIGHT: u32 = 200;
const MAX_SCANOUT_HEIGHT: u32 = 1080;
const MAX_DISCOVERED_CAPSETS: usize = 16;

pub(super) const SELFTEST_TEX_DIM: u32 = 64;
pub(super) const SELFTEST_TEX_PIXELS: usize =
    (SELFTEST_TEX_DIM as usize) * (SELFTEST_TEX_DIM as usize);
const SELFTEST_TEX_BYTES: usize = SELFTEST_TEX_PIXELS * 4;
pub(super) const SELFTEST_SENTINEL: u32 = 0xDEAD_BEEF;
pub(super) const SELFTEST_VBO_FLOATS: usize = 24;
const SELFTEST_VBO_BYTES: usize = SELFTEST_VBO_FLOATS * 4;

const DESKTOP_SKY_COLOR: u32 = 0x003A_6EA5;
const DESKTOP_TASKBAR_COLOR: u32 = 0x0024_5EDB;
const DESKTOP_START_COLOR: u32 = 0x003C_9A2E;
const DESKTOP_TASKBAR_HEIGHT: u32 = 30;
const DESKTOP_START_WIDTH: u32 = 96;

const SELFTEST_VS_TGSI: &str = "\
VERT
DCL IN[0]
DCL IN[1]
DCL OUT[0], POSITION
DCL OUT[1], COLOR
  0: MOV OUT[0], IN[0]
  1: MOV OUT[1], IN[1]
  2: END
";

const SELFTEST_FS_TGSI: &str = "\
FRAG
DCL IN[0], COLOR, LINEAR
DCL OUT[0], COLOR
  0: MOV OUT[0], IN[0]
  1: END
";

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CapsetRecord {
    pub capset_id: u32,
    pub max_version: u32,
    pub max_size: u32,
}

/// Complete driver state parameterized over [`VirtioTransport`] for hardware & host mock testing.
pub(crate) struct VirtioGpuManager<T: VirtioTransport> {
    pub(crate) transport: T,
    pub(crate) backend: GpuBackendKind,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) num_scanouts: u32,
    pub(crate) capsets: Vec<CapsetRecord>,
    pub(crate) capset_mask: u64,
    pub(crate) front_buf_idx: usize,
    pub(crate) scanout_addrs: [u64; 2],
    pub(crate) scanout_res_ids: [u32; 2],
    pub(crate) scanout0_client_res: Option<u32>,
    pub(crate) next_fence_id: u64,
    pub(crate) last_completed_fence: u64,
    pub(crate) clients: GpuClientTable,
}

impl<T: VirtioTransport> VirtioGpuManager<T> {
    pub(crate) fn init_with_scanouts(
        mut transport: T,
        front_addr: u64,
        back_addr: u64,
    ) -> Result<Self, i64> {
        let features = transport.negotiated_features();
        let cfg = transport.device_config();
        let num_scanouts = cfg.num_scanouts.max(1);
        let num_capsets = (cfg.num_capsets as usize).min(MAX_DISCOVERED_CAPSETS);

        let mut capsets = Vec::with_capacity(num_capsets);
        let mut capset_mask = 0u64;
        for idx in 0..num_capsets {
            match protocol::get_capset_info(&mut transport, idx as u32) {
                Ok(info) => {
                    if info.capset_id < 64 {
                        capset_mask |= 1u64 << info.capset_id;
                    }
                    capsets.push(CapsetRecord {
                        capset_id: info.capset_id,
                        max_version: info.capset_max_version,
                        max_size: info.capset_max_size,
                    });
                }
                Err(err) => log_gpu_err("get_capset_info", err),
            }
        }

        let has_virgl = (features & VIRTIO_GPU_F_VIRGL) != 0;
        let has_venus = (features & VIRTIO_GPU_F_CONTEXT_INIT) != 0
            && (features & VIRTIO_GPU_F_RESOURCE_BLOB) != 0
            && (capset_mask & (1u64 << VIRTIO_GPU_CAPSET_VENUS)) != 0;
        let backend = if has_venus {
            GpuBackendKind::VirtioGpuVenus
        } else if has_virgl {
            GpuBackendKind::VirtioGpuVirgl
        } else {
            GpuBackendKind::VirtioGpu2d
        };

        let (width, height) = match protocol::get_display_info(&mut transport) {
            Ok(disp) => {
                let mut chosen = (DEFAULT_SCANOUT_WIDTH, DEFAULT_SCANOUT_HEIGHT);
                for pm in &disp.pmodes {
                    if pm.enabled != 0 && pm.r.width > 0 && pm.r.height > 0 {
                        chosen = (
                            pm.r.width.clamp(MIN_SCANOUT_WIDTH, MAX_SCANOUT_WIDTH),
                            pm.r.height.clamp(MIN_SCANOUT_HEIGHT, MAX_SCANOUT_HEIGHT),
                        );
                        break;
                    }
                }
                chosen
            }
            Err(err) => {
                log_gpu_err("get_display_info", err);
                (DEFAULT_SCANOUT_WIDTH, DEFAULT_SCANOUT_HEIGHT)
            }
        };

        let mut mgr = Self {
            transport,
            backend,
            width,
            height,
            num_scanouts,
            capsets,
            capset_mask,
            front_buf_idx: 0,
            scanout_addrs: [front_addr, back_addr],
            scanout_res_ids: [KERNEL_SCANOUT_FRONT_RES_ID, KERNEL_SCANOUT_BACK_RES_ID],
            scanout0_client_res: None,
            next_fence_id: 1,
            last_completed_fence: 0,
            clients: GpuClientTable::new(),
        };
        mgr.create_double_buffered_scanouts(width, height)?;
        Ok(mgr)
    }

    pub(crate) fn alloc_fence(&mut self) -> u64 {
        let id = self.next_fence_id;
        self.next_fence_id = self.next_fence_id.wrapping_add(1).max(1);
        id
    }

    pub(crate) fn mark_fence_completed(&mut self, fence_id: u64) {
        if fence_id > self.last_completed_fence {
            self.last_completed_fence = fence_id;
        }
    }

    #[inline]
    pub(crate) fn active_front_addr(&self) -> u64 {
        self.scanout_addrs[self.front_buf_idx]
    }

    #[inline]
    pub(crate) fn active_back_addr(&self) -> u64 {
        self.scanout_addrs[self.front_buf_idx ^ 1]
    }

    #[inline]
    pub(crate) fn active_front_res_id(&self) -> u32 {
        self.scanout_res_ids[self.front_buf_idx]
    }

    pub(crate) fn info(&self) -> Ring3GpuInfo {
        Ring3GpuInfo {
            backend: self.backend as u32,
            width: self.width,
            height: self.height,
            num_scanouts: self.num_scanouts,
            num_capsets: self.capsets.len() as u32,
            max_cmd_bytes: MAX_RING3_GPU_CMD_BYTES as u32,
            features: self.transport.negotiated_features(),
            capset_mask: self.capset_mask,
            last_completed_fence: self.last_completed_fence,
            active_scanout_res_id: self.active_front_res_id(),
            double_buffered: 1,
        }
    }

    fn create_double_buffered_scanouts(&mut self, width: u32, height: u32) -> Result<(), i64> {
        let byte_len = u64::from(width)
            .checked_mul(u64::from(height))
            .and_then(|px| px.checked_mul(4))
            .ok_or(-EINVAL)?;
        if byte_len > MEM_VIRTIO_GPU_FB_BUFFER_STRIDE as u64 {
            return Err(-EINVAL);
        }
        let len_u32 = byte_len as u32;
        for slot in 0..2 {
            let res_id = self.scanout_res_ids[slot];
            let addr = self.scanout_addrs[slot];
            protocol::resource_create_2d(
                &mut self.transport,
                res_id,
                VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
                width,
                height,
            )?;
            let entry = [VirtioGpuMemEntry {
                addr,
                length: len_u32,
                padding: 0,
            }];
            protocol::resource_attach_backing(&mut self.transport, res_id, &entry)?;
        }
        let full = VirtioGpuRect {
            x: 0,
            y: 0,
            width,
            height,
        };
        let front_res_id = self.active_front_res_id();
        protocol::set_scanout(&mut self.transport, 0, front_res_id, full)?;
        Ok(())
    }

    pub(crate) fn resize_scanouts(&mut self, width: u32, height: u32) -> Result<(), i64> {
        if !(MIN_SCANOUT_WIDTH..=MAX_SCANOUT_WIDTH).contains(&width)
            || !(MIN_SCANOUT_HEIGHT..=MAX_SCANOUT_HEIGHT).contains(&height)
        {
            return Err(-EINVAL);
        }
        if width == self.width && height == self.height {
            return Ok(());
        }
        let empty = VirtioGpuRect::default();
        log_gpu_result(
            "resize.set_scanout",
            protocol::set_scanout(&mut self.transport, 0, 0, empty),
        );
        for res_id in self.scanout_res_ids {
            log_gpu_result(
                "resize.detach_backing",
                protocol::resource_detach_backing(&mut self.transport, res_id),
            );
            log_gpu_result(
                "resize.unref",
                protocol::resource_unref(&mut self.transport, res_id),
            );
        }
        self.width = width;
        self.height = height;
        self.front_buf_idx = 0;
        self.scanout0_client_res = None;
        self.create_double_buffered_scanouts(width, height)?;
        self.flush_rect(0, 0, width, height)
    }

    /// Flushes a clamped dirty rectangle on the active front scanout resource.
    pub(crate) fn flush_rect(
        &mut self,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<(), i64> {
        if width == 0 || height == 0 || x >= self.width || y >= self.height {
            return Ok(());
        }
        let w = width.min(self.width - x);
        let h = height.min(self.height - y);
        let rect = VirtioGpuRect {
            x,
            y,
            width: w,
            height: h,
        };
        let offset = (u64::from(y) * u64::from(self.width) + u64::from(x)) * 4;
        let res_id = self.active_front_res_id();
        protocol::transfer_to_host_2d(&mut self.transport, res_id, rect, offset, 0)?;
        let fence_id = self.alloc_fence();
        protocol::resource_flush(&mut self.transport, res_id, rect, fence_id)?;
        self.mark_fence_completed(fence_id);
        Ok(())
    }

    /// Atomically swaps front and back scanout buffers transferring only the dirty sub-rectangle
    /// `(x, y, width, height)` (`0x0` defaults to full surface) and returns the new front address.
    pub(crate) fn page_flip_rect(
        &mut self,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<u64, i64> {
        let next_idx = self.front_buf_idx ^ 1;
        let next_res_id = self.scanout_res_ids[next_idx];
        let full = VirtioGpuRect {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        };
        let (dirty, offset) = if width == 0 || height == 0 {
            (full, 0u64)
        } else {
            let cx = x.min(self.width.saturating_sub(1));
            let cy = y.min(self.height.saturating_sub(1));
            let cw = width.min(self.width.saturating_sub(cx)).max(1);
            let ch = height.min(self.height.saturating_sub(cy)).max(1);
            let off = (u64::from(cy) * u64::from(self.width) + u64::from(cx)) * 4;
            (
                VirtioGpuRect {
                    x: cx,
                    y: cy,
                    width: cw,
                    height: ch,
                },
                off,
            )
        };
        protocol::transfer_to_host_2d(&mut self.transport, next_res_id, dirty, offset, 0)?;
        protocol::set_scanout(&mut self.transport, 0, next_res_id, full)?;
        let fence_id = self.alloc_fence();
        protocol::resource_flush(&mut self.transport, next_res_id, dirty, fence_id)?;
        self.mark_fence_completed(fence_id);
        self.front_buf_idx = next_idx;
        self.scanout0_client_res = None;
        Ok(self.scanout_addrs[next_idx])
    }

    /// Atomically swaps front and back scanout buffers (`TRANSFER_TO_HOST_2D` + `SET_SCANOUT` +
    /// `RESOURCE_FLUSH`) and returns the newly promoted front buffer address.
    pub(crate) fn page_flip(&mut self) -> Result<u64, i64> {
        self.page_flip_rect(0, 0, self.width, self.height)
    }

    /// Zero-copy dirty-rect present fast path when `src_addr` already points to an attached
    /// kernel DMA scanout buffer (front -> direct flush; back -> dirty page-flip).
    pub(crate) fn present_direct_rect(
        &mut self,
        src_addr: u64,
        x: u32,
        y: u32,
        width: u32,
        height: u32,
    ) -> Result<Option<u64>, i64> {
        if src_addr == self.active_front_addr() {
            self.flush_rect(x, y, width, height)?;
            return Ok(Some(src_addr));
        }
        if src_addr == self.active_back_addr() {
            let new_front = self.page_flip_rect(x, y, width, height)?;
            return Ok(Some(new_front));
        }
        Ok(None)
    }

    /// Executes a real Gallium/Virgl3D shader draw + `TRANSFER_FROM_HOST_3D` pixel readback
    /// against `rt_buf` and `vbo_buf`, returning `(corner_bgra, center_bgra, fence_id)`.
    pub(crate) fn run_virgl_triangle_selftest(
        &mut self,
        rt_buf: &mut [u32; SELFTEST_TEX_PIXELS],
        vbo_buf: &mut [f32; SELFTEST_VBO_FLOATS],
    ) -> Result<(u32, u32, u64), i64> {
        if !self.backend.has_3d() {
            return Err(-ENOSYS);
        }
        rt_buf.fill(SELFTEST_SENTINEL);
        // 3 vertices × (vec4 position, vec4 color) -> RGB interpolated triangle covering center.
        *vbo_buf = [
            -0.8, -0.8, 0.0, 1.0, 1.0, 0.0, 0.0, 1.0, // Red
            0.8, -0.8, 0.0, 1.0, 0.0, 1.0, 0.0, 1.0, // Green
            0.0, 0.8, 0.0, 1.0, 0.0, 0.0, 1.0, 1.0, // Blue
        ];
        let vbo_bytes = unsafe {
            core::slice::from_raw_parts(vbo_buf.as_ptr().cast::<u8>(), SELFTEST_VBO_BYTES)
        };

        let ctx_init = (self.transport.negotiated_features() & VIRTIO_GPU_F_CONTEXT_INIT) != 0;
        let preferred_capset = if (self.capset_mask & (1u64 << VIRTIO_GPU_CAPSET_VIRGL2)) != 0 {
            VIRTIO_GPU_CAPSET_VIRGL2
        } else {
            VIRTIO_GPU_CAPSET_VIRGL
        };

        protocol::ctx_create(
            &mut self.transport,
            KERNEL_SELFTEST_CTX_ID,
            preferred_capset,
            ctx_init,
            b"hros-virgl-selftest",
        )?;

        let run_res = (|| -> Result<(u32, u32, u64), i64> {
            protocol::resource_create_3d(
                &mut self.transport,
                VirtioGpuResourceCreate3d {
                    hdr: Default::default(),
                    resource_id: KERNEL_SELFTEST_RT_RES_ID,
                    target: PIPE_TEXTURE_2D,
                    format: VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
                    bind: VIRGL_BIND_RENDER_TARGET | VIRGL_BIND_SAMPLER_VIEW | VIRGL_BIND_SCANOUT,
                    width: SELFTEST_TEX_DIM,
                    height: SELFTEST_TEX_DIM,
                    depth: 1,
                    array_size: 1,
                    last_level: 0,
                    nr_samples: 0,
                    flags: 0,
                    padding: 0,
                },
            )?;
            protocol::resource_attach_backing(
                &mut self.transport,
                KERNEL_SELFTEST_RT_RES_ID,
                &[VirtioGpuMemEntry {
                    addr: rt_buf.as_mut_ptr() as usize as u64,
                    length: SELFTEST_TEX_BYTES as u32,
                    padding: 0,
                }],
            )?;
            protocol::ctx_attach_resource(
                &mut self.transport,
                KERNEL_SELFTEST_CTX_ID,
                KERNEL_SELFTEST_RT_RES_ID,
            )?;

            protocol::resource_create_3d(
                &mut self.transport,
                VirtioGpuResourceCreate3d {
                    hdr: Default::default(),
                    resource_id: KERNEL_SELFTEST_VBO_RES_ID,
                    target: PIPE_BUFFER,
                    format: VIRTIO_GPU_FORMAT_R8_UNORM,
                    bind: VIRGL_BIND_VERTEX_BUFFER,
                    width: SELFTEST_VBO_BYTES as u32,
                    height: 1,
                    depth: 1,
                    array_size: 1,
                    last_level: 0,
                    nr_samples: 0,
                    flags: 0,
                    padding: 0,
                },
            )?;
            protocol::resource_attach_backing(
                &mut self.transport,
                KERNEL_SELFTEST_VBO_RES_ID,
                &[VirtioGpuMemEntry {
                    addr: vbo_buf.as_mut_ptr() as usize as u64,
                    length: SELFTEST_VBO_BYTES as u32,
                    padding: 0,
                }],
            )?;
            protocol::ctx_attach_resource(
                &mut self.transport,
                KERNEL_SELFTEST_CTX_ID,
                KERNEL_SELFTEST_VBO_RES_ID,
            )?;

            let mut cmds = VirglCmdBuilder::new();
            cmds.create_blend(1, false, PIPE_MASK_RGBA);
            cmds.bind_object(1, VIRGL_OBJECT_BLEND);
            cmds.create_rasterizer(2, true, false, true);
            cmds.bind_object(2, VIRGL_OBJECT_RASTERIZER);
            cmds.create_dsa(3, false);
            cmds.bind_object(3, VIRGL_OBJECT_DSA);
            cmds.create_surface(
                4,
                KERNEL_SELFTEST_RT_RES_ID,
                VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
                0,
                0,
            );
            cmds.set_framebuffer_state(0, &[4]);
            cmds.set_viewport_state(SELFTEST_TEX_DIM, SELFTEST_TEX_DIM);
            cmds.create_shader_tgsi(5, VIRGL_SHADER_VERTEX, SELFTEST_VS_TGSI, 256);
            cmds.create_shader_tgsi(6, VIRGL_SHADER_FRAGMENT, SELFTEST_FS_TGSI, 256);
            cmds.bind_shader(5, VIRGL_SHADER_VERTEX);
            cmds.bind_shader(6, VIRGL_SHADER_FRAGMENT);
            cmds.create_vertex_elements(
                7,
                &[
                    VirglVertexElement {
                        src_offset: 0,
                        instance_divisor: 0,
                        vertex_buffer_index: 0,
                        src_format: VIRTIO_GPU_FORMAT_R32G32B32A32_FLOAT,
                    },
                    VirglVertexElement {
                        src_offset: 16,
                        instance_divisor: 0,
                        vertex_buffer_index: 0,
                        src_format: VIRTIO_GPU_FORMAT_R32G32B32A32_FLOAT,
                    },
                ],
            );
            cmds.bind_object(7, VIRGL_OBJECT_VERTEX_ELEMENTS);
            cmds.resource_inline_write_buffer(KERNEL_SELFTEST_VBO_RES_ID, 0, vbo_bytes);
            cmds.set_vertex_buffers(32, 0, KERNEL_SELFTEST_VBO_RES_ID);
            // Dark navy clear so interpolated RGB triangle stands out unmistakably.
            cmds.clear_color(0.05, 0.08, 0.16, 1.0);
            cmds.draw_vbo(0, 3, PIPE_PRIM_TRIANGLES);
            cmds.destroy_object(7, VIRGL_OBJECT_VERTEX_ELEMENTS);
            cmds.destroy_object(6, VIRGL_OBJECT_SHADER);
            cmds.destroy_object(5, VIRGL_OBJECT_SHADER);
            cmds.destroy_object(4, VIRGL_OBJECT_SURFACE);
            cmds.destroy_object(3, VIRGL_OBJECT_DSA);
            cmds.destroy_object(2, VIRGL_OBJECT_RASTERIZER);
            cmds.destroy_object(1, VIRGL_OBJECT_BLEND);

            let draw_fence = self.alloc_fence();
            protocol::submit_3d(
                &mut self.transport,
                KERNEL_SELFTEST_CTX_ID,
                cmds.as_bytes(),
                draw_fence,
            )?;
            self.mark_fence_completed(draw_fence);

            let read_fence = self.alloc_fence();
            protocol::transfer_3d(
                &mut self.transport,
                false,
                Transfer3dParams {
                    ctx_id: KERNEL_SELFTEST_CTX_ID,
                    resource_id: KERNEL_SELFTEST_RT_RES_ID,
                    box_: VirtioGpuBox {
                        x: 0,
                        y: 0,
                        z: 0,
                        w: SELFTEST_TEX_DIM,
                        h: SELFTEST_TEX_DIM,
                        d: 1,
                    },
                    offset: 0,
                    level: 0,
                    stride: SELFTEST_TEX_DIM * 4,
                    layer_stride: SELFTEST_TEX_BYTES as u32,
                    fence_id: read_fence,
                },
            )?;
            self.mark_fence_completed(read_fence);

            let corner = unsafe {
                core::ptr::read_volatile(rt_buf.as_ptr().add((2 * SELFTEST_TEX_DIM + 2) as usize))
            };
            let center = unsafe {
                core::ptr::read_volatile(rt_buf.as_ptr().add((32 * SELFTEST_TEX_DIM + 32) as usize))
            };
            Ok((corner, center, read_fence))
        })();

        // Always reclaim temporary self-test resources and context.
        for res_id in [KERNEL_SELFTEST_VBO_RES_ID, KERNEL_SELFTEST_RT_RES_ID] {
            log_gpu_result(
                "selftest.ctx_detach",
                protocol::ctx_detach_resource(&mut self.transport, KERNEL_SELFTEST_CTX_ID, res_id),
            );
            log_gpu_result(
                "selftest.detach_backing",
                protocol::resource_detach_backing(&mut self.transport, res_id),
            );
            log_gpu_result(
                "selftest.unref",
                protocol::resource_unref(&mut self.transport, res_id),
            );
        }
        log_gpu_result(
            "selftest.ctx_destroy",
            protocol::ctx_destroy(&mut self.transport, KERNEL_SELFTEST_CTX_ID),
        );

        run_res
    }

    pub(crate) fn restore_kernel_scanout0_if_bound(&mut self, res_id: u32) {
        if self.scanout0_client_res != Some(res_id) {
            return;
        }
        self.scanout0_client_res = None;
        let front_id = self.active_front_res_id();
        let full = VirtioGpuRect {
            x: 0,
            y: 0,
            width: self.width,
            height: self.height,
        };
        log_gpu_result(
            "restore.set_scanout",
            protocol::set_scanout(&mut self.transport, 0, front_id, full),
        );
        log_gpu_result(
            "restore.resource_flush",
            protocol::resource_flush(&mut self.transport, front_id, full, 0),
        );
    }

    pub(crate) fn cleanup_pid(&mut self, pid: u64) {
        let (resources, contexts) = self.clients.take_pid_objects(pid);
        for res in resources {
            self.restore_kernel_scanout0_if_bound(res.res_id);
            if let Some(ctx_id) = res.attached_ctx_id {
                log_gpu_result(
                    "cleanup.ctx_detach",
                    protocol::ctx_detach_resource(&mut self.transport, ctx_id, res.res_id),
                );
            }
            if res.has_backing {
                log_gpu_result(
                    "cleanup.detach_backing",
                    protocol::resource_detach_backing(&mut self.transport, res.res_id),
                );
            }
            log_gpu_result(
                "cleanup.unref",
                protocol::resource_unref(&mut self.transport, res.res_id),
            );
            crate::paging::mmio_dma::unpin_dma_frames(&res.pinned_frames);
        }
        for ctx_id in contexts {
            log_gpu_result(
                "cleanup.ctx_destroy",
                protocol::ctx_destroy(&mut self.transport, ctx_id),
            );
        }
    }
}

// ─── Global Locked Kernel Driver Instance ────────────────────────────────────

static GPU_LOCK: AtomicBool = AtomicBool::new(false);
static GPU_ACTIVE: AtomicBool = AtomicBool::new(false);
static GPU_NONFATAL_ERR_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static mut GPU_MANAGER: Option<VirtioGpuManager<PciVirtioTransport>> = None;

#[inline]
pub(crate) fn log_gpu_err(op: &str, err: i64) {
    GPU_NONFATAL_ERR_COUNT.fetch_add(1, Ordering::Relaxed);
    serial_write_str("[HROS-GPU] ");
    serial_write_str(op);
    serial_write_str(" err=");
    crate::hw_io::print_num_serial(err);
    serial_write_str("\r\n");
}

#[inline]
pub(crate) fn log_gpu_result<T>(op: &str, res: Result<T, i64>) {
    if let Err(err) = res {
        log_gpu_err(op, err);
    }
}

pub(crate) unsafe fn with_gpu_locked<R>(
    f: impl FnOnce(&mut Option<VirtioGpuManager<PciVirtioTransport>>) -> R,
) -> R {
    while GPU_LOCK.load(Ordering::Relaxed) || GPU_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
    let slot = crate::static_mut(&raw mut GPU_MANAGER);
    let out = f(slot);
    GPU_ACTIVE.store(slot.is_some(), Ordering::Release);
    GPU_LOCK.store(false, Ordering::Release);
    out
}

pub(crate) fn serial_write_str(s: &str) {
    for b in s.bytes() {
        crate::hw_io::serial_putchar(b);
    }
}

pub(super) fn serial_write_u64(val: u64) {
    let mut buf = [0u8; 24];
    let mut n = val;
    let mut pos = buf.len();
    if n == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while n > 0 {
            pos -= 1;
            buf[pos] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    for &b in &buf[pos..] {
        crate::hw_io::serial_putchar(b);
    }
}

pub(crate) fn serial_write_hex(val: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    serial_write_str("0x");
    let mut started = false;
    for shift in (0..16).rev() {
        let nib = ((val >> (shift * 4)) & 0xF) as usize;
        if nib != 0 || started || shift == 0 {
            started = true;
            crate::hw_io::serial_putchar(HEX[nib]);
        }
    }
}

unsafe fn paint_initial_desktop_surface(fb_addr: u64, width: u32, height: u32) {
    let sky_h = height.saturating_sub(DESKTOP_TASKBAR_HEIGHT);
    let ptr = fb_addr as *mut u32;
    let w = width as usize;
    for y in 0..(height as usize) {
        let row = ptr.add(y * w);
        if (y as u32) < sky_h {
            for x in 0..w {
                core::ptr::write_volatile(row.add(x), DESKTOP_SKY_COLOR);
            }
        } else {
            let start_w = (DESKTOP_START_WIDTH as usize).min(w);
            for x in 0..start_w {
                core::ptr::write_volatile(row.add(x), DESKTOP_START_COLOR);
            }
            for x in start_w..w {
                core::ptr::write_volatile(row.add(x), DESKTOP_TASKBAR_COLOR);
            }
        }
    }
}

/// Returns `true` if a live modern VirtIO-GPU device is active (lock-free atomic load).
#[inline]
pub(crate) fn is_active() -> bool {
    GPU_ACTIVE.load(Ordering::Acquire)
}

/// Flushes a dirty scanout rectangle when VirtIO-GPU is active (no-op otherwise).
pub(crate) fn flush_dirty_rect_if_active(x: u32, y: u32, width: u32, height: u32) {
    if is_active() {
        unsafe {
            with_gpu_locked(|slot| {
                if let Some(mgr) = slot.as_mut() {
                    log_gpu_result("flush_dirty_rect", mgr.flush_rect(x, y, width, height));
                }
            });
        }
    }
}

/// Resizes VirtIO-GPU scanouts when `hr_fb_set_mode` is called on an active VirtIO-GPU.
pub(crate) fn resize_if_active(width: u32, height: u32) -> Result<(), i64> {
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| {
            if let Some(mgr) = slot.as_mut() {
                mgr.resize_scanouts(width, height)
            } else {
                Ok(())
            }
        })
    }
}

/// Returns active VirtIO-GPU `(front_addr, width, height)` if initialized.
pub(crate) fn active_geometry() -> Option<(u64, u32, u32)> {
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| {
            slot.as_ref()
                .map(|m| (m.active_front_addr(), m.width, m.height))
        })
    }
}

/// Releases all GPU contexts, resources, and pinned scatter-gather DMA frames owned by `pid`.
pub(crate) fn cleanup_pid(pid: u64) {
    if pid == 0 {
        return;
    }
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| {
            if let Some(mgr) = slot.as_mut() {
                mgr.cleanup_pid(pid);
            }
        });
    }
}

// ─── Public C FFI (Used by `.hr` Kernel, Shell, Framebuffer & `gpu_drv`) ─────

/// Probes and initializes the modern VirtIO-GPU device (`0x1AF4:0x1050`).
/// Returns `GpuBackendKind as i64` (`>= 3` on success) or `0` when no VirtIO-GPU is attached.
///
/// # Safety
/// Must be invoked at supervisor privilege with paging enabled.
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_init() -> i64 {
    with_gpu_locked(|slot| {
        if let Some(existing) = slot.as_ref() {
            return existing.backend as i64;
        }
        let Some(transport) = PciVirtioTransport::probe_and_init() else {
            return 0;
        };
        let bdf = transport.bdf;
        let shm = transport.shm_region();
        let front_addr = MEM_VIRTIO_GPU_FB_BASE as u64;
        let back_addr = (MEM_VIRTIO_GPU_FB_BASE + MEM_VIRTIO_GPU_FB_BUFFER_STRIDE) as u64;
        let mut mgr = match VirtioGpuManager::init_with_scanouts(transport, front_addr, back_addr) {
            Ok(m) => m,
            Err(err) => {
                serial_write_str("[HROS-GPU] init_with_scanouts err=");
                crate::hw_io::print_num_serial(err);
                serial_write_str("\r\n");
                return 0;
            }
        };
        paint_initial_desktop_surface(front_addr, mgr.width, mgr.height);
        paint_initial_desktop_surface(back_addr, mgr.width, mgr.height);
        let init_w = mgr.width;
        let init_h = mgr.height;
        log_gpu_result("init.flush_rect", mgr.flush_rect(0, 0, init_w, init_h));

        let backend = mgr.backend as i64;
        let features = mgr.transport.negotiated_features();
        let (capsets, capset_mask) = (mgr.capsets.len() as u64, mgr.capset_mask);
        *slot = Some(mgr);

        serial_write_str("[HROS-GPU] init backend=");
        serial_write_u64(backend as u64);
        serial_write_str(" bdf=");
        serial_write_u64(u64::from(bdf.0));
        serial_write_str(":");
        serial_write_u64(u64::from(bdf.1));
        serial_write_str(".");
        serial_write_u64(u64::from(bdf.2));
        serial_write_str(" mode=");
        serial_write_u64(u64::from(init_w));
        serial_write_str("x");
        serial_write_u64(u64::from(init_h));
        serial_write_str(" features=");
        serial_write_hex(features);
        serial_write_str(" capsets=");
        serial_write_u64(capsets);
        serial_write_str(" capset_mask=");
        serial_write_hex(capset_mask);
        if let Some((shm_base, shm_len)) = shm {
            serial_write_str(" shm=");
            serial_write_hex(shm_base);
            serial_write_str("+");
            serial_write_hex(shm_len);
        }
        serial_write_str("\r\n");

        backend
    })
}

/// Returns the active [`GpuBackendKind`] discriminant (`0..=5`).
#[no_mangle]
pub extern "C" fn hr_gpu_backend_kind() -> i64 {
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| match slot.as_ref() {
            Some(m) => m.backend as i64,
            None => {
                if crate::framebuffer::FB.ready {
                    #[cfg(target_arch = "aarch64")]
                    {
                        GpuBackendKind::Ramfb as i64
                    }
                    #[cfg(not(target_arch = "aarch64"))]
                    {
                        GpuBackendKind::BochsVga as i64
                    }
                } else {
                    GpuBackendKind::None as i64
                }
            }
        })
    }
}

macro_rules! gpu_getter {
    ($name:ident, |$m:ident| $expr:expr) => {
        #[no_mangle]
        pub extern "C" fn $name() -> i64 {
            // SAFETY: Serialized by `GPU_LOCK`.
            unsafe { with_gpu_locked(|s| s.as_ref().map_or(0, |$m| $expr)) }
        }
    };
}
gpu_getter!(hr_gpu_width, |m| i64::from(m.width));
gpu_getter!(hr_gpu_height, |m| i64::from(m.height));
gpu_getter!(hr_gpu_features, |m| m.transport.negotiated_features()
    as i64);
gpu_getter!(hr_gpu_capset_mask, |m| m.capset_mask as i64);
gpu_getter!(hr_gpu_num_capsets, |m| m.capsets.len() as i64);
gpu_getter!(hr_gpu_last_fence, |m| m.last_completed_fence as i64);
gpu_getter!(hr_gpu_active_contexts, |m| m.clients.context_count() as i64);
gpu_getter!(hr_gpu_active_resources, |m| m.clients.resource_count()
    as i64);
gpu_getter!(hr_gpu_back_buffer_addr, |m| m.active_back_addr() as i64);

/// Flushes a dirty rectangle on the active VirtIO-GPU scanout. Returns `0` or negative errno.
#[no_mangle]
pub extern "C" fn hr_gpu_flush_rect(x: i64, y: i64, width: i64, height: i64) -> i64 {
    if x < 0 || y < 0 || width < 0 || height < 0 {
        return -EINVAL;
    }
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| match slot.as_mut() {
            Some(mgr) => mgr
                .flush_rect(x as u32, y as u32, width as u32, height as u32)
                .map_or_else(|e| e, |()| 0),
            None => -ENODEV,
        })
    }
}

/// Atomically swaps front/back VirtIO-GPU scanout buffers and updates `FB.addr`.
#[no_mangle]
pub extern "C" fn hr_gpu_page_flip() -> i64 {
    hr_gpu_page_flip_rect(0, 0, 0, 0)
}

/// Atomically swaps front/back VirtIO-GPU scanout buffers transferring only `(x, y, width, height)`.
#[no_mangle]
pub extern "C" fn hr_gpu_page_flip_rect(x: i64, y: i64, width: i64, height: i64) -> i64 {
    if x < 0 || y < 0 || width < 0 || height < 0 {
        return -EINVAL;
    }
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| match slot.as_mut() {
            Some(mgr) => {
                match mgr.page_flip_rect(x as u32, y as u32, width as u32, height as u32) {
                    Ok(new_front) => {
                        crate::framebuffer::FB.addr = new_front;
                        new_front as i64
                    }
                    Err(e) => e,
                }
            }
            None => -ENODEV,
        })
    }
}

/// Zero-copy direct present fast path for an already-attached DMA scanout address.
/// Returns the active front address (`> 0`), `0` if `src_addr` is not an attached scanout, or `-errno`.
#[no_mangle]
pub extern "C" fn hr_gpu_present_direct_rect(
    src_addr: i64,
    x: i64,
    y: i64,
    width: i64,
    height: i64,
) -> i64 {
    if src_addr <= 0 || x < 0 || y < 0 || width < 0 || height < 0 {
        return -EINVAL;
    }
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| match slot.as_mut() {
            Some(mgr) => {
                match mgr.present_direct_rect(
                    src_addr as u64,
                    x as u32,
                    y as u32,
                    width as u32,
                    height as u32,
                ) {
                    Ok(Some(front)) => {
                        crate::framebuffer::FB.addr = front;
                        front as i64
                    }
                    Ok(None) => 0,
                    Err(e) => e,
                }
            }
            None => -ENODEV,
        })
    }
}

/// Waits for a completed GPU fence ID (`0` on completion, `-errno` otherwise).
#[no_mangle]
pub extern "C" fn hr_gpu_wait_fence(fence_id: u64) -> i64 {
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| match slot.as_ref() {
            Some(mgr) if fence_id <= mgr.last_completed_fence => 0,
            Some(_) => -EINVAL,
            None => -ENODEV,
        })
    }
}

fn destroy_kernel_embedder_gpu_obj(kind: u32, id: u32) -> i64 {
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| match slot.as_mut() {
            Some(mgr) => syscall_handlers::exec_destroy(
                mgr,
                syscall_handlers::KERNEL_EMBEDDER_OWNER_PID,
                libhr_common::gpu::Ring3GpuDestroyReq { kind, id },
            )
            .map_or_else(|e| e, |()| 0),
            None => -ENODEV,
        })
    }
}

/// Destroys a Ring-0 embedder GPU resource (`kind = RESOURCE`).
#[no_mangle]
pub extern "C" fn hr_gpu_destroy_resource(res_id: u32) -> i64 {
    destroy_kernel_embedder_gpu_obj(libhr_common::gpu::GPU_DESTROY_KIND_RESOURCE, res_id)
}

/// Destroys a Ring-0 embedder GPU context (`kind = CONTEXT`).
#[no_mangle]
pub extern "C" fn hr_gpu_destroy_ctx(ctx_id: u32) -> i64 {
    destroy_kernel_embedder_gpu_obj(libhr_common::gpu::GPU_DESTROY_KIND_CONTEXT, ctx_id)
}

/// Reclaims all GPU resources/contexts belonging to `pid`.
#[no_mangle]
pub extern "C" fn hr_gpu_cleanup_pid(pid: i64) -> i64 {
    if pid <= 0 {
        return -EINVAL;
    }
    cleanup_pid(pid as u64);
    0
}

unsafe fn translate_kernel_page_locked(pml4: i64, page_va: u64) -> Option<u64> {
    #[cfg(target_arch = "aarch64")]
    let canonical = page_va < (1u64 << 39);
    #[cfg(not(target_arch = "aarch64"))]
    let canonical = ((page_va as i64) << 16 >> 16) as u64 == page_va;
    if pml4 == 0 || page_va < crate::paging::PAGE_SIZE || !canonical {
        return None;
    }
    let mut tbl = pml4 as u64;
    #[cfg(target_arch = "aarch64")]
    {
        use crate::paging::alias_wx::{
            AA64_DESC_BLOCK, AA64_DESC_PAGE, AA64_DESC_TYPE_MASK, AA64_DESC_VALID, AA64_PHYS_MASK,
            AA64_SW_GUARD, AA64_SW_PROT_NONE,
        };
        for &(shift, blk_mask, off_mask) in &[
            (30u32, 0x0000_FFFF_C000_0000u64, 0x3FFF_F000u64),
            (21, 0x0000_FFFF_FFE0_0000, 0x001F_F000),
        ] {
            let e = core::ptr::read_volatile(
                (tbl as *const u64).add(((page_va >> shift) & 0x1FF) as usize),
            );
            if (e & AA64_DESC_VALID) == 0 {
                return None;
            }
            if (e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                return Some((e & blk_mask) | (page_va & off_mask)).filter(|&p| p != 0);
            }
            tbl = e & AA64_PHYS_MASK;
            if tbl == 0 {
                return None;
            }
        }
        let e3 =
            core::ptr::read_volatile((tbl as *const u64).add(((page_va >> 12) & 0x1FF) as usize));
        let ok = (e3 & (AA64_SW_GUARD | AA64_SW_PROT_NONE)) == 0
            && (e3 & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
        ok.then_some(e3 & AA64_PHYS_MASK).filter(|&p| p != 0)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        use crate::paging::{
            PDE_HUGE_PHYS_MASK, PHYS_ADDR_MASK, PTE_HUGE, PTE_PRESENT, PTE_PROT_NONE, PTE_SW_GUARD,
        };
        for &(shift, blk_mask, off_mask) in &[
            (39u32, 0u64, 0u64),
            (30, 0x000F_FFFF_C000_0000, 0x3FFF_F000),
            (21, PDE_HUGE_PHYS_MASK, 0x001F_F000),
        ] {
            let e = core::ptr::read_volatile(
                (tbl as *const u64).add(((page_va >> shift) & 0x1FF) as usize),
            );
            if (e & PTE_PRESENT) == 0 {
                return None;
            }
            if blk_mask != 0 && (e & PTE_HUGE) != 0 {
                return Some((e & blk_mask) | (page_va & off_mask)).filter(|&p| p != 0);
            }
            tbl = e & PHYS_ADDR_MASK;
            if tbl == 0 {
                return None;
            }
        }
        let e1 =
            core::ptr::read_volatile((tbl as *const u64).add(((page_va >> 12) & 0x1FF) as usize));
        let ok = (e1 & PTE_PRESENT) != 0 && (e1 & (PTE_SW_GUARD | PTE_PROT_NONE)) == 0;
        ok.then_some(e1 & PHYS_ADDR_MASK).filter(|&p| p != 0)
    }
}

/// Walks active kernel page tables across `[va, va + byte_len)` and coalesces contiguous
/// physical 4 KiB runs into scatter-gather `VirtioGpuMemEntry` segments (zero alloc under `PT_LOCK`).
pub(crate) unsafe fn build_kernel_dma_scatter_gather(
    va: u64,
    byte_len: usize,
) -> Result<Vec<VirtioGpuMemEntry>, i64> {
    let page_sz = crate::paging::PAGE_SIZE;
    if va < page_sz || byte_len == 0 || byte_len > MAX_RING3_GPU_RESOURCE_BYTES {
        return Err(-EINVAL);
    }
    let end_va = va.checked_add(byte_len as u64).ok_or(-EFAULT)?;
    let active = crate::paging::hr_get_active_pml4();
    let pml4 = if active != 0 {
        active
    } else {
        crate::paging::clean_kernel_pml4() as i64
    };
    if pml4 == 0 {
        return Err(-EFAULT);
    }
    let mut entries: Vec<VirtioGpuMemEntry> =
        Vec::with_capacity(byte_len.div_ceil(page_sz as usize) + 1);
    let lock_flags = crate::paging::pt_spin_lock();
    let (mut cur_va, mut fail_err) = (va, None);
    while cur_va < end_va {
        let (page_va, page_off) = (cur_va & !(page_sz - 1), cur_va & (page_sz - 1));
        let chunk_len = ((page_sz - page_off).min(end_va - cur_va)) as u32;
        let Some(phys_page) = translate_kernel_page_locked(pml4, page_va) else {
            fail_err = Some(-EFAULT);
            break;
        };
        let seg_phys = phys_page + page_off;
        match entries.last_mut() {
            Some(last)
                if last.addr.checked_add(u64::from(last.length)) == Some(seg_phys)
                    && last.length.checked_add(chunk_len).is_some() =>
            {
                last.length += chunk_len;
            }
            _ => entries.push(VirtioGpuMemEntry {
                addr: seg_phys,
                length: chunk_len,
                padding: 0,
            }),
        }
        cur_va += u64::from(chunk_len);
    }
    crate::paging::pt_spin_unlock(lock_flags);
    fail_err.map_or(Ok(entries), Err)
}
