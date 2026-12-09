//! Capability- and `SMAP`/`PAN`-validated Ring-3 GPU syscall handlers (`HROS_SYS_GPU_*`).
//!
//! Unprivileged Ring-3 clients never observe raw PCI config space, VirtIO MMIO BARs, or physical
//! DMA addresses; every user pointer is validated via `hr_copy_from_user` / `hr_copy_to_user` and
//! every backing buffer is pinned via `PTE_USER`-checked scatter-gather page walks.

use alloc::{vec, vec::Vec};
use core::mem::size_of;

use libhr_common::{
    gpu::{
        GpuBackendKind, Ring3GpuCapsetReq, Ring3GpuCtxReq, Ring3GpuDestroyReq,
        Ring3GpuImportVmoReq, Ring3GpuInfo, Ring3GpuSubmitReq, Ring3GpuTransferReq, VirtioGpuBox,
        VirtioGpuRect, VirtioGpuResourceCreate3d, VirtioGpuResourceCreateBlob,
        GPU_DESTROY_KIND_CONTEXT, GPU_DESTROY_KIND_RESOURCE, GPU_RESOURCE_KIND_2D,
        GPU_RESOURCE_KIND_3D, GPU_RESOURCE_KIND_BLOB, GPU_SUBMIT_OP_2D_FLUSH, GPU_SUBMIT_OP_3D_CMD,
        GPU_SUBMIT_OP_CURSOR_MOVE, GPU_SUBMIT_OP_CURSOR_UPDATE, GPU_SUBMIT_OP_PAGE_FLIP,
        GPU_TRANSFER_FROM_HOST, GPU_TRANSFER_TO_HOST, MAX_RING3_GPU_CAPSET_BYTES,
        MAX_RING3_GPU_CMD_BYTES, MAX_RING3_GPU_DEBUG_NAME_BYTES, MAX_RING3_GPU_RESOURCE_BYTES,
        VIRGL_CCMD_BIND_OBJECT, VIRGL_CCMD_BIND_SHADER, VIRGL_CCMD_BLIT, VIRGL_CCMD_CLEAR,
        VIRGL_CCMD_CREATE_OBJECT, VIRGL_CCMD_DESTROY_OBJECT, VIRGL_CCMD_DRAW_VBO,
        VIRGL_CCMD_RESOURCE_COPY_REGION, VIRGL_CCMD_SET_FRAMEBUFFER_STATE,
        VIRGL_CCMD_SET_VIEWPORT_STATE, VIRTIO_GPU_CAPSET_VIRGL, VIRTIO_GPU_CAPSET_VIRGL2,
        VIRTIO_GPU_F_CONTEXT_INIT, VIRTIO_GPU_F_RESOURCE_BLOB,
    },
    syscall::{EFAULT, EINVAL, ENODEV, ENOENT, ENOSYS},
};

use super::{
    client_table::{GpuContextEntry, GpuResourceEntry},
    pci_transport::VirtioTransport,
    protocol::{self, Transfer3dParams},
    with_gpu_locked, VirtioGpuManager,
};

const MAX_2D_DIM: u32 = 8192;
const MAX_3D_DIM: u32 = 16_384;
const MAX_3D_DEPTH: u32 = 2_048;
const MAX_VIRGL_CCMD_OPCODE: u32 = 64;
const VIRGL_MAX_COLOR_BUFS: usize = 8;

fn validate_2d_backing(width: u32, height: u32, byte_len: usize) -> Result<(), i64> {
    let full_bytes = u64::from(width)
        .checked_mul(u64::from(height))
        .and_then(|px| px.checked_mul(4))
        .ok_or(-EINVAL)?;
    if full_bytes == 0 || full_bytes > byte_len as u64 {
        Err(-EINVAL)
    } else {
        Ok(())
    }
}

fn validate_3d_dims_and_bytes(
    width: u32,
    height: u32,
    depth: u32,
    byte_len: usize,
) -> Result<(), i64> {
    if width == 0
        || height == 0
        || depth == 0
        || width > MAX_3D_DIM
        || height > MAX_3D_DIM
        || depth > MAX_3D_DEPTH
    {
        return Err(-EINVAL);
    }
    let min_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|wh| wh.checked_mul(depth as usize))
        .and_then(|whd| whd.checked_mul(4))
        .ok_or(-EINVAL)?;
    if min_bytes == 0 || min_bytes > MAX_RING3_GPU_RESOURCE_BYTES {
        return Err(-EINVAL);
    }
    if byte_len > 0 && byte_len < min_bytes {
        return Err(-EINVAL);
    }
    Ok(())
}

#[inline]
fn read_le_u32(bytes: &[u8], dword_idx: usize) -> Option<u32> {
    let off = dword_idx.checked_mul(4)?;
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Validates Gallium/Virgl3D wire packet headers, payload lengths, and command bounds so
/// malformed or truncated Ring-3 streams fail cleanly with `-EINVAL` before touching the host GPU.
pub(crate) fn validate_virgl_cmd_stream(cmd_bytes: &[u8]) -> Result<usize, i64> {
    if cmd_bytes.is_empty()
        || cmd_bytes.len() > MAX_RING3_GPU_CMD_BYTES
        || (cmd_bytes.len() & 3) != 0
    {
        return Err(-EINVAL);
    }
    let total_dwords = cmd_bytes.len() / 4;
    let mut idx = 0usize;
    let mut packet_count = 0usize;
    while idx < total_dwords {
        let header = read_le_u32(cmd_bytes, idx).ok_or(-EINVAL)?;
        let cmd = header & 0xFF;
        let obj = (header >> 8) & 0xFF;
        let payload_dwords = (header >> 16) as usize;
        if cmd > MAX_VIRGL_CCMD_OPCODE {
            return Err(-EINVAL);
        }
        let next_idx = idx
            .checked_add(1)
            .and_then(|after_hdr| after_hdr.checked_add(payload_dwords))
            .ok_or(-EINVAL)?;
        if next_idx > total_dwords {
            return Err(-EINVAL);
        }
        let bad = match cmd {
            VIRGL_CCMD_CREATE_OBJECT => obj == 0 || payload_dwords == 0,
            VIRGL_CCMD_BIND_OBJECT | VIRGL_CCMD_DESTROY_OBJECT => payload_dwords == 0,
            VIRGL_CCMD_SET_VIEWPORT_STATE => payload_dwords < 7 || (payload_dwords - 1) % 6 != 0,
            VIRGL_CCMD_SET_FRAMEBUFFER_STATE => {
                payload_dwords < 2 || {
                    let nr = read_le_u32(cmd_bytes, idx + 1).ok_or(-EINVAL)? as usize;
                    nr > VIRGL_MAX_COLOR_BUFS || payload_dwords < 2 + nr
                }
            }
            VIRGL_CCMD_CLEAR => payload_dwords != 8,
            VIRGL_CCMD_DRAW_VBO => payload_dwords < 12,
            VIRGL_CCMD_BLIT => payload_dwords != 21,
            VIRGL_CCMD_RESOURCE_COPY_REGION => payload_dwords != 13,
            VIRGL_CCMD_BIND_SHADER => payload_dwords != 2,
            _ => false,
        };
        if bad {
            return Err(-EINVAL);
        }
        idx = next_idx;
        packet_count += 1;
    }
    Ok(packet_count)
}

#[inline]
unsafe fn copy_in_struct<T: Default>(uaddr: usize) -> Result<T, i64> {
    if uaddr == 0 {
        return Err(-EFAULT);
    }
    let mut val = T::default();
    let rc = crate::paging::hr_copy_from_user(
        (&raw mut val).cast::<u8>() as i64,
        uaddr as i64,
        size_of::<T>() as i64,
    );
    if rc < 0 {
        Err(-EFAULT)
    } else {
        Ok(val)
    }
}

#[inline]
unsafe fn copy_out_struct<T>(uaddr: usize, val: &T) -> Result<(), i64> {
    if uaddr == 0 {
        return Err(-EFAULT);
    }
    let rc = crate::paging::hr_copy_to_user(
        uaddr as i64,
        (val as *const T).cast::<u8>() as i64,
        size_of::<T>() as i64,
    );
    if rc < 0 {
        Err(-EFAULT)
    } else {
        Ok(())
    }
}

#[inline]
unsafe fn copy_out_rc<T>(uaddr: usize, val: &T) -> i64 {
    match copy_out_struct(uaddr, val) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

#[inline]
fn current_caller_pid() -> Result<u64, i64> {
    let pid = crate::cpu_local::hr_get_current_pid();
    if pid <= 0 {
        Err(-EINVAL)
    } else {
        Ok(pid as u64)
    }
}

#[inline]
unsafe fn copy_in_with_pid<T: Default>(req_uaddr: usize) -> Result<(u64, T), i64> {
    Ok((current_caller_pid()?, copy_in_struct(req_uaddr)?))
}

/// Core testable handler for `HROS_SYS_GPU_CREATE_CTX`.
pub(crate) fn exec_create_ctx<T: VirtioTransport>(
    mgr: &mut VirtioGpuManager<T>,
    pid: u64,
    req: &mut Ring3GpuCtxReq,
) -> Result<(), i64> {
    if !mgr.backend.has_3d() {
        return Err(-ENOSYS);
    }
    let ctx_init = (mgr.transport.negotiated_features() & VIRTIO_GPU_F_CONTEXT_INIT) != 0;
    if req.capset_id != 0
        && (req.capset_id >= 64 || (mgr.capset_mask & (1u64 << req.capset_id)) == 0)
    {
        return Err(-EINVAL);
    }
    let name_len = (req.name_len as usize).min(MAX_RING3_GPU_DEBUG_NAME_BYTES);
    let ctx_id = mgr.clients.reserve_context_id(pid)?;
    protocol::ctx_create(
        &mut mgr.transport,
        ctx_id,
        req.capset_id,
        ctx_init,
        &req.debug_name[..name_len],
    )?;
    mgr.clients.insert_context(GpuContextEntry {
        ctx_id,
        owner_pid: pid,
        capset_id: req.capset_id,
    });
    req.out_ctx_id = ctx_id;
    Ok(())
}

/// Core testable handler for `HROS_SYS_GPU_SUBMIT`.
pub(crate) fn exec_submit<T: VirtioTransport>(
    mgr: &mut VirtioGpuManager<T>,
    pid: u64,
    req: &mut Ring3GpuSubmitReq,
    cmd_bytes: &[u8],
) -> Result<(), i64> {
    match req.op {
        GPU_SUBMIT_OP_2D_FLUSH => {
            let res = mgr.clients.verify_resource_owner(pid, req.resource_id)?;
            if !res.has_backing
                || (res.kind != GPU_RESOURCE_KIND_2D && res.kind != GPU_RESOURCE_KIND_BLOB)
            {
                return Err(-EINVAL);
            }
            let (rw, rh) = (res.width, res.height);
            validate_2d_backing(rw, rh, res.byte_len)?;
            if req.width == 0
                || req.height == 0
                || req.x.checked_add(req.width).is_none_or(|e| e > rw)
                || req.y.checked_add(req.height).is_none_or(|e| e > rh)
            {
                return Err(-EINVAL);
            }
            let rect = VirtioGpuRect {
                x: req.x,
                y: req.y,
                width: req.width,
                height: req.height,
            };
            let offset = (u64::from(req.y) * u64::from(rw) + u64::from(req.x)) * 4;
            protocol::transfer_to_host_2d(&mut mgr.transport, req.resource_id, rect, offset, 0)?;
            let fence_id = mgr.alloc_fence();
            protocol::resource_flush(&mut mgr.transport, req.resource_id, rect, fence_id)?;
            mgr.mark_fence_completed(fence_id);
            req.out_fence_id = fence_id;
            Ok(())
        }
        GPU_SUBMIT_OP_3D_CMD => {
            if !mgr.backend.has_3d() {
                return Err(-ENOSYS);
            }
            let ctx = mgr.clients.verify_context_owner(pid, req.ctx_id)?;
            if ctx.capset_id >= 64 {
                return Err(-EINVAL);
            }
            let is_virgl_ctx = ctx.capset_id == 0
                || ctx.capset_id == VIRTIO_GPU_CAPSET_VIRGL
                || ctx.capset_id == VIRTIO_GPU_CAPSET_VIRGL2;
            if is_virgl_ctx {
                let _packets = validate_virgl_cmd_stream(cmd_bytes)?;
            } else if cmd_bytes.is_empty()
                || cmd_bytes.len() > MAX_RING3_GPU_CMD_BYTES
                || (cmd_bytes.len() & 3) != 0
            {
                return Err(-EINVAL);
            }
            let fence_id = mgr.alloc_fence();
            protocol::submit_3d(&mut mgr.transport, req.ctx_id, cmd_bytes, fence_id)?;
            mgr.mark_fence_completed(fence_id);
            req.out_fence_id = fence_id;
            Ok(())
        }
        GPU_SUBMIT_OP_PAGE_FLIP => {
            if req.scanout_id >= mgr.num_scanouts {
                return Err(-EINVAL);
            }
            let res = mgr.clients.verify_resource_owner(pid, req.resource_id)?;
            if res.kind != GPU_RESOURCE_KIND_2D || !res.has_backing {
                return Err(-EINVAL);
            }
            let (rw, rh) = (res.width, res.height);
            validate_2d_backing(rw, rh, res.byte_len)?;
            let (dirty_rect, offset) =
                if req.x == 0 && req.y == 0 && req.width == 0 && req.height == 0 {
                    (
                        VirtioGpuRect {
                            x: 0,
                            y: 0,
                            width: rw,
                            height: rh,
                        },
                        0u64,
                    )
                } else {
                    if req.width == 0
                        || req.height == 0
                        || req.x.checked_add(req.width).is_none_or(|e| e > rw)
                        || req.y.checked_add(req.height).is_none_or(|e| e > rh)
                    {
                        return Err(-EINVAL);
                    }
                    let off = (u64::from(req.y) * u64::from(rw) + u64::from(req.x)) * 4;
                    (
                        VirtioGpuRect {
                            x: req.x,
                            y: req.y,
                            width: req.width,
                            height: req.height,
                        },
                        off,
                    )
                };
            protocol::transfer_to_host_2d(
                &mut mgr.transport,
                req.resource_id,
                dirty_rect,
                offset,
                0,
            )?;
            // Zero-copy direct present fast path: skip redundant SET_SCANOUT when presenting
            // a dirty sub-rectangle on the already-bound DMA-backed scanout surface.
            let already_bound_scanout0 =
                req.scanout_id == 0 && mgr.scanout0_client_res == Some(req.resource_id);
            if !already_bound_scanout0 {
                let scanout_rect = VirtioGpuRect {
                    x: 0,
                    y: 0,
                    width: rw,
                    height: rh,
                };
                protocol::set_scanout(
                    &mut mgr.transport,
                    req.scanout_id,
                    req.resource_id,
                    scanout_rect,
                )?;
                if req.scanout_id == 0 {
                    mgr.scanout0_client_res = Some(req.resource_id);
                }
            }
            let fence_id = mgr.alloc_fence();
            protocol::resource_flush(&mut mgr.transport, req.resource_id, dirty_rect, fence_id)?;
            mgr.mark_fence_completed(fence_id);
            req.out_fence_id = fence_id;
            Ok(())
        }
        GPU_SUBMIT_OP_CURSOR_UPDATE => {
            if !mgr.transport.has_cursor_queue() {
                return Err(-ENOSYS);
            }
            if req.scanout_id >= mgr.num_scanouts {
                return Err(-EINVAL);
            }
            if req.resource_id != 0 {
                let _res_owner = mgr.clients.verify_resource_owner(pid, req.resource_id)?;
            }
            protocol::update_cursor(
                &mut mgr.transport,
                req.scanout_id,
                req.resource_id,
                req.x,
                req.y,
                req.width,
                req.height,
            )?;
            req.out_fence_id = mgr.last_completed_fence;
            Ok(())
        }
        GPU_SUBMIT_OP_CURSOR_MOVE => {
            if !mgr.transport.has_cursor_queue() {
                return Err(-ENOSYS);
            }
            if req.scanout_id >= mgr.num_scanouts {
                return Err(-EINVAL);
            }
            protocol::move_cursor(&mut mgr.transport, req.scanout_id, req.x, req.y)?;
            req.out_fence_id = mgr.last_completed_fence;
            Ok(())
        }
        _ => Err(-EINVAL),
    }
}

/// Core testable handler for `HROS_SYS_GPU_TRANSFER`.
pub(crate) fn exec_transfer<T: VirtioTransport>(
    mgr: &mut VirtioGpuManager<T>,
    pid: u64,
    req: &mut Ring3GpuTransferReq,
) -> Result<(), i64> {
    if !mgr.backend.has_3d() {
        return Err(-ENOSYS);
    }
    let to_host = match req.direction {
        GPU_TRANSFER_TO_HOST => true,
        GPU_TRANSFER_FROM_HOST => false,
        _ => return Err(-EINVAL),
    };
    let _ctx_owner = mgr.clients.verify_context_owner(pid, req.ctx_id)?;
    let res = mgr.clients.verify_resource_owner(pid, req.resource_id)?;
    if !res.has_backing || res.attached_ctx_id != Some(req.ctx_id) {
        return Err(-EINVAL);
    }
    if req.width == 0
        || req.height == 0
        || req.depth == 0
        || req.x.checked_add(req.width).is_none_or(|e| e > res.width)
        || req.y.checked_add(req.height).is_none_or(|e| e > res.height)
        || req.z.checked_add(req.depth).is_none_or(|e| e > res.depth)
    {
        return Err(-EINVAL);
    }
    let res_bytes = res.byte_len as u64;
    let row_bytes = u64::from(req.width).checked_mul(4).ok_or(-EINVAL)?;
    let eff_stride = if req.stride == 0 {
        row_bytes
    } else {
        let s = u64::from(req.stride);
        if s < row_bytes || s > res_bytes {
            return Err(-EINVAL);
        }
        s
    };
    let slice_span = eff_stride
        .checked_mul(u64::from(req.height - 1))
        .and_then(|rows| rows.checked_add(row_bytes))
        .ok_or(-EINVAL)?;
    let eff_layer_stride = if req.layer_stride == 0 {
        eff_stride
            .checked_mul(u64::from(req.height))
            .ok_or(-EINVAL)?
    } else {
        let ls = u64::from(req.layer_stride);
        if ls < slice_span || ls > res_bytes {
            return Err(-EINVAL);
        }
        ls
    };
    let span = eff_layer_stride
        .checked_mul(u64::from(req.depth - 1))
        .and_then(|layers| layers.checked_add(slice_span))
        .ok_or(-EINVAL)?;
    if req
        .offset
        .checked_add(span)
        .is_none_or(|end| end > res_bytes)
    {
        return Err(-EINVAL);
    }
    let fence_id = mgr.alloc_fence();
    protocol::transfer_3d(
        &mut mgr.transport,
        to_host,
        Transfer3dParams {
            ctx_id: req.ctx_id,
            resource_id: req.resource_id,
            box_: VirtioGpuBox {
                x: req.x,
                y: req.y,
                z: req.z,
                w: req.width,
                h: req.height,
                d: req.depth,
            },
            offset: req.offset,
            level: req.level,
            stride: req.stride,
            layer_stride: req.layer_stride,
            fence_id,
        },
    )?;
    mgr.mark_fence_completed(fence_id);
    req.out_fence_id = fence_id;
    Ok(())
}

/// Core testable handler for `HROS_SYS_GPU_DESTROY`.
pub(crate) fn exec_destroy<T: VirtioTransport>(
    mgr: &mut VirtioGpuManager<T>,
    pid: u64,
    req: Ring3GpuDestroyReq,
) -> Result<(), i64> {
    match req.kind {
        GPU_DESTROY_KIND_RESOURCE => {
            let res = mgr.clients.remove_resource(pid, req.id)?;
            mgr.restore_kernel_scanout0_if_bound(res.res_id);
            if let Some(ctx_id) = res.attached_ctx_id {
                super::log_gpu_result(
                    "destroy.ctx_detach",
                    protocol::ctx_detach_resource(&mut mgr.transport, ctx_id, res.res_id),
                );
            }
            if res.has_backing {
                super::log_gpu_result(
                    "destroy.detach_backing",
                    protocol::resource_detach_backing(&mut mgr.transport, res.res_id),
                );
            }
            super::log_gpu_result(
                "destroy.unref",
                protocol::resource_unref(&mut mgr.transport, res.res_id),
            );
            crate::paging::mmio_dma::unpin_dma_frames(&res.pinned_frames);
            Ok(())
        }
        GPU_DESTROY_KIND_CONTEXT => {
            let (ctx, detached) = mgr.clients.remove_context(pid, req.id)?;
            for res_id in detached {
                super::log_gpu_result(
                    "destroy.ctx_detach",
                    protocol::ctx_detach_resource(&mut mgr.transport, ctx.ctx_id, res_id),
                );
            }
            super::log_gpu_result(
                "destroy.ctx_destroy",
                protocol::ctx_destroy(&mut mgr.transport, ctx.ctx_id),
            );
            Ok(())
        }
        _ => Err(-EINVAL),
    }
}

// ─── Ring-3 Syscall Entrypoints (Called by `ring3_posix.rs`) ─────────────────

pub(crate) unsafe fn handle_ring3_gpu_info(out_uaddr: usize) -> i64 {
    let info = with_gpu_locked(|slot| match slot.as_ref() {
        Some(mgr) => mgr.info(),
        None => {
            let fb = crate::static_ref(&raw const crate::framebuffer::FB);
            Ring3GpuInfo {
                backend: if fb.ready {
                    #[cfg(target_arch = "aarch64")]
                    {
                        GpuBackendKind::Ramfb as u32
                    }
                    #[cfg(not(target_arch = "aarch64"))]
                    {
                        GpuBackendKind::BochsVga as u32
                    }
                } else {
                    GpuBackendKind::None as u32
                },
                width: fb.width,
                height: fb.height,
                num_scanouts: u32::from(fb.ready),
                ..Ring3GpuInfo::default()
            }
        }
    });
    copy_out_rc(out_uaddr, &info)
}

pub(crate) unsafe fn handle_ring3_gpu_create_ctx(req_uaddr: usize) -> i64 {
    let (pid, mut req): (u64, Ring3GpuCtxReq) = match copy_in_with_pid(req_uaddr) {
        Ok(pair) => pair,
        Err(e) => return e,
    };
    let res = with_gpu_locked(|slot| match slot.as_mut() {
        Some(mgr) => exec_create_ctx(mgr, pid, &mut req),
        None => Err(-ENODEV),
    });
    if let Err(e) = res {
        return e;
    }
    match copy_out_struct(req_uaddr, &req) {
        Ok(()) => 0,
        Err(e) => {
            let created_id = req.out_ctx_id;
            super::log_gpu_result(
                "create_ctx.rollback",
                with_gpu_locked(|slot| match slot.as_mut() {
                    Some(mgr) => exec_destroy(
                        mgr,
                        pid,
                        Ring3GpuDestroyReq {
                            kind: GPU_DESTROY_KIND_CONTEXT,
                            id: created_id,
                        },
                    ),
                    None => Ok(()),
                }),
            );
            e
        }
    }
}

pub(crate) unsafe fn handle_ring3_gpu_import_vmo(pml4: i64, req_uaddr: usize) -> i64 {
    let (pid, mut req): (u64, Ring3GpuImportVmoReq) = match copy_in_with_pid(req_uaddr) {
        Ok(pair) => pair,
        Err(e) => return e,
    };
    let Ok(byte_len) = usize::try_from(req.byte_len) else {
        return -EINVAL;
    };
    if byte_len > MAX_RING3_GPU_RESOURCE_BYTES {
        return -EINVAL;
    }

    let need_pin = match req.kind {
        GPU_RESOURCE_KIND_2D => {
            if req.width == 0
                || req.height == 0
                || req.width > MAX_2D_DIM
                || req.height > MAX_2D_DIM
            {
                return -EINVAL;
            }
            if let Err(e) = validate_2d_backing(req.width, req.height, byte_len) {
                return e;
            }
            true
        }
        GPU_RESOURCE_KIND_3D => {
            if req.ctx_id == 0 {
                return -EINVAL;
            }
            if let Err(e) = validate_3d_dims_and_bytes(req.width, req.height, req.depth, byte_len) {
                return e;
            }
            if byte_len == 0 && req.user_ptr != 0 {
                return -EINVAL;
            }
            byte_len > 0
        }
        GPU_RESOURCE_KIND_BLOB => {
            if req.blob_mem == 0 || req.byte_len == 0 {
                return -EINVAL;
            }
            req.user_ptr != 0
        }
        _ => return -EINVAL,
    };

    let (sg_entries, pinned_frames) = if need_pin {
        match crate::paging::mmio_dma::pin_user_dma_scatter_gather(
            pml4,
            req.user_ptr,
            byte_len,
            true,
        ) {
            Ok(pair) => pair,
            Err(e) => return e,
        }
    } else {
        (Vec::new(), Vec::new())
    };

    let import_res = with_gpu_locked(|slot| -> Result<u32, i64> {
        let Some(mgr) = slot.as_mut() else {
            return Err(-ENODEV);
        };
        mgr.clients.check_resource_quota(pid, byte_len)?;
        match req.kind {
            GPU_RESOURCE_KIND_2D => {
                let res_id = mgr.clients.alloc_resource_id()?;
                protocol::resource_create_2d(
                    &mut mgr.transport,
                    res_id,
                    req.format,
                    req.width,
                    req.height,
                )?;
                if let Err(e) =
                    protocol::resource_attach_backing(&mut mgr.transport, res_id, &sg_entries)
                {
                    super::log_gpu_result(
                        "import_2d.rollback_unref",
                        protocol::resource_unref(&mut mgr.transport, res_id),
                    );
                    return Err(e);
                }
                mgr.clients.insert_resource(GpuResourceEntry {
                    res_id,
                    owner_pid: pid,
                    attached_ctx_id: None,
                    kind: req.kind,
                    width: req.width,
                    height: req.height,
                    depth: 1,
                    byte_len,
                    has_backing: true,
                    pinned_frames: pinned_frames.clone(),
                });
                Ok(res_id)
            }
            GPU_RESOURCE_KIND_3D => {
                if !mgr.backend.has_3d() {
                    return Err(-ENOSYS);
                }
                let _ctx_owner = mgr.clients.verify_context_owner(pid, req.ctx_id)?;
                let res_id = mgr.clients.alloc_resource_id()?;
                protocol::resource_create_3d(
                    &mut mgr.transport,
                    VirtioGpuResourceCreate3d {
                        hdr: Default::default(),
                        resource_id: res_id,
                        target: req.target,
                        format: req.format,
                        bind: req.bind,
                        width: req.width,
                        height: req.height,
                        depth: req.depth,
                        array_size: req.array_size.max(1),
                        last_level: req.last_level,
                        nr_samples: req.nr_samples,
                        flags: req.flags,
                        padding: 0,
                    },
                )?;
                let has_backing = !sg_entries.is_empty();
                if has_backing {
                    if let Err(e) =
                        protocol::resource_attach_backing(&mut mgr.transport, res_id, &sg_entries)
                    {
                        super::log_gpu_result(
                            "import_3d.rollback_unref",
                            protocol::resource_unref(&mut mgr.transport, res_id),
                        );
                        return Err(e);
                    }
                }
                if let Err(e) =
                    protocol::ctx_attach_resource(&mut mgr.transport, req.ctx_id, res_id)
                {
                    if has_backing {
                        super::log_gpu_result(
                            "import_3d.rollback_detach",
                            protocol::resource_detach_backing(&mut mgr.transport, res_id),
                        );
                    }
                    super::log_gpu_result(
                        "import_3d.rollback_unref",
                        protocol::resource_unref(&mut mgr.transport, res_id),
                    );
                    return Err(e);
                }
                mgr.clients.insert_resource(GpuResourceEntry {
                    res_id,
                    owner_pid: pid,
                    attached_ctx_id: Some(req.ctx_id),
                    kind: req.kind,
                    width: req.width,
                    height: req.height,
                    depth: req.depth,
                    byte_len,
                    has_backing,
                    pinned_frames: pinned_frames.clone(),
                });
                Ok(res_id)
            }
            GPU_RESOURCE_KIND_BLOB => {
                if (mgr.transport.negotiated_features() & VIRTIO_GPU_F_RESOURCE_BLOB) == 0 {
                    return Err(-ENOSYS);
                }
                if req.ctx_id != 0 {
                    let _ctx_owner = mgr.clients.verify_context_owner(pid, req.ctx_id)?;
                }
                let res_id = mgr.clients.alloc_resource_id()?;
                protocol::resource_create_blob(
                    &mut mgr.transport,
                    req.ctx_id,
                    VirtioGpuResourceCreateBlob {
                        hdr: Default::default(),
                        resource_id: res_id,
                        blob_mem: req.blob_mem,
                        blob_flags: req.blob_flags,
                        nr_entries: sg_entries.len() as u32,
                        blob_id: req.blob_id,
                        size: req.byte_len,
                    },
                    &sg_entries,
                )?;
                mgr.clients.insert_resource(GpuResourceEntry {
                    res_id,
                    owner_pid: pid,
                    attached_ctx_id: (req.ctx_id != 0).then_some(req.ctx_id),
                    kind: req.kind,
                    width: req.width.max(1),
                    height: req.height.max(1),
                    depth: req.depth.max(1),
                    byte_len,
                    has_backing: !sg_entries.is_empty(),
                    pinned_frames: pinned_frames.clone(),
                });
                Ok(res_id)
            }
            _ => Err(-EINVAL),
        }
    });

    match import_res {
        Ok(res_id) => {
            req.out_res_id = res_id;
            match copy_out_struct(req_uaddr, &req) {
                Ok(()) => 0,
                Err(e) => {
                    super::log_gpu_result(
                        "import_vmo.rollback",
                        with_gpu_locked(|slot| match slot.as_mut() {
                            Some(mgr) => exec_destroy(
                                mgr,
                                pid,
                                Ring3GpuDestroyReq {
                                    kind: GPU_DESTROY_KIND_RESOURCE,
                                    id: res_id,
                                },
                            ),
                            None => Ok(()),
                        }),
                    );
                    e
                }
            }
        }
        Err(e) => {
            crate::paging::mmio_dma::unpin_dma_frames(&pinned_frames);
            e
        }
    }
}

pub(crate) unsafe fn handle_ring3_gpu_submit(req_uaddr: usize) -> i64 {
    let (pid, mut req): (u64, Ring3GpuSubmitReq) = match copy_in_with_pid(req_uaddr) {
        Ok(pair) => pair,
        Err(e) => return e,
    };
    let cmd_bytes = if req.op == GPU_SUBMIT_OP_3D_CMD {
        let len = req.cmd_len as usize;
        if len == 0 || len > MAX_RING3_GPU_CMD_BYTES || (len & 3) != 0 {
            return -EINVAL;
        }
        if req.cmd_ptr == 0 {
            return -EFAULT;
        }
        let mut buf = vec![0u8; len];
        if crate::paging::hr_copy_from_user(buf.as_mut_ptr() as i64, req.cmd_ptr as i64, len as i64)
            < 0
        {
            return -EFAULT;
        }
        buf
    } else {
        Vec::new()
    };

    let res = with_gpu_locked(|slot| match slot.as_mut() {
        Some(mgr) => exec_submit(mgr, pid, &mut req, &cmd_bytes),
        None => Err(-ENODEV),
    });
    if let Err(e) = res {
        return e;
    }
    copy_out_rc(req_uaddr, &req)
}

pub(crate) unsafe fn handle_ring3_gpu_wait_fence(fence_id: u64) -> i64 {
    with_gpu_locked(|slot| match slot.as_ref() {
        Some(mgr) => {
            // Synchronous controlq submissions complete fences before returning; reject future IDs.
            if fence_id <= mgr.last_completed_fence {
                0
            } else {
                -EINVAL
            }
        }
        None => -ENODEV,
    })
}

pub(crate) unsafe fn handle_ring3_gpu_transfer(req_uaddr: usize) -> i64 {
    let (pid, mut req): (u64, Ring3GpuTransferReq) = match copy_in_with_pid(req_uaddr) {
        Ok(pair) => pair,
        Err(e) => return e,
    };
    let res = with_gpu_locked(|slot| match slot.as_mut() {
        Some(mgr) => exec_transfer(mgr, pid, &mut req),
        None => Err(-ENODEV),
    });
    if let Err(e) = res {
        return e;
    }
    copy_out_rc(req_uaddr, &req)
}

pub(crate) unsafe fn handle_ring3_gpu_destroy(req_uaddr: usize) -> i64 {
    let (pid, req): (u64, Ring3GpuDestroyReq) = match copy_in_with_pid(req_uaddr) {
        Ok(pair) => pair,
        Err(e) => return e,
    };
    match with_gpu_locked(|slot| match slot.as_mut() {
        Some(mgr) => exec_destroy(mgr, pid, req),
        None => Err(-ENODEV),
    }) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

struct FetchedCapset {
    id: u32,
    version: u32,
    max_size: u32,
    data: Option<Vec<u8>>,
}

pub(crate) unsafe fn handle_ring3_gpu_capset(req_uaddr: usize) -> i64 {
    let mut req: Ring3GpuCapsetReq = match copy_in_struct(req_uaddr) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let fetched = with_gpu_locked(|slot| -> Result<FetchedCapset, i64> {
        let Some(mgr) = slot.as_mut() else {
            return Err(-ENODEV);
        };
        let Some(rec) = mgr.capsets.get(req.capset_index as usize).copied() else {
            return Err(-ENOENT);
        };
        let data = if req.out_ptr != 0 && req.out_cap > 0 && rec.max_size > 0 {
            let cap = (req.out_cap as usize).min(MAX_RING3_GPU_CAPSET_BYTES) as u32;
            Some(protocol::get_capset(
                &mut mgr.transport,
                rec.capset_id,
                rec.max_version,
                rec.max_size.min(cap),
            )?)
        } else {
            None
        };
        Ok(FetchedCapset {
            id: rec.capset_id,
            version: rec.max_version,
            max_size: rec.max_size,
            data,
        })
    });
    let FetchedCapset {
        id,
        version: ver,
        max_size: max_sz,
        data,
    } = match fetched {
        Ok(v) => v,
        Err(e) => return e,
    };
    req.capset_id = id;
    req.capset_version = ver;
    req.max_size = max_sz;
    req.out_written = 0;
    if let Some(bytes) = data {
        let copy_len = bytes.len().min(req.out_cap as usize);
        if copy_len > 0
            && crate::paging::hr_copy_to_user(
                req.out_ptr as i64,
                bytes.as_ptr() as i64,
                copy_len as i64,
            ) < 0
        {
            return -EFAULT;
        }
        req.out_written = copy_len as u32;
    }
    copy_out_rc(req_uaddr, &req)
}

// ─── Ring-0 Embedder C-ABI Virgl3D Bridges (Parity with Ring-3 `servo_user_shims`) ──

pub(crate) const KERNEL_EMBEDDER_OWNER_PID: u64 = u64::MAX;

/// Creates a Ring-0 embedder Virgl3D/Venus context (`ctx_id > 0` or negative errno).
///
/// # Safety
/// `name_ptr` must be null or readable for `name_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_ctx_create(
    capset_id: u32,
    name_ptr: *const u8,
    name_len: usize,
) -> i64 {
    let mut req = Ring3GpuCtxReq {
        capset_id,
        ..Ring3GpuCtxReq::default()
    };
    if !name_ptr.is_null() && name_len > 0 {
        let copy_len = name_len.min(MAX_RING3_GPU_DEBUG_NAME_BYTES);
        req.debug_name[..copy_len].copy_from_slice(core::slice::from_raw_parts(name_ptr, copy_len));
        req.name_len = copy_len as u32;
    }
    with_gpu_locked(|slot| match slot.as_mut() {
        Some(mgr) => match exec_create_ctx(mgr, KERNEL_EMBEDDER_OWNER_PID, &mut req) {
            Ok(()) => i64::from(req.out_ctx_id),
            Err(e) => e,
        },
        None => -ENODEV,
    })
}

/// Allocates a Ring-0 embedder 3D Virgl resource attached to `ctx_id` (`res_id > 0` or `-errno`).
///
/// # Safety
/// If `backing_ptr` is non-null, it must point to `backing_len` mapped kernel RAM bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_import_3d(
    ctx_id: u32,
    target: u32,
    format: u32,
    bind: u32,
    width: u32,
    height: u32,
    backing_ptr: *mut u8,
    backing_len: usize,
) -> i64 {
    if ctx_id == 0
        || backing_len > MAX_RING3_GPU_RESOURCE_BYTES
        || (backing_ptr.is_null() && backing_len > 0)
    {
        return -EINVAL;
    }
    let has_backing = !backing_ptr.is_null() && backing_len > 0;
    if let Err(e) =
        validate_3d_dims_and_bytes(width, height, 1, if has_backing { backing_len } else { 0 })
    {
        return e;
    }
    let sg_entries = if has_backing {
        match super::build_kernel_dma_scatter_gather(backing_ptr as usize as u64, backing_len) {
            Ok(entries) => entries,
            Err(e) => return e,
        }
    } else {
        Vec::new()
    };
    with_gpu_locked(|slot| {
        let Some(mgr) = slot.as_mut() else {
            return -ENODEV;
        };
        if !mgr.backend.has_3d() {
            return -ENOSYS;
        }
        if let Err(e) = mgr
            .clients
            .verify_context_owner(KERNEL_EMBEDDER_OWNER_PID, ctx_id)
        {
            return e;
        }
        if let Err(e) = mgr
            .clients
            .check_resource_quota(KERNEL_EMBEDDER_OWNER_PID, backing_len)
        {
            return e;
        }
        let res_id = match mgr.clients.alloc_resource_id() {
            Ok(id) => id,
            Err(e) => return e,
        };
        let create_req = VirtioGpuResourceCreate3d {
            resource_id: res_id,
            target,
            format,
            bind,
            width,
            height,
            depth: 1,
            array_size: 1,
            ..Default::default()
        };
        if let Err(e) = protocol::resource_create_3d(&mut mgr.transport, create_req) {
            return e;
        }
        if has_backing {
            if let Err(e) =
                protocol::resource_attach_backing(&mut mgr.transport, res_id, &sg_entries)
            {
                super::log_gpu_result(
                    "import_3d_k.unref",
                    protocol::resource_unref(&mut mgr.transport, res_id),
                );
                return e;
            }
        }
        if let Err(e) = protocol::ctx_attach_resource(&mut mgr.transport, ctx_id, res_id) {
            if has_backing {
                super::log_gpu_result(
                    "import_3d_k.detach",
                    protocol::resource_detach_backing(&mut mgr.transport, res_id),
                );
            }
            super::log_gpu_result(
                "import_3d_k.unref",
                protocol::resource_unref(&mut mgr.transport, res_id),
            );
            return e;
        }
        mgr.clients.insert_resource(GpuResourceEntry {
            res_id,
            owner_pid: KERNEL_EMBEDDER_OWNER_PID,
            attached_ctx_id: Some(ctx_id),
            kind: GPU_RESOURCE_KIND_3D,
            width,
            height,
            depth: 1,
            byte_len: backing_len,
            has_backing,
            pinned_frames: Vec::new(),
        });
        i64::from(res_id)
    })
}

/// Submits a validated Gallium/Virgl3D command stream (`fence_id >= 0` or negative errno).
///
/// # Safety
/// `cmd_ptr` must be readable for `cmd_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_gpu_submit_3d(ctx_id: u32, cmd_ptr: *const u8, cmd_len: usize) -> i64 {
    if cmd_ptr.is_null() || cmd_len == 0 || cmd_len > MAX_RING3_GPU_CMD_BYTES {
        return -EINVAL;
    }
    let cmd_bytes = core::slice::from_raw_parts(cmd_ptr, cmd_len);
    let mut req = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_3D_CMD,
        ctx_id,
        cmd_len: cmd_len as u32,
        ..Ring3GpuSubmitReq::default()
    };
    with_gpu_locked(|slot| match slot.as_mut() {
        Some(mgr) => match exec_submit(mgr, KERNEL_EMBEDDER_OWNER_PID, &mut req, cmd_bytes) {
            Ok(()) => req.out_fence_id as i64,
            Err(e) => e,
        },
        None => -ENODEV,
    })
}

/// Transfers a 2D slice of a 3D resource to/from the host GPU (`fence_id >= 0` or `-errno`).
#[no_mangle]
pub extern "C" fn hr_gpu_transfer_3d(
    ctx_id: u32,
    res_id: u32,
    to_host: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    stride: u32,
) -> i64 {
    let mut req = Ring3GpuTransferReq {
        direction: if to_host != 0 {
            GPU_TRANSFER_TO_HOST
        } else {
            GPU_TRANSFER_FROM_HOST
        },
        ctx_id,
        resource_id: res_id,
        stride,
        x,
        y,
        width,
        height,
        depth: 1,
        ..Ring3GpuTransferReq::default()
    };
    // SAFETY: Serialized by `GPU_LOCK`.
    unsafe {
        with_gpu_locked(|slot| match slot.as_mut() {
            Some(mgr) => match exec_transfer(mgr, KERNEL_EMBEDDER_OWNER_PID, &mut req) {
                Ok(()) => req.out_fence_id as i64,
                Err(e) => e,
            },
            None => -ENODEV,
        })
    }
}
