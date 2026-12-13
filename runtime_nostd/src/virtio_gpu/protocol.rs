//! OASIS VirtIO 1.2 GPU command encoders and Gallium/Virgl3D command stream builder.

use alloc::{vec, vec::Vec};
use core::mem::size_of;

use libhr_common::{
    gpu::{
        virgl_cmd0, VirtioGpuBox, VirtioGpuCmdSubmit, VirtioGpuCtrlHdr, VirtioGpuCtxCreate,
        VirtioGpuCtxDestroy, VirtioGpuCtxResource, VirtioGpuCursorPos, VirtioGpuGetCapset,
        VirtioGpuGetCapsetInfo, VirtioGpuMemEntry, VirtioGpuRect, VirtioGpuResourceAttachBacking,
        VirtioGpuResourceCreate2d, VirtioGpuResourceCreate3d, VirtioGpuResourceCreateBlob,
        VirtioGpuResourceDetachBacking, VirtioGpuResourceFlush, VirtioGpuResourceMapBlob,
        VirtioGpuResourceUnmapBlob, VirtioGpuResourceUnref, VirtioGpuRespCapsetInfo,
        VirtioGpuRespDisplayInfo, VirtioGpuRespMapInfo, VirtioGpuSetScanout,
        VirtioGpuTransferHost3d, VirtioGpuTransferToHost2d, VirtioGpuUpdateCursor,
        MAX_RING3_GPU_CAPSET_BYTES, PIPE_CLEAR_COLOR0, PIPE_MASK_RGBA, VIRGL_CCMD_BIND_OBJECT,
        VIRGL_CCMD_BIND_SHADER, VIRGL_CCMD_BLIT, VIRGL_CCMD_CLEAR, VIRGL_CCMD_CREATE_OBJECT,
        VIRGL_CCMD_DESTROY_OBJECT, VIRGL_CCMD_DRAW_VBO, VIRGL_CCMD_RESOURCE_INLINE_WRITE,
        VIRGL_CCMD_SET_FRAMEBUFFER_STATE, VIRGL_CCMD_SET_SCISSOR_STATE,
        VIRGL_CCMD_SET_VERTEX_BUFFERS, VIRGL_CCMD_SET_VIEWPORT_STATE, VIRGL_OBJECT_BLEND,
        VIRGL_OBJECT_DSA, VIRGL_OBJECT_NULL, VIRGL_OBJECT_RASTERIZER, VIRGL_OBJECT_SHADER,
        VIRGL_OBJECT_SURFACE, VIRGL_OBJECT_VERTEX_ELEMENTS, VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE,
        VIRTIO_GPU_CMD_CTX_CREATE, VIRTIO_GPU_CMD_CTX_DESTROY, VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE,
        VIRTIO_GPU_CMD_GET_CAPSET, VIRTIO_GPU_CMD_GET_CAPSET_INFO, VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
        VIRTIO_GPU_CMD_MOVE_CURSOR, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
        VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, VIRTIO_GPU_CMD_RESOURCE_CREATE_3D,
        VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB, VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING,
        VIRTIO_GPU_CMD_RESOURCE_FLUSH, VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB,
        VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB, VIRTIO_GPU_CMD_RESOURCE_UNREF,
        VIRTIO_GPU_CMD_SET_SCANOUT, VIRTIO_GPU_CMD_SUBMIT_3D, VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D,
        VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D,
        VIRTIO_GPU_CMD_UPDATE_CURSOR, VIRTIO_GPU_CONTEXT_INIT_CAPSET_ID_MASK,
        VIRTIO_GPU_QUEUE_CONTROL, VIRTIO_GPU_QUEUE_CURSOR, VIRTIO_GPU_RESP_OK_CAPSET,
        VIRTIO_GPU_RESP_OK_CAPSET_INFO, VIRTIO_GPU_RESP_OK_DISPLAY_INFO,
        VIRTIO_GPU_RESP_OK_MAP_INFO, VIRTIO_GPU_RESP_OK_NODATA,
    },
    syscall::{EINVAL, EIO, ENOMEM},
};

use super::pci_transport::{DmaSegment, VirtioTransport};

#[inline]
fn map_gpu_resp_error(resp_type: u32, expected_ok: u32) -> Result<(), i64> {
    if resp_type == expected_ok {
        return Ok(());
    }
    match resp_type {
        libhr_common::gpu::VIRTIO_GPU_RESP_ERR_OUT_OF_MEMORY => Err(-ENOMEM),
        libhr_common::gpu::VIRTIO_GPU_RESP_ERR_INVALID_SCANOUT_ID
        | libhr_common::gpu::VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID
        | libhr_common::gpu::VIRTIO_GPU_RESP_ERR_INVALID_CONTEXT_ID
        | libhr_common::gpu::VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER => Err(-EINVAL),
        _ => Err(-EIO),
    }
}

#[inline]
fn struct_seg_ro<T>(val: &T) -> DmaSegment {
    DmaSegment {
        phys_addr: (val as *const T) as usize as u64,
        len: size_of::<T>() as u32,
        device_writable: false,
    }
}

#[inline]
fn struct_seg_rw<T>(val: &mut T) -> DmaSegment {
    DmaSegment {
        phys_addr: (val as *mut T) as usize as u64,
        len: size_of::<T>() as u32,
        device_writable: true,
    }
}

fn send_nodata<T>(transport: &mut dyn VirtioTransport, req: &T) -> Result<(), i64> {
    let mut resp = VirtioGpuCtrlHdr::default();
    let segs = [struct_seg_ro(req), struct_seg_rw(&mut resp)];
    transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)?;
    map_gpu_resp_error(resp.cmd_type, VIRTIO_GPU_RESP_OK_NODATA)
}

pub(crate) fn get_display_info(
    transport: &mut dyn VirtioTransport,
) -> Result<VirtioGpuRespDisplayInfo, i64> {
    let req = VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_GET_DISPLAY_INFO);
    let mut resp = VirtioGpuRespDisplayInfo::default();
    let segs = [struct_seg_ro(&req), struct_seg_rw(&mut resp)];
    transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)?;
    map_gpu_resp_error(resp.hdr.cmd_type, VIRTIO_GPU_RESP_OK_DISPLAY_INFO)?;
    Ok(resp)
}

pub(crate) fn get_capset_info(
    transport: &mut dyn VirtioTransport,
    capset_index: u32,
) -> Result<VirtioGpuRespCapsetInfo, i64> {
    let req = VirtioGpuGetCapsetInfo {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_GET_CAPSET_INFO),
        capset_index,
        padding: 0,
    };
    let mut resp = VirtioGpuRespCapsetInfo::default();
    let segs = [struct_seg_ro(&req), struct_seg_rw(&mut resp)];
    transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)?;
    map_gpu_resp_error(resp.hdr.cmd_type, VIRTIO_GPU_RESP_OK_CAPSET_INFO)?;
    Ok(resp)
}

pub(crate) fn get_capset(
    transport: &mut dyn VirtioTransport,
    capset_id: u32,
    capset_version: u32,
    max_size: u32,
) -> Result<Vec<u8>, i64> {
    let capped = (max_size as usize).clamp(1, MAX_RING3_GPU_CAPSET_BYTES);
    let req = VirtioGpuGetCapset {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_GET_CAPSET),
        capset_id,
        capset_version,
    };
    let mut hdr = VirtioGpuCtrlHdr::default();
    let mut payload = vec![0u8; capped];
    let segs = [
        struct_seg_ro(&req),
        struct_seg_rw(&mut hdr),
        DmaSegment {
            phys_addr: payload.as_mut_ptr() as usize as u64,
            len: capped as u32,
            device_writable: true,
        },
    ];
    let written = transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)? as usize;
    map_gpu_resp_error(hdr.cmd_type, VIRTIO_GPU_RESP_OK_CAPSET)?;
    let data_len = written
        .saturating_sub(size_of::<VirtioGpuCtrlHdr>())
        .min(capped);
    payload.truncate(data_len);
    Ok(payload)
}

pub(crate) fn resource_create_2d(
    transport: &mut dyn VirtioTransport,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
) -> Result<(), i64> {
    let req = VirtioGpuResourceCreate2d {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D),
        resource_id,
        format,
        width,
        height,
    };
    send_nodata(transport, &req)
}

pub(crate) fn resource_unref(
    transport: &mut dyn VirtioTransport,
    resource_id: u32,
) -> Result<(), i64> {
    let req = VirtioGpuResourceUnref {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_UNREF),
        resource_id,
        padding: 0,
    };
    send_nodata(transport, &req)
}

pub(crate) fn resource_attach_backing(
    transport: &mut dyn VirtioTransport,
    resource_id: u32,
    entries: &[VirtioGpuMemEntry],
) -> Result<(), i64> {
    if entries.is_empty() {
        return Err(-EINVAL);
    }
    let Some(entries_bytes) = entries.len().checked_mul(size_of::<VirtioGpuMemEntry>()) else {
        return Err(-EINVAL);
    };
    let Ok(entries_len_u32) = u32::try_from(entries_bytes) else {
        return Err(-EINVAL);
    };
    let req = VirtioGpuResourceAttachBacking {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING),
        resource_id,
        nr_entries: entries.len() as u32,
    };
    let mut resp = VirtioGpuCtrlHdr::default();
    let segs = [
        struct_seg_ro(&req),
        DmaSegment {
            phys_addr: entries.as_ptr() as usize as u64,
            len: entries_len_u32,
            device_writable: false,
        },
        struct_seg_rw(&mut resp),
    ];
    transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)?;
    map_gpu_resp_error(resp.cmd_type, VIRTIO_GPU_RESP_OK_NODATA)
}

pub(crate) fn resource_detach_backing(
    transport: &mut dyn VirtioTransport,
    resource_id: u32,
) -> Result<(), i64> {
    let req = VirtioGpuResourceDetachBacking {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING),
        resource_id,
        padding: 0,
    };
    send_nodata(transport, &req)
}

pub(crate) fn set_scanout(
    transport: &mut dyn VirtioTransport,
    scanout_id: u32,
    resource_id: u32,
    rect: VirtioGpuRect,
) -> Result<(), i64> {
    let req = VirtioGpuSetScanout {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_SET_SCANOUT),
        r: rect,
        scanout_id,
        resource_id,
    };
    send_nodata(transport, &req)
}

pub(crate) fn transfer_to_host_2d(
    transport: &mut dyn VirtioTransport,
    resource_id: u32,
    rect: VirtioGpuRect,
    offset: u64,
    fence_id: u64,
) -> Result<(), i64> {
    let mut hdr = VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D);
    if fence_id != 0 {
        hdr = hdr.with_fence(fence_id);
    }
    let req = VirtioGpuTransferToHost2d {
        hdr,
        r: rect,
        offset,
        resource_id,
        padding: 0,
    };
    send_nodata(transport, &req)
}

pub(crate) fn resource_flush(
    transport: &mut dyn VirtioTransport,
    resource_id: u32,
    rect: VirtioGpuRect,
    fence_id: u64,
) -> Result<(), i64> {
    let mut hdr = VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_FLUSH);
    if fence_id != 0 {
        hdr = hdr.with_fence(fence_id);
    }
    let req = VirtioGpuResourceFlush {
        hdr,
        r: rect,
        resource_id,
        padding: 0,
    };
    send_nodata(transport, &req)
}

pub(crate) fn update_cursor(
    transport: &mut dyn VirtioTransport,
    scanout_id: u32,
    resource_id: u32,
    x: u32,
    y: u32,
    hot_x: u32,
    hot_y: u32,
) -> Result<(), i64> {
    let req = VirtioGpuUpdateCursor {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_UPDATE_CURSOR),
        pos: VirtioGpuCursorPos {
            scanout_id,
            x,
            y,
            padding: 0,
        },
        resource_id,
        hot_x,
        hot_y,
        padding: 0,
    };
    let segs = [struct_seg_ro(&req)];
    let _written = transport.submit_chain(VIRTIO_GPU_QUEUE_CURSOR, &segs)?;
    Ok(())
}

pub(crate) fn move_cursor(
    transport: &mut dyn VirtioTransport,
    scanout_id: u32,
    x: u32,
    y: u32,
) -> Result<(), i64> {
    let req = VirtioGpuUpdateCursor {
        hdr: VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_MOVE_CURSOR),
        pos: VirtioGpuCursorPos {
            scanout_id,
            x,
            y,
            padding: 0,
        },
        resource_id: 0,
        hot_x: 0,
        hot_y: 0,
        padding: 0,
    };
    let segs = [struct_seg_ro(&req)];
    let _written = transport.submit_chain(VIRTIO_GPU_QUEUE_CURSOR, &segs)?;
    Ok(())
}

pub(crate) fn ctx_create(
    transport: &mut dyn VirtioTransport,
    ctx_id: u32,
    capset_id: u32,
    context_init_supported: bool,
    debug_name: &[u8],
) -> Result<(), i64> {
    let mut req = VirtioGpuCtxCreate {
        hdr: VirtioGpuCtrlHdr::with_ctx(VIRTIO_GPU_CMD_CTX_CREATE, ctx_id),
        nlen: 0,
        context_init: if context_init_supported && capset_id != 0 {
            capset_id & VIRTIO_GPU_CONTEXT_INIT_CAPSET_ID_MASK
        } else {
            0
        },
        debug_name: [0; 64],
    };
    let copy_len = debug_name.len().min(req.debug_name.len());
    req.debug_name[..copy_len].copy_from_slice(&debug_name[..copy_len]);
    req.nlen = copy_len as u32;
    send_nodata(transport, &req)
}

pub(crate) fn ctx_destroy(transport: &mut dyn VirtioTransport, ctx_id: u32) -> Result<(), i64> {
    let req = VirtioGpuCtxDestroy {
        hdr: VirtioGpuCtrlHdr::with_ctx(VIRTIO_GPU_CMD_CTX_DESTROY, ctx_id),
    };
    send_nodata(transport, &req)
}

pub(crate) fn ctx_attach_resource(
    transport: &mut dyn VirtioTransport,
    ctx_id: u32,
    resource_id: u32,
) -> Result<(), i64> {
    let req = VirtioGpuCtxResource {
        hdr: VirtioGpuCtrlHdr::with_ctx(VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE, ctx_id),
        resource_id,
        padding: 0,
    };
    send_nodata(transport, &req)
}

pub(crate) fn ctx_detach_resource(
    transport: &mut dyn VirtioTransport,
    ctx_id: u32,
    resource_id: u32,
) -> Result<(), i64> {
    let req = VirtioGpuCtxResource {
        hdr: VirtioGpuCtrlHdr::with_ctx(VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE, ctx_id),
        resource_id,
        padding: 0,
    };
    send_nodata(transport, &req)
}

pub(crate) fn resource_create_3d(
    transport: &mut dyn VirtioTransport,
    mut req: VirtioGpuResourceCreate3d,
) -> Result<(), i64> {
    req.hdr = VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_CREATE_3D);
    req.padding = 0;
    send_nodata(transport, &req)
}

pub(crate) fn resource_create_blob(
    transport: &mut dyn VirtioTransport,
    ctx_id: u32,
    mut req: VirtioGpuResourceCreateBlob,
    entries: &[VirtioGpuMemEntry],
) -> Result<(), i64> {
    req.hdr = VirtioGpuCtrlHdr::with_ctx(VIRTIO_GPU_CMD_RESOURCE_CREATE_BLOB, ctx_id);
    req.nr_entries = entries.len() as u32;
    let mut resp = VirtioGpuCtrlHdr::default();
    if entries.is_empty() {
        let segs = [struct_seg_ro(&req), struct_seg_rw(&mut resp)];
        transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)?;
    } else {
        let entries_bytes = entries
            .len()
            .checked_mul(size_of::<VirtioGpuMemEntry>())
            .ok_or(-EINVAL)?;
        let Ok(entries_len_u32) = u32::try_from(entries_bytes) else {
            return Err(-EINVAL);
        };
        let segs = [
            struct_seg_ro(&req),
            DmaSegment {
                phys_addr: entries.as_ptr() as usize as u64,
                len: entries_len_u32,
                device_writable: false,
            },
            struct_seg_rw(&mut resp),
        ];
        transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)?;
    }
    map_gpu_resp_error(resp.cmd_type, VIRTIO_GPU_RESP_OK_NODATA)
}

pub(crate) fn resource_map_blob(
    transport: &mut dyn VirtioTransport,
    ctx_id: u32,
    resource_id: u32,
    shm_offset: u64,
) -> Result<u32, i64> {
    let hdr = if ctx_id != 0 {
        VirtioGpuCtrlHdr::with_ctx(VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB, ctx_id)
    } else {
        VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB)
    };
    let req = VirtioGpuResourceMapBlob {
        hdr,
        resource_id,
        padding: 0,
        offset: shm_offset,
    };
    let mut resp = VirtioGpuRespMapInfo::default();
    let segs = [struct_seg_ro(&req), struct_seg_rw(&mut resp)];
    let _written = transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)?;
    map_gpu_resp_error(resp.hdr.cmd_type, VIRTIO_GPU_RESP_OK_MAP_INFO)?;
    Ok(resp.map_info)
}

pub(crate) fn resource_unmap_blob(
    transport: &mut dyn VirtioTransport,
    ctx_id: u32,
    resource_id: u32,
) -> Result<(), i64> {
    let hdr = if ctx_id != 0 {
        VirtioGpuCtrlHdr::with_ctx(VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB, ctx_id)
    } else {
        VirtioGpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB)
    };
    let req = VirtioGpuResourceUnmapBlob {
        hdr,
        resource_id,
        padding: 0,
    };
    send_nodata(transport, &req)
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Transfer3dParams {
    pub ctx_id: u32,
    pub resource_id: u32,
    pub box_: VirtioGpuBox,
    pub offset: u64,
    pub level: u32,
    pub stride: u32,
    pub layer_stride: u32,
    pub fence_id: u64,
}

pub(crate) fn transfer_3d(
    transport: &mut dyn VirtioTransport,
    to_host: bool,
    params: Transfer3dParams,
) -> Result<(), i64> {
    let cmd = if to_host {
        VIRTIO_GPU_CMD_TRANSFER_TO_HOST_3D
    } else {
        VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D
    };
    let mut hdr = VirtioGpuCtrlHdr::with_ctx(cmd, params.ctx_id);
    if params.fence_id != 0 {
        hdr = hdr.with_fence(params.fence_id);
    }
    let req = VirtioGpuTransferHost3d {
        hdr,
        r#box: params.box_,
        offset: params.offset,
        resource_id: params.resource_id,
        level: params.level,
        stride: params.stride,
        layer_stride: params.layer_stride,
    };
    send_nodata(transport, &req)
}

pub(crate) fn submit_3d(
    transport: &mut dyn VirtioTransport,
    ctx_id: u32,
    cmd_bytes: &[u8],
    fence_id: u64,
) -> Result<(), i64> {
    if cmd_bytes.is_empty() || (cmd_bytes.len() & 3) != 0 {
        return Err(-EINVAL);
    }
    let Ok(size_u32) = u32::try_from(cmd_bytes.len()) else {
        return Err(-EINVAL);
    };
    let mut hdr = VirtioGpuCtrlHdr::with_ctx(VIRTIO_GPU_CMD_SUBMIT_3D, ctx_id);
    if fence_id != 0 {
        hdr = hdr.with_fence(fence_id);
    }
    let req = VirtioGpuCmdSubmit {
        hdr,
        size: size_u32,
        padding: 0,
    };
    let mut resp = VirtioGpuCtrlHdr::default();
    let segs = [
        struct_seg_ro(&req),
        DmaSegment {
            phys_addr: cmd_bytes.as_ptr() as usize as u64,
            len: size_u32,
            device_writable: false,
        },
        struct_seg_rw(&mut resp),
    ];
    transport.submit_chain(VIRTIO_GPU_QUEUE_CONTROL, &segs)?;
    map_gpu_resp_error(resp.cmd_type, VIRTIO_GPU_RESP_OK_NODATA)
}

// ─── Strongly-Typed Gallium / Virgl3D Command Stream Builder ─────────────────

#[derive(Debug, Clone, Copy)]
pub struct VirglVertexElement {
    pub src_offset: u32,
    pub instance_divisor: u32,
    pub vertex_buffer_index: u32,
    pub src_format: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct VirglBlitParams {
    pub dst_res: u32,
    pub dst_format: u32,
    pub dst_rect: VirtioGpuRect,
    pub src_res: u32,
    pub src_format: u32,
    pub src_rect: VirtioGpuRect,
    pub filter: u32,
}

/// Builds little-endian dword command buffers compatible with upstream `virglrenderer`.
#[derive(Debug, Default)]
pub struct VirglCmdBuilder {
    words: Vec<u32>,
}

impl VirglCmdBuilder {
    pub fn new() -> Self {
        Self { words: Vec::new() }
    }

    pub fn as_bytes(&self) -> &[u8] {
        // SAFETY: `u32` has no padding and we only expose `len * 4` valid initialized bytes.
        unsafe {
            core::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.words.len() * 4)
        }
    }

    pub fn dwords(&self) -> &[u32] {
        &self.words
    }

    pub fn create_blend(&mut self, handle: u32, blend_enable: bool, colormask: u32) {
        // VIRGL_OBJ_BLEND_SIZE = VIRGL_MAX_COLOR_BUFS (8) + 3 = 11 payload dwords.
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_BLEND, 11));
        self.words.push(handle);
        self.words.push(0); // S0: independent=0, logicop=0, dither=0
        self.words.push(0); // S1: logicop_func=0
        let rt0 = u32::from(blend_enable) | ((colormask & 0x0F) << 27);
        self.words.push(rt0);
        for _ in 1..8 {
            self.words.push(0);
        }
    }

    pub(crate) fn create_rasterizer(
        &mut self,
        handle: u32,
        depth_clip: bool,
        scissor: bool,
        half_pixel_center: bool,
    ) {
        // VIRGL_OBJ_RS_SIZE = 9 payload dwords.
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_CREATE_OBJECT,
            VIRGL_OBJECT_RASTERIZER,
            9,
        ));
        let s0 = (u32::from(depth_clip) << 1)
            | (u32::from(scissor) << 14)
            | (u32::from(half_pixel_center) << 29);
        self.words.push(handle);
        self.words.push(s0);
        self.words.push(1.0f32.to_bits()); // point_size
        self.words.push(0); // sprite_coord_enable
        self.words.push(0); // S3
        self.words.push(1.0f32.to_bits()); // line_width
        self.words.push(0); // offset_units
        self.words.push(0); // offset_scale
        self.words.push(0); // offset_clamp
    }

    pub(crate) fn create_dsa(&mut self, handle: u32, depth_enable: bool) {
        // VIRGL_OBJ_DSA_SIZE = 5 payload dwords.
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_DSA, 5));
        self.words.push(handle);
        self.words.push(u32::from(depth_enable));
        self.words.push(0);
        self.words.push(0);
        self.words.push(0);
    }

    pub(crate) fn create_surface(
        &mut self,
        handle: u32,
        res_id: u32,
        format: u32,
        level: u32,
        layers: u32,
    ) {
        // VIRGL_OBJ_SURFACE_SIZE = 5 payload dwords.
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_CREATE_OBJECT,
            VIRGL_OBJECT_SURFACE,
            5,
        ));
        self.words.push(handle);
        self.words.push(res_id);
        self.words.push(format);
        self.words.push(level);
        self.words.push(layers);
    }

    /// Encodes a single-packet ASCII TGSI shader (`num_tokens` must be `> 0` for `tgsi_text_translate`).
    pub(crate) fn create_shader_tgsi(
        &mut self,
        handle: u32,
        shader_type: u32,
        tgsi_text: &str,
        num_tokens: u32,
    ) {
        let raw = tgsi_text.as_bytes();
        let len_with_nul = raw.len() + 1;
        let str_dwords = len_with_nul.div_ceil(4);
        let payload_dwords = (5 + str_dwords) as u32;
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_CREATE_OBJECT,
            VIRGL_OBJECT_SHADER,
            payload_dwords,
        ));
        self.words.push(handle);
        self.words.push(shader_type);
        // Single packet: bit 31 = 0, lower 31 bits = total byte length including trailing NUL.
        self.words.push((len_with_nul as u32) & 0x7FFF_FFFF);
        self.words.push(num_tokens.max(64));
        self.words.push(0); // so_num_outputs = 0
        for chunk_idx in 0..str_dwords {
            let base = chunk_idx * 4;
            let mut bytes = [0u8; 4];
            for (slot, b) in bytes.iter_mut().enumerate() {
                let pos = base + slot;
                if pos < raw.len() {
                    *b = raw[pos];
                }
            }
            self.words.push(u32::from_le_bytes(bytes));
        }
    }

    pub(crate) fn create_vertex_elements(&mut self, handle: u32, elements: &[VirglVertexElement]) {
        let payload_dwords = (1 + elements.len() * 4) as u32;
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_CREATE_OBJECT,
            VIRGL_OBJECT_VERTEX_ELEMENTS,
            payload_dwords,
        ));
        self.words.push(handle);
        for el in elements {
            self.words.push(el.src_offset);
            self.words.push(el.instance_divisor);
            self.words.push(el.vertex_buffer_index);
            self.words.push(el.src_format);
        }
    }

    pub(crate) fn bind_object(&mut self, handle: u32, obj_type: u32) {
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_BIND_OBJECT, obj_type, 1));
        self.words.push(handle);
    }

    pub(crate) fn bind_shader(&mut self, handle: u32, shader_type: u32) {
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_BIND_SHADER, VIRGL_OBJECT_NULL, 2));
        self.words.push(handle);
        self.words.push(shader_type);
    }

    pub(crate) fn destroy_object(&mut self, handle: u32, obj_type: u32) {
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_DESTROY_OBJECT, obj_type, 1));
        self.words.push(handle);
    }

    pub(crate) fn set_framebuffer_state(&mut self, zsurf_handle: u32, cbuf_handles: &[u32]) {
        let payload = (2 + cbuf_handles.len()) as u32;
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_SET_FRAMEBUFFER_STATE,
            VIRGL_OBJECT_NULL,
            payload,
        ));
        self.words.push(cbuf_handles.len() as u32);
        self.words.push(zsurf_handle);
        for &h in cbuf_handles {
            self.words.push(h);
        }
    }

    pub(crate) fn set_viewport_state(&mut self, width: u32, height: u32) {
        // VIRGL_SET_VIEWPORT_STATE_SIZE(1) = 7 payload dwords.
        let half_w = (width as f32) * 0.5;
        let half_h = (height as f32) * 0.5;
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_SET_VIEWPORT_STATE,
            VIRGL_OBJECT_NULL,
            7,
        ));
        self.words.push(0); // start_slot
        self.words.push(half_w.to_bits());
        self.words.push((-half_h).to_bits());
        self.words.push(0.5f32.to_bits());
        self.words.push(half_w.to_bits());
        self.words.push(half_h.to_bits());
        self.words.push(0.5f32.to_bits());
    }

    pub fn set_scissor_state(&mut self, min_x: u16, min_y: u16, max_x: u16, max_y: u16) {
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_SET_SCISSOR_STATE,
            VIRGL_OBJECT_NULL,
            3,
        ));
        self.words.push(0); // start_slot
        self.words.push(u32::from(min_x) | (u32::from(min_y) << 16));
        self.words.push(u32::from(max_x) | (u32::from(max_y) << 16));
    }

    pub(crate) fn set_vertex_buffers(&mut self, stride: u32, offset: u32, res_handle: u32) {
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_SET_VERTEX_BUFFERS,
            VIRGL_OBJECT_NULL,
            3,
        ));
        self.words.push(stride);
        self.words.push(offset);
        self.words.push(res_handle);
    }

    pub(crate) fn resource_inline_write_buffer(
        &mut self,
        res_handle: u32,
        x_offset: u32,
        data: &[u8],
    ) {
        let data_dwords = data.len().div_ceil(4);
        let payload = (11 + data_dwords) as u32;
        self.words.push(virgl_cmd0(
            VIRGL_CCMD_RESOURCE_INLINE_WRITE,
            VIRGL_OBJECT_NULL,
            payload,
        ));
        self.words.push(res_handle);
        self.words.push(0); // level
        self.words.push(0); // usage
        self.words.push(0); // stride
        self.words.push(0); // layer_stride
        self.words.push(x_offset);
        self.words.push(0); // y
        self.words.push(0); // z
        self.words.push(data.len() as u32); // w
        self.words.push(1); // h
        self.words.push(1); // d
        for chunk_idx in 0..data_dwords {
            let base = chunk_idx * 4;
            let mut bytes = [0u8; 4];
            for (slot, b) in bytes.iter_mut().enumerate() {
                let pos = base + slot;
                if pos < data.len() {
                    *b = data[pos];
                }
            }
            self.words.push(u32::from_le_bytes(bytes));
        }
    }

    pub(crate) fn clear_color(&mut self, r: f32, g: f32, b: f32, a: f32) {
        // VIRGL_OBJ_CLEAR_SIZE = 8 payload dwords.
        let depth_bits = 1.0f64.to_bits();
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_CLEAR, VIRGL_OBJECT_NULL, 8));
        self.words.push(PIPE_CLEAR_COLOR0);
        self.words.push(r.to_bits());
        self.words.push(g.to_bits());
        self.words.push(b.to_bits());
        self.words.push(a.to_bits());
        self.words.push((depth_bits & 0xFFFF_FFFF) as u32);
        self.words.push((depth_bits >> 32) as u32);
        self.words.push(0); // stencil
    }

    pub(crate) fn draw_vbo(&mut self, start: u32, count: u32, mode: u32) {
        // VIRGL_DRAW_VBO_SIZE = 12 payload dwords.
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_DRAW_VBO, VIRGL_OBJECT_NULL, 12));
        self.words.push(start);
        self.words.push(count);
        self.words.push(mode);
        self.words.push(0); // indexed
        self.words.push(1); // instance_count
        self.words.push(0); // index_bias
        self.words.push(0); // start_instance
        self.words.push(0); // primitive_restart
        self.words.push(0); // restart_index
        self.words.push(0); // min_index
        self.words.push(count.saturating_sub(1)); // max_index
        self.words.push(0); // count_from_so
    }

    pub fn blit(&mut self, params: VirglBlitParams) {
        // VIRGL_CMD_BLIT_SIZE = 21 payload dwords.
        let s0 = (PIPE_MASK_RGBA & 0xFF) | ((params.filter & 0x03) << 8);
        self.words
            .push(virgl_cmd0(VIRGL_CCMD_BLIT, VIRGL_OBJECT_NULL, 21));
        self.words.push(s0);
        self.words.push(0); // scissor min
        self.words.push(0); // scissor max
        self.words.push(params.dst_res);
        self.words.push(0); // dst_level
        self.words.push(params.dst_format);
        self.words.push(params.dst_rect.x);
        self.words.push(params.dst_rect.y);
        self.words.push(0); // dst_z
        self.words.push(params.dst_rect.width);
        self.words.push(params.dst_rect.height);
        self.words.push(1); // dst_d
        self.words.push(params.src_res);
        self.words.push(0); // src_level
        self.words.push(params.src_format);
        self.words.push(params.src_rect.x);
        self.words.push(params.src_rect.y);
        self.words.push(0); // src_z
        self.words.push(params.src_rect.width);
        self.words.push(params.src_rect.height);
        self.words.push(1); // src_d
    }
}
