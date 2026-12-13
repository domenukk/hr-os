//! Capability-isolated Ring-3 GPU client SDK (`HROS_SYS_GPU_*` & `HROS_SYS_FB_PRESENT_RECT`).
//!
//! Unprivileged Ring-3 processes use this module to inspect GPU capabilities, allocate isolated
//! per-PID Virgl3D/Venus contexts, import `PTE_USER`-verified scatter-gather buffers as 2D/3D/blob
//! resources, submit hardware command streams, flush tight dirty scanout rectangles, and wait on
//! monotonic 64-bit hardware fences without ever touching PCI config space or MMIO BARs.

use libhr_common::{
    gpu::{
        GpuBackendKind, Ring3FbDirtyPresentReq, Ring3GpuCapsetReq, Ring3GpuCtxReq,
        Ring3GpuDestroyReq, Ring3GpuImportVmoReq, Ring3GpuInfo, Ring3GpuSubmitReq,
        Ring3GpuTransferReq, GPU_DESTROY_KIND_CONTEXT, GPU_DESTROY_KIND_RESOURCE,
        GPU_RESOURCE_KIND_2D, GPU_RESOURCE_KIND_3D, GPU_RESOURCE_KIND_BLOB, GPU_SUBMIT_OP_2D_FLUSH,
        GPU_SUBMIT_OP_3D_CMD, GPU_SUBMIT_OP_CURSOR_MOVE, GPU_SUBMIT_OP_CURSOR_UPDATE,
        GPU_SUBMIT_OP_PAGE_FLIP, GPU_TRANSFER_FROM_HOST, GPU_TRANSFER_TO_HOST,
        MAX_RING3_GPU_DEBUG_NAME_BYTES,
    },
    syscall::{
        EINVAL, HROS_SYS_FB_PRESENT_RECT, HROS_SYS_GPU_CAPSET, HROS_SYS_GPU_CREATE_CTX,
        HROS_SYS_GPU_DESTROY, HROS_SYS_GPU_IMPORT_VMO, HROS_SYS_GPU_INFO, HROS_SYS_GPU_SUBMIT,
        HROS_SYS_GPU_TRANSFER, HROS_SYS_GPU_WAIT_FENCE,
    },
};

use crate::syscall::syscall1;

/// Query active GPU hardware capabilities (`HROS_SYS_GPU_INFO`).
pub fn gpu_query_info() -> Result<Ring3GpuInfo, i64> {
    let mut info = Ring3GpuInfo::default();
    // SAFETY: `info` is stack-allocated and writable across `size_of::<Ring3GpuInfo>()`.
    let rc = unsafe { syscall1(HROS_SYS_GPU_INFO, (&raw mut info) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(info)
    }
}

static LAST_GPU_QUERY_ERRNO: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);

/// Returns the negative errno from the last failed [`gpu_backend_kind`] syscall, or `0`.
pub fn gpu_last_query_errno() -> i64 {
    LAST_GPU_QUERY_ERRNO.load(core::sync::atomic::Ordering::Relaxed)
}

/// Returns the active [`GpuBackendKind`] reported by the microkernel.
pub fn gpu_backend_kind() -> GpuBackendKind {
    match gpu_query_info() {
        Ok(info) => {
            LAST_GPU_QUERY_ERRNO.store(0, core::sync::atomic::Ordering::Relaxed);
            GpuBackendKind::from_u32(info.backend)
        }
        Err(errno) => {
            LAST_GPU_QUERY_ERRNO.store(errno, core::sync::atomic::Ordering::Relaxed);
            GpuBackendKind::None
        }
    }
}

/// Create an isolated per-PID Virgl3D or Venus rendering context (`HROS_SYS_GPU_CREATE_CTX`).
pub fn gpu_create_context(capset_id: u32, debug_name: &str) -> Result<u32, i64> {
    let bytes = debug_name.as_bytes();
    let copy_len = bytes.len().min(MAX_RING3_GPU_DEBUG_NAME_BYTES);
    let mut req = Ring3GpuCtxReq {
        capset_id,
        flags: 0,
        name_len: copy_len as u32,
        out_ctx_id: 0,
        debug_name: [0; MAX_RING3_GPU_DEBUG_NAME_BYTES],
    };
    req.debug_name[..copy_len].copy_from_slice(&bytes[..copy_len]);
    // SAFETY: `req` is valid and writable across `size_of::<Ring3GpuCtxReq>()`.
    let rc = unsafe { syscall1(HROS_SYS_GPU_CREATE_CTX, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req.out_ctx_id)
    }
}

/// Import a Ring-3 byte slice as a pinned scatter-gather 2D VirtIO-GPU resource.
pub fn gpu_import_2d(format: u32, width: u32, height: u32, pixels: &[u8]) -> Result<u32, i64> {
    let mut req = Ring3GpuImportVmoReq {
        kind: GPU_RESOURCE_KIND_2D,
        format,
        width,
        height,
        depth: 1,
        array_size: 1,
        user_ptr: pixels.as_ptr() as usize as u64,
        byte_len: pixels.len() as u64,
        ..Default::default()
    };
    // SAFETY: `req` is valid and writable; kernel validates `pixels` via `PTE_USER` walk.
    let rc = unsafe { syscall1(HROS_SYS_GPU_IMPORT_VMO, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req.out_res_id)
    }
}

/// Parameters for importing a Ring-3 3D VirtIO-GPU resource attached to `ctx_id`.
#[derive(Debug, Clone, Copy)]
pub struct GpuImport3dDesc {
    pub ctx_id: u32,
    pub target: u32,
    pub format: u32,
    pub bind: u32,
    pub width: u32,
    pub height: u32,
    pub depth: u32,
    pub array_size: u32,
    pub last_level: u32,
    pub nr_samples: u32,
    pub flags: u32,
}

/// Import a Ring-3 buffer as a pinned scatter-gather 3D resource attached to `desc.ctx_id`.
pub fn gpu_import_3d(desc: GpuImport3dDesc, backing: Option<&mut [u8]>) -> Result<u32, i64> {
    let (user_ptr, byte_len) = match backing {
        Some(buf) => (buf.as_mut_ptr() as usize as u64, buf.len() as u64),
        None => (0, 0),
    };
    let mut req = Ring3GpuImportVmoReq {
        kind: GPU_RESOURCE_KIND_3D,
        ctx_id: desc.ctx_id,
        target: desc.target,
        format: desc.format,
        bind: desc.bind,
        width: desc.width,
        height: desc.height,
        depth: desc.depth,
        array_size: desc.array_size.max(1),
        last_level: desc.last_level,
        nr_samples: desc.nr_samples,
        flags: desc.flags,
        user_ptr,
        byte_len,
        ..Default::default()
    };
    // SAFETY: `req` is valid and writable across `size_of::<Ring3GpuImportVmoReq>()`.
    let rc = unsafe { syscall1(HROS_SYS_GPU_IMPORT_VMO, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req.out_res_id)
    }
}

/// Import a VirtIO-GPU blob resource (`VIRTIO_GPU_F_RESOURCE_BLOB`).
pub fn gpu_import_blob(
    ctx_id: u32,
    blob_mem: u32,
    blob_flags: u32,
    blob_id: u64,
    size: u64,
    backing: Option<&mut [u8]>,
) -> Result<u32, i64> {
    let user_ptr = backing.map_or(0, |b| b.as_mut_ptr() as usize as u64);
    let mut req = Ring3GpuImportVmoReq {
        kind: GPU_RESOURCE_KIND_BLOB,
        ctx_id,
        blob_mem,
        blob_flags,
        blob_id,
        user_ptr,
        byte_len: size,
        ..Default::default()
    };
    // SAFETY: `req` is valid and writable across `size_of::<Ring3GpuImportVmoReq>()`.
    let rc = unsafe { syscall1(HROS_SYS_GPU_IMPORT_VMO, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req.out_res_id)
    }
}

/// Submit a 2D dirty-rectangle flush on an owned VirtIO-GPU resource. Returns fence ID.
pub fn gpu_submit_2d_flush(
    resource_id: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> Result<u64, i64> {
    let mut req = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_2D_FLUSH,
        resource_id,
        x,
        y,
        width,
        height,
        ..Default::default()
    };
    // SAFETY: `req` is stack-allocated and writable.
    let rc = unsafe { syscall1(HROS_SYS_GPU_SUBMIT, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req.out_fence_id)
    }
}

/// Submit a dword-aligned Virgl3D/Venus command stream to `ctx_id`. Returns fence ID.
pub fn gpu_submit_3d(ctx_id: u32, cmd_bytes: &[u8]) -> Result<u64, i64> {
    if cmd_bytes.is_empty() || (cmd_bytes.len() & 3) != 0 {
        return Err(-EINVAL);
    }
    let mut req = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_3D_CMD,
        ctx_id,
        cmd_ptr: cmd_bytes.as_ptr() as usize as u64,
        cmd_len: cmd_bytes.len() as u32,
        ..Default::default()
    };
    // SAFETY: `req` is stack-allocated and writable; kernel validates `cmd_ptr` under SMAP.
    let rc = unsafe { syscall1(HROS_SYS_GPU_SUBMIT, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req.out_fence_id)
    }
}

/// Flip an owned 2D resource onto `scanout_id`. Returns fence ID.
pub fn gpu_page_flip(
    scanout_id: u32,
    resource_id: u32,
    width: u32,
    height: u32,
) -> Result<u64, i64> {
    let mut req = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_PAGE_FLIP,
        scanout_id,
        resource_id,
        width,
        height,
        ..Default::default()
    };
    // SAFETY: `req` is stack-allocated and writable.
    let rc = unsafe { syscall1(HROS_SYS_GPU_SUBMIT, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req.out_fence_id)
    }
}

/// Update hardware cursor resource & hotspot on `scanout_id`.
pub fn gpu_cursor_update(
    scanout_id: u32,
    resource_id: u32,
    x: u32,
    y: u32,
    hot_x: u32,
    hot_y: u32,
) -> Result<(), i64> {
    let mut req = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_CURSOR_UPDATE,
        scanout_id,
        resource_id,
        x,
        y,
        width: hot_x,
        height: hot_y,
        ..Default::default()
    };
    // SAFETY: `req` is stack-allocated and writable.
    let rc = unsafe { syscall1(HROS_SYS_GPU_SUBMIT, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(())
    }
}

/// Move hardware cursor to `(x, y)` on `scanout_id`.
pub fn gpu_cursor_move(scanout_id: u32, x: u32, y: u32) -> Result<(), i64> {
    let mut req = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_CURSOR_MOVE,
        scanout_id,
        x,
        y,
        ..Default::default()
    };
    // SAFETY: `req` is stack-allocated and writable.
    let rc = unsafe { syscall1(HROS_SYS_GPU_SUBMIT, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(())
    }
}

/// Transfer a 3D resource box to or from the host GPU (`HROS_SYS_GPU_TRANSFER`).
pub fn gpu_transfer_3d(to_host: bool, mut req: Ring3GpuTransferReq) -> Result<u64, i64> {
    req.direction = if to_host {
        GPU_TRANSFER_TO_HOST
    } else {
        GPU_TRANSFER_FROM_HOST
    };
    // SAFETY: `req` is stack-allocated and writable.
    let rc = unsafe { syscall1(HROS_SYS_GPU_TRANSFER, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req.out_fence_id)
    }
}

/// Wait for monotonic hardware fence `fence_id` (`HROS_SYS_GPU_WAIT_FENCE`).
pub fn gpu_wait_fence(fence_id: u64) -> Result<(), i64> {
    // SAFETY: Scalar syscall argument only.
    let rc = unsafe { syscall1(HROS_SYS_GPU_WAIT_FENCE, fence_id as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(())
    }
}

/// Query capset metadata and optional payload bytes (`HROS_SYS_GPU_CAPSET`).
pub fn gpu_query_capset(
    capset_index: u32,
    out_buf: Option<&mut [u8]>,
) -> Result<Ring3GpuCapsetReq, i64> {
    let (out_ptr, out_cap) = match out_buf {
        Some(buf) => (buf.as_mut_ptr() as usize as u64, buf.len() as u32),
        None => (0, 0),
    };
    let mut req = Ring3GpuCapsetReq {
        capset_index,
        out_ptr,
        out_cap,
        ..Default::default()
    };
    // SAFETY: `req` is valid and writable across `size_of::<Ring3GpuCapsetReq>()`.
    let rc = unsafe { syscall1(HROS_SYS_GPU_CAPSET, (&raw mut req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(req)
    }
}

/// Destroy an owned GPU context (`HROS_SYS_GPU_DESTROY`).
pub fn gpu_destroy_context(ctx_id: u32) -> Result<(), i64> {
    let req = Ring3GpuDestroyReq {
        kind: GPU_DESTROY_KIND_CONTEXT,
        id: ctx_id,
    };
    // SAFETY: `req` is valid and readable across `size_of::<Ring3GpuDestroyReq>()`.
    let rc = unsafe { syscall1(HROS_SYS_GPU_DESTROY, (&raw const req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(())
    }
}

/// Destroy an owned GPU resource and unpin its scatter-gather DMA backing.
pub fn gpu_destroy_resource(res_id: u32) -> Result<(), i64> {
    let req = Ring3GpuDestroyReq {
        kind: GPU_DESTROY_KIND_RESOURCE,
        id: res_id,
    };
    // SAFETY: `req` is valid and readable across `size_of::<Ring3GpuDestroyReq>()`.
    let rc = unsafe { syscall1(HROS_SYS_GPU_DESTROY, (&raw const req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(())
    }
}

/// Map an owned `HOST3D` blob resource into a Ring-3 user VMA (`HROS_SYS_GPU_MAP_BLOB`),
/// returning `(user_va, byte_len, map_info)`.
pub fn gpu_map_blob(res_id: u32) -> Result<(u64, u64, u32), i64> {
    let mut req = libhr_common::gpu::Ring3GpuMapBlobReq {
        resource_id: res_id,
        ..Default::default()
    };
    // SAFETY: `req` is valid and writable across `size_of::<Ring3GpuMapBlobReq>()`.
    let rc = unsafe {
        syscall1(
            libhr_common::syscall::HROS_SYS_GPU_MAP_BLOB,
            (&raw mut req) as usize as i64,
        )
    };
    if rc < 0 {
        Err(rc)
    } else {
        Ok((req.out_user_va, req.out_byte_len, req.out_map_info))
    }
}

/// Unmap an owned `HOST3D` blob resource from the Ring-3 VMA and PCI SHM BAR (`HROS_SYS_GPU_UNMAP_BLOB`).
pub fn gpu_unmap_blob(res_id: u32) -> Result<(), i64> {
    let req = libhr_common::gpu::Ring3GpuUnmapBlobReq {
        resource_id: res_id,
        reserved: 0,
    };
    // SAFETY: `req` is valid and readable across `size_of::<Ring3GpuUnmapBlobReq>()`.
    let rc = unsafe {
        syscall1(
            libhr_common::syscall::HROS_SYS_GPU_UNMAP_BLOB,
            (&raw const req) as usize as i64,
        )
    };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(())
    }
}

/// Present a tight dirty rectangle from a Ring-3 software framebuffer (`HROS_SYS_FB_PRESENT_RECT`).
pub fn fb_present_dirty_rect(
    src_ptr: *const u8,
    src_pitch: i64,
    x: i64,
    y: i64,
    width: i64,
    height: i64,
) -> Result<usize, i64> {
    let req = Ring3FbDirtyPresentReq {
        src_ptr: src_ptr as usize as u64,
        src_pitch,
        x,
        y,
        width,
        height,
    };
    // SAFETY: `req` is valid and readable across `size_of::<Ring3FbDirtyPresentReq>()`.
    let rc = unsafe { syscall1(HROS_SYS_FB_PRESENT_RECT, (&raw const req) as usize as i64) };
    if rc < 0 {
        Err(rc)
    } else {
        Ok(rc as usize)
    }
}

// ─── C-ABI FFI Exports for Compiled HR-Lang Userspace Programs ───────────────

#[no_mangle]
pub extern "C" fn hr_user_gpu_backend() -> i64 {
    gpu_backend_kind() as i64
}

#[no_mangle]
pub extern "C" fn hr_user_gpu_create_ctx(capset_id: i64) -> i64 {
    match gpu_create_context(capset_id.max(0) as u32, "hr-user") {
        Ok(id) => i64::from(id),
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn hr_user_gpu_wait_fence(fence_id: i64) -> i64 {
    if fence_id < 0 {
        return -EINVAL;
    }
    match gpu_wait_fence(fence_id as u64) {
        Ok(()) => 0,
        Err(e) => e,
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::Ordering;

    use super::*;
    use crate::syscall::{MOCK_SYSCALL_FN, MOCK_SYSCALL_LOCK};

    fn mock_gpu_syscall(nr: i64, a1: i64, _a2: i64, _a3: i64, _a4: i64) -> i64 {
        match nr {
            HROS_SYS_GPU_INFO => {
                let out = unsafe { &mut *(a1 as usize as *mut Ring3GpuInfo) };
                out.backend = GpuBackendKind::VirtioGpuVirgl as u32;
                out.width = 1280;
                out.height = 720;
                out.double_buffered = 1;
                0
            }
            HROS_SYS_GPU_CREATE_CTX => {
                let req = unsafe { &mut *(a1 as usize as *mut Ring3GpuCtxReq) };
                req.out_ctx_id = 42;
                0
            }
            HROS_SYS_GPU_SUBMIT => {
                let req = unsafe { &mut *(a1 as usize as *mut Ring3GpuSubmitReq) };
                req.out_fence_id = 77;
                0
            }
            HROS_SYS_GPU_WAIT_FENCE => 0,
            HROS_SYS_GPU_DESTROY => 0,
            HROS_SYS_FB_PRESENT_RECT => 4096,
            _ => -EINVAL,
        }
    }

    #[test]
    fn test_ring3_gpu_sdk_round_trip() {
        while MOCK_SYSCALL_LOCK.load(Ordering::Relaxed)
            || MOCK_SYSCALL_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        MOCK_SYSCALL_FN.store(mock_gpu_syscall as *const () as usize, Ordering::Release);

        let info = gpu_query_info().unwrap();
        assert_eq!(
            GpuBackendKind::from_u32(info.backend),
            GpuBackendKind::VirtioGpuVirgl
        );
        assert_eq!((info.width, info.height), (1280, 720));
        assert_eq!(gpu_create_context(2, "test").unwrap(), 42);
        assert_eq!(gpu_submit_3d(42, &[0u8; 8]).unwrap(), 77);
        assert_eq!(gpu_submit_3d(42, &[0u8; 3]), Err(-EINVAL));
        assert_eq!(gpu_wait_fence(77), Ok(()));
        assert_eq!(gpu_destroy_context(42), Ok(()));
        let dummy = [0u8; 64];
        assert_eq!(
            fb_present_dirty_rect(dummy.as_ptr(), 32, 0, 0, 8, 2).unwrap(),
            4096
        );

        MOCK_SYSCALL_FN.store(0, Ordering::Release);
        MOCK_SYSCALL_LOCK.store(false, Ordering::Release);
    }
}
