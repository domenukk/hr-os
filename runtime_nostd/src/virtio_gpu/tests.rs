//! Host unit tests for the modern VirtIO 1.2 GPU driver, Virgl3D command stream encoder,
//! double-buffered scanout page flipping, and microkernel per-PID client isolation.

use alloc::vec::Vec;
use core::mem::size_of;

use libhr_common::{
    gpu::{
        GpuBackendKind, Ring3GpuCtxReq, Ring3GpuDestroyReq, Ring3GpuSubmitReq, Ring3GpuTransferReq,
        VirtioGpuCmdSubmit, VirtioGpuConfig, VirtioGpuCtrlHdr, VirtioGpuCtxCreate,
        VirtioGpuDisplayOne, VirtioGpuGetCapsetInfo, VirtioGpuRect, VirtioGpuResourceCreate3d,
        VirtioGpuRespCapsetInfo, VirtioGpuRespDisplayInfo, VirtioGpuTransferHost3d,
        GPU_DESTROY_KIND_CONTEXT, GPU_DESTROY_KIND_RESOURCE, GPU_RESOURCE_KIND_2D,
        GPU_RESOURCE_KIND_3D, GPU_SUBMIT_OP_2D_FLUSH, GPU_SUBMIT_OP_3D_CMD, GPU_TRANSFER_FROM_HOST,
        PIPE_MASK_RGBA, PIPE_PRIM_TRIANGLES, VIRGL_CCMD_CLEAR, VIRGL_CCMD_CREATE_OBJECT,
        VIRGL_CCMD_DRAW_VBO, VIRGL_OBJECT_SHADER, VIRGL_SHADER_VERTEX, VIRTIO_F_VERSION_1_HI,
        VIRTIO_GPU_CAPSET_VENUS, VIRTIO_GPU_CAPSET_VIRGL2, VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE,
        VIRTIO_GPU_CMD_CTX_CREATE, VIRTIO_GPU_CMD_CTX_DESTROY, VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE,
        VIRTIO_GPU_CMD_GET_CAPSET, VIRTIO_GPU_CMD_GET_CAPSET_INFO, VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
        VIRTIO_GPU_CMD_MOVE_CURSOR, VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
        VIRTIO_GPU_CMD_RESOURCE_CREATE_2D, VIRTIO_GPU_CMD_RESOURCE_CREATE_3D,
        VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING, VIRTIO_GPU_CMD_RESOURCE_FLUSH,
        VIRTIO_GPU_CMD_RESOURCE_UNREF, VIRTIO_GPU_CMD_SET_SCANOUT, VIRTIO_GPU_CMD_SUBMIT_3D,
        VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D, VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
        VIRTIO_GPU_CMD_UPDATE_CURSOR, VIRTIO_GPU_F_CONTEXT_INIT, VIRTIO_GPU_F_RESOURCE_BLOB,
        VIRTIO_GPU_F_VIRGL, VIRTIO_GPU_QUEUE_CURSOR, VIRTIO_GPU_RESP_OK_CAPSET,
        VIRTIO_GPU_RESP_OK_CAPSET_INFO, VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA,
    },
    syscall::{EACCES, EINVAL, ENOENT, ENOSYS},
};

use super::{
    client_table::GpuResourceEntry,
    pci_transport::{DmaSegment, VirtioTransport},
    protocol::VirglCmdBuilder,
    syscall_handlers::{exec_create_ctx, exec_destroy, exec_submit, exec_transfer},
    VirtioGpuManager, SELFTEST_TEX_PIXELS, SELFTEST_VBO_FLOATS,
};

struct MockVirtioGpu {
    features: u64,
    config: VirtioGpuConfig,
    capsets: Vec<(u32, u32, u32)>,
    display_w: u32,
    display_h: u32,
    cmds_seen: Vec<u32>,
    last_submit_payload: Vec<u8>,
    last_attached_backing: Option<(u32, u64, u32)>,
    simulate_triangle_readback: bool,
    shm: Option<(u64, u64)>,
}

impl MockVirtioGpu {
    fn new(features: u64, capsets: Vec<(u32, u32, u32)>, w: u32, h: u32) -> Self {
        let num_capsets = capsets.len() as u32;
        Self {
            features: features | (u64::from(VIRTIO_F_VERSION_1_HI) << 32),
            config: VirtioGpuConfig {
                events_read: 0,
                events_clear: 0,
                num_scanouts: 1,
                num_capsets,
            },
            capsets,
            display_w: w,
            display_h: h,
            cmds_seen: Vec::new(),
            last_submit_payload: Vec::new(),
            last_attached_backing: None,
            simulate_triangle_readback: true,
            shm: None,
        }
    }
}

impl VirtioTransport for MockVirtioGpu {
    fn negotiated_features(&self) -> u64 {
        self.features
    }

    fn device_config(&self) -> VirtioGpuConfig {
        self.config
    }

    fn has_cursor_queue(&self) -> bool {
        true
    }

    fn shm_region(&self) -> Option<(u64, u64)> {
        self.shm
    }

    fn submit_chain(&mut self, queue_idx: u16, segments: &[DmaSegment]) -> Result<u32, i64> {
        let hdr = unsafe { *(segments[0].phys_addr as usize as *const VirtioGpuCtrlHdr) };
        self.cmds_seen.push(hdr.cmd_type);

        if queue_idx == VIRTIO_GPU_QUEUE_CURSOR {
            assert!(matches!(
                hdr.cmd_type,
                VIRTIO_GPU_CMD_UPDATE_CURSOR | VIRTIO_GPU_CMD_MOVE_CURSOR
            ));
            assert_eq!(segments[0].len as usize, 56);
            return Ok(0);
        }

        // Verify strict OASIS VirtIO 1.2 wire sizes & ctx_id invariants on 2D commands.
        match hdr.cmd_type {
            VIRTIO_GPU_CMD_RESOURCE_CREATE_2D
            | VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING
            | VIRTIO_GPU_CMD_SET_SCANOUT
            | VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D
            | VIRTIO_GPU_CMD_RESOURCE_FLUSH => {
                assert_eq!(hdr.ctx_id, 0, "2D commands must use ctx_id = 0");
            }
            VIRTIO_GPU_CMD_CTX_CREATE => {
                assert_eq!(segments[0].len as usize, size_of::<VirtioGpuCtxCreate>());
            }
            VIRTIO_GPU_CMD_RESOURCE_CREATE_3D => {
                assert_eq!(
                    segments[0].len as usize,
                    size_of::<VirtioGpuResourceCreate3d>()
                );
            }
            VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D => {
                assert_eq!(
                    segments[0].len as usize,
                    size_of::<VirtioGpuTransferHost3d>()
                );
            }
            VIRTIO_GPU_CMD_SUBMIT_3D => {
                assert_eq!(segments[0].len as usize, size_of::<VirtioGpuCmdSubmit>());
                assert_eq!(segments.len(), 3);
                let payload = unsafe {
                    core::slice::from_raw_parts(
                        segments[1].phys_addr as usize as *const u8,
                        segments[1].len as usize,
                    )
                };
                self.last_submit_payload = payload.to_vec();
            }
            _ => {}
        }

        if hdr.cmd_type == VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING {
            let entry = unsafe {
                *(segments[1].phys_addr as usize as *const libhr_common::gpu::VirtioGpuMemEntry)
            };
            let attach = unsafe {
                *(segments[0].phys_addr as usize
                    as *const libhr_common::gpu::VirtioGpuResourceAttachBacking)
            };
            if attach.resource_id == super::client_table::KERNEL_SELFTEST_RT_RES_ID {
                self.last_attached_backing = Some((attach.resource_id, entry.addr, entry.length));
            }
        }

        if hdr.cmd_type == VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D && self.simulate_triangle_readback {
            if let Some((_, addr, len)) = self.last_attached_backing {
                let pixels = unsafe {
                    core::slice::from_raw_parts_mut(addr as usize as *mut u32, (len / 4) as usize)
                };
                pixels.fill(0xFF0D_1429); // Clear color: R=13, G=20, B=41
                pixels[32 * 64 + 32] = 0xFF40_4080; // Triangle center: R=64, G=64, B=128
            }
        }

        let resp_seg = segments.iter().find(|s| s.device_writable).unwrap();
        match hdr.cmd_type {
            VIRTIO_GPU_CMD_GET_DISPLAY_INFO => {
                let resp =
                    unsafe { &mut *(resp_seg.phys_addr as usize as *mut VirtioGpuRespDisplayInfo) };
                resp.hdr.cmd_type = VIRTIO_GPU_RESP_OK_DISPLAY_INFO;
                resp.pmodes[0] = VirtioGpuDisplayOne {
                    r: VirtioGpuRect {
                        x: 0,
                        y: 0,
                        width: self.display_w,
                        height: self.display_h,
                    },
                    enabled: 1,
                    flags: 0,
                };
                Ok(size_of::<VirtioGpuRespDisplayInfo>() as u32)
            }
            VIRTIO_GPU_CMD_GET_CAPSET_INFO => {
                let req =
                    unsafe { *(segments[0].phys_addr as usize as *const VirtioGpuGetCapsetInfo) };
                let resp =
                    unsafe { &mut *(resp_seg.phys_addr as usize as *mut VirtioGpuRespCapsetInfo) };
                let (id, ver, sz) = self.capsets[req.capset_index as usize];
                resp.hdr.cmd_type = VIRTIO_GPU_RESP_OK_CAPSET_INFO;
                resp.capset_id = id;
                resp.capset_max_version = ver;
                resp.capset_max_size = sz;
                Ok(size_of::<VirtioGpuRespCapsetInfo>() as u32)
            }
            VIRTIO_GPU_CMD_GET_CAPSET => {
                let resp = unsafe { &mut *(resp_seg.phys_addr as usize as *mut VirtioGpuCtrlHdr) };
                resp.cmd_type = VIRTIO_GPU_RESP_OK_CAPSET;
                Ok((size_of::<VirtioGpuCtrlHdr>() + 16) as u32)
            }
            libhr_common::gpu::VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB => {
                assert_eq!(
                    segments[0].len as usize,
                    size_of::<libhr_common::gpu::VirtioGpuResourceMapBlob>()
                );
                let resp = unsafe {
                    &mut *(resp_seg.phys_addr as usize
                        as *mut libhr_common::gpu::VirtioGpuRespMapInfo)
                };
                resp.hdr.cmd_type = libhr_common::gpu::VIRTIO_GPU_RESP_OK_MAP_INFO;
                resp.map_info = libhr_common::gpu::VIRTIO_GPU_MAP_CACHE_CACHED;
                Ok(size_of::<libhr_common::gpu::VirtioGpuRespMapInfo>() as u32)
            }
            _ => {
                let resp = unsafe { &mut *(resp_seg.phys_addr as usize as *mut VirtioGpuCtrlHdr) };
                resp.cmd_type = VIRTIO_GPU_RESP_OK_NODATA;
                Ok(size_of::<VirtioGpuCtrlHdr>() as u32)
            }
        }
    }
}

#[test]
fn test_init_detects_2d_virgl_and_venus_backends_and_page_flips() {
    let mock_2d = MockVirtioGpu::new(0, Vec::new(), 1280, 720);
    let mut mgr_2d =
        VirtioGpuManager::init_with_scanouts(mock_2d, 0xBF00_0000, 0xBF80_0000).unwrap();
    assert_eq!(mgr_2d.backend, GpuBackendKind::VirtioGpu2d);
    assert_eq!((mgr_2d.width, mgr_2d.height), (1280, 720));
    assert_eq!(mgr_2d.active_front_addr(), 0xBF00_0000);
    assert_eq!(mgr_2d.active_back_addr(), 0xBF80_0000);
    let flipped = mgr_2d.page_flip().unwrap();
    assert_eq!(flipped, 0xBF80_0000);
    assert_eq!(mgr_2d.active_front_res_id(), 2);

    let mock_virgl = MockVirtioGpu::new(
        VIRTIO_GPU_F_VIRGL,
        alloc::vec![(VIRTIO_GPU_CAPSET_VIRGL2, 2, 1024)],
        1024,
        768,
    );
    let mgr_virgl =
        VirtioGpuManager::init_with_scanouts(mock_virgl, 0xBF00_0000, 0xBF80_0000).unwrap();
    assert_eq!(mgr_virgl.backend, GpuBackendKind::VirtioGpuVirgl);
    assert_ne!(mgr_virgl.capset_mask & (1 << VIRTIO_GPU_CAPSET_VIRGL2), 0);

    let mock_venus = MockVirtioGpu::new(
        VIRTIO_GPU_F_VIRGL | VIRTIO_GPU_F_CONTEXT_INIT | VIRTIO_GPU_F_RESOURCE_BLOB,
        alloc::vec![
            (VIRTIO_GPU_CAPSET_VIRGL2, 2, 1024),
            (VIRTIO_GPU_CAPSET_VENUS, 0, 512),
        ],
        1920,
        1080,
    );
    let mgr_venus =
        VirtioGpuManager::init_with_scanouts(mock_venus, 0xBF00_0000, 0xBF80_0000).unwrap();
    assert_eq!(mgr_venus.backend, GpuBackendKind::VirtioGpuVenus);
    assert_eq!((mgr_venus.width, mgr_venus.height), (1920, 1080));
}

#[test]
fn test_virgl_selftest_encodes_tgsi_draw_and_cleans_up() {
    let mock = MockVirtioGpu::new(
        VIRTIO_GPU_F_VIRGL | VIRTIO_GPU_F_CONTEXT_INIT,
        alloc::vec![(VIRTIO_GPU_CAPSET_VIRGL2, 2, 1024)],
        800,
        600,
    );
    let mut mgr = VirtioGpuManager::init_with_scanouts(mock, 0xBF00_0000, 0xBF80_0000).unwrap();
    let mut rt = [0u32; SELFTEST_TEX_PIXELS];
    let mut vbo = [0.0f32; SELFTEST_VBO_FLOATS];
    let (corner, center, fence) = mgr.run_virgl_triangle_selftest(&mut rt, &mut vbo).unwrap();
    assert_eq!(corner, 0xFF0D_1429);
    assert_eq!(center, 0xFF40_4080);
    assert!(fence >= 2);
    assert!(!mgr.transport.last_submit_payload.is_empty());
    assert_eq!(mgr.transport.last_submit_payload.len() & 3, 0);
    assert!(mgr.transport.cmds_seen.contains(&VIRTIO_GPU_CMD_CTX_CREATE));
    assert!(mgr
        .transport
        .cmds_seen
        .contains(&VIRTIO_GPU_CMD_CTX_ATTACH_RESOURCE));
    assert!(mgr.transport.cmds_seen.contains(&VIRTIO_GPU_CMD_SUBMIT_3D));
    assert!(mgr
        .transport
        .cmds_seen
        .contains(&VIRTIO_GPU_CMD_TRANSFER_FROM_HOST_3D));
    assert!(mgr
        .transport
        .cmds_seen
        .contains(&VIRTIO_GPU_CMD_CTX_DETACH_RESOURCE));
    assert!(mgr
        .transport
        .cmds_seen
        .contains(&VIRTIO_GPU_CMD_RESOURCE_DETACH_BACKING));
    assert!(mgr
        .transport
        .cmds_seen
        .contains(&VIRTIO_GPU_CMD_RESOURCE_UNREF));
    assert!(mgr
        .transport
        .cmds_seen
        .contains(&VIRTIO_GPU_CMD_CTX_DESTROY));
}

#[test]
fn test_per_pid_microkernel_isolation_rejects_cross_pid_access_and_reclaims_on_exit() {
    let mock = MockVirtioGpu::new(
        VIRTIO_GPU_F_VIRGL | VIRTIO_GPU_F_CONTEXT_INIT,
        alloc::vec![(VIRTIO_GPU_CAPSET_VIRGL2, 2, 1024)],
        800,
        600,
    );
    let mut mgr = VirtioGpuManager::init_with_scanouts(mock, 0xBF00_0000, 0xBF80_0000).unwrap();

    // PID 10 creates a Virgl context and owns a 3D + 2D resource.
    let mut ctx_req = Ring3GpuCtxReq {
        capset_id: VIRTIO_GPU_CAPSET_VIRGL2,
        name_len: 4,
        ..Default::default()
    };
    ctx_req.debug_name[..4].copy_from_slice(b"appA");
    exec_create_ctx(&mut mgr, 10, &mut ctx_req).unwrap();
    let ctx_a = ctx_req.out_ctx_id;
    assert!(ctx_a >= 16);

    let res_3d = mgr.clients.alloc_resource_id().unwrap();
    mgr.clients.insert_resource(GpuResourceEntry {
        res_id: res_3d,
        owner_pid: 10,
        attached_ctx_id: Some(ctx_a),
        kind: GPU_RESOURCE_KIND_3D,
        width: 64,
        height: 64,
        depth: 1,
        byte_len: 16_384,
        has_backing: true,
        pinned_frames: Vec::new(),
    });
    let res_2d = mgr.clients.alloc_resource_id().unwrap();
    mgr.clients.insert_resource(GpuResourceEntry {
        res_id: res_2d,
        owner_pid: 10,
        attached_ctx_id: None,
        kind: GPU_RESOURCE_KIND_2D,
        width: 128,
        height: 128,
        depth: 1,
        byte_len: 65_536,
        has_backing: true,
        pinned_frames: Vec::new(),
    });

    // PID 20 MUST be denied (-EACCES) from submitting, flushing, transferring, or destroying PID 10's objects.
    let mut sub_3d = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_3D_CMD,
        ctx_id: ctx_a,
        ..Default::default()
    };
    assert_eq!(
        exec_submit(&mut mgr, 20, &mut sub_3d, &[0u8; 4]),
        Err(-EACCES)
    );
    assert_eq!(exec_submit(&mut mgr, 10, &mut sub_3d, &[0u8; 4]), Ok(()));

    // Reject unaligned 3D command length.
    assert_eq!(
        exec_submit(&mut mgr, 10, &mut sub_3d, &[0u8; 3]),
        Err(-EINVAL)
    );

    let mut sub_2d = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_2D_FLUSH,
        resource_id: res_2d,
        x: 0,
        y: 0,
        width: 32,
        height: 32,
        ..Default::default()
    };
    assert_eq!(exec_submit(&mut mgr, 20, &mut sub_2d, &[]), Err(-EACCES));
    // Reject overflowing rect on PID 10.
    sub_2d.x = u32::MAX;
    assert_eq!(exec_submit(&mut mgr, 10, &mut sub_2d, &[]), Err(-EINVAL));

    let mut xfer = Ring3GpuTransferReq {
        direction: GPU_TRANSFER_FROM_HOST,
        ctx_id: ctx_a,
        resource_id: res_3d,
        width: 64,
        height: 64,
        depth: 1,
        ..Default::default()
    };
    assert_eq!(exec_transfer(&mut mgr, 20, &mut xfer), Err(-EACCES));
    assert_eq!(
        exec_destroy(
            &mut mgr,
            20,
            Ring3GpuDestroyReq {
                kind: GPU_DESTROY_KIND_RESOURCE,
                id: res_3d
            }
        ),
        Err(-EACCES)
    );
    assert_eq!(
        exec_destroy(
            &mut mgr,
            20,
            Ring3GpuDestroyReq {
                kind: GPU_DESTROY_KIND_CONTEXT,
                id: ctx_a
            }
        ),
        Err(-EACCES)
    );
    assert_eq!(
        exec_destroy(
            &mut mgr,
            10,
            Ring3GpuDestroyReq {
                kind: GPU_DESTROY_KIND_RESOURCE,
                id: 9999
            }
        ),
        Err(-ENOENT)
    );

    // Exiting PID 10 reclaims all its contexts and resources deterministically.
    assert_eq!(mgr.clients.context_count(), 1);
    assert_eq!(mgr.clients.resource_count(), 2);
    mgr.cleanup_pid(10);
    assert_eq!(mgr.clients.context_count(), 0);
    assert_eq!(mgr.clients.resource_count(), 0);

    // 2D-only backend rejects 3D context creation with -ENOSYS.
    let mock_2d = MockVirtioGpu::new(0, Vec::new(), 800, 600);
    let mut mgr_2d =
        VirtioGpuManager::init_with_scanouts(mock_2d, 0xBF00_0000, 0xBF80_0000).unwrap();
    assert_eq!(exec_create_ctx(&mut mgr_2d, 10, &mut ctx_req), Err(-ENOSYS));
}

#[test]
fn test_virgl_cmd_builder_headers_and_tgsi_nul_padding() {
    let mut b = VirglCmdBuilder::new();
    b.create_blend(1, false, PIPE_MASK_RGBA);
    b.create_shader_tgsi(2, VIRGL_SHADER_VERTEX, "VERT\nEND\n", 128);
    b.clear_color(0.25, 0.5, 0.75, 1.0);
    b.draw_vbo(0, 3, PIPE_PRIM_TRIANGLES);

    let d = b.dwords();
    // Blend: 1 header + 11 payload = 12 dwords.
    assert_eq!(d[0] & 0xFF, VIRGL_CCMD_CREATE_OBJECT);
    assert_eq!(d[0] >> 16, 11);
    // Shader starts at dword 12: "VERT\nEND\n" is 9 bytes + 1 NUL = 10 bytes -> 3 str dwords -> payload = 8.
    assert_eq!(
        d[12],
        libhr_common::gpu::virgl_cmd0(VIRGL_CCMD_CREATE_OBJECT, VIRGL_OBJECT_SHADER, 8)
    );
    assert_eq!(d[15], 10); // offlen = len_with_nul, bit 31 = 0
    assert_eq!(d[16], 128); // num_tokens
                            // Clear starts at 12 + 1 + 8 = 21.
    assert_eq!(d[21] & 0xFF, VIRGL_CCMD_CLEAR);
    assert_eq!(d[21] >> 16, 8);
    // Draw starts at 21 + 1 + 8 = 30.
    assert_eq!(d[30] & 0xFF, VIRGL_CCMD_DRAW_VBO);
    assert_eq!(d[30] >> 16, 12);
}

#[test]
fn test_page_flip_rejects_non_2d_rebinds_scanout0_on_destroy_and_validates_blob_bounds() {
    use libhr_common::gpu::{GPU_RESOURCE_KIND_BLOB, GPU_SUBMIT_OP_PAGE_FLIP};

    let mock = MockVirtioGpu::new(
        VIRTIO_GPU_F_VIRGL | VIRTIO_GPU_F_CONTEXT_INIT | VIRTIO_GPU_F_RESOURCE_BLOB,
        alloc::vec![(VIRTIO_GPU_CAPSET_VIRGL2, 2, 1024)],
        800,
        600,
    );
    let mut mgr = VirtioGpuManager::init_with_scanouts(mock, 0xBF00_0000, 0xBF80_0000).unwrap();

    // Unbacked blob with inflated dimensions must be rejected by both 2D flush and page flip.
    let bad_blob = mgr.clients.alloc_resource_id().unwrap();
    mgr.clients.insert_resource(GpuResourceEntry {
        res_id: bad_blob,
        owner_pid: 10,
        attached_ctx_id: None,
        kind: GPU_RESOURCE_KIND_BLOB,
        width: 4096,
        height: 4096,
        depth: 1,
        byte_len: 16,
        has_backing: false,
        pinned_frames: Vec::new(),
    });
    let mut flush_bad = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_2D_FLUSH,
        resource_id: bad_blob,
        width: 16,
        height: 16,
        ..Default::default()
    };
    assert_eq!(exec_submit(&mut mgr, 10, &mut flush_bad, &[]), Err(-EINVAL));

    let mut flip_bad = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_PAGE_FLIP,
        resource_id: bad_blob,
        scanout_id: 0,
        ..Default::default()
    };
    assert_eq!(exec_submit(&mut mgr, 10, &mut flip_bad, &[]), Err(-EINVAL));

    // Backed blob whose width*height*4 exceeds byte_len is also rejected.
    let small_blob = mgr.clients.alloc_resource_id().unwrap();
    mgr.clients.insert_resource(GpuResourceEntry {
        res_id: small_blob,
        owner_pid: 10,
        attached_ctx_id: None,
        kind: GPU_RESOURCE_KIND_BLOB,
        width: 64,
        height: 64,
        depth: 1,
        byte_len: 128,
        has_backing: true,
        pinned_frames: Vec::new(),
    });
    flush_bad.resource_id = small_blob;
    assert_eq!(exec_submit(&mut mgr, 10, &mut flush_bad, &[]), Err(-EINVAL));

    // Flipping a valid backed 2D resource onto scanout 0 records it and restores kernel scanout 0 on exit.
    let good_2d = mgr.clients.alloc_resource_id().unwrap();
    mgr.clients.insert_resource(GpuResourceEntry {
        res_id: good_2d,
        owner_pid: 10,
        attached_ctx_id: None,
        kind: GPU_RESOURCE_KIND_2D,
        width: 800,
        height: 600,
        depth: 1,
        byte_len: 800 * 600 * 4,
        has_backing: true,
        pinned_frames: Vec::new(),
    });
    let mut flip_ok = Ring3GpuSubmitReq {
        op: GPU_SUBMIT_OP_PAGE_FLIP,
        resource_id: good_2d,
        scanout_id: 0,
        ..Default::default()
    };
    assert_eq!(exec_submit(&mut mgr, 10, &mut flip_ok, &[]), Ok(()));
    assert_eq!(mgr.scanout0_client_res, Some(good_2d));

    let set_scanout_before = mgr
        .transport
        .cmds_seen
        .iter()
        .filter(|&&c| c == VIRTIO_GPU_CMD_SET_SCANOUT)
        .count();
    mgr.cleanup_pid(10);
    assert_eq!(mgr.scanout0_client_res, None);
    let set_scanout_after = mgr
        .transport
        .cmds_seen
        .iter()
        .filter(|&&c| c == VIRTIO_GPU_CMD_SET_SCANOUT)
        .count();
    assert_eq!(set_scanout_after, set_scanout_before + 1);
}

#[test]
fn test_map_unmap_blob_shm_isolation_and_teardown() {
    use super::blob_map::{exec_map_blob, exec_unmap_blob};
    use libhr_common::{
        gpu::{
            Ring3GpuMapBlobReq, Ring3GpuUnmapBlobReq, GPU_RESOURCE_KIND_BLOB,
            VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB, VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB,
            VIRTIO_GPU_MAP_CACHE_CACHED,
        },
        syscall::EBUSY,
    };

    let mut mock = MockVirtioGpu::new(
        VIRTIO_GPU_F_VIRGL | VIRTIO_GPU_F_CONTEXT_INIT | VIRTIO_GPU_F_RESOURCE_BLOB,
        alloc::vec![(VIRTIO_GPU_CAPSET_VENUS, 1, 64)],
        1280,
        720,
    );
    mock.shm = Some((0xE00_0000_0000, 64 * 1024));
    let mut mgr = VirtioGpuManager::init_with_scanouts(mock, 0xBF00_0000, 0xBF80_0000).unwrap();

    let blob_a = mgr.clients.alloc_resource_id().unwrap();
    mgr.clients.insert_resource(GpuResourceEntry {
        res_id: blob_a,
        owner_pid: 42,
        attached_ctx_id: Some(16),
        kind: GPU_RESOURCE_KIND_BLOB,
        width: 1,
        height: 1,
        depth: 1,
        byte_len: 8192,
        has_backing: false,
        pinned_frames: Vec::new(),
    });

    let mut map_req = Ring3GpuMapBlobReq {
        resource_id: blob_a,
        ..Default::default()
    };
    assert_eq!(
        unsafe { exec_map_blob(&mut mgr, 42, 0, &mut map_req) },
        Ok(())
    );
    assert_eq!(map_req.out_user_va, 0xE00_0000_0000);
    assert_eq!(map_req.out_byte_len, 8192);
    assert_eq!(map_req.out_map_info, VIRTIO_GPU_MAP_CACHE_CACHED);

    // Double-map is rejected with -EBUSY, and foreign PID unmap is rejected with -EACCES.
    assert_eq!(
        unsafe { exec_map_blob(&mut mgr, 42, 0, &mut map_req) },
        Err(-EBUSY)
    );
    assert_eq!(
        exec_unmap_blob(
            &mut mgr,
            99,
            Ring3GpuUnmapBlobReq {
                resource_id: blob_a,
                reserved: 0,
            }
        ),
        Err(-EACCES)
    );

    // Second blob allocates disjoint SHM offset (+0x2000).
    let blob_b = mgr.clients.alloc_resource_id().unwrap();
    mgr.clients.insert_resource(GpuResourceEntry {
        res_id: blob_b,
        owner_pid: 42,
        attached_ctx_id: Some(16),
        kind: GPU_RESOURCE_KIND_BLOB,
        width: 1,
        height: 1,
        depth: 1,
        byte_len: 4096,
        has_backing: false,
        pinned_frames: Vec::new(),
    });
    let mut map_b = Ring3GpuMapBlobReq {
        resource_id: blob_b,
        ..Default::default()
    };
    assert_eq!(
        unsafe { exec_map_blob(&mut mgr, 42, 0, &mut map_b) },
        Ok(())
    );
    assert_eq!(map_b.out_user_va, 0xE00_0000_2000);

    // Explicit unmap on blob_a and automatic unmap on cleanup_pid(42) for blob_b.
    assert_eq!(
        exec_unmap_blob(
            &mut mgr,
            42,
            Ring3GpuUnmapBlobReq {
                resource_id: blob_a,
                reserved: 0,
            }
        ),
        Ok(())
    );
    mgr.cleanup_pid(42);
    assert!(mgr.shm_tracker.active.is_empty());
    let map_count = mgr
        .transport
        .cmds_seen
        .iter()
        .filter(|&&c| c == VIRTIO_GPU_CMD_RESOURCE_MAP_BLOB)
        .count();
    let unmap_count = mgr
        .transport
        .cmds_seen
        .iter()
        .filter(|&&c| c == VIRTIO_GPU_CMD_RESOURCE_UNMAP_BLOB)
        .count();
    assert_eq!(map_count, 2);
    assert_eq!(unmap_count, 2);
}
