//! Ring-3 `HROS_SYS_GPU_*` syscall transport for the bare-metal VirtIO-GPU Venus backend.

use core::mem::size_of;

use libhr_common::{
    gpu::{
        GPU_DESTROY_KIND_CONTEXT, GPU_DESTROY_KIND_RESOURCE, GPU_RESOURCE_KIND_BLOB,
        GPU_SUBMIT_OP_3D_CMD, GpuBackendKind, Ring3GpuCapsetReq, Ring3GpuCtxReq,
        Ring3GpuDestroyReq, Ring3GpuImportVmoReq, Ring3GpuInfo, Ring3GpuMapBlobReq,
        Ring3GpuSubmitReq, Ring3GpuUnmapBlobReq, VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE,
        VIRTIO_GPU_BLOB_MEM_GUEST, VIRTIO_GPU_BLOB_MEM_HOST3D, VIRTIO_GPU_CAPSET_VENUS,
    },
    syscall::{
        HROS_SYS_GPU_CAPSET, HROS_SYS_GPU_CREATE_CTX, HROS_SYS_GPU_DESTROY,
        HROS_SYS_GPU_IMPORT_VMO, HROS_SYS_GPU_INFO, HROS_SYS_GPU_MAP_BLOB, HROS_SYS_GPU_SUBMIT,
        HROS_SYS_GPU_UNMAP_BLOB, HROS_SYS_GPU_WAIT_FENCE,
    },
};

const CONTEXT_DEBUG_NAME: &[u8] = b"hros-flm-venus";
const VENUS_CAPSET_SIZE_WORDS: usize = 256;
const VENUS_CAPSET_BYTE_LEN: usize = VENUS_CAPSET_SIZE_WORDS * size_of::<u32>();

unsafe extern "C" {
    fn mmap(
        addr: *mut core::ffi::c_void,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut core::ffi::c_void;
    fn munmap(addr: *mut core::ffi::c_void, length: usize) -> i32;
}

const PROT_READ_WRITE: i32 = 0x1 | 0x2;
const MAP_PRIVATE_ANON: i32 = 0x02 | 0x20;

/// Structured error returned by [`VenusTransport`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VenusSyscallError {
    /// Syscall returned a negative kernel errno.
    KernelErrno { op: &'static str, errno: i64 },
    /// Active GPU backend is not VirtIO-GPU Venus.
    NotVenusBackend(u32),
    /// Capset descriptor returned fewer bytes than required.
    TruncatedCapset(usize),
}

impl core::fmt::Display for VenusSyscallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::KernelErrno { op, errno } => write!(f, "{op} failed with errno {errno}"),
            Self::NotVenusBackend(kind) => write!(f, "active GPU backend {kind} is not Venus"),
            Self::TruncatedCapset(n) => write!(f, "truncated Venus capset ({n} bytes)"),
        }
    }
}

/// Parsed `virgl_renderer_capset_venus` header fields (`venus_hw.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VenusCapsetInfo {
    /// Venus wire format version (`0` or `1`).
    pub wire_format_version: u32,
    /// Supported `vk.xml` Vulkan header version.
    pub vk_xml_version: u32,
    /// `VK_EXT_command_serialization` spec version.
    pub command_serialization_spec_version: u32,
    /// `VK_MESA_venus_protocol` spec version.
    pub venus_protocol_spec_version: u32,
    /// Non-zero when `HOST3D` `blob_id == 0` allocates mappable host shmem.
    pub supports_blob_id_0: u32,
    /// Non-zero when blocking wait commands may be sent on the ring.
    pub allow_vk_wait_syncs: u32,
}

/// Mapped `HOST3D` blob descriptor in the calling Ring-3 process's address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MappedBlobInfo {
    /// VirtIO-GPU resource ID owned by this PID.
    pub res_id: u32,
    /// Ring-3 writable non-executable virtual address.
    pub user_va: u64,
    /// Mapped byte capacity.
    pub byte_len: usize,
    /// `VIRTIO_GPU_MAP_CACHE_*` flags returned by the host.
    pub map_info: u32,
}

/// Abstract kernel GPU syscall interface so `HrosVenusDevice` can be tested deterministically
/// on host Linux as well as executed live at Ring-3 (`CPL=3` / `EL0t`) on HR-OS.
pub trait VenusTransport: Send + Sync + core::fmt::Debug + 'static {
    /// Queries [`Ring3GpuInfo`] via `HROS_SYS_GPU_INFO`.
    ///
    /// # Errors
    /// Returns [`VenusSyscallError`] if the syscall fails.
    fn gpu_info(&self) -> Result<Ring3GpuInfo, VenusSyscallError>;

    /// Queries and parses `VIRTIO_GPU_CAPSET_VENUS` (`id = 4, version = 0`).
    ///
    /// # Errors
    /// Returns [`VenusSyscallError`] if the capset query fails or is truncated.
    fn query_venus_capset(&self) -> Result<VenusCapsetInfo, VenusSyscallError>;

    /// Creates a per-PID VirtIO-GPU Venus context (`capset_id = VIRTIO_GPU_CAPSET_VENUS`).
    ///
    /// # Errors
    /// Returns [`VenusSyscallError`] on failure.
    fn create_venus_ctx(&self) -> Result<u32, VenusSyscallError>;

    /// Allocates and maps a `VIRTIO_GPU_BLOB_MEM_HOST3D` (`USE_MAPPABLE`) blob attached to
    /// `ctx_id` (`blob_id = 0` for host shmem, or `blob_id = vk_mem_id` for `VkDeviceMemory`).
    ///
    /// # Errors
    /// Returns [`VenusSyscallError`] if creation or SHM BAR mapping fails.
    fn create_and_map_host3d_blob(
        &self,
        ctx_id: u32,
        blob_id: u64,
        byte_len: usize,
    ) -> Result<MappedBlobInfo, VenusSyscallError>;

    /// Unmaps and destroys a previously created `HOST3D` blob resource.
    fn unmap_and_destroy_blob(&self, res_id: u32);

    /// Allocates 4 KiB-aligned Ring-3 buddy pages and pins them into a `VIRTIO_GPU_BLOB_MEM_GUEST`
    /// (`USE_MAPPABLE`, `blob_id = 0`) shmem resource attached to `ctx_id` (used when the host
    /// runs in-process `vkr_renderer` with `supports_blob_id_0 == 0`).
    ///
    /// # Errors
    /// Returns [`VenusSyscallError`] if `mmap` or `HROS_SYS_GPU_IMPORT_VMO` fails.
    fn create_guest_shmem_blob(
        &self,
        ctx_id: u32,
        byte_len: usize,
    ) -> Result<MappedBlobInfo, VenusSyscallError>;

    /// Destroys a `VIRTIO_GPU_BLOB_MEM_GUEST` shmem resource and `munmap`s its guest VMA.
    fn destroy_guest_shmem_blob(&self, info: MappedBlobInfo);

    /// Submits a 4-byte-aligned Venus control command stream via `HROS_SYS_GPU_SUBMIT`
    /// (`GPU_SUBMIT_OP_3D_CMD`) and waits for its VirtIO-GPU fence.
    ///
    /// # Errors
    /// Returns [`VenusSyscallError`] if submission or fence completion fails.
    fn submit_3d_sync(&self, ctx_id: u32, cmd_bytes: &[u8]) -> Result<(), VenusSyscallError>;

    /// Destroys an owned Venus context (`HROS_SYS_GPU_DESTROY`).
    fn destroy_ctx(&self, ctx_id: u32);
}

/// Live HR-OS Ring-3 hardware syscall transport (`x86_64` `syscall` / `aarch64` `svc #0`).
#[derive(Debug, Default, Clone, Copy)]
pub struct HrosSyscallTransport;

#[inline]
unsafe fn raw_hros_syscall1(nr: i64, a1: usize) -> i64 {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        let ret: i64;
        // SAFETY: Invokes HR-OS Ring-3 syscall ABI (`ABI_POSIX_COMPAT`) with 1 pointer/integer arg.
        unsafe {
            core::arch::asm!(
                "syscall",
                inlateout("rax") nr => ret,
                in("rdi") a1,
                lateout("rcx") _,
                lateout("r11") _,
                options(nostack)
            );
        }
        ret
    }
    #[cfg(all(target_arch = "aarch64", not(test)))]
    {
        let ret: i64;
        // SAFETY: Invokes HR-OS EL0t `svc #0` ABI with syscall number in `x8` and arg in `x0`.
        unsafe {
            core::arch::asm!(
                "svc #0",
                in("x8") nr,
                inlateout("x0") a1 as i64 => ret,
                options(nostack)
            );
        }
        ret
    }
    #[cfg(any(test, not(any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        if nr == 0 && a1 == 0 {
            return -38;
        }
        -38
    }
}

#[inline]
fn check_rc(op: &'static str, rc: i64) -> Result<(), VenusSyscallError> {
    if rc < 0 {
        Err(VenusSyscallError::KernelErrno { op, errno: rc })
    } else {
        Ok(())
    }
}

fn read_le_u32(buf: &[u8], word_idx: usize) -> u32 {
    let base = word_idx * 4;
    u32::from_le_bytes([buf[base], buf[base + 1], buf[base + 2], buf[base + 3]])
}

impl VenusTransport for HrosSyscallTransport {
    fn gpu_info(&self) -> Result<Ring3GpuInfo, VenusSyscallError> {
        let mut info = Ring3GpuInfo::default();
        // SAFETY: `info` is stack-allocated and writable for `size_of::<Ring3GpuInfo>()`.
        let rc = unsafe { raw_hros_syscall1(HROS_SYS_GPU_INFO, (&raw mut info) as usize) };
        check_rc("HROS_SYS_GPU_INFO", rc)?;
        if GpuBackendKind::from_u32(info.backend) != GpuBackendKind::VirtioGpuVenus {
            return Err(VenusSyscallError::NotVenusBackend(info.backend));
        }
        Ok(info)
    }

    fn query_venus_capset(&self) -> Result<VenusCapsetInfo, VenusSyscallError> {
        let mut raw = [0u8; VENUS_CAPSET_BYTE_LEN];
        let mut req = Ring3GpuCapsetReq {
            capset_index: 0,
            capset_id: VIRTIO_GPU_CAPSET_VENUS,
            capset_version: 0,
            max_size: VENUS_CAPSET_BYTE_LEN as u32,
            out_ptr: raw.as_mut_ptr() as usize as u64,
            out_cap: VENUS_CAPSET_BYTE_LEN as u32,
            out_written: 0,
        };
        // SAFETY: `req` and `raw` live on the stack across the synchronous syscall.
        let rc = unsafe { raw_hros_syscall1(HROS_SYS_GPU_CAPSET, (&raw mut req) as usize) };
        check_rc("HROS_SYS_GPU_CAPSET", rc)?;
        let written = req.out_written as usize;
        if written < 20 {
            return Err(VenusSyscallError::TruncatedCapset(written));
        }
        let allow_wait = if written >= 152 {
            read_le_u32(&raw, 37)
        } else {
            0
        };
        Ok(VenusCapsetInfo {
            wire_format_version: read_le_u32(&raw, 0),
            vk_xml_version: read_le_u32(&raw, 1),
            command_serialization_spec_version: read_le_u32(&raw, 2),
            venus_protocol_spec_version: read_le_u32(&raw, 3),
            supports_blob_id_0: read_le_u32(&raw, 4),
            allow_vk_wait_syncs: allow_wait,
        })
    }

    fn create_venus_ctx(&self) -> Result<u32, VenusSyscallError> {
        let mut req = Ring3GpuCtxReq {
            capset_id: VIRTIO_GPU_CAPSET_VENUS,
            flags: 0,
            name_len: CONTEXT_DEBUG_NAME.len() as u32,
            out_ctx_id: 0,
            debug_name: [0; 64],
        };
        req.debug_name[..CONTEXT_DEBUG_NAME.len()].copy_from_slice(CONTEXT_DEBUG_NAME);
        // SAFETY: `req` is valid and writable on the stack.
        let rc = unsafe { raw_hros_syscall1(HROS_SYS_GPU_CREATE_CTX, (&raw mut req) as usize) };
        check_rc("HROS_SYS_GPU_CREATE_CTX", rc)?;
        Ok(req.out_ctx_id)
    }

    fn create_and_map_host3d_blob(
        &self,
        ctx_id: u32,
        blob_id: u64,
        byte_len: usize,
    ) -> Result<MappedBlobInfo, VenusSyscallError> {
        let mut import_req = Ring3GpuImportVmoReq {
            kind: GPU_RESOURCE_KIND_BLOB,
            ctx_id,
            byte_len: byte_len as u64,
            blob_mem: VIRTIO_GPU_BLOB_MEM_HOST3D,
            blob_flags: VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE,
            blob_id,
            ..Ring3GpuImportVmoReq::default()
        };
        // SAFETY: `import_req` is valid and writable on the stack.
        let rc =
            unsafe { raw_hros_syscall1(HROS_SYS_GPU_IMPORT_VMO, (&raw mut import_req) as usize) };
        check_rc("HROS_SYS_GPU_IMPORT_VMO(BLOB)", rc)?;
        let res_id = import_req.out_res_id;

        let mut map_req = Ring3GpuMapBlobReq {
            resource_id: res_id,
            ..Ring3GpuMapBlobReq::default()
        };
        // SAFETY: `map_req` is valid and writable on the stack.
        let map_rc =
            unsafe { raw_hros_syscall1(HROS_SYS_GPU_MAP_BLOB, (&raw mut map_req) as usize) };
        if let Err(err) = check_rc("HROS_SYS_GPU_MAP_BLOB", map_rc) {
            let destroy = Ring3GpuDestroyReq {
                kind: GPU_DESTROY_KIND_RESOURCE,
                id: res_id,
            };
            // SAFETY: Best-effort resource cleanup on failed map.
            let _cleanup_rc =
                unsafe { raw_hros_syscall1(HROS_SYS_GPU_DESTROY, (&raw const destroy) as usize) };
            return Err(err);
        }
        Ok(MappedBlobInfo {
            res_id,
            user_va: map_req.out_user_va,
            byte_len,
            map_info: map_req.out_map_info,
        })
    }

    fn unmap_and_destroy_blob(&self, res_id: u32) {
        let unmap = Ring3GpuUnmapBlobReq {
            resource_id: res_id,
            reserved: 0,
        };
        // SAFETY: `unmap` is readable on the stack.
        let _unmap_rc =
            unsafe { raw_hros_syscall1(HROS_SYS_GPU_UNMAP_BLOB, (&raw const unmap) as usize) };
        let destroy = Ring3GpuDestroyReq {
            kind: GPU_DESTROY_KIND_RESOURCE,
            id: res_id,
        };
        // SAFETY: `destroy` is readable on the stack.
        let _destroy_rc =
            unsafe { raw_hros_syscall1(HROS_SYS_GPU_DESTROY, (&raw const destroy) as usize) };
    }

    fn create_guest_shmem_blob(
        &self,
        ctx_id: u32,
        byte_len: usize,
    ) -> Result<MappedBlobInfo, VenusSyscallError> {
        let aligned = (byte_len + 4095) & !4095;
        // SAFETY: Anonymous private RW mapping of `aligned` bytes.
        let raw_ptr = unsafe {
            mmap(
                core::ptr::null_mut(),
                aligned,
                PROT_READ_WRITE,
                MAP_PRIVATE_ANON,
                -1,
                0,
            )
        };
        if raw_ptr.is_null() || (raw_ptr as usize) == usize::MAX {
            return Err(VenusSyscallError::KernelErrno {
                op: "mmap(guest_shmem)",
                errno: -12,
            });
        }
        // SAFETY: Commit all buddy physical pages eagerly before `pin_user_dma_scatter_gather`.
        unsafe {
            core::ptr::write_bytes(raw_ptr.cast::<u8>(), 0, aligned);
        }
        let user_va = raw_ptr as usize as u64;
        let mut import_req = Ring3GpuImportVmoReq {
            kind: GPU_RESOURCE_KIND_BLOB,
            ctx_id,
            user_ptr: user_va,
            byte_len: aligned as u64,
            blob_mem: VIRTIO_GPU_BLOB_MEM_GUEST,
            blob_flags: VIRTIO_GPU_BLOB_FLAG_USE_MAPPABLE,
            blob_id: 0,
            ..Ring3GpuImportVmoReq::default()
        };
        // SAFETY: `import_req` and `[user_va, user_va + aligned)` are valid.
        let rc =
            unsafe { raw_hros_syscall1(HROS_SYS_GPU_IMPORT_VMO, (&raw mut import_req) as usize) };
        if let Err(err) = check_rc("HROS_SYS_GPU_IMPORT_VMO(GUEST_BLOB)", rc) {
            // SAFETY: Reclaim `mmap` region on failed import.
            let _unmap_rc = unsafe { munmap(raw_ptr, aligned) };
            return Err(err);
        }
        Ok(MappedBlobInfo {
            res_id: import_req.out_res_id,
            user_va,
            byte_len: aligned,
            map_info: 1,
        })
    }

    fn destroy_guest_shmem_blob(&self, info: MappedBlobInfo) {
        let destroy = Ring3GpuDestroyReq {
            kind: GPU_DESTROY_KIND_RESOURCE,
            id: info.res_id,
        };
        // SAFETY: Unpins DMA frames and unrefs VirtIO-GPU resource before `munmap`.
        let _destroy_rc =
            unsafe { raw_hros_syscall1(HROS_SYS_GPU_DESTROY, (&raw const destroy) as usize) };
        // SAFETY: `info.user_va..+info.byte_len` was returned by `mmap` in `create_guest_shmem_blob`.
        let _unmap_rc = unsafe {
            munmap(
                info.user_va as usize as *mut core::ffi::c_void,
                info.byte_len,
            )
        };
    }

    fn submit_3d_sync(&self, ctx_id: u32, cmd_bytes: &[u8]) -> Result<(), VenusSyscallError> {
        let mut req = Ring3GpuSubmitReq {
            op: GPU_SUBMIT_OP_3D_CMD,
            ctx_id,
            cmd_ptr: cmd_bytes.as_ptr() as usize as u64,
            cmd_len: cmd_bytes.len() as u32,
            ..Ring3GpuSubmitReq::default()
        };
        // SAFETY: `req` and `cmd_bytes` remain live for the duration of the syscall.
        let rc = unsafe { raw_hros_syscall1(HROS_SYS_GPU_SUBMIT, (&raw mut req) as usize) };
        check_rc("HROS_SYS_GPU_SUBMIT", rc)?;
        if req.out_fence_id != 0 {
            // SAFETY: Scalar fence ID argument.
            let wait_rc =
                unsafe { raw_hros_syscall1(HROS_SYS_GPU_WAIT_FENCE, req.out_fence_id as usize) };
            check_rc("HROS_SYS_GPU_WAIT_FENCE", wait_rc)?;
        }
        Ok(())
    }

    fn destroy_ctx(&self, ctx_id: u32) {
        let req = Ring3GpuDestroyReq {
            kind: GPU_DESTROY_KIND_CONTEXT,
            id: ctx_id,
        };
        // SAFETY: `req` is readable on the stack.
        let _rc = unsafe { raw_hros_syscall1(HROS_SYS_GPU_DESTROY, (&raw const req) as usize) };
    }
}
