//! VirtIO-GPU PCI SHM BAR blob mapping (`HROS_SYS_GPU_MAP_BLOB` / `HROS_SYS_GPU_UNMAP_BLOB`),
//! Ring-0 kernel DMA scatter-gather page walker, and kernel 3D submission FFI wrappers.

use alloc::vec::Vec;
use core::mem::size_of;

use libhr_common::{
    gpu::{
        Ring3GpuMapBlobReq, Ring3GpuSubmitReq, Ring3GpuTransferReq, Ring3GpuUnmapBlobReq,
        VirtioGpuMemEntry, GPU_RESOURCE_KIND_BLOB, GPU_SUBMIT_OP_3D_CMD, GPU_TRANSFER_FROM_HOST,
        GPU_TRANSFER_TO_HOST, MAX_RING3_GPU_CMD_BYTES, MAX_RING3_GPU_RESOURCE_BYTES,
        VIRTIO_GPU_F_RESOURCE_BLOB, VIRTIO_GPU_MAP_CACHE_MASK, VIRTIO_GPU_MAP_CACHE_UNCACHED,
    },
    syscall::{EBUSY, EFAULT, EINVAL, ENODEV, ENOENT, ENOMEM, ENOSYS},
};

use super::{
    pci_transport::VirtioTransport,
    protocol,
    syscall_handlers::{exec_submit, exec_transfer, KERNEL_EMBEDDER_OWNER_PID},
    with_gpu_locked, VirtioGpuManager,
};

const SHM_PAGE_ALIGN: u64 = 4096;

#[derive(Debug, Clone, Copy)]
pub(crate) struct MappedBlobEntry {
    pub res_id: u32,
    pub ctx_id: u32,
    pub owner_pid: u64,
    pub pml4: i64,
    pub shm_offset: u64,
    pub aligned_len: u64,
    pub user_va: u64,
}

/// Best-fit coalescing sub-allocator over `[0, total_len)` inside the VirtIO-GPU PCI SHM BAR.
#[derive(Debug, Default)]
pub(crate) struct ShmApertureTracker {
    next_off: u64,
    free_spans: Vec<(u64, u64)>,
    pub(crate) active: Vec<MappedBlobEntry>,
}

impl ShmApertureTracker {
    pub(crate) const fn new() -> Self {
        Self {
            next_off: 0,
            free_spans: Vec::new(),
            active: Vec::new(),
        }
    }

    pub(crate) fn alloc_offset(&mut self, total_len: u64, span: u64) -> Option<u64> {
        if span == 0 || span > total_len || (span & (SHM_PAGE_ALIGN - 1)) != 0 {
            return None;
        }
        let mut best_idx: Option<usize> = None;
        for (i, &(_off, len)) in self.free_spans.iter().enumerate() {
            if len >= span && best_idx.is_none_or(|bi| len < self.free_spans[bi].1) {
                best_idx = Some(i);
            }
        }
        if let Some(idx) = best_idx {
            let (off, len) = self.free_spans[idx];
            if len == span {
                self.free_spans.remove(idx);
            } else {
                self.free_spans[idx] = (off + span, len - span);
            }
            return Some(off);
        }
        let end = self.next_off.checked_add(span)?;
        if end > total_len {
            return None;
        }
        let off = self.next_off;
        self.next_off = end;
        Some(off)
    }

    pub(crate) fn free_offset(&mut self, off: u64, span: u64) {
        if span == 0 {
            return;
        }
        let pos = self.free_spans.partition_point(|&(start, _)| start < off);
        self.free_spans.insert(pos, (off, span));
        if pos + 1 < self.free_spans.len() {
            let (cur_s, cur_l) = self.free_spans[pos];
            let (nxt_s, nxt_l) = self.free_spans[pos + 1];
            if cur_s + cur_l == nxt_s {
                self.free_spans[pos].1 = cur_l + nxt_l;
                self.free_spans.remove(pos + 1);
            }
        }
        if pos > 0 {
            let (prev_s, prev_l) = self.free_spans[pos - 1];
            let (cur_s, cur_l) = self.free_spans[pos];
            if prev_s + prev_l == cur_s {
                self.free_spans[pos - 1].1 = prev_l + cur_l;
                self.free_spans.remove(pos);
            }
        }
        while let Some(&(last_s, last_l)) = self.free_spans.last() {
            if last_s + last_l == self.next_off {
                self.next_off = last_s;
                self.free_spans.truncate(self.free_spans.len() - 1);
            } else {
                break;
            }
        }
    }
}

pub(crate) fn unmap_single_entry<T: VirtioTransport>(
    mgr: &mut VirtioGpuManager<T>,
    entry: MappedBlobEntry,
) {
    // SAFETY: `entry.pml4` and `entry.user_va` were recorded at `exec_map_blob` time.
    unsafe {
        crate::paging::mmio_dma::unmap_user_gpu_shm_blob(
            entry.owner_pid,
            entry.pml4,
            entry.user_va,
            entry.aligned_len,
        );
    }
    super::log_gpu_result(
        "blob.unmap",
        protocol::resource_unmap_blob(&mut mgr.transport, entry.ctx_id, entry.res_id),
    );
    mgr.shm_tracker
        .free_offset(entry.shm_offset, entry.aligned_len);
}

pub(crate) fn unmap_resource_if_mapped<T: VirtioTransport>(
    mgr: &mut VirtioGpuManager<T>,
    res_id: u32,
) {
    if let Some(pos) = mgr
        .shm_tracker
        .active
        .iter()
        .position(|e| e.res_id == res_id)
    {
        let entry = mgr.shm_tracker.active.swap_remove(pos);
        unmap_single_entry(mgr, entry);
    }
}

pub(crate) fn unmap_pid_blobs<T: VirtioTransport>(mgr: &mut VirtioGpuManager<T>, pid: u64) {
    let mut owned = Vec::new();
    let mut i = 0usize;
    while i < mgr.shm_tracker.active.len() {
        if mgr.shm_tracker.active[i].owner_pid == pid {
            owned.push(mgr.shm_tracker.active.swap_remove(i));
        } else {
            i += 1;
        }
    }
    for entry in owned {
        unmap_single_entry(mgr, entry);
    }
}

/// Core testable handler for `HROS_SYS_GPU_MAP_BLOB`.
pub(crate) unsafe fn exec_map_blob<T: VirtioTransport>(
    mgr: &mut VirtioGpuManager<T>,
    pid: u64,
    pml4: i64,
    req: &mut Ring3GpuMapBlobReq,
) -> Result<(), i64> {
    if (mgr.transport.negotiated_features() & VIRTIO_GPU_F_RESOURCE_BLOB) == 0 {
        return Err(-ENOSYS);
    }
    let Some((shm_base, shm_len)) = mgr.transport.shm_region() else {
        return Err(-ENOSYS);
    };
    crate::paging::alias_wx::register_gpu_shm_phys_range(shm_base, shm_len);
    if mgr
        .shm_tracker
        .active
        .iter()
        .any(|e| e.res_id == req.resource_id)
    {
        return Err(-EBUSY);
    }
    let res = mgr.clients.verify_resource_owner(pid, req.resource_id)?;
    if res.kind != GPU_RESOURCE_KIND_BLOB || res.has_backing || res.byte_len == 0 {
        return Err(-EINVAL);
    }
    let ctx_id = match res.attached_ctx_id {
        Some(id) => id,
        None => 0,
    };
    let raw_len = res.byte_len as u64;
    let aligned_len = raw_len
        .checked_add(SHM_PAGE_ALIGN - 1)
        .map(|v| v & !(SHM_PAGE_ALIGN - 1))
        .ok_or(-EINVAL)?;
    let Some(shm_offset) = mgr.shm_tracker.alloc_offset(shm_len, aligned_len) else {
        return Err(-ENOMEM);
    };
    let map_info = match protocol::resource_map_blob(
        &mut mgr.transport,
        ctx_id,
        req.resource_id,
        shm_offset,
    ) {
        Ok(info) => info,
        Err(e) => {
            mgr.shm_tracker.free_offset(shm_offset, aligned_len);
            return Err(e);
        }
    };
    let cacheable = (map_info & VIRTIO_GPU_MAP_CACHE_MASK) != VIRTIO_GPU_MAP_CACHE_UNCACHED;
    let phys_addr = match shm_base.checked_add(shm_offset) {
        Some(pa) => pa,
        None => {
            super::log_gpu_result(
                "map_blob.rollback_overflow",
                protocol::resource_unmap_blob(&mut mgr.transport, ctx_id, req.resource_id),
            );
            mgr.shm_tracker.free_offset(shm_offset, aligned_len);
            return Err(-EINVAL);
        }
    };
    let user_va = match crate::paging::mmio_dma::map_user_gpu_shm_blob(
        pid,
        pml4,
        phys_addr,
        aligned_len,
        cacheable,
    ) {
        Ok(va) => va,
        Err(e) => {
            super::log_gpu_result(
                "map_blob.rollback_va",
                protocol::resource_unmap_blob(&mut mgr.transport, ctx_id, req.resource_id),
            );
            mgr.shm_tracker.free_offset(shm_offset, aligned_len);
            return Err(e);
        }
    };
    mgr.shm_tracker.active.push(MappedBlobEntry {
        res_id: req.resource_id,
        ctx_id,
        owner_pid: pid,
        pml4,
        shm_offset,
        aligned_len,
        user_va,
    });
    req.out_map_info = map_info;
    req.out_user_va = user_va;
    req.out_byte_len = raw_len;
    Ok(())
}

/// Core testable handler for `HROS_SYS_GPU_UNMAP_BLOB`.
pub(crate) fn exec_unmap_blob<T: VirtioTransport>(
    mgr: &mut VirtioGpuManager<T>,
    pid: u64,
    req: Ring3GpuUnmapBlobReq,
) -> Result<(), i64> {
    let _res = mgr.clients.verify_resource_owner(pid, req.resource_id)?;
    let Some(pos) = mgr
        .shm_tracker
        .active
        .iter()
        .position(|e| e.res_id == req.resource_id && e.owner_pid == pid)
    else {
        return Err(-ENOENT);
    };
    let entry = mgr.shm_tracker.active.swap_remove(pos);
    unmap_single_entry(mgr, entry);
    Ok(())
}

pub(crate) unsafe fn handle_ring3_gpu_map_blob(pml4: i64, req_uaddr: usize) -> i64 {
    if req_uaddr == 0 {
        return -EFAULT;
    }
    let pid = crate::cpu_local::hr_get_current_pid();
    if pid <= 0 {
        return -EINVAL;
    }
    let pid_u64 = pid as u64;
    let mut req = Ring3GpuMapBlobReq::default();
    if crate::paging::hr_copy_from_user(
        (&raw mut req).cast::<u8>() as i64,
        req_uaddr as i64,
        size_of::<Ring3GpuMapBlobReq>() as i64,
    ) < 0
    {
        return -EFAULT;
    }
    let res = with_gpu_locked(|slot| match slot.as_mut() {
        Some(mgr) => exec_map_blob(mgr, pid_u64, pml4, &mut req),
        None => Err(-ENODEV),
    });
    if let Err(e) = res {
        return e;
    }
    if crate::paging::hr_copy_to_user(
        req_uaddr as i64,
        (&raw const req).cast::<u8>() as i64,
        size_of::<Ring3GpuMapBlobReq>() as i64,
    ) < 0
    {
        with_gpu_locked(|slot| {
            if let Some(mgr) = slot.as_mut() {
                super::log_gpu_result(
                    "map_blob.copy_out_rollback",
                    exec_unmap_blob(
                        mgr,
                        pid_u64,
                        Ring3GpuUnmapBlobReq {
                            resource_id: req.resource_id,
                            reserved: 0,
                        },
                    ),
                );
            }
        });
        return -EFAULT;
    }
    0
}

pub(crate) unsafe fn handle_ring3_gpu_unmap_blob(req_uaddr: usize) -> i64 {
    if req_uaddr == 0 {
        return -EFAULT;
    }
    let pid = crate::cpu_local::hr_get_current_pid();
    if pid <= 0 {
        return -EINVAL;
    }
    let mut req = Ring3GpuUnmapBlobReq::default();
    if crate::paging::hr_copy_from_user(
        (&raw mut req).cast::<u8>() as i64,
        req_uaddr as i64,
        size_of::<Ring3GpuUnmapBlobReq>() as i64,
    ) < 0
    {
        return -EFAULT;
    }
    with_gpu_locked(|slot| match slot.as_mut() {
        Some(mgr) => match exec_unmap_blob(mgr, pid as u64, req) {
            Ok(()) => 0,
            Err(e) => e,
        },
        None => -ENODEV,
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
