//! Microkernel capability-gated raw block I/O (`HROS_SYS_BLK_OP`), live driver registry
//! (`HROS_SYS_DRV_INFO`), and boot-compatibility ExFAT syscall forwarding (`HROS_SYS_EXFAT_OP`).
//!
//! Filesystem parsing and directory policy execute in unprivileged userspace (`EL0t` / Ring-3
//! `exfat_drv`) over `HROS_SYS_BLK_OP`, keeping the kernel minimal and fault-isolated.

#[cfg(target_os = "none")]
use alloc::vec::Vec;
use core::mem::size_of;

#[cfg(target_os = "none")]
use libhr_common::syscall::ENOMEM;
use libhr_common::syscall::{
    Ring3BlkInfo, Ring3BlkIoReq, Ring3DmaBufInfo, Ring3DriverEntry, Ring3VirtioDevInfo,
    BLK_OP_FLUSH, BLK_OP_INFO, BLK_OP_READ_SECTORS, BLK_OP_WRITE_SECTORS, BLK_SECTOR_BYTES,
    DEV_KIND_VIRTIO_BLK, DRV_RING_KERNEL_SHIM, DRV_RING_USERSPACE, DRV_STATUS_ACTIVE,
    DRV_STATUS_OFFLINE, EFAULT, EINVAL, ENOSYS, EPERM, EXFAT_OP_FIND, EXFAT_OP_FOUND_SIZE,
    EXFAT_OP_MOUNT, EXFAT_OP_READ, EXFAT_OP_SYNC, EXFAT_OP_WRITE, MAX_RING3_BLK_SECTORS,
    MAX_RING3_DRIVER_ENTRIES, MAX_RING3_EXFAT_IO_BYTES, MAX_RING3_EXFAT_PATH_BYTES,
    RING3_IO_CAP_BLK, RING3_IO_CAP_DEV_DMA, RING3_IO_CAP_DISPLAY, RING3_IO_CAP_FS,
    RING3_IO_CAP_HID, RING3_IO_CAP_NET,
};

const PATH_SEP_SLASH: u8 = b'/';
const PATH_SEP_BACKSLASH: u8 = b'\\';
const PATH_PARENT_SEG: &[u8] = b"..";
const BLK_FLAG_WRITABLE: u32 = 1 << 0;
const BLK_FLAG_PCI_VIRTIO: u32 = 1 << 1;

#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".weak vfs_mount_exfat",
    ".weak exfat_find_file",
    ".weak exfat_get_found_size",
    ".weak exfat_read_file",
    ".weak exfat_write_file",
    ".weak exfat_bcache_init",
    ".weak exfat_bcache_sync",
    ".weak fs_server_is_running",
    ".weak fs_server_request_count",
    ".weak fs_server_get_port",
);

#[cfg(target_os = "none")]
extern "C" {
    #[linkage = "weak"]
    static vfs_mount_exfat: *const u8;
    #[linkage = "weak"]
    static exfat_find_file: *const u8;
    #[linkage = "weak"]
    static exfat_get_found_size: *const u8;
    #[linkage = "weak"]
    static exfat_read_file: *const u8;
    #[linkage = "weak"]
    static exfat_write_file: *const u8;
    #[linkage = "weak"]
    static exfat_bcache_init: *const u8;
    #[linkage = "weak"]
    static exfat_bcache_sync: *const u8;
    #[linkage = "weak"]
    static fs_server_is_running: *const u8;
    #[linkage = "weak"]
    static fs_server_request_count: *const u8;
    #[linkage = "weak"]
    static fs_server_get_port: *const u8;
}

#[cfg(target_os = "none")]
#[inline]
unsafe fn call_weak_i64_0(sym: *const *const u8) -> i64 {
    let addr = core::ptr::read_volatile(sym) as usize;
    if addr == 0 {
        return -ENOSYS;
    }
    let f: unsafe extern "C" fn() -> i64 = core::mem::transmute(addr);
    f()
}

#[cfg(target_os = "none")]
#[inline]
unsafe fn call_exfat_find(path: *const u8) -> i64 {
    let addr = core::ptr::read_volatile(&raw const exfat_find_file) as usize;
    if addr == 0 {
        return -ENOSYS;
    }
    let f: unsafe extern "C" fn(*const u8) -> i64 = core::mem::transmute(addr);
    f(path)
}

#[cfg(target_os = "none")]
#[inline]
unsafe fn call_exfat_read(path: *const u8, buf: usize, len: usize) -> Option<usize> {
    let addr = core::ptr::read_volatile(&raw const exfat_read_file) as usize;
    if addr == 0 {
        return None;
    }
    let f: unsafe extern "C" fn(*const u8, usize, usize) -> usize = core::mem::transmute(addr);
    Some(f(path, buf, len))
}

#[cfg(target_os = "none")]
#[inline]
unsafe fn call_exfat_write(path: *const u8, buf: usize, len: usize) -> i64 {
    let addr = core::ptr::read_volatile(&raw const exfat_write_file) as usize;
    if addr == 0 {
        return -ENOSYS;
    }
    let f: unsafe extern "C" fn(*const u8, usize, usize) -> i64 = core::mem::transmute(addr);
    f(path, buf, len)
}

#[cfg(target_os = "none")]
fn try_alloc_zeroed(len: usize) -> Result<Vec<u8>, i64> {
    let mut buf = Vec::new();
    if let Err(_err) = buf.try_reserve_exact(len) {
        return Err(-ENOMEM);
    }
    buf.resize(len, 0);
    Ok(buf)
}

#[cfg(target_os = "none")]
unsafe fn invalidate_ring0_exfat_bcache() {
    let rc = call_weak_i64_0(&raw const exfat_bcache_init);
    if rc == -ENOSYS {
        return;
    }
}

unsafe fn copy_validated_user_path(
    path_uaddr: usize,
    out: &mut [u8; MAX_RING3_EXFAT_PATH_BYTES],
) -> Result<usize, i64> {
    if path_uaddr == 0 {
        return Err(-EFAULT);
    }
    let slen = crate::paging::hr_strnlen_user(path_uaddr as i64, MAX_RING3_EXFAT_PATH_BYTES as i64);
    if slen <= 0 || (slen as usize) >= MAX_RING3_EXFAT_PATH_BYTES {
        return Err(if slen < 0 { -EFAULT } else { -EINVAL });
    }
    let len = slen as usize;
    if crate::paging::hr_copy_from_user(out.as_mut_ptr() as i64, path_uaddr as i64, len as i64) < 0
    {
        return Err(-EFAULT);
    }
    out[len] = 0;
    let slice = &out[..len];
    if slice.contains(&0)
        || slice.contains(&PATH_SEP_BACKSLASH)
        || slice
            .split(|&b| b == PATH_SEP_SLASH)
            .any(|seg| seg == PATH_PARENT_SEG)
    {
        return Err(-EINVAL);
    }
    Ok(len)
}

fn fill_fixed_ascii<const N: usize>(dst: &mut [u8; N], src: &[u8]) {
    dst.fill(0);
    let n = src.len().min(N.saturating_sub(1));
    dst[..n].copy_from_slice(&src[..n]);
}

/// Dispatches `HROS_SYS_BLK_OP` (`0x1011`) for unprivileged userspace filesystem drivers.
pub(super) unsafe fn handle_ring3_blk_op(op: i64, arg_uaddr: usize) -> i64 {
    match op {
        BLK_OP_INFO => {
            if arg_uaddr == 0 {
                return -EFAULT;
            }
            if crate::virtio_blk_pci::is_el0_owned() {
                return -libhr_common::syscall::EBUSY;
            }
            if crate::virtio_blk_pci::hr_pci_blk_is_active() == 0 {
                return -ENOSYS;
            }
            let (active, cap, r_ops, w_ops, r_sec, w_sec) = crate::virtio_blk_pci::pci_blk_stats();
            if !active || cap == 0 {
                return -ENOSYS;
            }
            let info = Ring3BlkInfo {
                sector_bytes: BLK_SECTOR_BYTES as u32,
                flags: BLK_FLAG_WRITABLE | BLK_FLAG_PCI_VIRTIO,
                capacity_sectors: cap,
                read_ops: r_ops,
                write_ops: w_ops,
                read_sectors: r_sec,
                write_sectors: w_sec,
            };
            if crate::paging::hr_copy_to_user(
                arg_uaddr as i64,
                (&raw const info).cast::<u8>() as i64,
                size_of::<Ring3BlkInfo>() as i64,
            ) < 0
            {
                return -EFAULT;
            }
            0
        }
        BLK_OP_READ_SECTORS | BLK_OP_WRITE_SECTORS => {
            if arg_uaddr == 0 {
                return -EFAULT;
            }
            let mut req = Ring3BlkIoReq::default();
            if crate::paging::hr_copy_from_user(
                (&raw mut req).cast::<u8>() as i64,
                arg_uaddr as i64,
                size_of::<Ring3BlkIoReq>() as i64,
            ) < 0
            {
                return -EFAULT;
            }
            let cnt = req.sector_count as usize;
            if req.flags != 0
                || cnt == 0
                || cnt > MAX_RING3_BLK_SECTORS
                || req.lba > i64::MAX as u64
            {
                return -EINVAL;
            }
            if req.buf_ptr == 0 {
                return -EFAULT;
            }
            #[cfg(target_os = "none")]
            {
                let byte_len = cnt * BLK_SECTOR_BYTES;
                let mut kbuf = match try_alloc_zeroed(byte_len) {
                    Ok(buf) => buf,
                    Err(e) => return e,
                };
                if op == BLK_OP_READ_SECTORS {
                    let rc = crate::virtio_blk_pci::hr_pci_blk_read_sectors(
                        req.lba as i64,
                        cnt as i64,
                        kbuf.as_mut_ptr() as i64,
                    );
                    if rc < 0 {
                        return rc;
                    }
                    if crate::paging::hr_copy_to_user(
                        req.buf_ptr as i64,
                        kbuf.as_ptr() as i64,
                        byte_len as i64,
                    ) < 0
                    {
                        return -EFAULT;
                    }
                    cnt as i64
                } else {
                    if crate::paging::hr_copy_from_user(
                        kbuf.as_mut_ptr() as i64,
                        req.buf_ptr as i64,
                        byte_len as i64,
                    ) < 0
                    {
                        return -EFAULT;
                    }
                    let rc = crate::virtio_blk_pci::hr_pci_blk_write_sectors(
                        req.lba as i64,
                        cnt as i64,
                        kbuf.as_ptr() as i64,
                    );
                    if rc < 0 {
                        return rc;
                    }
                    invalidate_ring0_exfat_bcache();
                    cnt as i64
                }
            }
            #[cfg(not(target_os = "none"))]
            {
                -ENOSYS
            }
        }
        BLK_OP_FLUSH => {
            #[cfg(target_os = "none")]
            {
                crate::virtio_blk_pci::hr_pci_blk_flush()
            }
            #[cfg(not(target_os = "none"))]
            {
                -ENOSYS
            }
        }
        _ => -EINVAL,
    }
}

/// Maps a capability-authorized PCI VirtIO device's BAR MMIO pages directly into the calling
/// `EL0t` / Ring-3 process (`HROS_SYS_DEV_MAP`, `0x1013`), transferring exclusive hardware
/// ownership out of the kernel boot shim into userspace.
pub(super) unsafe fn handle_ring3_dev_map(pml4: i64, dev_kind: i64, out_uaddr: usize) -> i64 {
    if !crate::paging::mmio_dma::is_hw_iommu_enforced() {
        return -EPERM;
    }
    if out_uaddr == 0 {
        return -EFAULT;
    }
    if dev_kind != DEV_KIND_VIRTIO_BLK {
        return -EINVAL;
    }
    let pid = super::hr_get_current_pid().max(0) as u64;
    if pml4 == 0 || pid == 0 {
        return -ENOSYS;
    }
    if !crate::paging::hr_check_user_range(
        pml4,
        out_uaddr as u64,
        size_of::<Ring3VirtioDevInfo>(),
        true,
        true,
    ) {
        return -EFAULT;
    }
    let Some(caps) = crate::virtio_blk_pci::claim_virtio_blk_mmio_for_el0(pid) else {
        return -ENOSYS;
    };
    let mut mapped: [(u64, u64); 4] = [(0, 0); 4];
    let mut mapped_n = 0usize;
    let rollback_mmio = |regions: &[(u64, u64)], count: usize| {
        for &(va, len) in &regions[..count] {
            crate::paging::mmio_dma::rollback_user_mmio_map(pid, pml4, va, len);
        }
        crate::virtio_blk_pci::release_el0_owner_pid(pid);
    };
    let common_va = match crate::paging::mmio_dma::map_user_device_mmio(
        pid,
        pml4,
        caps.common_pa,
        caps.common_len,
    ) {
        Ok(va) => {
            mapped[mapped_n] = (va, caps.common_len);
            mapped_n += 1;
            va
        }
        Err(e) => {
            rollback_mmio(&mapped, mapped_n);
            return e;
        }
    };
    let notify_va = match crate::paging::mmio_dma::map_user_device_mmio(
        pid,
        pml4,
        caps.notify_pa,
        caps.notify_len,
    ) {
        Ok(va) => {
            mapped[mapped_n] = (va, caps.notify_len);
            mapped_n += 1;
            va
        }
        Err(e) => {
            rollback_mmio(&mapped, mapped_n);
            return e;
        }
    };
    let device_va =
        match crate::paging::mmio_dma::map_user_device_mmio(pid, pml4, caps.dev_pa, caps.dev_len) {
            Ok(va) => {
                mapped[mapped_n] = (va, caps.dev_len);
                mapped_n += 1;
                va
            }
            Err(e) => {
                rollback_mmio(&mapped, mapped_n);
                return e;
            }
        };
    let isr_va = if caps.isr_pa != 0 {
        match crate::paging::mmio_dma::map_user_device_mmio(pid, pml4, caps.isr_pa, caps.isr_len) {
            Ok(va) => {
                mapped[mapped_n] = (va, caps.isr_len);
                mapped_n += 1;
                va
            }
            Err(e) => {
                rollback_mmio(&mapped, mapped_n);
                return e;
            }
        }
    } else {
        0
    };
    let info = Ring3VirtioDevInfo {
        common_va,
        notify_va,
        isr_va,
        device_va,
        capacity_sectors: caps.capacity_sectors,
        notify_off_mult: caps.notify_mult,
        vendor_id: libhr_common::gpu::VIRTIO_PCI_VENDOR_ID,
        device_id: crate::virtio_blk_pci::VIRTIO_PCI_DEVICE_ID_BLK,
        flags: BLK_FLAG_WRITABLE | BLK_FLAG_PCI_VIRTIO,
        _pad: 0,
        common_len: caps.common_len as u32,
        notify_len: caps.notify_len as u32,
    };
    if crate::paging::hr_copy_to_user(
        out_uaddr as i64,
        (&raw const info).cast::<u8>() as i64,
        size_of::<Ring3VirtioDevInfo>() as i64,
    ) < 0
    {
        rollback_mmio(&mapped, mapped_n);
        return -EFAULT;
    }
    0
}

/// Allocates a physically contiguous, zeroed, DMA-pinned buffer mapped RW-NX into the calling
/// `EL0t` / Ring-3 process (`HROS_SYS_DMA_ALLOC`, `0x1014`).
pub(super) unsafe fn handle_ring3_dma_alloc(pml4: i64, byte_len: usize, out_uaddr: usize) -> i64 {
    if !crate::paging::mmio_dma::is_hw_iommu_enforced() {
        return -EPERM;
    }
    if out_uaddr == 0 {
        return -EFAULT;
    }
    let pid = super::hr_get_current_pid().max(0) as u64;
    if pml4 == 0 || pid == 0 {
        return -ENOSYS;
    }
    if !crate::paging::hr_check_user_range(
        pml4,
        out_uaddr as u64,
        size_of::<Ring3DmaBufInfo>(),
        true,
        true,
    ) {
        return -EFAULT;
    }
    let info: Ring3DmaBufInfo =
        match crate::paging::mmio_dma::alloc_user_dma_contiguous(pid, pml4, byte_len) {
            Ok(buf) => buf,
            Err(e) => return e,
        };
    if crate::paging::hr_copy_to_user(
        out_uaddr as i64,
        (&raw const info).cast::<u8>() as i64,
        size_of::<Ring3DmaBufInfo>() as i64,
    ) < 0
    {
        crate::paging::mmio_dma::rollback_user_dma_alloc(pid, pml4, info);
        return -EFAULT;
    }
    0
}

/// Populates the live microkernel driver telemetry snapshot (`HROS_SYS_DRV_INFO`, `0x1012`).
pub(super) unsafe fn handle_ring3_drv_info(buf_uaddr: usize, max_entries: usize) -> i64 {
    if buf_uaddr == 0 {
        return -EFAULT;
    }
    if max_entries == 0 {
        return 0;
    }
    let cap_n = max_entries.min(MAX_RING3_DRIVER_ENTRIES);
    let (blk_active, _cap, r_ops, w_ops, r_sec, w_sec) = crate::virtio_blk_pci::pci_blk_stats();
    let blk_el0 = crate::virtio_blk_pci::is_el0_owned();
    let blk_owner_pid = crate::virtio_blk_pci::el0_owner_pid() as u32;
    let cur_pid = super::hr_get_current_pid().max(0) as u32;
    let is_avf = crate::virtio_vsock::is_avf_platform();
    let (vsock_conn, net_ops, net_bytes, fb_frames, fb_bytes, hid_events, console_bytes) =
        crate::virtio_vsock::avf_driver_counters();
    #[cfg(target_os = "none")]
    let (fs_running, fs_reqs, fs_port) = (
        call_weak_i64_0(&raw const fs_server_is_running) > 0,
        call_weak_i64_0(&raw const fs_server_request_count).max(0) as u64,
        call_weak_i64_0(&raw const fs_server_get_port).max(0) as u32,
    );
    #[cfg(not(target_os = "none"))]
    let (fs_running, fs_reqs, fs_port) = (false, 0u64, 0u32);
    let active_if_avf_conn = if !is_avf || vsock_conn {
        DRV_STATUS_ACTIVE
    } else {
        DRV_STATUS_OFFLINE
    };

    let specs: [(&[u8], &[u8], u8, u8, u32, u32, u32, u64, u64); 7] = [
        (
            b"exfat_drv",
            if blk_el0 {
                b"el0-virtio-blk" as &[u8]
            } else {
                b"HROS_SYS_BLK_OP" as &[u8]
            },
            DRV_RING_USERSPACE,
            if blk_active || blk_el0 {
                DRV_STATUS_ACTIVE
            } else {
                DRV_STATUS_OFFLINE
            },
            RING3_IO_CAP_FS | RING3_IO_CAP_BLK,
            cur_pid,
            if fs_port > 0 { fs_port } else { 1 },
            0,
            0,
        ),
        (
            b"blk_drv",
            if blk_el0 {
                b"virtio-blk-el0-mmio" as &[u8]
            } else {
                b"virtio-blk-pci" as &[u8]
            },
            if blk_el0 {
                DRV_RING_USERSPACE
            } else {
                DRV_RING_KERNEL_SHIM
            },
            if blk_active || blk_el0 {
                DRV_STATUS_ACTIVE
            } else {
                DRV_STATUS_OFFLINE
            },
            if blk_el0 {
                RING3_IO_CAP_BLK | RING3_IO_CAP_DEV_DMA
            } else {
                RING3_IO_CAP_BLK
            },
            if blk_el0 { blk_owner_pid } else { 11 },
            2,
            r_ops.saturating_add(w_ops),
            r_sec
                .saturating_add(w_sec)
                .saturating_mul(BLK_SECTOR_BYTES as u64),
        ),
        (
            b"fs_boot_srv",
            b"badged-ipc-port",
            DRV_RING_KERNEL_SHIM,
            if fs_running {
                DRV_STATUS_ACTIVE
            } else {
                DRV_STATUS_OFFLINE
            },
            RING3_IO_CAP_FS,
            4,
            fs_port,
            fs_reqs,
            0,
        ),
        (
            b"net_drv",
            if is_avf {
                b"virtio-vsock" as &[u8]
            } else {
                b"e1000-pci" as &[u8]
            },
            DRV_RING_KERNEL_SHIM,
            active_if_avf_conn,
            RING3_IO_CAP_NET,
            6,
            3,
            net_ops,
            net_bytes,
        ),
        (
            b"gpu_drv",
            if is_avf {
                b"swgl+vsock-rle32" as &[u8]
            } else {
                b"virtio-gpu-pci" as &[u8]
            },
            DRV_RING_USERSPACE,
            active_if_avf_conn,
            RING3_IO_CAP_DISPLAY,
            cur_pid,
            4,
            fb_frames,
            fb_bytes,
        ),
        (
            b"hid_drv",
            if is_avf {
                b"vsock-hid-ring" as &[u8]
            } else {
                b"ps2+virtio-input" as &[u8]
            },
            DRV_RING_KERNEL_SHIM,
            active_if_avf_conn,
            RING3_IO_CAP_HID,
            8,
            5,
            hid_events,
            hid_events.saturating_mul(8),
        ),
        (
            b"serial_drv",
            if is_avf {
                b"uart0+vsock" as &[u8]
            } else {
                b"uart-16550" as &[u8]
            },
            DRV_RING_KERNEL_SHIM,
            DRV_STATUS_ACTIVE,
            0,
            9,
            6,
            if console_bytes > 0 { 1 } else { 0 },
            console_bytes,
        ),
    ];

    let count = specs.len().min(cap_n);
    let mut out = [Ring3DriverEntry::default(); MAX_RING3_DRIVER_ENTRIES];
    for (idx, spec) in specs.iter().take(count).enumerate() {
        fill_fixed_ascii(&mut out[idx].name, spec.0);
        fill_fixed_ascii(&mut out[idx].transport, spec.1);
        out[idx].ring = spec.2;
        out[idx].status = spec.3;
        out[idx].cap_mask = spec.4;
        out[idx].pid = spec.5;
        out[idx].ipc_port = spec.6;
        out[idx].ops_count = spec.7;
        out[idx].bytes_count = spec.8;
    }
    let byte_len = count * size_of::<Ring3DriverEntry>();
    if crate::paging::hr_copy_to_user(
        buf_uaddr as i64,
        out.as_ptr().cast::<u8>() as i64,
        byte_len as i64,
    ) < 0
    {
        return -EFAULT;
    }
    count as i64
}

/// Boot-compatibility `HROS_SYS_EXFAT_OP` (`0x1006`) handler.
pub(super) unsafe fn handle_ring3_exfat_op(
    op: i64,
    path_uaddr: usize,
    buf_uaddr: usize,
    len: usize,
) -> i64 {
    match op {
        EXFAT_OP_MOUNT => {
            #[cfg(target_os = "none")]
            {
                call_weak_i64_0(&raw const vfs_mount_exfat)
            }
            #[cfg(not(target_os = "none"))]
            {
                -ENOSYS
            }
        }
        EXFAT_OP_FIND => {
            let mut path = [0u8; MAX_RING3_EXFAT_PATH_BYTES];
            if let Err(e) = copy_validated_user_path(path_uaddr, &mut path) {
                return e;
            }
            #[cfg(target_os = "none")]
            {
                call_exfat_find(path.as_ptr())
            }
            #[cfg(not(target_os = "none"))]
            {
                if path[0] == 0 {
                    return -EINVAL;
                }
                -ENOSYS
            }
        }
        EXFAT_OP_FOUND_SIZE => {
            #[cfg(target_os = "none")]
            {
                call_weak_i64_0(&raw const exfat_get_found_size)
            }
            #[cfg(not(target_os = "none"))]
            {
                -ENOSYS
            }
        }
        EXFAT_OP_READ => {
            if len == 0 || len > MAX_RING3_EXFAT_IO_BYTES {
                return -EINVAL;
            }
            if buf_uaddr == 0 {
                return -EFAULT;
            }
            let mut path = [0u8; MAX_RING3_EXFAT_PATH_BYTES];
            if let Err(e) = copy_validated_user_path(path_uaddr, &mut path) {
                return e;
            }
            #[cfg(target_os = "none")]
            {
                let mut kbuf = match try_alloc_zeroed(len) {
                    Ok(buf) => buf,
                    Err(e) => return e,
                };
                let Some(raw_got) = call_exfat_read(path.as_ptr(), kbuf.as_mut_ptr() as usize, len)
                else {
                    return -ENOSYS;
                };
                let got = raw_got.min(len);
                if got > 0
                    && crate::paging::hr_copy_to_user(
                        buf_uaddr as i64,
                        kbuf.as_ptr() as i64,
                        got as i64,
                    ) < 0
                {
                    return -EFAULT;
                }
                got as i64
            }
            #[cfg(not(target_os = "none"))]
            {
                if path[0] == 0 {
                    return -EINVAL;
                }
                -ENOSYS
            }
        }
        EXFAT_OP_WRITE => {
            if len > MAX_RING3_EXFAT_IO_BYTES {
                return -EINVAL;
            }
            if len > 0 && buf_uaddr == 0 {
                return -EFAULT;
            }
            let mut path = [0u8; MAX_RING3_EXFAT_PATH_BYTES];
            if let Err(e) = copy_validated_user_path(path_uaddr, &mut path) {
                return e;
            }
            #[cfg(target_os = "none")]
            {
                let mut kbuf = match try_alloc_zeroed(len) {
                    Ok(buf) => buf,
                    Err(e) => return e,
                };
                if len > 0
                    && crate::paging::hr_copy_from_user(
                        kbuf.as_mut_ptr() as i64,
                        buf_uaddr as i64,
                        len as i64,
                    ) < 0
                {
                    return -EFAULT;
                }
                call_exfat_write(path.as_ptr(), kbuf.as_ptr() as usize, len)
            }
            #[cfg(not(target_os = "none"))]
            {
                if path[0] == 0 {
                    return -EINVAL;
                }
                -ENOSYS
            }
        }
        EXFAT_OP_SYNC => {
            #[cfg(target_os = "none")]
            {
                call_weak_i64_0(&raw const exfat_bcache_sync)
            }
            #[cfg(not(target_os = "none"))]
            {
                -ENOSYS
            }
        }
        _ => -EINVAL,
    }
}
