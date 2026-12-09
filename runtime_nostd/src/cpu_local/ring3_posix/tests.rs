use super::*;
use crate::paging::{
    hr_buddy_alloc, hr_buddy_init, hr_page_map, hr_pml4_destroy,
    mmio_dma::set_hw_iommu_enforced_for_test, PAGING_TEST_LOCK, PTE_PRESENT, PTE_USER,
    PTE_WRITABLE, VMA_PML4_BASE,
};
use libhr_common::syscall::RING3_IO_CAP_DESKTOP_ALL;

struct CpuLocalTestGuard {
    prev_pid: i64,
    prev_pml4: u64,
}

impl CpuLocalTestGuard {
    fn acquire() -> Self {
        while PAGING_TEST_LOCK.load(Ordering::Relaxed)
            || PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        let prev_pid = super::super::hr_get_current_pid();
        // SAFETY: Serialized by `PAGING_TEST_LOCK`.
        let prev_pml4 = unsafe {
            let local = super::super::current_cpu_local_ptr();
            core::ptr::read_volatile(&raw const (*local).active_user_pml4)
        };
        set_hw_iommu_enforced_for_test(false);
        Self {
            prev_pid,
            prev_pml4,
        }
    }
}

impl Drop for CpuLocalTestGuard {
    fn drop(&mut self) {
        set_hw_iommu_enforced_for_test(false);
        // SAFETY: Serialized by `PAGING_TEST_LOCK`.
        unsafe {
            let local = super::super::current_cpu_local_ptr();
            core::ptr::write_volatile(&raw mut (*local).active_user_pml4, self.prev_pml4);
        }
        super::super::hr_set_current_pid(self.prev_pid);
        PAGING_TEST_LOCK.store(false, Ordering::Release);
    }
}

#[test]
fn test_ring3_io_capabilities_deny_ungranted_and_revoke_cleanly() {
    let _guard = CpuLocalTestGuard::acquire();
    let test_pid = 41i64;
    hr_revoke_ring3_io_caps(test_pid);
    super::super::hr_set_current_pid(test_pid);

    unsafe {
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_FB_PRESENT, 0, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_HID_POLL, 0, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_NET_SEND, 0, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_EXFAT_OP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_AVF_HTTP_FETCH, 0, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_BLK_OP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DEV_MAP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DMA_ALLOC, 4096, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DRV_INFO, 0, 8, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            hr_grant_ring3_io_caps(test_pid, i64::from(RING3_IO_CAP_ALL_VALID) + 1),
            -EINVAL
        );

        // Grant only DISPLAY: FB_PRESENT & DRV_INFO pass cap check (-EFAULT on NULL ptr), while NET/FS/BLK stay -EPERM.
        assert_eq!(
            hr_grant_ring3_io_caps(test_pid, i64::from(RING3_IO_CAP_DISPLAY)),
            0
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DRV_INFO, 0, 8, 0, 0, 0, 0),
            Some(-EFAULT)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_FB_PRESENT, 0, 0, 0, 0, 0, 0),
            Some(-EFAULT)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_NET_SEND, 0, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_EXFAT_OP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_BLK_OP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );

        // Grant BLK capability: mediated HROS_SYS_BLK_OP passes cap gate (-EFAULT on NULL ptr),
        // while raw PCI DEV_MAP and DMA_ALLOC MUST remain denied (-EPERM).
        assert_eq!(
            hr_grant_ring3_io_caps(test_pid, i64::from(RING3_IO_CAP_BLK)),
            0
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_BLK_OP, 1, 0, 0, 0, 0, 0),
            Some(-EFAULT)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DEV_MAP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DMA_ALLOC, 4096, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );

        // Non-BLK 4-bit bundle (0x0F) must NOT escalate to HROS_SYS_BLK_OP; DESKTOP_ALL (0x1F)
        // unlocks mediated BLK_OP while keeping raw PCI DEV_MAP and DMA_ALLOC denied (-EPERM).
        hr_revoke_ring3_io_caps(test_pid);
        let non_blk_mask =
            RING3_IO_CAP_DISPLAY | RING3_IO_CAP_HID | RING3_IO_CAP_NET | RING3_IO_CAP_FS;
        assert_eq!(hr_grant_ring3_io_caps(test_pid, i64::from(non_blk_mask)), 0);
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_BLK_OP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            hr_grant_ring3_io_caps(test_pid, i64::from(RING3_IO_CAP_DESKTOP_ALL)),
            0
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_BLK_OP, 1, 0, 0, 0, 0, 0),
            Some(-EFAULT)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DEV_MAP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DMA_ALLOC, 4096, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );

        // Revoke restores -EPERM across all privileged syscalls.
        hr_revoke_ring3_io_caps(test_pid);
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_FB_PRESENT, 0, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );

        // Fail-closed Ring-3 boundary: unknown syscall with ring3_depth=1 returns -ENOSYS, never Ring-0 fallback.
        let local = super::super::current_cpu_local_ptr();
        let saved_depth = core::ptr::read_volatile(&raw const (*local).ring3_depth);
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, 1);
        super::super::TEST_POSIX_SYSCALL_FN.store(0xDEAD_BEEF, Ordering::Release);
        assert_eq!(
            super::super::hr_syscall_entry_dispatch(41, 0, 0, 0, 0, 0, 0),
            -ENOSYS
        );
        super::super::TEST_POSIX_SYSCALL_FN.store(0, Ordering::Release);
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, saved_depth);
    }
}

#[test]
fn test_ring3_dev_dma_isolation_requires_dedicated_cap_and_hw_iommu() {
    let _guard = CpuLocalTestGuard::acquire();
    let test_pid = 42i64;
    hr_revoke_ring3_io_caps(test_pid);
    super::super::hr_set_current_pid(test_pid);

    unsafe {
        // (a) DESKTOP_ALL (0x1F) grants mediated HROS_SYS_BLK_OP (-EFAULT on NULL ptr) while
        // HROS_SYS_DEV_MAP & HROS_SYS_DMA_ALLOC stay -EPERM even if hardware IOMMU is active.
        assert_eq!(
            hr_grant_ring3_io_caps(test_pid, i64::from(RING3_IO_CAP_DESKTOP_ALL)),
            0
        );
        set_hw_iommu_enforced_for_test(true);
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_BLK_OP, 1, 0, 0, 0, 0, 0),
            Some(-EFAULT)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DEV_MAP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DMA_ALLOC, 4096, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );

        // (b) Even with RING3_IO_CAP_DEV_DMA, DEV_MAP & DMA_ALLOC fail closed with -EPERM
        // whenever is_hw_iommu_enforced() == false, and only reach pointer validation (-EFAULT)
        // once a hardware IOMMU domain is active.
        set_hw_iommu_enforced_for_test(false);
        assert_eq!(
            hr_grant_ring3_io_caps(test_pid, i64::from(RING3_IO_CAP_DEV_DMA)),
            0
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DEV_MAP, 1, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DMA_ALLOC, 4096, 0, 0, 0, 0, 0),
            Some(-EPERM)
        );

        set_hw_iommu_enforced_for_test(true);
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DEV_MAP, 1, 0, 0, 0, 0, 0),
            Some(-EFAULT)
        );
        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_DMA_ALLOC, 4096, 0, 0, 0, 0, 0),
            Some(-EFAULT)
        );
        hr_revoke_ring3_io_caps(test_pid);
    }
}

#[test]
fn test_ring3_avf_http_fetch_rejects_oversized_url_len_before_alloc() {
    let _guard = CpuLocalTestGuard::acquire();
    let test_pid = 43i64;
    hr_revoke_ring3_io_caps(test_pid);
    super::super::hr_set_current_pid(test_pid);
    assert_eq!(
        hr_grant_ring3_io_caps(test_pid, i64::from(RING3_IO_CAP_NET)),
        0
    );

    unsafe {
        hr_buddy_init(0);
        let pml4 = hr_buddy_alloc(0, 0);
        assert_ne!(pml4, 0);
        let frame = hr_buddy_alloc(0, 0) as u64;
        assert_ne!(frame, 0);

        let user_va = VMA_PML4_BASE + 0x4000;
        assert_eq!(
            hr_page_map(
                pml4,
                user_va as i64,
                frame as i64,
                (PTE_PRESENT | PTE_WRITABLE | PTE_USER) as i64,
                0,
            ),
            0
        );
        let local = super::super::current_cpu_local_ptr();
        core::ptr::write_volatile(&raw mut (*local).active_user_pml4, pml4 as u64);

        let req = Ring3AvfHttpReq {
            url_ptr: user_va + 256,
            url_len: (MAX_RING3_AVF_URL_BYTES + 1) as u64,
            out_ptr: user_va + 512,
            out_cap: 1024,
            preserve_headers: 0,
            out_status_code: 0,
        };
        core::ptr::write(frame as *mut Ring3AvfHttpReq, req);

        assert_eq!(
            dispatch_ring3_posix_syscall(HROS_SYS_AVF_HTTP_FETCH, user_va as usize, 0, 0, 0, 0, 0),
            Some(-EINVAL)
        );

        hr_pml4_destroy(pml4, 0);
        hr_revoke_ring3_io_caps(test_pid);
    }
}
