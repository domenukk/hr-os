use super::*;
use crate::paging::{
    frame_refcount_get, frame_refcount_set, hr_buddy_alloc, hr_buddy_init, hr_page_map,
    hr_pml4_destroy, hr_protect_pages, hr_vma_unmap_pages, PAGING_TEST_LOCK, PROT_EXEC, PROT_READ,
    VMA_PML4_BASE,
};

struct PagingTestLockGuard;

impl PagingTestLockGuard {
    fn acquire() -> Self {
        while PAGING_TEST_LOCK.load(Ordering::Relaxed)
            || PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for PagingTestLockGuard {
    fn drop(&mut self) {
        PAGING_TEST_LOCK.store(false, Ordering::Release);
    }
}

#[test]
fn test_dma_pin_prevents_munmap_uaf_and_mprotect_exec_bypass() {
    let _lock_guard = PagingTestLockGuard::acquire();
    assert!(!is_hw_iommu_enforced());
    unsafe {
        hr_buddy_init(0);
        let pml4 = hr_buddy_alloc(0, 0);
        assert_ne!(pml4, 0);
        let frame = hr_buddy_alloc(0, 0) as u64;
        assert_ne!(frame, 0);
        frame_refcount_set(frame, 0);

        let user_va = VMA_PML4_BASE + 0x2000;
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

        // Pin transitions refcount 0 -> 2 so munmap cannot free the frame underneath DMA.
        let (sg, pinned) = pin_user_dma_scatter_gather(pml4, user_va, 4096, true).unwrap();
        assert_eq!(sg.len(), 1);
        assert_eq!(sg[0].addr, frame);
        assert_eq!(pinned, alloc::vec![frame]);
        assert_eq!(frame_refcount_get(frame), 2);

        // mprotect(..., PROT_READ | PROT_EXEC) MUST be rejected while DMA-pinned (W^X).
        assert_ne!(
            hr_protect_pages(pml4, user_va, 4096, PROT_READ | PROT_EXEC),
            0
        );
        // Same for remapping via hr_page_map with exec permission.
        assert_ne!(
            hr_page_map(
                pml4,
                (user_va + 0x4000) as i64,
                frame as i64,
                (PTE_PRESENT | PTE_USER) as i64,
                0,
            ),
            0
        );

        // Unmapping the user VA drops refcount 2 -> 1 without freeing `frame`.
        assert_eq!(hr_vma_unmap_pages(pml4, user_va, 4096), 0);
        assert_eq!(frame_refcount_get(frame), 1);

        // Dropping the final DMA pin transitions 1 -> 0 and frees `frame` back to buddy.
        unpin_dma_frames(&pinned);
        assert_eq!(frame_refcount_get(frame), 0);
        assert!(!is_frame_dma_pinned_locked(frame));

        // Non-buddy physical frame must fail closed with -EFAULT (never silently skipped).
        let rogue_va = VMA_PML4_BASE + 0x8000;
        let non_buddy_phys: u64 = 0x0010_0000;
        assert_eq!(
            hr_page_map(
                pml4,
                rogue_va as i64,
                non_buddy_phys as i64,
                (PTE_PRESENT | PTE_WRITABLE | PTE_USER) as i64,
                0,
            ),
            0
        );
        assert_eq!(
            pin_user_dma_scatter_gather(pml4, rogue_va, 4096, true),
            Err(-EFAULT)
        );

        // Verify EL0t DMA allocation, pinning, and per-PID cleanup + VA reclamation teardown.
        let dma_info = alloc_user_dma_contiguous(77, pml4, 8192).unwrap();
        assert_eq!(dma_info.byte_len, 8192);
        assert_eq!(frame_refcount_get(dma_info.phys_addr), 2);
        assert_eq!(frame_refcount_get(dma_info.phys_addr + 4096), 2);
        // Device MMIO mapping rejects zero pid/phys/len and preserves page offset for valid BARs.
        assert_eq!(
            map_user_device_mmio(0, pml4, 0x1000_0000, 4096),
            Err(-EINVAL)
        );
        assert_eq!(map_user_device_mmio(77, pml4, 0, 4096), Err(-EINVAL));
        assert_eq!(map_user_device_mmio(77, pml4, 0x1000_0000, 0), Err(-EINVAL));
        let mmio_va = map_user_device_mmio(77, pml4, 0x1000_0120, 4096).unwrap();
        assert_eq!(mmio_va & 0xFFF, 0x120);
        // Ring-3 mprotect MUST reject Device MMIO pages (prevents Device->Normal/EXEC bypass).
        assert!(!crate::paging::alias_wx::check_ring3_mprotect_range(
            pml4,
            mmio_va & !0xFFF,
            4096,
            PROT_READ,
        ));
        assert!(!crate::paging::alias_wx::check_ring3_mprotect_range(
            pml4,
            mmio_va & !0xFFF,
            4096,
            PROT_READ | PROT_EXEC,
        ));
        // Rollback cleanly unmaps, unpins, reclaims VA, and frees buddy frames on copy_to_user -EFAULT.
        let rb_info = alloc_user_dma_contiguous(78, pml4, 4096).unwrap();
        assert_eq!(frame_refcount_get(rb_info.phys_addr), 2);
        rollback_user_dma_alloc(78, pml4, rb_info);
        assert_eq!(frame_refcount_get(rb_info.phys_addr), 0);
        let rb_mmio = map_user_device_mmio(78, pml4, 0x1000_4000, 4096).unwrap();
        rollback_user_mmio_map(78, pml4, rb_mmio, 4096);
        let rb_mmio_reused = map_user_device_mmio(79, pml4, 0x1000_4000, 4096).unwrap();
        assert_eq!(rb_mmio_reused, rb_mmio);
        rollback_user_mmio_map(79, pml4, rb_mmio_reused, 4096);

        // Process exit tears down user mappings first (2 -> 1), then DMA cleanup frees (1 -> 0)
        // and reclaims both USER_DMA_VA and USER_MMIO_VA spans for subsequent driver restarts.
        hr_pml4_destroy(pml4, 0);
        assert_eq!(frame_refcount_get(dma_info.phys_addr), 1);
        assert_eq!(frame_refcount_get(dma_info.phys_addr + 4096), 1);
        cleanup_user_dma_pid(77);
        assert_eq!(frame_refcount_get(dma_info.phys_addr), 0);
        assert_eq!(frame_refcount_get(dma_info.phys_addr + 4096), 0);

        let pml4_next = hr_buddy_alloc(0, 0);
        assert_ne!(pml4_next, 0);
        let dma_reused = alloc_user_dma_contiguous(80, pml4_next, 8192).unwrap();
        assert_eq!(dma_reused.user_va, dma_info.user_va);
        let mmio_reused = map_user_device_mmio(80, pml4_next, 0x1000_0120, 4096).unwrap();
        assert_eq!(mmio_reused, mmio_va);
        hr_pml4_destroy(pml4_next, 0);
        cleanup_user_dma_pid(80);
    }
}
