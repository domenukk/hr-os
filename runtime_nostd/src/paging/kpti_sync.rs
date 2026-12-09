//! O(1) single-page KPTI shadow synchronization under `PT_LOCK` for `hr_page_map`,
//! `hr_guard_page_set`, and `hr_page_unmap`.
//!
//! Avoids re-walking up to 1M low-4 GiB PTEs twice per page mutation while preserving
//! `!PTE_GLOBAL`, static-MMIO exclusions, and supervisor trampoline PTEs (`!PTE_USER`).

use core::sync::atomic::Ordering;

use super::{
    kpti::{
        bump_kpti_sync_epoch, kpti_map_low4g_4k_locked, user_child_table_ro, KPTI_SLOTS, PTE_GLOBAL,
    },
    mmio_dma::is_static_mmio_pd,
    PHYS_ADDR_MASK, PTE_HUGE, PTE_PRESENT, PTE_USER,
};

#[inline]
unsafe fn lookup_user_low4g_leaf(u_pml4: *const u64, va: u64) -> Option<(u64, u64)> {
    let u_pml4e0 = core::ptr::read_volatile(u_pml4);
    if (u_pml4e0 & PTE_PRESENT) == 0 {
        return None;
    }
    let u_pdpt = (u_pml4e0 & PHYS_ADDR_MASK) as *const u64;
    let pdp_idx = ((va >> 30) & 0x1FF) as usize;
    let pd_idx = ((va >> 21) & 0x1FF) as usize;
    let pt_idx = ((va >> 12) & 0x1FF) as usize;
    let u_pd = user_child_table_ro(u_pdpt, pdp_idx)?;
    let u_pt = user_child_table_ro(u_pd, pd_idx)?;
    let u_pte = core::ptr::read_volatile(u_pt.add(pt_idx));
    if (u_pte & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
        return None;
    }
    Some((
        u_pte & PHYS_ADDR_MASK,
        u_pte & !(PHYS_ADDR_MASK | PTE_GLOBAL),
    ))
}

#[inline]
unsafe fn clear_kpti_low4g_user_leaf_locked(kpti_pdpt: *const u64, va: u64) {
    let pdp_idx = ((va >> 30) & 0x1FF) as usize;
    let pd_idx = ((va >> 21) & 0x1FF) as usize;
    let pt_idx = ((va >> 12) & 0x1FF) as usize;

    let k_pdpte = core::ptr::read_volatile(kpti_pdpt.add(pdp_idx));
    if (k_pdpte & PTE_PRESENT) == 0 || (k_pdpte & PTE_HUGE) != 0 {
        return;
    }
    let k_pd = (k_pdpte & PHYS_ADDR_MASK) as *const u64;
    let k_pde = core::ptr::read_volatile(k_pd.add(pd_idx));
    if (k_pde & PTE_PRESENT) == 0 || (k_pde & PTE_HUGE) != 0 || (k_pde & PTE_USER) == 0 {
        return;
    }
    let k_pt = (k_pde & PHYS_ADDR_MASK) as *mut u64;
    let k_pte = core::ptr::read_volatile(k_pt.add(pt_idx));
    // Never clear supervisor trampoline PTEs (`!PTE_USER`).
    if (k_pte & PTE_USER) != 0 {
        core::ptr::write_volatile(k_pt.add(pt_idx), 0);
        core::sync::atomic::fence(Ordering::Release);
    }
}

/// Synchronizes the single 4 KiB mapping at `va` from `user_pml4` into its existing KPTI shadow
/// `PML4` in O(1) while `PT_LOCK` is held.
pub(crate) unsafe fn sync_kpti_single_page_locked(user_pml4: u64, va: u64) {
    let u_phys = user_pml4 & PHYS_ADDR_MASK;
    if u_phys == 0 {
        return;
    }
    let mut kpti_phys = 0u64;
    for slot in &KPTI_SLOTS {
        if slot.user_pml4.load(Ordering::Acquire) == u_phys {
            kpti_phys = slot.kpti_pml4.load(Ordering::Acquire);
            break;
        }
    }
    if kpti_phys == 0 {
        return;
    }

    let u_pml4 = u_phys as *const u64;
    let kpti_pml4 = kpti_phys as *mut u64;
    let pml4_idx = ((va >> 39) & 0x1FF) as usize;

    // Higher-half kernel/MMIO slots [256..512] remain permanently unmapped in KPTI shadow.
    if pml4_idx >= 256 {
        return;
    }

    // Upper user PML4 slots [1..256] share PDPT pointers directly (O(1) single-slot mirror).
    if pml4_idx >= 1 {
        let entry = core::ptr::read_volatile(u_pml4.add(pml4_idx));
        let clean = if (entry & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER) {
            entry & !PTE_GLOBAL
        } else {
            0
        };
        let dst = kpti_pml4.add(pml4_idx);
        if core::ptr::read_volatile(dst) != clean {
            core::ptr::write_volatile(dst, clean);
            core::sync::atomic::fence(Ordering::Release);
        }
        return;
    }

    let kpti_pml4e0 = core::ptr::read_volatile(kpti_pml4);
    if (kpti_pml4e0 & PTE_PRESENT) == 0 {
        return;
    }
    let kpti_pdpt = (kpti_pml4e0 & PHYS_ADDR_MASK) as *mut u64;
    let pdp_idx = ((va >> 30) & 0x1FF) as usize;

    // Pure-user PDPT[4..512] slots share PD pointers directly (excluding static MMIO PDs).
    if pdp_idx >= 4 {
        let u_pml4e0 = core::ptr::read_volatile(u_pml4);
        let clean = if (u_pml4e0 & PTE_PRESENT) != 0 {
            let u_pdpt = (u_pml4e0 & PHYS_ADDR_MASK) as *const u64;
            let u_pdpte = core::ptr::read_volatile(u_pdpt.add(pdp_idx));
            if (u_pdpte & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER)
                && ((u_pdpte & PTE_HUGE) != 0 || !is_static_mmio_pd(u_pdpte & PHYS_ADDR_MASK))
            {
                u_pdpte & !PTE_GLOBAL
            } else {
                0
            }
        } else {
            0
        };
        let dst = kpti_pdpt.add(pdp_idx);
        let mut changed = false;
        if core::ptr::read_volatile(dst) != clean {
            core::ptr::write_volatile(dst, clean);
            changed = true;
        }
        if clean != 0 && (kpti_pml4e0 & PTE_USER) == 0 {
            core::ptr::write_volatile(kpti_pml4, kpti_pml4e0 | PTE_USER);
            changed = true;
        }
        if changed {
            core::sync::atomic::fence(Ordering::Release);
        }
        return;
    }

    // Low-4 GiB user leaf sync (`PDPT[0..4]`): upsert user leaf or prune stale user leaf only.
    if let Some((phys, flags)) = lookup_user_low4g_leaf(u_pml4, va) {
        if kpti_map_low4g_4k_locked(kpti_pdpt, va, phys, flags) {
            if (kpti_pml4e0 & PTE_USER) == 0 {
                core::ptr::write_volatile(kpti_pml4, kpti_pml4e0 | PTE_USER);
            }
            core::sync::atomic::fence(Ordering::Release);
        } else {
            bump_kpti_sync_epoch();
        }
    } else {
        clear_kpti_low4g_user_leaf_locked(kpti_pdpt, va);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paging::{
        hr_buddy_alloc, hr_buddy_free, hr_guard_page_set, hr_page_get_pte, hr_page_map,
        hr_page_unmap, hr_paging_init, hr_pml4_create, hr_pml4_destroy, hr_protect_pages,
        hr_switch_cr3, hr_vma_commit_pages_ext, hr_vma_unmap_pages, kpti,
        reset_buddy_for_test_with_cap, PAGING_TEST_LOCK, PROT_EXEC, PROT_READ, PROT_WRITE, PTE_NX,
        PTE_WRITABLE, VMA_PML4_BASE,
    };

    struct KptiSingleSyncGuard;
    impl KptiSingleSyncGuard {
        fn acquire() -> Self {
            while PAGING_TEST_LOCK.load(Ordering::Relaxed)
                || PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            Self
        }
    }
    impl Drop for KptiSingleSyncGuard {
        fn drop(&mut self) {
            kpti::reset_kpti_for_test();
            PAGING_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    unsafe fn build_mock_kernel() -> i64 {
        let pml4 = hr_buddy_alloc(0, 0) as u64;
        let pdpt = hr_buddy_alloc(0, 0) as u64;
        core::ptr::write_volatile(pml4 as *mut u64, (pdpt & PHYS_ADDR_MASK) | 0x3);
        for pdp_idx in 0..4usize {
            let pd = hr_buddy_alloc(0, 0) as u64;
            for i in 0..512usize {
                let phys = ((pdp_idx as u64) << 30) + ((i as u64) << 21);
                let flags = if pdp_idx == 0 && i == 0 {
                    PTE_PRESENT | PTE_HUGE
                } else {
                    PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NX
                };
                core::ptr::write_volatile((pd as *mut u64).add(i), phys | flags);
            }
            core::ptr::write_volatile((pdpt as *mut u64).add(pdp_idx), (pd & PHYS_ADDR_MASK) | 0x3);
        }
        hr_paging_init(pml4 as i64);
        hr_switch_cr3(pml4 as i64);
        pml4 as i64
    }

    #[test]
    fn test_kpti_single_page_sync_preserves_trampolines_strips_global_and_skips_high_vma_resync() {
        let _guard = KptiSingleSyncGuard::acquire();
        unsafe {
            reset_buddy_for_test_with_cap(None);
            let k_pml4 = build_mock_kernel();
            assert!(kpti::init_kpti_boot());

            let pool = hr_buddy_alloc(0, 0);
            let u_pml4 = hr_pml4_create(pool, 0);
            assert_ne!(u_pml4, 0);
            let kpti_cr3 = kpti::ensure_kpti_user_pml4(u_pml4 as u64);
            assert_ne!(kpti_cr3, 0);

            // 1. Low-4G hr_page_map with PTE_GLOBAL strips PTE_GLOBAL in KPTI shadow in O(1).
            let frame_low = hr_buddy_alloc(0, 0);
            let low_va: u64 = 0x6000_0000;
            let ep_before = kpti::kpti_sync_epoch();
            assert_eq!(
                hr_page_map(
                    u_pml4,
                    low_va as i64,
                    frame_low,
                    (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_GLOBAL) as i64,
                    0,
                ),
                0
            );
            let low_pte = hr_page_get_pte(kpti_cr3 as i64, low_va);
            assert_eq!(
                low_pte & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_GLOBAL),
                PTE_PRESENT | PTE_USER | PTE_WRITABLE
            );
            assert_eq!(kpti::kpti_sync_epoch(), ep_before);

            // 2. hr_guard_page_set and hr_page_unmap on low_va clear KPTI user leaf immediately.
            hr_guard_page_set(u_pml4, low_va as i64);
            assert_eq!(hr_page_get_pte(kpti_cr3 as i64, low_va) & PTE_PRESENT, 0);
            assert_eq!(
                hr_page_map(
                    u_pml4,
                    low_va as i64,
                    frame_low,
                    (PTE_USER | PTE_NX) as i64,
                    0
                ),
                0
            );
            assert_ne!(hr_page_get_pte(kpti_cr3 as i64, low_va) & PTE_USER, 0);
            hr_page_unmap(u_pml4, low_va);
            assert_eq!(hr_page_get_pte(kpti_cr3 as i64, low_va) & PTE_PRESENT, 0);

            // 3. Supervisor trampoline PTE (!PTE_USER) is NEVER cleared by single-page sync.
            let tramp_before = hr_page_get_pte(kpti_cr3 as i64, 0x0010_0000);
            assert_eq!(tramp_before & (PTE_PRESENT | PTE_USER), PTE_PRESENT);
            hr_page_unmap(u_pml4, 0x0010_0000);
            assert_eq!(hr_page_get_pte(kpti_cr3 as i64, 0x0010_0000), tramp_before);

            // 4. First PML4[1] VMA commit transitions PML4[1] 0 -> PRESENT => bumps KPTI_SYNC_EPOCH.
            let ep_before_first_vma = kpti::kpti_sync_epoch();
            assert_eq!(
                hr_vma_commit_pages_ext(
                    u_pml4,
                    VMA_PML4_BASE,
                    4096,
                    PROT_READ | PROT_WRITE,
                    false,
                    true,
                ),
                0
            );
            assert!(
                kpti::kpti_sync_epoch() > ep_before_first_vma,
                "brand-new PML4[1] entry must bump KPTI_SYNC_EPOCH"
            );
            let kpti_after_vma = kpti::ensure_kpti_user_pml4(u_pml4 as u64);
            assert_eq!(kpti_after_vma, kpti_cr3);
            assert_ne!(
                hr_page_get_pte(kpti_cr3 as i64, VMA_PML4_BASE) & PTE_USER,
                0
            );

            // 5. Subsequent PML4[1] commit, protect, and unmap MUST NOT bump KPTI_SYNC_EPOCH!
            let ep_steady = kpti::kpti_sync_epoch();
            assert_eq!(
                hr_vma_commit_pages_ext(
                    u_pml4,
                    VMA_PML4_BASE + 4096,
                    4096,
                    PROT_READ | PROT_WRITE,
                    false,
                    true,
                ),
                0
            );
            assert_eq!(kpti::kpti_sync_epoch(), ep_steady);
            assert_eq!(
                hr_protect_pages(u_pml4, VMA_PML4_BASE + 4096, 4096, PROT_READ | PROT_EXEC),
                0
            );
            assert_eq!(kpti::kpti_sync_epoch(), ep_steady);
            assert_ne!(
                hr_page_get_pte(kpti_cr3 as i64, VMA_PML4_BASE + 4096) & (PTE_PRESENT | PTE_USER),
                0
            );
            assert_eq!(hr_vma_unmap_pages(u_pml4, VMA_PML4_BASE + 4096, 4096), 0);
            assert_eq!(kpti::kpti_sync_epoch(), ep_steady);
            assert_eq!(
                hr_page_get_pte(kpti_cr3 as i64, VMA_PML4_BASE + 4096) & PTE_PRESENT,
                0
            );

            hr_switch_cr3(k_pml4);
            hr_pml4_destroy(u_pml4, 0);
            hr_buddy_free(0, frame_low, 0);
            hr_buddy_free(0, pool, 0);
        }
    }
}
