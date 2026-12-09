//! ARMv8-A Stage-1 (`T0SZ = 25`, 39-bit `L1 -> L2 -> L3`) demand-backed VMA page commit
//! and rollback helpers for `hr_vma_commit_pages_ext` (`0x10_0000_0000 .. 0x40_0000_0000`).

use core::sync::atomic::Ordering;

use super::alias_wx::{
    bump_vma_mutation_epoch, encode_aarch64_stage1_l3_pte, get_frame_wx_counts,
    is_low4g_buddy_phys, release_unmapped_pte_wx_locked, restore_buddy_alias_writable_or_count,
    transition_pte_wx_locked, WxTransition, AA64_AF, AA64_AP_EL0_BIT, AA64_AP_RO_BIT,
    AA64_ATTR_NORMAL_WB, AA64_DESC_BLOCK, AA64_DESC_PAGE, AA64_DESC_TYPE_MASK, AA64_DESC_VALID,
    AA64_PHYS_MASK, AA64_PXN, AA64_SH_ISH, AA64_SW_COMMITTED, AA64_SW_GUARD, AA64_SW_PROT_NONE,
    AA64_UXN,
};
use super::vma::{prot_to_pte_flags, PDPT_SPAN, PD_SPAN};
use super::{
    count_online_cpus, ensure_aa64_table_locked, flush_tlb_page, hr_ap_ipi_shootdown,
    hr_buddy_alloc, hr_buddy_free, is_buddy_managed_addr, is_frame_shared, pt_spin_lock,
    pt_spin_unlock, release_frame_ref_should_free, DESTROY_FREE_BATCH, PAGE_SIZE, PROT_EXEC,
    PROT_WRITE, PTE_SW_COMMITTED, PTE_USER,
};

const AA64_SW_NEW_ALLOC: u64 = 1 << 58;

unsafe fn vma_rollback_aa64_new_frames_locked(
    pml4_table: *mut u64,
    start_va: u64,
    end_va: u64,
    newly_allocated_marker: u64,
) {
    let mut va = start_va;
    while va < end_va {
        let l1e = core::ptr::read_volatile(pml4_table.add(((va >> 30) & 0x1FF) as usize));
        if (l1e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
            va = (va & !(PDPT_SPAN - 1))
                .saturating_add(PDPT_SPAN)
                .min(end_va);
            continue;
        }
        let l2 = (l1e & AA64_PHYS_MASK) as *mut u64;
        let l2e = core::ptr::read_volatile(l2.add(((va >> 21) & 0x1FF) as usize));
        if (l2e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
            va = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
            continue;
        }
        let l3 = (l2e & AA64_PHYS_MASK) as *mut u64;
        let l3_idx = ((va >> 12) & 0x1FF) as usize;
        let l3e = core::ptr::read_volatile(l3.add(l3_idx));
        if (l3e & newly_allocated_marker) != 0 {
            let phys = l3e & AA64_PHYS_MASK;
            core::ptr::write_volatile(l3.add(l3_idx), 0);
            if is_buddy_managed_addr(phys) {
                hr_buddy_free(0, phys as i64, 0);
            }
        }
        va += PAGE_SIZE;
    }
}

pub(super) unsafe fn vma_commit_range_aa64_locked(
    pml4_table: *mut u64,
    start_va: u64,
    end_va: u64,
    prot: i32,
    zero_existing: bool,
    user_accessible: bool,
) -> Result<bool, ()> {
    let will_w = (prot & PROT_WRITE) != 0;
    let will_x = (prot & PROT_EXEC) != 0;

    let mut va = start_va;
    while va < end_va {
        let l1_idx = ((va >> 30) & 0x1FF) as usize;
        let Ok(l2_table) = ensure_aa64_table_locked(pml4_table, l1_idx, 0) else {
            vma_rollback_aa64_new_frames_locked(pml4_table, start_va, va, AA64_SW_NEW_ALLOC);
            return Err(());
        };
        let l2_idx = ((va >> 21) & 0x1FF) as usize;
        let Ok(l3_table) = ensure_aa64_table_locked(l2_table, l2_idx, 0) else {
            vma_rollback_aa64_new_frames_locked(pml4_table, start_va, va, AA64_SW_NEW_ALLOC);
            return Err(());
        };
        let l2_limit = ((va & !(PD_SPAN - 1)) + PD_SPAN).min(end_va);
        while va < l2_limit {
            let l3_idx = ((va >> 12) & 0x1FF) as usize;
            let l3e = core::ptr::read_volatile(l3_table.add(l3_idx));
            if (l3e & AA64_SW_GUARD) != 0 {
                vma_rollback_aa64_new_frames_locked(pml4_table, start_va, va, AA64_SW_NEW_ALLOC);
                return Err(());
            }
            let is_present = (l3e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
            let has_backing = is_present || (l3e & (AA64_SW_COMMITTED | AA64_SW_PROT_NONE)) != 0;
            if has_backing {
                let phys = l3e & AA64_PHYS_MASK;
                if (is_frame_shared(phys) && (will_w || zero_existing))
                    || (will_x && super::mmio_dma::is_frame_dma_pinned_locked(phys))
                {
                    vma_rollback_aa64_new_frames_locked(
                        pml4_table,
                        start_va,
                        va,
                        AA64_SW_NEW_ALLOC,
                    );
                    return Err(());
                }
            } else {
                let fresh = hr_buddy_alloc(0, 0) as u64;
                if fresh == 0 {
                    vma_rollback_aa64_new_frames_locked(
                        pml4_table,
                        start_va,
                        va,
                        AA64_SW_NEW_ALLOC,
                    );
                    return Err(());
                }
                core::ptr::write_volatile(
                    l3_table.add(l3_idx),
                    (fresh & AA64_PHYS_MASK) | AA64_SW_NEW_ALLOC,
                );
            }
            va += PAGE_SIZE;
        }
    }

    let user_flag = if user_accessible { PTE_USER } else { 0 };
    let base_x86_flags = prot_to_pte_flags(prot) | user_flag | PTE_SW_COMMITTED;
    let mut need_shootdown = false;
    let mut va = start_va;
    while va < end_va {
        let l1e = core::ptr::read_volatile(pml4_table.add(((va >> 30) & 0x1FF) as usize));
        let l2_table = (l1e & AA64_PHYS_MASK) as *mut u64;
        let l2e = core::ptr::read_volatile(l2_table.add(((va >> 21) & 0x1FF) as usize));
        let l3_table = (l2e & AA64_PHYS_MASK) as *mut u64;
        let l2_limit = ((va & !(PD_SPAN - 1)) + PD_SPAN).min(end_va);
        while va < l2_limit {
            let l3_idx = ((va >> 12) & 0x1FF) as usize;
            let l3e = core::ptr::read_volatile(l3_table.add(l3_idx));
            let phys = l3e & AA64_PHYS_MASK;
            let was_present = (l3e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
            let was_w = was_present && (l3e & AA64_AP_RO_BIT) == 0;
            let was_x = was_present && ((l3e & AA64_UXN) == 0 || (l3e & AA64_PXN) == 0);
            let is_new = (l3e & AA64_SW_NEW_ALLOC) != 0;
            let need_zero = !is_new && zero_existing;

            let mut cur_w = was_w;
            let mut cur_x = was_x;
            if need_zero {
                if was_x {
                    core::ptr::write_volatile(l3_table.add(l3_idx), phys | AA64_SW_PROT_NONE);
                    flush_tlb_page(va);
                    if transition_pte_wx_locked(
                        pml4_table,
                        va,
                        WxTransition {
                            old_phys: phys,
                            old_writable: was_w,
                            old_exec: true,
                            new_phys: phys,
                            new_writable: false,
                            new_exec: false,
                        },
                    ) == Err(())
                    {
                        core::ptr::write_volatile(l3_table.add(l3_idx), l3e);
                        vma_rollback_aa64_new_frames_locked(
                            pml4_table,
                            va,
                            end_va,
                            AA64_SW_NEW_ALLOC,
                        );
                        return Err(());
                    }
                    cur_w = false;
                    cur_x = false;
                    need_shootdown = true;
                }
                if get_frame_wx_counts(phys).1 != 0 {
                    vma_rollback_aa64_new_frames_locked(pml4_table, va, end_va, AA64_SW_NEW_ALLOC);
                    return Err(());
                }
                core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE as usize);
            } else if was_present && ((cur_x && !will_x) || (cur_w && will_x)) {
                core::ptr::write_volatile(l3_table.add(l3_idx), phys | AA64_SW_PROT_NONE);
                flush_tlb_page(va);
                need_shootdown = true;
            }

            #[cfg(all(target_os = "none", not(test)))]
            if will_x {
                super::user_exec::sync_aarch64_icache_range(phys, PAGE_SIZE as usize);
            }

            let Ok(changed) = transition_pte_wx_locked(
                pml4_table,
                va,
                WxTransition {
                    old_phys: phys,
                    old_writable: cur_w,
                    old_exec: cur_x,
                    new_phys: phys,
                    new_writable: will_w,
                    new_exec: will_x,
                },
            ) else {
                if was_present {
                    core::ptr::write_volatile(l3_table.add(l3_idx), l3e);
                }
                vma_rollback_aa64_new_frames_locked(pml4_table, va, end_va, AA64_SW_NEW_ALLOC);
                return Err(());
            };
            need_shootdown |= changed;
            if was_w && !will_w {
                need_shootdown = true;
            }
            let preserved_user = if (l3e & AA64_AP_EL0_BIT) != 0 {
                PTE_USER
            } else {
                0
            };
            let new_desc = encode_aarch64_stage1_l3_pte(phys, base_x86_flags | preserved_user);
            core::sync::atomic::fence(Ordering::Release);
            core::ptr::write_volatile(l3_table.add(l3_idx), new_desc);
            flush_tlb_page(va);
            va += PAGE_SIZE;
        }
    }
    Ok(need_shootdown)
}

/// POSIX `madvise(MADV_DONTNEED)` on AArch64 Stage-1 VMA ranges (`0x10_0000_0000 .. 0x40_0000_0000`):
/// zeroes live writable pages in place so subsequent accesses succeed without `#PF` demand paging,
/// and releases decommitted `PROT_NONE` physical frames back to the buddy pool.
pub(super) unsafe fn madvise_dontneed_vma_aa64(pml4_table: *mut u64, start_va: u64, end_va: u64) {
    let mut pending_free = [0u64; DESTROY_FREE_BATCH];
    let mut pending_count = 0usize;
    let mut shootdown_needed = false;
    let mut lock_flags = pt_spin_lock();
    let mut va = start_va;

    while va < end_va {
        let l1e = core::ptr::read_volatile(pml4_table.add(((va >> 30) & 0x1FF) as usize));
        if (l1e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
            va = (va & !(PDPT_SPAN - 1))
                .saturating_add(PDPT_SPAN)
                .min(end_va);
            continue;
        }
        let l2_table = (l1e & AA64_PHYS_MASK) as *const u64;
        let l2e = core::ptr::read_volatile(l2_table.add(((va >> 21) & 0x1FF) as usize));
        if (l2e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
            va = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
            continue;
        }
        let l3_table = (l2e & AA64_PHYS_MASK) as *mut u64;
        let l2_limit = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
        while va < l2_limit {
            let l3_idx = ((va >> 12) & 0x1FF) as usize;
            let l3e = core::ptr::read_volatile(l3_table.add(l3_idx));
            let phys = l3e & AA64_PHYS_MASK;
            let is_page = (l3e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
            let is_writable = is_page && (l3e & AA64_AP_RO_BIT) == 0;

            if is_writable {
                if is_buddy_managed_addr(phys) {
                    if is_frame_shared(phys) {
                        core::ptr::write_volatile(l3_table.add(l3_idx), 0);
                        flush_tlb_page(va);
                        if release_unmapped_pte_wx_locked(pml4_table, va, phys, true, false)
                            || !shootdown_needed
                        {
                            shootdown_needed = true;
                        }
                        if release_frame_ref_should_free(phys) {
                            pending_free[pending_count] = phys;
                            pending_count += 1;
                        }
                    } else {
                        core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE as usize);
                    }
                }
            } else if (l3e & AA64_DESC_VALID) == 0
                && (l3e & (AA64_SW_COMMITTED | AA64_SW_PROT_NONE)) != 0
                && (l3e & AA64_SW_GUARD) == 0
            {
                core::ptr::write_volatile(l3_table.add(l3_idx), 0);
                flush_tlb_page(va);
                if (is_buddy_managed_addr(phys) || is_low4g_buddy_phys(phys))
                    && release_frame_ref_should_free(phys)
                {
                    if restore_buddy_alias_writable_or_count(pml4_table, phys) {
                        shootdown_needed = true;
                    }
                    if is_buddy_managed_addr(phys) {
                        pending_free[pending_count] = phys;
                        pending_count += 1;
                    }
                }
                if !shootdown_needed {
                    shootdown_needed = true;
                }
            }
            va += PAGE_SIZE;

            if pending_count == DESTROY_FREE_BATCH {
                bump_vma_mutation_epoch();
                pt_spin_unlock(lock_flags);
                if count_online_cpus() > 1 {
                    hr_ap_ipi_shootdown(start_va);
                }
                for &f in &pending_free[..pending_count] {
                    hr_buddy_free(0, f as i64, 0);
                }
                pending_count = 0;
                shootdown_needed = false;
                lock_flags = pt_spin_lock();
            }
        }
    }

    if shootdown_needed || pending_count > 0 {
        bump_vma_mutation_epoch();
    }
    pt_spin_unlock(lock_flags);
    if (shootdown_needed || pending_count > 0) && count_online_cpus() > 1 {
        hr_ap_ipi_shootdown(start_va);
    }
    for &f in &pending_free[..pending_count] {
        hr_buddy_free(0, f as i64, 0);
    }
}

/// Splits 1 GiB / 2 MiB Stage-1 identity blocks on demand and updates `AP[2]` write permission
/// on `aligned_phys` so EL0 executable frames cannot be mutated via EL1 identity aliases.
pub(super) unsafe fn set_aa64_buddy_alias_writable_locked(
    l1_table: *mut u64,
    aligned_phys: u64,
    writable: bool,
) -> Result<bool, ()> {
    const L1_BLOCK_PHYS_MASK: u64 = 0x0000_FFFF_C000_0000;
    const L1_ATTR_CLEAR_MASK: u64 = 0x0000_FFFF_C000_0003;
    const L2_BLOCK_PHYS_MASK: u64 = 0x0000_FFFF_FFE0_0000;
    const L2_ATTR_CLEAR_MASK: u64 = 0x0000_FFFF_FFE0_0003;
    const TABLE_ENTRIES: usize = 512;

    let l1_idx = ((aligned_phys >> 30) & 0x1FF) as usize;
    let l1e = core::ptr::read_volatile(l1_table.add(l1_idx));
    if (l1e & AA64_DESC_VALID) == 0 {
        return Ok(false);
    }
    let l2_table = if (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
        if (writable && (l1e & AA64_AP_RO_BIT) == 0) || (!writable && (l1e & AA64_AP_RO_BIT) != 0) {
            return Ok(false);
        }
        let new_l2 = hr_buddy_alloc(0, 0) as u64;
        if new_l2 == 0 {
            return Err(());
        }
        let base_1g = l1e & L1_BLOCK_PHYS_MASK;
        let attrs = l1e & !L1_ATTR_CLEAR_MASK;
        let l2_ptr = new_l2 as *mut u64;
        for i in 0..TABLE_ENTRIES {
            core::ptr::write_volatile(
                l2_ptr.add(i),
                (base_1g + (i as u64) * PD_SPAN) | attrs | AA64_DESC_BLOCK,
            );
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        core::ptr::write_volatile(
            l1_table.add(l1_idx),
            (new_l2 & AA64_PHYS_MASK) | AA64_DESC_PAGE,
        );
        flush_tlb_page(aligned_phys & !(PDPT_SPAN - 1));
        l2_ptr
    } else {
        (l1e & AA64_PHYS_MASK) as *mut u64
    };

    let l2_idx = ((aligned_phys >> 21) & 0x1FF) as usize;
    let l2e = core::ptr::read_volatile(l2_table.add(l2_idx));
    if (l2e & AA64_DESC_VALID) == 0 {
        return Ok(false);
    }
    let l3_table = if (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
        if (writable && (l2e & AA64_AP_RO_BIT) == 0) || (!writable && (l2e & AA64_AP_RO_BIT) != 0) {
            return Ok(false);
        }
        let new_l3 = hr_buddy_alloc(0, 0) as u64;
        if new_l3 == 0 {
            return Err(());
        }
        let base_2m = l2e & L2_BLOCK_PHYS_MASK;
        let attrs = l2e & !L2_ATTR_CLEAR_MASK;
        let l3_ptr = new_l3 as *mut u64;
        for i in 0..TABLE_ENTRIES {
            core::ptr::write_volatile(
                l3_ptr.add(i),
                (base_2m + (i as u64) * PAGE_SIZE) | attrs | AA64_DESC_PAGE,
            );
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        core::ptr::write_volatile(
            l2_table.add(l2_idx),
            (new_l3 & AA64_PHYS_MASK) | AA64_DESC_PAGE,
        );
        flush_tlb_page(aligned_phys & !(PD_SPAN - 1));
        l3_ptr
    } else {
        (l2e & AA64_PHYS_MASK) as *mut u64
    };

    let l3_idx = ((aligned_phys >> 12) & 0x1FF) as usize;
    let old_l3e = core::ptr::read_volatile(l3_table.add(l3_idx));
    if (old_l3e & AA64_DESC_VALID) == 0 || (old_l3e & AA64_PHYS_MASK) != aligned_phys {
        return Ok(false);
    }
    let mut new_l3e = aligned_phys
        | AA64_DESC_PAGE
        | AA64_ATTR_NORMAL_WB
        | AA64_SH_ISH
        | AA64_AF
        | AA64_PXN
        | AA64_UXN;
    if !writable {
        new_l3e |= AA64_AP_RO_BIT;
    }
    if new_l3e == old_l3e {
        return Ok(false);
    }
    core::ptr::write_volatile(l3_table.add(l3_idx), new_l3e);
    flush_tlb_page(aligned_phys);
    Ok(true)
}

/// Returns `true` iff `aligned_phys` currently has a writable Stage-1 identity mapping in `l1_table`.
pub(super) unsafe fn is_aa64_buddy_alias_writable_locked(
    l1_table: *const u64,
    aligned_phys: u64,
) -> bool {
    let l1e = core::ptr::read_volatile(l1_table.add(((aligned_phys >> 30) & 0x1FF) as usize));
    if (l1e & AA64_DESC_VALID) == 0 {
        return false;
    }
    if (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
        return (l1e & AA64_AP_RO_BIT) == 0;
    }
    let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
    let l2e = core::ptr::read_volatile(l2.add(((aligned_phys >> 21) & 0x1FF) as usize));
    if (l2e & AA64_DESC_VALID) == 0 {
        return false;
    }
    if (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
        return (l2e & AA64_AP_RO_BIT) == 0;
    }
    let l3 = (l2e & AA64_PHYS_MASK) as *const u64;
    let l3e = core::ptr::read_volatile(l3.add(((aligned_phys >> 12) & 0x1FF) as usize));
    (l3e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE
        && (l3e & AA64_AP_RO_BIT) == 0
        && (l3e & AA64_PHYS_MASK) == aligned_phys
}
