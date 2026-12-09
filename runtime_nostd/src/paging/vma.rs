//! Strict Hardware `W^X` Page Protection (`validate_wx_prot`, `hr_protect_pages`,
//! `hr_enforce_boot_wx`, `hr_count_rwx_pages`), SMP Shootdown-Before-Free VMA Decommit,
//! Cross-PML4 Alias Auditing across all `PML4[0..512]`, and ARMv8-A Stage-1 Support.

#[cfg(not(target_arch = "aarch64"))]
use core::sync::atomic::Ordering;

#[cfg(target_arch = "aarch64")]
use super::alias_wx::{
    encode_aarch64_stage1_l3_pte, AA64_AP_EL0_BIT, AA64_AP_RO_BIT, AA64_DESC_PAGE,
    AA64_DESC_TYPE_MASK, AA64_DESC_VALID, AA64_PHYS_MASK, AA64_PXN, AA64_SW_COMMITTED,
    AA64_SW_GUARD, AA64_SW_PROT_NONE, AA64_UXN,
};
use super::{
    alias_wx::{
        bump_vma_mutation_epoch, is_ring3_user_va_range, release_unmapped_pte_wx_locked,
        restore_buddy_alias_writable_or_count, transition_pte_wx_locked, WxTransition,
    },
    count_online_cpus, flush_tlb_page, hr_ap_ipi_shootdown, hr_buddy_free, hr_get_active_pml4,
    is_buddy_managed_addr, is_frame_shared, pt_spin_lock, pt_spin_unlock, PROT_EXEC, PROT_NONE,
    PROT_READ, PROT_WRITE, PTE_NX, PTE_PRESENT, PTE_SW_COMMITTED, PTE_USER, PTE_WRITABLE,
    VMA_PML4_BASE, VMA_PML4_END,
};
#[cfg(not(target_arch = "aarch64"))]
use super::{
    alias_wx::{get_frame_wx_counts, is_low4g_buddy_phys},
    hr_buddy_alloc, release_frame_ref_should_free, split_huge_pde_locked, PHYS_ADDR_MASK, PTE_HUGE,
    PTE_PCD, PTE_PROT_NONE, PTE_PWT, PTE_SW_GUARD, PTE_SW_NEW_ALLOC,
};
#[cfg(target_arch = "aarch64")]
use super::{
    flush_tlb_range_pages, release_frame_ref_should_free, vma_aarch64::vma_commit_range_aa64_locked,
};

const PAGE_SIZE: usize = 4096;
#[cfg(not(target_arch = "aarch64"))]
const PML4_SPAN: u64 = 1u64 << 39;
pub(super) const PDPT_SPAN: u64 = 1u64 << 30;
#[cfg(target_arch = "x86_64")]
const LOW_4G_LIMIT: u64 = 4 * PDPT_SPAN;
pub(super) const PD_SPAN: u64 = 1u64 << 21;
const ALL_VALID_PROT: i32 = PROT_READ | PROT_WRITE | PROT_EXEC;
const DECOMMIT_FREE_BATCH: usize = 64;

#[cfg(not(target_arch = "aarch64"))]
struct NextTableOutcome {
    table: *mut u64,
    newly_linked: bool,
}

#[cfg(not(target_arch = "aarch64"))]
struct VmaCommitOutcome {
    need_shootdown: bool,
    kpti_resync_needed: bool,
}

/// Exclusive upper bound of the 48-bit `x86_64` lower canonical half (`0x0000_8000_0000_0000`;
/// on 39-bit `T0SZ=25` AArch64, user VAs are additionally checked against `1 << 39`).
pub const CANONICAL_LOWER_HALF_LIMIT: u64 = 1u64 << 47;
const CANONICAL_UPPER_HALF_BASE: u64 = 0xFFFF_8000_0000_0000;

/// Returns `true` iff `[vaddr, end_va)` lies strictly inside the lower canonical address half.
#[inline]
pub const fn is_canonical_lower_range(vaddr: u64, end_va: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        const AA64_T0SZ25_LIMIT: u64 = 1u64 << 39;
        vaddr < AA64_T0SZ25_LIMIT && vaddr <= end_va && end_va <= AA64_T0SZ25_LIMIT
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        vaddr < CANONICAL_LOWER_HALF_LIMIT
            && vaddr <= end_va
            && end_va <= CANONICAL_LOWER_HALF_LIMIT
    }
}

#[inline]
const fn is_canonical_range(vaddr: u64, end_va: u64) -> bool {
    is_canonical_lower_range(vaddr, end_va)
        || (!cfg!(target_arch = "aarch64") && vaddr >= CANONICAL_UPPER_HALF_BASE && vaddr <= end_va)
}

/// Encodes validated POSIX `PROT_*` flags into exact `x86_64` hardware PTE bits (`W^X` safe).
#[inline]
pub fn prot_to_pte_flags(prot: i32) -> u64 {
    if (prot & ALL_VALID_PROT) == 0 {
        return 0;
    }
    let mut flags = PTE_PRESENT;
    if (prot & PROT_WRITE) != 0 {
        flags |= PTE_WRITABLE | PTE_NX;
    } else if (prot & PROT_EXEC) == 0 {
        flags |= PTE_NX;
    }
    flags
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WxProtError;

/// Validates POSIX `PROT_*` flags under strict hardware `W^X`.
#[inline]
pub fn validate_wx_prot(prot: i32) -> Result<u64, WxProtError> {
    if (prot & !ALL_VALID_PROT) != 0 {
        return Err(WxProtError);
    }
    if (prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC) {
        return Err(WxProtError);
    }
    Ok(prot_to_pte_flags(prot))
}

#[inline]
pub(super) unsafe fn resolve_pml4_ptr(pml4: i64) -> Option<*mut u64> {
    let raw = if pml4 != 0 {
        pml4
    } else {
        hr_get_active_pml4()
    };
    if raw == 0 {
        None
    } else {
        Some(raw as *mut u64)
    }
}

#[inline]
pub(super) fn is_static_kernel_guard_va(_va: u64) -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        crate::interrupts::overlaps_any_kernel_guard_page(_va, _va.saturating_add(PAGE_SIZE as u64))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

pub(super) unsafe fn protect_one_page_locked(
    pml4_table: *mut u64,
    va: u64,
    prot: i32,
) -> Result<bool, ()> {
    // SEC-B6: Strictly forbid touching the NULL page (`va < 0x1000`) or any static kernel guard page.
    if va < PAGE_SIZE as u64 || is_static_kernel_guard_va(va) {
        return Err(());
    }
    let ring3 = crate::cpu_local::is_ring3_depth_active();
    if ring3 && !is_ring3_user_va_range(va, va.saturating_add(PAGE_SIZE as u64)) {
        return Err(());
    }
    let allow_unmapped =
        prot == PROT_NONE && (!ring3 || (VMA_PML4_BASE..VMA_PML4_END).contains(&va));

    #[cfg(target_arch = "aarch64")]
    {
        let l1e = core::ptr::read_volatile(pml4_table.add(((va >> 30) & 0x1FF) as usize));
        if (l1e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
            return if (l1e & AA64_DESC_VALID) == 0 && allow_unmapped {
                Ok(false)
            } else {
                Err(())
            };
        }
        let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
        let l2e = core::ptr::read_volatile(l2.add(((va >> 21) & 0x1FF) as usize));
        if (l2e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
            return if (l2e & AA64_DESC_VALID) == 0 && allow_unmapped {
                Ok(false)
            } else {
                Err(())
            };
        }
        let l3 = (l2e & AA64_PHYS_MASK) as *mut u64;
        let l3_idx = ((va >> 12) & 0x1FF) as usize;
        let old = core::ptr::read_volatile(l3.add(l3_idx));
        if (old & AA64_SW_GUARD) != 0 {
            return Err(());
        }
        let was_present = (old & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
        let was_prot_none = !was_present && (old & AA64_SW_PROT_NONE) != 0;
        if !was_present && !was_prot_none {
            return if allow_unmapped { Ok(false) } else { Err(()) };
        }
        if ring3
            && ((old & AA64_AP_EL0_BIT) == 0
                || (was_present && (old & super::alias_wx::AA64_ATTR_NORMAL_WB) == 0)
                || super::mmio_dma::is_user_dev_mmio_va(va))
        {
            return Err(());
        }
        let phys = old & AA64_PHYS_MASK;
        let was_w = was_present && (old & AA64_AP_RO_BIT) == 0;
        let was_x = was_present && ((old & AA64_PXN) == 0 || (old & AA64_UXN) == 0);
        let will_w = (prot & PROT_WRITE) != 0;
        let will_x = (prot & PROT_EXEC) != 0;
        if (is_frame_shared(phys) && will_w)
            || (will_x && super::mmio_dma::is_frame_dma_pinned_locked(phys))
        {
            return Err(());
        }
        if was_present && ((was_w && will_x) || (was_x && !will_x)) {
            core::ptr::write_volatile(l3.add(l3_idx), phys | AA64_SW_PROT_NONE);
            flush_tlb_page(va);
        }
        #[cfg(all(target_os = "none", not(test)))]
        if will_x {
            super::user_exec::sync_aarch64_icache_range(phys, PAGE_SIZE as usize);
        }
        let alias_changed = transition_pte_wx_locked(
            pml4_table,
            va,
            WxTransition {
                old_phys: phys,
                old_writable: was_w,
                old_exec: was_x,
                new_phys: phys,
                new_writable: will_w,
                new_exec: will_x,
            },
        )
        .inspect_err(|()| {
            core::ptr::write_volatile(l3.add(l3_idx), old);
            flush_tlb_page(va);
        })?;
        let user_flag = if (old & AA64_AP_EL0_BIT) != 0 {
            PTE_USER
        } else {
            0
        };
        let committed_flag = if (old & AA64_SW_COMMITTED) != 0 {
            PTE_SW_COMMITTED
        } else {
            0
        };
        let new_desc = if prot == PROT_NONE {
            phys | AA64_SW_PROT_NONE | (old & (AA64_AP_EL0_BIT | AA64_SW_COMMITTED))
        } else {
            encode_aarch64_stage1_l3_pte(phys, prot_to_pte_flags(prot) | user_flag | committed_flag)
        };
        core::ptr::write_volatile(l3.add(l3_idx), new_desc);
        // Caller (`hr_protect_pages`) flushes all modified L3 pages in a single batched
        // `dsb ishst` -> `tlbi vaae1is` loop -> `dsb ish` -> `isb` sequence.
        return Ok((was_present && prot == PROT_NONE)
            || (was_w && !will_w)
            || (was_x && !will_x)
            || alias_changed);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdp_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;
        let pt_idx = ((va >> 12) & 0x1FF) as usize;

        let pml4_entry = core::ptr::read_volatile(pml4_table.add(pml4_idx));
        if (pml4_entry & PTE_PRESENT) == 0 {
            return if allow_unmapped { Ok(false) } else { Err(()) };
        }
        if ring3 && (pml4_entry & PTE_USER) == 0 {
            return Err(());
        }
        let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *mut u64;

        let pdp_entry = core::ptr::read_volatile(pdp_table.add(pdp_idx));
        if (pdp_entry & PTE_PRESENT) == 0 {
            return if allow_unmapped { Ok(false) } else { Err(()) };
        }
        if (pdp_entry & PTE_HUGE) != 0 || (ring3 && (pdp_entry & PTE_USER) == 0) {
            return Err(());
        }
        let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *mut u64;

        let pd_entry = core::ptr::read_volatile(pd_table.add(pd_idx));
        if (pd_entry & PTE_PRESENT) == 0 {
            return if allow_unmapped { Ok(false) } else { Err(()) };
        }
        if ring3 && ((pd_entry & PTE_USER) == 0 || (pd_entry & PTE_HUGE) != 0) {
            return Err(());
        }
        let pt_table = if (pd_entry & PTE_HUGE) != 0 {
            match split_huge_pde_locked(pd_table, pd_idx, va & !(PD_SPAN - 1)) {
                Ok(pt) => pt,
                Err(_status) => return Err(()),
            }
        } else {
            (pd_entry & PHYS_ADDR_MASK) as *mut u64
        };

        let old_pte = core::ptr::read_volatile(pt_table.add(pt_idx));
        // Stack guard pages (`PTE_SW_GUARD`) can NEVER be remapped or reprotected via mprotect!
        if (old_pte & PTE_SW_GUARD) != 0 {
            return Err(());
        }
        let was_present = (old_pte & PTE_PRESENT) != 0;
        let was_prot_none = !was_present && (old_pte & PTE_PROT_NONE) != 0;
        // SEC-B6: NEVER synthesize an identity PTE when `(old_pte & PTE_PRESENT) == 0` unless the
        // explicit `PTE_PROT_NONE` marker was previously set by `hr_protect_pages(..., PROT_NONE)`!
        if !was_present && !was_prot_none {
            return if allow_unmapped { Ok(false) } else { Err(()) };
        }
        if ring3
            && ((old_pte & PTE_USER) == 0
                || (old_pte & PTE_PCD) != 0
                || super::mmio_dma::is_user_dev_mmio_va(va))
        {
            return Err(());
        }

        let phys = old_pte & PHYS_ADDR_MASK;
        let preserved = old_pte & (PTE_USER | PTE_PWT | PTE_PCD | PTE_SW_COMMITTED);
        let was_writable = was_present && (old_pte & PTE_WRITABLE) != 0;
        let was_exec = was_present && (old_pte & PTE_NX) == 0;
        let will_be_exec = (prot & PROT_EXEC) != 0;
        let will_be_writable = (prot & PROT_WRITE) != 0;
        if (is_frame_shared(phys) && will_be_writable)
            || (will_be_exec && super::mmio_dma::is_frame_dma_pinned_locked(phys))
        {
            return Err(());
        }

        // Break-before-make before changing global per-frame W^X / direct-map aliases:
        // downgrade to RO+NX (`PTE_PRESENT | PTE_NX`, neither writable nor executable) when
        // transitioning across W<->X so live kernel `.data` pages remain readable while `transition_pte_wx_locked` runs.
        if was_present
            && ((was_writable && will_be_exec) || (was_exec && !will_be_exec && !was_writable))
        {
            core::ptr::write_volatile(
                pt_table.add(pt_idx),
                phys | preserved | PTE_PRESENT | PTE_NX,
            );
            flush_tlb_page(va);
        }

        let alias_changed = transition_pte_wx_locked(
            pml4_table,
            va,
            WxTransition {
                old_phys: phys,
                old_writable: was_writable,
                old_exec: was_exec,
                new_phys: phys,
                new_writable: will_be_writable,
                new_exec: will_be_exec,
            },
        )
        .inspect_err(|()| {
            core::ptr::write_volatile(pt_table.add(pt_idx), old_pte);
            flush_tlb_page(va);
        })?;

        let new_pte = if prot == PROT_NONE {
            phys | preserved | PTE_PROT_NONE | PTE_NX
        } else {
            phys | preserved | prot_to_pte_flags(prot)
        };

        core::ptr::write_volatile(pt_table.add(pt_idx), new_pte);
        flush_tlb_page(va);
        let downgraded = (was_present && prot == PROT_NONE)
            || (was_writable && !will_be_writable)
            || (was_exec && !will_be_exec)
            || alias_changed;
        Ok(downgraded)
    }
}

/// Applies strict `W^X` POSIX `PROT_*` page permissions across `[vaddr, vaddr + len)`,
/// rejecting `vaddr < 0x1000`, `PROT_WRITE | PROT_EXEC`, stack guard pages (`PTE_SW_GUARD`),
/// unmapped non-`PTE_PROT_NONE` pages, and cross-PML4 physical-alias violations.
///
/// # Safety
/// `pml4` must be `0` (active `CR3`) or point to a valid 4 KiB root page table.
#[no_mangle]
pub unsafe extern "C" fn hr_protect_pages(pml4: i64, vaddr: u64, len: usize, prot: i32) -> i32 {
    if let Err(_bad_prot) = validate_wx_prot(prot) {
        return -1;
    }
    if vaddr < PAGE_SIZE as u64 || (vaddr & 0xFFF) != 0 || !is_canonical_range(vaddr, vaddr) {
        return -1;
    }
    if len == 0 {
        return 0;
    }
    let Some(aligned_len) = len.checked_add(PAGE_SIZE - 1).map(|v| v & !(PAGE_SIZE - 1)) else {
        return -1;
    };
    let Some(end_va) = vaddr.checked_add(aligned_len as u64) else {
        return -1;
    };
    if !is_canonical_range(vaddr, end_va) {
        return -1;
    }
    if crate::cpu_local::is_ring3_depth_active() && !is_ring3_user_va_range(vaddr, end_va) {
        return -1;
    }
    let Some(pml4_table) = resolve_pml4_ptr(pml4) else {
        return -1;
    };

    let lock_flags = pt_spin_lock();
    let mut need_shootdown = false;
    let mut va = vaddr;
    while va < end_va {
        match protect_one_page_locked(pml4_table, va, prot) {
            Ok(downgraded) => need_shootdown |= downgraded,
            Err(()) => {
                #[cfg(target_arch = "aarch64")]
                flush_tlb_range_pages(vaddr, ((va - vaddr) / PAGE_SIZE as u64) as usize);
                bump_vma_mutation_epoch();
                #[cfg(target_arch = "x86_64")]
                if vaddr < LOW_4G_LIMIT {
                    super::kpti::bump_kpti_sync_epoch();
                }
                pt_spin_unlock(lock_flags);
                if need_shootdown && count_online_cpus() > 1 {
                    hr_ap_ipi_shootdown(vaddr);
                }
                return -1;
            }
        }
        va += PAGE_SIZE as u64;
    }
    #[cfg(target_arch = "aarch64")]
    flush_tlb_range_pages(vaddr, ((end_va - vaddr) / PAGE_SIZE as u64) as usize);
    bump_vma_mutation_epoch();
    #[cfg(target_arch = "x86_64")]
    if vaddr < LOW_4G_LIMIT {
        super::kpti::bump_kpti_sync_epoch();
    }
    pt_spin_unlock(lock_flags);
    if need_shootdown && count_online_cpus() > 1 {
        hr_ap_ipi_shootdown(vaddr);
    }
    0
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn ensure_next_table_locked(
    parent: *mut u64,
    idx: usize,
    user_bit: u64,
) -> Option<NextTableOutcome> {
    let entry = core::ptr::read_volatile(parent.add(idx));
    if (entry & PTE_PRESENT) != 0 {
        if (entry & PTE_HUGE) != 0 {
            return None;
        }
        let mut newly_linked = false;
        if user_bit != 0 && (entry & PTE_USER) == 0 {
            core::ptr::write_volatile(parent.add(idx), entry | PTE_USER);
            newly_linked = true;
        }
        return Some(NextTableOutcome {
            table: (entry & PHYS_ADDR_MASK) as *mut u64,
            newly_linked,
        });
    }
    let frame = hr_buddy_alloc(0, 0) as u64;
    if frame == 0 {
        return None;
    }
    core::sync::atomic::fence(Ordering::Release);
    let new_entry = (frame & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | user_bit;
    core::ptr::write_volatile(parent.add(idx), new_entry);
    Some(NextTableOutcome {
        table: frame as *mut u64,
        newly_linked: true,
    })
}

#[derive(Clone, Copy)]
struct PendingFreeFrame {
    va: u64,
    phys: u64,
    was_w: bool,
    was_x: bool,
    free_to_buddy: bool,
}

const EMPTY_PENDING: PendingFreeFrame = PendingFreeFrame {
    va: 0,
    phys: 0,
    was_w: false,
    was_x: false,
    free_to_buddy: false,
};

unsafe fn flush_decommit_batch(
    pml4_table: *mut u64,
    shootdown_va: u64,
    unmapped_present: &mut bool,
    batch: &mut [PendingFreeFrame; DECOMMIT_FREE_BATCH],
    batch_len: &mut usize,
) {
    // SEC-B7: Execute remote SMP TLB shootdown + wait for AP ack BEFORE restoring direct-map RW
    // or returning any physical frame to `hr_buddy_free`!
    if *unmapped_present && count_online_cpus() > 1 {
        hr_ap_ipi_shootdown(shootdown_va);
    }
    *unmapped_present = false;
    if *batch_len == 0 {
        return;
    }
    let flags = pt_spin_lock();
    for item in batch.iter().take(*batch_len) {
        let _wx_released =
            release_unmapped_pte_wx_locked(pml4_table, item.va, item.phys, item.was_w, item.was_x);
        if item.free_to_buddy {
            let _alias_restored = restore_buddy_alias_writable_or_count(pml4_table, item.phys);
        }
    }
    pt_spin_unlock(flags);
    for item in batch.iter().take(*batch_len) {
        if item.free_to_buddy && is_buddy_managed_addr(item.phys) {
            hr_buddy_free(0, item.phys as i64, 0);
        }
    }
    *batch_len = 0;
}

/// Decommits `[start_va, end_va)` enforcing strict `unmap -> invlpg -> IPI + AP ack -> buddy_free`.
pub(super) unsafe fn vma_decommit_range_safe(pml4_table: *mut u64, start_va: u64, end_va: u64) {
    #[cfg(target_arch = "aarch64")]
    {
        let mut batch = [EMPTY_PENDING; DECOMMIT_FREE_BATCH];
        let mut batch_len = 0usize;
        let mut unmapped_present = false;
        let mut lock_flags = pt_spin_lock();
        let mut va = start_va;

        while va < end_va {
            let l1_idx = ((va >> 30) & 0x1FF) as usize;
            let l1e = core::ptr::read_volatile(pml4_table.add(l1_idx));
            if (l1e & AA64_DESC_VALID) == 0 || (l1e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
                va = (va & !(PDPT_SPAN - 1))
                    .saturating_add(PDPT_SPAN)
                    .min(end_va);
                continue;
            }
            let l2_table = (l1e & AA64_PHYS_MASK) as *mut u64;
            let l2_idx = ((va >> 21) & 0x1FF) as usize;
            let l2e = core::ptr::read_volatile(l2_table.add(l2_idx));
            if (l2e & AA64_DESC_VALID) == 0 || (l2e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
                va = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
                continue;
            }
            let l3_table = (l2e & AA64_PHYS_MASK) as *mut u64;
            let l2_limit = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
            while va < l2_limit {
                let l3_idx = ((va >> 12) & 0x1FF) as usize;
                let l3e = core::ptr::read_volatile(l3_table.add(l3_idx));
                let is_present = (l3e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
                let is_tracked = is_present || (l3e & (AA64_SW_COMMITTED | AA64_SW_PROT_NONE)) != 0;
                if is_tracked && (l3e & AA64_SW_GUARD) == 0 {
                    let phys = l3e & AA64_PHYS_MASK;
                    let was_w = is_present && (l3e & AA64_AP_RO_BIT) == 0;
                    let was_x = is_present && ((l3e & AA64_UXN) == 0 || (l3e & AA64_PXN) == 0);
                    core::ptr::write_volatile(l3_table.add(l3_idx), 0);
                    if is_present {
                        flush_tlb_page(va);
                        unmapped_present = true;
                    }
                    let free_to_buddy = !super::mmio_dma::is_frame_dma_pinned_locked(phys)
                        && is_buddy_managed_addr(phys)
                        && release_frame_ref_should_free(phys);
                    batch[batch_len] = PendingFreeFrame {
                        va,
                        phys,
                        was_w,
                        was_x,
                        free_to_buddy,
                    };
                    batch_len += 1;
                    if batch_len == DECOMMIT_FREE_BATCH {
                        bump_vma_mutation_epoch();
                        pt_spin_unlock(lock_flags);
                        flush_decommit_batch(
                            pml4_table,
                            start_va,
                            &mut unmapped_present,
                            &mut batch,
                            &mut batch_len,
                        );
                        lock_flags = pt_spin_lock();
                    }
                }
                va += PAGE_SIZE as u64;
            }
        }
        bump_vma_mutation_epoch();
        pt_spin_unlock(lock_flags);
        flush_decommit_batch(
            pml4_table,
            start_va,
            &mut unmapped_present,
            &mut batch,
            &mut batch_len,
        );
        return;
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut batch = [EMPTY_PENDING; DECOMMIT_FREE_BATCH];
        let mut batch_len = 0usize;
        let mut unmapped_present = false;
        let mut lock_flags = pt_spin_lock();
        let mut va = start_va;

        while va < end_va {
            let pml4_idx = ((va >> 39) & 0x1FF) as usize;
            let pml4_entry = core::ptr::read_volatile(pml4_table.add(pml4_idx));
            if (pml4_entry & PTE_PRESENT) == 0 {
                va = (va & !(PML4_SPAN - 1))
                    .saturating_add(PML4_SPAN)
                    .min(end_va);
                continue;
            }
            let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *mut u64;
            let pdp_entry = core::ptr::read_volatile(pdp_table.add(((va >> 30) & 0x1FF) as usize));
            if (pdp_entry & PTE_PRESENT) == 0 || (pdp_entry & PTE_HUGE) != 0 {
                va = (va & !(PDPT_SPAN - 1))
                    .saturating_add(PDPT_SPAN)
                    .min(end_va);
                continue;
            }
            let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *mut u64;
            let pd_entry = core::ptr::read_volatile(pd_table.add(((va >> 21) & 0x1FF) as usize));
            if (pd_entry & PTE_PRESENT) == 0 || (pd_entry & PTE_HUGE) != 0 {
                va = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
                continue;
            }
            let pt_table = (pd_entry & PHYS_ADDR_MASK) as *mut u64;
            let pd_limit = ((va & !(PD_SPAN - 1)) + PD_SPAN).min(end_va);
            while va < pd_limit {
                let pt_idx = ((va >> 12) & 0x1FF) as usize;
                let pte = core::ptr::read_volatile(pt_table.add(pt_idx));
                if pte != 0 {
                    core::ptr::write_volatile(pt_table.add(pt_idx), 0);
                    flush_tlb_page(va);
                    let was_p = (pte & PTE_PRESENT) != 0;
                    let was_w = was_p && (pte & PTE_WRITABLE) != 0;
                    let was_x = was_p && (pte & PTE_NX) == 0;
                    unmapped_present |= was_p;
                    if (pte & (PTE_PRESENT | PTE_SW_COMMITTED | PTE_PROT_NONE)) != 0 {
                        let phys = pte & PHYS_ADDR_MASK;
                        let tracked = is_buddy_managed_addr(phys) || is_low4g_buddy_phys(phys);
                        let should_free = tracked && release_frame_ref_should_free(phys);
                        if should_free || was_w || was_x {
                            batch[batch_len] = PendingFreeFrame {
                                va,
                                phys,
                                was_w,
                                was_x,
                                free_to_buddy: should_free,
                            };
                            batch_len += 1;
                        }
                    }
                }
                va += PAGE_SIZE as u64;
                if batch_len == DECOMMIT_FREE_BATCH {
                    bump_vma_mutation_epoch();
                    #[cfg(target_arch = "x86_64")]
                    if start_va < LOW_4G_LIMIT {
                        super::kpti::bump_kpti_sync_epoch();
                    }
                    pt_spin_unlock(lock_flags);
                    flush_decommit_batch(
                        pml4_table,
                        start_va,
                        &mut unmapped_present,
                        &mut batch,
                        &mut batch_len,
                    );
                    lock_flags = pt_spin_lock();
                }
            }
        }
        bump_vma_mutation_epoch();
        #[cfg(target_arch = "x86_64")]
        if start_va < LOW_4G_LIMIT {
            super::kpti::bump_kpti_sync_epoch();
        }
        pt_spin_unlock(lock_flags);
        flush_decommit_batch(
            pml4_table,
            start_va,
            &mut unmapped_present,
            &mut batch,
            &mut batch_len,
        );
    }
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn vma_rollback_new_frames_locked(pml4_table: *mut u64, start_va: u64, end_va: u64) {
    let mut va = start_va;
    while va < end_va {
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pml4_entry = core::ptr::read_volatile(pml4_table.add(pml4_idx));
        if (pml4_entry & PTE_PRESENT) == 0 {
            va = (va & !(PML4_SPAN - 1))
                .saturating_add(PML4_SPAN)
                .min(end_va);
            continue;
        }
        let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *mut u64;
        let pdp_entry = core::ptr::read_volatile(pdp_table.add(((va >> 30) & 0x1FF) as usize));
        if (pdp_entry & PTE_PRESENT) == 0 || (pdp_entry & PTE_HUGE) != 0 {
            va = (va & !(PDPT_SPAN - 1))
                .saturating_add(PDPT_SPAN)
                .min(end_va);
            continue;
        }
        let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *mut u64;
        let pd_entry = core::ptr::read_volatile(pd_table.add(((va >> 21) & 0x1FF) as usize));
        if (pd_entry & PTE_PRESENT) == 0 || (pd_entry & PTE_HUGE) != 0 {
            va = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
            continue;
        }
        let pt_table = (pd_entry & PHYS_ADDR_MASK) as *mut u64;
        let pd_limit = ((va & !(PD_SPAN - 1)) + PD_SPAN).min(end_va);
        while va < pd_limit {
            let pt_idx = ((va >> 12) & 0x1FF) as usize;
            let pte = core::ptr::read_volatile(pt_table.add(pt_idx));
            if (pte & PTE_SW_NEW_ALLOC) != 0 {
                let phys = pte & PHYS_ADDR_MASK;
                core::ptr::write_volatile(pt_table.add(pt_idx), 0);
                flush_tlb_page(va);
                if is_buddy_managed_addr(phys) {
                    hr_buddy_free(0, phys as i64, 0);
                }
            }
            va += PAGE_SIZE as u64;
        }
    }
}

#[cfg(not(target_arch = "aarch64"))]
struct VmaStageFailure {
    failed_va: u64,
    kpti_resync_needed: bool,
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn vma_stage_range_frames_locked(
    pml4_table: *mut u64,
    start_va: u64,
    end_va: u64,
    user_bit: u64,
    prot: i32,
    zero_existing: bool,
) -> Result<bool, VmaStageFailure> {
    let mut kpti_resync_needed = {
        #[cfg(target_arch = "x86_64")]
        {
            start_va < LOW_4G_LIMIT
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    };
    let mut va = start_va;
    while va < end_va {
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdp_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;

        let Some(pdp_res) = ensure_next_table_locked(pml4_table, pml4_idx, user_bit) else {
            return Err(VmaStageFailure {
                failed_va: va,
                kpti_resync_needed,
            });
        };
        if pml4_idx < 256 && pdp_res.newly_linked {
            kpti_resync_needed = true;
        }
        let pdp_table = pdp_res.table;

        let Some(pd_res) = ensure_next_table_locked(pdp_table, pdp_idx, user_bit) else {
            return Err(VmaStageFailure {
                failed_va: va,
                kpti_resync_needed,
            });
        };
        if pml4_idx == 0 && pdp_idx >= 4 && pd_res.newly_linked {
            kpti_resync_needed = true;
        }
        let pd_table = pd_res.table;

        let pd_entry = core::ptr::read_volatile(pd_table.add(pd_idx));
        let pt_table = if (pd_entry & PTE_PRESENT) != 0 && (pd_entry & PTE_HUGE) != 0 {
            let pt = match split_huge_pde_locked(pd_table, pd_idx, va & !(PD_SPAN - 1)) {
                Ok(pt) => pt,
                Err(_status) => {
                    return Err(VmaStageFailure {
                        failed_va: va,
                        kpti_resync_needed,
                    });
                }
            };
            if user_bit != 0 {
                let cur_pde = core::ptr::read_volatile(pd_table.add(pd_idx));
                core::ptr::write_volatile(pd_table.add(pd_idx), cur_pde | PTE_USER);
            }
            pt
        } else {
            match ensure_next_table_locked(pd_table, pd_idx, user_bit) {
                Some(pt_res) => pt_res.table,
                None => {
                    return Err(VmaStageFailure {
                        failed_va: va,
                        kpti_resync_needed,
                    });
                }
            }
        };

        let pd_limit = ((va & !(PD_SPAN - 1)) + PD_SPAN).min(end_va);
        while va < pd_limit {
            let pt_idx = ((va >> 12) & 0x1FF) as usize;
            let old_pte = core::ptr::read_volatile(pt_table.add(pt_idx));
            if (old_pte & PTE_SW_GUARD) != 0 {
                return Err(VmaStageFailure {
                    failed_va: va,
                    kpti_resync_needed,
                });
            }
            let is_backed = (old_pte & (PTE_PRESENT | PTE_SW_COMMITTED | PTE_PROT_NONE)) != 0;
            if is_backed {
                let existing_phys = old_pte & PHYS_ADDR_MASK;
                let existing_exec = (old_pte & PTE_PRESENT) != 0 && (old_pte & PTE_NX) == 0;
                if (is_frame_shared(existing_phys)
                    && ((prot & PROT_WRITE) != 0
                        || zero_existing
                        || (existing_exec && (prot & PROT_EXEC) == 0)))
                    || ((prot & PROT_EXEC) != 0
                        && super::mmio_dma::is_frame_dma_pinned_locked(existing_phys))
                {
                    return Err(VmaStageFailure {
                        failed_va: va,
                        kpti_resync_needed,
                    });
                }
            } else {
                let fresh = hr_buddy_alloc(0, 0) as u64;
                if fresh == 0 {
                    return Err(VmaStageFailure {
                        failed_va: va,
                        kpti_resync_needed,
                    });
                }
                core::ptr::write_volatile(
                    pt_table.add(pt_idx),
                    (fresh & PHYS_ADDR_MASK) | PTE_SW_NEW_ALLOC,
                );
            }
            va += PAGE_SIZE as u64;
        }
    }
    Ok(kpti_resync_needed)
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn vma_commit_range_locked(
    pml4_table: *mut u64,
    start_va: u64,
    end_va: u64,
    prot: i32,
    zero_existing: bool,
    user_accessible: bool,
) -> Result<VmaCommitOutcome, bool> {
    let user_bit = if user_accessible { PTE_USER } else { 0 };
    let kpti_resync_needed = match vma_stage_range_frames_locked(
        pml4_table,
        start_va,
        end_va,
        user_bit,
        prot,
        zero_existing,
    ) {
        Ok(needed) => needed,
        Err(fail) => {
            vma_rollback_new_frames_locked(pml4_table, start_va, fail.failed_va);
            return Err(fail.kpti_resync_needed);
        }
    };

    let will_be_exec = (prot & PROT_EXEC) != 0;
    let will_be_writable = (prot & PROT_WRITE) != 0;
    let target_flags = prot_to_pte_flags(prot) | PTE_SW_COMMITTED | user_bit;
    let mut need_shootdown = false;
    let mut va = start_va;
    while va < end_va {
        let pml4_idx = ((va >> 39) & 0x1FF) as usize;
        let pdp_idx = ((va >> 30) & 0x1FF) as usize;
        let pd_idx = ((va >> 21) & 0x1FF) as usize;

        let pdp_table =
            (core::ptr::read_volatile(pml4_table.add(pml4_idx)) & PHYS_ADDR_MASK) as *mut u64;
        let pd_table =
            (core::ptr::read_volatile(pdp_table.add(pdp_idx)) & PHYS_ADDR_MASK) as *mut u64;
        let pt_table =
            (core::ptr::read_volatile(pd_table.add(pd_idx)) & PHYS_ADDR_MASK) as *mut u64;

        let pd_limit = ((va & !(PD_SPAN - 1)) + PD_SPAN).min(end_va);
        while va < pd_limit {
            let pt_idx = ((va >> 12) & 0x1FF) as usize;
            let pte = core::ptr::read_volatile(pt_table.add(pt_idx));
            let phys = pte & PHYS_ADDR_MASK;
            let was_present = (pte & PTE_PRESENT) != 0;
            let was_exec = was_present && (pte & PTE_NX) == 0;
            let was_writable = was_present && (pte & PTE_WRITABLE) != 0;
            let need_zero = (pte & PTE_SW_NEW_ALLOC) == 0 && zero_existing;
            let frame_shared = is_frame_shared(phys);

            if frame_shared && (will_be_writable || need_zero) {
                vma_rollback_new_frames_locked(pml4_table, va, end_va);
                return Err(kpti_resync_needed);
            }

            let mut cur_w = was_writable;
            let mut cur_x = was_exec;

            if need_zero {
                if was_exec {
                    core::ptr::write_volatile(
                        pt_table.add(pt_idx),
                        phys | PTE_SW_COMMITTED | PTE_NX,
                    );
                    flush_tlb_page(va);
                    if let Err(()) = transition_pte_wx_locked(
                        pml4_table,
                        va,
                        WxTransition {
                            old_phys: phys,
                            old_writable: was_writable,
                            old_exec: true,
                            new_phys: phys,
                            new_writable: false,
                            new_exec: false,
                        },
                    ) {
                        core::ptr::write_volatile(pt_table.add(pt_idx), pte);
                        vma_rollback_new_frames_locked(pml4_table, va, end_va);
                        return Err(kpti_resync_needed);
                    }
                    cur_w = false;
                    cur_x = false;
                    need_shootdown = true;
                }
                // Only zero via identity alias when no other executable alias remains!
                if get_frame_wx_counts(phys).1 != 0 {
                    vma_rollback_new_frames_locked(pml4_table, va, end_va);
                    return Err(kpti_resync_needed);
                }
                core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE);
            } else if was_present && ((cur_x && !will_be_exec) || (cur_w && will_be_exec)) {
                core::ptr::write_volatile(pt_table.add(pt_idx), phys | PTE_SW_COMMITTED | PTE_NX);
                flush_tlb_page(va);
                need_shootdown = true;
            }

            match transition_pte_wx_locked(
                pml4_table,
                va,
                WxTransition {
                    old_phys: phys,
                    old_writable: cur_w,
                    old_exec: cur_x,
                    new_phys: phys,
                    new_writable: will_be_writable,
                    new_exec: will_be_exec,
                },
            ) {
                Ok(changed) => need_shootdown |= changed,
                Err(()) => {
                    if was_present {
                        core::ptr::write_volatile(pt_table.add(pt_idx), pte);
                    }
                    vma_rollback_new_frames_locked(pml4_table, va, end_va);
                    return Err(kpti_resync_needed);
                }
            }
            if was_writable && !will_be_writable {
                need_shootdown = true;
            }
            let preserved_user = pte & PTE_USER;
            core::sync::atomic::fence(Ordering::Release);
            core::ptr::write_volatile(pt_table.add(pt_idx), phys | preserved_user | target_flags);
            flush_tlb_page(va);
            va += PAGE_SIZE as u64;
        }
    }
    Ok(VmaCommitOutcome {
        need_shootdown,
        kpti_resync_needed,
    })
}

/// Commits, reprotects, or decommits (`prot == PROT_NONE`) demand-backed 4 KiB frames in `PML4[1]`.
///
/// # Safety
/// `pml4` must be `0` (active `CR3`) or point to a valid 4 KiB PML4 table.
#[no_mangle]
pub unsafe extern "C" fn hr_vma_commit_pages_ext(
    pml4: i64,
    vaddr: u64,
    len: usize,
    prot: i32,
    zero_existing: bool,
    user_accessible: bool,
) -> i32 {
    if let Err(_bad_prot) = validate_wx_prot(prot) {
        return -1;
    }
    if (vaddr & 0xFFF) != 0 {
        return -1;
    }
    if len == 0 {
        return 0;
    }
    let Some(aligned_len) = len.checked_add(PAGE_SIZE - 1).map(|v| v & !(PAGE_SIZE - 1)) else {
        return -1;
    };
    let Some(end_va) = vaddr.checked_add(aligned_len as u64) else {
        return -1;
    };
    if vaddr < VMA_PML4_BASE || end_va > VMA_PML4_END {
        return -1;
    }
    let Some(pml4_table) = resolve_pml4_ptr(pml4) else {
        return -1;
    };

    if prot == PROT_NONE {
        vma_decommit_range_safe(pml4_table, vaddr, end_va);
        return 0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let lock_flags = pt_spin_lock();
        let res = vma_commit_range_aa64_locked(
            pml4_table,
            vaddr,
            end_va,
            prot,
            zero_existing,
            user_accessible,
        );
        flush_tlb_range_pages(vaddr, ((end_va - vaddr) / PAGE_SIZE as u64) as usize);
        bump_vma_mutation_epoch();
        pt_spin_unlock(lock_flags);
        if res == Ok(true) && count_online_cpus() > 1 {
            hr_ap_ipi_shootdown(vaddr);
        }
        if res == Err(()) {
            -1
        } else {
            0
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let lock_flags = pt_spin_lock();
        let (res, need_shootdown, kpti_resync_needed) = match vma_commit_range_locked(
            pml4_table,
            vaddr,
            end_va,
            prot,
            zero_existing,
            user_accessible,
        ) {
            Ok(outcome) => (0, outcome.need_shootdown, outcome.kpti_resync_needed),
            Err(resync) => (-1, false, resync),
        };
        bump_vma_mutation_epoch();
        #[cfg(target_arch = "x86_64")]
        if kpti_resync_needed {
            super::kpti::bump_kpti_sync_epoch();
        }
        #[cfg(not(target_arch = "x86_64"))]
        core::hint::black_box(kpti_resync_needed);
        pt_spin_unlock(lock_flags);
        if need_shootdown && count_online_cpus() > 1 {
            hr_ap_ipi_shootdown(vaddr);
        }
        res
    }
}

/// Commits, reprotects, or decommits demand-backed supervisor 4 KiB frames in `PML4[1]`.
///
/// # Safety
/// `pml4` must be `0` (active `CR3`) or point to a valid 4 KiB PML4 table.
#[no_mangle]
pub unsafe extern "C" fn hr_vma_commit_pages(
    pml4: i64,
    vaddr: u64,
    len: usize,
    prot: i32,
    zero_existing: bool,
) -> i32 {
    hr_vma_commit_pages_ext(pml4, vaddr, len, prot, zero_existing, false)
}

/// Unmaps and recycles all committed physical 4 KiB frames in `[vaddr, vaddr + len)` within
/// `PML4[1]`, shooting down remote SMP TLBs and waiting for AP ack BEFORE freeing any frame.
///
/// # Safety
/// `pml4` must be `0` (active `CR3`) or point to a valid 4 KiB PML4 table.
#[no_mangle]
pub unsafe extern "C" fn hr_vma_unmap_pages(pml4: i64, vaddr: u64, len: usize) -> i32 {
    if (vaddr & 0xFFF) != 0 {
        return -1;
    }
    if len == 0 {
        return 0;
    }
    let Some(aligned_len) = len.checked_add(PAGE_SIZE - 1).map(|v| v & !(PAGE_SIZE - 1)) else {
        return -1;
    };
    let Some(end_va) = vaddr.checked_add(aligned_len as u64) else {
        return -1;
    };
    if vaddr < VMA_PML4_BASE || end_va > VMA_PML4_END {
        return -1;
    }
    let Some(pml4_table) = resolve_pml4_ptr(pml4) else {
        return -1;
    };

    vma_decommit_range_safe(pml4_table, vaddr, end_va);
    0
}

/// Transitions `[vaddr, vaddr + len)` between `PROT_READ | PROT_WRITE` and `PROT_READ | PROT_EXEC`.
///
/// # Safety
/// `pml4` must be `0` or point to a valid 4 KiB root table.
#[no_mangle]
pub unsafe extern "C" fn hr_set_page_wx(
    pml4: i64,
    vaddr: u64,
    len: usize,
    executable: bool,
) -> i32 {
    let prot = if executable {
        PROT_READ | PROT_EXEC
    } else {
        PROT_READ | PROT_WRITE
    };
    let resolved = if pml4 != 0 {
        pml4
    } else {
        hr_get_active_pml4()
    };
    if resolved == 0 {
        #[cfg(not(test))]
        for &b in b"[PAGING] hr_set_page_wx: no active PML4\r\n" {
            crate::hw_io::serial_putchar(b);
        }
        return -1;
    }
    let rc = hr_protect_pages(resolved, vaddr, len, prot);
    if rc != 0 {
        #[cfg(not(test))]
        for &b in b"[PAGING] hr_set_page_wx: hr_protect_pages failed\r\n" {
            crate::hw_io::serial_putchar(b);
        }
    }
    rc
}
