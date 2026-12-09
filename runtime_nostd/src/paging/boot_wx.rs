//! Boot `W^X` section lockdown (`hr_enforce_boot_wx`), global `W^X` + physical-alias auditor
//! (`hr_count_rwx_pages`), and multi-level `hr_check_user_range` verification.

#[cfg(target_arch = "aarch64")]
use super::alias_wx::{
    is_aarch64_desc_rwx, is_aarch64_l3_user_accessible, AA64_AF, AA64_AP_EL0_BIT, AA64_AP_RO_BIT,
    AA64_DESC_BLOCK, AA64_DESC_PAGE, AA64_DESC_TYPE_MASK, AA64_DESC_VALID, AA64_PHYS_MASK,
    AA64_PXN, AA64_UXN,
};
#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
use super::{
    alias_wx::{bump_vma_mutation_epoch, record_boot_wx_data_start},
    flush_tlb_page, split_huge_pde_locked,
    vma::{is_static_kernel_guard_va, protect_one_page_locked, validate_wx_prot},
    PDE_HUGE_PHYS_MASK, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE, PTE_PCD, PTE_PWT,
};
use super::{
    alias_wx::{
        get_frame_wx_counts, is_direct_identity_slot, is_low4g_buddy_alias_writable_locked,
    },
    pt_spin_lock, pt_spin_unlock,
    vma::{is_canonical_lower_range, resolve_pml4_ptr},
};
#[cfg(not(target_arch = "aarch64"))]
use super::{
    vma::{PDPT_SPAN, PD_SPAN},
    PHYS_ADDR_MASK, PTE_HUGE, PTE_NX, PTE_PRESENT, PTE_PROT_NONE, PTE_SW_GUARD, PTE_USER,
    PTE_WRITABLE,
};

const PAGE_SIZE: usize = 4096;
#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
const LOW_1GIB_LIMIT: u64 = 0x4000_0000;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".weak __boot_text_start",
    ".weak __boot_text_end",
    ".weak __boot_data_start",
    ".weak __boot_data_end",
    ".weak __text_start",
    ".weak __text_end",
    ".weak __rodata_start",
    ".weak __rodata_end",
    ".weak __data_start",
);

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
extern "C" {
    #[linkage = "weak"]
    static __boot_text_start: *const u8;
    #[linkage = "weak"]
    static __boot_text_end: *const u8;
    #[linkage = "weak"]
    static __boot_data_start: *const u8;
    #[linkage = "weak"]
    static __boot_data_end: *const u8;
    #[linkage = "weak"]
    static __text_start: *const u8;
    #[linkage = "weak"]
    static __text_end: *const u8;
    #[linkage = "weak"]
    static __rodata_start: *const u8;
    #[linkage = "weak"]
    static __rodata_end: *const u8;
    #[linkage = "weak"]
    static __data_start: *const u8;
}

/// 4 KiB-aligned kernel section boundaries exported by `boot/linker.ld` and `boot/linker_servo.ld`.
#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
#[derive(Debug, Clone, Copy)]
pub(crate) struct BootSectionLayout {
    pub boot_text_start: u64,
    pub boot_text_end: u64,
    pub boot_data_start: u64,
    pub boot_data_end: u64,
    pub text_start: u64,
    pub text_end: u64,
    pub rodata_start: u64,
    pub rodata_end: u64,
    pub data_start: u64,
}

#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
impl BootSectionLayout {
    fn is_valid(&self) -> bool {
        let aligned = (self.boot_text_start
            | self.boot_text_end
            | self.boot_data_start
            | self.boot_data_end
            | self.text_start
            | self.text_end
            | self.rodata_start
            | self.rodata_end
            | self.data_start)
            & 0xFFF
            == 0;
        aligned
            && self.boot_text_start >= 0x1000
            && self.boot_text_start < self.boot_text_end
            && self.boot_text_end <= self.boot_data_start
            && self.boot_data_start <= self.boot_data_end
            && self.boot_data_end <= self.text_start
            && self.text_start < self.text_end
            && self.text_end <= self.rodata_start
            && self.rodata_start < self.rodata_end
            && self.rodata_end <= self.data_start
            && self.data_start <= LOW_1GIB_LIMIT
    }
}

#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
unsafe fn unmap_null_page_locked(pml4_table: *mut u64) -> Result<(), ()> {
    let pml4_entry = core::ptr::read_volatile(pml4_table);
    if (pml4_entry & PTE_PRESENT) == 0 {
        return Ok(());
    }
    let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *mut u64;
    let pdp_entry = core::ptr::read_volatile(pdp_table);
    if (pdp_entry & PTE_PRESENT) == 0 {
        return Ok(());
    }
    if (pdp_entry & PTE_HUGE) != 0 {
        return Err(());
    }
    let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *mut u64;
    let pd_entry = core::ptr::read_volatile(pd_table);
    if (pd_entry & PTE_PRESENT) == 0 {
        return Ok(());
    }
    let pt_table = if (pd_entry & PTE_HUGE) != 0 {
        match split_huge_pde_locked(pd_table, 0, 0) {
            Ok(pt) => pt,
            Err(_status) => return Err(()),
        }
    } else {
        (pd_entry & PHYS_ADDR_MASK) as *mut u64
    };
    core::ptr::write_volatile(pt_table, 0);
    flush_tlb_page(0);
    Ok(())
}

#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
unsafe fn mark_boot_guard_page_locked(pml4_table: *mut u64, guard_va: u64) -> Result<(), ()> {
    if guard_va < PAGE_SIZE as u64 || (guard_va & 0xFFF) != 0 {
        return Err(());
    }
    let pml4e = core::ptr::read_volatile(pml4_table.add(((guard_va >> 39) & 0x1FF) as usize));
    if (pml4e & PTE_PRESENT) == 0 {
        return Err(());
    }
    let pdp = (pml4e & PHYS_ADDR_MASK) as *const u64;
    let pdpte = core::ptr::read_volatile(pdp.add(((guard_va >> 30) & 0x1FF) as usize));
    if (pdpte & PTE_PRESENT) == 0 || (pdpte & PTE_HUGE) != 0 {
        return Err(());
    }
    let pd = (pdpte & PHYS_ADDR_MASK) as *mut u64;
    let pd_idx = ((guard_va >> 21) & 0x1FF) as usize;
    let pde = core::ptr::read_volatile(pd.add(pd_idx));
    if (pde & PTE_PRESENT) == 0 {
        return Err(());
    }
    let pt = if (pde & PTE_HUGE) != 0 {
        match split_huge_pde_locked(pd, pd_idx, guard_va & !(PD_SPAN - 1)) {
            Ok(pt) => pt,
            Err(_status) => return Err(()),
        }
    } else {
        (pde & PHYS_ADDR_MASK) as *mut u64
    };
    let slot = pt.add(((guard_va >> 12) & 0x1FF) as usize);
    let old = core::ptr::read_volatile(slot);
    let preserved = old & (PHYS_ADDR_MASK | PTE_PWT | PTE_PCD);
    core::ptr::write_volatile(slot, preserved | PTE_SW_GUARD | PTE_NX);
    flush_tlb_page(guard_va);
    Ok(())
}

#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
unsafe fn protect_boot_span_locked(
    pml4_table: *mut u64,
    start_va: u64,
    end_va: u64,
    prot: i32,
) -> Result<(), ()> {
    let pte_flags = match validate_wx_prot(prot) {
        Ok(flags) => flags,
        Err(_bad_prot) => return Err(()),
    };
    let mut va = start_va;
    while va < end_va {
        if prot != PROT_NONE && (va & (PD_SPAN - 1)) == 0 && va + PD_SPAN <= end_va {
            let pml4_idx = ((va >> 39) & 0x1FF) as usize;
            let pdp_idx = ((va >> 30) & 0x1FF) as usize;
            let pd_idx = ((va >> 21) & 0x1FF) as usize;
            let pml4_entry = core::ptr::read_volatile(pml4_table.add(pml4_idx));
            if (pml4_entry & PTE_PRESENT) == 0 {
                return Err(());
            }
            let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *const u64;
            let pdp_entry = core::ptr::read_volatile(pdp_table.add(pdp_idx));
            if (pdp_entry & PTE_PRESENT) == 0 || (pdp_entry & PTE_HUGE) != 0 {
                return Err(());
            }
            let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *mut u64;
            let pd_entry = core::ptr::read_volatile(pd_table.add(pd_idx));
            if (pd_entry & (PTE_PRESENT | PTE_HUGE)) == (PTE_PRESENT | PTE_HUGE) {
                let pde_phys = pd_entry & PDE_HUGE_PHYS_MASK;
                let preserved = pd_entry & (PTE_PWT | PTE_PCD);
                let new_pde = pde_phys | preserved | PTE_HUGE | pte_flags;
                core::ptr::write_volatile(pd_table.add(pd_idx), new_pde);
                flush_tlb_page(va);
                va += PD_SPAN;
                continue;
            }
        }
        // Static kernel guard pages inside `.data/.bss` are marked non-present immediately after.
        if !is_static_kernel_guard_va(va) {
            let _downgraded = protect_one_page_locked(pml4_table, va, prot)?;
        }
        va += PAGE_SIZE as u64;
    }
    Ok(())
}

#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
unsafe fn enforce_high_identity_nx_locked(pml4_table: *mut u64) {
    let pml4_entry = core::ptr::read_volatile(pml4_table);
    if (pml4_entry & PTE_PRESENT) == 0 {
        return;
    }
    // Strip any accidental PTE_USER on supervisor PML4[0].
    if (pml4_entry & PTE_USER) != 0 {
        core::ptr::write_volatile(pml4_table, pml4_entry & !PTE_USER);
    }
    let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *mut u64;
    for pdp_idx in 1..4usize {
        let pdp_entry = core::ptr::read_volatile(pdp_table.add(pdp_idx));
        if (pdp_entry & PTE_PRESENT) == 0 {
            continue;
        }
        if (pdp_entry & PTE_HUGE) != 0 {
            let clean = (pdp_entry & !PTE_USER)
                | if (pdp_entry & PTE_WRITABLE) != 0 {
                    PTE_NX
                } else {
                    0
                };
            if clean != pdp_entry {
                core::ptr::write_volatile(pdp_table.add(pdp_idx), clean);
            }
            continue;
        }
        let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *mut u64;
        for pd_idx in 0..512usize {
            let pde = core::ptr::read_volatile(pd_table.add(pd_idx));
            if (pde & PTE_PRESENT) == 0 {
                continue;
            }
            if (pde & PTE_HUGE) != 0 {
                let clean = (pde & !PTE_USER) | if (pde & PTE_WRITABLE) != 0 { PTE_NX } else { 0 };
                if clean != pde {
                    core::ptr::write_volatile(pd_table.add(pd_idx), clean);
                }
                continue;
            }
            let pt_table = (pde & PHYS_ADDR_MASK) as *mut u64;
            for pt_idx in 0..512usize {
                let pte = core::ptr::read_volatile(pt_table.add(pt_idx));
                if (pte & (PTE_PRESENT | PTE_WRITABLE)) == (PTE_PRESENT | PTE_WRITABLE)
                    && (pte & PTE_NX) == 0
                {
                    core::ptr::write_volatile(pt_table.add(pt_idx), pte | PTE_NX);
                }
            }
        }
    }
}

#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
pub(crate) unsafe fn enforce_boot_wx_with_layout(
    pml4: i64,
    layout: &BootSectionLayout,
    guard_pages: &[u64],
) -> i32 {
    if !layout.is_valid() {
        return -1;
    }
    let Some(pml4_table) = resolve_pml4_ptr(pml4) else {
        return -1;
    };

    let rw = PROT_READ | PROT_WRITE;
    let rx = PROT_READ | PROT_EXEC;
    let ro = PROT_READ;

    let lock_flags = pt_spin_lock();
    let result = unmap_null_page_locked(pml4_table)
        .and_then(|()| protect_boot_span_locked(pml4_table, 0x1000, layout.boot_text_start, rw))
        .and_then(|()| {
            protect_boot_span_locked(pml4_table, layout.boot_text_start, layout.boot_text_end, rx)
        })
        .and_then(|()| {
            protect_boot_span_locked(pml4_table, layout.boot_text_end, layout.text_start, rw)
        })
        .and_then(|()| protect_boot_span_locked(pml4_table, layout.text_start, layout.text_end, rx))
        .and_then(|()| protect_boot_span_locked(pml4_table, layout.text_end, layout.rodata_end, ro))
        .and_then(|()| protect_boot_span_locked(pml4_table, layout.rodata_end, LOW_1GIB_LIMIT, rw));

    if let Err(()) = result {
        pt_spin_unlock(lock_flags);
        return -1;
    }

    enforce_high_identity_nx_locked(pml4_table);

    for &guard_va in guard_pages {
        if guard_va >= 0x1000 && (guard_va & 0xFFF) == 0 {
            if let Err(()) = mark_boot_guard_page_locked(pml4_table, guard_va) {
                pt_spin_unlock(lock_flags);
                return -1;
            }
        }
    }

    record_boot_wx_data_start(pml4_table as u64, layout.data_start);
    bump_vma_mutation_epoch();
    pt_spin_unlock(lock_flags);
    super::hr_broadcast_tlb_flush();
    0
}

/// Enforces strict hardware `W^X` across `PD0..PD3` (`0..4 GiB`): `.boot_text`/`.text` `R-X`,
/// `.rodata` `R--`, `.data/.bss`/tables/MMIO `RW+NX`, page `0x0` unmapped, and all static
/// `GuardedStack` guard pages permanently marked `PTE_SW_GUARD` (`!PTE_PRESENT`).
///
/// # Safety
/// `pml4` must be `0` (active `CR3`) or point to a valid 4 KiB PML4 table.
#[no_mangle]
pub unsafe extern "C" fn hr_enforce_boot_wx(_pml4: i64) -> i32 {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        let text_start = core::ptr::read_volatile(&raw const __text_start) as usize as u64;
        if text_start == 0 {
            // Even on minimal linkers without section symbols, always unmap NULL page 0x0.
            let mut rc = 0;
            if let Some(pml4_table) = resolve_pml4_ptr(_pml4) {
                let flags = pt_spin_lock();
                if let Err(()) = unmap_null_page_locked(pml4_table) {
                    rc = -1;
                }
                enforce_high_identity_nx_locked(pml4_table);
                pt_spin_unlock(flags);
            }
            return rc;
        }
        let layout = BootSectionLayout {
            boot_text_start: core::ptr::read_volatile(&raw const __boot_text_start) as usize as u64,
            boot_text_end: core::ptr::read_volatile(&raw const __boot_text_end) as usize as u64,
            boot_data_start: core::ptr::read_volatile(&raw const __boot_data_start) as usize as u64,
            boot_data_end: core::ptr::read_volatile(&raw const __boot_data_end) as usize as u64,
            text_start,
            text_end: core::ptr::read_volatile(&raw const __text_end) as usize as u64,
            rodata_start: core::ptr::read_volatile(&raw const __rodata_start) as usize as u64,
            rodata_end: core::ptr::read_volatile(&raw const __rodata_end) as usize as u64,
            data_start: core::ptr::read_volatile(&raw const __data_start) as usize as u64,
        };
        let guards = crate::gdt::kernel_stack_guard_pages();
        enforce_boot_wx_with_layout(_pml4, &layout, &guards)
    }
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    {
        0
    }
}

/// Walks all present page-table entries across ALL root slots `0..512` (both `x86_64` 4-level
/// PML4 and `aarch64` 3-level Stage-1 tables) and returns the exact count of `W^X` violations,
/// including cross-PML4 physical-alias violations in ANY `PML4[0..512]` slot.
///
/// # Safety
/// `pml4` must be `0` (active `CR3`/`TTBR0_EL1`) or point to a valid 4 KiB root table.
#[no_mangle]
pub unsafe extern "C" fn hr_count_rwx_pages(pml4: i64) -> u64 {
    let Some(pml4_table) = resolve_pml4_ptr(pml4) else {
        return 0;
    };
    let lock_flags = pt_spin_lock();
    let mut rwx_count = 0u64;

    #[cfg(target_arch = "aarch64")]
    {
        for l1_idx in 0..512usize {
            let l1e = core::ptr::read_volatile(pml4_table.add(l1_idx));
            if (l1e & AA64_DESC_VALID) == 0 {
                continue;
            }
            if (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                if is_aarch64_desc_rwx(l1e) {
                    rwx_count += 1;
                }
                continue;
            }
            let l2_table = (l1e & AA64_PHYS_MASK) as *const u64;
            for l2_idx in 0..512usize {
                let l2e = core::ptr::read_volatile(l2_table.add(l2_idx));
                if (l2e & AA64_DESC_VALID) == 0 {
                    continue;
                }
                if (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                    if is_aarch64_desc_rwx(l2e) {
                        rwx_count += 1;
                    }
                    continue;
                }
                let l3_table = (l2e & AA64_PHYS_MASK) as *const u64;
                for l3_idx in 0..512usize {
                    let l3e = core::ptr::read_volatile(l3_table.add(l3_idx));
                    if (l3e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
                        continue;
                    }
                    let phys = l3e & AA64_PHYS_MASK;
                    let va =
                        ((l1_idx as u64) << 30) | ((l2_idx as u64) << 21) | ((l3_idx as u64) << 12);
                    let any_exec = (l3e & AA64_PXN) == 0 || (l3e & AA64_UXN) == 0;
                    if !any_exec {
                        continue;
                    }
                    let non_id = !is_direct_identity_slot(va, phys);
                    if is_aarch64_desc_rwx(l3e)
                        || (non_id
                            && (is_low4g_buddy_alias_writable_locked(pml4_table, phys)
                                || get_frame_wx_counts(phys).0 > 0))
                    {
                        rwx_count += 1;
                    }
                }
            }
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        for pml4_idx in 0..512usize {
            let pml4e = core::ptr::read_volatile(pml4_table.add(pml4_idx));
            if (pml4e & PTE_PRESENT) == 0 {
                continue;
            }
            let pdp_table = (pml4e & PHYS_ADDR_MASK) as *const u64;
            for pdp_idx in 0..512usize {
                let pdpte = core::ptr::read_volatile(pdp_table.add(pdp_idx));
                if (pdpte & PTE_PRESENT) == 0 {
                    continue;
                }
                if (pdpte & PTE_HUGE) != 0 {
                    if ((pml4e & pdpte) & PTE_WRITABLE) != 0 && ((pml4e | pdpte) & PTE_NX) == 0 {
                        rwx_count += 1;
                    }
                    continue;
                }
                let pd_table = (pdpte & PHYS_ADDR_MASK) as *const u64;
                for pd_idx in 0..512usize {
                    let pde = core::ptr::read_volatile(pd_table.add(pd_idx));
                    if (pde & PTE_PRESENT) == 0 {
                        continue;
                    }
                    if (pde & PTE_HUGE) != 0 {
                        if ((pml4e & pdpte & pde) & PTE_WRITABLE) != 0
                            && ((pml4e | pdpte | pde) & PTE_NX) == 0
                        {
                            rwx_count += 1;
                        }
                        continue;
                    }
                    let pt_table = (pde & PHYS_ADDR_MASK) as *const u64;
                    let dir_nx = (pml4e | pdpte | pde) & PTE_NX;
                    let dir_rw = (pml4e & pdpte & pde) & PTE_WRITABLE;
                    for pt_idx in 0..512usize {
                        let pte = core::ptr::read_volatile(pt_table.add(pt_idx));
                        if (pte & PTE_PRESENT) == 0 || ((dir_nx | pte) & PTE_NX) != 0 {
                            continue;
                        }
                        let phys = pte & PHYS_ADDR_MASK;
                        let va = ((pml4_idx as u64) << 39)
                            | ((pdp_idx as u64) << 30)
                            | ((pd_idx as u64) << 21)
                            | ((pt_idx as u64) << 12);
                        let self_rw = (dir_rw & pte & PTE_WRITABLE) != 0;
                        let alias_rw = !is_direct_identity_slot(va, phys)
                            && (is_low4g_buddy_alias_writable_locked(pml4_table, phys)
                                || get_frame_wx_counts(phys).0 > 0);
                        if self_rw || alias_rw {
                            rwx_count += 1;
                        }
                    }
                }
            }
        }
    }

    pt_spin_unlock(lock_flags);
    rwx_count
}

/// Internal lock-assumed validator checking every 4 KiB page in `[vaddr, end_excl)` across all
/// page-table levels.
pub(super) unsafe fn check_user_range_locked(
    pml4_ro: *const u64,
    vaddr: u64,
    end_excl: u64,
    writable: bool,
    require_user_bit: bool,
) -> bool {
    let mut page_va = vaddr & !(PAGE_SIZE as u64 - 1);
    let last_page = (end_excl - 1) & !(PAGE_SIZE as u64 - 1);

    #[cfg(target_arch = "aarch64")]
    {
        loop {
            let l1e = core::ptr::read_volatile(pml4_ro.add(((page_va >> 30) & 0x1FF) as usize));
            if (l1e & AA64_DESC_VALID) == 0 {
                return false;
            }
            if (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                let ok_af = (l1e & AA64_AF) != 0;
                let ok_u = !require_user_bit || (l1e & AA64_AP_EL0_BIT) != 0;
                let ok_w = !writable || (l1e & AA64_AP_RO_BIT) == 0;
                if !(ok_af && ok_u && ok_w) {
                    return false;
                }
            } else {
                let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
                let l2e = core::ptr::read_volatile(l2.add(((page_va >> 21) & 0x1FF) as usize));
                if (l2e & AA64_DESC_VALID) == 0 {
                    return false;
                }
                if (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
                    let ok_af = (l2e & AA64_AF) != 0;
                    let ok_u = !require_user_bit || (l2e & AA64_AP_EL0_BIT) != 0;
                    let ok_w = !writable || (l2e & AA64_AP_RO_BIT) == 0;
                    if !(ok_af && ok_u && ok_w) {
                        return false;
                    }
                } else {
                    let l3 = (l2e & AA64_PHYS_MASK) as *const u64;
                    let l3e = core::ptr::read_volatile(l3.add(((page_va >> 12) & 0x1FF) as usize));
                    if require_user_bit {
                        if !is_aarch64_l3_user_accessible(l3e, writable) {
                            return false;
                        }
                    } else {
                        if (l3e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE
                            || (l3e & AA64_AF) == 0
                            || (writable && (l3e & AA64_AP_RO_BIT) != 0)
                        {
                            return false;
                        }
                    }
                }
            }
            if page_va >= last_page {
                return true;
            }
            page_va += PAGE_SIZE as u64;
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let req = PTE_PRESENT
            | if writable { PTE_WRITABLE } else { 0 }
            | if require_user_bit { PTE_USER } else { 0 };
        loop {
            let pml4e = core::ptr::read_volatile(pml4_ro.add(((page_va >> 39) & 0x1FF) as usize));
            if (pml4e & req) != req {
                return false;
            }
            let pdp_table = (pml4e & PHYS_ADDR_MASK) as *const u64;
            let pdpte = core::ptr::read_volatile(pdp_table.add(((page_va >> 30) & 0x1FF) as usize));
            if (pdpte & req) != req {
                return false;
            }
            if (pdpte & PTE_HUGE) != 0 {
                let huge_last =
                    (page_va & !(PDPT_SPAN - 1)).saturating_add(PDPT_SPAN - PAGE_SIZE as u64);
                if huge_last >= last_page {
                    return true;
                }
                page_va = huge_last + PAGE_SIZE as u64;
                continue;
            }
            let pd_table = (pdpte & PHYS_ADDR_MASK) as *const u64;
            let pde = core::ptr::read_volatile(pd_table.add(((page_va >> 21) & 0x1FF) as usize));
            if (pde & req) != req {
                return false;
            }
            if (pde & PTE_HUGE) != 0 {
                let huge_last =
                    (page_va & !(PD_SPAN - 1)).saturating_add(PD_SPAN - PAGE_SIZE as u64);
                if huge_last >= last_page {
                    return true;
                }
                page_va = huge_last + PAGE_SIZE as u64;
                continue;
            }
            let pt_table = (pde & PHYS_ADDR_MASK) as *const u64;
            let pte = core::ptr::read_volatile(pt_table.add(((page_va >> 12) & 0x1FF) as usize));
            if (pte & req) != req || (pte & (PTE_SW_GUARD | PTE_PROT_NONE)) != 0 {
                return false;
            }
            if page_va >= last_page {
                return true;
            }
            page_va += PAGE_SIZE as u64;
        }
    }
}

/// Validates that every byte in `[vaddr, vaddr + len)` (`vaddr >= 0x1000`) is mapped present,
/// writable when `writable`, and user-accessible when `require_user_bit` across all paging levels.
///
/// # Safety
/// `pml4` must be `0` (active `CR3`/`TTBR0_EL1`) or point to a valid 4 KiB root table.
#[no_mangle]
pub unsafe extern "C" fn hr_check_user_range(
    pml4: i64,
    vaddr: u64,
    len: usize,
    writable: bool,
    require_user_bit: bool,
) -> bool {
    if vaddr < PAGE_SIZE as u64 {
        return false;
    }
    if len == 0 {
        return is_canonical_lower_range(vaddr, vaddr);
    }
    let Some(end_excl) = vaddr.checked_add(len as u64) else {
        return false;
    };
    if !is_canonical_lower_range(vaddr, end_excl) {
        return false;
    }
    let Some(pml4_table) = resolve_pml4_ptr(pml4) else {
        return false;
    };
    let flags = pt_spin_lock();
    let ok = check_user_range_locked(
        pml4_table as *const u64,
        vaddr,
        end_excl,
        writable,
        require_user_bit,
    );
    pt_spin_unlock(flags);
    ok
}
