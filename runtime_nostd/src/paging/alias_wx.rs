//! Global cross-PML4 physical-alias `W^X` accounting (`{ writable_count, exec_count }` across all
//! `PML4[0..512]` and active `user_pml4`s), direct-map write-permission stripping, ARMv8-A Stage-1
//! descriptor helpers, low-4 GiB `MADV_DONTNEED` bounds checks, and `VMA_MUTATION_EPOCH`.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::{
    buddy::{buddy_base_addr, BUDDY_TOTAL_FRAMES},
    for_each_live_pml4_locked, hr_get_active_pml4, is_buddy_managed_addr, is_canonical_lower_range,
    is_frame_shared, pt_spin_lock, pt_spin_unlock, BUDDY_PHYS_BASE, BUDDY_PHYS_END,
    PDE_HUGE_PHYS_MASK, PHYS_ADDR_MASK, PROT_NONE, PTE_HUGE, PTE_NX, PTE_PCD, PTE_PRESENT,
    PTE_SW_COMMITTED, PTE_USER, PTE_WRITABLE, VMA_PML4_BASE, VMA_PML4_END,
};
#[cfg(not(target_arch = "aarch64"))]
use super::{
    count_online_cpus, flush_tlb_page, hr_ap_ipi_shootdown, hr_buddy_alloc, hr_buddy_free,
    release_frame_ref_should_free, split_huge_pde_locked, PTE_PROT_NONE, PTE_PWT, PTE_SW_GUARD,
};

const PAGE_SIZE: u64 = 4096;
const PML4_SPAN: u64 = 1u64 << 39;
const PD_SPAN: u64 = 1u64 << 21;
const PDPT_SPAN: u64 = 1u64 << 30;
const LOW_4GIB_LIMIT: u64 = 0x1_0000_0000;
const DEFAULT_LOW_HEAP_MIN: u64 = 0x01A0_0000;
#[cfg(not(target_arch = "aarch64"))]
const FREE_BATCH_CAP: usize = 64;

/// Secondary bare-metal heap arena (`0x9000_0000 .. 0xBD00_0000`, 720 MiB).
pub const HIGH_HEAP_ARENA_BASE: u64 = 0x9000_0000;
pub const HIGH_HEAP_ARENA_END: u64 = 0xBD00_0000;
#[cfg(not(target_arch = "aarch64"))]
const RING3_USER_ELF_MIN_VA: u64 = 0x0040_0000;
#[cfg(not(target_arch = "aarch64"))]
const RING3_MMIO_AND_BOOT_STACK_BASE: u64 = 0xBD00_0000;

/// Returns `true` iff `[vaddr, end_va)` is a non-empty lower-canonical virtual range strictly
/// outside all supervisor/kernel/MMIO/buddy/heap windows.
#[inline]
pub(crate) fn is_ring3_user_va_range(vaddr: u64, end_va: u64) -> bool {
    if vaddr < PAGE_SIZE || vaddr >= end_va || !is_canonical_lower_range(vaddr, end_va) {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        const AA64_EL0_VA_LIMIT: u64 = (super::mmio_dma::AARCH64_MMIO_L1_IDX as u64) << 30;
        vaddr >= LOW_4GIB_LIMIT && end_va <= AA64_EL0_VA_LIMIT
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if vaddr < RING3_USER_ELF_MIN_VA {
            return false;
        }
        let ktw_start = libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_START as u64;
        let ktw_end = libhr_common::kernel_layout::KERNEL_TABLE_WINDOW_END as u64;
        if (vaddr < ktw_end && end_va > ktw_start)
            || (vaddr < BUDDY_PHYS_END && end_va > BUDDY_PHYS_BASE)
            || (vaddr < HIGH_HEAP_ARENA_END && end_va > HIGH_HEAP_ARENA_BASE)
            || (vaddr < LOW_4GIB_LIMIT && end_va > RING3_MMIO_AND_BOOT_STACK_BASE)
        {
            return false;
        }
        #[cfg(target_arch = "x86_64")]
        for (guard_start, stack_end) in crate::gdt::kernel_guarded_stack_spans() {
            if vaddr < stack_end && end_va > guard_start {
                return false;
            }
        }
        true
    }
}

/// Validates that every 4 KiB page in `[vaddr, vaddr + aligned_len)` lies strictly in Ring-3
/// user VA space and carries `PTE_USER` (`AA64_AP_EL0_BIT` on AArch64) at every paging level
/// (permitting existing `PROT_NONE` user pages and uncommitted `PML4[1]` user VMA slots when
/// `prot == PROT_NONE`, while rejecting all supervisor/kernel/guard/hugepage mappings).
pub(crate) unsafe fn check_ring3_mprotect_range(
    pml4: i64,
    vaddr: u64,
    len: usize,
    prot: i32,
) -> bool {
    if pml4 == 0 || (vaddr & (PAGE_SIZE - 1)) != 0 || len == 0 {
        return false;
    }
    let page_sz = PAGE_SIZE as usize;
    let Some(aligned_len) = len.checked_add(page_sz - 1).map(|v| v & !(page_sz - 1)) else {
        return false;
    };
    let Some(end_va) = vaddr.checked_add(aligned_len as u64) else {
        return false;
    };
    if !is_ring3_user_va_range(vaddr, end_va)
        || super::mmio_dma::overlaps_user_dev_mmio_va(vaddr, end_va)
    {
        return false;
    }
    let allow_unmapped_vma = prot == PROT_NONE && vaddr >= VMA_PML4_BASE && end_va <= VMA_PML4_END;
    let pml4_ro = pml4 as *const u64;
    let lock_flags = pt_spin_lock();
    let mut va = vaddr;
    let mut ok = true;

    #[cfg(target_arch = "aarch64")]
    {
        while va < end_va {
            let l1e = core::ptr::read_volatile(pml4_ro.add(((va >> 30) & 0x1FF) as usize));
            if (l1e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
                if (l1e & AA64_DESC_VALID) == 0 && allow_unmapped_vma {
                    va += PAGE_SIZE;
                    continue;
                }
                ok = false;
                break;
            }
            let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
            let l2e = core::ptr::read_volatile(l2.add(((va >> 21) & 0x1FF) as usize));
            if (l2e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
                if (l2e & AA64_DESC_VALID) == 0 && allow_unmapped_vma {
                    va += PAGE_SIZE;
                    continue;
                }
                ok = false;
                break;
            }
            let l3 = (l2e & AA64_PHYS_MASK) as *const u64;
            let l3e = core::ptr::read_volatile(l3.add(((va >> 12) & 0x1FF) as usize));
            if (l3e & AA64_SW_GUARD) != 0 {
                ok = false;
                break;
            }
            let is_present = (l3e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
            let is_prot_none = !is_present && (l3e & AA64_SW_PROT_NONE) != 0;
            if is_present {
                if (l3e & (AA64_AF | AA64_AP_EL0_BIT)) != (AA64_AF | AA64_AP_EL0_BIT)
                    || (l3e & AA64_ATTR_NORMAL_WB) == 0
                {
                    ok = false;
                    break;
                }
            } else if is_prot_none {
                if (l3e & AA64_AP_EL0_BIT) == 0 {
                    ok = false;
                    break;
                }
            } else if !allow_unmapped_vma {
                ok = false;
                break;
            }
            va += PAGE_SIZE;
        }
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let req_dir = PTE_PRESENT | PTE_USER;
        while va < end_va {
            let pml4e = core::ptr::read_volatile(pml4_ro.add(((va >> 39) & 0x1FF) as usize));
            if (pml4e & PTE_PRESENT) == 0 {
                if allow_unmapped_vma {
                    va = (va & !(PML4_SPAN - 1))
                        .saturating_add(PML4_SPAN)
                        .min(end_va);
                    continue;
                }
                ok = false;
                break;
            }
            if (pml4e & req_dir) != req_dir {
                ok = false;
                break;
            }
            let pdp = (pml4e & PHYS_ADDR_MASK) as *const u64;
            let pdpte = core::ptr::read_volatile(pdp.add(((va >> 30) & 0x1FF) as usize));
            if (pdpte & PTE_PRESENT) == 0 {
                if allow_unmapped_vma {
                    va = (va & !(PDPT_SPAN - 1))
                        .saturating_add(PDPT_SPAN)
                        .min(end_va);
                    continue;
                }
                ok = false;
                break;
            }
            if (pdpte & req_dir) != req_dir || (pdpte & PTE_HUGE) != 0 {
                ok = false;
                break;
            }
            let pd = (pdpte & PHYS_ADDR_MASK) as *const u64;
            let pde = core::ptr::read_volatile(pd.add(((va >> 21) & 0x1FF) as usize));
            if (pde & PTE_PRESENT) == 0 {
                if allow_unmapped_vma {
                    va = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
                    continue;
                }
                ok = false;
                break;
            }
            if (pde & req_dir) != req_dir || (pde & PTE_HUGE) != 0 {
                ok = false;
                break;
            }
            let pt = (pde & PHYS_ADDR_MASK) as *const u64;
            let pte = core::ptr::read_volatile(pt.add(((va >> 12) & 0x1FF) as usize));
            if (pte & PTE_SW_GUARD) != 0 {
                ok = false;
                break;
            }
            let is_present = (pte & PTE_PRESENT) != 0;
            let is_prot_none = !is_present && (pte & PTE_PROT_NONE) != 0;
            if is_present || is_prot_none {
                if (pte & PTE_USER) == 0 || (pte & PTE_PCD) != 0 {
                    ok = false;
                    break;
                }
            } else if !allow_unmapped_vma {
                ok = false;
                break;
            }
            va += PAGE_SIZE;
        }
    }

    pt_spin_unlock(lock_flags);
    ok
}

// ─── ARMv8-A Stage-1 4 KiB Descriptor Flags (MAIR Attr0=Device, Attr1=Normal WB) ───
pub const AA64_DESC_VALID: u64 = 1 << 0;
pub const AA64_DESC_TYPE_MASK: u64 = 0b11;
#[cfg(target_arch = "aarch64")]
pub const AA64_DESC_BLOCK: u64 = 0b01;
pub const AA64_DESC_PAGE: u64 = 0b11;
pub const AA64_ATTR_NORMAL_WB: u64 = 1 << 2;
pub const AA64_AP_EL0_BIT: u64 = 1 << 6; // AP[1] = 1 -> EL0 accessible
pub const AA64_AP_RO_BIT: u64 = 1 << 7; // AP[2] = 1 -> Read-Only
pub const AA64_SH_ISH: u64 = 0b11 << 8;
pub const AA64_AF: u64 = 1 << 10;
pub const AA64_PXN: u64 = 1 << 53;
pub const AA64_UXN: u64 = 1 << 54;
pub const AA64_SW_PROT_NONE: u64 = 1 << 55;
pub const AA64_SW_COMMITTED: u64 = 1 << 56;
pub const AA64_SW_GUARD: u64 = 1 << 57;
pub const AA64_PHYS_MASK: u64 = 0x0000_FFFF_FFFF_F000;

/// Converts portable `PTE_*` permission flags (`PTE_WRITABLE`, `PTE_USER`, `PTE_NX`, `PTE_PCD`)
/// into a strict `W^X` ARMv8-A Stage-1 L3 4 KiB descriptor (Device-nGnRnE when `PTE_PCD` is set,
/// otherwise Normal Write-Back Inner-Shareable).
#[inline]
pub const fn encode_aarch64_stage1_l3_pte(phys: u64, x86_style_flags: u64) -> u64 {
    let user = (x86_style_flags & PTE_USER) != 0;
    let writable = (x86_style_flags & PTE_WRITABLE) != 0;
    let device_mmio = (x86_style_flags & PTE_PCD) != 0;
    let exec = !device_mmio && !writable && (x86_style_flags & PTE_NX) == 0;
    let mem_attrs = if device_mmio {
        0
    } else {
        AA64_ATTR_NORMAL_WB | AA64_SH_ISH
    };
    let mut desc = (phys & AA64_PHYS_MASK) | AA64_DESC_PAGE | mem_attrs | AA64_AF;
    if user {
        desc |= AA64_AP_EL0_BIT;
    }
    if !writable {
        desc |= AA64_AP_RO_BIT;
    }
    if device_mmio || writable || !exec {
        desc |= AA64_PXN | AA64_UXN;
    } else if user {
        // EL0 executable page: PXN=1 (SMEP equivalent!), UXN=0, AP=RO.
        desc |= AA64_PXN;
    } else {
        // EL1 executable page: PXN=0, UXN=1, AP=RO.
        desc |= AA64_UXN;
    }
    if (x86_style_flags & PTE_SW_COMMITTED) != 0 {
        desc |= AA64_SW_COMMITTED;
    }
    desc
}

/// Returns `true` iff an ARMv8-A Stage-1 block/page descriptor violates `W^X` (valid, writable
/// `AP[2] == 0`, and executable at either EL1 `!PXN` or EL0 `!UXN`).
#[inline]
pub const fn is_aarch64_desc_rwx(desc: u64) -> bool {
    if (desc & AA64_DESC_VALID) == 0 {
        return false;
    }
    let writable = (desc & AA64_AP_RO_BIT) == 0;
    let any_exec = (desc & AA64_PXN) == 0 || (desc & AA64_UXN) == 0;
    writable && any_exec
}

/// Returns `true` iff an ARMv8-A Stage-1 L3 page descriptor grants validated EL0 access
/// (plus EL0 write permission when `need_write` is true).
#[inline]
pub const fn is_aarch64_l3_user_accessible(desc: u64, need_write: bool) -> bool {
    if (desc & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE {
        return false;
    }
    if (desc & (AA64_AF | AA64_AP_EL0_BIT)) != (AA64_AF | AA64_AP_EL0_BIT) {
        return false;
    }
    if (desc & (AA64_SW_GUARD | AA64_SW_PROT_NONE)) != 0 {
        return false;
    }
    !need_write || (desc & AA64_AP_RO_BIT) == 0
}

// ─── Per-Frame `{ writable_count: u16, exec_count: u16 }` State ──────────────

/// Packed per-buddy-frame counter: low 16 bits = non-identity `writable_count`,
/// high 16 bits = `exec_count` across ALL `PML4[0..512]` and all active `user_pml4` tables.
static FRAME_WX_COUNTS: [AtomicU32; BUDDY_TOTAL_FRAMES] =
    [const { AtomicU32::new(0) }; BUDDY_TOTAL_FRAMES];

const EXTRA_WX_SLOTS: usize = 64;
static mut EXTRA_WX_PHYS: [u64; EXTRA_WX_SLOTS] = [0; EXTRA_WX_SLOTS];
static mut EXTRA_WX_COUNTS: [u32; EXTRA_WX_SLOTS] = [0; EXTRA_WX_SLOTS];

static VMA_MUTATION_EPOCH: AtomicU64 = AtomicU64::new(1);
static REGISTERED_MMAP_ARENA_START: AtomicU64 = AtomicU64::new(0);
static REGISTERED_MMAP_ARENA_END: AtomicU64 = AtomicU64::new(0);
static BOOT_WX_PML4: AtomicU64 = AtomicU64::new(0);
static BOOT_WX_DATA_START: AtomicU64 = AtomicU64::new(0);
static GPU_SHM_PHYS_BASE: AtomicU64 = AtomicU64::new(0);
static GPU_SHM_PHYS_END: AtomicU64 = AtomicU64::new(0);

/// Registers the physical `[base, base + len)` VirtIO-GPU PCI SHM BAR aperture as a strictly
/// non-executable device-memory region so `W^X` forbids `PROT_EXEC` in O(1) without exhausting
/// the fixed 64-entry `EXTRA_WX_SLOTS` table on multi-megabyte blob mappings.
pub(crate) fn register_gpu_shm_phys_range(base: u64, len: u64) {
    if let Some(end) = base.checked_add(len).filter(|_| base != 0 && len != 0) {
        GPU_SHM_PHYS_BASE.store(base, Ordering::Release);
        GPU_SHM_PHYS_END.store(end, Ordering::Release);
    }
}

#[inline]
pub(crate) fn is_gpu_shm_phys(phys: u64) -> bool {
    let base = GPU_SHM_PHYS_BASE.load(Ordering::Acquire);
    let end = GPU_SHM_PHYS_END.load(Ordering::Acquire);
    base != 0 && phys >= base && phys < end
}

#[inline]
const fn unpack_wx(word: u32) -> (u16, u16) {
    ((word & 0xFFFF) as u16, (word >> 16) as u16)
}

#[inline]
const fn pack_wx(w: u16, x: u16) -> u32 {
    (w as u32) | ((x as u32) << 16)
}

#[inline]
unsafe fn buddy_wx_slot(phys: u64) -> Option<&'static AtomicU32> {
    let aligned = phys & PHYS_ADDR_MASK;
    if is_buddy_managed_addr(aligned) {
        let idx = ((aligned - buddy_base_addr()) >> 12) as usize;
        if idx < BUDDY_TOTAL_FRAMES {
            return Some(&FRAME_WX_COUNTS[idx]);
        }
    }
    if is_low4g_buddy_phys(aligned) {
        let idx = ((aligned - BUDDY_PHYS_BASE) >> 12) as usize;
        if idx < BUDDY_TOTAL_FRAMES {
            return Some(&FRAME_WX_COUNTS[idx]);
        }
    }
    None
}

/// Returns `(writable_count, exec_count)` for physical 4 KiB frame `phys`.
#[inline]
pub(crate) unsafe fn get_frame_wx_counts(phys: u64) -> (u16, u16) {
    let aligned = phys & PHYS_ADDR_MASK;
    if aligned == 0 {
        return (0, 0);
    }
    if let Some(slot) = buddy_wx_slot(aligned) {
        return unpack_wx(slot.load(Ordering::Acquire));
    }
    let phys_arr = &raw const EXTRA_WX_PHYS;
    let cnt_arr = &raw const EXTRA_WX_COUNTS;
    for i in 0..EXTRA_WX_SLOTS {
        if (*phys_arr)[i] == aligned {
            return unpack_wx((*cnt_arr)[i]);
        }
    }
    (0, 0)
}

#[inline]
unsafe fn set_frame_wx_counts_locked(phys: u64, w: u16, x: u16) -> Result<(), ()> {
    let aligned = phys & PHYS_ADDR_MASK;
    if aligned == 0 {
        return Ok(());
    }
    let packed = pack_wx(w, x);
    if let Some(slot) = buddy_wx_slot(aligned) {
        slot.store(packed, Ordering::Release);
        return Ok(());
    }
    let phys_arr = &raw mut EXTRA_WX_PHYS;
    let cnt_arr = &raw mut EXTRA_WX_COUNTS;
    let mut free_idx = None;
    for i in 0..EXTRA_WX_SLOTS {
        if (*phys_arr)[i] == aligned {
            if packed == 0 {
                (*phys_arr)[i] = 0;
                (*cnt_arr)[i] = 0;
            } else {
                (*cnt_arr)[i] = packed;
            }
            return Ok(());
        }
        if free_idx.is_none() && (*phys_arr)[i] == 0 {
            free_idx = Some(i);
        }
    }
    if packed == 0 {
        return Ok(());
    }
    let Some(idx) = free_idx else {
        return Err(());
    };
    (*phys_arr)[idx] = aligned;
    (*cnt_arr)[idx] = packed;
    Ok(())
}

/// Returns `true` iff `phys` currently has any active executable mapping (`exec_count > 0`).
#[inline]
pub(crate) unsafe fn frame_has_exec_mapping(phys: u64) -> bool {
    get_frame_wx_counts(phys).1 > 0
}

/// Returns `true` iff `(va, phys)` is the canonical `PML4[0]` low-4 GiB direct-map identity slot.
#[inline]
pub(crate) const fn is_direct_identity_slot(va: u64, phys: u64) -> bool {
    va < LOW_4GIB_LIMIT && (va & PHYS_ADDR_MASK) == (phys & PHYS_ADDR_MASK)
}

/// Describes the prior and requested physical frame + W^X permissions of a PTE transition.
#[derive(Clone, Copy)]
pub(crate) struct WxTransition {
    pub old_phys: u64,
    pub old_writable: bool,
    pub old_exec: bool,
    pub new_phys: u64,
    pub new_writable: bool,
    pub new_exec: bool,
}

/// Validates and applies a permission transition on a single PTE at `va` from
/// `(old_phys, old_w, old_x)` to `(new_phys, new_w, new_x)` while holding `PT_LOCK`, enforcing
/// global `{ writable_count, exec_count }` exclusivity across ALL `PML4[0..512]` and updating
/// direct-map aliases across `pml4_table`, `KERNEL_PML4`, `ACTIVE_PML4`, and live `user_pml4`s.
pub(crate) unsafe fn transition_pte_wx_locked(
    pml4_table: *mut u64,
    va: u64,
    tx: WxTransition,
) -> Result<bool, ()> {
    let WxTransition {
        old_phys,
        old_writable,
        old_exec,
        new_phys,
        new_writable,
        new_exec,
    } = tx;
    if new_writable && new_exec {
        return Err(());
    }
    let old_p = old_phys & PHYS_ADDR_MASK;
    let new_p = new_phys & PHYS_ADDR_MASK;
    let new_is_gpu_shm = is_gpu_shm_phys(new_p);
    if new_exec && new_is_gpu_shm {
        return Err(());
    }
    let old_is_gpu_shm = is_gpu_shm_phys(old_p);
    let old_track_w = old_writable && !old_is_gpu_shm && !is_direct_identity_slot(va, old_p);
    let old_track_x = old_exec && !old_is_gpu_shm && !is_direct_identity_slot(va, old_p);
    let new_track_w = new_writable && !new_is_gpu_shm && !is_direct_identity_slot(va, new_p);
    let new_track_x = new_exec && !new_is_gpu_shm && !is_direct_identity_slot(va, new_p);

    // Compute post-removal counts on `new_p` before checking mutual exclusion.
    let (cur_nw, cur_nx) = get_frame_wx_counts(new_p);
    let eff_nw = if old_p == new_p && old_track_w {
        cur_nw.saturating_sub(1)
    } else {
        cur_nw
    };
    let eff_nx = if old_p == new_p && old_track_x {
        cur_nx.saturating_sub(1)
    } else {
        cur_nx
    };

    // Deny any writable mapping (including the PML4[0] direct-map alias!) while exec_count > 0.
    if new_writable && eff_nx > 0 {
        return Err(());
    }
    // Deny any executable mapping while any non-identity writable mapping exists!
    if new_exec && eff_nw > 0 {
        return Err(());
    }
    if new_track_w && eff_nw == u16::MAX {
        return Err(());
    }
    if new_track_x && eff_nx == u16::MAX {
        return Err(());
    }

    let mut alias_changed = false;

    // If creating the first executable alias of `new_p`, strip write permission on all direct maps
    // BEFORE returning so no window exists with simultaneous W and X translations!
    if new_track_x && eff_nx == 0 {
        alias_changed |= set_buddy_alias_writable_all_pml4s_locked(pml4_table, new_p, false)?;
    }

    // Apply count decrements on `old_p` when distinct from `new_p`.
    if old_p != new_p && (old_track_w || old_track_x) {
        let (ow, ox) = get_frame_wx_counts(old_p);
        let next_ow = if old_track_w {
            ow.saturating_sub(1)
        } else {
            ow
        };
        let next_ox = if old_track_x {
            ox.saturating_sub(1)
        } else {
            ox
        };
        set_frame_wx_counts_locked(old_p, next_ow, next_ox)?;
        if old_track_x && ox > 0 && next_ox == 0 && !is_frame_shared(old_p) {
            alias_changed |= set_buddy_alias_writable_all_pml4s_locked(pml4_table, old_p, true)?;
        }
    }

    // Apply new counts on `new_p`.
    let final_nw = if new_track_w { eff_nw + 1 } else { eff_nw };
    let final_nx = if new_track_x { eff_nx + 1 } else { eff_nx };
    if final_nw != cur_nw || final_nx != cur_nx {
        set_frame_wx_counts_locked(new_p, final_nw, final_nx)?;
    }

    // If `old_p == new_p` dropped its last executable alias (`1 -> 0`), restore direct-map RW!
    if old_p == new_p && old_track_x && !new_track_x && final_nx == 0 {
        if is_frame_shared(old_p) {
            // Roll back count decrement on shared executable frame.
            set_frame_wx_counts_locked(old_p, cur_nw, cur_nx)?;
            return Err(());
        }
        alias_changed |= set_buddy_alias_writable_all_pml4s_locked(pml4_table, old_p, true)?;
    }

    Ok(alias_changed)
}

/// Releases `(old_writable, old_exec)` W^X counts for an already-unmapped PTE at `va` -> `phys`,
/// restoring direct-map RW across all live PML4s only when `exec_count` drops to `0`.
static ALIAS_RESTORE_ERR_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[inline]
pub(crate) unsafe fn restore_buddy_alias_writable_or_count(
    primary_pml4: *mut u64,
    phys: u64,
) -> bool {
    match set_buddy_alias_writable_all_pml4s_locked(primary_pml4, phys, true) {
        Ok(changed) => changed,
        Err(()) => {
            ALIAS_RESTORE_ERR_COUNT.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

pub(crate) unsafe fn release_unmapped_pte_wx_locked(
    pml4_table: *mut u64,
    va: u64,
    phys: u64,
    was_writable: bool,
    was_exec: bool,
) -> bool {
    let aligned = phys & PHYS_ADDR_MASK;
    if aligned == 0
        || is_gpu_shm_phys(aligned)
        || is_direct_identity_slot(va, aligned)
        || (!was_writable && !was_exec)
    {
        return false;
    }
    let (w, x) = get_frame_wx_counts(aligned);
    let next_w = if was_writable { w.saturating_sub(1) } else { w };
    let next_x = if was_exec { x.saturating_sub(1) } else { x };
    let _updated = set_frame_wx_counts_locked(aligned, next_w, next_x);
    if was_exec && x > 0 && next_x == 0 && !is_frame_shared(aligned) {
        return restore_buddy_alias_writable_or_count(pml4_table, aligned);
    }
    false
}

/// Applies `set_low4g_buddy_alias_writable_locked` across `primary_pml4`, saved `KERNEL_PML4`,
/// `ACTIVE_PML4`, and every registered live `user_pml4`.
pub(crate) unsafe fn set_buddy_alias_writable_all_pml4s_locked(
    primary_pml4: *mut u64,
    phys: u64,
    writable: bool,
) -> Result<bool, ()> {
    let mut changed = false;
    if !primary_pml4.is_null() {
        changed |= set_low4g_buddy_alias_writable_locked(primary_pml4, phys, writable)?;
    }
    let mut extra_err = false;
    for_each_live_pml4_locked(|other_pml4| {
        if other_pml4 != primary_pml4 && !extra_err {
            match set_low4g_buddy_alias_writable_locked(other_pml4, phys, writable) {
                Ok(c) => changed |= c,
                Err(()) => extra_err = true,
            }
        }
    });
    if extra_err {
        Err(())
    } else {
        Ok(changed)
    }
}

#[cfg(test)]
pub(crate) unsafe fn reset_wx_counts_for_test() {
    for slot in &FRAME_WX_COUNTS {
        if slot.load(Ordering::Relaxed) != 0 {
            slot.store(0, Ordering::Relaxed);
        }
    }
    let phys_arr = &raw mut EXTRA_WX_PHYS;
    let cnt_arr = &raw mut EXTRA_WX_COUNTS;
    (*phys_arr).fill(0);
    (*cnt_arr).fill(0);
}

#[inline]
pub(crate) fn bump_vma_mutation_epoch() {
    VMA_MUTATION_EPOCH.fetch_add(1, Ordering::AcqRel);
}

#[no_mangle]
pub extern "C" fn hr_get_vma_mutation_epoch() -> u64 {
    VMA_MUTATION_EPOCH.load(Ordering::Acquire)
}

#[no_mangle]
pub extern "C" fn hr_register_low4g_mmap_arena(start: u64, end: u64) {
    if start == 0 && end == 0 {
        REGISTERED_MMAP_ARENA_END.store(0, Ordering::Release);
        REGISTERED_MMAP_ARENA_START.store(0, Ordering::Release);
        return;
    }
    if start < end && end <= BUDDY_PHYS_BASE {
        REGISTERED_MMAP_ARENA_START.store(start & !(PAGE_SIZE - 1), Ordering::Release);
        let aligned_end = end.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        REGISTERED_MMAP_ARENA_END.store(aligned_end.min(BUDDY_PHYS_BASE), Ordering::Release);
    }
}

#[cfg(test)]
#[inline]
pub(crate) fn reset_boot_wx_tracking_for_test() {
    BOOT_WX_PML4.store(0, Ordering::Release);
    BOOT_WX_DATA_START.store(0, Ordering::Release);
    hr_register_low4g_mmap_arena(0, 0);
}

#[cfg(any(all(target_os = "none", target_arch = "x86_64"), test))]
#[inline]
pub(super) fn record_boot_wx_data_start(pml4_addr: u64, data_start: u64) {
    BOOT_WX_DATA_START.store(data_start, Ordering::Release);
    BOOT_WX_PML4.store(pml4_addr & PHYS_ADDR_MASK, Ordering::Release);
}

pub(super) fn is_safe_low4g_madvise_range(pml4_addr: u64, start_va: u64, end_va: u64) -> bool {
    if start_va >= end_va || end_va > LOW_4GIB_LIMIT {
        return false;
    }

    #[cfg(target_arch = "x86_64")]
    for (guard_start, stack_end) in crate::gdt::kernel_guarded_stack_spans() {
        if start_va < stack_end && end_va > guard_start {
            return false;
        }
    }

    if start_va >= HIGH_HEAP_ARENA_BASE && end_va <= HIGH_HEAP_ARENA_END {
        return true;
    }

    let reg_start = REGISTERED_MMAP_ARENA_START.load(Ordering::Acquire);
    let reg_end = REGISTERED_MMAP_ARENA_END.load(Ordering::Acquire);
    if reg_start < reg_end {
        return start_va >= reg_start && end_va <= reg_end;
    }

    let mut min_low = DEFAULT_LOW_HEAP_MIN;
    if (pml4_addr & PHYS_ADDR_MASK) != 0
        && BOOT_WX_PML4.load(Ordering::Acquire) == (pml4_addr & PHYS_ADDR_MASK)
    {
        let ds = BOOT_WX_DATA_START.load(Ordering::Acquire);
        if ds > min_low {
            min_low = ds;
        }
    }
    start_va >= min_low && end_va <= BUDDY_PHYS_BASE
}

#[inline]
pub(super) fn is_low4g_buddy_phys(phys: u64) -> bool {
    (BUDDY_PHYS_BASE..BUDDY_PHYS_END).contains(&phys)
        || (phys < LOW_4GIB_LIMIT && unsafe { is_buddy_managed_addr(phys) })
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn split_huge_pdpte_locked(
    pdp_table: *mut u64,
    pdp_idx: usize,
    vaddr_1g_base: u64,
) -> Result<*mut u64, ()> {
    const PDP_HUGE_PHYS_MASK: u64 = 0x000F_FFFF_C000_0000;
    let pdpte = core::ptr::read_volatile(pdp_table.add(pdp_idx));
    if (pdpte & PTE_PRESENT) == 0 {
        return Err(());
    }
    if (pdpte & PTE_HUGE) == 0 {
        return Ok((pdpte & PHYS_ADDR_MASK) as *mut u64);
    }
    let pd_phys = hr_buddy_alloc(0, 0) as u64;
    if pd_phys == 0 {
        return Err(());
    }
    let base_phys = pdpte & PDP_HUGE_PHYS_MASK;
    let leaf_flags = (pdpte & (PTE_PRESENT | PTE_WRITABLE | PTE_PWT | PTE_PCD | PTE_NX)) | PTE_HUGE;
    let pd_ptr = pd_phys as *mut u64;
    for i in 0..512usize {
        core::ptr::write_volatile(
            pd_ptr.add(i),
            (base_phys + (i as u64) * PD_SPAN) | leaf_flags,
        );
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    core::ptr::write_volatile(
        pdp_table.add(pdp_idx),
        (pd_phys & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE,
    );
    flush_tlb_page(vaddr_1g_base);
    Ok(pd_ptr)
}

/// Toggles write permission on the low-4 GiB direct-map PTE for buddy frame `phys` inside
/// `pml4_table` while keeping `NX` (`PXN | UXN` on AArch64) set at all times.
pub(super) unsafe fn set_low4g_buddy_alias_writable_locked(
    pml4_table: *mut u64,
    phys: u64,
    writable: bool,
) -> Result<bool, ()> {
    let aligned_phys = phys & PHYS_ADDR_MASK;
    if writable && (is_frame_shared(aligned_phys) || frame_has_exec_mapping(aligned_phys)) {
        return Err(());
    }
    if !is_low4g_buddy_phys(aligned_phys) || pml4_table.is_null() {
        return Ok(false);
    }

    #[cfg(target_arch = "aarch64")]
    {
        return super::vma_aarch64::set_aa64_buddy_alias_writable_locked(
            pml4_table,
            aligned_phys,
            writable,
        );
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let pml4e0 = core::ptr::read_volatile(pml4_table);
        if (pml4e0 & PTE_PRESENT) == 0 {
            return Ok(false);
        }
        if !writable && (pml4e0 & PTE_WRITABLE) == 0 {
            return Ok(false);
        }
        let pdp_table = (pml4e0 & PHYS_ADDR_MASK) as *mut u64;
        let pdp_idx = ((aligned_phys >> 30) & 0x1FF) as usize;
        let pdpte = core::ptr::read_volatile(pdp_table.add(pdp_idx));
        if (pdpte & PTE_PRESENT) == 0 {
            return Ok(false);
        }

        let pd_table = if (pdpte & PTE_HUGE) != 0 {
            if writable && (pdpte & PTE_WRITABLE) != 0 && (pdpte & PTE_NX) != 0 {
                return Ok(false);
            }
            if !writable && (pdpte & PTE_WRITABLE) == 0 {
                return Ok(false);
            }
            split_huge_pdpte_locked(pdp_table, pdp_idx, aligned_phys & !(PDPT_SPAN - 1))?
        } else {
            (pdpte & PHYS_ADDR_MASK) as *mut u64
        };

        let pd_idx = ((aligned_phys >> 21) & 0x1FF) as usize;
        let pde = core::ptr::read_volatile(pd_table.add(pd_idx));
        if (pde & PTE_PRESENT) == 0 {
            return Ok(false);
        }

        let pt_table = if (pde & PTE_HUGE) != 0 {
            let pde_target = (pde & PDE_HUGE_PHYS_MASK) + (aligned_phys & (PD_SPAN - 1));
            if pde_target != aligned_phys {
                return Ok(false);
            }
            if writable && (pde & PTE_WRITABLE) != 0 && (pde & PTE_NX) != 0 {
                return Ok(false);
            }
            if !writable && (pde & PTE_WRITABLE) == 0 {
                return Ok(false);
            }
            match split_huge_pde_locked(pd_table, pd_idx, aligned_phys & !(PD_SPAN - 1)) {
                Ok(pt) => pt,
                Err(_status) => return Err(()),
            }
        } else {
            (pde & PHYS_ADDR_MASK) as *mut u64
        };

        let pt_idx = ((aligned_phys >> 12) & 0x1FF) as usize;
        let old_pte = core::ptr::read_volatile(pt_table.add(pt_idx));
        if (old_pte & PTE_PRESENT) != 0 && (old_pte & PHYS_ADDR_MASK) != aligned_phys {
            return Ok(false);
        }
        if !writable && (old_pte & PTE_PRESENT) == 0 {
            return Ok(false);
        }

        let cache_bits = old_pte & (PTE_PWT | PTE_PCD);
        let new_pte = if writable {
            aligned_phys | cache_bits | PTE_PRESENT | PTE_WRITABLE | PTE_NX
        } else {
            aligned_phys | cache_bits | PTE_PRESENT | PTE_NX
        };

        if new_pte == old_pte {
            return Ok(false);
        }
        core::ptr::write_volatile(pt_table.add(pt_idx), new_pte);
        flush_tlb_page(aligned_phys);
        Ok(true)
    }
}

/// Returns `true` iff `phys` in `[0x7000_0000, 0x9000_0000)` has a writable identity mapping.
pub(super) unsafe fn is_low4g_buddy_alias_writable_locked(
    pml4_table: *const u64,
    phys: u64,
) -> bool {
    let aligned_phys = phys & PHYS_ADDR_MASK;
    if !is_low4g_buddy_phys(aligned_phys) || pml4_table.is_null() {
        return false;
    }

    #[cfg(target_arch = "aarch64")]
    {
        return super::vma_aarch64::is_aa64_buddy_alias_writable_locked(pml4_table, aligned_phys);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        const PDP_HUGE_PHYS_MASK: u64 = 0x000F_FFFF_C000_0000;
        const REQ_RW: u64 = PTE_PRESENT | PTE_WRITABLE;

        let pml4e0 = core::ptr::read_volatile(pml4_table);
        if (pml4e0 & REQ_RW) != REQ_RW {
            return false;
        }
        let pdp_table = (pml4e0 & PHYS_ADDR_MASK) as *const u64;
        let pdpte =
            core::ptr::read_volatile(pdp_table.add(((aligned_phys >> 30) & 0x1FF) as usize));
        if (pdpte & REQ_RW) != REQ_RW {
            return false;
        }
        if (pdpte & PTE_HUGE) != 0 {
            let mapped = (pdpte & PDP_HUGE_PHYS_MASK) + (aligned_phys & (PDPT_SPAN - 1));
            return mapped == aligned_phys;
        }
        let pd_table = (pdpte & PHYS_ADDR_MASK) as *const u64;
        let pde = core::ptr::read_volatile(pd_table.add(((aligned_phys >> 21) & 0x1FF) as usize));
        if (pde & REQ_RW) != REQ_RW {
            return false;
        }
        if (pde & PTE_HUGE) != 0 {
            let mapped = (pde & PDE_HUGE_PHYS_MASK) + (aligned_phys & (PD_SPAN - 1));
            return mapped == aligned_phys;
        }
        let pt_table = (pde & PHYS_ADDR_MASK) as *const u64;
        let pte = core::ptr::read_volatile(pt_table.add(((aligned_phys >> 12) & 0x1FF) as usize));
        (pte & REQ_RW) == REQ_RW && (pte & PHYS_ADDR_MASK) == aligned_phys
    }
}

unsafe fn madvise_dontneed_vma(pml4_table: *mut u64, start_va: u64, end_va: u64) {
    #[cfg(target_arch = "aarch64")]
    {
        super::vma_aarch64::madvise_dontneed_vma_aa64(pml4_table, start_va, end_va);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut pending_free = [0u64; FREE_BATCH_CAP];
        let mut pending_count = 0usize;
        let mut shootdown_needed = false;
        let mut lock_flags = pt_spin_lock();
        let mut va = start_va;

        while va < end_va {
            let pml4_entry =
                core::ptr::read_volatile(pml4_table.add(((va >> 39) & 0x1FF) as usize));
            if (pml4_entry & PTE_PRESENT) == 0 {
                va = (va & !(PML4_SPAN - 1))
                    .saturating_add(PML4_SPAN)
                    .min(end_va);
                continue;
            }
            let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *const u64;
            let pdp_entry = core::ptr::read_volatile(pdp_table.add(((va >> 30) & 0x1FF) as usize));
            if (pdp_entry & PTE_PRESENT) == 0 || (pdp_entry & PTE_HUGE) != 0 {
                va = (va & !(PDPT_SPAN - 1))
                    .saturating_add(PDPT_SPAN)
                    .min(end_va);
                continue;
            }
            let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *const u64;
            let pd_entry = core::ptr::read_volatile(pd_table.add(((va >> 21) & 0x1FF) as usize));
            if (pd_entry & PTE_PRESENT) == 0 || (pd_entry & PTE_HUGE) != 0 {
                va = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
                continue;
            }
            let pt_table = (pd_entry & PHYS_ADDR_MASK) as *mut u64;
            let pd_limit = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
            while va < pd_limit {
                let pt_idx = ((va >> 12) & 0x1FF) as usize;
                let pte = core::ptr::read_volatile(pt_table.add(pt_idx));
                let phys = pte & PHYS_ADDR_MASK;
                if (pte & (PTE_PRESENT | PTE_WRITABLE)) == (PTE_PRESENT | PTE_WRITABLE) {
                    if is_buddy_managed_addr(phys) {
                        if is_frame_shared(phys) {
                            core::ptr::write_volatile(pt_table.add(pt_idx), 0);
                            flush_tlb_page(va);
                            let _wx_released =
                                release_unmapped_pte_wx_locked(pml4_table, va, phys, true, false);
                            let _ref_dropped = release_frame_ref_should_free(phys);
                            shootdown_needed = true;
                        } else {
                            core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE as usize);
                        }
                    }
                } else if (pte & PTE_PRESENT) == 0
                    && (pte & (PTE_SW_COMMITTED | PTE_PROT_NONE)) != 0
                    && (pte & PTE_SW_GUARD) == 0
                {
                    core::ptr::write_volatile(pt_table.add(pt_idx), 0);
                    flush_tlb_page(va);
                    if (is_buddy_managed_addr(phys) || is_low4g_buddy_phys(phys))
                        && release_frame_ref_should_free(phys)
                    {
                        let _alias_restored =
                            restore_buddy_alias_writable_or_count(pml4_table, phys);
                        if is_buddy_managed_addr(phys) {
                            pending_free[pending_count] = phys;
                            pending_count += 1;
                        }
                    }
                    shootdown_needed = true;
                }
                va += PAGE_SIZE;
                if pending_count == FREE_BATCH_CAP {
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
}

unsafe fn madvise_dontneed_low4g_locked(pml4_table: *mut u64, start_va: u64, end_va: u64) {
    const PDP_HUGE_PHYS_MASK: u64 = 0x000F_FFFF_C000_0000;
    const REQ_RW: u64 = PTE_PRESENT | PTE_WRITABLE;
    let mut va = start_va;
    while va < end_va {
        let pml4_entry = core::ptr::read_volatile(pml4_table.add(((va >> 39) & 0x1FF) as usize));
        if (pml4_entry & REQ_RW) != REQ_RW {
            va = (va & !(PML4_SPAN - 1))
                .saturating_add(PML4_SPAN)
                .min(end_va);
            continue;
        }
        let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *const u64;
        let pdp_entry = core::ptr::read_volatile(pdp_table.add(((va >> 30) & 0x1FF) as usize));
        let pdp_limit = (va & !(PDPT_SPAN - 1))
            .saturating_add(PDPT_SPAN)
            .min(end_va);
        if (pdp_entry & REQ_RW) != REQ_RW {
            va = pdp_limit;
            continue;
        }
        if (pdp_entry & PTE_HUGE) != 0 {
            let off = va - (va & !(PDPT_SPAN - 1));
            if ((pml4_entry & pdp_entry) & PTE_USER) == 0 {
                if let Some(dst) = (pdp_entry & PDP_HUGE_PHYS_MASK).checked_add(off) {
                    core::ptr::write_bytes(dst as *mut u8, 0, (pdp_limit - va) as usize);
                }
            }
            va = pdp_limit;
            continue;
        }
        let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *const u64;
        let pd_entry = core::ptr::read_volatile(pd_table.add(((va >> 21) & 0x1FF) as usize));
        let pd_limit = (va & !(PD_SPAN - 1)).saturating_add(PD_SPAN).min(end_va);
        if (pd_entry & REQ_RW) != REQ_RW {
            va = pd_limit;
            continue;
        }
        if (pd_entry & PTE_HUGE) != 0 {
            let off = va - (va & !(PD_SPAN - 1));
            if ((pml4_entry & pdp_entry & pd_entry) & PTE_USER) == 0 {
                if let Some(dst) = (pd_entry & PDE_HUGE_PHYS_MASK).checked_add(off) {
                    core::ptr::write_bytes(dst as *mut u8, 0, (pd_limit - va) as usize);
                }
            }
            va = pd_limit;
            continue;
        }
        let pt_table = (pd_entry & PHYS_ADDR_MASK) as *const u64;
        while va < pd_limit {
            let pte = core::ptr::read_volatile(pt_table.add(((va >> 12) & 0x1FF) as usize));
            if (pte & REQ_RW) == REQ_RW {
                let phys = pte & PHYS_ADDR_MASK;
                let user_mapped = ((pml4_entry & pdp_entry & pd_entry & pte) & PTE_USER) != 0;
                if user_mapped {
                    crate::cpu_local::hr_smap_stac();
                    core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE as usize);
                    crate::cpu_local::hr_smap_clac();
                } else {
                    core::ptr::write_bytes(phys as *mut u8, 0, PAGE_SIZE as usize);
                }
            }
            let Some(next) = va.checked_add(PAGE_SIZE) else {
                return;
            };
            va = next;
        }
    }
}

/// Implements `madvise(..., MADV_DONTNEED)` across `PML4[1]` and registered low-4 GiB arenas.
///
/// # Safety
/// `pml4` must be `0` (active `CR3`) or point to a valid 4 KiB root page table.
#[no_mangle]
pub unsafe extern "C" fn hr_madvise_dontneed_pages(pml4: i64, vaddr: u64, len: usize) -> i32 {
    if (vaddr & 0xFFF) != 0 || !is_canonical_lower_range(vaddr, vaddr) {
        return -1;
    }
    if len == 0 {
        return 0;
    }
    let page_sz = PAGE_SIZE as usize;
    let Some(aligned_len) = len.checked_add(page_sz - 1).map(|v| v & !(page_sz - 1)) else {
        return -1;
    };
    let Some(end_va) = vaddr.checked_add(aligned_len as u64) else {
        return -1;
    };
    if !is_canonical_lower_range(vaddr, end_va) {
        return -1;
    }
    let in_low_4g = vaddr < LOW_4GIB_LIMIT && end_va <= LOW_4GIB_LIMIT;
    let in_vma_arena = vaddr >= VMA_PML4_BASE && end_va <= VMA_PML4_END;
    if !in_low_4g && !in_vma_arena {
        return -1;
    }
    let raw_pml4 = if pml4 != 0 {
        pml4
    } else {
        hr_get_active_pml4()
    };
    if raw_pml4 == 0 {
        return -1;
    }
    let pml4_table = raw_pml4 as *mut u64;
    if crate::cpu_local::is_ring3_depth_active()
        && (!is_ring3_user_va_range(vaddr, end_va)
            || !super::hr_check_user_range(pml4_table as i64, vaddr, aligned_len, true, true))
    {
        return -1;
    }
    if in_low_4g && !is_safe_low4g_madvise_range(pml4_table as u64, vaddr, end_va) {
        return -1;
    }

    if in_vma_arena {
        madvise_dontneed_vma(pml4_table, vaddr, end_va);
    } else {
        let lock_flags = pt_spin_lock();
        madvise_dontneed_low4g_locked(pml4_table, vaddr, end_va);
        pt_spin_unlock(lock_flags);
    }
    0
}
