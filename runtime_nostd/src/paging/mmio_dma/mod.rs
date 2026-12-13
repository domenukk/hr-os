//! High-MMIO (arbitrary 52-bit PCI BAR) supervisor-only higher-half mapping (`PML4[257]` on
//! `x86_64`, `L1[511]` on `aarch64`) and atomic `PT_LOCK`-guarded `PTE_USER`-verified
//! scatter-gather DMA pinning with strict UAF and `W^X` protection.

use alloc::vec::Vec;
#[cfg(all(target_os = "none", not(test)))]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use libhr_common::{
    gpu::{VirtioGpuMemEntry, MAX_RING3_GPU_RESOURCE_BYTES},
    syscall::{Ring3DmaBufInfo, EFAULT, EINVAL, ENOMEM},
};

use super::alias_wx::{is_ring3_user_va_range, restore_buddy_alias_writable_or_count};
#[cfg(target_arch = "aarch64")]
use super::alias_wx::{
    AA64_AF, AA64_AP_EL0_BIT, AA64_AP_RO_BIT, AA64_DESC_BLOCK, AA64_DESC_PAGE, AA64_DESC_TYPE_MASK,
    AA64_DESC_VALID, AA64_PHYS_MASK, AA64_SW_GUARD, AA64_SW_PROT_NONE,
};
#[cfg(all(target_os = "none", not(test), target_arch = "aarch64"))]
use super::alias_wx::{AA64_PXN, AA64_UXN};
use super::buddy::{buddy_base_addr, BUDDY_TOTAL_FRAMES};
use super::{
    buddy::BUDDY_MAX_ORDER, clean_kernel_pml4, frame_refcount_slot_ptr, hr_buddy_alloc,
    hr_buddy_free, hr_page_map, is_buddy_managed_addr, is_canonical_addr, pt_spin_lock,
    pt_spin_unlock, release_frame_ref_should_free, PAGE_SIZE, PTE_NX, PTE_PCD, PTE_PWT, PTE_USER,
    PTE_WRITABLE,
};
#[cfg(all(target_os = "none", not(test)))]
use super::{flush_tlb_page, LIVE_USER_PML4S};
#[cfg(not(target_arch = "aarch64"))]
use super::{
    PDE_HUGE_PHYS_MASK, PHYS_ADDR_MASK, PTE_HUGE, PTE_PRESENT, PTE_PROT_NONE, PTE_SW_GUARD,
};

/// Dedicated supervisor-only higher-half `PML4` slot (`0xFFFF_8080_0000_0000`, 1 GiB via 512 × 2 MiB PDEs).
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const MMIO_HIGHER_HALF_PML4_IDX: usize = 257;
/// Dedicated EL1-only Stage-1 `L1` slot (`511 GiB`, 1 GiB via 512 × 2 MiB Device-nGnRnE blocks).
#[cfg(target_arch = "aarch64")]
pub(crate) const AARCH64_MMIO_L1_IDX: usize = 511;
#[cfg(all(target_os = "none", not(test), not(target_arch = "aarch64")))]
const MMIO_HIGHER_HALF_VA_BASE: u64 = 0xFFFF_8080_0000_0000;
const TWO_MIB: u64 = 2 * 1024 * 1024;
#[cfg(all(target_os = "none", not(test), target_arch = "aarch64"))]
const ONE_GIB: u64 = 1024 * 1024 * 1024;
#[cfg(all(target_os = "none", not(test), not(target_arch = "aarch64")))]
const FOUR_GIB: u64 = 4 * 1024 * 1024 * 1024;
#[cfg(all(target_os = "none", not(test), not(target_arch = "aarch64")))]
const PCI_HOLE_32_START: u64 = 0xC000_0000;
const MMIO_PD_SLOTS: usize = 512;

#[cfg(all(target_os = "none", not(test)))]
#[repr(C, align(4096))]
struct AlignedPageTable([u64; 512]);

#[cfg(all(target_os = "none", not(test), not(target_arch = "aarch64")))]
static mut MMIO_HIGHER_PDPT: AlignedPageTable = AlignedPageTable([0; 512]);
#[cfg(all(target_os = "none", not(test)))]
static mut MMIO_HIGHER_PD: AlignedPageTable = AlignedPageTable([0; 512]);
#[cfg(all(target_os = "none", not(test)))]
static mut MMIO_SLOT_PHYS: [u64; MMIO_PD_SLOTS] = [0; MMIO_PD_SLOTS];
#[cfg(all(target_os = "none", not(test)))]
static MMIO_SLOT_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Zero-allocation O(1) static per-buddy-frame DMA pin counter (never touches `GlobalAlloc` /
/// `BUMP_LOCK` while holding `PT_LOCK`, preventing any `PT_LOCK <-> BUMP_LOCK` AB-BA deadlock).
static DMA_PIN_COUNTS: [AtomicU32; BUDDY_TOTAL_FRAMES] =
    [const { AtomicU32::new(0) }; BUDDY_TOTAL_FRAMES];

#[inline]
unsafe fn buddy_dma_pin_slot(phys: u64) -> Option<&'static AtomicU32> {
    let aligned = phys & !(PAGE_SIZE - 1);
    if !is_buddy_managed_addr(aligned) {
        return None;
    }
    let idx = ((aligned - buddy_base_addr()) >> 12) as usize;
    DMA_PIN_COUNTS.get(idx)
}

/// Returns `true` iff `phys` has at least one active hardware DMA pin. Caller MUST hold `PT_LOCK`.
#[inline]
pub(crate) unsafe fn is_frame_dma_pinned_locked(phys: u64) -> bool {
    buddy_dma_pin_slot(phys).is_some_and(|slot| slot.load(Ordering::Acquire) > 0)
}

unsafe fn dma_pin_table_inc_locked(phys: u64) -> Result<(), i64> {
    let Some(slot) = buddy_dma_pin_slot(phys) else {
        return Err(-EFAULT);
    };
    let cur = slot.load(Ordering::Acquire);
    let next = cur.checked_add(1).ok_or(-ENOMEM)?;
    slot.store(next, Ordering::Release);
    Ok(())
}

unsafe fn dma_pin_table_dec_locked(phys: u64) {
    if let Some(slot) = buddy_dma_pin_slot(phys) {
        let cur = slot.load(Ordering::Acquire);
        if cur > 0 {
            slot.store(cur - 1, Ordering::Release);
        }
    }
}

/// Pins a buddy-managed 4 KiB frame while holding `PT_LOCK`.
///
/// Newly allocated user frames start with `MEM_FRAME_REFCOUNT == 0` (implicit single mapping).
/// Transitioning `0 -> 2` accounts for both the active user PTE and this DMA pin so a subsequent
/// `munmap` decrements `2 -> 1` without freeing the frame while DMA is still attached.
/// Fails closed with `-EFAULT` for untracked/non-buddy physical frames and `-ENOMEM` on overflow.
unsafe fn pin_buddy_frame_locked(phys: u64) -> Result<(), i64> {
    let Some(slot_ptr) = frame_refcount_slot_ptr(phys) else {
        return Err(-EFAULT);
    };
    dma_pin_table_inc_locked(phys)?;
    let slot = &*slot_ptr;
    let mut cur = slot.load(Ordering::Acquire);
    loop {
        let next = if cur == 0 {
            2
        } else {
            match cur.checked_add(1) {
                Some(n) => n,
                None => {
                    dma_pin_table_dec_locked(phys);
                    return Err(-ENOMEM);
                }
            }
        };
        match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(()),
            Err(actual) => cur = actual,
        }
    }
}

/// Returns `true` when `phys` points to a static supervisor-only MMIO page table.
#[inline]
pub(crate) fn is_static_mmio_pd(_phys: u64) -> bool {
    #[cfg(all(target_os = "none", not(test), target_arch = "aarch64"))]
    {
        let pd = (&raw const MMIO_HIGHER_PD) as usize as u64;
        _phys == pd
    }
    #[cfg(not(all(target_os = "none", not(test), target_arch = "aarch64")))]
    {
        false
    }
}

#[cfg(all(target_os = "none", not(test)))]
unsafe fn find_existing_mmio_run_locked(
    start_2m: u64,
    num_2m: usize,
    used: usize,
) -> Option<usize> {
    if num_2m > used {
        return None;
    }
    for base_slot in 0..=(used - num_2m) {
        let mut all_match = true;
        for i in 0..num_2m {
            if MMIO_SLOT_PHYS[base_slot + i] != start_2m + (i as u64) * TWO_MIB {
                all_match = false;
                break;
            }
        }
        if all_match {
            return Some(base_slot);
        }
    }
    None
}

/// Maps `[phys_base, phys_base + byte_len)` with supervisor-only uncacheable non-executable
/// permissions (`!PTE_USER | PTE_NX | PTE_PCD | PTE_PWT`) and returns the mapped kernel virtual
/// base address corresponding to `phys_base`.
///
/// # Safety
/// Caller must execute at supervisor privilege with paging enabled.
pub(crate) unsafe fn map_kernel_mmio_range(phys_base: u64, byte_len: u64) -> Option<u64> {
    if phys_base == 0 || byte_len == 0 {
        return None;
    }
    let raw_end = phys_base.checked_add(byte_len)?;
    let start_2m = phys_base & !(TWO_MIB - 1);
    let end_2m = raw_end
        .checked_add(TWO_MIB - 1)
        .map(|v| v & !(TWO_MIB - 1))?;
    #[cfg(all(target_os = "none", not(test)))]
    let page_off = phys_base - start_2m;
    let num_2m = ((end_2m - start_2m) / TWO_MIB) as usize;
    if num_2m == 0 || num_2m > MMIO_PD_SLOTS {
        return None;
    }

    #[cfg(any(test, not(target_os = "none")))]
    {
        Some(phys_base)
    }

    #[cfg(all(target_os = "none", not(test), target_arch = "aarch64"))]
    {
        if end_2m <= ONE_GIB {
            return Some(phys_base);
        }
        let k_l1 = clean_kernel_pml4() as *mut u64;
        if k_l1.is_null() {
            return None;
        }
        let flags = pt_spin_lock();
        let pd_phys = (&raw const MMIO_HIGHER_PD) as usize as u64;
        let l1e = core::ptr::read_volatile(k_l1.add(AARCH64_MMIO_L1_IDX));
        if (l1e & AA64_DESC_VALID) == 0 {
            let entry = (pd_phys & AA64_PHYS_MASK) | AA64_DESC_PAGE;
            core::ptr::write_volatile(k_l1.add(AARCH64_MMIO_L1_IDX), entry);
            propagate_aa64_mmio_l1e_to_live_user_l1s_locked(entry);
        }
        let used = MMIO_SLOT_COUNT.load(Ordering::Acquire);
        if let Some(base_slot) = find_existing_mmio_run_locked(start_2m, num_2m, used) {
            pt_spin_unlock(flags);
            return Some(
                ((AARCH64_MMIO_L1_IDX as u64) << 30) + (base_slot as u64) * TWO_MIB + page_off,
            );
        }
        if used + num_2m > MMIO_PD_SLOTS {
            pt_spin_unlock(flags);
            return None;
        }
        let pd_ptr = (&raw mut MMIO_HIGHER_PD.0).cast::<u64>();
        for i in 0..num_2m {
            let p = start_2m + (i as u64) * TWO_MIB;
            let desc = (p & AA64_PHYS_MASK) | AA64_DESC_BLOCK | AA64_AF | AA64_PXN | AA64_UXN;
            let slot = used + i;
            core::ptr::write_volatile(pd_ptr.add(slot), desc);
            MMIO_SLOT_PHYS[slot] = p;
            let va = ((AARCH64_MMIO_L1_IDX as u64) << 30) + (slot as u64) * TWO_MIB;
            flush_tlb_page(va);
        }
        MMIO_SLOT_COUNT.store(used + num_2m, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);
        pt_spin_unlock(flags);
        Some(((AARCH64_MMIO_L1_IDX as u64) << 30) + (used as u64) * TWO_MIB + page_off)
    }

    #[cfg(all(target_os = "none", not(test), not(target_arch = "aarch64")))]
    {
        let k_pml4 = clean_kernel_pml4() as *mut u64;
        if k_pml4.is_null() {
            return None;
        }
        let flags = pt_spin_lock();

        if end_2m <= FOUR_GIB {
            let pml4e0 = core::ptr::read_volatile(k_pml4);
            if (pml4e0 & PTE_PRESENT) == 0 {
                pt_spin_unlock(flags);
                return None;
            }
            let k_pdpt = (pml4e0 & PHYS_ADDR_MASK) as *mut u64;
            let mut cur = start_2m;
            while cur < end_2m {
                if cur >= PCI_HOLE_32_START {
                    let pdp_idx = ((cur >> 30) & 0x1FF) as usize;
                    let pd_idx = ((cur >> 21) & 0x1FF) as usize;
                    let pdpte = core::ptr::read_volatile(k_pdpt.add(pdp_idx));
                    if (pdpte & PTE_PRESENT) != 0 && (pdpte & PTE_HUGE) == 0 {
                        let pd_ptr = (pdpte & PHYS_ADDR_MASK) as *mut u64;
                        let existing = core::ptr::read_volatile(pd_ptr.add(pd_idx));
                        if (existing & (PTE_PRESENT | PTE_HUGE)) == (PTE_PRESENT | PTE_HUGE) {
                            let updated = (existing & !PTE_USER) | PTE_NX | PTE_PCD | PTE_PWT;
                            if updated != existing {
                                core::ptr::write_volatile(pd_ptr.add(pd_idx), updated);
                                flush_tlb_page(cur);
                            }
                        }
                    }
                }
                cur = cur.saturating_add(TWO_MIB);
            }
            core::sync::atomic::fence(Ordering::SeqCst);
            pt_spin_unlock(flags);
            return Some(phys_base);
        }

        if ((end_2m - TWO_MIB) & !PDE_HUGE_PHYS_MASK) != 0 {
            pt_spin_unlock(flags);
            return None;
        }

        let pdpt_phys = (&raw const MMIO_HIGHER_PDPT) as usize as u64;
        let pd_phys = (&raw const MMIO_HIGHER_PD) as usize as u64;
        let pdpt_ptr = (&raw mut MMIO_HIGHER_PDPT.0).cast::<u64>();
        if (core::ptr::read_volatile(pdpt_ptr) & PTE_PRESENT) == 0 {
            core::ptr::write_volatile(
                pdpt_ptr,
                (pd_phys & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE,
            );
        }
        let k_pml4e = core::ptr::read_volatile(k_pml4.add(MMIO_HIGHER_HALF_PML4_IDX));
        if (k_pml4e & PTE_PRESENT) == 0 {
            let entry = (pdpt_phys & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE;
            core::ptr::write_volatile(k_pml4.add(MMIO_HIGHER_HALF_PML4_IDX), entry);
            propagate_mmio_pml4e_to_live_user_pml4s_locked(entry);
        }

        let used = MMIO_SLOT_COUNT.load(Ordering::Acquire);
        if let Some(base_slot) = find_existing_mmio_run_locked(start_2m, num_2m, used) {
            pt_spin_unlock(flags);
            return Some(MMIO_HIGHER_HALF_VA_BASE + (base_slot as u64) * TWO_MIB + page_off);
        }

        if used + num_2m > MMIO_PD_SLOTS {
            pt_spin_unlock(flags);
            return None;
        }

        let pd_ptr = (&raw mut MMIO_HIGHER_PD.0).cast::<u64>();
        for i in 0..num_2m {
            let p = start_2m + (i as u64) * TWO_MIB;
            let pde = (p & PDE_HUGE_PHYS_MASK)
                | PTE_PRESENT
                | PTE_WRITABLE
                | PTE_NX
                | PTE_PCD
                | PTE_PWT
                | PTE_HUGE;
            let slot = used + i;
            core::ptr::write_volatile(pd_ptr.add(slot), pde);
            MMIO_SLOT_PHYS[slot] = p;
            flush_tlb_page(MMIO_HIGHER_HALF_VA_BASE + (slot as u64) * TWO_MIB);
        }
        MMIO_SLOT_COUNT.store(used + num_2m, Ordering::Release);
        core::sync::atomic::fence(Ordering::SeqCst);
        pt_spin_unlock(flags);
        Some(MMIO_HIGHER_HALF_VA_BASE + (used as u64) * TWO_MIB + page_off)
    }
}

#[cfg(all(target_os = "none", not(test), target_arch = "aarch64"))]
unsafe fn propagate_aa64_mmio_l1e_to_live_user_l1s_locked(l1e: u64) {
    for slot in &LIVE_USER_PML4S {
        let u_l1 = slot.load(Ordering::Acquire);
        if u_l1 == 0 {
            continue;
        }
        core::ptr::write_volatile((u_l1 as *mut u64).add(AARCH64_MMIO_L1_IDX), l1e);
    }
}

#[cfg(all(target_os = "none", not(test), not(target_arch = "aarch64")))]
unsafe fn propagate_mmio_pml4e_to_live_user_pml4s_locked(pml4e: u64) {
    let clean = pml4e & !PTE_USER;
    for slot in &LIVE_USER_PML4S {
        let u_pml4 = slot.load(Ordering::Acquire);
        if u_pml4 == 0 {
            continue;
        }
        core::ptr::write_volatile((u_pml4 as *mut u64).add(MMIO_HIGHER_HALF_PML4_IDX), clean);
    }
}

/// Atomically walks every page-table level of `pml4` for `page_va` while `PT_LOCK` is held,
/// verifying user accessibility (`PTE_USER` / `AA64_AP_EL0_BIT`), presence (`PTE_PRESENT` /
/// `AA64_DESC_VALID | AA64_AF`), absence of guard/`PROT_NONE` markers, writability when
/// `require_writable` is true, and non-zero physical address.
unsafe fn translate_verified_user_page_locked(
    pml4: i64,
    page_va: u64,
    require_writable: bool,
) -> Option<u64> {
    if pml4 == 0 || page_va < PAGE_SIZE || !is_canonical_addr(page_va) {
        return None;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let l1 = pml4 as *const u64;
        let l1e = core::ptr::read_volatile(l1.add(((page_va >> 30) & 0x1FF) as usize));
        if (l1e & AA64_DESC_VALID) == 0 || (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
            return None;
        }
        let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
        let l2e = core::ptr::read_volatile(l2.add(((page_va >> 21) & 0x1FF) as usize));
        if (l2e & AA64_DESC_VALID) == 0 || (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
            return None;
        }
        let l3 = (l2e & AA64_PHYS_MASK) as *const u64;
        let l3e = core::ptr::read_volatile(l3.add(((page_va >> 12) & 0x1FF) as usize));
        if (l3e & (AA64_SW_GUARD | AA64_SW_PROT_NONE)) != 0 {
            return None;
        }
        if (l3e & AA64_DESC_TYPE_MASK) != AA64_DESC_PAGE
            || (l3e & AA64_AF) == 0
            || (l3e & AA64_AP_EL0_BIT) == 0
        {
            return None;
        }
        if require_writable && (l3e & AA64_AP_RO_BIT) != 0 {
            return None;
        }
        let phys = l3e & AA64_PHYS_MASK;
        (phys != 0).then_some(phys)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let pml4_tbl = pml4 as *const u64;
        let pml4e = core::ptr::read_volatile(pml4_tbl.add(((page_va >> 39) & 0x1FF) as usize));
        if (pml4e & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
            return None;
        }
        if require_writable && (pml4e & PTE_WRITABLE) == 0 {
            return None;
        }
        let pdpt = (pml4e & PHYS_ADDR_MASK) as *const u64;
        let pdpte = core::ptr::read_volatile(pdpt.add(((page_va >> 30) & 0x1FF) as usize));
        if (pdpte & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) || (pdpte & PTE_HUGE) != 0
        {
            return None;
        }
        if require_writable && (pdpte & PTE_WRITABLE) == 0 {
            return None;
        }
        let pd = (pdpte & PHYS_ADDR_MASK) as *const u64;
        let pde = core::ptr::read_volatile(pd.add(((page_va >> 21) & 0x1FF) as usize));
        if (pde & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
            return None;
        }
        if require_writable && (pde & PTE_WRITABLE) == 0 {
            return None;
        }
        if (pde & PTE_HUGE) != 0 {
            let phys = (pde & PDE_HUGE_PHYS_MASK) | (page_va & (TWO_MIB - 1));
            return (phys != 0).then_some(phys);
        }
        let pt = (pde & PHYS_ADDR_MASK) as *const u64;
        let pte = core::ptr::read_volatile(pt.add(((page_va >> 12) & 0x1FF) as usize));
        if (pte & (PTE_SW_GUARD | PTE_PROT_NONE)) != 0 {
            return None;
        }
        if (pte & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
            return None;
        }
        if require_writable && (pte & PTE_WRITABLE) == 0 {
            return None;
        }
        let phys = pte & PHYS_ADDR_MASK;
        (phys != 0).then_some(phys)
    }
}

/// Atomically validates and pins a Ring-3 user virtual address range `[user_va, user_va + byte_len)`
/// under `PT_LOCK`, returning coalesced physical scatter-gather `VirtioGpuMemEntry` segments plus
/// pinned 4 KiB buddy frame addresses.
///
/// Fails closed (`-EFAULT` / `-ENOMEM`) on NULL, non-canonical, supervisor, unmapped, guard,
/// `PROT_NONE`, read-only (when `require_writable`), or non-buddy physical frames, rolling back
/// any partial pins atomically.
///
/// # Safety
/// `pml4` must be a valid root page-table physical address for the calling Ring-3 process.
pub(crate) unsafe fn pin_user_dma_scatter_gather(
    pml4: i64,
    user_va: u64,
    byte_len: usize,
    require_writable: bool,
) -> Result<(Vec<VirtioGpuMemEntry>, Vec<u64>), i64> {
    if pml4 == 0 || user_va == 0 || byte_len == 0 || byte_len > MAX_RING3_GPU_RESOURCE_BYTES {
        return Err(-EINVAL);
    }
    let Some(end_va) = user_va.checked_add(byte_len as u64) else {
        return Err(-EFAULT);
    };
    if !is_ring3_user_va_range(user_va, end_va) {
        return Err(-EFAULT);
    }

    let max_pages = byte_len.div_ceil(PAGE_SIZE as usize) + 1;
    let mut entries: Vec<VirtioGpuMemEntry> = Vec::with_capacity(max_pages);
    let mut pinned_frames: Vec<u64> = Vec::with_capacity(max_pages);

    let lock_flags = pt_spin_lock();
    let mut cur_va = user_va;
    let mut fail_err: Option<i64> = None;

    while cur_va < end_va {
        let page_va = cur_va & !(PAGE_SIZE - 1);
        let page_off = cur_va - page_va;
        let chunk_len = ((PAGE_SIZE - page_off).min(end_va - cur_va)) as u32;

        let Some(phys_page) = translate_verified_user_page_locked(pml4, page_va, require_writable)
        else {
            fail_err = Some(-EFAULT);
            break;
        };

        if let Err(err) = pin_buddy_frame_locked(phys_page) {
            fail_err = Some(err);
            break;
        }
        pinned_frames.push(phys_page);

        let seg_phys = phys_page + page_off;
        if let Some(last) = entries.last_mut() {
            let last_end = last.addr.checked_add(u64::from(last.length));
            let merged_len = last.length.checked_add(chunk_len);
            if last_end == Some(seg_phys) && merged_len.is_some() {
                last.length += chunk_len;
            } else {
                entries.push(VirtioGpuMemEntry {
                    addr: seg_phys,
                    length: chunk_len,
                    padding: 0,
                });
            }
        } else {
            entries.push(VirtioGpuMemEntry {
                addr: seg_phys,
                length: chunk_len,
                padding: 0,
            });
        }
        cur_va += u64::from(chunk_len);
    }

    if let Some(err) = fail_err {
        for &phys in &pinned_frames {
            dma_pin_table_dec_locked(phys);
            // The user PTE mapping is still live under `PT_LOCK`, so `release_frame_ref_should_free`
            // strictly transitions `2 -> 1` (or `n -> n-1`) without freeing.
            let should_free = release_frame_ref_should_free(phys);
            debug_assert!(!should_free);
        }
        pt_spin_unlock(lock_flags);
        return Err(err);
    }

    pt_spin_unlock(lock_flags);
    Ok((entries, pinned_frames))
}

/// Releases DMA pins acquired by [`pin_user_dma_scatter_gather`], freeing any frame whose user
/// mapping was already torn down (`munmap` / `hr_pml4_destroy`) once the final DMA pin drops.
pub(crate) fn unpin_dma_frames(frames: &[u64]) {
    if frames.is_empty() {
        return;
    }
    // Pre-allocate outside `PT_LOCK` so pushing inside `PT_LOCK` never touches `BUMP_LOCK`.
    let mut to_free: Vec<u64> = Vec::with_capacity(frames.len());
    // SAFETY: Serialized under `PT_LOCK`; frees occur strictly after releasing `PT_LOCK`.
    unsafe {
        let lock_flags = pt_spin_lock();
        let k_pml4 = clean_kernel_pml4() as *mut u64;
        for &phys in frames {
            dma_pin_table_dec_locked(phys);
            if release_frame_ref_should_free(phys) {
                if !k_pml4.is_null() {
                    let _alias_restored = restore_buddy_alias_writable_or_count(k_pml4, phys);
                }
                to_free.push(phys);
            }
        }
        pt_spin_unlock(lock_flags);
        for phys in to_free {
            hr_buddy_free(0, phys as i64, 0);
        }
    }
}

#[cfg(target_arch = "aarch64")]
const USER_DEV_MMIO_VA_BASE: u64 = 0x0000_0048_0000_0000;
#[cfg(not(target_arch = "aarch64"))]
const USER_DEV_MMIO_VA_BASE: u64 = 0x0000_007E_0000_0000;
#[cfg(target_arch = "aarch64")]
const USER_DMA_VA_BASE: u64 = 0x0000_004C_0000_0000;
#[cfg(not(target_arch = "aarch64"))]
const USER_DMA_VA_BASE: u64 = 0x0000_007E_4000_0000;
#[cfg(target_arch = "aarch64")]
const USER_GPU_SHM_VA_BASE: u64 = 0x0000_0050_0000_0000;
#[cfg(not(target_arch = "aarch64"))]
const USER_GPU_SHM_VA_BASE: u64 = 0x0000_007E_8000_0000;
const USER_DEV_VA_LIMIT_SPAN: u64 = 0x4000_0000; // 1 GiB window each
const MAX_USER_DMA_ALLOC_BYTES: usize = (PAGE_SIZE as usize) << BUDDY_MAX_ORDER;

#[inline]
pub(crate) fn is_user_dev_mmio_va(va: u64) -> bool {
    (va >= USER_DEV_MMIO_VA_BASE && va < USER_DEV_MMIO_VA_BASE + USER_DEV_VA_LIMIT_SPAN)
        || (va >= USER_GPU_SHM_VA_BASE && va < USER_GPU_SHM_VA_BASE + USER_DEV_VA_LIMIT_SPAN)
}

#[inline]
pub(crate) fn overlaps_user_dev_mmio_va(start_va: u64, end_va: u64) -> bool {
    (start_va < USER_DEV_MMIO_VA_BASE + USER_DEV_VA_LIMIT_SPAN && end_va > USER_DEV_MMIO_VA_BASE)
        || (start_va < USER_GPU_SHM_VA_BASE + USER_DEV_VA_LIMIT_SPAN
            && end_va > USER_GPU_SHM_VA_BASE)
}

/// Unmaps a previously mapped user Device MMIO range on partial-failure rollback.
///
/// # Safety
/// `pml4` must be a valid root page table for the calling Ring-3 / EL0t process.
pub(crate) unsafe fn unmap_user_mmio_range(pml4: i64, user_va: u64, byte_len: u64) {
    if pml4 == 0 || user_va == 0 || byte_len == 0 {
        return;
    }
    let start_pg = user_va & !(PAGE_SIZE - 1);
    let Some(raw_end) = user_va.checked_add(byte_len) else {
        return;
    };
    let end_pg = raw_end
        .checked_add(PAGE_SIZE - 1)
        .map_or(raw_end, |v| v & !(PAGE_SIZE - 1));
    let mut cur = start_pg;
    while cur < end_pg {
        super::hr_page_unmap(pml4, cur);
        cur += PAGE_SIZE;
    }
}

/// Hardware IOMMU (Intel VT-d / ARM SMMUv3) isolation state for userspace PCI DMA.
/// Fail-closed (`false`) until a real hardware translation domain is programmed.
static HW_IOMMU_DOMAIN_ENFORCED: AtomicBool = AtomicBool::new(false);

/// Returns `true` iff a real hardware IOMMU domain isolates userspace PCI DMA transactions.
#[inline]
pub fn is_hw_iommu_enforced() -> bool {
    HW_IOMMU_DOMAIN_ENFORCED.load(Ordering::Acquire)
}

/// Overrides [`HW_IOMMU_DOMAIN_ENFORCED`] inside host unit tests.
#[cfg(test)]
pub(crate) fn set_hw_iommu_enforced_for_test(enforced: bool) {
    HW_IOMMU_DOMAIN_ENFORCED.store(enforced, Ordering::Release);
}

struct UserVaPool {
    base: u64,
    limit: u64,
    next_off: u64,
    free_spans: Vec<(u64, u64)>,
}

impl UserVaPool {
    const fn new(base: u64, limit: u64) -> Self {
        Self {
            base,
            limit,
            next_off: 0,
            free_spans: Vec::new(),
        }
    }

    fn alloc(&mut self, span: u64) -> Option<u64> {
        if span == 0 || span > self.limit {
            return None;
        }
        let mut best_idx: Option<usize> = None;
        for (i, &(_va, len)) in self.free_spans.iter().enumerate() {
            if len >= span && best_idx.is_none_or(|bi| len < self.free_spans[bi].1) {
                best_idx = Some(i);
            }
        }
        if let Some(idx) = best_idx {
            let (va, len) = self.free_spans[idx];
            if len == span {
                self.free_spans.remove(idx);
            } else {
                self.free_spans[idx] = (va + span, len - span);
            }
            return Some(va);
        }
        let end = self.next_off.checked_add(span)?;
        if end > self.limit {
            return None;
        }
        let va = self.base + self.next_off;
        self.next_off = end;
        Some(va)
    }

    fn free(&mut self, va: u64, span: u64) {
        if span == 0 || va < self.base {
            return;
        }
        let Some(end) = va.checked_add(span) else {
            return;
        };
        if end > self.base + self.limit {
            return;
        }
        let pos = self.free_spans.partition_point(|&(start, _)| start < va);
        self.free_spans.insert(pos, (va, span));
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
            if last_s + last_l == self.base + self.next_off {
                self.next_off = last_s - self.base;
                self.free_spans.truncate(self.free_spans.len() - 1);
            } else {
                break;
            }
        }
    }
}

struct UserDmaAllocEntry {
    pid: u64,
    va: u64,
    len: u64,
    frames: Vec<u64>,
}

struct UserMmioMapEntry {
    pid: u64,
    va: u64,
    len: u64,
}

struct UserDmaState {
    mmio_pool: UserVaPool,
    dma_pool: UserVaPool,
    shm_pool: UserVaPool,
    dma_allocs: Vec<UserDmaAllocEntry>,
    mmio_maps: Vec<UserMmioMapEntry>,
    shm_maps: Vec<UserMmioMapEntry>,
}

static USER_DMA_LOCK: AtomicBool = AtomicBool::new(false);
static mut USER_DMA_STATE: UserDmaState = UserDmaState {
    mmio_pool: UserVaPool::new(USER_DEV_MMIO_VA_BASE, USER_DEV_VA_LIMIT_SPAN),
    dma_pool: UserVaPool::new(USER_DMA_VA_BASE, USER_DEV_VA_LIMIT_SPAN),
    shm_pool: UserVaPool::new(USER_GPU_SHM_VA_BASE, USER_DEV_VA_LIMIT_SPAN),
    dma_allocs: Vec::new(),
    mmio_maps: Vec::new(),
    shm_maps: Vec::new(),
};

fn with_user_dma_state<R>(f: impl FnOnce(&mut UserDmaState) -> R) -> R {
    while let Err(_held) =
        USER_DMA_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
    {
        core::hint::spin_loop();
    }
    // SAFETY: Serialized exclusively by `USER_DMA_LOCK`.
    let res = f(unsafe { crate::static_mut(&raw mut USER_DMA_STATE) });
    USER_DMA_LOCK.store(false, Ordering::Release);
    res
}

/// Maps `[phys_base, phys_base + byte_len)` into `pml4` with unprivileged Device-nGnRnE / UC
/// non-executable permissions (`PTE_USER | PTE_WRITABLE | PTE_NX | PTE_PCD | PTE_PWT`) for a
/// capability-authorized userspace driver, returning the user virtual address for `phys_base`.
///
/// # Safety
/// `pml4` must be a valid root page table for the calling Ring-3 / EL0t process `pid`.
pub(crate) unsafe fn map_user_device_mmio(
    pid: u64,
    pml4: i64,
    phys_base: u64,
    byte_len: u64,
) -> Result<u64, i64> {
    if pid == 0 || pml4 == 0 || phys_base == 0 || byte_len == 0 {
        return Err(-EINVAL);
    }
    let raw_end = phys_base.checked_add(byte_len).ok_or(-EINVAL)?;
    let start_pg = phys_base & !(PAGE_SIZE - 1);
    let end_pg = raw_end
        .checked_add(PAGE_SIZE - 1)
        .map(|v| v & !(PAGE_SIZE - 1))
        .ok_or(-EINVAL)?;
    let span = end_pg.saturating_sub(start_pg);
    let page_off = phys_base - start_pg;
    let Some(va_base) = with_user_dma_state(|st| st.mmio_pool.alloc(span)) else {
        return Err(-ENOMEM);
    };
    let flags = (PTE_USER | PTE_WRITABLE | PTE_NX | PTE_PCD | PTE_PWT) as i64;
    let mut off = 0u64;
    while off < span {
        if hr_page_map(
            pml4,
            (va_base + off) as i64,
            (start_pg + off) as i64,
            flags,
            0,
        ) != 0
        {
            if off > 0 {
                unmap_user_mmio_range(pml4, va_base, off);
            }
            with_user_dma_state(|st| st.mmio_pool.free(va_base, span));
            return Err(-ENOMEM);
        }
        off += PAGE_SIZE;
    }
    with_user_dma_state(|st| {
        st.mmio_maps.push(UserMmioMapEntry {
            pid,
            va: va_base,
            len: span,
        });
    });
    Ok(va_base + page_off)
}

/// Rolls back a single user Device MMIO mapping for `pid`, unmapping PTEs and reclaiming its VA.
///
/// # Safety
/// `pml4` must be the root page table for `pid` into which `user_va` was mapped.
pub(crate) unsafe fn rollback_user_mmio_map(pid: u64, pml4: i64, user_va: u64, byte_len: u64) {
    unmap_user_mmio_range(pml4, user_va, byte_len);
    let start_pg = user_va & !(PAGE_SIZE - 1);
    with_user_dma_state(|st| {
        if let Some(pos) = st
            .mmio_maps
            .iter()
            .rposition(|ent| ent.pid == pid && ent.va == start_pg)
        {
            let ent = st.mmio_maps.swap_remove(pos);
            st.mmio_pool.free(ent.va, ent.len);
        }
    });
}

/// Maps `[phys_base, phys_base + byte_len)` from the VirtIO-GPU PCI SHM aperture into `pml4`
/// with non-executable user RW permissions (`PTE_USER | PTE_WRITABLE | PTE_NX`, adding
/// `PTE_PCD | PTE_PWT` only when `!cacheable`), returning the mapped user VA.
///
/// # Safety
/// `pml4` must be a valid root page table for `pid` (or `0` only inside host `#[cfg(test)]`).
pub(crate) unsafe fn map_user_gpu_shm_blob(
    pid: u64,
    pml4: i64,
    phys_base: u64,
    byte_len: u64,
    cacheable: bool,
) -> Result<u64, i64> {
    if pid == 0 || phys_base == 0 || byte_len == 0 || (phys_base & (PAGE_SIZE - 1)) != 0 {
        return Err(-EINVAL);
    }
    let span = byte_len
        .checked_add(PAGE_SIZE - 1)
        .map(|v| v & !(PAGE_SIZE - 1))
        .ok_or(-EINVAL)?;
    #[cfg(test)]
    if pml4 == 0 {
        return Ok(phys_base);
    }
    if pml4 == 0 {
        return Err(-EINVAL);
    }
    let Some(va_base) = with_user_dma_state(|st| st.shm_pool.alloc(span)) else {
        return Err(-ENOMEM);
    };
    let mut pte_bits = PTE_USER | PTE_WRITABLE | PTE_NX;
    if !cacheable {
        pte_bits |= PTE_PCD | PTE_PWT;
    }
    let flags = pte_bits as i64;
    let mut off = 0u64;
    while off < span {
        let map_rc = hr_page_map(
            pml4,
            (va_base + off) as i64,
            (phys_base + off) as i64,
            flags,
            0,
        );
        if map_rc != 0 {
            if off > 0 {
                unmap_user_mmio_range(pml4, va_base, off);
            }
            with_user_dma_state(|st| st.shm_pool.free(va_base, span));
            return Err(if map_rc == super::Status::InvalidParam as i64 {
                -EINVAL
            } else {
                -ENOMEM
            });
        }
        off += PAGE_SIZE;
    }
    with_user_dma_state(|st| {
        st.shm_maps.push(UserMmioMapEntry {
            pid,
            va: va_base,
            len: span,
        });
    });
    Ok(va_base)
}

/// Unmaps a previously mapped VirtIO-GPU SHM blob user VA range and reclaims its VA span.
///
/// # Safety
/// `pml4` must be the root page table for `pid` into which `user_va` was mapped (or `0` in `#[cfg(test)]`).
pub(crate) unsafe fn unmap_user_gpu_shm_blob(pid: u64, pml4: i64, user_va: u64, byte_len: u64) {
    if pml4 != 0 {
        unmap_user_mmio_range(pml4, user_va, byte_len);
    }
    let start_pg = user_va & !(PAGE_SIZE - 1);
    with_user_dma_state(|st| {
        if let Some(pos) = st
            .shm_maps
            .iter()
            .rposition(|ent| ent.pid == pid && ent.va == start_pg)
        {
            let ent = st.shm_maps.swap_remove(pos);
            st.shm_pool.free(ent.va, ent.len);
        }
    });
}

/// Drops both the already-unmapped user-PTE ref and the DMA pin for `frames`, freeing any
/// frame whose refcount reaches zero strictly after releasing `PT_LOCK`.
///
/// # Safety
/// Every frame in `frames` must have been previously unmapped via `hr_page_unmap` (which does not
/// decrement `MEM_FRAME_REFCOUNT`) and pinned once via `pin_buddy_frame_locked`.
unsafe fn release_unmapped_dma_frames(frames: &[u64]) {
    if frames.is_empty() {
        return;
    }
    // Pre-allocate outside `PT_LOCK` so `Vec::with_capacity` never takes `BUMP_LOCK` under `PT_LOCK`.
    let mut to_free = Vec::with_capacity(frames.len());
    let lock_flags = pt_spin_lock();
    let k_pml4 = clean_kernel_pml4() as *mut u64;
    for &phys in frames {
        dma_pin_table_dec_locked(phys);
        let _user_ref_freed = release_frame_ref_should_free(phys);
        if release_frame_ref_should_free(phys) {
            if !k_pml4.is_null() {
                let _alias_restored = restore_buddy_alias_writable_or_count(k_pml4, phys);
            }
            to_free.push(phys);
        }
    }
    pt_spin_unlock(lock_flags);
    for phys in to_free {
        hr_buddy_free(0, phys as i64, 0);
    }
}

/// Allocates a physically contiguous, zeroed, DMA-pinned buffer for a capability-authorized
/// userspace driver (`HROS_SYS_DMA_ALLOC`), mapping it RW-NX into `pml4` and recording it for
/// automatic unpin+free on process exit via [`cleanup_user_dma_pid`].
///
/// # Safety
/// `pml4` must be a valid root page table for `pid`.
pub(crate) unsafe fn alloc_user_dma_contiguous(
    pid: u64,
    pml4: i64,
    byte_len: usize,
) -> Result<Ring3DmaBufInfo, i64> {
    if pml4 == 0 || byte_len == 0 || byte_len > MAX_USER_DMA_ALLOC_BYTES {
        return Err(-EINVAL);
    }
    let pages_needed = byte_len.div_ceil(PAGE_SIZE as usize);
    let pow2_pages = pages_needed.next_power_of_two();
    let order = pow2_pages.trailing_zeros() as usize;
    if order > BUDDY_MAX_ORDER {
        return Err(-EINVAL);
    }
    let alloc_bytes = pow2_pages * (PAGE_SIZE as usize);
    let phys_base = hr_buddy_alloc(0, order as i64) as u64;
    if phys_base == 0 {
        return Err(-ENOMEM);
    }
    core::ptr::write_bytes(phys_base as *mut u8, 0, alloc_bytes);

    let Some(user_va) = with_user_dma_state(|st| st.dma_pool.alloc(alloc_bytes as u64)) else {
        hr_buddy_free(0, phys_base as i64, order as i64);
        return Err(-ENOMEM);
    };
    let flags = (PTE_USER | PTE_WRITABLE | PTE_NX) as i64;
    let mut frames = Vec::with_capacity(pow2_pages);
    for i in 0..pow2_pages {
        let p = phys_base + (i as u64) * PAGE_SIZE;
        let v = user_va + (i as u64) * PAGE_SIZE;
        if hr_page_map(pml4, v as i64, p as i64, flags, 0) != 0 {
            if i > 0 {
                unmap_user_mmio_range(pml4, user_va, (i as u64) * PAGE_SIZE);
            }
            with_user_dma_state(|st| st.dma_pool.free(user_va, alloc_bytes as u64));
            release_unmapped_dma_frames(&frames);
            for j in i..pow2_pages {
                hr_buddy_free(0, (phys_base + (j as u64) * PAGE_SIZE) as i64, 0);
            }
            return Err(-ENOMEM);
        }
        let lock_flags = pt_spin_lock();
        let pin_res = pin_buddy_frame_locked(p);
        pt_spin_unlock(lock_flags);
        if let Err(err) = pin_res {
            unmap_user_mmio_range(pml4, user_va, ((i + 1) as u64) * PAGE_SIZE);
            with_user_dma_state(|st| st.dma_pool.free(user_va, alloc_bytes as u64));
            release_unmapped_dma_frames(&frames);
            for j in i..pow2_pages {
                hr_buddy_free(0, (phys_base + (j as u64) * PAGE_SIZE) as i64, 0);
            }
            return Err(err);
        }
        frames.push(p);
    }
    with_user_dma_state(|st| {
        st.dma_allocs.push(UserDmaAllocEntry {
            pid,
            va: user_va,
            len: alloc_bytes as u64,
            frames,
        });
    });
    Ok(Ring3DmaBufInfo {
        user_va,
        phys_addr: phys_base,
        byte_len: alloc_bytes as u64,
    })
}

/// Rolls back a single `HROS_SYS_DMA_ALLOC` allocation if copying `Ring3DmaBufInfo` back to user
/// space faults (`-EFAULT`), unmapping the VA range, reclaiming its VA span, dropping the pin,
/// and freeing buddy frames.
///
/// # Safety
/// `pml4` must be the root page table for `pid` into which `info` was mapped.
pub(crate) unsafe fn rollback_user_dma_alloc(pid: u64, pml4: i64, info: Ring3DmaBufInfo) {
    unmap_user_mmio_range(pml4, info.user_va, info.byte_len);
    let mut removed: Option<Vec<u64>> = None;
    with_user_dma_state(|st| {
        if let Some(pos) = st
            .dma_allocs
            .iter()
            .rposition(|ent| ent.pid == pid && ent.frames.first().copied() == Some(info.phys_addr))
        {
            let ent = st.dma_allocs.swap_remove(pos);
            st.dma_pool.free(ent.va, ent.len);
            removed = Some(ent.frames);
        }
    });
    if let Some(frames) = removed {
        release_unmapped_dma_frames(&frames);
    }
}

/// Releases all `HROS_SYS_DMA_ALLOC` pins and reclaims both `USER_DMA_VA` and `USER_MMIO_VA`
/// spans owned by `pid` on process exit or fault teardown.
pub(crate) fn cleanup_user_dma_pid(pid: u64) {
    let mut released: Vec<Vec<u64>> = Vec::new();
    with_user_dma_state(|st| {
        let mut i = 0usize;
        while i < st.dma_allocs.len() {
            if st.dma_allocs[i].pid == pid {
                let ent = st.dma_allocs.swap_remove(i);
                st.dma_pool.free(ent.va, ent.len);
                released.push(ent.frames);
            } else {
                i += 1;
            }
        }
        let mut j = 0usize;
        while j < st.mmio_maps.len() {
            if st.mmio_maps[j].pid == pid {
                let ent = st.mmio_maps.swap_remove(j);
                st.mmio_pool.free(ent.va, ent.len);
            } else {
                j += 1;
            }
        }
        let mut k = 0usize;
        while k < st.shm_maps.len() {
            if st.shm_maps[k].pid == pid {
                let ent = st.shm_maps.swap_remove(k);
                st.shm_pool.free(ent.va, ent.len);
            } else {
                k += 1;
            }
        }
    });
    for frames in released {
        unpin_dma_frames(&frames);
    }
}

#[cfg(test)]
mod tests;
