//! Page Table Management, Ring-3 `user_pml4` Isolation, Cross-PML4 Physical-Alias `W^X`,
//! Atomic Frame Refcounting, SMP TLB Shootdowns, ARMv8-A Stage-1 Support, and Ring-3 Execution.

#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_os = "none",
    not(test)
))]
use core::arch::asm;
#[cfg(test)]
use core::sync::atomic::AtomicUsize;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use libhr_common::kernel_layout::MAX_USER_PML4;

pub(crate) mod alias_wx;
mod boot_wx;
mod buddy;
mod elf_ring3;
pub(crate) mod kpti;
#[cfg(target_arch = "x86_64")]
pub(crate) mod kpti_sync;
mod proc_slot;
mod tlb;
mod user_exec;
pub(crate) mod vma;
#[cfg(target_arch = "aarch64")]
mod vma_aarch64;
pub use elf_ring3::hr_ring3_run_elf;
#[cfg(target_arch = "aarch64")]
pub(crate) use tlb::flush_tlb_range_pages;
pub(crate) use tlb::{count_online_cpus, flush_tlb_page};
pub use tlb::{
    hr_ap_ipi_shootdown, hr_broadcast_tlb_flush, hr_tlb_flush_range,
    LAPIC_ICR_SHOOTDOWN_ALL_EXCL_SELF,
};

use alias_wx::{bump_vma_mutation_epoch, release_unmapped_pte_wx_locked, transition_pte_wx_locked};
pub use alias_wx::{
    encode_aarch64_stage1_l3_pte as hr_encode_aarch64_l3_pte, hr_get_vma_mutation_epoch,
    hr_madvise_dontneed_pages, hr_register_low4g_mmap_arena, is_aarch64_desc_rwx,
    is_aarch64_l3_user_accessible, HIGH_HEAP_ARENA_BASE, HIGH_HEAP_ARENA_END,
};
#[cfg(target_arch = "aarch64")]
use alias_wx::{
    encode_aarch64_stage1_l3_pte, AA64_DESC_BLOCK, AA64_DESC_PAGE, AA64_DESC_TYPE_MASK,
    AA64_DESC_VALID, AA64_PHYS_MASK, AA64_SW_GUARD,
};
#[cfg(test)]
use boot_wx::{enforce_boot_wx_with_layout, BootSectionLayout};
pub use boot_wx::{hr_check_user_range, hr_count_rwx_pages, hr_enforce_boot_wx};
pub(crate) use buddy::is_buddy_managed_addr;
pub use buddy::{
    hr_buddy_alloc, hr_buddy_free, hr_buddy_init, hr_buddy_used_frames, BUDDY_MAX_ORDER,
    BUDDY_PHYS_BASE, BUDDY_PHYS_END,
};
#[cfg(test)]
pub(crate) use buddy::{
    reset_buddy_for_test_with_cap, TEST_BUDDY_FREE_SEQ, TEST_LAST_FREE_IPI_SNAPSHOT,
};
pub(crate) use proc_slot::active_proc_slot_for_current_cpu;
#[cfg(target_arch = "x86_64")]
pub(crate) use proc_slot::check_kernel_page_span;
#[cfg(test)]
use proc_slot::{
    consume_armed_proc_jmp_slot, ACTIVE_PROC_SLOT_BY_CPU, PROC_JMP_ARMED, PROC_JMP_BUFS,
    PROC_SLOT_EXIT_CODES,
};
pub use proc_slot::{
    hr_reset_stack_and_jmp, hr_thread_launch, hr_thread_launch_slot, hr_thread_return,
    hr_thread_return_slot, MAX_PROC_JMP_SLOTS, MAX_SMP_CPUS,
};
pub(crate) use user_exec::ring3_blob_exit_unwind;
#[cfg(test)]
use user_exec::stage_and_teardown_ring3_blob_for_test;
#[cfg(all(target_os = "none", target_arch = "aarch64", not(test)))]
pub(crate) use user_exec::sync_aarch64_icache_range;
pub use user_exec::{hr_copy_from_user, hr_copy_to_user, hr_ring3_run_blob, hr_strnlen_user};
pub use vma::{
    hr_protect_pages, hr_set_page_wx, hr_vma_commit_pages, hr_vma_commit_pages_ext,
    hr_vma_unmap_pages, is_canonical_lower_range, prot_to_pte_flags, validate_wx_prot, WxProtError,
    CANONICAL_LOWER_HALF_LIMIT,
};

#[cfg(test)]
mod paging_alias_tests;
#[cfg(test)]
mod paging_tests;

#[cfg_attr(target_arch = "x86_64", no_mangle)]
pub static KERNEL_FS_BASE_SAVED: AtomicU64 = AtomicU64::new(0);

pub(crate) mod mmio_dma;
mod pml4_lifecycle;
#[cfg(all(not(test), target_arch = "x86_64"))]
pub(crate) use pml4_lifecycle::enter_ring3_with_rdi;
#[cfg(target_arch = "aarch64")]
pub use pml4_lifecycle::hr_enter_ring3_with_arg;
pub use pml4_lifecycle::{hr_enter_ring3, hr_fxrstor, hr_fxsave, hr_pml4_create, hr_pml4_destroy};

// ─── Page Table Entry Constants ──────────────────────────────────────────────

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_PWT: u64 = 1 << 3;
pub const PTE_PCD: u64 = 1 << 4;
pub const PTE_HUGE: u64 = 1 << 7;
/// Explicit software marker set ONLY by `hr_protect_pages(..., PROT_NONE)` on a mapped page.
pub const PTE_PROT_NONE: u64 = 1 << 9;
pub const PTE_SW_COMMITTED: u64 = 1 << 10;
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const PTE_SW_NEW_ALLOC: u64 = 1 << 11;
/// Immutable hardware stack guard software marker (bit 52, AVL_HIGH): rejected by `hr_protect_pages`.
pub const PTE_SW_GUARD: u64 = 1 << 52;
pub const PTE_NX: u64 = 1 << 63;

pub const PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;
pub const PDE_HUGE_PHYS_MASK: u64 = 0x000F_FFFF_FFE0_0000;
pub const HUGE_INHERITED_4K_FLAGS_MASK: u64 =
    PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_PWT | PTE_PCD | PTE_NX;

pub const PROT_NONE: i32 = 0x0;
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;

#[cfg(not(target_arch = "aarch64"))]
pub const VMA_PML4_BASE: u64 = 0x0000_0080_0000_0000;
#[cfg(not(target_arch = "aarch64"))]
pub const VMA_PML4_END: u64 = 0x0000_0100_0000_0000;
#[cfg(target_arch = "aarch64")]
pub const VMA_PML4_BASE: u64 = 0x0000_0010_0000_0000;
#[cfg(target_arch = "aarch64")]
pub const VMA_PML4_END: u64 = 0x0000_0040_0000_0000;

#[cfg(not(target_arch = "aarch64"))]
const PD_SPAN: u64 = 1u64 << 21;
pub(crate) const PAGE_SIZE: u64 = 4096;
const MAX_TRACKED_USER_PML4S: usize = MAX_USER_PML4 + MAX_SMP_CPUS;
pub(super) const DESTROY_FREE_BATCH: usize = 64;

pub(super) static KERNEL_PML4: AtomicU64 = AtomicU64::new(0);
static ACTIVE_PML4: AtomicU64 = AtomicU64::new(0);
static LIVE_USER_PML4S: [AtomicU64; MAX_TRACKED_USER_PML4S] =
    [const { AtomicU64::new(0) }; MAX_TRACKED_USER_PML4S];
static PT_LOCK: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub(crate) static TEST_INVLPG_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static TEST_IPI_SHOOTDOWN_COUNT: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static MOCK_ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
#[cfg(test)]
pub(crate) static PAGING_TEST_LOCK: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
const BUDDY_REFCOUNT_SLOTS: usize = (libhr_common::kernel_layout::FRAME_REFCOUNT_MAX_PHYS
    - libhr_common::kernel_layout::FRAME_REFCOUNT_MIN_PHYS)
    / 4096;

#[cfg(test)]
static HOST_FRAME_REFCOUNTS: [AtomicU32; BUDDY_REFCOUNT_SLOTS] =
    [const { AtomicU32::new(0) }; BUDDY_REFCOUNT_SLOTS];

#[cfg(all(not(test), target_arch = "aarch64"))]
static AARCH64_FRAME_REFCOUNTS: [AtomicU32; buddy::BUDDY_TOTAL_FRAMES] =
    [const { AtomicU32::new(0) }; buddy::BUDDY_TOTAL_FRAMES];

#[inline]
pub(crate) unsafe fn frame_refcount_slot_ptr(phys: u64) -> Option<*const AtomicU32> {
    if (phys & (PAGE_SIZE - 1)) != 0 {
        return None;
    }
    let managed = is_buddy_managed_addr(phys);
    let in_hw_pool = (BUDDY_PHYS_BASE..BUDDY_PHYS_END).contains(&phys);
    if !managed && !in_hw_pool {
        return None;
    }
    #[cfg(test)]
    {
        let base = if managed {
            buddy::buddy_base_addr()
        } else {
            BUDDY_PHYS_BASE
        };
        let idx = (((phys - base) >> 12) as usize) & (BUDDY_REFCOUNT_SLOTS - 1);
        Some(HOST_FRAME_REFCOUNTS.as_ptr().add(idx))
    }
    #[cfg(all(not(test), target_arch = "aarch64"))]
    {
        if managed {
            let idx = ((phys - buddy::buddy_base_addr()) >> 12) as usize;
            if idx < buddy::BUDDY_TOTAL_FRAMES {
                return Some(AARCH64_FRAME_REFCOUNTS.as_ptr().add(idx));
            }
        }
        None
    }
    #[cfg(all(not(test), not(target_arch = "aarch64")))]
    {
        let idx = if managed {
            ((phys - buddy::buddy_base_addr()) >> 12) as usize
        } else {
            let min_phys = libhr_common::kernel_layout::FRAME_REFCOUNT_MIN_PHYS as u64;
            let max_phys = libhr_common::kernel_layout::FRAME_REFCOUNT_MAX_PHYS as u64;
            if phys < min_phys || phys >= max_phys {
                return None;
            }
            ((phys - min_phys) >> 12) as usize
        };
        if idx >= libhr_common::kernel_layout::FRAME_REFCOUNT_MAX_ENTRIES {
            return None;
        }
        let raw_addr = libhr_common::kernel_layout::MEM_FRAME_REFCOUNT
            + idx * libhr_common::kernel_layout::FRAME_REFCOUNT_ENTRY_SIZE;
        Some(crate::hw_io::translate_addr(raw_addr as i64) as *const AtomicU32)
    }
}

/// Atomically increments the `AtomicU32` reference count in `MEM_FRAME_REFCOUNT` for a 4 KiB-aligned
/// buddy frame in `[BUDDY_PHYS_BASE, BUDDY_PHYS_END)`. Returns the new count (`>= 1`) or `-1`.
#[no_mangle]
pub extern "C" fn hr_frame_ref_inc(phys: i64) -> i64 {
    if phys <= 0 {
        return -1;
    }
    unsafe {
        let Some(slot_ptr) = frame_refcount_slot_ptr(phys as u64) else {
            return -1;
        };
        let slot = &*slot_ptr;
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(1) else {
                return -1;
            };
            match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return i64::from(next),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Atomically decrements the `AtomicU32` reference count in `MEM_FRAME_REFCOUNT` for a 4 KiB-aligned
/// buddy frame in `[BUDDY_PHYS_BASE, BUDDY_PHYS_END)` without underflowing below `0`.
/// Returns the updated count (`>= 0`) or `-1` on out-of-range/unaligned `phys`.
#[no_mangle]
pub extern "C" fn hr_frame_ref_dec(phys: i64) -> i64 {
    if phys <= 0 {
        return -1;
    }
    unsafe {
        let Some(slot_ptr) = frame_refcount_slot_ptr(phys as u64) else {
            return -1;
        };
        let slot = &*slot_ptr;
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            if cur == 0 {
                return 0;
            }
            match slot.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return i64::from(cur - 1),
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(test)]
#[inline]
pub(crate) unsafe fn frame_refcount_get(phys: u64) -> u32 {
    match frame_refcount_slot_ptr(phys) {
        Some(slot) => (*slot).load(Ordering::Acquire),
        None => 0,
    }
}

#[cfg(test)]
#[inline]
pub(crate) unsafe fn frame_refcount_set(phys: u64, count: u32) {
    if let Some(slot) = frame_refcount_slot_ptr(phys) {
        (*slot).store(count, Ordering::Release);
    }
}

#[inline]
pub(crate) unsafe fn is_frame_shared(phys: u64) -> bool {
    match frame_refcount_slot_ptr(phys) {
        Some(slot) => (*slot).load(Ordering::Acquire) > 1,
        None => false,
    }
}

#[inline]
pub(super) unsafe fn release_frame_ref_should_free(phys: u64) -> bool {
    let Some(slot_ptr) = frame_refcount_slot_ptr(phys) else {
        return true;
    };
    let slot = &*slot_ptr;
    let mut cur = slot.load(Ordering::Acquire);
    loop {
        if cur > 1 {
            match slot.compare_exchange_weak(cur, cur - 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return false,
                Err(actual) => cur = actual,
            }
        } else if cur == 1 {
            match slot.compare_exchange_weak(1, 0, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        } else {
            return true;
        }
    }
}

#[inline]
pub(crate) fn register_live_user_pml4_locked(addr: u64) {
    let phys = addr & PHYS_ADDR_MASK;
    if phys == 0 {
        return;
    }
    let mut empty = None;
    for (i, slot) in LIVE_USER_PML4S.iter().enumerate() {
        let cur = slot.load(Ordering::Relaxed);
        if cur == phys {
            return;
        }
        if empty.is_none() && cur == 0 {
            empty = Some(i);
        }
    }
    if let Some(idx) = empty {
        LIVE_USER_PML4S[idx].store(phys, Ordering::Release);
    }
}

#[inline]
pub(crate) fn unregister_live_user_pml4_locked(addr: u64) {
    let phys = addr & PHYS_ADDR_MASK;
    if phys == 0 {
        return;
    }
    for slot in &LIVE_USER_PML4S {
        if slot.load(Ordering::Relaxed) == phys {
            slot.store(0, Ordering::Release);
        }
    }
}

#[cfg(test)]
pub(crate) fn clear_registered_user_pml4s_for_test() {
    for slot in &LIVE_USER_PML4S {
        slot.store(0, Ordering::Release);
    }
    KERNEL_PML4.store(0, Ordering::Release);
    ACTIVE_PML4.store(0, Ordering::Release);
}

#[inline]
pub(crate) unsafe fn for_each_live_pml4_locked(mut f: impl FnMut(*mut u64)) {
    let k = KERNEL_PML4.load(Ordering::Acquire) & PHYS_ADDR_MASK;
    let a = ACTIVE_PML4.load(Ordering::Acquire) & PHYS_ADDR_MASK;
    if k != 0 {
        f(k as *mut u64);
    }
    if a != 0 && a != k {
        f(a as *mut u64);
    }
    for slot in &LIVE_USER_PML4S {
        let u = slot.load(Ordering::Acquire) & PHYS_ADDR_MASK;
        if u != 0 && u != k && u != a {
            f(u as *mut u64);
        }
    }
}

#[inline(always)]
unsafe fn disable_local_irqs() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    {
        let flags: u64;
        asm!("pushfq; pop {}; cli", out(reg) flags, options(nomem));
        return flags;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    {
        let flags: u64;
        asm!("mrs {}, daif", out(reg) flags, options(nomem));
        asm!("msr daifset, #2", options(nomem, nostack));
        return flags;
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(test)
    )))]
    {
        0
    }
}

#[inline(always)]
unsafe fn restore_local_irqs(flags: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    if (flags & (1 << 9)) != 0 {
        asm!("sti", options(nomem, nostack));
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    if (flags & (1 << 7)) == 0 {
        asm!("msr daifclr, #2", options(nomem, nostack));
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(test)
    )))]
    core::hint::black_box(flags);
}

#[inline(always)]
pub(crate) unsafe fn irq_spin_lock(lock: &AtomicBool) -> u64 {
    loop {
        while lock.load(Ordering::Relaxed) {
            core::hint::spin_loop();
        }
        let flags = disable_local_irqs();
        if !lock.swap(true, Ordering::Acquire) {
            return flags;
        }
        restore_local_irqs(flags);
    }
}

#[inline(always)]
pub(crate) unsafe fn irq_spin_unlock(lock: &AtomicBool, flags: u64) {
    lock.store(false, Ordering::Release);
    restore_local_irqs(flags);
}

#[inline(always)]
pub(crate) unsafe fn pt_spin_lock() -> u64 {
    irq_spin_lock(&PT_LOCK)
}

#[inline(always)]
pub(crate) unsafe fn pt_spin_unlock(flags: u64) {
    irq_spin_unlock(&PT_LOCK, flags)
}

/// Records the clean supervisor `KERNEL_PML4` + `ACTIVE_PML4` and initializes the buddy pool.
///
/// # Safety
/// Caller must pass a valid 4 KiB-aligned supervisor root page-table physical address (or `0`).
#[no_mangle]
pub unsafe extern "C" fn hr_paging_init(pml4_addr: i64) {
    let aligned = (pml4_addr as u64) & PHYS_ADDR_MASK;
    if aligned != 0 {
        KERNEL_PML4.store(aligned, Ordering::Release);
    }
    ACTIVE_PML4.store(aligned, Ordering::Release);
    hr_buddy_init(0);
    bump_vma_mutation_epoch();
    #[cfg(target_arch = "x86_64")]
    kpti::bump_kpti_sync_epoch();
}

/// Switches hardware `CR3` (`x86_64`) or `TTBR0_EL1` (`aarch64`) to `pml4_addr`.
///
/// # Safety
/// Must be called in supervisor mode with a valid 4 KiB-aligned root page-table physical address.
#[no_mangle]
pub unsafe extern "C" fn hr_switch_cr3(pml4_addr: i64) {
    let aligned = (pml4_addr as u64) & PHYS_ADDR_MASK;
    ACTIVE_PML4.store(aligned, Ordering::Release);
    if aligned != 0 && KERNEL_PML4.load(Ordering::Acquire) == 0 {
        KERNEL_PML4.store(aligned, Ordering::Release);
    }
    #[cfg(test)]
    alias_wx::reset_boot_wx_tracking_for_test();
    bump_vma_mutation_epoch();
    #[cfg(target_arch = "x86_64")]
    {
        let local = crate::cpu_local::current_cpu_local_ptr();
        core::ptr::write_volatile(&raw mut (*local).kernel_cr3, aligned);
        let k_root = KERNEL_PML4.load(Ordering::Acquire);
        if aligned == 0 || aligned == k_root {
            core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, 0);
        } else {
            let existing = kpti::lookup_kpti_for_user_pml4(aligned);
            let kpti_cr3 = if existing != 0 {
                let synced = kpti::ensure_kpti_user_pml4(aligned);
                if synced != 0 {
                    synced
                } else {
                    existing
                }
            } else if kpti::kpti_is_active() {
                kpti::ensure_kpti_user_pml4(aligned)
            } else {
                0
            };
            core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, kpti_cr3);
        }
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    asm!("mov cr3, {}", in(reg) aligned, options(nostack, preserves_flags));
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    {
        asm!(
            "dsb ishst",
            "msr ttbr0_el1, {0}",
            "isb",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            in(reg) aligned,
            options(nostack)
        );
    }
}

/// Returns the saved clean supervisor `KERNEL_PML4`, initializing from hardware `CR3`/`TTBR0_EL1`
/// if not yet cached.
#[inline]
pub(crate) unsafe fn clean_kernel_pml4() -> u64 {
    let k = KERNEL_PML4.load(Ordering::Acquire);
    if k != 0 {
        return k;
    }
    let active = hr_get_active_pml4() as u64;
    if active != 0 {
        return match KERNEL_PML4.compare_exchange(0, active, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_prev) => active,
            Err(existing) => existing,
        };
    }
    0
}

/// Returns the active root page-table physical address, falling back to `CR3` / `TTBR0_EL1`.
///
/// # Safety
/// Safe to invoke from kernel mode.
#[no_mangle]
pub unsafe extern "C" fn hr_get_active_pml4() -> i64 {
    let cached = ACTIVE_PML4.load(Ordering::Acquire);
    if cached != 0 {
        return cached as i64;
    }
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    {
        let cr3: u64;
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
        let phys = cr3 & PHYS_ADDR_MASK;
        if phys != 0 {
            ACTIVE_PML4.store(phys, Ordering::Release);
            let _cached_kernel_pml4 =
                match KERNEL_PML4.compare_exchange(0, phys, Ordering::AcqRel, Ordering::Relaxed) {
                    Ok(_prev) => phys,
                    Err(existing) => existing,
                };
        }
        return phys as i64;
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    {
        let ttbr0: u64;
        asm!("mrs {}, ttbr0_el1", out(reg) ttbr0, options(nomem, nostack, preserves_flags));
        let phys = ttbr0 & AA64_PHYS_MASK;
        if phys != 0 {
            ACTIVE_PML4.store(phys, Ordering::Release);
            let _cached_kernel_pml4 =
                match KERNEL_PML4.compare_exchange(0, phys, Ordering::AcqRel, Ordering::Relaxed) {
                    Ok(_prev) => phys,
                    Err(existing) => existing,
                };
        }
        return phys as i64;
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(test)
    )))]
    {
        0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum Status {
    Success = 0,
    AllocationFailed = -1,
    InvalidParam = -2,
}

/// Atomically splits a 2 MiB `PTE_HUGE` PDE into 512 × 4 KiB PTEs while holding `PT_LOCK`.
#[cfg(not(target_arch = "aarch64"))]
pub(crate) unsafe fn split_huge_pde_locked(
    pd_table: *mut u64,
    pd_idx: usize,
    vaddr_2m_base: u64,
) -> Result<*mut u64, Status> {
    let pde = core::ptr::read_volatile(pd_table.add(pd_idx));
    if (pde & PTE_PRESENT) == 0 {
        return Err(Status::InvalidParam);
    }
    if (pde & PTE_HUGE) == 0 {
        return Ok((pde & PHYS_ADDR_MASK) as *mut u64);
    }

    let pt_phys = hr_buddy_alloc(0, 0) as u64;
    if pt_phys == 0 {
        return Err(Status::AllocationFailed);
    }

    let pde_phys = pde & PDE_HUGE_PHYS_MASK;
    let inherited_4k_flags = pde & HUGE_INHERITED_4K_FLAGS_MASK;
    let pt_ptr = pt_phys as *mut u64;
    for i in 0..512usize {
        core::ptr::write_volatile(
            pt_ptr.add(i),
            (pde_phys + (i as u64) * PAGE_SIZE) | inherited_4k_flags,
        );
    }

    core::sync::atomic::fence(Ordering::SeqCst);
    let new_pde = (pt_phys & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | (pde & PTE_USER);
    core::ptr::write_volatile(pd_table.add(pd_idx), new_pde);
    flush_tlb_page(vaddr_2m_base);
    Ok(pt_ptr)
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn ensure_dir_entry_locked(
    table: *mut u64,
    idx: usize,
    want_user: u64,
    buddy_meta: i64,
) -> Result<*mut u64, Status> {
    let mut entry = core::ptr::read_volatile(table.add(idx));
    if (entry & PTE_PRESENT) == 0 {
        let new_table = hr_buddy_alloc(buddy_meta, 0) as u64;
        if new_table == 0 {
            return Err(Status::AllocationFailed);
        }
        core::sync::atomic::fence(Ordering::Release);
        entry = (new_table & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | want_user;
        core::ptr::write_volatile(table.add(idx), entry);
    } else if (entry & PTE_HUGE) != 0 {
        return Err(Status::InvalidParam);
    } else if want_user != 0 && (entry & PTE_USER) == 0 {
        entry |= PTE_USER;
        core::ptr::write_volatile(table.add(idx), entry);
    }
    Ok((entry & PHYS_ADDR_MASK) as *mut u64)
}

#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn ensure_aa64_table_locked(
    table: *mut u64,
    idx: usize,
    buddy_meta: i64,
) -> Result<*mut u64, Status> {
    let entry = core::ptr::read_volatile(table.add(idx));
    if (entry & AA64_DESC_VALID) == 0 {
        let new_table = hr_buddy_alloc(buddy_meta, 0) as u64;
        if new_table == 0 {
            return Err(Status::AllocationFailed);
        }
        core::sync::atomic::fence(Ordering::Release);
        let desc = (new_table & AA64_PHYS_MASK) | AA64_DESC_PAGE;
        core::ptr::write_volatile(table.add(idx), desc);
        return Ok(new_table as *mut u64);
    }
    if (entry & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
        return Err(Status::InvalidParam);
    }
    Ok((entry & AA64_PHYS_MASK) as *mut u64)
}

#[inline]
pub(super) const fn is_canonical_addr(va: u64) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        // T0SZ=25 -> 39-bit lower VA space [0, 512 GiB)
        va < (1u64 << 39)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        ((va as i64) << 16 >> 16) as u64 == va
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) const fn is_canonical_addr_pub(va: u64) -> bool {
    is_canonical_addr(va)
}

/// Maps 4 KiB page `virt -> phys` in `pml4` with strict `W^X` and global cross-PML4
/// `{ writable_count, exec_count }` enforcement across ALL `PML4[0..512]` (and ARMv8-A Stage-1).
///
/// # Safety
/// `pml4` must point to a valid 4 KiB root page table.
#[no_mangle]
pub unsafe extern "C" fn hr_page_map(
    pml4: i64,
    virt: i64,
    phys: i64,
    flags: i64,
    buddy_meta: i64,
) -> i64 {
    let pml4_table = pml4 as *mut u64;
    let vaddr = virt as u64;
    // Never allow mapping virtual page 0 (NULL dereference guard).
    if pml4_table.is_null() || vaddr < PAGE_SIZE || !is_canonical_addr(vaddr) {
        return Status::InvalidParam as i64;
    }
    let raw_flags = flags as u64;
    let phys_aligned = (phys as u64) & PHYS_ADDR_MASK;
    let will_be_writable = (raw_flags & PTE_WRITABLE) != 0;
    let final_flags = if will_be_writable {
        raw_flags | PTE_PRESENT | PTE_NX
    } else {
        raw_flags | PTE_PRESENT
    };
    let will_be_exec = (final_flags & PTE_NX) == 0;

    if will_be_writable && is_frame_shared(phys_aligned) {
        return Status::InvalidParam as i64;
    }

    let lock_flags = pt_spin_lock();
    if will_be_exec && mmio_dma::is_frame_dma_pinned_locked(phys_aligned) {
        pt_spin_unlock(lock_flags);
        return Status::InvalidParam as i64;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let l1_idx = ((vaddr >> 30) & 0x1FF) as usize;
        let l2_idx = ((vaddr >> 21) & 0x1FF) as usize;
        let l3_idx = ((vaddr >> 12) & 0x1FF) as usize;
        let l3_table = match ensure_aa64_table_locked(pml4_table, l1_idx, buddy_meta)
            .and_then(|l2| ensure_aa64_table_locked(l2, l2_idx, buddy_meta))
        {
            Ok(l3) => l3,
            Err(st) => {
                pt_spin_unlock(lock_flags);
                return st as i64;
            }
        };
        let old_l3e = core::ptr::read_volatile(l3_table.add(l3_idx));
        let was_present = (old_l3e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
        let old_phys = if was_present {
            old_l3e & AA64_PHYS_MASK
        } else {
            0
        };
        let was_w = was_present && (old_l3e & alias_wx::AA64_AP_RO_BIT) == 0;
        let was_x = was_present
            && ((old_l3e & alias_wx::AA64_PXN) == 0 || (old_l3e & alias_wx::AA64_UXN) == 0);
        if was_present && (was_x || was_w) {
            core::ptr::write_volatile(l3_table.add(l3_idx), 0);
            flush_tlb_page(vaddr);
        }
        let alias_changed = match transition_pte_wx_locked(
            pml4_table,
            vaddr,
            alias_wx::WxTransition {
                old_phys,
                old_writable: was_w,
                old_exec: was_x,
                new_phys: phys_aligned,
                new_writable: will_be_writable,
                new_exec: will_be_exec,
            },
        ) {
            Ok(c) => c,
            Err(()) => {
                if was_present {
                    core::ptr::write_volatile(l3_table.add(l3_idx), old_l3e);
                    flush_tlb_page(vaddr);
                }
                pt_spin_unlock(lock_flags);
                return Status::InvalidParam as i64;
            }
        };
        let desc = encode_aarch64_stage1_l3_pte(phys_aligned, final_flags);
        core::ptr::write_volatile(l3_table.add(l3_idx), desc);
        flush_tlb_page(vaddr);
        bump_vma_mutation_epoch();
        pt_spin_unlock(lock_flags);
        if (was_present || alias_changed) && count_online_cpus() > 1 {
            hr_ap_ipi_shootdown(vaddr);
        }
        return Status::Success as i64;
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let want_user = raw_flags & PTE_USER;
        let pml4_idx = ((vaddr >> 39) & 0x1FF) as usize;
        let pdp_idx = ((vaddr >> 30) & 0x1FF) as usize;
        let pd_idx = ((vaddr >> 21) & 0x1FF) as usize;
        let pt_idx = ((vaddr >> 12) & 0x1FF) as usize;

        let pd_table = match ensure_dir_entry_locked(pml4_table, pml4_idx, want_user, buddy_meta)
            .and_then(|pdp| ensure_dir_entry_locked(pdp, pdp_idx, want_user, buddy_meta))
        {
            Ok(pd) => pd,
            Err(status) => {
                pt_spin_unlock(lock_flags);
                return status as i64;
            }
        };

        let pd_entry = core::ptr::read_volatile(pd_table.add(pd_idx));
        let pt_res = if (pd_entry & PTE_PRESENT) != 0 && (pd_entry & PTE_HUGE) != 0 {
            split_huge_pde_locked(pd_table, pd_idx, vaddr & !(PD_SPAN - 1))
        } else {
            ensure_dir_entry_locked(pd_table, pd_idx, want_user, buddy_meta)
        };
        let pt_table = match pt_res {
            Ok(pt) => pt,
            Err(status) => {
                pt_spin_unlock(lock_flags);
                return status as i64;
            }
        };
        if want_user != 0 {
            let cur_pde = core::ptr::read_volatile(pd_table.add(pd_idx));
            if (cur_pde & PTE_USER) == 0 {
                core::ptr::write_volatile(pd_table.add(pd_idx), cur_pde | PTE_USER);
            }
        }

        let old_pte = core::ptr::read_volatile(pt_table.add(pt_idx));
        let was_present = (old_pte & PTE_PRESENT) != 0;
        let old_phys = if was_present {
            old_pte & PHYS_ADDR_MASK
        } else {
            0
        };
        let was_writable = was_present && (old_pte & PTE_WRITABLE) != 0;
        let was_exec = was_present && (old_pte & PTE_NX) == 0;

        // Break-before-make across permission flips before updating direct-map aliases.
        if was_present
            && ((was_exec && !will_be_exec)
                || (was_writable && will_be_exec)
                || old_phys != phys_aligned)
        {
            core::ptr::write_volatile(pt_table.add(pt_idx), 0);
            flush_tlb_page(vaddr);
        }

        let alias_changed = match transition_pte_wx_locked(
            pml4_table,
            vaddr,
            alias_wx::WxTransition {
                old_phys,
                old_writable: was_writable,
                old_exec: was_exec,
                new_phys: phys_aligned,
                new_writable: will_be_writable,
                new_exec: will_be_exec,
            },
        ) {
            Ok(changed) => changed,
            Err(()) => {
                if was_present {
                    core::ptr::write_volatile(pt_table.add(pt_idx), old_pte);
                    flush_tlb_page(vaddr);
                }
                pt_spin_unlock(lock_flags);
                return Status::InvalidParam as i64;
            }
        };

        let clean_flags = final_flags & !(PTE_PROT_NONE | PTE_SW_GUARD | PTE_SW_NEW_ALLOC);
        core::ptr::write_volatile(pt_table.add(pt_idx), phys_aligned | clean_flags);
        flush_tlb_page(vaddr);
        bump_vma_mutation_epoch();
        #[cfg(target_arch = "x86_64")]
        kpti_sync::sync_kpti_single_page_locked(pml4 as u64, vaddr);
        pt_spin_unlock(lock_flags);
        if (was_present || alias_changed) && count_online_cpus() > 1 {
            hr_ap_ipi_shootdown(vaddr);
        }
        Status::Success as i64
    }
}

#[cfg(not(target_arch = "aarch64"))]
unsafe fn lookup_or_split_4k_pte_locked(pml4_table: *const u64, va: u64) -> Option<*mut u64> {
    let pml4_entry = core::ptr::read_volatile(pml4_table.add(((va >> 39) & 0x1FF) as usize));
    if (pml4_entry & PTE_PRESENT) == 0 {
        return None;
    }
    let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *const u64;
    let pdp_entry = core::ptr::read_volatile(pdp_table.add(((va >> 30) & 0x1FF) as usize));
    if (pdp_entry & PTE_PRESENT) == 0 || (pdp_entry & PTE_HUGE) != 0 {
        return None;
    }
    let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *mut u64;
    let pd_idx = ((va >> 21) & 0x1FF) as usize;
    let pd_entry = core::ptr::read_volatile(pd_table.add(pd_idx));
    if (pd_entry & PTE_PRESENT) == 0 {
        return None;
    }
    let pt_table = if (pd_entry & PTE_HUGE) != 0 {
        match split_huge_pde_locked(pd_table, pd_idx, va & !(PD_SPAN - 1)) {
            Ok(pt) => pt,
            Err(_status) => return None,
        }
    } else {
        (pd_entry & PHYS_ADDR_MASK) as *mut u64
    };
    Some(pt_table.add(((va >> 12) & 0x1FF) as usize))
}

/// Marks `vaddr` as a non-present `PTE_SW_GUARD` guard page (immune to `hr_protect_pages` remap).
///
/// # Safety
/// `pml4` must be `0` or point to a valid 4 KiB root page table.
#[no_mangle]
pub unsafe extern "C" fn hr_guard_page_set(pml4: i64, vaddr: i64) {
    let va = vaddr as u64;
    if pml4 == 0 || va < PAGE_SIZE || !is_canonical_addr(va) {
        return;
    }
    let lock_flags = pt_spin_lock();

    #[cfg(target_arch = "aarch64")]
    {
        let l1 = pml4 as *mut u64;
        let l1e = core::ptr::read_volatile(l1.add(((va >> 30) & 0x1FF) as usize));
        if (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE {
            let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
            let l2e = core::ptr::read_volatile(l2.add(((va >> 21) & 0x1FF) as usize));
            if (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE {
                let l3 = (l2e & AA64_PHYS_MASK) as *mut u64;
                let slot = l3.add(((va >> 12) & 0x1FF) as usize);
                let old = core::ptr::read_volatile(slot);
                let phys = old & AA64_PHYS_MASK;
                let valid = (old & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE;
                let was_w = valid && (old & alias_wx::AA64_AP_RO_BIT) == 0;
                let was_x =
                    valid && ((old & alias_wx::AA64_PXN) == 0 || (old & alias_wx::AA64_UXN) == 0);
                // Clear VALID (bit 0 = 0) and set AA64_SW_GUARD so any access faults at EL0 & EL1.
                core::ptr::write_volatile(slot, phys | AA64_SW_GUARD);
                flush_tlb_page(va);
                let _wx_released = release_unmapped_pte_wx_locked(l1, va, phys, was_w, was_x);
                bump_vma_mutation_epoch();
                pt_spin_unlock(lock_flags);
                hr_ap_ipi_shootdown(va);
                return;
            }
        }
        pt_spin_unlock(lock_flags);
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        if let Some(pte_slot) = lookup_or_split_4k_pte_locked(pml4 as *const u64, va) {
            let old_pte = core::ptr::read_volatile(pte_slot);
            let old_phys = old_pte & PHYS_ADDR_MASK;
            let was_p = (old_pte & PTE_PRESENT) != 0;
            let was_w = was_p && (old_pte & PTE_WRITABLE) != 0;
            let was_x = was_p && (old_pte & PTE_NX) == 0;
            let preserved = old_pte & (PHYS_ADDR_MASK | PTE_USER | PTE_PWT | PTE_PCD);
            core::ptr::write_volatile(pte_slot, preserved | PTE_SW_GUARD | PTE_NX);
            flush_tlb_page(va);
            let _wx_released =
                release_unmapped_pte_wx_locked(pml4 as *mut u64, va, old_phys, was_w, was_x);
            bump_vma_mutation_epoch();
            #[cfg(target_arch = "x86_64")]
            kpti_sync::sync_kpti_single_page_locked(pml4 as u64, va);
            pt_spin_unlock(lock_flags);
            hr_ap_ipi_shootdown(va);
        } else {
            pt_spin_unlock(lock_flags);
        }
    }
}

/// Returns the leaf descriptor for `vaddr` in `pml4` (or `0` when unmapped/non-canonical).
///
/// # Safety
/// `pml4` must be `0` or point to a valid 4 KiB root page table.
#[no_mangle]
pub unsafe extern "C" fn hr_page_get_pte(pml4: i64, vaddr: u64) -> u64 {
    if pml4 == 0 || !is_canonical_addr(vaddr) {
        return 0;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let l1 = pml4 as *const u64;
        let l1e = core::ptr::read_volatile(l1.add(((vaddr >> 30) & 0x1FF) as usize));
        if (l1e & AA64_DESC_VALID) == 0 {
            return 0;
        }
        if (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
            return l1e;
        }
        let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
        let l2e = core::ptr::read_volatile(l2.add(((vaddr >> 21) & 0x1FF) as usize));
        if (l2e & AA64_DESC_VALID) == 0 {
            return 0;
        }
        if (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_BLOCK {
            return l2e;
        }
        let l3 = (l2e & AA64_PHYS_MASK) as *const u64;
        return core::ptr::read_volatile(l3.add(((vaddr >> 12) & 0x1FF) as usize));
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let pml4_table = pml4 as *const u64;
        let pml4_entry = core::ptr::read_volatile(pml4_table.add(((vaddr >> 39) & 0x1FF) as usize));
        if (pml4_entry & PTE_PRESENT) == 0 {
            return 0;
        }
        let pdp_table = (pml4_entry & PHYS_ADDR_MASK) as *const u64;
        let pdp_entry = core::ptr::read_volatile(pdp_table.add(((vaddr >> 30) & 0x1FF) as usize));
        if (pdp_entry & PTE_PRESENT) == 0 {
            return 0;
        }
        if (pdp_entry & PTE_HUGE) != 0 {
            return pdp_entry;
        }
        let pd_table = (pdp_entry & PHYS_ADDR_MASK) as *const u64;
        let pd_entry = core::ptr::read_volatile(pd_table.add(((vaddr >> 21) & 0x1FF) as usize));
        if (pd_entry & PTE_PRESENT) == 0 {
            return 0;
        }
        if (pd_entry & PTE_HUGE) != 0 {
            return pd_entry;
        }
        let pt_table = (pd_entry & PHYS_ADDR_MASK) as *const u64;
        core::ptr::read_volatile(pt_table.add(((vaddr >> 12) & 0x1FF) as usize))
    }
}

/// Unmaps a single 4 KiB page at `vaddr`, synchronizes SMP TLBs before restoring any direct-map
/// write permission, and decrements global per-frame `{ writable_count, exec_count }`.
///
/// # Safety
/// `pml4` must be `0` or point to a valid 4 KiB root page table.
#[no_mangle]
pub unsafe extern "C" fn hr_page_unmap(pml4: i64, vaddr: u64) {
    if pml4 == 0 || !is_canonical_addr(vaddr) {
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        let lock_flags = pt_spin_lock();
        let l1 = pml4 as *mut u64;
        let mut unmapped: Option<(u64, bool, bool)> = None;
        let l1e = core::ptr::read_volatile(l1.add(((vaddr >> 30) & 0x1FF) as usize));
        if (l1e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE {
            let l2 = (l1e & AA64_PHYS_MASK) as *const u64;
            let l2e = core::ptr::read_volatile(l2.add(((vaddr >> 21) & 0x1FF) as usize));
            if (l2e & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE {
                let l3 = (l2e & AA64_PHYS_MASK) as *mut u64;
                let slot = l3.add(((vaddr >> 12) & 0x1FF) as usize);
                let old = core::ptr::read_volatile(slot);
                core::ptr::write_volatile(slot, 0);
                flush_tlb_page(vaddr);
                if (old & AA64_DESC_TYPE_MASK) == AA64_DESC_PAGE {
                    let was_w = (old & alias_wx::AA64_AP_RO_BIT) == 0;
                    let was_x = (old & alias_wx::AA64_PXN) == 0 || (old & alias_wx::AA64_UXN) == 0;
                    unmapped = Some((old & AA64_PHYS_MASK, was_w, was_x));
                }
                bump_vma_mutation_epoch();
            }
        }
        pt_spin_unlock(lock_flags);
        if let Some((old_phys, was_w, was_x)) = unmapped {
            if count_online_cpus() > 1 {
                hr_ap_ipi_shootdown(vaddr);
            }
            let rel_flags = pt_spin_lock();
            let _wx_released = release_unmapped_pte_wx_locked(l1, vaddr, old_phys, was_w, was_x);
            pt_spin_unlock(rel_flags);
        }
        return;
    }

    #[cfg(not(target_arch = "aarch64"))]
    {
        let lock_flags = pt_spin_lock();
        let mut unmapped: Option<(u64, bool, bool)> = None;
        if let Some(pte_slot) = lookup_or_split_4k_pte_locked(pml4 as *const u64, vaddr) {
            let old_pte = core::ptr::read_volatile(pte_slot);
            core::ptr::write_volatile(pte_slot, 0);
            flush_tlb_page(vaddr);
            if (old_pte & PTE_PRESENT) != 0 {
                let was_w = (old_pte & PTE_WRITABLE) != 0;
                let was_x = (old_pte & PTE_NX) == 0;
                unmapped = Some((old_pte & PHYS_ADDR_MASK, was_w, was_x));
            }
            bump_vma_mutation_epoch();
            #[cfg(target_arch = "x86_64")]
            kpti_sync::sync_kpti_single_page_locked(pml4 as u64, vaddr);
        }
        pt_spin_unlock(lock_flags);
        if let Some((old_phys, was_w, was_x)) = unmapped {
            if count_online_cpus() > 1 {
                hr_ap_ipi_shootdown(vaddr);
            }
            let rel_flags = pt_spin_lock();
            let _wx_released =
                release_unmapped_pte_wx_locked(pml4 as *mut u64, vaddr, old_phys, was_w, was_x);
            pt_spin_unlock(rel_flags);
        }
    }
}
