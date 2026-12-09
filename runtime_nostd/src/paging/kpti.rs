//! Genuine `x86_64` Kernel Page Table Isolation (KPTI) shadow user `PML4` management.
//!
//! Each Ring-3 address space (`user_pml4`) owns a minimal KPTI shadow root (`user_kpti_cr3`)
//! loaded into hardware `CR3` immediately before `swapgs; iretq` / `swapgs; sysretq` and
//! switched back to full `kernel_cr3` immediately after `swapgs` on every Ring-3 -> Ring-0
//! `syscall`, `int 0x80`, hardware IRQ, synchronous exception, `NMI`, `#DF`, and `#MC` entry.
//!
//! `user_kpti_cr3` maps:
//! - All `PTE_USER` mappings of the process (`PML4[1..256]`, `PDPT[4..512]` excluding static
//!   supervisor MMIO PDs, and all `PTE_USER` leaf 4 KiB pages in `PDPT[0..4]`), and
//! - ONLY the minimal supervisor entry/trampoline pages (`syscall_asm_entry`..`kpti_trampoline_code_end`,
//!   IDT & ISR stub code pages, live GDT/TSS, `CPU_LOCALS`, and non-guard IST/entry stack pages)
//!   with `!PTE_USER` and `!PTE_GLOBAL`.
//!
//! Kernel heap (`0x7000_0000..0xBD00_0000`), fixed microkernel tables (`[8 MiB..26 MiB)`),
//! kernel `.data`/`.bss` secrets, and MMIO (`0xC000_0000..0x1_0000_0000`) remain strictly
//! **unmapped (`PTE_PRESENT == 0`)** while executing in Ring 3.

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
use core::arch::asm;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::AtomicU64;
#[cfg(any(target_arch = "x86_64", test))]
use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_arch = "x86_64")]
use libhr_common::kernel_layout::{
    KERNEL_TABLE_WINDOW_END, KERNEL_TABLE_WINDOW_START, MAX_USER_PML4, MEM_PROC_TABLE,
};

#[cfg(target_arch = "x86_64")]
use super::{
    alias_wx::{HIGH_HEAP_ARENA_BASE, HIGH_HEAP_ARENA_END},
    clean_kernel_pml4, hr_buddy_alloc, hr_buddy_free, hr_page_get_pte, is_buddy_managed_addr,
    mmio_dma::is_static_mmio_pd,
    pt_spin_lock, pt_spin_unlock, BUDDY_PHYS_BASE, BUDDY_PHYS_END, MAX_SMP_CPUS, PAGE_SIZE,
    PDE_HUGE_PHYS_MASK, PHYS_ADDR_MASK, PTE_HUGE, PTE_NX, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
};

/// Architectural x86_64 Global TLB page flag (bit 8) — strictly stripped on all KPTI shadow PTEs.
#[cfg(target_arch = "x86_64")]
pub const PTE_GLOBAL: u64 = 1 << 8;

#[cfg(target_arch = "x86_64")]
const MMIO_32_START: u64 = 0xC000_0000;
#[cfg(target_arch = "x86_64")]
const LAPIC_MMIO_PROBE_VA: u64 = 0xFEE0_0000;
#[cfg(target_arch = "x86_64")]
const MAX_KPTI_SLOTS: usize = MAX_USER_PML4 + MAX_SMP_CPUS;

#[cfg(target_arch = "x86_64")]
static KPTI_SYNC_EPOCH: AtomicU64 = AtomicU64::new(1);

/// Monotonic epoch bumped ONLY when a KPTI shadow table needs resynchronization (low-4 GiB user
/// mappings or a newly present/user `PML4[1..256]` / `PDPT[4..512]` root entry).
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn kpti_sync_epoch() -> u64 {
    KPTI_SYNC_EPOCH.load(Ordering::Acquire)
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) fn bump_kpti_sync_epoch() {
    KPTI_SYNC_EPOCH.fetch_add(1, Ordering::AcqRel);
}

#[cfg(any(target_arch = "x86_64", test))]
static KPTI_INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Returns `true` iff `x86_64` KPTI shadow page-table isolation has been initialized and
/// verified against live hardware tables.
#[cfg(any(target_arch = "x86_64", test))]
#[inline]
pub(crate) fn kpti_is_active() -> bool {
    KPTI_INITIALIZED.load(Ordering::Acquire)
}

#[cfg(test)]
#[inline]
pub(crate) fn reset_kpti_for_test() {
    KPTI_INITIALIZED.store(false, Ordering::Release);
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
core::arch::global_asm!(".weak syscall_asm_entry", ".weak kpti_trampoline_code_end",);

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
extern "C" {
    #[linkage = "weak"]
    static syscall_asm_entry: *const u8;
    #[linkage = "weak"]
    static kpti_trampoline_code_end: *const u8;
}

/// Returns the linked address of `syscall_asm_entry` in `boot/boot.s` (`0` if unlinked).
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
#[inline]
pub(crate) unsafe fn syscall_asm_entry_addr() -> u64 {
    core::ptr::read_volatile(&raw const syscall_asm_entry) as usize as u64
}

#[cfg(target_arch = "x86_64")]
pub(super) struct KptiShadowSlot {
    pub(super) user_pml4: AtomicU64,
    pub(super) kpti_pml4: AtomicU64,
    pub(super) synced_epoch: AtomicU64,
    pub(super) mapped_rsp0_page: AtomicU64,
}

#[cfg(target_arch = "x86_64")]
impl KptiShadowSlot {
    const fn empty() -> Self {
        Self {
            user_pml4: AtomicU64::new(0),
            kpti_pml4: AtomicU64::new(0),
            synced_epoch: AtomicU64::new(0),
            mapped_rsp0_page: AtomicU64::new(0),
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub(super) static KPTI_SLOTS: [KptiShadowSlot; MAX_KPTI_SLOTS] =
    [const { KptiShadowSlot::empty() }; MAX_KPTI_SLOTS];

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum KptiSupPerm {
    CodeRx,
    DataRo,
    DataRw,
}

#[cfg(target_arch = "x86_64")]
impl KptiSupPerm {
    #[inline]
    const fn leaf_flags(self) -> u64 {
        match self {
            Self::CodeRx => PTE_PRESENT,
            Self::DataRo => PTE_PRESENT | PTE_NX,
            Self::DataRw => PTE_PRESENT | PTE_WRITABLE | PTE_NX,
        }
    }
}

/// Rejects any forbidden kernel secret/heap/table/MMIO/guard VA from being mapped as a
/// supervisor trampoline page inside `user_kpti_cr3`.
#[cfg(target_arch = "x86_64")]
#[inline]
fn is_forbidden_kpti_supervisor_page(page_va: u64) -> bool {
    if page_va < PAGE_SIZE || (page_va & (PAGE_SIZE - 1)) != 0 {
        return true;
    }
    let ktw_s = KERNEL_TABLE_WINDOW_START as u64;
    let ktw_e = KERNEL_TABLE_WINDOW_END as u64;
    if (ktw_s..ktw_e).contains(&page_va)
        || (BUDDY_PHYS_BASE..BUDDY_PHYS_END).contains(&page_va)
        || (HIGH_HEAP_ARENA_BASE..HIGH_HEAP_ARENA_END).contains(&page_va)
        || page_va >= MMIO_32_START
    {
        return true;
    }
    crate::interrupts::overlaps_any_kernel_guard_page(page_va, page_va.saturating_add(PAGE_SIZE))
}

/// Resolves the physical frame backing `page_va` inside `kernel_pml4` (supporting both 4 KiB
/// PTEs and 2 MiB `PTE_HUGE` PDEs).
#[cfg(target_arch = "x86_64")]
unsafe fn lookup_kernel_phys_locked(kernel_pml4: *const u64, page_va: u64) -> Option<u64> {
    let pml4e = core::ptr::read_volatile(kernel_pml4.add(((page_va >> 39) & 0x1FF) as usize));
    if (pml4e & PTE_PRESENT) == 0 {
        return None;
    }
    let pdp = (pml4e & PHYS_ADDR_MASK) as *const u64;
    let pdpte = core::ptr::read_volatile(pdp.add(((page_va >> 30) & 0x1FF) as usize));
    if (pdpte & PTE_PRESENT) == 0 {
        return None;
    }
    if (pdpte & PTE_HUGE) != 0 {
        return Some((pdpte & 0x000F_FFFF_C000_0000) + (page_va & 0x3FFF_F000));
    }
    let pd = (pdpte & PHYS_ADDR_MASK) as *const u64;
    let pde = core::ptr::read_volatile(pd.add(((page_va >> 21) & 0x1FF) as usize));
    if (pde & PTE_PRESENT) == 0 {
        return None;
    }
    if (pde & PTE_HUGE) != 0 {
        return Some((pde & PDE_HUGE_PHYS_MASK) + (page_va & 0x001F_F000));
    }
    let pt = (pde & PHYS_ADDR_MASK) as *const u64;
    let pte = core::ptr::read_volatile(pt.add(((page_va >> 12) & 0x1FF) as usize));
    if (pte & PTE_PRESENT) == 0 {
        return None;
    }
    Some(pte & PHYS_ADDR_MASK)
}

#[cfg(target_arch = "x86_64")]
unsafe fn kpti_ensure_table_locked(
    parent: *mut u64,
    idx: usize,
    want_user: u64,
) -> Option<*mut u64> {
    let mut entry = core::ptr::read_volatile(parent.add(idx));
    if (entry & PTE_PRESENT) == 0 {
        let frame = hr_buddy_alloc(0, 0) as u64;
        if frame == 0 {
            return None;
        }
        core::sync::atomic::fence(Ordering::Release);
        entry = (frame & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE | want_user;
        core::ptr::write_volatile(parent.add(idx), entry);
    } else if want_user != 0 && (entry & PTE_USER) == 0 {
        entry |= PTE_USER;
        core::ptr::write_volatile(parent.add(idx), entry);
    }
    Some((entry & PHYS_ADDR_MASK) as *mut u64)
}

/// Maps a single 4 KiB page inside `kpti_pml4[0]` (`0..4 GiB` low space) with `!PTE_GLOBAL`.
#[cfg(target_arch = "x86_64")]
pub(super) unsafe fn kpti_map_low4g_4k_locked(
    kpti_pdpt: *mut u64,
    page_va: u64,
    phys: u64,
    leaf_flags: u64,
) -> bool {
    let pdp_idx = ((page_va >> 30) & 0x1FF) as usize;
    if pdp_idx >= 4 {
        return false;
    }
    let pd_idx = ((page_va >> 21) & 0x1FF) as usize;
    let pt_idx = ((page_va >> 12) & 0x1FF) as usize;
    let want_user = leaf_flags & PTE_USER;

    let Some(pd) = kpti_ensure_table_locked(kpti_pdpt, pdp_idx, want_user) else {
        return false;
    };
    let Some(pt) = kpti_ensure_table_locked(pd, pd_idx, want_user) else {
        return false;
    };
    let clean = (phys & PHYS_ADDR_MASK) | ((leaf_flags | PTE_PRESENT) & !PTE_GLOBAL);
    let slot = pt.add(pt_idx);
    if core::ptr::read_volatile(slot) != clean {
        core::ptr::write_volatile(slot, clean);
    }
    true
}

#[cfg(target_arch = "x86_64")]
unsafe fn kpti_map_supervisor_span_locked(
    kernel_pml4: *const u64,
    kpti_pdpt: *mut u64,
    start_va: u64,
    byte_len: usize,
    perm: KptiSupPerm,
) -> bool {
    if start_va < PAGE_SIZE || byte_len == 0 {
        return true;
    }
    let Some(end_raw) = start_va.checked_add(byte_len as u64) else {
        return false;
    };
    let mut page_va = start_va & !(PAGE_SIZE - 1);
    let end_va = end_raw.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    while page_va < end_va {
        if !is_forbidden_kpti_supervisor_page(page_va) {
            if let Some(phys) = lookup_kernel_phys_locked(kernel_pml4, page_va) {
                if !kpti_map_low4g_4k_locked(kpti_pdpt, page_va, phys, perm.leaf_flags()) {
                    return false;
                }
            }
        }
        page_va += PAGE_SIZE;
    }
    true
}

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
unsafe fn read_live_gdtr() -> (u64, usize) {
    #[repr(C, packed)]
    struct Gdtr {
        limit: u16,
        base: u64,
    }
    let mut gdtr = Gdtr { limit: 0, base: 0 };
    asm!("sgdt [{}]", in(reg) &mut gdtr, options(nostack, preserves_flags));
    let base = core::ptr::read_unaligned(&raw const gdtr.base);
    let limit = core::ptr::read_unaligned(&raw const gdtr.limit);
    (base, usize::from(limit) + 1)
}

#[cfg(target_arch = "x86_64")]
unsafe fn map_all_supervisor_trampolines_locked(
    kernel_pml4: *const u64,
    kpti_pdpt: *mut u64,
    _active_rsp0: u64,
) -> bool {
    #[cfg(all(target_os = "none", not(test)))]
    {
        // 1. boot/boot.s syscall + KPTI Ring-3 entry trampoline code (R-X, !PTE_USER, !PTE_GLOBAL)
        let sc_start = core::ptr::read_volatile(&raw const syscall_asm_entry) as usize as u64;
        let sc_end = core::ptr::read_volatile(&raw const kpti_trampoline_code_end) as usize as u64;
        if sc_start >= PAGE_SIZE && sc_end > sc_start {
            if !kpti_map_supervisor_span_locked(
                kernel_pml4,
                kpti_pdpt,
                sc_start,
                (sc_end - sc_start) as usize,
                KptiSupPerm::CodeRx,
            ) {
                return false;
            }
        }

        // 2. All IDT handler entry code pages and naked common stubs (R-X)
        for (addr, len) in crate::interrupts::kpti_entry_code_ranges() {
            if !kpti_map_supervisor_span_locked(
                kernel_pml4,
                kpti_pdpt,
                addr,
                len,
                KptiSupPerm::CodeRx,
            ) {
                return false;
            }
        }
        let mut idt_code_ok = true;
        crate::interrupts::for_each_idt_handler_addr(|handler_va| {
            if idt_code_ok
                && handler_va >= PAGE_SIZE
                && !kpti_map_supervisor_span_locked(
                    kernel_pml4,
                    kpti_pdpt,
                    handler_va,
                    64,
                    KptiSupPerm::CodeRx,
                )
            {
                idt_code_ok = false;
            }
        });
        if !idt_code_ok {
            return false;
        }

        // 3. Hardware IDT table (R-- + NX)
        let (idt_base, idt_len) = crate::interrupts::idt_table_span();
        if !kpti_map_supervisor_span_locked(
            kernel_pml4,
            kpti_pdpt,
            idt_base,
            idt_len,
            KptiSupPerm::DataRo,
        ) {
            return false;
        }

        // 4. Live GDT, BSP TSS, per-AP GDT/TSS tables, and CPU_LOCALS (RW- + NX)
        let (gdt_base, gdt_len) = read_live_gdtr();
        let tss_base = (&raw const crate::gdt::TSS) as usize as u64;
        let tss_len = core::mem::size_of::<crate::gdt::TaskStateSegment>();
        let locals_base = (&raw const crate::cpu_local::CPU_LOCALS) as usize as u64;
        let locals_len =
            core::mem::size_of::<[crate::cpu_local::CpuLocal; crate::paging::MAX_SMP_CPUS]>();
        for (base, len) in [
            (gdt_base, gdt_len),
            (tss_base, tss_len),
            (locals_base, locals_len),
        ] {
            if !kpti_map_supervisor_span_locked(
                kernel_pml4,
                kpti_pdpt,
                base,
                len,
                KptiSupPerm::DataRw,
            ) {
                return false;
            }
        }
        for (base, len) in crate::interrupts::ap_gdt_tss_spans() {
            if !kpti_map_supervisor_span_locked(
                kernel_pml4,
                kpti_pdpt,
                base,
                len,
                KptiSupPerm::DataRw,
            ) {
                return false;
            }
        }

        // 5. IST1..IST5 and Ring-3 entry stack `.data` spans (NEVER `.guard` pages!)
        let stack_spans: [(u64, usize); 7] = [
            (
                (&raw const crate::gdt::DOUBLE_FAULT_STACK.data) as *const u8 as u64,
                crate::gdt::DOUBLE_FAULT_STACK_SIZE,
            ),
            (
                (&raw const crate::gdt::IRQ_STACK.data) as *const u8 as u64,
                crate::gdt::IRQ_STACK_SIZE,
            ),
            (
                (&raw const crate::gdt::EXCEPTION_STACK.data) as *const u8 as u64,
                crate::gdt::EXCEPTION_STACK_SIZE,
            ),
            (
                (&raw const crate::gdt::NMI_STACK.data) as *const u8 as u64,
                crate::gdt::NMI_STACK_SIZE,
            ),
            (
                (&raw const crate::gdt::MACHINE_CHECK_STACK.data) as *const u8 as u64,
                crate::gdt::MACHINE_CHECK_STACK_SIZE,
            ),
            (
                (&raw const crate::gdt::EMERGENCY_KERNEL_STACK.data) as *const u8 as u64,
                crate::gdt::EMERGENCY_KERNEL_STACK_SIZE,
            ),
            (
                (&raw const crate::gdt::RING3_BLOB_KERNEL_STACK.data) as *const u8 as u64,
                crate::gdt::RING3_BLOB_KERNEL_STACK_SIZE,
            ),
        ];
        for (base, len) in stack_spans {
            if !kpti_map_supervisor_span_locked(
                kernel_pml4,
                kpti_pdpt,
                base,
                len,
                KptiSupPerm::DataRw,
            ) {
                return false;
            }
        }
        // Map per-AP distinct IST1..IST5 stacks and dedicated KPTI-mappable AP RSP0 stacks.
        for (base, len) in crate::interrupts::ap_ist_stack_spans() {
            if !kpti_map_supervisor_span_locked(
                kernel_pml4,
                kpti_pdpt,
                base,
                len,
                KptiSupPerm::DataRw,
            ) {
                return false;
            }
        }
        // Map active process TSS.rsp0 top 2 pages if located outside the static stacks above.
        if _active_rsp0 >= 2 * PAGE_SIZE {
            let rsp0_start = (_active_rsp0 - 2 * PAGE_SIZE) & !(PAGE_SIZE - 1);
            if !kpti_map_supervisor_span_locked(
                kernel_pml4,
                kpti_pdpt,
                rsp0_start,
                (2 * PAGE_SIZE) as usize,
                KptiSupPerm::DataRw,
            ) {
                return false;
            }
        }
        true
    }

    #[cfg(not(all(target_os = "none", not(test))))]
    {
        // Host unit test minimal trampoline footprint: 1 R-X entry code page, 1 R-- IDT page,
        // and 1 RW- CpuLocal/TSS page (leaving MEM_PROC_TABLE, buddy, heap, and MMIO unmapped).
        kpti_map_supervisor_span_locked(
            kernel_pml4,
            kpti_pdpt,
            0x0010_0000,
            4096,
            KptiSupPerm::CodeRx,
        ) && kpti_map_supervisor_span_locked(
            kernel_pml4,
            kpti_pdpt,
            0x01A0_0000,
            4096,
            KptiSupPerm::DataRo,
        ) && kpti_map_supervisor_span_locked(
            kernel_pml4,
            kpti_pdpt,
            0x01B0_0000,
            4096,
            KptiSupPerm::DataRw,
        )
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
pub(super) unsafe fn user_child_table_ro(parent: *const u64, idx: usize) -> Option<*const u64> {
    let entry = core::ptr::read_volatile(parent.add(idx));
    if (entry & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER) && (entry & PTE_HUGE) == 0 {
        Some((entry & PHYS_ADDR_MASK) as *const u64)
    } else {
        None
    }
}

/// Diff-updates all `PTE_USER` mappings from `user_pml4` into `kpti_pml4` in place while keeping
/// supervisor trampoline PTEs intact and NEVER transiently zeroing still-present `PTE_USER` leaves
/// while sibling SMP CPUs execute Ring 3 on `kpti_pml4`.
#[cfg(target_arch = "x86_64")]
unsafe fn sync_user_mappings_into_kpti_locked(user_pml4: *const u64, kpti_pml4: *mut u64) -> bool {
    let kpti_pml4e0 = core::ptr::read_volatile(kpti_pml4);
    if (kpti_pml4e0 & PTE_PRESENT) == 0 {
        return false;
    }
    let kpti_pdpt = (kpti_pml4e0 & PHYS_ADDR_MASK) as *mut u64;

    // 1. Share upper user PML4 slots [1..256] directly (zero extra frames, automatic VMA sync).
    for idx in 1..256usize {
        let entry = core::ptr::read_volatile(user_pml4.add(idx));
        let clean = if (entry & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER) {
            entry & !PTE_GLOBAL
        } else {
            0
        };
        let dst = kpti_pml4.add(idx);
        if core::ptr::read_volatile(dst) != clean {
            core::ptr::write_volatile(dst, clean);
        }
    }

    // 2. Keep PML4[256..512] (higher-half MMIO / supervisor) strictly unmapped (0).
    for idx in 256..512usize {
        let dst = kpti_pml4.add(idx);
        if core::ptr::read_volatile(dst) != 0 {
            core::ptr::write_volatile(dst, 0);
        }
    }

    let u_pml4e0 = core::ptr::read_volatile(user_pml4);
    let u_pdpt = if (u_pml4e0 & PTE_PRESENT) != 0 {
        Some((u_pml4e0 & PHYS_ADDR_MASK) as *const u64)
    } else {
        None
    };

    // 3. Share pure-user PDPT[4..512] slots directly, strictly excluding static high-MMIO PDs.
    let mut any_pdpt0_user = false;
    for pdp_idx in 4..512usize {
        let clean = match u_pdpt {
            Some(pdpt) => {
                let u_pdpte = core::ptr::read_volatile(pdpt.add(pdp_idx));
                if (u_pdpte & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER)
                    && ((u_pdpte & PTE_HUGE) != 0 || !is_static_mmio_pd(u_pdpte & PHYS_ADDR_MASK))
                {
                    any_pdpt0_user = true;
                    u_pdpte & !PTE_GLOBAL
                } else {
                    0
                }
            }
            None => 0,
        };
        let dst = kpti_pdpt.add(pdp_idx);
        if core::ptr::read_volatile(dst) != clean {
            core::ptr::write_volatile(dst, clean);
        }
    }

    // 4. Pass A (Upsert): mirror present PTE_USER 4 KiB leaves from user_pml4's PDPT[0..4] in place.
    if let Some(pdpt) = u_pdpt {
        for pdp_idx in 0..4usize {
            let Some(u_pd) = user_child_table_ro(pdpt, pdp_idx) else {
                continue;
            };
            for pd_idx in 0..512usize {
                let Some(u_pt) = user_child_table_ro(u_pd, pd_idx) else {
                    continue;
                };
                for pt_idx in 0..512usize {
                    let u_pte = core::ptr::read_volatile(u_pt.add(pt_idx));
                    if (u_pte & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
                        continue;
                    }
                    let va = ((pdp_idx as u64) << 30)
                        | ((pd_idx as u64) << 21)
                        | ((pt_idx as u64) << 12);
                    let phys = u_pte & PHYS_ADDR_MASK;
                    let flags = u_pte & !(PHYS_ADDR_MASK | PTE_GLOBAL);
                    if !kpti_map_low4g_4k_locked(kpti_pdpt, va, phys, flags) {
                        return false;
                    }
                    any_pdpt0_user = true;
                }
            }
        }
    }

    // 5. Pass B (Prune): clear ONLY stale PTE_USER leaves in kpti_pdpt[0..4] no longer in user_pml4.
    for pdp_idx in 0..4usize {
        let k_pdpte = core::ptr::read_volatile(kpti_pdpt.add(pdp_idx));
        if (k_pdpte & PTE_PRESENT) == 0 || (k_pdpte & PTE_HUGE) != 0 {
            continue;
        }
        let u_pd = match u_pdpt {
            Some(pdpt) => user_child_table_ro(pdpt, pdp_idx),
            None => None,
        };
        let k_pd = (k_pdpte & PHYS_ADDR_MASK) as *mut u64;
        for pd_idx in 0..512usize {
            let k_pde = core::ptr::read_volatile(k_pd.add(pd_idx));
            if (k_pde & PTE_PRESENT) == 0 || (k_pde & PTE_HUGE) != 0 || (k_pde & PTE_USER) == 0 {
                continue;
            }
            let u_pt = match u_pd {
                Some(pd) => user_child_table_ro(pd, pd_idx),
                None => None,
            };
            let k_pt = (k_pde & PHYS_ADDR_MASK) as *mut u64;
            for pt_idx in 0..512usize {
                let k_pte = core::ptr::read_volatile(k_pt.add(pt_idx));
                if (k_pte & PTE_USER) == 0 {
                    continue;
                }
                let still_user_present = match u_pt {
                    Some(pt) => {
                        let u_pte = core::ptr::read_volatile(pt.add(pt_idx));
                        (u_pte & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER)
                    }
                    None => false,
                };
                if !still_user_present {
                    core::ptr::write_volatile(k_pt.add(pt_idx), 0);
                }
            }
        }
    }

    let pml4e0_flags = if any_pdpt0_user {
        PTE_PRESENT | PTE_WRITABLE | PTE_USER
    } else {
        PTE_PRESENT | PTE_WRITABLE
    };
    let desired_pml4e0 = (kpti_pdpt as u64 & PHYS_ADDR_MASK) | pml4e0_flags;
    if core::ptr::read_volatile(kpti_pml4) != desired_pml4e0 {
        core::ptr::write_volatile(kpti_pml4, desired_pml4e0);
    }
    core::sync::atomic::fence(Ordering::Release);
    true
}

/// Walks ONLY the KPTI-owned shadow table frames (`kpti_pml4`, `kpti_pdpt`, and PDs/PTs under
/// `kpti_pdpt[0..4]`) without touching borrowed `PML4[1..256]`/`PDPT[4..512]` or leaf data frames,
/// invoking `release_frame(phys)` for every buddy-managed KPTI table frame.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn release_kpti_shadow_tables_with(
    kpti_pml4_phys: u64,
    mut release_frame: impl FnMut(u64),
) {
    let root_phys = kpti_pml4_phys & PHYS_ADDR_MASK;
    if root_phys == 0 {
        return;
    }
    let root = root_phys as *mut u64;
    let pml4e0 = core::ptr::read_volatile(root);
    if (pml4e0 & PTE_PRESENT) != 0 {
        let pdpt_phys = pml4e0 & PHYS_ADDR_MASK;
        let pdpt = pdpt_phys as *mut u64;
        for pdp_idx in 0..4usize {
            let pdpte = core::ptr::read_volatile(pdpt.add(pdp_idx));
            core::ptr::write_volatile(pdpt.add(pdp_idx), 0);
            if (pdpte & PTE_PRESENT) == 0 || (pdpte & PTE_HUGE) != 0 {
                continue;
            }
            let pd_phys = pdpte & PHYS_ADDR_MASK;
            let pd = pd_phys as *mut u64;
            for pd_idx in 0..512usize {
                let pde = core::ptr::read_volatile(pd.add(pd_idx));
                core::ptr::write_volatile(pd.add(pd_idx), 0);
                if (pde & PTE_PRESENT) == 0 || (pde & PTE_HUGE) != 0 {
                    continue;
                }
                let pt_phys = pde & PHYS_ADDR_MASK;
                if is_buddy_managed_addr(pt_phys) {
                    release_frame(pt_phys);
                }
            }
            if is_buddy_managed_addr(pd_phys) {
                release_frame(pd_phys);
            }
        }
        for pdp_idx in 4..512usize {
            core::ptr::write_volatile(pdpt.add(pdp_idx), 0);
        }
        if is_buddy_managed_addr(pdpt_phys) {
            release_frame(pdpt_phys);
        }
    }
    for i in 0..512usize {
        core::ptr::write_volatile(root.add(i), 0);
    }
    if is_buddy_managed_addr(root_phys) {
        release_frame(root_phys);
    }
}

/// Frees all KPTI-owned shadow table frames immediately via `hr_buddy_free`.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn free_kpti_shadow_tables_locked(kpti_pml4_phys: u64, buddy_meta: i64) {
    release_kpti_shadow_tables_with(kpti_pml4_phys, |phys| {
        hr_buddy_free(buddy_meta, phys as i64, 0);
    });
}

/// Builds a fresh per-process KPTI shadow `PML4` under `PT_LOCK` containing all `PTE_USER`
/// mappings from `user_pml4` plus ONLY the minimal supervisor entry/trampoline pages.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn build_kpti_user_pml4_locked(user_pml4: u64, active_rsp0: u64) -> Option<u64> {
    let u_phys = user_pml4 & PHYS_ADDR_MASK;
    let k_phys = clean_kernel_pml4() & PHYS_ADDR_MASK;
    if u_phys == 0 || k_phys == 0 {
        return None;
    }
    let kpti_pml4 = hr_buddy_alloc(0, 0) as u64;
    if kpti_pml4 == 0 {
        return None;
    }
    let kpti_pdpt = hr_buddy_alloc(0, 0) as u64;
    if kpti_pdpt == 0 {
        hr_buddy_free(0, kpti_pml4 as i64, 0);
        return None;
    }
    core::ptr::write_volatile(
        kpti_pml4 as *mut u64,
        (kpti_pdpt & PHYS_ADDR_MASK) | PTE_PRESENT | PTE_WRITABLE,
    );

    let ok_sup = map_all_supervisor_trampolines_locked(
        k_phys as *const u64,
        kpti_pdpt as *mut u64,
        active_rsp0,
    );
    if !ok_sup || !sync_user_mappings_into_kpti_locked(u_phys as *const u64, kpti_pml4 as *mut u64)
    {
        free_kpti_shadow_tables_locked(kpti_pml4, 0);
        return None;
    }
    core::sync::atomic::fence(Ordering::Release);
    Some(kpti_pml4 & PHYS_ADDR_MASK)
}

/// Returns the synchronized KPTI shadow root currently registered for `user_pml4` under `PT_LOCK`,
/// or `0` if none has been created yet.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn lookup_kpti_for_user_pml4(user_pml4: u64) -> u64 {
    let u_phys = user_pml4 & PHYS_ADDR_MASK;
    if u_phys == 0 {
        return 0;
    }
    let lock_flags = pt_spin_lock();
    let mut found = 0u64;
    for slot in &KPTI_SLOTS {
        if slot.user_pml4.load(Ordering::Acquire) == u_phys {
            found = slot.kpti_pml4.load(Ordering::Acquire);
            break;
        }
    }
    pt_spin_unlock(lock_flags);
    found
}

/// Ensures a synchronized KPTI shadow `PML4` exists for `user_pml4` and returns its physical
/// `CR3` address (or `0` on allocation failure).
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn ensure_kpti_user_pml4(user_pml4: u64) -> u64 {
    let u_phys = user_pml4 & PHYS_ADDR_MASK;
    if u_phys == 0 {
        return 0;
    }
    let cur_rsp0 = crate::gdt::get_tss_rsp0();
    let cur_rsp0_page = cur_rsp0 & !(PAGE_SIZE - 1);
    let cur_epoch = kpti_sync_epoch();

    let lock_flags = pt_spin_lock();
    let mut empty_idx: Option<usize> = None;

    for (idx, slot) in KPTI_SLOTS.iter().enumerate() {
        let slot_u = slot.user_pml4.load(Ordering::Acquire);
        let slot_k = slot.kpti_pml4.load(Ordering::Acquire);
        if slot_u == u_phys && slot_k != 0 {
            let slot_ep = slot.synced_epoch.load(Ordering::Acquire);
            let slot_rsp0 = slot.mapped_rsp0_page.load(Ordering::Acquire);
            if slot_ep == cur_epoch && slot_rsp0 == cur_rsp0_page {
                pt_spin_unlock(lock_flags);
                return slot_k;
            }
            if slot_rsp0 != cur_rsp0_page {
                if cur_rsp0 >= 2 * PAGE_SIZE {
                    let k_phys = clean_kernel_pml4() & PHYS_ADDR_MASK;
                    let kpti_pdpt = (core::ptr::read_volatile(slot_k as *const u64)
                        & PHYS_ADDR_MASK) as *mut u64;
                    if k_phys != 0 && !kpti_pdpt.is_null() {
                        let rsp0_start = (cur_rsp0 - 2 * PAGE_SIZE) & !(PAGE_SIZE - 1);
                        if kpti_map_supervisor_span_locked(
                            k_phys as *const u64,
                            kpti_pdpt,
                            rsp0_start,
                            (2 * PAGE_SIZE) as usize,
                            KptiSupPerm::DataRw,
                        ) {
                            slot.mapped_rsp0_page
                                .store(cur_rsp0_page, Ordering::Release);
                        }
                    }
                } else {
                    slot.mapped_rsp0_page
                        .store(cur_rsp0_page, Ordering::Release);
                }
            }
            if slot_ep == cur_epoch
                || sync_user_mappings_into_kpti_locked(u_phys as *const u64, slot_k as *mut u64)
            {
                slot.synced_epoch.store(cur_epoch, Ordering::Release);
                pt_spin_unlock(lock_flags);
                return slot_k;
            }
            pt_spin_unlock(lock_flags);
            return 0;
        }
        if empty_idx.is_none() && slot_u == 0 {
            empty_idx = Some(idx);
        }
    }

    let Some(slot_idx) = empty_idx else {
        pt_spin_unlock(lock_flags);
        return 0;
    };
    let Some(kpti_pml4) = build_kpti_user_pml4_locked(u_phys, cur_rsp0) else {
        pt_spin_unlock(lock_flags);
        return 0;
    };
    let slot = &KPTI_SLOTS[slot_idx];
    slot.kpti_pml4.store(kpti_pml4, Ordering::Release);
    slot.synced_epoch.store(cur_epoch, Ordering::Release);
    slot.mapped_rsp0_page
        .store(cur_rsp0_page, Ordering::Release);
    // Publish `user_pml4` last with Release ordering so lock-free readers see consistent fields.
    slot.user_pml4.store(u_phys, Ordering::Release);
    pt_spin_unlock(lock_flags);
    kpti_pml4
}

/// Race-free O(1) syscall-exit KPTI sync: validates `user_kpti_cr3` against atomic `KPTI_SLOTS`
/// (`Acquire`/`Release`) and acquires `PT_LOCK` via `ensure_kpti_user_pml4` whenever `user_kpti_cr3`
/// is missing/mismatched, `KPTI_SYNC_EPOCH` advanced, or `TSS.rsp0` changed.
#[cfg(target_arch = "x86_64")]
#[inline]
pub(crate) unsafe fn sync_current_cpu_kpti_if_stale() {
    let local = crate::cpu_local::current_cpu_local_ptr();
    let u_pml4 = core::ptr::read_volatile(&raw const (*local).kernel_cr3) & PHYS_ADDR_MASK;
    let k_root = super::KERNEL_PML4.load(Ordering::Acquire);
    let kpti_cr3 = core::ptr::read_volatile(&raw const (*local).user_kpti_cr3);
    if u_pml4 == 0 || u_pml4 == k_root {
        if kpti_cr3 != 0 {
            core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, 0);
        }
        return;
    }
    if kpti_cr3 == 0 && !kpti_is_active() {
        return;
    }
    let cur_epoch = kpti_sync_epoch();
    let cur_rsp0_page = crate::gdt::get_tss_rsp0() & !(PAGE_SIZE - 1);
    let mut up_to_date = false;
    if kpti_cr3 != 0 {
        for slot in &KPTI_SLOTS {
            if slot.user_pml4.load(Ordering::Acquire) == u_pml4 {
                let slot_k = slot.kpti_pml4.load(Ordering::Acquire);
                let slot_ep = slot.synced_epoch.load(Ordering::Acquire);
                let slot_rsp0 = slot.mapped_rsp0_page.load(Ordering::Acquire);
                if slot.user_pml4.load(Ordering::Acquire) == u_pml4
                    && slot_k == kpti_cr3
                    && slot_ep == cur_epoch
                    && slot_rsp0 == cur_rsp0_page
                {
                    up_to_date = true;
                }
                break;
            }
        }
    }
    if !up_to_date {
        let synced = ensure_kpti_user_pml4(u_pml4);
        if synced != 0 {
            core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, synced);
        }
    }
}

/// Removes the KPTI shadow `PML4` associated with `user_pml4` under `PT_LOCK`, scrubs any stale
/// `CpuLocal.user_kpti_cr3` references across all CPUs, and returns its physical root address
/// (`0` if none was allocated) for SMP-safe shootdown-before-free reclamation.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn take_kpti_for_user_pml4_locked(user_pml4: u64) -> u64 {
    let u_phys = user_pml4 & PHYS_ADDR_MASK;
    if u_phys == 0 {
        return 0;
    }
    for slot in &KPTI_SLOTS {
        if slot.user_pml4.load(Ordering::Acquire) == u_phys {
            let kpti_phys = slot.kpti_pml4.load(Ordering::Acquire);
            // Unpublish `user_pml4` first so concurrent Acquire readers stop matching immediately.
            slot.user_pml4.store(0, Ordering::Release);
            slot.kpti_pml4.store(0, Ordering::Release);
            slot.synced_epoch.store(0, Ordering::Release);
            slot.mapped_rsp0_page.store(0, Ordering::Release);
            if kpti_phys != 0 {
                let locals =
                    (&raw mut crate::cpu_local::CPU_LOCALS).cast::<crate::cpu_local::CpuLocal>();
                for cpu in 0..MAX_SMP_CPUS {
                    let entry = locals.add(cpu);
                    if core::ptr::read_volatile(&raw const (*entry).user_kpti_cr3) == kpti_phys {
                        core::ptr::write_volatile(&raw mut (*entry).user_kpti_cr3, 0);
                    }
                }
            }
            return kpti_phys;
        }
    }
    0
}

/// Verifies KPTI shadow construction against live `KERNEL_PML4` during `hr_idt_init()`, proving
/// minimal trampoline pages are mapped (`!PTE_USER`, `!PTE_GLOBAL`) while kernel tables, buddy
/// heap, high heap, and MMIO are strictly unmapped (`PTE_PRESENT == 0`), then marks KPTI active.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn init_kpti_boot() -> bool {
    let k_phys = clean_kernel_pml4() & PHYS_ADDR_MASK;
    if k_phys == 0 {
        return false;
    }
    let lock_flags = pt_spin_lock();
    let Some(probe_kpti) = build_kpti_user_pml4_locked(k_phys, crate::gdt::get_tss_rsp0()) else {
        pt_spin_unlock(lock_flags);
        return false;
    };

    // Confirm sensitive supervisor regions have PTE_PRESENT == 0 in KPTI user shadow PML4!
    let proc_pte = hr_page_get_pte(probe_kpti as i64, MEM_PROC_TABLE as u64);
    let buddy_pte = hr_page_get_pte(probe_kpti as i64, BUDDY_PHYS_BASE);
    let heap_pte = hr_page_get_pte(probe_kpti as i64, HIGH_HEAP_ARENA_BASE);
    let lapic_pte = hr_page_get_pte(probe_kpti as i64, LAPIC_MMIO_PROBE_VA);
    let secrets_unmapped = ((proc_pte | buddy_pte | heap_pte | lapic_pte) & PTE_PRESENT) == 0;

    #[cfg(all(target_os = "none", not(test)))]
    let trampolines_ok = {
        let sc = core::ptr::read_volatile(&raw const syscall_asm_entry) as usize as u64;
        let locals = (&raw const crate::cpu_local::CPU_LOCALS) as usize as u64;
        let (idt_base, _) = crate::interrupts::idt_table_span();
        let sc_pte = hr_page_get_pte(probe_kpti as i64, sc);
        let loc_pte = hr_page_get_pte(probe_kpti as i64, locals);
        let idt_pte = hr_page_get_pte(probe_kpti as i64, idt_base);
        (sc_pte & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX | PTE_GLOBAL)) == PTE_PRESENT
            && (loc_pte & (PTE_PRESENT | PTE_USER | PTE_GLOBAL)) == PTE_PRESENT
            && (idt_pte & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_GLOBAL)) == PTE_PRESENT
    };
    #[cfg(not(all(target_os = "none", not(test))))]
    let trampolines_ok = {
        let sc_pte = hr_page_get_pte(probe_kpti as i64, 0x0010_0000);
        let idt_pte = hr_page_get_pte(probe_kpti as i64, 0x01A0_0000);
        let loc_pte = hr_page_get_pte(probe_kpti as i64, 0x01B0_0000);
        (sc_pte & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX | PTE_GLOBAL)) == PTE_PRESENT
            && (idt_pte & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_GLOBAL)) == PTE_PRESENT
            && (loc_pte & (PTE_PRESENT | PTE_USER | PTE_GLOBAL)) == PTE_PRESENT
    };

    free_kpti_shadow_tables_locked(probe_kpti, 0);
    pt_spin_unlock(lock_flags);

    let verified = secrets_unmapped && trampolines_ok;
    if verified {
        KPTI_INITIALIZED.store(true, Ordering::Release);
    }
    verified
}

#[cfg(all(test, target_arch = "x86_64"))]
mod tests {
    use super::*;
    use crate::paging::{
        hr_buddy_used_frames, hr_count_rwx_pages, hr_page_map, hr_page_unmap, hr_paging_init,
        hr_pml4_create, hr_pml4_destroy, hr_switch_cr3, hr_vma_commit_pages_ext,
        reset_buddy_for_test_with_cap, PAGING_TEST_LOCK, PROT_READ, PROT_WRITE, VMA_PML4_BASE,
    };

    struct KptiTestGuard;
    impl KptiTestGuard {
        fn acquire() -> Self {
            while PAGING_TEST_LOCK.load(Ordering::Relaxed)
                || PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            Self
        }
    }
    impl Drop for KptiTestGuard {
        fn drop(&mut self) {
            KPTI_INITIALIZED.store(false, Ordering::Release);
            PAGING_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    unsafe fn build_mock_kernel_pml4() -> i64 {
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
    fn test_kpti_shadow_unmaps_kernel_secrets_preserves_user_and_frees_zero_leak() {
        let _guard = KptiTestGuard::acquire();
        unsafe {
            reset_buddy_for_test_with_cap(None);
            let _k_pml4 = build_mock_kernel_pml4();
            assert!(init_kpti_boot(), "KPTI boot verification must succeed");
            assert!(kpti_is_active());

            let pool = hr_buddy_alloc(0, 0);
            let u_pml4 = hr_pml4_create(pool, 0);
            assert_ne!(u_pml4, 0);

            // Map user pages across PDPT[1] (0x6000_0000), PDPT[256] (0x40_0000_0000), and PML4[1] (VMA).
            let f_elf = hr_buddy_alloc(0, 0);
            let f_blob = hr_buddy_alloc(0, 0);
            assert_eq!(
                hr_page_map(u_pml4, 0x6000_0000, f_elf, PTE_USER as i64, 0),
                0
            );
            assert_eq!(
                hr_page_map(
                    u_pml4,
                    0x0000_0040_0000_0000,
                    f_blob,
                    (PTE_USER | PTE_WRITABLE | PTE_NX) as i64,
                    0,
                ),
                0
            );
            assert_eq!(
                hr_vma_commit_pages_ext(
                    u_pml4,
                    VMA_PML4_BASE,
                    4096,
                    PROT_READ | PROT_WRITE,
                    false,
                    true
                ),
                0
            );

            // Capture buddy usage after KERNEL_PML4 direct-map alias split for `f_elf` so we
            // prove KPTI shadow allocation + hr_pml4_destroy reclaim every single KPTI/user frame.
            let used_before_kpti = hr_buddy_used_frames();
            let kpti_cr3 = ensure_kpti_user_pml4(u_pml4 as u64);
            assert_ne!(kpti_cr3, 0);
            assert!(
                hr_buddy_used_frames() > used_before_kpti,
                "KPTI shadow build must allocate shadow page-table frames"
            );

            // 1. All kernel secret/table/heap/MMIO regions MUST have PTE_PRESENT == 0!
            for forbidden in [
                MEM_PROC_TABLE as u64,
                KERNEL_TABLE_WINDOW_START as u64,
                BUDDY_PHYS_BASE,
                HIGH_HEAP_ARENA_BASE,
                LAPIC_MMIO_PROBE_VA,
            ] {
                assert_eq!(
                    hr_page_get_pte(kpti_cr3 as i64, forbidden) & PTE_PRESENT,
                    0,
                    "KPTI user shadow must leave {forbidden:#x} strictly unmapped"
                );
            }

            // 2. Trampoline pages mapped supervisor-only (!PTE_USER, !PTE_GLOBAL, strict W^X).
            let code_pte = hr_page_get_pte(kpti_cr3 as i64, 0x0010_0000);
            assert_eq!(
                code_pte & (PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX | PTE_GLOBAL),
                PTE_PRESENT
            );
            let idt_pte = hr_page_get_pte(kpti_cr3 as i64, 0x01A0_0000);
            assert_eq!(
                idt_pte & (PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX | PTE_GLOBAL),
                PTE_PRESENT | PTE_NX
            );

            // 3. All user mappings present in KPTI shadow with zero RWX pages.
            assert_ne!(hr_page_get_pte(kpti_cr3 as i64, 0x6000_0000) & PTE_USER, 0);
            assert_ne!(
                hr_page_get_pte(kpti_cr3 as i64, 0x0000_0040_0000_0000) & PTE_USER,
                0
            );
            assert_ne!(
                hr_page_get_pte(kpti_cr3 as i64, VMA_PML4_BASE) & PTE_USER,
                0
            );
            assert_eq!(hr_count_rwx_pages(kpti_cr3 as i64), 0);

            // 4. Unmapping a low-4G user page synchronizes KPTI shadow immediately.
            hr_page_unmap(u_pml4, 0x6000_0000);
            assert_eq!(
                hr_page_get_pte(kpti_cr3 as i64, 0x6000_0000) & PTE_PRESENT,
                0
            );

            // 5. Destroying user_pml4 frees ALL KPTI shadow tables & user frames (only the 6
            //    mock KERNEL_PML4 frames + 1 split direct-map PT frame remain).
            hr_pml4_destroy(u_pml4, 0);
            hr_buddy_free(0, f_elf, 0);
            hr_buddy_free(0, pool, 0);
            assert_eq!(
                hr_buddy_used_frames(),
                7,
                "hr_pml4_destroy must free every KPTI shadow table and user frame without leaking"
            );
        }
    }
}
