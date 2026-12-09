//! Single-page and batched range TLB invalidation plus SMP TLB shootdown primitives.
//!
//! On AArch64, range invalidations issue `dsb ishst` once, stream `tlbi vaae1is` per page, and
//! conclude with a single `dsb ish` + `isb` pair instead of stalling the pipeline per page.

#[cfg(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_os = "none",
    not(test)
))]
use core::arch::asm;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
use core::sync::atomic::AtomicBool;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none", not(test))))]
use core::sync::atomic::Ordering;

#[cfg(not(test))]
use super::MAX_SMP_CPUS;
use super::PAGE_SIZE;
#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
use super::{irq_spin_lock, irq_spin_unlock};

/// LAPIC ICR shorthand: `All Excluding Self (0b11 << 18) | Level=Assert (1 << 14) | Vector 0xFD`.
pub const LAPIC_ICR_SHOOTDOWN_ALL_EXCL_SELF: u32 = 0x000C_40FD;

/// Mask of `VA[55:12]` bits accepted in `Xt[43:0]` by ARMv8-A `TLBI VAAE1IS, Xt`.
#[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
const AA64_TLBI_VA_PAGE_MASK: u64 = (1u64 << 44) - 1;

#[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
static SHOOTDOWN_LOCK: AtomicBool = AtomicBool::new(false);

/// Orders prior page-table stores before a batch of [`flush_tlb_page_nosync`] operations.
#[inline(always)]
pub(crate) unsafe fn tlb_batch_begin() {
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    asm!("dsb ishst", options(nostack));
}

/// Invalidates a single 4 KiB page inside a [`tlb_batch_begin`] / [`tlb_batch_end`] region.
#[inline(always)]
pub(crate) unsafe fn flush_tlb_page_nosync(vaddr: u64) {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    asm!("invlpg [{0}]", in(reg) vaddr, options(nostack, preserves_flags));
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    asm!(
        "tlbi vaae1is, {0}",
        in(reg) (vaddr >> 12) & AA64_TLBI_VA_PAGE_MASK,
        options(nostack)
    );
    #[cfg(test)]
    {
        core::hint::black_box(vaddr);
        super::TEST_INVLPG_COUNT.fetch_add(1, Ordering::Relaxed);
    }
    #[cfg(all(not(target_os = "none"), not(test)))]
    core::hint::black_box(vaddr);
}

/// Completes and synchronizes all [`flush_tlb_page_nosync`] invalidations in the active batch.
#[inline(always)]
pub(crate) unsafe fn tlb_batch_end() {
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    asm!("dsb ish", "isb", options(nostack));
}

/// Invalidates a single 4 KiB page with full architectural completion barriers.
#[inline(always)]
pub(crate) unsafe fn flush_tlb_page(vaddr: u64) {
    tlb_batch_begin();
    flush_tlb_page_nosync(vaddr);
    tlb_batch_end();
}

/// Flushes `page_count` contiguous 4 KiB pages starting at `start_va` using batched barriers.
#[inline]
pub(crate) unsafe fn flush_tlb_range_pages(start_va: u64, page_count: usize) {
    if page_count == 0 {
        return;
    }
    tlb_batch_begin();
    for i in 0..page_count {
        if let Some(va) = start_va.checked_add((i as u64).saturating_mul(PAGE_SIZE)) {
            flush_tlb_page_nosync(va);
        }
    }
    tlb_batch_end();
}

#[inline]
pub(crate) unsafe fn count_online_cpus() -> usize {
    #[cfg(test)]
    {
        super::MOCK_ONLINE_CPUS.load(Ordering::Acquire)
    }
    #[cfg(not(test))]
    {
        let cpu_cnt_ptr =
            crate::hw_io::translate_addr(libhr_common::kernel_layout::MEM_CPU_COUNT as i64)
                as *const u32;
        let cpu_cnt = (core::ptr::read_volatile(cpu_cnt_ptr) as usize).min(MAX_SMP_CPUS);
        let mut online = 0usize;
        for idx in 0..cpu_cnt {
            let online_flag_addr = libhr_common::kernel_layout::MEM_CPU_LOCAL_TABLE
                + idx * libhr_common::kernel_layout::CPU_LOCAL_ENTRY_SIZE
                + 12;
            let flag_ptr = crate::hw_io::translate_addr(online_flag_addr as i64) as *const u32;
            if core::ptr::read_volatile(flag_ptr) != 0 {
                online += 1;
            }
        }
        online
    }
}

/// Flushes local TLB entry for `vaddr` and, ONLY when `online_cpus > 1`, sends a synchronous
/// `All Excluding Self` (`ICR_LOW = 0x000C_40FD`) TLB shootdown IPI and waits for every remote
/// online AP to acknowledge via `TLB_SHOOTDOWN_ACK_COUNT`. Never self-IPIs on single-CPU!
///
/// # Safety
/// Must be called in supervisor mode with `PT_LOCK` NOT held when `online_cpus > 1`.
#[no_mangle]
pub unsafe extern "C" fn hr_ap_ipi_shootdown(vaddr: u64) {
    flush_tlb_page(vaddr);
    let online_cpus = count_online_cpus();
    if online_cpus > 1 {
        #[cfg(test)]
        {
            super::TEST_IPI_SHOOTDOWN_COUNT.fetch_add(1, Ordering::AcqRel);
        }
        #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
        {
            const ICR_HIGH: usize = 0xFEE0_0310;
            const ICR_LOW: usize = 0xFEE0_0300;
            const ICR_DELIVERY_PENDING: u32 = 1 << 12;
            const ACK_SPIN_BUDGET: u32 = 1_000_000;

            let expected_acks = online_cpus - 1;
            let flags = irq_spin_lock(&SHOOTDOWN_LOCK);
            crate::interrupts::TLB_SHOOTDOWN_ACK_COUNT.store(0, Ordering::Release);
            core::sync::atomic::fence(Ordering::SeqCst);

            core::ptr::write_volatile(ICR_HIGH as *mut u32, 0);
            core::ptr::write_volatile(ICR_LOW as *mut u32, LAPIC_ICR_SHOOTDOWN_ALL_EXCL_SELF);

            let mut send_spins = 100_000u32;
            while send_spins > 0
                && (core::ptr::read_volatile(ICR_LOW as *const u32) & ICR_DELIVERY_PENDING) != 0
            {
                core::hint::spin_loop();
                send_spins -= 1;
            }

            let mut ack_spins = ACK_SPIN_BUDGET;
            while ack_spins > 0
                && crate::interrupts::TLB_SHOOTDOWN_ACK_COUNT.load(Ordering::Acquire)
                    < expected_acks
            {
                core::hint::spin_loop();
                ack_spins -= 1;
            }
            irq_spin_unlock(&SHOOTDOWN_LOCK, flags);
        }
        #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
        {
            // Inner-shareable broadcast TLB invalidation (`tlbi vmalle1is`) synchronizes all PEs.
            asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "dsb ish",
                "isb",
                options(nostack)
            );
        }
    }
}

/// Flushes local TLB entries across `[vaddr, vaddr + len)` with batched AArch64 barriers.
///
/// # Safety
/// Safe to invoke from kernel mode.
#[no_mangle]
pub unsafe extern "C" fn hr_tlb_flush_range(vaddr: u64, len: usize) {
    flush_tlb_range_pages(vaddr, len.div_ceil(PAGE_SIZE as usize));
}

/// Flushes all local TLB entries (including `CR4.PGE` global pages) and broadcasts an SMP
/// shootdown IPI when `online_cpus > 1`.
///
/// # Safety
/// Must be invoked in supervisor mode.
#[no_mangle]
pub unsafe extern "C" fn hr_broadcast_tlb_flush() {
    #[cfg(all(target_arch = "x86_64", target_os = "none", not(test)))]
    {
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        if (cr4 & (1 << 7)) != 0 {
            asm!("mov cr4, {}", in(reg) cr4 & !(1u64 << 7), options(nostack));
            asm!("mov cr4, {}", in(reg) cr4, options(nostack));
        } else {
            let cr3: u64;
            asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
            asm!("mov cr3, {}", in(reg) cr3, options(nostack));
        }
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    {
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack)
        );
    }
    if count_online_cpus() > 1 {
        hr_ap_ipi_shootdown(0);
    }
}
