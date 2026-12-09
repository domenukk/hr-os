//! Per-slot Ring-3 task launch/return jump buffers (`hr_thread_launch_slot`,
//! `hr_thread_return_slot`) with strict bounds validation (zero `& 63` aliasing), `O(1)`
//! `CpuLocal` CPU indexing (zero serializing `CPUID`), and `check_kernel_page_span`.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use core::arch::asm;
#[cfg(all(not(test), target_arch = "x86_64"))]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering};

use libhr_common::syscall::EINVAL;

#[cfg(all(not(test), target_arch = "x86_64"))]
use super::enter_ring3_with_rdi;
#[cfg(all(not(test), target_arch = "aarch64"))]
use super::hr_enter_ring3_with_arg;
#[cfg(all(not(test), target_arch = "x86_64"))]
use super::KERNEL_FS_BASE_SAVED;
#[cfg(target_arch = "x86_64")]
use super::{
    hr_get_active_pml4, is_canonical_addr, PAGE_SIZE, PHYS_ADDR_MASK, PTE_HUGE, PTE_PRESENT,
    PTE_USER, PTE_WRITABLE,
};

pub const MAX_PROC_JMP_SLOTS: usize = 64;
pub const MAX_SMP_CPUS: usize = 16;

#[cfg(not(all(not(test), target_arch = "aarch64")))]
pub(super) static mut PROC_JMP_BUFS: [[u64; 8]; MAX_PROC_JMP_SLOTS] = [[0; 8]; MAX_PROC_JMP_SLOTS];
pub(super) static PROC_JMP_ARMED: [AtomicBool; MAX_PROC_JMP_SLOTS] =
    [const { AtomicBool::new(false) }; MAX_PROC_JMP_SLOTS];
pub(crate) static ACTIVE_PROC_SLOT_BY_CPU: [AtomicUsize; MAX_SMP_CPUS] =
    [const { AtomicUsize::new(0) }; MAX_SMP_CPUS];
pub(crate) static PROC_SLOT_EXIT_CODES: [AtomicI64; MAX_PROC_JMP_SLOTS] =
    [const { AtomicI64::new(0) }; MAX_PROC_JMP_SLOTS];
#[cfg(all(not(test), target_arch = "x86_64"))]
static PROC_SAVED_FS_BASE: [AtomicU64; MAX_PROC_JMP_SLOTS] =
    [const { AtomicU64::new(0) }; MAX_PROC_JMP_SLOTS];

#[inline]
const fn validate_proc_slot(slot: i64) -> Option<usize> {
    if slot < 0 || slot >= MAX_PROC_JMP_SLOTS as i64 {
        None
    } else {
        Some(slot as usize)
    }
}

/// Resets the hardware stack pointer to `stack_top` and transfers control to `func`.
///
/// # Safety
/// `stack_top` must be 16-byte aligned and point to the top of a valid mapped supervisor stack.
#[no_mangle]
pub unsafe extern "C" fn hr_reset_stack_and_jmp(stack_top: i64, func: extern "C" fn()) -> ! {
    #[cfg(target_arch = "x86_64")]
    asm!("mov rsp, {}", "call {}", in(reg) stack_top, in(reg) func, options(noreturn));
    #[cfg(target_arch = "aarch64")]
    asm!("mov sp, {}", "blr {}", in(reg) stack_top, in(reg) func, options(noreturn));
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    loop {
        core::hint::spin_loop();
    }
}

/// Walks `pml4` (or active `CR3` if `0`) to verify every byte in `[vaddr, vaddr + len)` is mapped
/// `PTE_PRESENT`, `PTE_WRITABLE` across all levels when `require_writable`, and NOT user-mapped
/// (`effective PTE_USER == 0`) when `forbid_user`.
#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn check_kernel_page_span(
    pml4: i64,
    vaddr: u64,
    len: usize,
    require_writable: bool,
    forbid_user: bool,
) -> bool {
    if vaddr < PAGE_SIZE || len == 0 {
        return false;
    }
    let Some(end_excl) = vaddr.checked_add(len as u64) else {
        return false;
    };
    if !is_canonical_addr(vaddr) || !is_canonical_addr(end_excl - 1) {
        return false;
    }
    let raw_pml4 = if pml4 != 0 {
        pml4
    } else {
        hr_get_active_pml4()
    };
    if raw_pml4 == 0 {
        return false;
    }
    let pml4_ro = raw_pml4 as *const u64;
    let req = PTE_PRESENT | if require_writable { PTE_WRITABLE } else { 0 };

    let mut page_va = vaddr & !(PAGE_SIZE - 1);
    let last_page = (end_excl - 1) & !(PAGE_SIZE - 1);
    loop {
        let pml4e = core::ptr::read_volatile(pml4_ro.add(((page_va >> 39) & 0x1FF) as usize));
        if (pml4e & req) != req {
            return false;
        }
        let pdp_ro = (pml4e & PHYS_ADDR_MASK) as *const u64;
        let pdpte = core::ptr::read_volatile(pdp_ro.add(((page_va >> 30) & 0x1FF) as usize));
        if (pdpte & req) != req {
            return false;
        }
        if (pdpte & PTE_HUGE) != 0 {
            if forbid_user && ((pml4e & pdpte) & PTE_USER) != 0 {
                return false;
            }
            if page_va >= last_page {
                return true;
            }
            page_va += PAGE_SIZE;
            continue;
        }
        let pd_ro = (pdpte & PHYS_ADDR_MASK) as *const u64;
        let pde = core::ptr::read_volatile(pd_ro.add(((page_va >> 21) & 0x1FF) as usize));
        if (pde & req) != req {
            return false;
        }
        if (pde & PTE_HUGE) != 0 {
            if forbid_user && ((pml4e & pdpte & pde) & PTE_USER) != 0 {
                return false;
            }
            if page_va >= last_page {
                return true;
            }
            page_va += PAGE_SIZE;
            continue;
        }
        let pt_ro = (pde & PHYS_ADDR_MASK) as *const u64;
        let pte = core::ptr::read_volatile(pt_ro.add(((page_va >> 12) & 0x1FF) as usize));
        if (pte & req) != req {
            return false;
        }
        if forbid_user && ((pml4e & pdpte & pde & pte) & PTE_USER) != 0 {
            return false;
        }
        if page_va >= last_page {
            return true;
        }
        page_va += PAGE_SIZE;
    }
}

#[inline]
fn current_cpu_slot_idx() -> usize {
    crate::cpu_local::current_cpu_id()
}

#[inline]
pub(crate) fn active_proc_slot_for_current_cpu() -> i64 {
    ACTIVE_PROC_SLOT_BY_CPU[current_cpu_slot_idx()].load(Ordering::Acquire) as i64
}

/// Arms `PROC_JMP_BUFS[slot]` and enters Ring 3 at `(entry_rip, user_rsp, user_rdi)`.
/// Rejects out-of-range `slot < 0 || slot >= MAX_PROC_JMP_SLOTS` with `-EINVAL` (`-22`).
///
/// # Safety
/// Caller must have loaded a valid isolated `user_pml4` and Ring-0 `TSS.rsp0` stack.
#[no_mangle]
pub unsafe extern "C" fn hr_thread_launch_slot(
    slot: i64,
    entry_rip: u64,
    user_rsp: u64,
    user_rdi: u64,
) -> i64 {
    let Some(idx) = validate_proc_slot(slot) else {
        return -EINVAL;
    };
    ACTIVE_PROC_SLOT_BY_CPU[current_cpu_slot_idx()].store(idx, Ordering::Release);
    PROC_SLOT_EXIT_CODES[idx].store(0, Ordering::Release);
    if entry_rip == 0 {
        PROC_JMP_ARMED[idx].store(false, Ordering::Release);
        return 0;
    }
    #[cfg(all(not(test), target_arch = "x86_64"))]
    {
        if entry_rip >= super::CANONICAL_LOWER_HALF_LIMIT
            || user_rsp >= super::CANONICAL_LOWER_HALF_LIMIT
        {
            PROC_JMP_ARMED[idx].store(false, Ordering::Release);
            return -EINVAL;
        }
        let cur_fs = crate::cpu_local::read_msr(crate::cpu_local::MSR_IA32_FS_BASE);
        PROC_SAVED_FS_BASE[idx].store(cur_fs, Ordering::Release);
        let local = crate::cpu_local::current_cpu_local_ptr();
        let prev_depth = core::ptr::read_volatile(&raw const (*local).ring3_depth);
        let prev_kernel_cr3 = core::ptr::read_volatile(&raw const (*local).kernel_cr3);
        let kernel_root = super::clean_kernel_pml4();
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, 1);
        let jmp_buf_ptr = core::ptr::addr_of_mut!(PROC_JMP_BUFS[idx]) as *mut _;
        if hr_wasm::runtime::wasm_setjmp(jmp_buf_ptr) == 0 {
            PROC_JMP_ARMED[idx].store(true, Ordering::Release);
            enter_ring3_with_rdi(entry_rip, user_rsp, user_rdi);
        }
        PROC_JMP_ARMED[idx].store(false, Ordering::Release);
        PROC_JMP_BUFS[idx] = [0; 8];
        core::ptr::write_volatile(&raw mut (*local).ring3_depth, prev_depth);
        core::ptr::write_volatile(&raw mut (*local).user_fs_base, 0);
        core::ptr::write_volatile(&raw mut (*local).user_kpti_cr3, 0);
        if kernel_root != 0 {
            super::hr_switch_cr3(kernel_root as i64);
        } else {
            core::ptr::write_volatile(&raw mut (*local).kernel_cr3, prev_kernel_cr3);
        }
        let restore_fs = PROC_SAVED_FS_BASE[idx].load(Ordering::Acquire);
        if restore_fs != 0 {
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, restore_fs);
            core::ptr::write_volatile(&raw mut (*local).kernel_fs_base, restore_fs);
        }
        PROC_SLOT_EXIT_CODES[idx].load(Ordering::Acquire)
    }
    #[cfg(all(not(test), target_arch = "aarch64"))]
    {
        hr_enter_ring3_with_arg(entry_rip, user_rsp, user_rdi);
    }
    #[cfg(not(all(not(test), any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        PROC_JMP_BUFS[idx][0] = entry_rip;
        PROC_JMP_BUFS[idx][1] = user_rsp;
        PROC_JMP_BUFS[idx][2] = user_rdi;
        PROC_JMP_BUFS[idx][6] = user_rsp;
        PROC_JMP_BUFS[idx][7] = entry_rip;
        PROC_JMP_ARMED[idx].store(user_rsp != 0 && entry_rip != 0, Ordering::Release);
        PROC_SLOT_EXIT_CODES[idx].load(Ordering::Acquire)
    }
}

/// Atomically disarms `PROC_JMP_BUFS[idx]` and validates non-zero saved RSP/RIP words.
#[inline]
pub(crate) unsafe fn consume_armed_proc_jmp_slot(idx: usize) -> bool {
    if idx >= MAX_PROC_JMP_SLOTS || !PROC_JMP_ARMED[idx].swap(false, Ordering::AcqRel) {
        return false;
    }
    #[cfg(not(all(not(test), target_arch = "aarch64")))]
    {
        let saved_rsp = core::ptr::read_volatile(&raw const PROC_JMP_BUFS[idx][6]);
        let saved_rip = core::ptr::read_volatile(&raw const PROC_JMP_BUFS[idx][7]);
        saved_rsp != 0 && saved_rip != 0
    }
    #[cfg(all(not(test), target_arch = "aarch64"))]
    {
        false
    }
}

/// Unwinds an exited or faulted Ring-3 task in `slot` (`0..MAX_PROC_JMP_SLOTS`) back to its
/// saved Ring-0 caller context. Rejects out-of-range `slot` values cleanly without array aliasing.
///
/// # Safety
/// Must be called in Ring 0 / EL1 with kernel GS active.
#[no_mangle]
pub unsafe extern "C" fn hr_thread_return_slot(slot: i64, exit_code: i64) {
    if crate::cpu_local::is_blob_jmp_armed() {
        super::ring3_blob_exit_unwind(exit_code, false);
    }
    let Some(idx) = validate_proc_slot(slot) else {
        return;
    };
    PROC_SLOT_EXIT_CODES[idx].store(exit_code, Ordering::Release);
    let can_longjmp = consume_armed_proc_jmp_slot(idx);
    #[cfg(all(not(test), target_arch = "x86_64"))]
    {
        if !can_longjmp {
            for &b in b"[PAGING] hr_thread_return_slot: ignored unarmed/zero-RIP jmp_buf\r\n" {
                crate::hw_io::serial_putchar(b);
            }
            return;
        }
        let mut restore_fs = PROC_SAVED_FS_BASE[idx].load(Ordering::Acquire);
        if restore_fs == 0 {
            restore_fs = KERNEL_FS_BASE_SAVED.load(Ordering::Acquire);
        }
        if restore_fs != 0 {
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, restore_fs);
        }
        let jmp_buf_ptr = core::ptr::addr_of!(PROC_JMP_BUFS[idx]) as *const _;
        hr_wasm::runtime::wasm_longjmp(jmp_buf_ptr, 1);
    }
    #[cfg(not(all(not(test), target_arch = "x86_64")))]
    core::hint::black_box(can_longjmp);
}

/// Launches a Ring-3 task on the current CPU's active slot.
///
/// # Safety
/// Caller must uphold Ring-3 entry invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_thread_launch(entry_rip: u64, user_rsp: u64, user_rdi: u64) {
    let exit_code = hr_thread_launch_slot(
        active_proc_slot_for_current_cpu(),
        entry_rip,
        user_rsp,
        user_rdi,
    );
    core::hint::black_box(exit_code);
}

/// Unwinds the current CPU's active Ring-3 task slot with status `0`.
///
/// # Safety
/// Must be invoked from supervisor context.
#[no_mangle]
pub unsafe extern "C" fn hr_thread_return() {
    hr_thread_return_slot(active_proc_slot_for_current_cpu(), 0);
}
