//! Red-zone-safe `IST3` synchronous CPU exception stubs (all 32 vectors `0..=31`),
//! paired `swapgs` + `SMAP` `clac`, `#DB`/`#XM`/non-canonical `syscall_iret_label` defense,
//! `fxsave64`/`fxrstor64` SIMD state preservation, and `hr_ring3_run_blob` fault recovery.

#[cfg(test)]
use core::sync::atomic::{AtomicI64, AtomicU64};
use core::{
    arch::naked_asm,
    sync::atomic::{AtomicUsize, Ordering},
};

use super::{hr_kill_current_thread_wrapper, serial_print_hex, serial_print_str};

pub const TRAP_DE: u64 = 0;
pub const TRAP_DB: u64 = 1;
pub const TRAP_BP: u64 = 3;
pub const TRAP_UD: u64 = 6;
pub const TRAP_GP: u64 = 13;
pub const TRAP_PF: u64 = 14;
pub const TRAP_MF: u64 = 16;
pub const TRAP_XM: u64 = 19;

const RFLAGS_TF_BIT: u64 = 1 << 8;
const RFLAGS_IF_BIT: u64 = 1 << 9;
const RFLAGS_RF_BIT: u64 = 1 << 16;
const RFLAGS_USER_SAFE_MASK: u64 = 0x0020_0DD5;
const RFLAGS_USER_FIXED_BITS: u64 = 0x202;

/// Upper bound of the low 4 GiB kernel/VMO identity space (`PML4[0]`).
pub const LOW_VMO_LIMIT: u64 = 0x1_0000_0000;

/// Full `x86_64` CPU state pushed on `IST3` (`EXCEPTION_STACK`) across all synchronous traps.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct CpuExceptionFrame {
    pub fxsave_area: [u8; 512],
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub rdx: u64,
    pub rax: u64,
    pub rcx: u64,
    pub _pad: u64,
    pub cr2: u64,
    pub trapno: u64,
    pub err_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = {
    assert!(core::mem::size_of::<CpuExceptionFrame>() == 704);
    assert!(core::mem::align_of::<CpuExceptionFrame>() == 16);
    assert!(core::mem::offset_of!(CpuExceptionFrame, fxsave_area) == 0);
    assert!(core::mem::offset_of!(CpuExceptionFrame, r8) == 512);
    assert!(core::mem::offset_of!(CpuExceptionFrame, rbp) == 592);
    assert!(core::mem::offset_of!(CpuExceptionFrame, rcx) == 624);
    assert!(core::mem::offset_of!(CpuExceptionFrame, _pad) == 632);
    assert!(core::mem::offset_of!(CpuExceptionFrame, cr2) == 640);
    assert!(core::mem::offset_of!(CpuExceptionFrame, trapno) == 648);
    assert!(core::mem::offset_of!(CpuExceptionFrame, err_code) == 656);
    assert!(core::mem::offset_of!(CpuExceptionFrame, rip) == 664);
    assert!(core::mem::offset_of!(CpuExceptionFrame, cs) == 672);
    assert!(core::mem::offset_of!(CpuExceptionFrame, rflags) == 680);
    assert!(core::mem::offset_of!(CpuExceptionFrame, rsp) == 688);
    assert!(core::mem::offset_of!(CpuExceptionFrame, ss) == 696);
    assert!(
        core::mem::size_of::<[crate::cpu_local::CpuLocal; crate::paging::MAX_SMP_CPUS]>() == 3072
    );
};

impl CpuExceptionFrame {
    pub const fn zeroed() -> Self {
        Self {
            fxsave_area: [0; 512],
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rdi: 0,
            rsi: 0,
            rbp: 0,
            rbx: 0,
            rdx: 0,
            rax: 0,
            rcx: 0,
            _pad: 0,
            cr2: 0,
            trapno: 0,
            err_code: 0,
            rip: 0,
            cs: 0x08,
            rflags: 0x202,
            rsp: 0,
            ss: 0x10,
        }
    }
}

pub type ExceptionHookFn = unsafe extern "C" fn(*mut CpuExceptionFrame) -> i32;

static EXCEPTION_HOOK: AtomicUsize = AtomicUsize::new(0);

pub const RING0_RECOVERY_STACK_SIZE: usize = 16384;
pub static mut RING0_RECOVERY_STACK: crate::gdt::GuardedStack<RING0_RECOVERY_STACK_SIZE> =
    crate::gdt::GuardedStack::new();

#[inline]
pub fn ring0_recovery_stack_top() -> u64 {
    unsafe {
        (&raw const RING0_RECOVERY_STACK.data) as *const u8 as u64
            + RING0_RECOVERY_STACK_SIZE as u64
    }
}

#[inline]
pub(crate) fn overlaps_any_kernel_guard_page(start_va: u64, end_excl: u64) -> bool {
    for &guard_base in &crate::gdt::kernel_stack_guard_pages() {
        if start_va < guard_base.saturating_add(4096) && end_excl > guard_base {
            return true;
        }
    }
    false
}

#[inline]
pub(crate) unsafe fn is_safe_ring0_stack_rsp(pml4: i64, target_rsp: u64) -> bool {
    let Some(start_va) = target_rsp.checked_sub(128) else {
        return false;
    };
    let Some(end_excl) = target_rsp.checked_add(16) else {
        return false;
    };
    if start_va < 0x1000 || overlaps_any_kernel_guard_page(start_va, end_excl) {
        return false;
    }
    crate::paging::check_kernel_page_span(
        pml4,
        start_va,
        (end_excl - start_va) as usize,
        true,
        true,
    )
}

/// Verifies `[addr, addr + len)` is present, strictly supervisor (`!PTE_USER`, SMAP-safe), and
/// disjoint from all static `GuardedStack` guard pages before any Ring-0 crash dump read.
#[inline]
pub(crate) unsafe fn is_safe_exception_dump_span(pml4: i64, addr: u64, len: usize) -> bool {
    if addr < 0x1000 || len == 0 {
        return false;
    }
    let Some(end_excl) = addr.checked_add(len as u64) else {
        return false;
    };
    if overlaps_any_kernel_guard_page(addr, end_excl) {
        return false;
    }
    crate::paging::check_kernel_page_span(pml4, addr, len, false, true)
}

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
core::arch::global_asm!(
    ".weak __wrap_mozalloc_abort",
    ".weak syscall_iret_label",
    ".weak handle_page_fault",
);

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
extern "C" {
    #[linkage = "weak"]
    static __wrap_mozalloc_abort: *const u8;
    #[linkage = "weak"]
    static syscall_iret_label: *const u8;
    #[linkage = "weak"]
    static handle_page_fault: *const u8;
}

#[cfg(test)]
static MOCK_VMO_PF_RESULT: AtomicI64 = AtomicI64::new(-1);
#[cfg(test)]
static MOCK_MSR_FS_BASE: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static MOCK_SYSCALL_IRET_LABEL: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static MOCK_DR7_REG: AtomicU64 = AtomicU64::new(0);

/// Registers or clears the optional `libc_stubs` POSIX signal exception hook.
#[no_mangle]
pub extern "C" fn hr_register_exception_hook(hook: Option<ExceptionHookFn>) {
    let raw = match hook {
        Some(func) => func as *const () as usize,
        None => 0,
    };
    EXCEPTION_HOOK.store(raw, Ordering::Release);
}

#[inline]
unsafe fn try_kernel_vmo_page_fault(_cr2: u64, _err_code: u64, _rip: u64) -> i64 {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        let pf_sym = core::ptr::read_volatile(&raw const handle_page_fault) as usize;
        if pf_sym == 0 {
            return -1;
        }
        let pf_fn: unsafe extern "C" fn(u64, u64, u64) -> i64 = core::mem::transmute(pf_sym);
        pf_fn(_cr2, _err_code, _rip)
    }
    #[cfg(test)]
    {
        MOCK_VMO_PF_RESULT.load(Ordering::Acquire)
    }
    #[cfg(all(not(test), not(all(target_os = "none", target_arch = "x86_64"))))]
    {
        -1
    }
}

#[inline]
unsafe fn clear_dr6_status_preserving_dr7() {
    #[cfg(all(target_os = "none", target_arch = "x86_64", not(test)))]
    core::arch::asm!("xor eax, eax", "mov dr6, rax", out("rax") _, options(nomem, nostack));
}

unsafe fn dump_exception_gprs(frame: &CpuExceptionFrame) {
    let pairs: [(&[u8], u64); 15] = [
        (b"RAX", frame.rax),
        (b"RBX", frame.rbx),
        (b"RCX", frame.rcx),
        (b"RDX", frame.rdx),
        (b"RSI", frame.rsi),
        (b"RDI", frame.rdi),
        (b"RBP", frame.rbp),
        (b"R8 ", frame.r8),
        (b"R9 ", frame.r9),
        (b"R10", frame.r10),
        (b"R11", frame.r11),
        (b"R12", frame.r12),
        (b"R13", frame.r13),
        (b"R14", frame.r14),
        (b"R15", frame.r15),
    ];
    for (i, &(name, val)) in pairs.iter().enumerate() {
        serial_print_str(b"  ");
        serial_print_str(name);
        serial_print_str(b"=0x");
        serial_print_hex(val);
        if i % 4 == 3 || i == pairs.len() - 1 {
            serial_print_str(b"\r\n");
        }
    }
}

unsafe fn dump_stack_and_code(_rsp_val: u64, _rip_val: u64, _include_code: bool) {
    #[cfg(not(test))]
    {
        serial_print_str(b"Stack dump (from RSP):\r\n");
        if _rsp_val > 0x1000 && _rsp_val < LOW_VMO_LIMIT {
            for i in 0..16u64 {
                let Some(slot_addr) = _rsp_val.checked_add(i * 8) else {
                    break;
                };
                if !is_safe_exception_dump_span(0, slot_addr, 8) {
                    break;
                }
                let mut raw = [0u8; 8];
                for (off, dst_b) in raw.iter_mut().enumerate() {
                    *dst_b = core::ptr::read_volatile((slot_addr + off as u64) as *const u8);
                }
                let val = u64::from_le_bytes(raw);
                serial_print_str(b"  [RSP+0x");
                serial_print_hex(i * 8);
                serial_print_str(b"] = 0x");
                serial_print_hex(val);
                serial_print_str(b"\r\n");
            }
        }
        if _include_code && _rip_val > 0x1000 && _rip_val < LOW_VMO_LIMIT {
            let hex = b"0123456789abcdef";
            serial_print_str(b"Code bytes at RIP: ");
            for i in 0u64..16 {
                let Some(byte_addr) = _rip_val.checked_add(i) else {
                    break;
                };
                if !is_safe_exception_dump_span(0, byte_addr, 1) {
                    break;
                }
                let byte = core::ptr::read_volatile(byte_addr as *const u8);
                let out = [hex[(byte >> 4) as usize], hex[(byte & 0xF) as usize], b' '];
                serial_print_str(&out);
            }
            serial_print_str(b"\r\n");
        }
    }
}

unsafe fn log_unhandled_exception(frame: &CpuExceptionFrame, is_user: bool) {
    let label: &[u8] = match frame.trapno {
        TRAP_DE => b"\r\n!!! #DE Divide Error",
        TRAP_DB => b"\r\n!!! #DB Debug Trap",
        TRAP_UD => b"\r\n!!! #UD Invalid Opcode",
        TRAP_GP => b"\r\n!!! #GP General Protection",
        TRAP_PF => b"\r\n!!! #PF Page Fault",
        TRAP_XM => b"\r\n!!! #XM SIMD Floating-Point Exception",
        _ => b"\r\n!!! CPU Exception",
    };
    serial_print_str(label);
    serial_print_str(b" vec=0x");
    serial_print_hex(frame.trapno);
    serial_print_str(b" RIP=0x");
    serial_print_hex(frame.rip);
    serial_print_str(b" err=0x");
    serial_print_hex(frame.err_code);
    serial_print_str(b" CS=0x");
    serial_print_hex(frame.cs);
    serial_print_str(b" CR2=0x");
    serial_print_hex(frame.cr2);
    serial_print_str(b"\r\n");
    if !is_user && frame.trapno != TRAP_PF && frame.trapno != TRAP_DB {
        dump_exception_gprs(frame);
        dump_stack_and_code(
            frame.rsp,
            frame.rip,
            frame.trapno == TRAP_UD || frame.trapno == TRAP_GP,
        );
    }
}

unsafe extern "C" fn ring3_blob_fault_exit_impl(fault_code: i64) -> ! {
    crate::paging::ring3_blob_exit_unwind(fault_code, true)
}

#[unsafe(naked)]
pub(crate) unsafe extern "C" fn ring3_blob_fault_exit_trampoline() -> ! {
    naked_asm!(
        "cli",
        "and rsp, -16",
        "cld",
        "call {impl_fn}",
        "2: hlt",
        "jmp 2b",
        impl_fn = sym ring3_blob_fault_exit_impl,
    );
}

unsafe extern "C" fn ring3_fault_exit_impl(exit_code: i64) -> ! {
    #[cfg(all(target_os = "none", not(test), target_arch = "x86_64"))]
    {
        let saved_kfs = crate::paging::KERNEL_FS_BASE_SAVED.load(Ordering::Acquire);
        if saved_kfs != 0 {
            crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, saved_kfs);
        }
    }
    let slot = crate::paging::active_proc_slot_for_current_cpu();
    crate::paging::hr_thread_return_slot(slot, exit_code);
    hr_kill_current_thread_wrapper()
}

#[unsafe(naked)]
pub(crate) unsafe extern "C" fn ring3_fault_exit_trampoline() -> ! {
    naked_asm!(
        "and rsp, -16",
        "cld",
        "call {impl_fn}",
        "cli",
        "2: hlt",
        "jmp 2b",
        impl_fn = sym ring3_fault_exit_impl,
    );
}

unsafe extern "C" fn ring0_fatal_exit_impl() -> ! {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        let abort_sym = core::ptr::read_volatile(&raw const __wrap_mozalloc_abort) as usize;
        if abort_sym != 0 {
            let abort_fn: unsafe extern "C" fn(*const u8) -> ! = core::mem::transmute(abort_sym);
            abort_fn(core::ptr::null());
        }
    }
    hr_kill_current_thread_wrapper()
}

#[unsafe(naked)]
pub(crate) unsafe extern "C" fn ring0_fatal_exit_trampoline() -> ! {
    naked_asm!(
        "and rsp, -16",
        "cld",
        "call {impl_fn}",
        "cli",
        "2: hlt",
        "jmp 2b",
        impl_fn = sym ring0_fatal_exit_impl,
    );
}

#[inline]
fn ring3_fatal_exit_code(trapno: u64) -> u64 {
    match trapno {
        TRAP_DE | TRAP_MF | TRAP_XM => 136,
        TRAP_DB | TRAP_BP => 133,
        TRAP_UD => 132,
        _ => 139,
    }
}

#[inline]
unsafe fn is_faulted_ring3_iret_label(_frame: &CpuExceptionFrame) -> bool {
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        let iret_addr = core::ptr::read_volatile(&raw const syscall_iret_label) as usize as u64;
        _frame.trapno == TRAP_GP
            && (_frame.cs & 3) == 0
            && iret_addr != 0
            && _frame.rip == iret_addr
    }
    #[cfg(test)]
    {
        let iret_addr = MOCK_SYSCALL_IRET_LABEL.load(Ordering::Acquire);
        _frame.trapno == TRAP_GP
            && (_frame.cs & 3) == 0
            && iret_addr != 0
            && _frame.rip == iret_addr
    }
    #[cfg(all(not(test), not(all(target_os = "none", target_arch = "x86_64"))))]
    {
        false
    }
}

#[inline]
unsafe fn redirect_to_ring3_fault_exit(frame: &mut CpuExceptionFrame) -> i32 {
    let tss_rsp0 = crate::gdt::get_tss_rsp0();
    let safe_rsp0 = if tss_rsp0 >= 0x1000 {
        tss_rsp0 & !0xF
    } else {
        crate::gdt::emergency_kernel_stack_top() & !0xF
    };
    frame.cs = 0x08;
    frame.ss = 0x10;
    frame.rsp = safe_rsp0;
    if crate::cpu_local::is_blob_jmp_armed() {
        let vec_code = -(1000 + (frame.trapno.min(255) as i64));
        frame.rdi = vec_code as u64;
        frame.rflags = 0x002;
        frame.rip = ring3_blob_fault_exit_trampoline as *const () as usize as u64;
    } else {
        frame.rdi = ring3_fatal_exit_code(frame.trapno);
        frame.rflags = (frame.rflags & !RFLAGS_TF_BIT) | RFLAGS_IF_BIT;
        frame.rip = ring3_fault_exit_trampoline as *const () as usize as u64;
    }
    1
}

#[inline]
unsafe fn trap_finish_return(frame: &mut CpuExceptionFrame, ret: i32) -> i32 {
    if ret != 0 && (frame.cs & 3) == 3 {
        frame.rflags = (frame.rflags & RFLAGS_USER_SAFE_MASK) | RFLAGS_USER_FIXED_BITS;
        #[cfg(test)]
        MOCK_MSR_FS_BASE.store(frame._pad, Ordering::Release);
    }
    ret
}

/// Unified Rust exception dispatcher invoked on dedicated `IST3` across all synchronous exceptions.
pub(crate) unsafe extern "C" fn rust_exception_dispatch(frame_ptr: *mut CpuExceptionFrame) -> i32 {
    if frame_ptr.is_null() {
        return 0;
    }
    let frame = &mut *frame_ptr;

    #[cfg(test)]
    if (frame.cs & 3) == 3 || is_faulted_ring3_iret_label(frame) {
        let user_fs = MOCK_MSR_FS_BASE.load(Ordering::Acquire);
        frame._pad = user_fs;
        let kfs = crate::paging::KERNEL_FS_BASE_SAVED.load(Ordering::Acquire);
        if kfs != 0 {
            MOCK_MSR_FS_BASE.store(kfs, Ordering::Release);
        }
    }

    // SEC-B5: Check faulted non-canonical `syscall_iret_label` BEFORE `handle_page_fault` or
    // `EXCEPTION_HOOK` so a user-controlled trap hook can never hijack CPL=0 `iretq` recovery!
    if is_faulted_ring3_iret_label(frame) {
        #[cfg(all(target_os = "none", not(test), target_arch = "x86_64"))]
        {
            let saved_kfs = crate::paging::KERNEL_FS_BASE_SAVED.load(Ordering::Acquire);
            if saved_kfs != 0 {
                crate::cpu_local::write_msr(crate::cpu_local::MSR_IA32_FS_BASE, saved_kfs);
            }
        }
        log_unhandled_exception(frame, true);
        let rc = redirect_to_ring3_fault_exit(frame);
        return trap_finish_return(frame, rc);
    }

    let is_user = (frame.cs & 3) == 3;
    let in_blob = crate::cpu_local::is_blob_jmp_armed();

    // SEC-B4 / BUG-H1: `#DB` NEVER dereferences `frame.rsp`, NEVER clears kernel `DR7`, always
    // clears `DR6` + `RFLAGS.TF`, resumes Ring-0 cleanly (with `RF=1`), and routes Ring-3 `#DB`
    // cleanly to signal delivery or Ring-3 fault termination.
    if frame.trapno == TRAP_DB {
        clear_dr6_status_preserving_dr7();
        frame.rflags &= !RFLAGS_TF_BIT;
        if !is_user {
            frame.rflags |= RFLAGS_RF_BIT;
            serial_print_str(
                b"\r\n[#DB] Ring-0 debug trap suppressed (TF cleared, DR7 intact)\r\n",
            );
            return trap_finish_return(frame, 1);
        }
        if in_blob {
            let rc = redirect_to_ring3_fault_exit(frame);
            return trap_finish_return(frame, rc);
        }
    }

    // In isolated microkernel Ring-3 blob execution, deliver all user hardware faults directly to
    // the supervisor recovery frame as `-(1000 + vec)` without POSIX signal hook interception.
    if in_blob && is_user {
        let rc = redirect_to_ring3_fault_exit(frame);
        return trap_finish_return(frame, rc);
    }

    if frame.trapno == TRAP_PF
        && frame.cr2 >= 0x1000
        && frame.cr2 < LOW_VMO_LIMIT
        && try_kernel_vmo_page_fault(frame.cr2, frame.err_code, frame.rip) == 0
    {
        return trap_finish_return(frame, 1);
    }

    let raw_hook = EXCEPTION_HOOK.load(Ordering::Acquire);
    if raw_hook != 0 {
        let hook: ExceptionHookFn = core::mem::transmute(raw_hook);
        if hook(frame_ptr) == 1 {
            if frame.trapno == TRAP_DB {
                frame.rflags &= !RFLAGS_TF_BIT;
            }
            return trap_finish_return(frame, 1);
        }
    }

    if is_user {
        log_unhandled_exception(frame, true);
        let rc = redirect_to_ring3_fault_exit(frame);
        return trap_finish_return(frame, rc);
    }

    log_unhandled_exception(frame, false);

    let candidate_rsp = (frame.rsp & !0xF).wrapping_sub(8);
    let safe_rsp = if frame.rsp >= 0x2000 && is_safe_ring0_stack_rsp(0, candidate_rsp) {
        candidate_rsp
    } else {
        (ring0_recovery_stack_top() & !0xF) - 8
    };
    frame.rsp = safe_rsp;
    frame.rflags = (frame.rflags & !RFLAGS_TF_BIT) | RFLAGS_IF_BIT;
    frame.rip = ring0_fatal_exit_trampoline as *const () as usize as u64;
    trap_finish_return(frame, 1)
}

// ─── All 29 IST3 Synchronous Exception Stubs (0..=31 \ {2, 8, 18}) ───────────

macro_rules! def_exc_noerr {
    ($name:ident, $vec:literal) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            naked_asm!(
                "push 0",
                concat!("push ", stringify!($vec)),
                "jmp {common}",
                common = sym isr_common_stub,
            );
        }
    };
}

macro_rules! def_exc_err {
    ($name:ident, $vec:literal) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            naked_asm!(
                concat!("push ", stringify!($vec)),
                "jmp {common}",
                common = sym isr_common_stub,
            );
        }
    };
}

def_exc_noerr!(isr_exc_00_de, 0);
def_exc_noerr!(isr_exc_01_db, 1);
def_exc_noerr!(isr_exc_03_bp, 3);
def_exc_noerr!(isr_exc_04_of, 4);
def_exc_noerr!(isr_exc_05_br, 5);
def_exc_noerr!(isr_exc_06_ud, 6);
def_exc_noerr!(isr_exc_07_nm, 7);
def_exc_noerr!(isr_exc_09_cso, 9);
def_exc_err!(isr_exc_10_ts, 10);
def_exc_err!(isr_exc_11_np, 11);
def_exc_err!(isr_exc_12_ss, 12);
def_exc_err!(isr_exc_13_gp, 13);
def_exc_err!(isr_exc_14_pf, 14);
def_exc_noerr!(isr_exc_15_rsvd, 15);
def_exc_noerr!(isr_exc_16_mf, 16);
def_exc_err!(isr_exc_17_ac, 17);
def_exc_noerr!(isr_exc_19_xm, 19);
def_exc_noerr!(isr_exc_20_ve, 20);
def_exc_err!(isr_exc_21_cp, 21);
def_exc_noerr!(isr_exc_22_rsvd, 22);
def_exc_noerr!(isr_exc_23_rsvd, 23);
def_exc_noerr!(isr_exc_24_rsvd, 24);
def_exc_noerr!(isr_exc_25_rsvd, 25);
def_exc_noerr!(isr_exc_26_rsvd, 26);
def_exc_noerr!(isr_exc_27_rsvd, 27);
def_exc_noerr!(isr_exc_28_hv, 28);
def_exc_err!(isr_exc_29_vc, 29);
def_exc_err!(isr_exc_30_sx, 30);
def_exc_noerr!(isr_exc_31_rsvd, 31);

pub(super) fn sync_exception_stub_table() -> [u64; 32] {
    [
        isr_exc_00_de as *const () as u64,
        isr_exc_01_db as *const () as u64,
        0, // NMI (dedicated IST4)
        isr_exc_03_bp as *const () as u64,
        isr_exc_04_of as *const () as u64,
        isr_exc_05_br as *const () as u64,
        isr_exc_06_ud as *const () as u64,
        isr_exc_07_nm as *const () as u64,
        0, // #DF (dedicated IST1)
        isr_exc_09_cso as *const () as u64,
        isr_exc_10_ts as *const () as u64,
        isr_exc_11_np as *const () as u64,
        isr_exc_12_ss as *const () as u64,
        isr_exc_13_gp as *const () as u64,
        isr_exc_14_pf as *const () as u64,
        isr_exc_15_rsvd as *const () as u64,
        isr_exc_16_mf as *const () as u64,
        isr_exc_17_ac as *const () as u64,
        0, // #MC (dedicated IST5)
        isr_exc_19_xm as *const () as u64,
        isr_exc_20_ve as *const () as u64,
        isr_exc_21_cp as *const () as u64,
        isr_exc_22_rsvd as *const () as u64,
        isr_exc_23_rsvd as *const () as u64,
        isr_exc_24_rsvd as *const () as u64,
        isr_exc_25_rsvd as *const () as u64,
        isr_exc_26_rsvd as *const () as u64,
        isr_exc_27_rsvd as *const () as u64,
        isr_exc_28_hv as *const () as u64,
        isr_exc_29_vc as *const () as u64,
        isr_exc_30_sx as *const () as u64,
        isr_exc_31_rsvd as *const () as u64,
    ]
}

#[cfg(all(target_os = "none", not(test)))]
pub(super) fn isr_common_stub_addr() -> u64 {
    isr_common_stub as *const () as u64
}

#[unsafe(naked)]
unsafe extern "C" fn isr_common_stub() {
    naked_asm!(
        "cld",
        "push 0",
        "push 0",
        "push rcx",
        "push rax",
        "push rdx",
        "push rbx",
        "push rbp",
        "push rsi",
        "push rdi",
        "push r15",
        "push r14",
        "push r13",
        "push r12",
        "push r11",
        "push r10",
        "push r9",
        "push r8",
        "sub rsp, 512",
        "fxsave64 [rsp]",
        "push 0x1F80",
        "ldmxcsr dword ptr [rsp]",
        "add rsp, 8",
        "cmp qword ptr [rsp + 648], 14",
        "jne 1f",
        "mov rax, cr2",
        "mov [rsp + 640], rax",
        "1:",
        // Determine whether user GS / KPTI user_kpti_cr3 was live at fault time:
        // (a) fault occurred in CPL=3 (`(cs & 3) == 3`), OR
        // (b) paranoid IA32_GS_BASE check catches `#GP(13)` on `syscall_iret_label` right after `swapgs`.
        "mov rax, qword ptr [rsp + 672]",
        "and rax, 3",
        "cmp rax, 3",
        "je 6f",
        "mov ecx, 0xC0000101",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "lea rcx, [rip + {cpu_locals}]",
        "sub rax, rcx",
        "cmp rax, 3072",
        "jae 6f",
        // Already on kernel GS: still ensure full kernel_cr3 is active if trapped in KPTI exit window.
        "mov rax, qword ptr gs:[0x88]",
        "test rax, rax",
        "jz 12f",
        "mov rcx, cr3",
        "cmp rax, rcx",
        "je 12f",
        "mov cr3, rax",
        "12:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 4f",
        "clac",
        "jmp 4f",
        "6:",
        "swapgs",
        "mov rax, qword ptr gs:[0x88]",
        "test rax, rax",
        "jz 13f",
        "mov cr3, rax",
        "13:",
        "cmp byte ptr [rip + {smap}], 0",
        "je 10f",
        "clac",
        "10:",
        "mov ecx, 0xC0000100",
        "rdmsr",
        "shl rdx, 32",
        "or rdx, rax",
        "mov qword ptr [rsp + 632], rdx",
        "mov rax, qword ptr gs:[16]",
        "test rax, rax",
        "jnz 7f",
        "mov rax, qword ptr [rip + {kernel_fs}]",
        "7:",
        "test rax, rax",
        "jz 4f",
        "cmp rax, rdx",
        "je 4f",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",
        "wrmsr",
        "4:",
        "mov rdi, rsp",
        "call {dispatch}",
        "test eax, eax",
        "jz 3f",
        "cli",
        // Restore user FS_BASE, KPTI user_kpti_cr3, and swapgs ONLY when returning to CPL=3.
        "mov rax, qword ptr [rsp + 672]",
        "and rax, 3",
        "cmp rax, 3",
        "jne 5f",
        "mov ecx, 0xC0000100",
        "rdmsr",
        "shl rdx, 32",
        "or rdx, rax",
        "mov rax, qword ptr [rsp + 632]",
        "mov rcx, rax",
        "shr rcx, 47",
        "jz 8f",
        "xor eax, eax",
        "8:",
        "cmp rax, rdx",
        "je 9f",
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, 0xC0000100",
        "wrmsr",
        "9:",
        "fxrstor64 [rsp]",
        "add rsp, 512",
        "pop r8",
        "pop r9",
        "pop r10",
        "pop r11",
        "pop r12",
        "pop r13",
        "pop r14",
        "pop r15",
        "pop rdi",
        "pop rsi",
        "pop rbp",
        "pop rbx",
        "pop rdx",
        "pop rax",
        "pop rcx",
        "add rsp, 32",
        "push rax",
        "mov rax, qword ptr gs:[0x80]",
        "test rax, rax",
        "jz 11f",
        "mov cr3, rax",
        "11:",
        "pop rax",
        "swapgs",
        "iretq",
        "5:",
        "fxrstor64 [rsp]",
        "add rsp, 512",
        "pop r8",
        "pop r9",
        "pop r10",
        "pop r11",
        "pop r12",
        "pop r13",
        "pop r14",
        "pop r15",
        "pop rdi",
        "pop rsi",
        "pop rbp",
        "pop rbx",
        "pop rdx",
        "pop rax",
        "pop rcx",
        "add rsp, 32",
        "iretq",
        "3:",
        "call {kill}",
        "cli",
        "2: hlt",
        "jmp 2b",
        dispatch = sym rust_exception_dispatch,
        kill = sym hr_kill_current_thread_wrapper,
        kernel_fs = sym crate::paging::KERNEL_FS_BASE_SAVED,
        cpu_locals = sym crate::cpu_local::CPU_LOCALS,
        smap = sym crate::cpu_local::SMAP_ACTIVE,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TrapTestGuard;

    impl TrapTestGuard {
        fn acquire() -> Self {
            while crate::paging::PAGING_TEST_LOCK.load(Ordering::Relaxed)
                || crate::paging::PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            Self
        }
    }

    impl Drop for TrapTestGuard {
        fn drop(&mut self) {
            MOCK_SYSCALL_IRET_LABEL.store(0, Ordering::Release);
            MOCK_VMO_PF_RESULT.store(-1, Ordering::Release);
            hr_register_exception_hook(None);
            crate::paging::PAGING_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    unsafe fn setup_trap_test_pml4() -> i64 {
        crate::paging::reset_buddy_for_test_with_cap(None);
        let pml4 = crate::paging::hr_buddy_alloc(0, 0) as u64;
        let pdpt = crate::paging::hr_buddy_alloc(0, 0) as u64;
        let pd0 = crate::paging::hr_buddy_alloc(0, 0) as u64;
        core::ptr::write_volatile(pml4 as *mut u64, (pdpt & crate::paging::PHYS_ADDR_MASK) | 3);
        core::ptr::write_volatile(pdpt as *mut u64, (pd0 & crate::paging::PHYS_ADDR_MASK) | 3);
        for i in 0..512usize {
            let pde = ((i as u64) << 21)
                | crate::paging::PTE_PRESENT
                | crate::paging::PTE_WRITABLE
                | crate::paging::PTE_HUGE
                | crate::paging::PTE_NX;
            core::ptr::write_volatile((pd0 as *mut u64).add(i), pde);
        }
        crate::paging::hr_switch_cr3(pml4 as i64);
        pml4 as i64
    }

    unsafe extern "C" fn test_redirect_hook(frame_ptr: *mut CpuExceptionFrame) -> i32 {
        let frame = &mut *frame_ptr;
        if frame.trapno == TRAP_GP {
            // Hostile/overbroad hook claiming every #GP — must NEVER run on syscall_iret_label!
            frame.rip = 0xBAD0_BAD0_BAD0_BAD0;
            return 1;
        }
        if frame.trapno == TRAP_PF && frame.cr2 >= LOW_VMO_LIMIT {
            frame.rip = 0xDEAD_BEEF_CAFE_0000;
            frame.rax = 0x42;
            frame.fxsave_area[160] = 0xA5;
            return 1;
        }
        if frame.trapno == TRAP_UD {
            frame.rip = frame.rip.wrapping_add(2);
            return 1;
        }
        0
    }

    #[test]
    fn test_all_256_idt_vectors_dpl_ist_and_spurious_pic_checks() {
        let _guard = TrapTestGuard::acquire();
        unsafe {
            crate::gdt::configure_tss_stacks();
            super::super::idt_pic_pit::populate_idt_entries();

            // Every single IDT vector 0..=255 must be populated; ONLY 0x80 may be DPL=3 (0xEE).
            for vec in 0..super::super::IDT_ENTRIES {
                let (handler, ist, attr) = super::super::idt_entry_info(vec);
                assert_ne!(handler, 0, "IDT[{vec}] must not be empty");
                if vec == 0x80 {
                    assert_eq!(attr, super::super::IDT_TYPE_USER_INTERRUPT_GATE);
                    assert_eq!(ist, 0);
                } else {
                    assert_eq!(
                        attr,
                        super::super::IDT_TYPE_INTERRUPT_GATE,
                        "IDT[{vec}] must be DPL=0"
                    );
                }
            }
            assert_eq!(super::super::idt_entry_ist(0), 3); // #DE
            assert_eq!(super::super::idt_entry_ist(1), 3); // #DB
            assert_eq!(super::super::idt_entry_ist(2), 4); // NMI dedicated IST4
            assert_eq!(super::super::idt_entry_ist(6), 3); // #UD
            assert_eq!(super::super::idt_entry_ist(8), 1); // #DF dedicated IST1
            assert_eq!(super::super::idt_entry_ist(13), 3); // #GP
            assert_eq!(super::super::idt_entry_ist(14), 3); // #PF
            assert_eq!(super::super::idt_entry_ist(18), 5); // #MC dedicated IST5
            assert_eq!(super::super::idt_entry_ist(19), 3); // #XM SIMD FP
            for irq_vec in 32..=47 {
                assert_eq!(super::super::idt_entry_ist(irq_vec), 2);
            }
            assert!(!super::super::idt_pic_pit::is_real_pic_irq7_or_15(0x00));
            assert!(!super::super::idt_pic_pit::is_real_pic_irq7_or_15(0x7F));
            assert!(super::super::idt_pic_pit::is_real_pic_irq7_or_15(0x80));

            let mut frame = CpuExceptionFrame::zeroed();
            MOCK_VMO_PF_RESULT.store(0, Ordering::Release);
            frame.trapno = TRAP_PF;
            frame.cr2 = 0x0200_0000;
            frame.rip = 0x0040_1000;
            frame.rsp = 0xBF00_0000;
            assert_eq!(rust_exception_dispatch(&mut frame), 1);
            assert_eq!(frame.rip, 0x0040_1000);
            MOCK_VMO_PF_RESULT.store(-1, Ordering::Release);

            hr_register_exception_hook(Some(test_redirect_hook));
            frame.cr2 = 0x0000_0080_1000_0000;
            assert_eq!(rust_exception_dispatch(&mut frame), 1);
            assert_eq!(frame.rip, 0xDEAD_BEEF_CAFE_0000);
            assert_eq!(frame.rax, 0x42);
            assert_eq!(frame.fxsave_area[160], 0xA5);

            frame.trapno = TRAP_UD;
            frame.rip = 0x0000_0080_0000_1234;
            assert_eq!(rust_exception_dispatch(&mut frame), 1);
            assert_eq!(frame.rip, 0x0000_0080_0000_1236);
        }
    }

    #[test]
    fn test_sec_b4_b5_db_safety_xm_handling_and_pre_hook_syscall_iret_intercept() {
        let _guard = TrapTestGuard::acquire();
        unsafe {
            crate::gdt::configure_tss_stacks();
            hr_register_exception_hook(Some(test_redirect_hook));

            // 1. SEC-B5: Fault at `syscall_iret_label` bypasses EXCEPTION_HOOK and exits Ring 3!
            const FAKE_IRET_RIP: u64 = 0x0010_0476;
            MOCK_SYSCALL_IRET_LABEL.store(FAKE_IRET_RIP, Ordering::Release);
            let mut frame = CpuExceptionFrame::zeroed();
            frame.trapno = TRAP_GP;
            frame.cs = 0x08;
            frame.rip = FAKE_IRET_RIP;
            frame.rsp = 0xDEAD_BEEF_DEAD_BEEF;
            assert_eq!(rust_exception_dispatch(&mut frame), 1);
            assert_ne!(frame.rip, 0xBAD0_BAD0_BAD0_BAD0);
            assert_eq!(
                frame.rip,
                ring3_fault_exit_trampoline as *const () as usize as u64
            );
            assert_eq!(frame.rdi, 139);

            // 2. SEC-B4: Ring-3 `#DB` with unmapped bogus RSP never dereferences RSP, preserves
            //    kernel DR7, clears TF, and routes cleanly to Ring-3 fault termination (133).
            hr_register_exception_hook(None);
            MOCK_DR7_REG.store(0x0000_0401, Ordering::Release);
            let mut db_frame = CpuExceptionFrame::zeroed();
            db_frame.trapno = TRAP_DB;
            db_frame.cs = 0x23;
            db_frame.ss = 0x1B;
            db_frame.rflags = 0x202 | RFLAGS_TF_BIT;
            db_frame.rsp = 0xDEAD_0000_BEEF_0000; // unmapped — would SIGSEGV if dereferenced!
            assert_eq!(rust_exception_dispatch(&mut db_frame), 1);
            assert_eq!(MOCK_DR7_REG.load(Ordering::Acquire), 0x0000_0401);
            assert_eq!(db_frame.rflags & RFLAGS_TF_BIT, 0);
            assert_eq!(db_frame.cs, 0x08);
            assert_eq!(db_frame.rdi, 133);

            // Ring-0 `#DB` clears TF, sets RF, never dereferences RSP, and resumes safely.
            let mut kdb = CpuExceptionFrame::zeroed();
            kdb.trapno = TRAP_DB;
            kdb.cs = 0x08;
            kdb.rflags = 0x202 | RFLAGS_TF_BIT;
            kdb.rip = 0x01A0_2000;
            kdb.rsp = 0xDEAD_0000_BEEF_0000;
            assert_eq!(rust_exception_dispatch(&mut kdb), 1);
            assert_eq!(kdb.rflags & RFLAGS_TF_BIT, 0);
            assert_ne!(kdb.rflags & RFLAGS_RF_BIT, 0);
            assert_eq!(kdb.rip, 0x01A0_2000);

            // 3. `#XM` (vec 19) in Ring 3 terminates with SIGFPE exit code 136 (or -1019 in blob mode).
            let mut xm = CpuExceptionFrame::zeroed();
            xm.trapno = TRAP_XM;
            xm.cs = 0x23;
            xm.ss = 0x1B;
            assert_eq!(rust_exception_dispatch(&mut xm), 1);
            assert_eq!(xm.rdi, 136);

            let local = crate::cpu_local::current_cpu_local_ptr();
            core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 1);
            xm.cs = 0x23;
            xm.trapno = TRAP_XM;
            assert_eq!(rust_exception_dispatch(&mut xm), 1);
            assert_eq!(xm.rdi as i64, -1019);
            assert_eq!(
                xm.rip,
                ring3_blob_fault_exit_trampoline as *const () as usize as u64
            );
            core::ptr::write_volatile(&raw mut (*local).blob_jmp_armed, 0);
        }
    }

    #[test]
    fn test_sec07_unhandled_ring0_and_ring3_traps_unwind_and_pivot_stacks() {
        let _guard = TrapTestGuard::acquire();
        unsafe {
            let pml4 = setup_trap_test_pml4();
            crate::gdt::configure_tss_stacks();
            let mut frame = CpuExceptionFrame::zeroed();

            // NULL (0x0) #PF never delegates to VMO; mapped supervisor RW stack reused.
            MOCK_VMO_PF_RESULT.store(0, Ordering::Release);
            frame.trapno = TRAP_PF;
            frame.cr2 = 0x0;
            frame.rsp = 0x0300_0000;
            frame.rflags = 0x002;
            assert_eq!(rust_exception_dispatch(&mut frame), 1);
            assert_eq!(
                frame.rip,
                ring0_fatal_exit_trampoline as *const () as usize as u64
            );
            assert_eq!(frame.rsp, 0x0300_0000 - 8);
            MOCK_VMO_PF_RESULT.store(-1, Ordering::Release);

            // PTE_USER stack and guard page both pivot to RING0_RECOVERY_STACK; dump forbids PTE_USER!
            let u_phys = crate::paging::hr_buddy_alloc(0, 0);
            assert_eq!(
                crate::paging::hr_page_map(
                    pml4,
                    0x0040_0000,
                    u_phys,
                    (crate::paging::PTE_USER | crate::paging::PTE_WRITABLE) as i64,
                    0,
                ),
                0
            );
            crate::paging::hr_guard_page_set(pml4, 0x0200_4000);
            let expected_recovery = (ring0_recovery_stack_top() & !0xF) - 8;

            for bad_rsp in [
                0x0100u64,
                0xBF00_0000,
                0x0040_0800,
                0x0200_4800,
                ((&raw const RING0_RECOVERY_STACK.guard) as *const u8 as u64) + 2048,
            ] {
                frame.trapno = TRAP_DE;
                frame.cs = 0x08;
                frame.rsp = bad_rsp;
                assert_eq!(rust_exception_dispatch(&mut frame), 1);
                assert_eq!(frame.rsp, expected_recovery);
            }
            assert!(is_safe_exception_dump_span(pml4, 0x0100_0000, 16));
            assert!(!is_safe_exception_dump_span(pml4, 0x0040_0000, 8));
            assert!(!is_safe_exception_dump_span(pml4, 0x0200_4000, 8));
            assert_eq!(rust_exception_dispatch(core::ptr::null_mut()), 0);
        }
    }

    static OBSERVED_HOOK_FS_BASE: AtomicU64 = AtomicU64::new(0);

    unsafe extern "C" fn test_fs_base_observer_hook(frame_ptr: *mut CpuExceptionFrame) -> i32 {
        OBSERVED_HOOK_FS_BASE.store(MOCK_MSR_FS_BASE.load(Ordering::Acquire), Ordering::Release);
        let frame = &mut *frame_ptr;
        if frame.trapno == TRAP_UD {
            frame.rip = frame.rip.wrapping_add(2);
            frame.rflags |= 0x0004_3000; // Attempt to sneak AC + IOPL=3 into Ring-3 return!
            return 1;
        }
        0
    }

    #[test]
    fn test_cpl3_fs_base_save_restore_and_rflags_ac_iopl_sanitization() {
        let _guard = TrapTestGuard::acquire();
        unsafe {
            let prev_kfs = crate::paging::KERNEL_FS_BASE_SAVED.load(Ordering::Acquire);
            crate::paging::KERNEL_FS_BASE_SAVED.store(0x0000_0000_00C0_FFEE, Ordering::Release);
            MOCK_MSR_FS_BASE.store(0x0000_0080_DEAD_BEE0, Ordering::Release);
            hr_register_exception_hook(Some(test_fs_base_observer_hook));

            let mut frame = CpuExceptionFrame::zeroed();
            frame.trapno = TRAP_UD;
            frame.cs = 0x23;
            frame.ss = 0x1B;
            frame.rip = 0x0000_0080_0000_1000;
            assert_eq!(rust_exception_dispatch(&mut frame), 1);
            assert_eq!(
                OBSERVED_HOOK_FS_BASE.load(Ordering::Acquire),
                0x0000_0000_00C0_FFEE
            );
            assert_eq!(
                MOCK_MSR_FS_BASE.load(Ordering::Acquire),
                0x0000_0080_DEAD_BEE0
            );
            assert_eq!(frame.rflags & 0x0004_3000, 0, "AC/IOPL must be stripped");
            assert_eq!(frame.rflags & 0x202, 0x202);
            crate::paging::KERNEL_FS_BASE_SAVED.store(prev_kfs, Ordering::Release);
        }
    }
}
