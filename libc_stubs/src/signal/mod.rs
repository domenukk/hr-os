//! POSIX & glibc `x86_64` `sigaction`, `signal`, `sigaltstack`, and synchronous hardware
//! exception-to-`SA_SIGINFO` (`siginfo_t` / `ucontext_t`) trap delivery for SpiderMonkey JIT/Wasm.

use core::{
    ffi::c_void,
    sync::atomic::{AtomicBool, Ordering},
};

use crate::{
    errno_impl::{set_errno_ret, EINTR, EINVAL, ENOMEM, ENOSYS, EPERM},
    pthread::MAX_THREADS,
};

pub const NSIG_MAX: i32 = 64;
const SIG_TABLE_LEN: usize = NSIG_MAX as usize;
pub const SIGSET_NWORDS: usize = 16;
const SIGSET_BITS_PER_WORD: usize = 64;

pub const SIGILL: i32 = 4;
pub const SIGBUS: i32 = 7;
pub const SIGFPE: i32 = 8;
pub const SIGKILL: i32 = 9;
pub const SIGSEGV: i32 = 11;
pub const SIGSTOP: i32 = 19;

pub const SIG_DFL: usize = 0;
pub const SIG_IGN: usize = 1;
pub const SIG_ERR: usize = usize::MAX;

pub const SA_SIGINFO: i32 = 0x0000_0004;
pub const SA_ONSTACK: i32 = 0x0800_0000;
pub const SA_RESTART: i32 = 0x1000_0000;
pub const SA_NODEFER: i32 = 0x4000_0000;
pub const SA_RESETHAND: i32 = -0x8000_0000i32;

pub const SS_ONSTACK: i32 = 1;
pub const SS_DISABLE: i32 = 2;
pub const MINSIGSTKSZ: usize = 2048;

pub const SI_KERNEL: i32 = 0x80;
pub const SEGV_MAPERR: i32 = 1;
pub const SEGV_ACCERR: i32 = 2;
pub const ILL_ILLOPN: i32 = 2;
pub const FPE_INTDIV: i32 = 1;

pub const TRAP_DE: u64 = 0;
pub const TRAP_UD: u64 = 6;
pub const TRAP_GP: u64 = 13;
pub const TRAP_PF: u64 = 14;

pub const REG_R8: usize = 0;
pub const REG_R9: usize = 1;
pub const REG_R10: usize = 2;
pub const REG_R11: usize = 3;
pub const REG_R12: usize = 4;
pub const REG_R13: usize = 5;
pub const REG_R14: usize = 6;
pub const REG_R15: usize = 7;
pub const REG_RDI: usize = 8;
pub const REG_RSI: usize = 9;
pub const REG_RBP: usize = 10;
pub const REG_RBX: usize = 11;
pub const REG_RDX: usize = 12;
pub const REG_RAX: usize = 13;
pub const REG_RCX: usize = 14;
pub const REG_RSP: usize = 15;
pub const REG_RIP: usize = 16;
pub const REG_EFL: usize = 17;
pub const REG_CSGSFS: usize = 18;
pub const REG_ERR: usize = 19;
pub const REG_TRAPNO: usize = 20;
pub const REG_OLDMASK: usize = 21;
pub const REG_CR2: usize = 22;

/// Unprivileged ALU/direction/ID `RFLAGS` mask (`CF|PF|AF|ZF|SF|DF|OF|ID`); strictly forbids
/// forging `AC` (`0x40000`), `RF` (`0x10000`), `NT` (`0x4000`), `IOPL` (`0x3000`), `IF`, or `TF`.
pub const USER_MODIFIABLE_RFLAGS: u64 = 0x0000_0000_0020_0CD5;
/// Exclusive upper bound for Ring-3 (`CPL == 3`) `ucontext` `RIP` and `RSP` writebacks
/// (leaves a 4 KiB non-canonical guard page below `1 << 47`).
pub const USER_LOWER_CANONICAL_LIMIT: u64 = 0x0000_7FFF_FFFF_F000;
const MIN_VALID_FRAME_ADDR: u64 = 0x1000;
#[cfg(all(
    target_arch = "x86_64",
    target_os = "none",
    not(feature = "servo_user"),
    not(test)
))]
pub(super) const X86_RFLAGS_IF: u64 = 1 << 9;
#[cfg(all(
    target_arch = "aarch64",
    target_os = "none",
    not(feature = "servo_user"),
    not(test)
))]
pub(super) const AARCH64_DAIF_I: u64 = 1 << 7;

/// Returns `true` when `addr` is a 48-bit sign-extended canonical `x86_64` virtual address.
#[inline]
pub const fn is_canonical_x86_64_addr(addr: u64) -> bool {
    let sign = (addr as i64) >> 47;
    sign == 0 || sign == -1
}

/// C-ABI mirror of `runtime_nostd::interrupts::CpuExceptionFrame` (`704` bytes, 16-byte aligned).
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

/// Exact glibc `x86_64` `struct sigaction` (`152` bytes, `sa_flags` at offset `136` = `0x88`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinuxSigAction {
    pub sa_handler: usize,
    pub sa_mask: [u64; SIGSET_NWORDS],
    pub sa_flags: i32,
    pub _pad: i32,
    pub sa_restorer: usize,
}

impl LinuxSigAction {
    pub const fn default_dfl() -> Self {
        Self {
            sa_handler: SIG_DFL,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: 0,
            _pad: 0,
            sa_restorer: 0,
        }
    }
}

/// Exact glibc `x86_64` `stack_t` (`24` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackT {
    pub ss_sp: usize,
    pub ss_flags: i32,
    pub _pad: i32,
    pub ss_size: usize,
}

impl StackT {
    pub const fn disabled() -> Self {
        Self {
            ss_sp: 0,
            ss_flags: SS_DISABLE,
            _pad: 0,
            ss_size: 0,
        }
    }
}

/// Exact glibc `x86_64` `siginfo_t` (`128` bytes, `si_addr` at offset `+16`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxSigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub _pad0: i32,
    pub si_addr: usize,
    pub _pad: [u8; 104],
}

/// Exact glibc `x86_64` `ucontext_t` (`968` bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxUContext {
    pub uc_flags: u64,
    pub uc_link: usize,
    pub uc_stack: StackT,
    pub uc_mcontext_gregs: [i64; 23],
    pub uc_mcontext_fpregs: usize,
    pub __reserved1: [u64; 8],
    pub uc_sigmask: [u64; SIGSET_NWORDS],
    pub __fpregs_mem: [u8; 512],
    pub __ssp: [u64; 4],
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

    assert!(core::mem::size_of::<LinuxSigAction>() == 152);
    assert!(core::mem::offset_of!(LinuxSigAction, sa_handler) == 0);
    assert!(core::mem::offset_of!(LinuxSigAction, sa_mask) == 8);
    assert!(core::mem::offset_of!(LinuxSigAction, sa_flags) == 136);
    assert!(core::mem::offset_of!(LinuxSigAction, sa_restorer) == 144);

    assert!(core::mem::size_of::<StackT>() == 24);
    assert!(core::mem::offset_of!(StackT, ss_sp) == 0);
    assert!(core::mem::offset_of!(StackT, ss_flags) == 8);
    assert!(core::mem::offset_of!(StackT, ss_size) == 16);

    assert!(core::mem::size_of::<LinuxSigInfo>() == 128);
    assert!(core::mem::offset_of!(LinuxSigInfo, si_signo) == 0);
    assert!(core::mem::offset_of!(LinuxSigInfo, si_errno) == 4);
    assert!(core::mem::offset_of!(LinuxSigInfo, si_code) == 8);
    assert!(core::mem::offset_of!(LinuxSigInfo, si_addr) == 16);

    assert!(core::mem::size_of::<LinuxUContext>() == 968);
    assert!(core::mem::offset_of!(LinuxUContext, uc_flags) == 0);
    assert!(core::mem::offset_of!(LinuxUContext, uc_link) == 8);
    assert!(core::mem::offset_of!(LinuxUContext, uc_stack) == 16);
    assert!(core::mem::offset_of!(LinuxUContext, uc_mcontext_gregs) == 40);
    assert!(core::mem::offset_of!(LinuxUContext, uc_mcontext_gregs) + REG_RBP * 8 == 120);
    assert!(core::mem::offset_of!(LinuxUContext, uc_mcontext_gregs) + REG_RSP * 8 == 160);
    assert!(core::mem::offset_of!(LinuxUContext, uc_mcontext_gregs) + REG_RIP * 8 == 168);
    assert!(core::mem::offset_of!(LinuxUContext, uc_mcontext_gregs) + REG_CR2 * 8 == 216);
    assert!(core::mem::offset_of!(LinuxUContext, uc_mcontext_fpregs) == 224);
    assert!(core::mem::offset_of!(LinuxUContext, __reserved1) == 232);
    assert!(core::mem::offset_of!(LinuxUContext, uc_sigmask) == 296);
    assert!(core::mem::offset_of!(LinuxUContext, __fpregs_mem) == 424);
    assert!(core::mem::offset_of!(LinuxUContext, __ssp) == 936);
};

static SIG_LOCK: AtomicBool = AtomicBool::new(false);
#[cfg(test)]
static TEST_ACTIVE_FS_BASE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
static HOOK_REGISTERED: AtomicBool = AtomicBool::new(false);

static mut SIGACTIONS: [LinuxSigAction; SIG_TABLE_LEN] =
    [LinuxSigAction::default_dfl(); SIG_TABLE_LEN];
static mut USER_SIGACTIONS: [LinuxSigAction; SIG_TABLE_LEN] =
    [LinuxSigAction::default_dfl(); SIG_TABLE_LEN];
static mut THREAD_ALTSTACKS: [StackT; MAX_THREADS] = [StackT::disabled(); MAX_THREADS];
static mut THREAD_SIG_DEPTH: [u32; MAX_THREADS] = [0; MAX_THREADS];
static mut THREAD_SIG_ACTIVE_MASK: [u64; MAX_THREADS] = [0; MAX_THREADS];
static mut THREAD_ON_ALTSTACK: [bool; MAX_THREADS] = [false; MAX_THREADS];

#[inline(always)]
fn mask_local_irqs() -> u64 {
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    unsafe {
        let flags: u64;
        core::arch::asm!("pushfq; pop {}; cli", out(reg) flags, options(nomem));
        return flags;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    unsafe {
        let daif: u64;
        core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
        core::arch::asm!("msr daifset, #2", options(nomem, nostack));
        return daif;
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    )))]
    {
        0
    }
}

#[inline(always)]
fn unmask_local_irqs(saved: u64) {
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    if (saved & X86_RFLAGS_IF) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack));
        }
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    if (saved & AARCH64_DAIF_I) == 0 {
        unsafe {
            core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
        }
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    )))]
    core::hint::black_box(saved);
}

pub(crate) struct SigTableLockGuard {
    saved_irq_flags: u64,
}

impl SigTableLockGuard {
    #[inline]
    pub(crate) fn try_acquire() -> Option<Self> {
        let flags = mask_local_irqs();
        if !SIG_LOCK.swap(true, Ordering::Acquire) {
            Some(Self {
                saved_irq_flags: flags,
            })
        } else {
            unmask_local_irqs(flags);
            None
        }
    }

    #[inline]
    fn acquire() -> Self {
        loop {
            while SIG_LOCK.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
            if let Some(guard) = Self::try_acquire() {
                return guard;
            }
        }
    }
}

impl Drop for SigTableLockGuard {
    #[inline]
    fn drop(&mut self) {
        SIG_LOCK.store(false, Ordering::Release);
        unmask_local_irqs(self.saved_irq_flags);
    }
}

/// Returns `true` iff the current thread is executing inside a synchronous signal/trap handler.
#[inline]
pub(crate) fn is_in_signal_dispatch() -> bool {
    unsafe {
        let slot = current_sig_slot();
        core::ptr::read_volatile(&raw const THREAD_SIG_DEPTH[slot]) > 0
    }
}

#[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
#[inline]
unsafe fn ensure_exception_hook_registered() {
    extern "C" {
        fn hr_register_exception_hook(
            hook: Option<unsafe extern "C" fn(*mut CpuExceptionFrame) -> i32>,
        );
    }
    if !HOOK_REGISTERED.swap(true, Ordering::AcqRel) {
        hr_register_exception_hook(Some(libc_exception_signal_bridge));
    }
}

#[cfg(all(not(test), target_arch = "x86_64"))]
#[inline]
unsafe fn read_active_fs_base() -> u64 {
    crate::pthread::get_fs_base_pub()
}

#[cfg(all(not(test), target_arch = "x86_64"))]
#[inline]
unsafe fn write_active_fs_base(val: u64) {
    crate::pthread::set_fs_base_pub(val);
}

#[cfg(all(not(test), not(target_arch = "x86_64")))]
#[inline]
unsafe fn read_active_fs_base() -> u64 {
    0
}

#[cfg(all(not(test), not(target_arch = "x86_64")))]
#[inline]
unsafe fn write_active_fs_base(_val: u64) {}

#[cfg(test)]
#[inline]
unsafe fn read_active_fs_base() -> u64 {
    TEST_ACTIVE_FS_BASE.load(Ordering::Acquire)
}

#[cfg(test)]
#[inline]
unsafe fn write_active_fs_base(val: u64) {
    TEST_ACTIVE_FS_BASE.store(val, Ordering::Release);
}

#[inline]
unsafe fn current_sig_slot() -> usize {
    let slot = crate::pthread::CURRENT_SLOT;
    if slot < MAX_THREADS {
        slot
    } else {
        0
    }
}

#[inline]
fn map_hardware_trap(frame: &CpuExceptionFrame) -> Option<(i32, i32, usize)> {
    match frame.trapno {
        TRAP_PF => {
            let code = if (frame.err_code & 1) == 0 {
                SEGV_MAPERR
            } else {
                SEGV_ACCERR
            };
            Some((SIGSEGV, code, frame.cr2 as usize))
        }
        TRAP_UD => Some((SIGILL, ILL_ILLOPN, frame.rip as usize)),
        TRAP_DE => Some((SIGFPE, FPE_INTDIV, frame.rip as usize)),
        TRAP_GP => Some((SIGSEGV, SI_KERNEL, 0)),
        _ => None,
    }
}

pub(crate) fn populate_ucontext_from_frame(
    uctx: &mut LinuxUContext,
    frame: &CpuExceptionFrame,
    uc_stack: StackT,
    old_mask: u64,
) {
    uctx.uc_flags = 0;
    uctx.uc_link = 0;
    uctx.uc_stack = uc_stack;
    uctx.uc_mcontext_gregs = [
        frame.r8 as i64,
        frame.r9 as i64,
        frame.r10 as i64,
        frame.r11 as i64,
        frame.r12 as i64,
        frame.r13 as i64,
        frame.r14 as i64,
        frame.r15 as i64,
        frame.rdi as i64,
        frame.rsi as i64,
        frame.rbp as i64,
        frame.rbx as i64,
        frame.rdx as i64,
        frame.rax as i64,
        frame.rcx as i64,
        frame.rsp as i64,
        frame.rip as i64,
        frame.rflags as i64,
        (frame.cs & 0xFFFF) as i64,
        frame.err_code as i64,
        frame.trapno as i64,
        old_mask as i64,
        frame.cr2 as i64,
    ];
    uctx.__reserved1 = [0; 8];
    uctx.uc_sigmask = [0; SIGSET_NWORDS];
    uctx.uc_sigmask[0] = old_mask;
    uctx.__fpregs_mem = frame.fxsave_area;
    uctx.__ssp = [0; 4];
}

pub(crate) fn write_ucontext_back_to_frame(
    frame: &mut CpuExceptionFrame,
    uctx: &LinuxUContext,
) -> bool {
    let new_rip = uctx.uc_mcontext_gregs[REG_RIP] as u64;
    let new_rsp = uctx.uc_mcontext_gregs[REG_RSP] as u64;
    let is_ring3_frame = (frame.cs & 3) == 3;
    if new_rip < MIN_VALID_FRAME_ADDR
        || new_rsp < MIN_VALID_FRAME_ADDR
        || !is_canonical_x86_64_addr(new_rip)
        || !is_canonical_x86_64_addr(new_rsp)
    {
        return false;
    }
    if is_ring3_frame
        && (new_rip >= USER_LOWER_CANONICAL_LIMIT || new_rsp >= USER_LOWER_CANONICAL_LIMIT)
    {
        return false;
    }

    let raw_mask = u32::from_le_bytes([
        frame.fxsave_area[28],
        frame.fxsave_area[29],
        frame.fxsave_area[30],
        frame.fxsave_area[31],
    ]);
    let eff_mask = if raw_mask == 0 { 0x0000_FFBF } else { raw_mask };

    frame.r8 = uctx.uc_mcontext_gregs[REG_R8] as u64;
    frame.r9 = uctx.uc_mcontext_gregs[REG_R9] as u64;
    frame.r10 = uctx.uc_mcontext_gregs[REG_R10] as u64;
    frame.r11 = uctx.uc_mcontext_gregs[REG_R11] as u64;
    frame.r12 = uctx.uc_mcontext_gregs[REG_R12] as u64;
    frame.r13 = uctx.uc_mcontext_gregs[REG_R13] as u64;
    frame.r14 = uctx.uc_mcontext_gregs[REG_R14] as u64;
    frame.r15 = uctx.uc_mcontext_gregs[REG_R15] as u64;
    frame.rdi = uctx.uc_mcontext_gregs[REG_RDI] as u64;
    frame.rsi = uctx.uc_mcontext_gregs[REG_RSI] as u64;
    frame.rbp = uctx.uc_mcontext_gregs[REG_RBP] as u64;
    frame.rbx = uctx.uc_mcontext_gregs[REG_RBX] as u64;
    frame.rdx = uctx.uc_mcontext_gregs[REG_RDX] as u64;
    frame.rax = uctx.uc_mcontext_gregs[REG_RAX] as u64;
    frame.rcx = uctx.uc_mcontext_gregs[REG_RCX] as u64;
    frame.rsp = new_rsp;
    frame.rip = new_rip;
    let new_efl = uctx.uc_mcontext_gregs[REG_EFL] as u64;
    frame.rflags = (frame.rflags & !USER_MODIFIABLE_RFLAGS) | (new_efl & USER_MODIFIABLE_RFLAGS);
    frame.fxsave_area = uctx.__fpregs_mem;
    let masked_mxcsr = u32::from_le_bytes([
        frame.fxsave_area[24],
        frame.fxsave_area[25],
        frame.fxsave_area[26],
        frame.fxsave_area[27],
    ]) & eff_mask;
    frame.fxsave_area[24..28].copy_from_slice(&masked_mxcsr.to_le_bytes());
    frame.fxsave_area[28..32].copy_from_slice(&raw_mask.to_le_bytes());
    true
}

struct SignalDispatchGuard {
    slot: usize,
    prev_depth: u32,
    prev_mask: u64,
    prev_ss_flags: i32,
    prev_on_altstack: bool,
    restore_fs_base: u64,
}

impl Drop for SignalDispatchGuard {
    fn drop(&mut self) {
        unsafe {
            if self.restore_fs_base != 0 && read_active_fs_base() != self.restore_fs_base {
                write_active_fs_base(self.restore_fs_base);
            }
            THREAD_SIG_DEPTH[self.slot] = self.prev_depth;
            THREAD_SIG_ACTIVE_MASK[self.slot] = self.prev_mask;
            THREAD_ALTSTACKS[self.slot].ss_flags = self.prev_ss_flags;
            THREAD_ON_ALTSTACK[self.slot] = self.prev_on_altstack;
        }
    }
}

unsafe fn compute_altstack_pivot_top(alt: StackT, sa_flags: i32) -> Option<usize> {
    if (sa_flags & SA_ONSTACK) == 0
        || (alt.ss_flags & (SS_DISABLE | SS_ONSTACK)) != 0
        || alt.ss_sp == 0
        || alt.ss_size < MINSIGSTKSZ
    {
        return None;
    }
    let alt_end = alt.ss_sp.checked_add(alt.ss_size)?;
    let alt_top = alt_end & !0xFusize;
    if alt_top <= alt.ss_sp
        || !is_canonical_x86_64_addr(alt.ss_sp as u64)
        || !is_canonical_x86_64_addr(alt_top as u64)
        || !crate::process::access_ok_write(alt.ss_sp as u64, alt.ss_size as u64)
    {
        return None;
    }
    Some(alt_top)
}

unsafe fn enter_signal_dispatch(
    slot: usize,
    idx: usize,
    action: &LinuxSigAction,
) -> Option<(SignalDispatchGuard, u64, Option<usize>)> {
    let prev_depth = THREAD_SIG_DEPTH[slot];
    let prev_mask = THREAD_SIG_ACTIVE_MASK[slot];
    let prev_on_altstack = THREAD_ON_ALTSTACK[slot];
    let sig_bit = 1u64 << idx;
    let nodefer = (action.sa_flags & SA_NODEFER) != 0;

    // Strict single-depth IST3 guard: x86_64 `IST=3` resets `RSP = TSS.ist3` unconditionally on
    // every trap (even after pivoting to `SA_ONSTACK`), so ANY nested trap while `prev_depth >= 1`
    // MUST fail closed instead of overwriting the outer `CpuExceptionFrame` on `IST3`.
    if prev_depth >= 1 || (!nodefer && (prev_mask & sig_bit) != 0) {
        return None;
    }

    let saved_fs_base = read_active_fs_base();
    let expected_fs = crate::pthread::TCB[slot].fs_base;
    let restore_fs_base = if saved_fs_base != 0 {
        saved_fs_base
    } else {
        expected_fs
    };

    let prev_alt = THREAD_ALTSTACKS[slot];
    let alt_pivot_top = compute_altstack_pivot_top(prev_alt, action.sa_flags);
    if alt_pivot_top.is_some() {
        THREAD_ALTSTACKS[slot].ss_flags = prev_alt.ss_flags | SS_ONSTACK;
        THREAD_ON_ALTSTACK[slot] = true;
    }
    THREAD_SIG_DEPTH[slot] = prev_depth + 1;
    let added_mask = action.sa_mask[0] | if nodefer { 0 } else { sig_bit };
    THREAD_SIG_ACTIVE_MASK[slot] = prev_mask | added_mask;

    let guard = SignalDispatchGuard {
        slot,
        prev_depth,
        prev_mask,
        prev_ss_flags: prev_alt.ss_flags,
        prev_on_altstack,
        restore_fs_base,
    };
    if expected_fs != 0 && saved_fs_base != expected_fs {
        write_active_fs_base(expected_fs);
    }
    Some((guard, prev_mask, alt_pivot_top))
}

#[cfg(target_arch = "x86_64")]
unsafe fn invoke_siginfo_on_altstack(
    handler: unsafe extern "C" fn(i32, *mut LinuxSigInfo, *mut c_void),
    signo: i32,
    info_ptr: *mut LinuxSigInfo,
    uctx_ptr: *mut c_void,
    alt_top: usize,
) {
    core::arch::asm!(
        "mov r12, rsp",
        "mov rsp, {alt_sp}",
        "call {func}",
        "mov rsp, r12",
        alt_sp = in(reg) alt_top,
        func = in(reg) handler,
        in("edi") signo,
        in("rsi") info_ptr,
        in("rdx") uctx_ptr,
        out("r12") _,
        clobber_abi("C"),
    );
}

#[cfg(target_arch = "x86_64")]
unsafe fn invoke_plain_handler_on_altstack(
    handler: unsafe extern "C" fn(i32),
    signo: i32,
    alt_top: usize,
) {
    core::arch::asm!(
        "mov r12, rsp",
        "mov rsp, {alt_sp}",
        "call {func}",
        "mov rsp, r12",
        alt_sp = in(reg) alt_top,
        func = in(reg) handler,
        in("edi") signo,
        out("r12") _,
        clobber_abi("C"),
    );
}

/// Bridges `runtime_nostd` `IST3` synchronous traps (`#PF`, `#UD`, `#DE`, `#GP`) to
/// registered POSIX `SA_SIGINFO` / `signal` handlers (such as SpiderMonkey `WasmTrapHandler`).
/// Returns `1` when the handler redirected `RIP` or `RSP` to canonical addresses, or `0` when unhandled.
///
/// # Safety
/// `frame_ptr` must be null or point to a valid 16-byte-aligned `CpuExceptionFrame`.
pub unsafe extern "C" fn libc_exception_signal_bridge(frame_ptr: *mut CpuExceptionFrame) -> i32 {
    if frame_ptr.is_null() {
        return 0;
    }
    let frame = &mut *frame_ptr;
    let Some((signo, si_code, si_addr)) = map_hardware_trap(frame) else {
        return 0;
    };
    let idx = (signo - 1) as usize;

    // Ring-3 (`CPL == 3`) traps MUST NEVER execute Ring-0 `SIGACTIONS` handlers (which would run
    // supervisor trap handlers against untrusted user frames) or invoke Ring-3 code at CPL 0.
    // Consume any one-shot `SA_RESETHAND` in the isolated `USER_SIGACTIONS` table and return `0`
    // so `runtime_nostd` cleanly terminates/unwinds the faulting Ring-3 task.
    if (frame.cs & 3) != 0 {
        if (frame.cs & 3) == 3 {
            if let Some(_lock) = SigTableLockGuard::try_acquire() {
                let ucur = USER_SIGACTIONS[idx];
                if ucur.sa_handler != SIG_DFL
                    && ucur.sa_handler != SIG_IGN
                    && (ucur.sa_flags & SA_RESETHAND) != 0
                {
                    USER_SIGACTIONS[idx].sa_handler = SIG_DFL;
                }
            }
        }
        return 0;
    }

    let action = {
        // Non-blocking try_acquire: if the faulting instruction held `SIG_LOCK` on the same CPU,
        // fail closed (unhandled -> terminate faulting context) instead of deadlocking forever.
        let Some(_lock) = SigTableLockGuard::try_acquire() else {
            return 0;
        };
        let cur = SIGACTIONS[idx];
        if cur.sa_handler != SIG_DFL
            && cur.sa_handler != SIG_IGN
            && (cur.sa_flags & SA_RESETHAND) != 0
        {
            SIGACTIONS[idx].sa_handler = SIG_DFL;
        }
        cur
    };

    if action.sa_handler == SIG_DFL || action.sa_handler == SIG_IGN {
        return 0;
    }

    let slot = current_sig_slot();
    let Some((_dispatch_guard, prev_mask, _alt_pivot_top)) =
        enter_signal_dispatch(slot, idx, &action)
    else {
        return 0;
    };

    let mut info = LinuxSigInfo {
        si_signo: signo,
        si_errno: 0,
        si_code,
        _pad0: 0,
        si_addr,
        _pad: [0; 104],
    };
    let mut uctx = core::mem::MaybeUninit::<LinuxUContext>::zeroed().assume_init();
    populate_ucontext_from_frame(&mut uctx, frame, THREAD_ALTSTACKS[slot], prev_mask);
    uctx.uc_mcontext_fpregs = core::ptr::addr_of_mut!(uctx.__fpregs_mem) as usize;

    let orig_rip = uctx.uc_mcontext_gregs[REG_RIP];
    let orig_rsp = uctx.uc_mcontext_gregs[REG_RSP];

    if (action.sa_flags & SA_SIGINFO) != 0 {
        let handler: unsafe extern "C" fn(i32, *mut LinuxSigInfo, *mut c_void) =
            core::mem::transmute(action.sa_handler);
        #[cfg(target_arch = "x86_64")]
        if let Some(alt_top) = _alt_pivot_top {
            invoke_siginfo_on_altstack(
                handler,
                signo,
                &mut info,
                (&raw mut uctx).cast::<c_void>(),
                alt_top,
            );
        } else {
            handler(signo, &mut info, (&raw mut uctx).cast::<c_void>());
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            handler(signo, &mut info, (&raw mut uctx).cast::<c_void>());
        }
    } else {
        let handler: unsafe extern "C" fn(i32) = core::mem::transmute(action.sa_handler);
        #[cfg(target_arch = "x86_64")]
        if let Some(alt_top) = _alt_pivot_top {
            invoke_plain_handler_on_altstack(handler, signo, alt_top);
        } else {
            handler(signo);
        }
        #[cfg(not(target_arch = "x86_64"))]
        handler(signo);
    }

    if uctx.uc_mcontext_gregs[REG_RIP] == orig_rip && uctx.uc_mcontext_gregs[REG_RSP] == orig_rsp {
        return 0;
    }

    if !write_ucontext_back_to_frame(frame, &uctx) {
        return 0;
    }
    1
}

/// Installs or queries a POSIX `sigaction` entry (`152`-byte glibc `x86_64` ABI).
///
/// # Safety
/// `act` and `oldact`, when non-null, must point to 152-byte `LinuxSigAction` buffers.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sigaction(signum: i32, act: *const u8, oldact: *mut u8) -> i32 {
    if !(1..=NSIG_MAX).contains(&signum) {
        return set_errno_ret(EINVAL);
    }
    if !act.is_null() && (signum == SIGKILL || signum == SIGSTOP) {
        return set_errno_ret(EINVAL);
    }

    const SIGACTION_BYTES: u64 = core::mem::size_of::<LinuxSigAction>() as u64;
    let is_ring3 = crate::process::is_ring3_context_active();
    // Validate and copy `*act` to a stack local BEFORE acquiring `SIG_LOCK` so a bad pointer
    // can never fault while `SIG_LOCK` is held, and validate `oldact` up front.
    let staged_new = if !act.is_null() {
        if !crate::process::access_ok_read(act as u64, SIGACTION_BYTES) {
            return set_errno_ret(crate::errno_impl::EFAULT);
        }
        let parsed = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::read_unaligned(act.cast::<LinuxSigAction>())
        };
        if is_ring3
            && parsed.sa_handler != SIG_DFL
            && parsed.sa_handler != SIG_IGN
            && ((parsed.sa_handler as u64) < MIN_VALID_FRAME_ADDR
                || (parsed.sa_handler as u64) >= USER_LOWER_CANONICAL_LIMIT)
        {
            return set_errno_ret(crate::errno_impl::EFAULT);
        }
        Some(parsed)
    } else {
        None
    };
    if !oldact.is_null() && !crate::process::access_ok_write(oldact as u64, SIGACTION_BYTES) {
        return set_errno_ret(crate::errno_impl::EFAULT);
    }

    let idx = (signum - 1) as usize;
    let prev = {
        let _lock = SigTableLockGuard::acquire();
        let table = if is_ring3 {
            crate::static_mut(&raw mut USER_SIGACTIONS)
        } else {
            crate::static_mut(&raw mut SIGACTIONS)
        };
        let old = table[idx];
        if let Some(new_act) = staged_new {
            table[idx] = new_act;
        }
        old
    };

    // Copy `oldact` out AFTER releasing `SIG_LOCK`.
    if !oldact.is_null() {
        let _smap = crate::process::SmapUserAccessGuard::enter();
        core::ptr::write_unaligned(oldact.cast::<LinuxSigAction>(), prev);
    }
    #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
    if staged_new.is_some() && !is_ring3 {
        ensure_exception_hook_registered();
    }
    #[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
    if let Some(new_act) = staged_new {
        if matches!(signum, SIGILL | SIGBUS | SIGFPE | SIGSEGV) {
            let restorer = __hros_aa64_rt_sigreturn as *const () as usize;
            let _rc: isize;
            core::arch::asm!(
                "svc #0",
                in("x8") 134isize,
                inlateout("x0") signum as isize => _rc,
                in("x1") new_act.sa_handler,
                in("x2") new_act.sa_flags as u32 as usize,
                in("x3") restorer,
                options(nostack),
            );
        }
    }
    0
}

#[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
#[unsafe(naked)]
unsafe extern "C" fn __hros_aa64_rt_sigreturn() -> ! {
    core::arch::naked_asm!("mov x8, #139", "svc #0", "brk #0");
}

/// Installs a C `signal(signum, handler)` disposition.
///
/// # Safety
/// `handler` must be `SIG_DFL`, `SIG_IGN`, or a valid `extern "C" fn(i32)` address.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn signal(signum: i32, handler: usize) -> usize {
    if !(1..=NSIG_MAX).contains(&signum) || signum == SIGKILL || signum == SIGSTOP {
        let _err = set_errno_ret(EINVAL);
        return SIG_ERR;
    }
    let is_ring3 = crate::process::is_ring3_context_active();
    if is_ring3
        && handler != SIG_DFL
        && handler != SIG_IGN
        && ((handler as u64) < MIN_VALID_FRAME_ADDR
            || (handler as u64) >= USER_LOWER_CANONICAL_LIMIT)
    {
        let _err = set_errno_ret(crate::errno_impl::EFAULT);
        return SIG_ERR;
    }
    let idx = (signum - 1) as usize;
    let prev = {
        let _lock = SigTableLockGuard::acquire();
        let table = if is_ring3 {
            crate::static_mut(&raw mut USER_SIGACTIONS)
        } else {
            crate::static_mut(&raw mut SIGACTIONS)
        };
        let old = table[idx].sa_handler;
        table[idx] = LinuxSigAction {
            sa_handler: handler,
            sa_mask: [0; SIGSET_NWORDS],
            sa_flags: SA_RESTART,
            _pad: 0,
            sa_restorer: 0,
        };
        old
    };
    #[cfg(all(not(test), not(feature = "servo_user"), target_arch = "x86_64"))]
    if !is_ring3 {
        ensure_exception_hook_registered();
    }
    prev
}

/// Zeroes a 128-byte glibc `sigset_t`.
///
/// # Safety
/// `set`, when non-null, must point to `SIGSET_NWORDS * 8` (`128`) writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sigemptyset(set: *mut u64) -> i32 {
    if set.is_null() {
        return set_errno_ret(EINVAL);
    }
    for word in 0..SIGSET_NWORDS {
        core::ptr::write_unaligned(set.add(word), 0);
    }
    0
}

/// Fills all bits of a 128-byte glibc `sigset_t`.
///
/// # Safety
/// `set`, when non-null, must point to `SIGSET_NWORDS * 8` (`128`) writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sigfillset(set: *mut u64) -> i32 {
    if set.is_null() {
        return set_errno_ret(EINVAL);
    }
    for word in 0..SIGSET_NWORDS {
        core::ptr::write_unaligned(set.add(word), !0u64);
    }
    0
}

/// Sets `signum` in a 128-byte glibc `sigset_t`.
///
/// # Safety
/// `set`, when non-null, must point to `SIGSET_NWORDS * 8` (`128`) writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sigaddset(set: *mut u64, signum: i32) -> i32 {
    if set.is_null() || !(1..=NSIG_MAX).contains(&signum) {
        return set_errno_ret(EINVAL);
    }
    let bit_idx = (signum - 1) as usize;
    let word = bit_idx / SIGSET_BITS_PER_WORD;
    let bit = bit_idx % SIGSET_BITS_PER_WORD;
    let word_ptr = set.add(word);
    let cur = core::ptr::read_unaligned(word_ptr);
    core::ptr::write_unaligned(word_ptr, cur | (1u64 << bit));
    0
}

/// Configures or queries the per-thread alternate signal stack (`stack_t`, 24 bytes).
///
/// # Safety
/// `ss` and `old_ss`, when non-null, must point to 24-byte `StackT` structures.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sigaltstack(ss: *const u8, old_ss: *mut u8) -> i32 {
    const STACK_T_BYTES: u64 = core::mem::size_of::<StackT>() as u64;
    if !ss.is_null() && !crate::process::access_ok_read(ss as u64, STACK_T_BYTES) {
        return set_errno_ret(crate::errno_impl::EFAULT);
    }
    if !old_ss.is_null() && !crate::process::access_ok_write(old_ss as u64, STACK_T_BYTES) {
        return set_errno_ret(crate::errno_impl::EFAULT);
    }
    let slot = current_sig_slot();
    let prev = THREAD_ALTSTACKS[slot];

    if !ss.is_null() {
        if (prev.ss_flags & SS_ONSTACK) != 0 {
            return set_errno_ret(EPERM);
        }
        let next = core::ptr::read_unaligned(ss.cast::<StackT>());
        if (next.ss_flags & !SS_DISABLE) != 0 {
            return set_errno_ret(EINVAL);
        }
        if (next.ss_flags & SS_DISABLE) != 0 {
            THREAD_ALTSTACKS[slot] = StackT::disabled();
        } else {
            if next.ss_sp == 0 {
                return set_errno_ret(EINVAL);
            }
            if next.ss_size < MINSIGSTKSZ {
                return set_errno_ret(ENOMEM);
            }
            THREAD_ALTSTACKS[slot] = StackT {
                ss_sp: next.ss_sp,
                ss_flags: 0,
                _pad: 0,
                ss_size: next.ss_size,
            };
        }
    }

    if !old_ss.is_null() {
        core::ptr::write_unaligned(old_ss.cast::<StackT>(), prev);
    }
    0
}

/// # Safety
/// Safe C-ABI stub returning `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn kill(_pid: i32, _sig: i32) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Safe C-ABI stub returning `-1` (`EINTR`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pause() -> i32 {
    set_errno_ret(EINTR)
}

const GLIBC_SIGRTMIN: i32 = 34;

/// Returns the lowest available POSIX real-time signal number (glibc ABI: `34`).
#[cfg_attr(not(test), no_mangle)]
pub extern "C" fn __libc_current_sigrtmin() -> i32 {
    GLIBC_SIGRTMIN
}

/// Returns the highest available POSIX real-time signal number (`NSIG_MAX`, `64`).
#[cfg_attr(not(test), no_mangle)]
pub extern "C" fn __libc_current_sigrtmax() -> i32 {
    NSIG_MAX
}

mod sigjmp;
pub(crate) use sigjmp::longjmp_impl;
pub use sigjmp::{__sigsetjmp, setjmp, siglongjmp, sigsetjmp};

#[cfg(test)]
mod signal_tests;
