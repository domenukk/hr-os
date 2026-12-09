//! Linux AArch64 EL0 `SA_SIGINFO` (`siginfo_t` / `ucontext_t`) synchronous fault delivery
//! and `rt_sigreturn` frame restoration for SpiderMonkey `WasmTrapHandler`.
//!
//! Layout matches glibc `aarch64-linux-gnu` `<sys/ucontext.h>` and `<asm/sigcontext.h>`:
//! - `sizeof(Aa64SigInfo) == 128`
//! - `sizeof(Aa64UContext) == 4560` (`0x11D0`)
//! - `offset_of!(Aa64UContext, uc_mcontext) == 176` (`0xB0`)
//! - `offset_of!(Aa64MContext, sp) == 256` (`uc + 432 = 0x1B0`)
//! - `offset_of!(Aa64MContext, pc) == 264` (`uc + 440 = 0x1B8`)
//! - `offset_of!(Aa64MContext, pstate) == 272` (`uc + 448 = 0x1C0`)

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
use core::sync::atomic::AtomicBool;
use core::sync::atomic::{AtomicU64, Ordering};

pub const POSIX_SYS_RT_SIGACTION: i64 = 134;
pub const POSIX_SYS_RT_SIGPROCMASK: i64 = 135;
pub const POSIX_SYS_RT_SIGRETURN: i64 = 139;

pub const SIGILL: i32 = 4;
pub const SIGBUS: i32 = 7;
pub const SIGFPE: i32 = 8;
pub const SIGSEGV: i32 = 11;
const MAX_SIGNO: usize = 64;

const ILL_ILLOPC: i32 = 1;
const BUS_ADRALN: i32 = 1;
const FPE_FLTINV: i32 = 7;
const SEGV_MAPERR: i32 = 1;
const SEGV_ACCERR: i32 = 2;

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
const SA_RESETHAND: u64 = 0x8000_0000;
const MIN_USER_VA: u64 = 0x1000;
const MAX_USER_VA: u64 = 0x0000_7FFF_FFFF_F000;
/// Only unprivileged NZCV condition flags may be restored into `SPSR_EL1` on `rt_sigreturn`.
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const EL0_NZCV_MASK: u64 = 0xF000_0000;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const FPSIMD_MAGIC: u32 = 0x4650_8001;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const FPSIMD_SIZE: u32 = 0x0210;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const SIGFRAME_MAGIC: u64 = 0x4852_5349_4746_524D;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Aa64SigInfo {
    pub si_signo: i32,
    pub si_errno: i32,
    pub si_code: i32,
    pub _pad0: i32,
    pub si_addr: u64,
    pub _pad: [u8; 104],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Aa64StackT {
    pub ss_sp: u64,
    pub ss_flags: i32,
    pub _pad: i32,
    pub ss_size: u64,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Aa64MContext {
    pub fault_address: u64,
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub pstate: u64,
    pub _pad_reserved: u64,
    pub reserved: [u8; 4096],
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Aa64UContext {
    pub uc_flags: u64,
    pub uc_link: u64,
    pub uc_stack: Aa64StackT,
    pub uc_sigmask: [u64; 16],
    pub _align_mcontext: u64,
    pub uc_mcontext: Aa64MContext,
}

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Aa64RtSigFrame {
    pub magic: u64,
    pub orig_pc: u64,
    pub info: Aa64SigInfo,
    pub uc: Aa64UContext,
}

const _: () = {
    assert!(core::mem::size_of::<Aa64SigInfo>() == 128);
    assert!(core::mem::size_of::<Aa64StackT>() == 24);
    assert!(core::mem::offset_of!(Aa64UContext, uc_mcontext) == 176);
    assert!(core::mem::offset_of!(Aa64MContext, regs) == 8);
    assert!(core::mem::offset_of!(Aa64MContext, sp) == 256);
    assert!(core::mem::offset_of!(Aa64MContext, pc) == 264);
    assert!(core::mem::offset_of!(Aa64MContext, pstate) == 272);
    assert!(core::mem::offset_of!(Aa64MContext, reserved) == 288);
    assert!(core::mem::size_of::<Aa64UContext>() == 4560);
    assert!(core::mem::size_of::<Aa64RtSigFrame>() % 16 == 0);
};

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[derive(Clone, Copy)]
struct UserSigEntry {
    handler: u64,
    flags: u64,
    restorer: u64,
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
impl UserSigEntry {
    const fn empty() -> Self {
        Self {
            handler: 0,
            flags: 0,
            restorer: 0,
        }
    }
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
static SIG_TABLE_LOCK: AtomicBool = AtomicBool::new(false);
#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
static mut EL0_SIG_TABLE: [UserSigEntry; MAX_SIGNO] = [UserSigEntry::empty(); MAX_SIGNO];
static LAST_DELIVERED_PC: AtomicU64 = AtomicU64::new(0);
static LAST_DELIVERED_PID: AtomicU64 = AtomicU64::new(0);

#[inline]
pub const fn is_valid_user_va(addr: u64) -> bool {
    addr >= MIN_USER_VA && addr < MAX_USER_VA
}

/// Maps an AArch64 EL0 synchronous `ESR_EL1` exception class (`EC`) to `(signo, si_code, si_addr)`.
#[inline]
pub const fn map_el0_sync_ec_to_signal(
    ec: u64,
    esr: u64,
    far: u64,
    elr: u64,
) -> Option<(i32, i32, u64)> {
    match ec {
        0x00 => Some((SIGILL, ILL_ILLOPC, elr)),
        0x20 | 0x21 | 0x24 | 0x25 => {
            let fsc = esr & 0x3F;
            let code = if (fsc & 0x3C) == 0x0C {
                SEGV_ACCERR
            } else {
                SEGV_MAPERR
            };
            Some((SIGSEGV, code, far))
        }
        0x22 | 0x26 => Some((SIGBUS, BUS_ADRALN, far)),
        0x2C => Some((SIGFPE, FPE_FLTINV, elr)),
        _ => None,
    }
}

/// Clears all registered EL0 signal handlers (called when a Ring-3 process unwinds/exits).
pub fn reset_el0_signal_table() {
    #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
    {
        while let Err(_held) =
            SIG_TABLE_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        {
            core::hint::spin_loop();
        }
        // SAFETY: Protected by `SIG_TABLE_LOCK`.
        unsafe {
            let tbl = crate::static_mut(&raw mut EL0_SIG_TABLE);
            for slot in tbl.iter_mut() {
                *slot = UserSigEntry::empty();
            }
        }
        LAST_DELIVERED_PC.store(0, Ordering::Release);
        LAST_DELIVERED_PID.store(0, Ordering::Release);
        SIG_TABLE_LOCK.store(false, Ordering::Release);
    }
    #[cfg(not(any(test, all(target_os = "none", target_arch = "aarch64"))))]
    {
        LAST_DELIVERED_PC.store(0, Ordering::Release);
        LAST_DELIVERED_PID.store(0, Ordering::Release);
    }
}

/// Registers an EL0 `SA_SIGINFO` handler + trampoline restorer (`SYS_RT_SIGACTION`).
pub fn register_el0_sigaction(signum: i32, handler: u64, _flags: u64, restorer: u64) -> i64 {
    if !(1..=(MAX_SIGNO as i32)).contains(&signum) || signum == 9 || signum == 19 {
        return -22; // -EINVAL
    }
    if handler > 1 && (!is_valid_user_va(handler) || !is_valid_user_va(restorer)) {
        return -14; // -EFAULT
    }
    #[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
    {
        while let Err(_held) =
            SIG_TABLE_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        {
            core::hint::spin_loop();
        }
        // SAFETY: Protected by `SIG_TABLE_LOCK`.
        unsafe {
            let tbl = crate::static_mut(&raw mut EL0_SIG_TABLE);
            tbl[(signum - 1) as usize] = UserSigEntry {
                handler,
                flags: _flags,
                restorer,
            };
        }
        LAST_DELIVERED_PC.store(0, Ordering::Release);
        SIG_TABLE_LOCK.store(false, Ordering::Release);
        0
    }
    #[cfg(not(any(test, all(target_os = "none", target_arch = "aarch64"))))]
    {
        -38
    }
}

/// Clears the per-PID synchronous fault loop breaker (invoked on `siglongjmp` via `rt_sigprocmask`).
pub fn clear_el0_signal_loop_breaker() -> i64 {
    let pid = crate::cpu_local::hr_get_current_pid().max(0) as u64;
    if LAST_DELIVERED_PID.load(Ordering::Acquire) == pid {
        LAST_DELIVERED_PC.store(0, Ordering::Release);
    }
    0
}

#[cfg(any(test, all(target_os = "none", target_arch = "aarch64")))]
#[inline]
fn take_el0_sigaction(signum: i32) -> Option<UserSigEntry> {
    if !(1..=(MAX_SIGNO as i32)).contains(&signum) {
        return None;
    }
    while let Err(_held) =
        SIG_TABLE_LOCK.compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
    {
        core::hint::spin_loop();
    }
    // SAFETY: Protected by `SIG_TABLE_LOCK`.
    let entry = unsafe {
        let tbl = crate::static_mut(&raw mut EL0_SIG_TABLE);
        let idx = (signum - 1) as usize;
        let cur = tbl[idx];
        if cur.handler > 1 && (cur.flags & SA_RESETHAND) != 0 {
            tbl[idx] = UserSigEntry::empty();
        }
        cur
    };
    SIG_TABLE_LOCK.store(false, Ordering::Release);
    if is_valid_user_va(entry.handler) && is_valid_user_va(entry.restorer) {
        Some(entry)
    } else {
        None
    }
}

/// Attempts to deliver a synchronous EL0 fault to a registered userspace `SA_SIGINFO` handler.
/// Returns `true` when `frame` and `SP_EL0` were redirected to the handler, `false` to unwind.
///
/// # Safety
/// Must only be called from `hr_aarch64_exception_handler` on an EL0 synchronous exception.
#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn try_deliver_el0_signal(
    frame: &mut crate::interrupts_aarch64::Aarch64TrapFrame,
    ec: u64,
    esr: u64,
    far: u64,
    elr: u64,
    spsr: u64,
) -> bool {
    let Some((signo, si_code, si_addr)) = map_el0_sync_ec_to_signal(ec, esr, far, elr) else {
        return false;
    };
    let pid = crate::cpu_local::hr_get_current_pid().max(0) as u64;
    if LAST_DELIVERED_PID.load(Ordering::Acquire) == pid
        && LAST_DELIVERED_PC.load(Ordering::Acquire) == elr
        && elr != 0
    {
        // Prevent infinite trap loop if the user handler resumed without advancing `pc`.
        LAST_DELIVERED_PC.store(0, Ordering::Release);
        return false;
    }
    let Some(entry) = take_el0_sigaction(signo) else {
        return false;
    };

    let user_sp: u64;
    core::arch::asm!("mrs {}, sp_el0", out(reg) user_sp, options(nomem, nostack, preserves_flags));
    let frame_size = core::mem::size_of::<Aa64RtSigFrame>() as u64;
    let Some(raw_sp) = user_sp.checked_sub(frame_size + 128) else {
        return false;
    };
    let sigframe_uaddr = raw_sp & !0xFu64;
    if !is_valid_user_va(sigframe_uaddr) || !is_valid_user_va(sigframe_uaddr + frame_size) {
        return false;
    }

    let mut sigframe = alloc::boxed::Box::<Aa64RtSigFrame>::new_zeroed();
    let sf = sigframe.assume_init_mut();
    sf.magic = SIGFRAME_MAGIC;
    sf.orig_pc = elr;
    sf.info.si_signo = signo;
    sf.info.si_code = si_code;
    sf.info.si_addr = si_addr;
    sf.uc.uc_mcontext.fault_address = si_addr;
    sf.uc.uc_mcontext.regs[..30].copy_from_slice(&frame.gprs);
    sf.uc.uc_mcontext.regs[30] = frame.x30;
    sf.uc.uc_mcontext.sp = user_sp;
    sf.uc.uc_mcontext.pc = elr;
    sf.uc.uc_mcontext.pstate = spsr & EL0_NZCV_MASK;

    // Populate `fpsimd_context` record at `reserved[0..0x210]`.
    sf.uc.uc_mcontext.reserved[0..4].copy_from_slice(&FPSIMD_MAGIC.to_le_bytes());
    sf.uc.uc_mcontext.reserved[4..8].copy_from_slice(&FPSIMD_SIZE.to_le_bytes());
    sf.uc.uc_mcontext.reserved[8..12].copy_from_slice(&(frame.fpsr as u32).to_le_bytes());
    sf.uc.uc_mcontext.reserved[12..16].copy_from_slice(&(frame.fpcr as u32).to_le_bytes());
    sf.uc.uc_mcontext.reserved[16..528].copy_from_slice(&frame.neon);

    if crate::paging::hr_copy_to_user(
        sigframe_uaddr as i64,
        (sf as *const Aa64RtSigFrame) as i64,
        frame_size as i64,
    ) < 0
    {
        return false;
    }

    let info_uaddr = sigframe_uaddr + core::mem::offset_of!(Aa64RtSigFrame, info) as u64;
    let uc_uaddr = sigframe_uaddr + core::mem::offset_of!(Aa64RtSigFrame, uc) as u64;

    LAST_DELIVERED_PID.store(pid, Ordering::Release);
    LAST_DELIVERED_PC.store(elr, Ordering::Release);

    core::arch::asm!("msr sp_el0, {}", in(reg) sigframe_uaddr, options(nomem, nostack, preserves_flags));
    frame.gprs[0] = signo as u64;
    frame.gprs[1] = info_uaddr;
    frame.gprs[2] = uc_uaddr;
    frame.x30 = entry.restorer;
    frame.elr_el1 = entry.handler;
    frame.spsr_el1 = 0; // EL0t, IRQs unmasked
    true
}

/// Restores EL0 register state from `Aa64RtSigFrame` at `SP_EL0` (`SYS_RT_SIGRETURN = 139`).
/// Returns `1` on valid restore (`RESTORE_REGS; eret`), `0` if the frame is corrupt/forged.
///
/// # Safety
/// Must only be called from `stub_el0_a64_sync` with a valid saved `Aarch64TrapFrame`.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn hr_aarch64_rt_sigreturn(
    frame_ptr: *mut crate::interrupts_aarch64::Aarch64TrapFrame,
) -> i64 {
    if frame_ptr.is_null() {
        return 0;
    }
    let user_sp: u64;
    core::arch::asm!("mrs {}, sp_el0", out(reg) user_sp, options(nomem, nostack, preserves_flags));
    let frame_size = core::mem::size_of::<Aa64RtSigFrame>() as u64;
    if (user_sp & 0xF) != 0
        || !is_valid_user_va(user_sp)
        || !is_valid_user_va(user_sp.saturating_add(frame_size))
    {
        return 0;
    }
    let mut sigframe = alloc::boxed::Box::<Aa64RtSigFrame>::new_zeroed();
    let sf = sigframe.assume_init_mut();
    if crate::paging::hr_copy_from_user(
        (sf as *mut Aa64RtSigFrame) as i64,
        user_sp as i64,
        frame_size as i64,
    ) < 0
    {
        return 0;
    }
    if sf.magic != SIGFRAME_MAGIC {
        return 0;
    }
    let new_pc = sf.uc.uc_mcontext.pc;
    let new_sp = sf.uc.uc_mcontext.sp;
    if !is_valid_user_va(new_pc) || (new_pc & 3) != 0 || !is_valid_user_va(new_sp) {
        return 0;
    }
    if new_pc != sf.orig_pc {
        // Handler redirected `pc` (e.g. SpiderMonkey WasmTrapHandler): clear loop breaker!
        LAST_DELIVERED_PC.store(0, Ordering::Release);
    }

    let frame = &mut *frame_ptr;
    frame.gprs.copy_from_slice(&sf.uc.uc_mcontext.regs[..30]);
    frame.x30 = sf.uc.uc_mcontext.regs[30];
    frame.elr_el1 = new_pc;
    frame.spsr_el1 = sf.uc.uc_mcontext.pstate & EL0_NZCV_MASK;

    let magic = u32::from_le_bytes([
        sf.uc.uc_mcontext.reserved[0],
        sf.uc.uc_mcontext.reserved[1],
        sf.uc.uc_mcontext.reserved[2],
        sf.uc.uc_mcontext.reserved[3],
    ]);
    if magic == FPSIMD_MAGIC {
        frame.fpsr = u64::from(u32::from_le_bytes([
            sf.uc.uc_mcontext.reserved[8],
            sf.uc.uc_mcontext.reserved[9],
            sf.uc.uc_mcontext.reserved[10],
            sf.uc.uc_mcontext.reserved[11],
        ]));
        frame.fpcr = u64::from(u32::from_le_bytes([
            sf.uc.uc_mcontext.reserved[12],
            sf.uc.uc_mcontext.reserved[13],
            sf.uc.uc_mcontext.reserved[14],
            sf.uc.uc_mcontext.reserved[15],
        ]));
        frame
            .neon
            .copy_from_slice(&sf.uc.uc_mcontext.reserved[16..528]);
    }

    core::arch::asm!("msr sp_el0, {}", in(reg) new_sp, options(nomem, nostack, preserves_flags));
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_glibc_aarch64_ucontext_abi_and_trap_mapping() {
        assert_eq!(core::mem::size_of::<Aa64SigInfo>(), 128);
        assert_eq!(core::mem::size_of::<Aa64UContext>(), 4560);
        assert_eq!(core::mem::offset_of!(Aa64UContext, uc_mcontext), 176);
        assert_eq!(
            core::mem::offset_of!(Aa64UContext, uc_mcontext)
                + core::mem::offset_of!(Aa64MContext, sp),
            432
        );
        assert_eq!(
            core::mem::offset_of!(Aa64UContext, uc_mcontext)
                + core::mem::offset_of!(Aa64MContext, pc),
            440
        );
        assert_eq!(
            map_el0_sync_ec_to_signal(0x00, 0x0200_0000, 0x80a0_5000, 0x1a_86ad_02c4),
            Some((SIGILL, ILL_ILLOPC, 0x1a_86ad_02c4))
        );
        assert_eq!(
            map_el0_sync_ec_to_signal(0x24, 0x9200_000f, 0x20_0000_1000, 0x1_0000_1000),
            Some((SIGSEGV, SEGV_ACCERR, 0x20_0000_1000))
        );
        assert_eq!(
            map_el0_sync_ec_to_signal(0x24, 0x9200_0004, 0x20_0000_1000, 0x1_0000_1000),
            Some((SIGSEGV, SEGV_MAPERR, 0x20_0000_1000))
        );
        assert_eq!(
            map_el0_sync_ec_to_signal(0x3C, 0xf200_0000, 0, 0x4000),
            None
        );
    }

    #[test]
    fn test_register_el0_sigaction_rejects_kernel_pointers_and_unmaskable() {
        reset_el0_signal_table();
        assert_eq!(register_el0_sigaction(9, 0x10000, 4, 0x20000), -22);
        assert_eq!(register_el0_sigaction(19, 0x10000, 4, 0x20000), -22);
        assert_eq!(
            register_el0_sigaction(SIGILL, 0xFFFF_8000_0000_0000, 4, 0x20000),
            -14
        );
        assert_eq!(
            register_el0_sigaction(SIGILL, 0x1_0001_0000, 4, 0x1_0002_0000),
            0
        );
        let taken = take_el0_sigaction(SIGILL).expect("registered SIGILL handler");
        assert_eq!(taken.handler, 0x1_0001_0000);
        assert_eq!(taken.restorer, 0x1_0002_0000);
        reset_el0_signal_table();
        assert!(take_el0_sigaction(SIGILL).is_none());
    }
}
