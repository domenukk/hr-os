//! `sigsetjmp` / `siglongjmp` / `setjmp` non-local unwind primitives preserving signal masks,
//! `%fs` TLS base, and Ring-0 local interrupt flags (`RFLAGS.IF` / `DAIF.I`).

#[cfg(all(
    target_arch = "aarch64",
    target_os = "none",
    not(feature = "servo_user"),
    not(test)
))]
use super::AARCH64_DAIF_I;
#[cfg(all(
    target_arch = "x86_64",
    target_os = "none",
    not(feature = "servo_user"),
    not(test)
))]
use super::X86_RFLAGS_IF;
use super::{
    current_sig_slot, read_active_fs_base, write_active_fs_base, SS_ONSTACK, THREAD_ALTSTACKS,
    THREAD_ON_ALTSTACK, THREAD_SIG_ACTIVE_MASK, THREAD_SIG_DEPTH,
};
use crate::pthread::MAX_THREADS;

const SIGJMP_IRQ_VALID_TAG: u64 = 1;
#[cfg(target_arch = "aarch64")]
const AARCH64_JMPBUF_META_OFF: usize = 168; // Slot 21 inside 22-word (176 B) AAPCS64 `__jmp_buf`
#[cfg(target_arch = "aarch64")]
const AARCH64_SIGJMP_MASK_OFF: usize = 176; // Inside 312 B `struct __jmp_buf_tag` (`sigjmp_buf`)
#[cfg(target_arch = "aarch64")]
const AARCH64_MASK_SAVED_BIT: u64 = 1u64 << 63;
#[cfg(not(target_arch = "aarch64"))]
const X86_JMPBUF_IRQ_OFF: usize = 64;
#[cfg(not(target_arch = "aarch64"))]
const X86_SIGJMP_FLAG_OFF: usize = 104;
#[cfg(not(target_arch = "aarch64"))]
const X86_SIGJMP_MASK_OFF: usize = 112;
static mut THREAD_SIGJMP_IRQ_STATE: [u64; MAX_THREADS] = [0; MAX_THREADS];

#[inline(always)]
fn capture_local_irq_state_tagged() -> u64 {
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    unsafe {
        let flags: u64;
        core::arch::asm!("pushfq; pop {}", out(reg) flags, options(nomem));
        return SIGJMP_IRQ_VALID_TAG | (flags & X86_RFLAGS_IF);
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
        return SIGJMP_IRQ_VALID_TAG | (daif & AARCH64_DAIF_I);
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    )))]
    {
        SIGJMP_IRQ_VALID_TAG
    }
}

#[inline(always)]
fn restore_local_irq_state_tagged(tagged: u64) {
    if (tagged & SIGJMP_IRQ_VALID_TAG) != 0 {
        #[cfg(all(
            target_arch = "x86_64",
            target_os = "none",
            not(feature = "servo_user"),
            not(test)
        ))]
        unsafe {
            if (tagged & X86_RFLAGS_IF) != 0 {
                core::arch::asm!("sti", options(nomem, nostack));
            } else {
                core::arch::asm!("cli", options(nomem, nostack));
            }
        }
        #[cfg(all(
            target_arch = "aarch64",
            target_os = "none",
            not(feature = "servo_user"),
            not(test)
        ))]
        unsafe {
            if (tagged & AARCH64_DAIF_I) == 0 {
                core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
            } else {
                core::arch::asm!("msr daifset, #2", options(nomem, nostack));
            }
        }
    }
}

unsafe extern "C" fn sigsetjmp_save_mask(env: *mut u8, savemask: i32) -> i32 {
    if !env.is_null() {
        let slot = current_sig_slot();
        let irq_tagged = capture_local_irq_state_tagged();
        THREAD_SIGJMP_IRQ_STATE[slot] = irq_tagged;
        #[cfg(target_arch = "aarch64")]
        {
            // Layout matches 22-word (176 B) AAPCS64 `__jmp_buf`:
            // `[0..96) = x19..x30`, `[96..104) = sp`, `[104..168) = d8..d15`, `[168..176) = meta`.
            // Plain `setjmp` (`savemask == 0`) stays strictly within `[0..176)`; `sigsetjmp` with
            // `savemask != 0` writes the signal mask at `[176..184)` inside 312 B `sigjmp_buf`.
            let meta = if savemask != 0 {
                core::ptr::write_unaligned(
                    env.add(AARCH64_SIGJMP_MASK_OFF).cast::<u64>(),
                    THREAD_SIG_ACTIVE_MASK[slot],
                );
                irq_tagged | AARCH64_MASK_SAVED_BIT
            } else {
                irq_tagged & !AARCH64_MASK_SAVED_BIT
            };
            core::ptr::write_unaligned(env.add(AARCH64_JMPBUF_META_OFF).cast::<u64>(), meta);
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            #[cfg(target_arch = "x86_64")]
            core::ptr::write_unaligned(env.add(X86_JMPBUF_IRQ_OFF).cast::<u64>(), irq_tagged);
            if savemask != 0 {
                core::ptr::write_unaligned(env.add(X86_SIGJMP_FLAG_OFF).cast::<u64>(), 1);
                core::ptr::write_unaligned(
                    env.add(X86_SIGJMP_MASK_OFF).cast::<u64>(),
                    THREAD_SIG_ACTIVE_MASK[slot],
                );
            } else {
                core::ptr::write_unaligned(env.add(X86_SIGJMP_FLAG_OFF).cast::<u64>(), 0);
                core::ptr::write_unaligned(env.add(X86_SIGJMP_MASK_OFF).cast::<u64>(), 0);
            }
        }
    }
    0
}

/// Resets `THREAD_SIG_DEPTH`, `THREAD_ON_ALTSTACK`, and `SS_ONSTACK` when unwinding out of a
/// signal handler via `siglongjmp` or `longjmp`, restoring saved signal mask, TLS, and IRQ state.
pub(crate) unsafe extern "C" fn reset_signal_state_on_longjmp(env: *const u8, is_sigjmp: i32) {
    let slot = current_sig_slot();
    #[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
    let was_in_signal = THREAD_SIG_DEPTH[slot] != 0;
    THREAD_SIG_DEPTH[slot] = 0;
    THREAD_ON_ALTSTACK[slot] = false;
    THREAD_ALTSTACKS[slot].ss_flags &= !SS_ONSTACK;
    #[cfg(target_arch = "aarch64")]
    let saved_irq = {
        let env_meta = if !env.is_null() {
            core::ptr::read_unaligned(env.add(AARCH64_JMPBUF_META_OFF).cast::<u64>())
        } else {
            0
        };
        if is_sigjmp != 0 && !env.is_null() && (env_meta & AARCH64_MASK_SAVED_BIT) != 0 {
            THREAD_SIG_ACTIVE_MASK[slot] =
                core::ptr::read_unaligned(env.add(AARCH64_SIGJMP_MASK_OFF).cast::<u64>());
        } else if is_sigjmp == 0 {
            THREAD_SIG_ACTIVE_MASK[slot] = 0;
        }
        let env_irq = env_meta & !AARCH64_MASK_SAVED_BIT;
        if (env_irq & SIGJMP_IRQ_VALID_TAG) != 0 {
            env_irq
        } else {
            THREAD_SIGJMP_IRQ_STATE[slot]
        }
    };
    #[cfg(not(target_arch = "aarch64"))]
    let saved_irq = {
        if is_sigjmp != 0 && !env.is_null() {
            let mask_saved = core::ptr::read_unaligned(env.add(X86_SIGJMP_FLAG_OFF).cast::<u64>());
            if mask_saved != 0 {
                THREAD_SIG_ACTIVE_MASK[slot] =
                    core::ptr::read_unaligned(env.add(X86_SIGJMP_MASK_OFF).cast::<u64>());
            }
        } else {
            THREAD_SIG_ACTIVE_MASK[slot] = 0;
        }
        #[cfg(target_arch = "x86_64")]
        {
            if !env.is_null() {
                let env_irq = core::ptr::read_unaligned(env.add(X86_JMPBUF_IRQ_OFF).cast::<u64>());
                if (env_irq & SIGJMP_IRQ_VALID_TAG) != 0 {
                    env_irq
                } else {
                    THREAD_SIGJMP_IRQ_STATE[slot]
                }
            } else {
                THREAD_SIGJMP_IRQ_STATE[slot]
            }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            THREAD_SIGJMP_IRQ_STATE[slot]
        }
    };
    let expected_fs = crate::pthread::TCB[slot].fs_base;
    if expected_fs != 0 && read_active_fs_base() != expected_fs {
        write_active_fs_base(expected_fs);
    }
    #[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
    if was_in_signal || is_sigjmp != 0 {
        let _rc: isize;
        core::arch::asm!(
            "svc #0",
            in("x8") 135isize,
            inlateout("x0") 0isize => _rc,
            options(nostack),
        );
    }
    restore_local_irq_state_tagged(saved_irq);
}

/// Saves callee-saved registers, caller stack pointer, return PC, interrupt state, and (when
/// `savemask != 0`) the current thread signal mask into `env`.
///
/// # Safety
/// `env` must be null or point to a writable `sigjmp_buf` (`>= 128` bytes).
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn __sigsetjmp(_env: *mut u8, _savemask: i32) -> i32 {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(
        "test rdi, rdi",
        "jz 1f",
        "mov [rdi + 0], rbx",
        "lea rax, [rsp + 8]",
        "mov [rdi + 8], rax",
        "mov [rdi + 16], rbp",
        "mov [rdi + 24], r12",
        "mov [rdi + 32], r13",
        "mov [rdi + 40], r14",
        "mov [rdi + 48], r15",
        "mov rax, [rsp]",
        "mov [rdi + 56], rax",
        "jmp {save_mask}",
        "1:",
        "xor eax, eax",
        "ret",
        save_mask = sym sigsetjmp_save_mask,
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(
        "cbz x0, 1f",
        "stp x19, x20, [x0, #0]",
        "stp x21, x22, [x0, #16]",
        "stp x23, x24, [x0, #32]",
        "stp x25, x26, [x0, #48]",
        "stp x27, x28, [x0, #64]",
        "stp x29, x30, [x0, #80]",
        "mov x2, sp",
        "str x2, [x0, #96]",
        "stp d8,  d9,  [x0, #104]",
        "stp d10, d11, [x0, #120]",
        "stp d12, d13, [x0, #136]",
        "stp d14, d15, [x0, #152]",
        "b {save_mask}",
        "1:",
        "mov w0, #0",
        "ret",
        save_mask = sym sigsetjmp_save_mask,
    );
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::arch::naked_asm!("ret");
}

/// POSIX `sigsetjmp` alias forwarding directly to `__sigsetjmp`.
///
/// # Safety
/// `env` must be null or point to a writable `sigjmp_buf` (`>= 128` bytes).
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn sigsetjmp(_env: *mut u8, _savemask: i32) -> i32 {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("jmp {imp}", imp = sym __sigsetjmp);
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!("b {imp}", imp = sym __sigsetjmp);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::arch::naked_asm!("ret");
}

/// C `setjmp` saving callee-saved registers without saving signal mask (`savemask = 0`).
///
/// # Safety
/// `env` must be null or point to a writable `jmp_buf` (`>= 128` bytes).
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn setjmp(_env: *mut u8) -> i32 {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("xor esi, esi", "jmp {imp}", imp = sym __sigsetjmp);
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!("mov w1, #0", "b {imp}", imp = sym __sigsetjmp);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::arch::naked_asm!("ret");
}

#[unsafe(naked)]
unsafe extern "C" fn longjmp_restore_regs(_env: *const u8, _ret_val: i32) -> ! {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(
        "mov rbx, [rdi + 0]",
        "mov rsp, [rdi + 8]",
        "mov rbp, [rdi + 16]",
        "mov r12, [rdi + 24]",
        "mov r13, [rdi + 32]",
        "mov r14, [rdi + 40]",
        "mov r15, [rdi + 48]",
        "mov eax, esi",
        "jmp qword ptr [rdi + 56]",
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!(
        "ldp x19, x20, [x0, #0]",
        "ldp x21, x22, [x0, #16]",
        "ldp x23, x24, [x0, #32]",
        "ldp x25, x26, [x0, #48]",
        "ldp x27, x28, [x0, #64]",
        "ldp x29, x30, [x0, #80]",
        "ldr x2, [x0, #96]",
        "ldp d8,  d9,  [x0, #104]",
        "ldp d10, d11, [x0, #120]",
        "ldp d12, d13, [x0, #136]",
        "ldp d14, d15, [x0, #152]",
        "mov sp, x2",
        "mov w0, w1",
        "ret",
    );
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    core::arch::naked_asm!("udf #0");
}

/// Internal `longjmp` implementation resetting `THREAD_SIG_DEPTH` and restoring registers + IRQs.
pub(crate) unsafe fn longjmp_impl(env: *mut u8, val: i32) -> ! {
    reset_signal_state_on_longjmp(env, 0);
    if env.is_null() {
        crate::cpu_halt();
    }
    let ret_val = if val == 0 { 1 } else { val };
    longjmp_restore_regs(env, ret_val)
}

/// Restores execution context saved by `sigsetjmp` / `__sigsetjmp` and resets `THREAD_SIG_DEPTH`.
///
/// # Safety
/// `env` must hold a live frame captured by `sigsetjmp` / `__sigsetjmp` on the current stack.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn siglongjmp(env: *mut u8, val: i32) -> ! {
    reset_signal_state_on_longjmp(env, 1);
    if env.is_null() {
        crate::cpu_halt();
    }
    let ret_val = if val == 0 { 1 } else { val };
    longjmp_restore_regs(env, ret_val)
}
