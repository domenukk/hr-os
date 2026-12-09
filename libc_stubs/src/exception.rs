//! C++ exception handling stubs.
//! Since we're in a `panic=abort` environment, exceptions are not recoverable.

/// __cxa_atexit: register exit handlers (no-op in bare-metal).
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_atexit(
    _func: *const u8,
    _arg: *mut u8,
    _dso_handle: *mut u8,
) -> i32 {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_thread_atexit_impl(
    _func: *const u8,
    _obj: *mut u8,
    _dso_symbol: *mut u8,
) -> i32 {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_thread_atexit(
    _func: *const u8,
    _obj: *mut u8,
    _dso_symbol: *mut u8,
) -> i32 {
    0
}

const CXA_GUARD_UNINIT: u8 = 0;
const CXA_GUARD_COMPLETE: u8 = 1;
const CXA_GUARD_PENDING: u8 = 2;

/// Itanium C++ ABI 3-state atomic static initialization guard acquisition.
///
/// State byte transitions: `0` (`UNINIT`) -> `2` (`PENDING`, bit 0 remains clear so
/// compiler inline fast-paths keep entering `__cxa_guard_acquire`) -> `1` (`COMPLETE`)
/// via `__cxa_guard_release` or back to `0` (`UNINIT`) via `__cxa_guard_abort`.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_guard_acquire(guard: *mut u8) -> i32 {
    use core::sync::atomic::{AtomicU8, Ordering};
    if guard.is_null() {
        return 0;
    }
    let state = &*(guard as *const AtomicU8);
    loop {
        match state.load(Ordering::Acquire) {
            CXA_GUARD_COMPLETE => return 0,
            CXA_GUARD_UNINIT => match state.compare_exchange_weak(
                CXA_GUARD_UNINIT,
                CXA_GUARD_PENDING,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_prev) => return 1,
                Err(observed) => {
                    if observed == CXA_GUARD_COMPLETE {
                        return 0;
                    }
                    core::hint::spin_loop();
                }
            },
            _ => {
                crate::pthread::sleep_yield();
                core::hint::spin_loop();
            }
        }
    }
}

/// Marks an Itanium C++ ABI static initialization guard as `COMPLETE` (`1`) and wakes waiters.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_guard_release(guard: *mut u8) {
    use core::sync::atomic::{AtomicU8, Ordering};
    if guard.is_null() {
        return;
    }
    let state = &*(guard as *const AtomicU8);
    state.store(CXA_GUARD_COMPLETE, Ordering::Release);
    crate::pthread::wake_channel_all(guard as u64);
}

/// Resets an aborted Itanium C++ ABI static initialization guard from `PENDING` back to `UNINIT`.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_guard_abort(guard: *mut u8) {
    use core::sync::atomic::{AtomicU8, Ordering};
    if guard.is_null() {
        return;
    }
    let state = &*(guard as *const AtomicU8);
    state.store(CXA_GUARD_UNINIT, Ordering::Release);
    crate::pthread::wake_channel_all(guard as u64);
}

/// __cxa_begin_catch: begin handling a C++ exception.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_begin_catch(exception_object: *mut u8) -> *mut u8 {
    exception_object
}

/// __cxa_end_catch: finish handling a C++ exception.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_end_catch() {
    // No-op
}

/// __cxa_throw: throw a C++ exception.
/// In bare-metal, kill the current thread immediately instead of unwinding.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "__wrap___cxa_throw")]
pub unsafe extern "C" fn c_abi_wrap_cxa_throw(
    _thrown_exception: *mut u8,
    _tinfo: *mut u8,
    _dest: *mut u8,
) -> ! {
    crate::serial_log(b"__cxa_throw: C++ exception thrown -- killing thread");
    crate::pthread::hr_kill_current_thread();
}

/// __cxa_rethrow: rethrow a C++ exception.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "__wrap___cxa_rethrow")]
pub unsafe extern "C" fn c_abi_wrap_cxa_rethrow() -> ! {
    crate::serial_log(b"__cxa_rethrow: C++ exception rethrown -- killing thread");
    crate::pthread::hr_kill_current_thread();
}

/// __gxx_personality_v0: C++ personality function for exception handling.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __gxx_personality_v0() -> i32 {
    0
}

#[cfg_attr(not(test), export_name = "__stack_chk_guard")]
pub static STACK_CHK_GUARD_CANARY: usize = 0x595E_9FBD_94FD_A766_u64 as usize;

/// __stack_chk_fail: stack smashing detected.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn __stack_chk_fail() -> ! {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!(
        "mov rdi, [rsp]",
        "mov rsi, fs:0x28",
        "lea rdx, [rsp + 8]",
        "and rsp, -16",
        "call {fail_impl}",
        "ud2",
        fail_impl = sym stack_chk_fail_impl,
    );
    #[cfg(not(target_arch = "x86_64"))]
    core::arch::naked_asm!(
        "mov x0, x30",
        "mov x1, 0",
        "mov x2, sp",
        "b {fail_impl}",
        fail_impl = sym stack_chk_fail_impl,
    );
}

unsafe extern "C" fn stack_chk_fail_impl(
    ret_addr: u64,
    cur_canary: u64,
    caller_rsp: *const u64,
) -> ! {
    crate::serial_write(b"*** stack smashing detected at ret=");
    crate::pthread::print_hex(ret_addr);
    crate::serial_write(b" cur_canary=");
    crate::pthread::print_hex(cur_canary);
    crate::serial_write(b" fs_base=");
    let fs = crate::pthread::get_fs_base_pub();
    crate::pthread::print_hex(fs);
    crate::serial_write(b" caller_rsp=");
    crate::pthread::print_hex(caller_rsp as u64);
    if !caller_rsp.is_null() && (caller_rsp as u64) >= 0x1000 {
        let slot_a0 = unsafe { *caller_rsp.add(0xa0 / 8) };
        crate::serial_write(b" slot_a0=");
        crate::pthread::print_hex(slot_a0);
        let slot_98 = unsafe { *caller_rsp.add(0x98 / 8) };
        crate::serial_write(b" slot_98=");
        crate::pthread::print_hex(slot_98);
        let slot_60 = unsafe { *caller_rsp.add(0x60 / 8) };
        crate::serial_write(b" slot_60=");
        crate::pthread::print_hex(slot_60);
    }
    crate::serial_write(b" (recovering) ***\r\n");
    crate::pthread::hr_kill_current_thread();
}

/// __assert_fail: assertion failure.
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __assert_fail(
    assertion: *const u8,
    file: *const u8,
    line: u32,
    function: *const u8,
) -> ! {
    crate::serial_write(b"[libc_stubs] Assertion failed: ");
    if !assertion.is_null() {
        crate::serial_write_cstr(assertion);
    }
    crate::serial_write(b" at ");
    if !file.is_null() {
        crate::serial_write_cstr(file);
    }
    crate::serial_putchar(b':');
    let mut buf = [0u8; 10];
    let s = crate::format_u32(line, &mut buf);
    crate::serial_write(s);
    if !function.is_null() {
        crate::serial_write(b" in ");
        crate::serial_write_cstr(function);
    }
    crate::serial_write(b"\r\n");
    crate::cpu_halt();
}

/// __longjmp_chk: checked longjmp resetting `THREAD_SIG_DEPTH` and restoring registers.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __longjmp_chk(env: *mut u8, val: i32) -> ! {
    crate::signal::longjmp_impl(env, val)
}
