//! Process management syscall wrappers.
//!
//! Wraps fork, exec, exit, wait, getpid, kill, yield, ps, sysinfo,
//! and vga_clear.

use crate::syscall::{
    syscall0, syscall2, syscall_noreturn, SYS_EXEC, SYS_EXIT, SYS_FORK, SYS_GETPID, SYS_YIELD,
};

/// Fork the current process. Returns child PID in parent, 0 in child.
///
/// # Safety
/// Must be called in an HR-OS userspace context; single-threaded state invariants apply across fork.
#[no_mangle]
pub unsafe extern "C" fn hr_user_fork() -> i64 {
    syscall0(SYS_FORK)
}

/// Execute a new program by app_id.
///
/// # Safety
/// `argv` must be zero or point to a valid argument table expected by `SYS_EXEC`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_exec(app_id: i64, argv: i64) -> i64 {
    syscall2(SYS_EXEC, app_id, argv)
}

/// Terminate the calling process. Never returns.
///
/// # Safety
/// Immediately terminates the current HR-OS process without running Rust destructors.
#[no_mangle]
pub unsafe extern "C" fn hr_user_exit(status: i64) -> ! {
    syscall_noreturn(SYS_EXIT, status)
}

/// Return the PID of the calling process.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_GETPID` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_user_getpid() -> i64 {
    syscall0(SYS_GETPID)
}

/// Voluntarily yield the CPU to the scheduler.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_YIELD` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_user_yield() -> i64 {
    syscall0(SYS_YIELD)
}
