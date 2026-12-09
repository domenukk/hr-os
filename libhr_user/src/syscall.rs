//! Raw syscall wrappers using inline assembly.
//!
//! All functions are `pub(crate)` — only the typed module wrappers
//! (console, process, net, etc.) are part of the public API.

use core::arch::asm;

pub use libhr_common::syscall::{
    ServicePortCap, ARCH_GET_FS, ARCH_GET_GS, ARCH_GET_GS_ALT, ARCH_SET_FS, ARCH_SET_GS,
    SERVICE_ID_FS, SERVICE_ID_GUI, SERVICE_ID_NET, SYS_ACCEPT, SYS_ARCH_PRCTL, SYS_BIND, SYS_BRK,
    SYS_CLOSE, SYS_CONNECT, SYS_DUP2, SYS_EPOLL_CREATE, SYS_EPOLL_CTL, SYS_EPOLL_WAIT, SYS_EXEC,
    SYS_EXIT, SYS_FORK, SYS_FUTEX, SYS_GETPID, SYS_GUI_INFO, SYS_IORING_ENTER, SYS_IORING_REGISTER,
    SYS_IORING_SETUP, SYS_IRQ_ACK, SYS_IRQ_ATTACH, SYS_IRQ_WAIT, SYS_KILL, SYS_LISTEN,
    SYS_MUTEX_CREATE, SYS_MUTEX_LOCK, SYS_MUTEX_UNLOCK, SYS_OPEN, SYS_PIPE, SYS_PORT_CREATE,
    SYS_PORT_DESTROY, SYS_PORT_GET_CAP, SYS_PORT_GRANT, SYS_PORT_LOOKUP, SYS_PORT_RECV,
    SYS_PORT_REVOKE, SYS_PORT_SEND, SYS_PS, SYS_READ, SYS_RECV, SYS_SEEK, SYS_SEND, SYS_SHMAT,
    SYS_SHMGET, SYS_SIGNAL, SYS_SOCKET, SYS_STAT, SYS_SYSINFO, SYS_THREAD_CREATE, SYS_THREAD_EXIT,
    SYS_THREAD_JOIN, SYS_VGA_CLEAR, SYS_VMO_CREATE, SYS_VMO_LOAN, SYS_VMO_MAP, SYS_VMO_RECLAIM,
    SYS_VMO_TRANSFER, SYS_VMO_UNMAP, SYS_WAIT, SYS_WRITE, SYS_YIELD,
};

#[cfg(test)]
pub(crate) type MockSyscallFn = fn(i64, i64, i64, i64, i64) -> i64;

#[cfg(test)]
pub(crate) static MOCK_SYSCALL_FN: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) static MOCK_SYSCALL_LOCK: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
#[inline]
fn try_mock_syscall(nr: i64, a1: i64, a2: i64, a3: i64, a4: i64) -> Option<i64> {
    let raw = MOCK_SYSCALL_FN.load(core::sync::atomic::Ordering::Acquire);
    if raw == 0 {
        None
    } else {
        let func: MockSyscallFn = unsafe { core::mem::transmute(raw) };
        Some(func(nr, a1, a2, a3, a4))
    }
}

// ─── Raw Syscall Primitives ─────────────────────────────────────────────────
// On x86_64, we use `syscall` matching `boot.s` (`MSR_LSTAR -> syscall_asm_entry`).
// Convention: RAX=syscall number, RDI=arg0, RSI=arg1, RDX=arg2, R10=arg3
// (`rcx` and `r11` clobbered by `syscall` hardware instruction, covered by `clobber_abi("C")`).
// Result is returned in RAX.

#[inline(always)]
pub(crate) unsafe fn syscall0(nr: i64) -> i64 {
    #[cfg(test)]
    if let Some(res) = try_mock_syscall(nr, 0, 0, 0, 0) {
        return res;
    }
    let result: i64;
    #[cfg(target_arch = "x86_64")]
    asm!(
        "syscall",
        inlateout("rax") nr => result,
        inout("rdi") 0i64 => _,
        inout("rsi") 0i64 => _,
        inout("rdx") 0i64 => _,
        clobber_abi("C"),
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    asm!(
        "svc #0",
        inout("x8") nr => _,
        inlateout("x0") 0i64 => result,
        inout("x1") 0i64 => _,
        inout("x2") 0i64 => _,
        clobber_abi("C"),
        options(nostack),
    );
    result
}

#[inline(always)]
pub(crate) unsafe fn syscall1(nr: i64, a1: i64) -> i64 {
    #[cfg(test)]
    if let Some(res) = try_mock_syscall(nr, a1, 0, 0, 0) {
        return res;
    }
    let result: i64;
    #[cfg(target_arch = "x86_64")]
    asm!(
        "syscall",
        inlateout("rax") nr => result,
        inout("rdi") a1 => _,
        inout("rsi") 0i64 => _,
        inout("rdx") 0i64 => _,
        clobber_abi("C"),
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    asm!(
        "svc #0",
        inout("x8") nr => _,
        inlateout("x0") a1 => result,
        inout("x1") 0i64 => _,
        inout("x2") 0i64 => _,
        clobber_abi("C"),
        options(nostack),
    );
    result
}

#[inline(always)]
pub(crate) unsafe fn syscall2(nr: i64, a1: i64, a2: i64) -> i64 {
    #[cfg(test)]
    if let Some(res) = try_mock_syscall(nr, a1, a2, 0, 0) {
        return res;
    }
    let result: i64;
    #[cfg(target_arch = "x86_64")]
    asm!(
        "syscall",
        inlateout("rax") nr => result,
        inout("rdi") a1 => _,
        inout("rsi") a2 => _,
        inout("rdx") 0i64 => _,
        clobber_abi("C"),
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    asm!(
        "svc #0",
        inout("x8") nr => _,
        inlateout("x0") a1 => result,
        inout("x1") a2 => _,
        inout("x2") 0i64 => _,
        clobber_abi("C"),
        options(nostack),
    );
    result
}

#[inline(always)]
pub(crate) unsafe fn syscall3(nr: i64, a1: i64, a2: i64, a3: i64) -> i64 {
    #[cfg(test)]
    if let Some(res) = try_mock_syscall(nr, a1, a2, a3, 0) {
        return res;
    }
    let result: i64;
    #[cfg(target_arch = "x86_64")]
    asm!(
        "syscall",
        inlateout("rax") nr => result,
        inout("rdi") a1 => _,
        inout("rsi") a2 => _,
        inout("rdx") a3 => _,
        clobber_abi("C"),
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    asm!(
        "svc #0",
        inout("x8") nr => _,
        inlateout("x0") a1 => result,
        inout("x1") a2 => _,
        inout("x2") a3 => _,
        clobber_abi("C"),
        options(nostack),
    );
    result
}

#[inline(always)]
pub(crate) unsafe fn syscall4(nr: i64, a1: i64, a2: i64, a3: i64, a4: i64) -> i64 {
    #[cfg(test)]
    if let Some(res) = try_mock_syscall(nr, a1, a2, a3, a4) {
        return res;
    }
    let result: i64;
    #[cfg(target_arch = "x86_64")]
    asm!(
        "syscall",
        inlateout("rax") nr => result,
        inout("rdi") a1 => _,
        inout("rsi") a2 => _,
        inout("rdx") a3 => _,
        inout("r10") a4 => _,
        clobber_abi("C"),
        options(nostack),
    );
    #[cfg(target_arch = "aarch64")]
    asm!(
        "svc #0",
        inout("x8") nr => _,
        inlateout("x0") a1 => result,
        inout("x1") a2 => _,
        inout("x2") a3 => _,
        inout("x3") a4 => _,
        clobber_abi("C"),
        options(nostack),
    );
    result
}

#[inline(always)]
pub(crate) unsafe fn syscall_noreturn(nr: i64, a1: i64) -> ! {
    #[cfg(target_arch = "x86_64")]
    asm!("syscall", in("rax") nr, in("rdi") a1, in("rsi") 0i64, in("rdx") 0i64, options(noreturn, nostack));
    #[cfg(target_arch = "aarch64")]
    asm!("svc #0", in("x8") nr, in("x0") a1, in("x1") 0i64, in("x2") 0i64, options(noreturn, nostack));
}
