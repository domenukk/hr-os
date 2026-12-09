//! Milestone 2: Syscall ABI Harmonization & Consistency Verification Suite.

use std::collections::HashSet;

use libhr_common::{ioring::*, syscall::*, vmo::*};

#[test]
fn test_m2_core_syscall_numbers() {
    assert_eq!(SYS_READ, 0);
    assert_eq!(SYS_WRITE, 1);
    assert_eq!(SYS_FORK, 4);
    assert_eq!(SYS_EXEC, 5);
    assert_eq!(SYS_EXIT, 6);
    assert_eq!(SYS_WAIT, 7);
    assert_eq!(SYS_GETPID, 8);
    assert_eq!(SYS_KILL, 9);
    assert_eq!(SYS_BRK, 10);
    assert_eq!(SYS_PIPE, 11);
    assert_eq!(SYS_CLOSE, 12);
    assert_eq!(SYS_DUP2, 13);
    assert_eq!(SYS_SHMGET, 14);
    assert_eq!(SYS_SHMAT, 15);
    assert_eq!(SYS_SIGNAL, 16);
}

#[test]
fn test_m2_network_syscall_numbers() {
    assert_eq!(SYS_SOCKET, 20);
    assert_eq!(SYS_BIND, 21);
    assert_eq!(SYS_LISTEN, 22);
    assert_eq!(
        SYS_ACCEPT, 23,
        "SYS_ACCEPT must be 23 to resolve collision with EPOLL_CTL (70)"
    );
    assert_eq!(SYS_CONNECT, 24);
    assert_eq!(SYS_SEND, 25);
    assert_eq!(SYS_RECV, 26);
}

#[test]
fn test_m2_file_and_system_syscall_numbers() {
    assert_eq!(SYS_OPEN, 30);
    assert_eq!(SYS_STAT, 31);
    assert_eq!(SYS_SEEK, 32);
    assert_eq!(SYS_PS, 38);
    assert_eq!(SYS_YIELD, 39);
    assert_eq!(SYS_SYSINFO, 40);
    assert_eq!(SYS_VGA_CLEAR, 41);
}

#[test]
fn test_m2_microkernel_and_ipc_syscall_numbers() {
    assert_eq!(SYS_THREAD_CREATE, 50);
    assert_eq!(SYS_THREAD_JOIN, 51);
    assert_eq!(SYS_PORT_SEND, 52);
    assert_eq!(SYS_PORT_RECV, 53);
    assert_eq!(SYS_MUTEX_CREATE, 54);
    assert_eq!(SYS_MUTEX_LOCK, 55);
    assert_eq!(SYS_MUTEX_UNLOCK, 56);
    assert_eq!(SYS_PORT_CREATE, 57);
    assert_eq!(SYS_PORT_GET_CAP, 58);
    assert_eq!(SYS_GUI_INFO, 59);
    assert_eq!(SYS_PORT_DESTROY, 60);
    assert_eq!(SYS_PORT_GRANT, 61, "SYS_PORT_GRANT must be 61");
    assert_eq!(SYS_PORT_REVOKE, 62, "SYS_PORT_REVOKE must be 62");
    assert_eq!(
        SYS_THREAD_EXIT, 63,
        "SYS_THREAD_EXIT must be 63 to avoid collision with 61"
    );
    assert_eq!(
        SYS_FUTEX, 64,
        "SYS_FUTEX must be 64 to avoid collision with 62"
    );
    assert_eq!(SYS_VMO_LOAN, 65, "SYS_VMO_LOAN is 65");
    assert_eq!(SYS_VMO_RECLAIM, 66, "SYS_VMO_RECLAIM is 66");
    assert_eq!(SYS_VMO_UNMAP, 67, "SYS_VMO_UNMAP is 67");
    assert_eq!(SYS_VMO_TRANSFER, 68, "SYS_VMO_TRANSFER is 68");
    assert_eq!(SYS_EPOLL_CREATE, 69, "SYS_EPOLL_CREATE is 69");
    assert_eq!(SYS_EPOLL_CTL, 70, "SYS_EPOLL_CTL is 70");
    assert_eq!(SYS_EPOLL_WAIT, 71, "SYS_EPOLL_WAIT is 71");
    assert_eq!(SYS_IORING_SETUP, 72, "SYS_IORING_SETUP is 72");
    assert_eq!(SYS_IORING_ENTER, 73, "SYS_IORING_ENTER is 73");
    assert_eq!(SYS_IORING_REGISTER, 74, "SYS_IORING_REGISTER is 74");
    assert_eq!(SYS_IRQ_ATTACH, 75);
    assert_eq!(SYS_IRQ_WAIT, 76);
    assert_eq!(SYS_IRQ_ACK, 77);
    assert_eq!(SYS_VMO_CREATE, 80);
    assert_eq!(SYS_VMO_MAP, 81);
    assert_eq!(SYS_ARCH_PRCTL, 158, "SYS_ARCH_PRCTL is 158");
}

#[test]
fn test_m2_arch_prctl_codes() {
    assert_eq!(ARCH_SET_GS, 4097);
    assert_eq!(ARCH_SET_FS, 4098);
    assert_eq!(ARCH_GET_FS, 4099);
    assert_eq!(ARCH_GET_GS, 4100);
}

#[test]
fn test_m2_syscall_uniqueness_and_zero_collision() {
    let all_syscalls = [
        ("SYS_READ", SYS_READ),
        ("SYS_WRITE", SYS_WRITE),
        ("SYS_FORK", SYS_FORK),
        ("SYS_EXEC", SYS_EXEC),
        ("SYS_EXIT", SYS_EXIT),
        ("SYS_WAIT", SYS_WAIT),
        ("SYS_GETPID", SYS_GETPID),
        ("SYS_KILL", SYS_KILL),
        ("SYS_BRK", SYS_BRK),
        ("SYS_PIPE", SYS_PIPE),
        ("SYS_CLOSE", SYS_CLOSE),
        ("SYS_DUP2", SYS_DUP2),
        ("SYS_SHMGET", SYS_SHMGET),
        ("SYS_SHMAT", SYS_SHMAT),
        ("SYS_SIGNAL", SYS_SIGNAL),
        ("SYS_SOCKET", SYS_SOCKET),
        ("SYS_BIND", SYS_BIND),
        ("SYS_LISTEN", SYS_LISTEN),
        ("SYS_ACCEPT", SYS_ACCEPT),
        ("SYS_CONNECT", SYS_CONNECT),
        ("SYS_SEND", SYS_SEND),
        ("SYS_RECV", SYS_RECV),
        ("SYS_OPEN", SYS_OPEN),
        ("SYS_STAT", SYS_STAT),
        ("SYS_SEEK", SYS_SEEK),
        ("SYS_PS", SYS_PS),
        ("SYS_YIELD", SYS_YIELD),
        ("SYS_SYSINFO", SYS_SYSINFO),
        ("SYS_VGA_CLEAR", SYS_VGA_CLEAR),
        ("SYS_THREAD_CREATE", SYS_THREAD_CREATE),
        ("SYS_THREAD_JOIN", SYS_THREAD_JOIN),
        ("SYS_PORT_SEND", SYS_PORT_SEND),
        ("SYS_PORT_RECV", SYS_PORT_RECV),
        ("SYS_MUTEX_CREATE", SYS_MUTEX_CREATE),
        ("SYS_MUTEX_LOCK", SYS_MUTEX_LOCK),
        ("SYS_MUTEX_UNLOCK", SYS_MUTEX_UNLOCK),
        ("SYS_PORT_CREATE", SYS_PORT_CREATE),
        ("SYS_PORT_GET_CAP", SYS_PORT_GET_CAP),
        ("SYS_GUI_INFO", SYS_GUI_INFO),
        ("SYS_PORT_DESTROY", SYS_PORT_DESTROY),
        ("SYS_PORT_GRANT", SYS_PORT_GRANT),
        ("SYS_PORT_REVOKE", SYS_PORT_REVOKE),
        ("SYS_THREAD_EXIT", SYS_THREAD_EXIT),
        ("SYS_FUTEX", SYS_FUTEX),
        ("SYS_VMO_LOAN", SYS_VMO_LOAN),
        ("SYS_VMO_RECLAIM", SYS_VMO_RECLAIM),
        ("SYS_VMO_UNMAP", SYS_VMO_UNMAP),
        ("SYS_VMO_TRANSFER", SYS_VMO_TRANSFER),
        ("SYS_EPOLL_CREATE", SYS_EPOLL_CREATE),
        ("SYS_EPOLL_CTL", SYS_EPOLL_CTL),
        ("SYS_EPOLL_WAIT", SYS_EPOLL_WAIT),
        ("SYS_IORING_SETUP", SYS_IORING_SETUP),
        ("SYS_IORING_ENTER", SYS_IORING_ENTER),
        ("SYS_IORING_REGISTER", SYS_IORING_REGISTER),
        ("SYS_IRQ_ATTACH", SYS_IRQ_ATTACH),
        ("SYS_IRQ_WAIT", SYS_IRQ_WAIT),
        ("SYS_IRQ_ACK", SYS_IRQ_ACK),
        ("SYS_VMO_CREATE", SYS_VMO_CREATE),
        ("SYS_VMO_MAP", SYS_VMO_MAP),
        ("SYS_ARCH_PRCTL", SYS_ARCH_PRCTL),
    ];

    let mut seen = HashSet::new();
    for (name, num) in all_syscalls {
        assert!(
            seen.insert(num),
            "Syscall number collision detected: {name} (number {num}) already assigned!"
        );
    }
}

#[test]
fn test_m2_ioring_opcodes_harmonization() {
    assert_eq!(IORING_OP_NOP, 0);
    assert_eq!(IORING_OP_READ, 1);
    assert_eq!(IORING_OP_WRITE, 2);
    assert_eq!(IORING_OP_POLL, 3);
    assert_eq!(IORING_OP_VMO_MAP, 4);
    assert_eq!(IORING_OP_VMO_LOAN, 5);
    assert_eq!(IORING_OP_VMO_RECLAIM, 6);
    assert_eq!(IORING_OP_FSYNC, 7);
    assert_eq!(IORING_OP_NET_SEND, 8);
    assert_eq!(IORING_OP_NET_RECV, 9);
    assert_eq!(IORING_OP_BLK_READ, 10);
    assert_eq!(IORING_OP_BLK_WRITE, 11);
    assert_eq!(IORING_OP_IRQ_WAIT, 12);
    assert_eq!(IORING_OP_COMPOSITE_BLIT, 16);
}

#[test]
fn test_m2_vmo_memory_layout_constants() {
    assert_eq!(MEM_VMO_TABLE, 10750000);
    assert_eq!(MEM_VMO_MAP_TABLE, 10760000);
    assert_eq!(MEM_VMO_LOAN_TABLE, 10776576);
    assert_eq!(VMO_LOAN_VADDR_BASE, 0x5000_0000);
    assert_eq!(VMO_LOAN_STRIDE, 2 * 1024 * 1024);
    assert_eq!(VMO_FLAG_LOANED, 16);
    assert_eq!(MSG_TYPE_VMO_LOAN, 6);
    assert_eq!(MSG_TYPE_VMO_RECLAIM, 7);
}
