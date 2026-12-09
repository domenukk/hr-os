//! IPC syscall wrappers: pipe, ports, futex.

use crate::syscall::{syscall1, syscall3, SYS_FUTEX, SYS_PIPE, SYS_PORT_RECV, SYS_PORT_SEND};

#[repr(C)]
pub struct IpcMessage {
    pub sender_pid: u32,
    pub receiver_pid: u32,
    pub data: [u8; 24],
}

/// Create a pipe. Packs a local `[i32; 2]` buffer for `SYS_PIPE(pipefd_uaddr)` and writes the
/// resulting read fd to `*read_fd_ptr` and write fd to `*write_fd_ptr`.
/// Returns 0 on success, negative on error.
///
/// # Safety
/// Non-null `read_fd_ptr` and `write_fd_ptr` must point to writable, aligned `i32` locations.
#[no_mangle]
pub unsafe extern "C" fn hr_user_pipe(read_fd_ptr: *mut i32, write_fd_ptr: *mut i32) -> i64 {
    let mut fds: [i32; 2] = [-1, -1];
    let res = syscall1(SYS_PIPE, fds.as_mut_ptr() as i64);
    if res == 0 {
        if !read_fd_ptr.is_null() {
            *read_fd_ptr = fds[0];
        }
        if !write_fd_ptr.is_null() {
            *write_fd_ptr = fds[1];
        }
    }
    res
}

/// Send a 7-word capability-authenticated message to an IPC port.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_PORT_SEND` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_user_port_send(
    port: i64,
    pid: i64,
    cap: i64,
    msg_type: i64,
    p0: i64,
    p1: i64,
    p2: i64,
    p3: i64,
) -> i64 {
    let msg: [i64; 7] = [pid, cap, msg_type, p0, p1, p2, p3];
    syscall3(SYS_PORT_SEND, port, msg.as_ptr() as i64, 56)
}

/// Receive a 5-word message from an IPC port.
///
/// # Safety
/// Each non-null output pointer (`out_type`, `out_p0`..`out_p3`) must point to a writable `i64`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_port_recv(
    port_id: i64,
    _caller_pid: i64,
    token: i64,
    out_type: *mut i64,
    out_p0: *mut i64,
    out_p1: *mut i64,
    out_p2: *mut i64,
    out_p3: *mut i64,
) -> i64 {
    let mut out_arr: [i64; 5] = [0; 5];
    let res = syscall3(SYS_PORT_RECV, port_id, token, out_arr.as_mut_ptr() as i64);
    if res >= 0 {
        if !out_type.is_null() {
            unsafe { *out_type = out_arr[0] };
        }
        if !out_p0.is_null() {
            unsafe { *out_p0 = out_arr[1] };
        }
        if !out_p1.is_null() {
            unsafe { *out_p1 = out_arr[2] };
        }
        if !out_p2.is_null() {
            unsafe { *out_p2 = out_arr[3] };
        }
        if !out_p3.is_null() {
            unsafe { *out_p3 = out_arr[4] };
        }
    }
    res
}

/// Futex wait/wake operations.
///
/// `op`: 0 = FUTEX_WAIT (sleep if *addr == val), 1 = FUTEX_WAKE (wake up to val waiters)
/// Returns 0 on success, or a negative error code.
///
/// # Safety
/// `addr` must point to a valid, aligned `i64` futex word in the caller's address space.
#[no_mangle]
pub unsafe extern "C" fn hr_user_futex(addr: *const i64, op: i64, val: i64) -> i64 {
    syscall3(SYS_FUTEX, addr as i64, op, val)
}
