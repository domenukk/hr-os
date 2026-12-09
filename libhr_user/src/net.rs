//! Network socket syscall wrappers.
//!
//! Wraps socket, bind, listen, accept, connect, send, recv.

use crate::syscall::{
    syscall2, syscall3, syscall4, SYS_ACCEPT, SYS_BIND, SYS_CONNECT, SYS_LISTEN, SYS_RECV,
    SYS_SEND, SYS_SOCKET,
};

/// Create a socket. Returns fd or negative error.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_SOCKET` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_user_socket(domain: i64, sock_type: i64, proto: i64) -> i64 {
    syscall3(SYS_SOCKET, domain, sock_type, proto)
}

/// Bind a socket to a local port (`SYS_BIND`: `arg0 = fd`, `arg1 = port`).
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid socket `fd`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_bind(fd: i64, _addr: i64, port: i64) -> i64 {
    syscall2(SYS_BIND, fd, port)
}

/// Mark a socket as listening.
///
/// # Safety
/// Must be called in an HR-OS userspace context with a bound socket `fd`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_listen(fd: i64, backlog: i64) -> i64 {
    syscall2(SYS_LISTEN, fd, backlog)
}

/// Accept an incoming connection on a listening socket.
///
/// # Safety
/// If non-zero, `addr` and `addrlen` must point to writable peer-address buffers.
#[no_mangle]
pub unsafe extern "C" fn hr_user_accept(fd: i64, addr: i64, addrlen: i64) -> i64 {
    syscall3(SYS_ACCEPT, fd, addr, addrlen)
}

/// Connect a socket to a remote IPv4 address and port (`SYS_CONNECT`: `arg0 = fd`,
/// `arg1 = sockaddr_in*`, `arg2 = 16`).
///
/// # Safety
/// Must be called in an HR-OS userspace context with a valid socket `fd`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_connect(fd: i64, addr: i64, port: i64) -> i64 {
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&2u16.to_le_bytes());
    sa[2..4].copy_from_slice(&(port as u16).to_be_bytes());
    sa[4..8].copy_from_slice(&(addr as u32).to_be_bytes());
    syscall3(SYS_CONNECT, fd, sa.as_ptr() as i64, 16)
}

/// Send data on a connected socket.
///
/// # Safety
/// `buf` must be readable for at least `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_send(fd: i64, buf: *const u8, len: i64, flags: i64) -> i64 {
    syscall4(SYS_SEND, fd, buf as i64, len, flags)
}

/// Receive data from a connected socket.
///
/// # Safety
/// `buf` must be writable for at least `len` bytes when `len > 0`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_recv(fd: i64, buf: *mut u8, len: i64, flags: i64) -> i64 {
    syscall4(SYS_RECV, fd, buf as i64, len, flags)
}
