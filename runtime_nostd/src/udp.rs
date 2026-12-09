//! IRQ-safe lock-protected kernel loopback UDP datagram sockets with CSPRNG ephemeral ports.

extern crate alloc;

use alloc::{collections::VecDeque, vec::Vec};
use core::sync::atomic::AtomicBool;

use crate::{
    cpu_local::hr_hw_entropy_u64,
    paging::{irq_spin_lock, irq_spin_unlock},
};

/// Kernel loopback UDP FD range (`4000..8096`), strictly disjoint from POSIX `dup()` (`200..998`),
/// `URANDOM_FD` (`999`), `EPOLL_BASE` (`2000..3000`), `VFILE_FD_BASE` (`3000..3512`), and IPC (`10000..`).
pub const UDP_FD_BASE: i32 = 4000;
pub const MAX_UDP_SOCKETS: usize = 4096;
const MAX_UDP_DGRAM_BYTES: usize = 65_507;
const EPHEMERAL_PORT_MIN: u32 = 49_152;
const EPHEMERAL_PORT_SPAN: u32 = 16_384; // 49_152 ..= 65_535 (power of two)

const ERRNO_EBADF: i64 = -9;
const ERRNO_EAGAIN: i64 = -11;
const ERRNO_ENOMEM: i64 = -12;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;
const ERRNO_ENFILE: i64 = -23;
const ERRNO_EMSGSIZE: i64 = -90;
const ERRNO_EADDRINUSE: i64 = -98;
const ERRNO_ECONNREFUSED: i64 = -111;

struct UdpSocketSlot {
    active: bool,
    bound: bool,
    bound_addr: u32,
    bound_port: u16,
    rx_queue: VecDeque<Vec<u8>>,
}

const fn empty_udp_slot() -> UdpSocketSlot {
    UdpSocketSlot {
        active: false,
        bound: false,
        bound_addr: 0,
        bound_port: 0,
        rx_queue: VecDeque::new(),
    }
}

static UDP_LOCK: AtomicBool = AtomicBool::new(false);
static mut UDP_SOCKETS: Vec<UdpSocketSlot> = Vec::new();

struct UdpIrqLockGuard(u64);

impl UdpIrqLockGuard {
    #[inline]
    unsafe fn acquire() -> Self {
        Self(irq_spin_lock(&UDP_LOCK))
    }
}

impl Drop for UdpIrqLockGuard {
    #[inline]
    fn drop(&mut self) {
        unsafe {
            irq_spin_unlock(&UDP_LOCK, self.0);
        }
    }
}

#[inline]
pub fn is_udp_fd(fd: i32) -> bool {
    fd >= UDP_FD_BASE && fd < UDP_FD_BASE + (MAX_UDP_SOCKETS as i32)
}

/// Selects a free RFC 6056 ephemeral port in `49152..=65535` using CSPRNG offset + odd stride
/// (odd stride is coprime to `16,384`, guaranteeing full-period collision-free probing).
unsafe fn pick_ephemeral_port_locked() -> u16 {
    let rand = hr_hw_entropy_u64() as u64;
    let start = (rand as u32) & (EPHEMERAL_PORT_SPAN - 1);
    let stride = (((rand >> 32) as u32) | 1) & (EPHEMERAL_PORT_SPAN - 1);
    let socks = &*(&raw const UDP_SOCKETS);

    for step in 0..EPHEMERAL_PORT_SPAN {
        let offset = start.wrapping_add(step.wrapping_mul(stride)) & (EPHEMERAL_PORT_SPAN - 1);
        let candidate = (EPHEMERAL_PORT_MIN + offset) as u16;
        let in_use = socks
            .iter()
            .any(|s| s.active && s.bound && s.bound_port == candidate);
        if !in_use {
            return candidate;
        }
    }
    EPHEMERAL_PORT_MIN as u16
}

/// Allocates a new kernel loopback UDP socket FD (reusing closed slots or growing dynamically).
///
/// # Safety
/// Safe to invoke from kernel context.
pub unsafe fn udp_socket_create() -> i64 {
    let _guard = UdpIrqLockGuard::acquire();
    let socks = &mut *(&raw mut UDP_SOCKETS);
    for (idx, slot) in socks.iter_mut().enumerate() {
        if !slot.active {
            slot.active = true;
            slot.bound = false;
            slot.bound_addr = 0;
            slot.bound_port = 0;
            slot.rx_queue.clear();
            return i64::from(UDP_FD_BASE + idx as i32);
        }
    }
    if socks.len() >= MAX_UDP_SOCKETS {
        return ERRNO_ENFILE;
    }
    if let Err(_oom) = socks.try_reserve(1) {
        return ERRNO_ENOMEM;
    }
    let idx = socks.len();
    let mut slot = empty_udp_slot();
    slot.active = true;
    socks.push(slot);
    i64::from(UDP_FD_BASE + idx as i32)
}

/// Binds UDP socket `fd` to `(addr, port)` (`port == 0` assigns a CSPRNG ephemeral port).
///
/// # Safety
/// Safe to invoke from kernel context.
pub unsafe fn udp_bind(fd: i32, addr: u32, port: u16) -> i64 {
    if !is_udp_fd(fd) {
        return ERRNO_EBADF;
    }
    let idx = (fd - UDP_FD_BASE) as usize;
    let _guard = UdpIrqLockGuard::acquire();
    let socks = &mut *(&raw mut UDP_SOCKETS);
    if idx >= socks.len() || !socks[idx].active {
        return ERRNO_EBADF;
    }

    let target_port = if port == 0 {
        pick_ephemeral_port_locked()
    } else {
        for (other_idx, other) in socks.iter().enumerate() {
            if other_idx != idx && other.active && other.bound && other.bound_port == port {
                return ERRNO_EADDRINUSE;
            }
        }
        port
    };

    socks[idx].bound = true;
    socks[idx].bound_addr = addr;
    socks[idx].bound_port = target_port;
    0
}

/// Sends a UDP datagram `[buf, buf + len)` from `fd` to `(addr, port)`.
///
/// # Safety
/// When `len > 0`, `buf` must be non-null and valid for `len` readable bytes.
pub unsafe fn udp_sendto(fd: i32, buf: *const u8, len: usize, addr: u32, port: u16) -> i64 {
    if !is_udp_fd(fd) {
        return ERRNO_EBADF;
    }
    if port == 0 {
        return ERRNO_EINVAL;
    }
    if len > 0 && buf.is_null() {
        return ERRNO_EFAULT;
    }
    if len > MAX_UDP_DGRAM_BYTES {
        return ERRNO_EMSGSIZE;
    }

    let idx = (fd - UDP_FD_BASE) as usize;
    let mut payload = Vec::new();
    if len > 0 {
        if let Err(_oom) = payload.try_reserve_exact(len) {
            return ERRNO_ENOMEM;
        }
        payload.extend_from_slice(core::slice::from_raw_parts(buf, len));
    }

    let _guard = UdpIrqLockGuard::acquire();
    let socks = &mut *(&raw mut UDP_SOCKETS);
    if idx >= socks.len() || !socks[idx].active {
        return ERRNO_EBADF;
    }
    if !socks[idx].bound {
        let ephem = pick_ephemeral_port_locked();
        socks[idx].bound = true;
        socks[idx].bound_addr = 0x7f00_0001;
        socks[idx].bound_port = ephem;
    }

    for slot in socks.iter_mut() {
        if !slot.active || !slot.bound || slot.bound_port != port {
            continue;
        }
        let addr_matches = slot.bound_addr == 0
            || addr == 0
            || slot.bound_addr == addr
            || addr == 0x7f00_0001
            || slot.bound_addr == 0x7f00_0001;
        if addr_matches {
            if let Err(_oom) = slot.rx_queue.try_reserve(1) {
                return ERRNO_ENOMEM;
            }
            slot.rx_queue.push_back(payload);
            return len as i64;
        }
    }
    ERRNO_ECONNREFUSED
}

/// Receives a pending UDP datagram into `[buf, buf + max_len)`.
///
/// # Safety
/// When `max_len > 0`, `buf` must be non-null and valid for `max_len` writable bytes.
pub unsafe fn udp_recvfrom(fd: i32, buf: *mut u8, max_len: usize) -> i64 {
    if !is_udp_fd(fd) {
        return ERRNO_EBADF;
    }
    if max_len > 0 && buf.is_null() {
        return ERRNO_EFAULT;
    }
    let idx = (fd - UDP_FD_BASE) as usize;
    let dgram = {
        let _guard = UdpIrqLockGuard::acquire();
        let socks = &mut *(&raw mut UDP_SOCKETS);
        if idx >= socks.len() || !socks[idx].active {
            return ERRNO_EBADF;
        }
        let Some(pkt) = socks[idx].rx_queue.pop_front() else {
            return ERRNO_EAGAIN;
        };
        pkt
    };
    let copy_len = dgram.len().min(max_len);
    if copy_len > 0 {
        core::ptr::copy_nonoverlapping(dgram.as_ptr(), buf, copy_len);
    }
    copy_len as i64
}

/// Closes UDP socket `fd` and frees its queued datagrams.
///
/// # Safety
/// Safe to invoke from kernel context.
pub unsafe fn udp_close(fd: i32) -> i64 {
    if !is_udp_fd(fd) {
        return ERRNO_EBADF;
    }
    let idx = (fd - UDP_FD_BASE) as usize;
    let drained = {
        let _guard = UdpIrqLockGuard::acquire();
        let socks = &mut *(&raw mut UDP_SOCKETS);
        if idx >= socks.len() || !socks[idx].active {
            return ERRNO_EBADF;
        }
        socks[idx].active = false;
        socks[idx].bound = false;
        socks[idx].bound_addr = 0;
        socks[idx].bound_port = 0;
        core::mem::take(&mut socks[idx].rx_queue)
    };
    drop(drained);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loopback_udp_csprng_ephemeral_ports_and_null_guards() {
        unsafe {
            let rx_fd = udp_socket_create() as i32;
            let tx_fd = udp_socket_create() as i32;
            assert!(is_udp_fd(rx_fd) && is_udp_fd(tx_fd));

            assert_eq!(udp_bind(rx_fd, 0x7f00_0001, 19_053), 0);
            assert_eq!(udp_bind(tx_fd, 0x7f00_0001, 19_053), ERRNO_EADDRINUSE);
            assert_eq!(
                udp_sendto(tx_fd, core::ptr::null(), 8, 0x7f00_0001, 19_053),
                ERRNO_EFAULT
            );
            assert_eq!(udp_recvfrom(rx_fd, core::ptr::null_mut(), 8), ERRNO_EFAULT);

            let msg = b"hello kernel udp";
            assert_eq!(
                udp_sendto(tx_fd, msg.as_ptr(), msg.len(), 0x7f00_0001, 19_053),
                msg.len() as i64
            );

            // Verify CSPRNG ephemeral port lies in RFC 6056 [49152, 65535] and is non-sequential.
            let p1 = {
                let _g = UdpIrqLockGuard::acquire();
                let socks = &*(&raw const UDP_SOCKETS);
                let port = socks[(tx_fd - UDP_FD_BASE) as usize].bound_port;
                let p2 = pick_ephemeral_port_locked();
                let p3 = pick_ephemeral_port_locked();
                assert!(port >= 49_152 && p2 >= 49_152 && p3 >= 49_152);
                assert!(!(p2 == port.wrapping_add(1) && p3 == p2.wrapping_add(1)));
                port
            };
            assert!(p1 >= 49_152);

            let mut out = [0u8; 64];
            let got = udp_recvfrom(rx_fd, out.as_mut_ptr(), out.len());
            assert_eq!(got, msg.len() as i64);
            assert_eq!(&out[..got as usize], msg);
            assert_eq!(
                udp_recvfrom(rx_fd, out.as_mut_ptr(), out.len()),
                ERRNO_EAGAIN
            );
            assert_eq!(udp_close(rx_fd), 0);
            assert_eq!(udp_close(tx_fd), 0);
        }
    }
}
