//! IRQ-safe lock-protected in-memory bidirectional loopback TCP queues.

use alloc::{collections::VecDeque, vec::Vec};
use core::sync::atomic::AtomicBool;

use super::{
    alloc_socket_slot, print_num_serial, read_u32, serial_putchar, socket_slot_from_fd, write_u32,
    ERRNO_EBADF, ERRNO_ECONNREFUSED, ERRNO_EFAULT, ERRNO_EINVAL, ERRNO_ENFILE, ERRNO_ENOTCONN,
    MAX_SOCKETS, MEM_SOCKET_COUNT, MEM_SOCKET_TABLE, SOCKET_ENTRY_SIZE, SOCKET_FD_BASE,
    SOCK_STATE_CLOSED, SOCK_STATE_CREATED, SOCK_STATE_ESTABLISHED, SOCK_STATE_LISTEN,
};
use crate::paging::{irq_spin_lock, irq_spin_unlock};

const ERRNO_ENOMEM: i64 = -12;

struct LoopbackPair {
    active: bool,
    accepted: bool,
    client_closed: bool,
    server_closed: bool,
    listener_fd: i64,
    server_fd: i64,
    client_fd: i64,
    s2c_buf: VecDeque<u8>,
    c2s_buf: VecDeque<u8>,
}

impl LoopbackPair {
    const fn empty() -> Self {
        Self {
            active: false,
            accepted: false,
            client_closed: false,
            server_closed: false,
            listener_fd: -1,
            server_fd: -1,
            client_fd: -1,
            s2c_buf: VecDeque::new(),
            c2s_buf: VecDeque::new(),
        }
    }
}

static LOOPBACK_LOCK: AtomicBool = AtomicBool::new(false);
static mut LOOPBACK_PAIRS: Vec<LoopbackPair> = Vec::new();

fn matches_client_side(pair: &LoopbackPair, fd: i64) -> bool {
    !pair.client_closed && fd == pair.client_fd
}

fn matches_server_side(pair: &LoopbackPair, fd: i64) -> bool {
    !pair.server_closed && (fd == pair.server_fd || (!pair.accepted && fd == pair.listener_fd))
}

unsafe fn reclaim_pair_if_closed(pair: &mut LoopbackPair) -> (VecDeque<u8>, VecDeque<u8>) {
    if pair.client_closed && pair.server_closed {
        pair.active = false;
        (
            core::mem::take(&mut pair.c2s_buf),
            core::mem::take(&mut pair.s2c_buf),
        )
    } else {
        (VecDeque::new(), VecDeque::new())
    }
}

unsafe fn reclaim_pair_if_drained(pair: &mut LoopbackPair) -> (VecDeque<u8>, VecDeque<u8>) {
    if pair.client_closed
        && pair.server_closed
        && pair.c2s_buf.is_empty()
        && pair.s2c_buf.is_empty()
    {
        reclaim_pair_if_closed(pair)
    } else {
        (VecDeque::new(), VecDeque::new())
    }
}

pub(crate) unsafe fn close_listener_loopback_pairs(listener_fd: i64) {
    let mut dropped_bufs: Vec<VecDeque<u8>> = Vec::new();
    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pairs = &mut *(&raw mut LOOPBACK_PAIRS);
    for pair in pairs.iter_mut() {
        if !pair.active || pair.listener_fd != listener_fd {
            continue;
        }
        pair.listener_fd = -1;
        if !pair.accepted && !pair.server_closed {
            pair.server_closed = true;
            if let Some(s_idx) = socket_slot_from_fd(pair.server_fd) {
                write_u32(
                    MEM_SOCKET_TABLE + s_idx * SOCKET_ENTRY_SIZE,
                    SOCK_STATE_CLOSED,
                );
            }
            pair.server_fd = -1;
            let (c2s, s2c) = reclaim_pair_if_closed(pair);
            for buf in [c2s, s2c] {
                if buf.capacity() > 0 {
                    match dropped_bufs.try_reserve(1) {
                        Ok(()) => dropped_bufs.push(buf),
                        Err(_oom) => drop(buf),
                    }
                }
            }
        }
    }
    irq_spin_unlock(&LOOPBACK_LOCK, flags);
    drop(dropped_bufs);
}

unsafe fn alloc_loopback_pair_slot_locked() -> Result<usize, i64> {
    let pairs = &mut *(&raw mut LOOPBACK_PAIRS);
    for (idx, pair) in pairs.iter().enumerate() {
        if !pair.active {
            return Ok(idx);
        }
    }
    if let Err(_oom) = pairs.try_reserve(1) {
        return Err(ERRNO_ENFILE);
    }
    let idx = pairs.len();
    pairs.push(LoopbackPair::empty());
    Ok(idx)
}

pub(crate) unsafe fn try_accept_loopback(listener_fd: i64) -> Option<i64> {
    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pairs = &mut *(&raw mut LOOPBACK_PAIRS);
    let mut out = None;
    for pair in pairs.iter_mut() {
        if pair.active && !pair.accepted && pair.listener_fd == listener_fd {
            pair.accepted = true;
            out = Some(pair.server_fd);
            break;
        }
    }
    irq_spin_unlock(&LOOPBACK_LOCK, flags);
    out
}

fn queue_write(buf: &mut VecDeque<u8>, data: &[u8]) -> Result<usize, i64> {
    if data.is_empty() {
        return Ok(0);
    }
    if let Err(_oom) = buf.try_reserve(data.len()) {
        return Err(ERRNO_ENOMEM);
    }
    buf.extend(data.iter().copied());
    Ok(data.len())
}

fn queue_read(buf: &mut VecDeque<u8>, out: &mut [u8]) -> usize {
    let to_read = out.len().min(buf.len());
    if to_read == 0 {
        return 0;
    }
    let (head, tail) = buf.as_slices();
    let head_copy = to_read.min(head.len());
    out[..head_copy].copy_from_slice(&head[..head_copy]);
    let rem = to_read - head_copy;
    if rem > 0 {
        out[head_copy..to_read].copy_from_slice(&tail[..rem]);
    }
    drop(buf.drain(..to_read));
    to_read
}

/// Connects an existing created TCP socket `client_fd` to a locally listening `port`.
///
/// # Safety
/// Caller must invoke in kernel context with mapped `MEM_SOCKET_TABLE`.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_connect_fd(client_fd: i64, port: i64) -> i64 {
    let Some(client_idx) = socket_slot_from_fd(client_fd) else {
        return ERRNO_EBADF;
    };
    if !(1..=65_535).contains(&port) {
        return ERRNO_EINVAL;
    }

    let sk_count = read_u32(MEM_SOCKET_COUNT).min(MAX_SOCKETS as u32) as usize;
    let mut listener_idx: i64 = -1;
    for i in 0..sk_count {
        let base = MEM_SOCKET_TABLE + i * SOCKET_ENTRY_SIZE;
        if read_u32(base) == SOCK_STATE_LISTEN && read_u32(base + 8) as i64 == port {
            listener_idx = i as i64;
            break;
        }
    }
    if listener_idx < 0 {
        for &b in b"\r\n[TCP-LO] No listener on port " {
            serial_putchar(b);
        }
        print_num_serial(port);
        serial_putchar(b'\r');
        serial_putchar(b'\n');
        return ERRNO_ECONNREFUSED;
    }

    let server_idx = match alloc_socket_slot() {
        Ok(idx) => idx,
        Err(err) => return err,
    };

    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pair_idx = match alloc_loopback_pair_slot_locked() {
        Ok(idx) => idx,
        Err(err) => {
            irq_spin_unlock(&LOOPBACK_LOCK, flags);
            write_u32(
                MEM_SOCKET_TABLE + server_idx * SOCKET_ENTRY_SIZE,
                SOCK_STATE_CLOSED,
            );
            return err;
        }
    };

    let client_base = MEM_SOCKET_TABLE + client_idx * SOCKET_ENTRY_SIZE;
    write_u32(client_base, SOCK_STATE_ESTABLISHED);
    write_u32(client_base + 4, 0);
    write_u32(client_base + 8, port as u32);

    let server_base = MEM_SOCKET_TABLE + server_idx * SOCKET_ENTRY_SIZE;
    write_u32(server_base, SOCK_STATE_ESTABLISHED);
    write_u32(server_base + 4, 0);
    write_u32(server_base + 8, port as u32);

    let listener_fd = SOCKET_FD_BASE + listener_idx;
    let server_fd = SOCKET_FD_BASE + server_idx as i64;

    let pairs = &mut *(&raw mut LOOPBACK_PAIRS);
    let pair = &mut pairs[pair_idx];
    pair.accepted = false;
    pair.client_closed = false;
    pair.server_closed = false;
    pair.listener_fd = listener_fd;
    pair.server_fd = server_fd;
    pair.client_fd = client_fd;
    pair.s2c_buf.clear();
    pair.c2s_buf.clear();
    pair.active = true;
    irq_spin_unlock(&LOOPBACK_LOCK, flags);

    for &b in b"\r\n[TCP-LO] Connected: client_fd=" {
        serial_putchar(b);
    }
    print_num_serial(client_fd);
    for &b in b" -> server_fd=" {
        serial_putchar(b);
    }
    print_num_serial(server_fd);
    for &b in b" port=" {
        serial_putchar(b);
    }
    print_num_serial(port);
    serial_putchar(b'\r');
    serial_putchar(b'\n');

    0
}

/// Allocates a client socket FD and connects it via loopback to locally listening `port`.
///
/// # Safety
/// Caller must invoke in kernel context with mapped `MEM_SOCKET_TABLE`.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_connect(port: i64) -> i64 {
    if !(1..=65_535).contains(&port) {
        return ERRNO_EINVAL;
    }
    let client_idx = match alloc_socket_slot() {
        Ok(idx) => idx,
        Err(err) => return err,
    };
    let client_base = MEM_SOCKET_TABLE + client_idx * SOCKET_ENTRY_SIZE;
    write_u32(client_base, SOCK_STATE_CREATED);
    let client_fd = SOCKET_FD_BASE + client_idx as i64;

    let rc = hr_tcp_connect_fd(client_fd, port);
    if rc < 0 {
        write_u32(client_base, SOCK_STATE_CLOSED);
        return rc;
    }
    client_fd
}

/// Writes `len` bytes from `buf` into loopback socket `fd`'s dynamic transmit queue under `LOOPBACK_LOCK`.
///
/// # Safety
/// When `len > 0` and `buf != 0`, `buf` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_loopback_send(fd: i64, buf: i64, len: i64) -> i64 {
    if len < 0 {
        return ERRNO_EINVAL;
    }
    if len == 0 {
        return 0;
    }
    if buf == 0 {
        return ERRNO_EFAULT;
    }
    let send_len = len as usize;
    let src_ptr = crate::hw_io::translate_addr(buf) as *const u8;
    if src_ptr.is_null() {
        return ERRNO_EFAULT;
    }

    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pairs = &mut *(&raw mut LOOPBACK_PAIRS);
    let mut res = -1i64;
    for pair in pairs.iter_mut() {
        if !pair.active {
            continue;
        }
        if matches_client_side(pair, fd) {
            if pair.server_closed {
                res = ERRNO_ENOTCONN;
            } else {
                let data = core::slice::from_raw_parts(src_ptr, send_len);
                res = match queue_write(&mut pair.c2s_buf, data) {
                    Ok(n) => n as i64,
                    Err(e) => e,
                };
            }
            break;
        }
        if matches_server_side(pair, fd) {
            if pair.client_closed {
                res = ERRNO_ENOTCONN;
            } else {
                let data = core::slice::from_raw_parts(src_ptr, send_len);
                res = match queue_write(&mut pair.s2c_buf, data) {
                    Ok(n) => n as i64,
                    Err(e) => e,
                };
            }
            break;
        }
    }
    irq_spin_unlock(&LOOPBACK_LOCK, flags);
    res
}

/// Reads up to `max_len` bytes from loopback socket `fd`'s receive queue into `buf`.
///
/// # Safety
/// When `max_len > 0` and `buf != 0`, `buf` must point to `max_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_loopback_recv(fd: i64, buf: i64, max_len: i64) -> i64 {
    if max_len < 0 {
        return ERRNO_EINVAL;
    }
    if max_len == 0 {
        return 0;
    }
    if buf == 0 {
        return ERRNO_EFAULT;
    }
    let recv_len = max_len as usize;
    let dst_ptr = crate::hw_io::translate_addr(buf) as *mut u8;
    if dst_ptr.is_null() {
        return ERRNO_EFAULT;
    }

    let mut drained_c2s = VecDeque::new();
    let mut drained_s2c = VecDeque::new();
    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pairs = &mut *(&raw mut LOOPBACK_PAIRS);
    let mut res = -1i64;
    for pair in pairs.iter_mut() {
        if !pair.active {
            continue;
        }
        if matches_client_side(pair, fd) {
            let out = core::slice::from_raw_parts_mut(dst_ptr, recv_len);
            let read_count = queue_read(&mut pair.s2c_buf, out);
            (drained_c2s, drained_s2c) = reclaim_pair_if_drained(pair);
            res = read_count as i64;
            break;
        }
        if matches_server_side(pair, fd) {
            let out = core::slice::from_raw_parts_mut(dst_ptr, recv_len);
            let read_count = queue_read(&mut pair.c2s_buf, out);
            (drained_c2s, drained_s2c) = reclaim_pair_if_drained(pair);
            res = read_count as i64;
            break;
        }
    }
    irq_spin_unlock(&LOOPBACK_LOCK, flags);
    drop(drained_c2s);
    drop(drained_s2c);
    res
}

/// Returns unread byte count queued for loopback socket `fd` (or `-1` if not found).
///
/// # Safety
/// Safe to invoke from kernel context.
#[no_mangle]
pub unsafe extern "C" fn hr_loopback_available(fd: i64) -> i64 {
    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pairs = &*(&raw const LOOPBACK_PAIRS);
    let mut res = -1i64;
    for pair in pairs.iter() {
        if !pair.active {
            continue;
        }
        if matches_client_side(pair, fd) {
            res = pair.s2c_buf.len() as i64;
            break;
        }
        if matches_server_side(pair, fd) {
            res = pair.c2s_buf.len() as i64;
            break;
        }
    }
    irq_spin_unlock(&LOOPBACK_LOCK, flags);
    res
}

/// Returns `1` iff `fd` is an active loopback endpoint.
///
/// # Safety
/// Safe to invoke from kernel context.
#[no_mangle]
pub unsafe extern "C" fn hr_loopback_is_loopback(fd: i64) -> i64 {
    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pairs = &*(&raw const LOOPBACK_PAIRS);
    let mut found = 0i64;
    for pair in pairs.iter() {
        if pair.active && (matches_client_side(pair, fd) || matches_server_side(pair, fd)) {
            found = 1;
            break;
        }
    }
    irq_spin_unlock(&LOOPBACK_LOCK, flags);
    found
}

/// Returns `1` iff the remote peer of loopback socket `fd` has closed its endpoint.
///
/// # Safety
/// Safe to invoke from kernel context.
#[no_mangle]
pub unsafe extern "C" fn hr_loopback_peer_closed(fd: i64) -> i64 {
    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pairs = &*(&raw const LOOPBACK_PAIRS);
    let mut closed = 1i64;
    for pair in pairs.iter() {
        if !pair.active {
            continue;
        }
        if matches_client_side(pair, fd) {
            closed = i64::from(pair.server_closed);
            break;
        }
        if matches_server_side(pair, fd) {
            closed = i64::from(pair.client_closed);
            break;
        }
    }
    irq_spin_unlock(&LOOPBACK_LOCK, flags);
    closed
}

/// Closes loopback endpoint `fd` and releases its socket slot.
///
/// # Safety
/// Caller must invoke in kernel context with mapped `MEM_SOCKET_TABLE`.
#[no_mangle]
pub unsafe extern "C" fn hr_loopback_close(fd: i64) -> i64 {
    let mut drained_c2s = VecDeque::new();
    let mut drained_s2c = VecDeque::new();
    let flags = irq_spin_lock(&LOOPBACK_LOCK);
    let pairs = &mut *(&raw mut LOOPBACK_PAIRS);
    let mut res = ERRNO_EBADF;
    for pair in pairs.iter_mut() {
        if !pair.active {
            continue;
        }
        if matches_client_side(pair, fd) {
            pair.client_closed = true;
            if let Some(idx) = socket_slot_from_fd(fd) {
                write_u32(
                    MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE,
                    SOCK_STATE_CLOSED,
                );
            }
            (drained_c2s, drained_s2c) = reclaim_pair_if_closed(pair);
            res = 0;
            break;
        }
        if matches_server_side(pair, fd) {
            pair.server_closed = true;
            if fd == pair.server_fd {
                if let Some(idx) = socket_slot_from_fd(fd) {
                    write_u32(
                        MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE,
                        SOCK_STATE_CLOSED,
                    );
                }
            }
            (drained_c2s, drained_s2c) = reclaim_pair_if_closed(pair);
            res = 0;
            break;
        }
    }
    irq_spin_unlock(&LOOPBACK_LOCK, flags);
    drop(drained_c2s);
    drop(drained_s2c);
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loopback_null_negative_bounds_dynamic_queue_and_close() {
        let mut q = VecDeque::new();
        let payload: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(3).wrapping_add(1));
        assert_eq!(queue_write(&mut q, &payload), Ok(64));
        let mut out = [0u8; 64];
        assert_eq!(queue_read(&mut q, &mut out), 64);
        assert_eq!(out, payload);

        // Verify dynamic loopback queue handles > 4096-byte bursts without truncation.
        let big = alloc::vec![0xABu8; 12_288];
        assert_eq!(queue_write(&mut q, &big), Ok(big.len()));
        let mut big_out = alloc::vec![0u8; big.len()];
        assert_eq!(queue_read(&mut q, &mut big_out), big.len());
        assert_eq!(big_out, big);

        // Force ring-buffer wrap-around (non-empty head AND tail slices) and verify bulk reads.
        let mut ring = VecDeque::with_capacity(32);
        let first: [u8; 24] = core::array::from_fn(|i| i as u8);
        assert_eq!(queue_write(&mut ring, &first), Ok(24));
        let mut head_part = [0u8; 16];
        assert_eq!(queue_read(&mut ring, &mut head_part), 16);
        assert_eq!(head_part, first[..16]);
        let second: [u8; 20] = core::array::from_fn(|i| 100u8.wrapping_add(i as u8));
        assert_eq!(queue_write(&mut ring, &second), Ok(20));
        let (h, t) = ring.as_slices();
        assert!(
            !h.is_empty() && !t.is_empty(),
            "test setup must split ring buffer across head and tail slices"
        );
        let mut cross = [0u8; 18];
        assert_eq!(queue_read(&mut ring, &mut cross), 18);
        assert_eq!(&cross[..8], &first[16..24]);
        assert_eq!(&cross[8..18], &second[..10]);
        let mut rest = [0u8; 16];
        assert_eq!(queue_read(&mut ring, &mut rest), 10);
        assert_eq!(&rest[..10], &second[10..20]);
        assert!(ring.is_empty());
        assert_eq!(queue_read(&mut ring, &mut rest), 0);

        unsafe {
            let _net_guard = super::super::tests::NetTestGuard::acquire();
            assert_eq!(hr_loopback_send(100, 0, 16), ERRNO_EFAULT);
            assert_eq!(hr_loopback_send(100, out.as_ptr() as i64, -5), ERRNO_EINVAL);
            assert_eq!(hr_loopback_recv(100, 0, 16), ERRNO_EFAULT);
            assert_eq!(
                hr_loopback_recv(100, out.as_mut_ptr() as i64, -1),
                ERRNO_EINVAL
            );
            assert_eq!(hr_tcp_connect_fd(-1, 80), ERRNO_EBADF);
            assert_eq!(hr_tcp_connect(0), ERRNO_EINVAL);
            assert_eq!(hr_tcp_connect(70_000), ERRNO_EINVAL);

            write_u32(MEM_SOCKET_COUNT, 0);
            (&mut *(&raw mut LOOPBACK_PAIRS)).clear();
            let listen_fd = super::super::hr_tcp_listen(18_080);
            assert!(listen_fd >= SOCKET_FD_BASE);
            let client_fd = hr_tcp_connect(18_080);
            assert!(client_fd >= SOCKET_FD_BASE);
            let server_fd = super::super::hr_tcp_accept(listen_fd);
            assert!(server_fd >= SOCKET_FD_BASE && server_fd != listen_fd);

            assert_eq!(hr_loopback_send(client_fd, b"ping".as_ptr() as i64, 4), 4);
            let mut rx = [0u8; 8];
            assert_eq!(hr_loopback_recv(server_fd, rx.as_mut_ptr() as i64, 8), 4);
            assert_eq!(&rx[..4], b"ping");
            // Leave unread bytes in queue when closing both sides: slot MUST still reclaim.
            assert_eq!(hr_loopback_send(client_fd, b"unread".as_ptr() as i64, 6), 6);
            assert_eq!(super::super::hr_tcp_close(client_fd), 0);
            assert_eq!(super::super::hr_tcp_close(server_fd), 0);
            {
                let pairs = &*(&raw const LOOPBACK_PAIRS);
                assert!(
                    pairs.iter().all(|p| !p.active),
                    "closing both endpoints with unread data must reclaim loopback pair slot"
                );
            }
            assert_eq!(super::super::hr_tcp_close(listen_fd), 0);
        }
    }
}
