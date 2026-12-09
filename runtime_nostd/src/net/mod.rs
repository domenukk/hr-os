//! Validated kernel TCP socket stack (EtherType, IPv4 version/IHL/fragment/proto/checksum,
//! TCP data-offset/pseudo-header-checksum, 4-tuple, sequence number, RFC 5961 RST, FIN EOF,
//! unread payload buffering, child accept slot allocation, and struct-handle cleanup).

use core::sync::atomic::AtomicBool;
#[cfg(test)]
use core::sync::atomic::Ordering;

pub(crate) use libhr_common::kernel_layout::{
    MAX_SOCKETS, MEM_SOCKET_CONN_STATE, MEM_SOCKET_COUNT, MEM_SOCKET_PKT_HDR, MEM_SOCKET_RX_BUF,
    MEM_SOCKET_RX_LEN, MEM_SOCKET_TABLE, SOCKET_CONN_SIZE, SOCKET_ENTRY_SIZE, SOCKET_FD_BASE,
    SOCKET_PKT_HDR_SIZE, SOCKET_RX_BUF_SIZE, SOCK_STATE_BOUND, SOCK_STATE_CLOSED,
    SOCK_STATE_CREATED, SOCK_STATE_ESTABLISHED, SOCK_STATE_LISTEN,
};

use crate::{
    hw_io::{print_num_serial, serial_putchar},
    paging::{irq_spin_lock, irq_spin_unlock},
    runtime_types::{hr_struct_free, hr_struct_get_field, hr_struct_new, hr_struct_set_field},
};

pub(crate) const ERRNO_EBADF: i64 = -9;
pub(crate) const ERRNO_EFAULT: i64 = -14;
pub(crate) const ERRNO_EINVAL: i64 = -22;
pub(crate) const ERRNO_ENFILE: i64 = -23;
const ERRNO_ECONNRESET: i64 = -104;
const ERRNO_ENOTCONN: i64 = -107;
const ERRNO_ETIMEDOUT: i64 = -110;
const ERRNO_ECONNREFUSED: i64 = -111;
const LOOPBACK_POLL_LIMIT: u64 = 500_000_000;

const ETH_HDR_LEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const IPV4_VERSION: u8 = 4;
const IPPROTO_TCP: u8 = 6;
const IPV4_FRAG_MASK: u16 = 0x3FFF; // MF (0x2000) | Fragment Offset (0x1FFF)
const MIN_IPV4_HDR_LEN: usize = 20;
const MIN_TCP_HDR_LEN: usize = 20;
const MAX_ETH_FRAME_LEN: usize = 2048;

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_ACK: u8 = 0x10;

static SOCKET_LOCK: AtomicBool = AtomicBool::new(false);
static mut SOCKET_RX_READ_OFF: [u16; MAX_SOCKETS] = [0; MAX_SOCKETS];
static mut SOCKET_PEER_EOF: [bool; MAX_SOCKETS] = [false; MAX_SOCKETS];

struct StructHandleGuard(i64);

impl Drop for StructHandleGuard {
    #[inline]
    fn drop(&mut self) {
        if self.0 > 0 {
            unsafe {
                hr_struct_free(self.0);
            }
        }
    }
}

#[no_mangle]
#[cfg_attr(target_os = "none", linkage = "weak")]
pub extern "C" fn tcp_conn_new() -> i64 {
    0
}

#[cfg(not(test))]
#[no_mangle]
#[cfg_attr(target_os = "none", linkage = "weak")]
pub extern "C" fn e1000_recv(_buf: i64) -> i64 {
    0
}

#[cfg(test)]
#[no_mangle]
#[cfg_attr(target_os = "none", linkage = "weak")]
pub extern "C" fn e1000_recv(buf: i64) -> i64 {
    unsafe { tests::pop_mock_e1000_rx_frame(buf as usize) }
}

#[no_mangle]
#[cfg_attr(target_os = "none", linkage = "weak")]
pub extern "C" fn net_dispatch(_pkt: i64, _len: i64, _conn: i64, _serial: i64) -> i64 {
    0
}

#[no_mangle]
#[cfg_attr(target_os = "none", linkage = "weak")]
pub extern "C" fn tcp_send_response(
    _pkt: i64,
    _src: i64,
    _dst: i64,
    _seq: i64,
    _ack: i64,
    _flags: i64,
    _payload: i64,
    _payload_len: i64,
) {
}

#[cfg(test)]
const HOST_SOCKET_MEM_BYTES: usize =
    (MEM_SOCKET_PKT_HDR + MAX_SOCKETS * SOCKET_PKT_HDR_SIZE) - MEM_SOCKET_TABLE;
#[cfg(test)]
static mut HOST_SOCKET_MEM: [u8; HOST_SOCKET_MEM_BYTES] = [0u8; HOST_SOCKET_MEM_BYTES];
#[cfg(test)]
static mut HOST_RX_PKT_BUF: [u8; MAX_ETH_FRAME_LEN] = [0u8; MAX_ETH_FRAME_LEN];

#[cfg(not(test))]
const TCP_CLOSE_DRAIN_POLL_LIMIT: u64 = 50_000_000;
#[cfg(test)]
const TCP_CLOSE_DRAIN_POLL_LIMIT: u64 = 64;

#[cfg(not(test))]
const TCP_RECV_POLL_LIMIT: u64 = 500_000_000;
#[cfg(test)]
const TCP_RECV_POLL_LIMIT: u64 = 64;

#[cfg(not(test))]
const TCP_ACCEPT_POLL_LIMIT: u64 = 500_000_000;
#[cfg(test)]
const TCP_ACCEPT_POLL_LIMIT: u64 = 64;

#[inline]
fn rx_pkt_scratch_addr() -> i64 {
    #[cfg(test)]
    {
        (&raw mut HOST_RX_PKT_BUF) as *mut u8 as usize as i64
    }
    #[cfg(not(test))]
    {
        0x00e0_0000
    }
}

#[inline]
pub(crate) fn socket_slot_from_fd(fd: i64) -> Option<usize> {
    if fd < SOCKET_FD_BASE {
        return None;
    }
    let delta = fd - SOCKET_FD_BASE;
    if delta >= MAX_SOCKETS as i64 {
        return None;
    }
    Some(delta as usize)
}

pub(crate) unsafe fn read_u32(addr: usize) -> u32 {
    #[cfg(test)]
    if addr >= MEM_SOCKET_TABLE && addr + 4 <= MEM_SOCKET_TABLE + HOST_SOCKET_MEM_BYTES {
        let ptr = (&raw const HOST_SOCKET_MEM as *const u8).add(addr - MEM_SOCKET_TABLE);
        return core::ptr::read_unaligned(ptr as *const u32);
    }
    core::ptr::read_volatile(crate::hw_io::translate_addr(addr as i64) as *const u32)
}

pub(crate) unsafe fn write_u32(addr: usize, val: u32) {
    #[cfg(test)]
    if addr >= MEM_SOCKET_TABLE && addr + 4 <= MEM_SOCKET_TABLE + HOST_SOCKET_MEM_BYTES {
        let ptr = (&raw mut HOST_SOCKET_MEM as *mut u8).add(addr - MEM_SOCKET_TABLE);
        core::ptr::write_unaligned(ptr as *mut u32, val);
        return;
    }
    core::ptr::write_volatile(crate::hw_io::translate_addr(addr as i64) as *mut u32, val);
}

unsafe fn read_u8_vol(addr: usize) -> u8 {
    #[cfg(test)]
    if (MEM_SOCKET_TABLE..MEM_SOCKET_TABLE + HOST_SOCKET_MEM_BYTES).contains(&addr) {
        let ptr = (&raw const HOST_SOCKET_MEM as *const u8).add(addr - MEM_SOCKET_TABLE);
        return core::ptr::read_volatile(ptr);
    }
    core::ptr::read_volatile(crate::hw_io::translate_addr(addr as i64) as *const u8)
}

unsafe fn write_u8_vol(addr: usize, val: u8) {
    #[cfg(test)]
    if (MEM_SOCKET_TABLE..MEM_SOCKET_TABLE + HOST_SOCKET_MEM_BYTES).contains(&addr) {
        let ptr = (&raw mut HOST_SOCKET_MEM as *mut u8).add(addr - MEM_SOCKET_TABLE);
        core::ptr::write_volatile(ptr, val);
        return;
    }
    core::ptr::write_volatile(crate::hw_io::translate_addr(addr as i64) as *mut u8, val);
}

#[inline]
unsafe fn read_be16_vol(addr: usize) -> u16 {
    ((read_u8_vol(addr) as u16) << 8) | (read_u8_vol(addr + 1) as u16)
}

#[inline]
unsafe fn read_be32_vol(addr: usize) -> u32 {
    ((read_u8_vol(addr) as u32) << 24)
        | ((read_u8_vol(addr + 1) as u32) << 16)
        | ((read_u8_vol(addr + 2) as u32) << 8)
        | (read_u8_vol(addr + 3) as u32)
}

#[inline]
fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

unsafe fn sum_be16_bytes_vol(base: usize, len: usize) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < len {
        sum = sum.wrapping_add(u32::from(read_be16_vol(base + i)));
        i += 2;
    }
    if i < len {
        sum = sum.wrapping_add((read_u8_vol(base + i) as u32) << 8);
    }
    sum
}

unsafe fn verify_ipv4_checksum(ip_base: usize, ip_hdr_len: usize) -> bool {
    fold_ones_complement(sum_be16_bytes_vol(ip_base, ip_hdr_len)) == 0xFFFF
}

unsafe fn verify_tcp_ipv4_checksum(
    src_ip: u32,
    dst_ip: u32,
    tcp_base: usize,
    tcp_len: usize,
) -> bool {
    let mut sum = 0u32;
    sum = sum.wrapping_add((src_ip >> 16) & 0xFFFF);
    sum = sum.wrapping_add(src_ip & 0xFFFF);
    sum = sum.wrapping_add((dst_ip >> 16) & 0xFFFF);
    sum = sum.wrapping_add(dst_ip & 0xFFFF);
    sum = sum.wrapping_add(u32::from(IPPROTO_TCP));
    sum = sum.wrapping_add(tcp_len as u32);
    sum = sum.wrapping_add(sum_be16_bytes_vol(tcp_base, tcp_len));
    fold_ones_complement(sum) == 0xFFFF
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InboundTcpSegment {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub payload_addr: usize,
    pub payload_len: usize,
    pub tcp_flags: u8,
}

/// Validates an inbound Ethernet + IPv4 + TCP frame at `[pkt_base, pkt_base + recv_len)`
/// covering EtherType `0x0800`, IPv4 version `4`, `IHL >= 5`, zero fragmentation, protocol `6`,
/// `ip_total` bounds, RFC 791 IPv4 checksum, TCP `doff >= 5`, and RFC 793 TCP pseudo-header checksum.
pub(crate) unsafe fn parse_inbound_ipv4_tcp(
    pkt_base: usize,
    recv_len: i64,
) -> Option<InboundTcpSegment> {
    const MIN_FRAME: i64 = (ETH_HDR_LEN + MIN_IPV4_HDR_LEN + MIN_TCP_HDR_LEN) as i64;
    if pkt_base == 0 || !(MIN_FRAME..=MAX_ETH_FRAME_LEN as i64).contains(&recv_len) {
        return None;
    }
    let frame_len = recv_len as usize;
    if read_be16_vol(pkt_base + 12) != ETHERTYPE_IPV4 {
        return None;
    }
    let ip_base = pkt_base + ETH_HDR_LEN;
    let ver_ihl = read_u8_vol(ip_base);
    if (ver_ihl >> 4) != IPV4_VERSION {
        return None;
    }
    let ip_hdr_len = ((ver_ihl & 0x0F) as usize) * 4;
    if ip_hdr_len < MIN_IPV4_HDR_LEN {
        return None;
    }
    let min_tcp_end = ETH_HDR_LEN
        .checked_add(ip_hdr_len)?
        .checked_add(MIN_TCP_HDR_LEN)?;
    if min_tcp_end > frame_len {
        return None;
    }
    if (read_be16_vol(ip_base + 6) & IPV4_FRAG_MASK) != 0 {
        return None;
    }
    if read_u8_vol(ip_base + 9) != IPPROTO_TCP {
        return None;
    }
    let ip_total = read_be16_vol(ip_base + 2) as usize;
    if ETH_HDR_LEN.checked_add(ip_total)? > frame_len || ip_total < ip_hdr_len + MIN_TCP_HDR_LEN {
        return None;
    }
    if !verify_ipv4_checksum(ip_base, ip_hdr_len) {
        return None;
    }

    let src_ip = read_be32_vol(ip_base + 12);
    let dst_ip = read_be32_vol(ip_base + 16);
    let tcp_base = ip_base + ip_hdr_len;
    let tcp_len = ip_total - ip_hdr_len;
    let tcp_hdr_len = ((read_u8_vol(tcp_base + 12) >> 4) as usize) * 4;
    if tcp_hdr_len < MIN_TCP_HDR_LEN || tcp_len < tcp_hdr_len {
        return None;
    }
    if !verify_tcp_ipv4_checksum(src_ip, dst_ip, tcp_base, tcp_len) {
        return None;
    }

    Some(InboundTcpSegment {
        src_ip,
        dst_ip,
        src_port: read_be16_vol(tcp_base),
        dst_port: read_be16_vol(tcp_base + 2),
        seq: read_be32_vol(tcp_base + 4),
        ack: read_be32_vol(tcp_base + 8),
        payload_addr: tcp_base + tcp_hdr_len,
        payload_len: tcp_len - tcp_hdr_len,
        tcp_flags: read_u8_vol(tcp_base + 13),
    })
}

/// Validates that `seg` belongs to established socket `idx`'s exact 4-tuple
/// `(peer_ip, local_ip, peer_port, local_port)`.
unsafe fn segment_matches_socket_4tuple(idx: usize, seg: &InboundTcpSegment) -> bool {
    let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
    let conn_base = MEM_SOCKET_CONN_STATE + idx * SOCKET_CONN_SIZE;
    let hdr_base = MEM_SOCKET_PKT_HDR + idx * SOCKET_PKT_HDR_SIZE;

    let local_port = (read_u32(base + 8) & 0xFFFF) as u16;
    let peer_port = (read_u32(conn_base + 12) & 0xFFFF) as u16;
    if local_port == 0 || peer_port == 0 {
        return false;
    }
    if seg.dst_port != local_port || seg.src_port != peer_port {
        return false;
    }
    let expected_peer_ip = read_be32_vol(hdr_base + ETH_HDR_LEN + 12);
    let expected_local_ip = read_be32_vol(hdr_base + ETH_HDR_LEN + 16);
    if expected_peer_ip != 0 && seg.src_ip != expected_peer_ip {
        return false;
    }
    if expected_local_ip != 0 && seg.dst_ip != expected_local_ip {
        return false;
    }
    true
}

unsafe fn reset_socket_rx_state_locked(idx: usize) {
    SOCKET_RX_READ_OFF[idx] = 0;
    SOCKET_PEER_EOF[idx] = false;
    write_u32(MEM_SOCKET_RX_LEN + idx * 4, 0);
}

unsafe fn drain_buffered_rx_locked(idx: usize, dst_buf: usize, max_len: usize) -> usize {
    let total_buffered = (read_u32(MEM_SOCKET_RX_LEN + idx * 4) as usize).min(SOCKET_RX_BUF_SIZE);
    let off = SOCKET_RX_READ_OFF[idx] as usize;
    if off >= total_buffered {
        SOCKET_RX_READ_OFF[idx] = 0;
        write_u32(MEM_SOCKET_RX_LEN + idx * 4, 0);
        return 0;
    }
    let avail = total_buffered - off;
    let take = avail.min(max_len);
    let rx_base = MEM_SOCKET_RX_BUF + idx * SOCKET_RX_BUF_SIZE + off;
    for i in 0..take {
        let b = read_u8_vol(rx_base + i);
        core::ptr::write_volatile((dst_buf + i) as *mut u8, b);
    }
    let new_off = off + take;
    if new_off >= total_buffered {
        SOCKET_RX_READ_OFF[idx] = 0;
        write_u32(MEM_SOCKET_RX_LEN + idx * 4, 0);
    } else {
        SOCKET_RX_READ_OFF[idx] = new_off as u16;
    }
    take
}

unsafe fn stash_unread_rx_locked(idx: usize, payload_addr: usize, len: usize) -> usize {
    let stash_len = len.min(SOCKET_RX_BUF_SIZE);
    let rx_base = MEM_SOCKET_RX_BUF + idx * SOCKET_RX_BUF_SIZE;
    for i in 0..stash_len {
        write_u8_vol(rx_base + i, read_u8_vol(payload_addr + i));
    }
    SOCKET_RX_READ_OFF[idx] = 0;
    write_u32(MEM_SOCKET_RX_LEN + idx * 4, stash_len as u32);
    stash_len
}

unsafe fn close_socket_slot_locked(idx: usize) {
    let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
    let conn_base = MEM_SOCKET_CONN_STATE + idx * SOCKET_CONN_SIZE;
    write_u32(base, SOCK_STATE_CLOSED);
    write_u32(base + 4, 0);
    write_u32(base + 8, 0);
    write_u32(base + 12, 0);
    for off in (0..SOCKET_CONN_SIZE).step_by(4) {
        write_u32(conn_base + off, 0);
    }
    reset_socket_rx_state_locked(idx);
}

pub(crate) unsafe fn alloc_socket_slot() -> Result<usize, i64> {
    let flags = irq_spin_lock(&SOCKET_LOCK);
    let res = alloc_socket_slot_locked();
    irq_spin_unlock(&SOCKET_LOCK, flags);
    res
}

unsafe fn alloc_socket_slot_locked() -> Result<usize, i64> {
    let sk_count = read_u32(MEM_SOCKET_COUNT) as usize;
    let scan_bound = sk_count.min(MAX_SOCKETS);
    for idx in 0..scan_bound {
        let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
        if read_u32(base) == SOCK_STATE_CLOSED {
            write_u32(base, SOCK_STATE_CREATED);
            write_u32(base + 4, 0);
            write_u32(base + 8, 0);
            write_u32(base + 12, 0);
            reset_socket_rx_state_locked(idx);
            return Ok(idx);
        }
    }
    if sk_count >= MAX_SOCKETS {
        return Err(ERRNO_ENFILE);
    }
    let sk_idx = sk_count;
    let sk_base = MEM_SOCKET_TABLE + sk_idx * SOCKET_ENTRY_SIZE;
    write_u32(sk_base, SOCK_STATE_CREATED);
    write_u32(sk_base + 4, 0);
    write_u32(sk_base + 8, 0);
    write_u32(sk_base + 12, 0);
    reset_socket_rx_state_locked(sk_idx);
    write_u32(MEM_SOCKET_COUNT, (sk_count + 1) as u32);
    Ok(sk_idx)
}

/// Combined `socket` + `bind` + `listen` on TCP `port` (`1..=65535`).
///
/// # Safety
/// Caller must invoke in kernel context with mapped `MEM_SOCKET_TABLE`.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_listen(port: i64) -> i64 {
    if !(1..=65_535).contains(&port) {
        return ERRNO_EINVAL;
    }
    let sk_idx = match alloc_socket_slot() {
        Ok(idx) => idx,
        Err(err) => return err,
    };
    let sk_base = MEM_SOCKET_TABLE + sk_idx * SOCKET_ENTRY_SIZE;

    let flags = irq_spin_lock(&SOCKET_LOCK);
    write_u32(sk_base + 4, 0);
    write_u32(sk_base + 8, port as u32);
    write_u32(sk_base, SOCK_STATE_BOUND);
    write_u32(sk_base, SOCK_STATE_LISTEN);
    irq_spin_unlock(&SOCKET_LOCK, flags);

    let fd = SOCKET_FD_BASE + sk_idx as i64;
    for &b in b"\r\n[TCP] Listening on port " {
        serial_putchar(b);
    }
    print_num_serial(port);
    for &b in b", fd=" {
        serial_putchar(b);
    }
    print_num_serial(fd);
    serial_putchar(b'\r');
    serial_putchar(b'\n');
    fd
}

/// Accepts an incoming TCP connection on `fd`, allocating a dedicated child socket FD so the
/// listener remains in `SOCK_STATE_LISTEN` and freeing temporary runtime struct handles on exit.
///
/// # Safety
/// Caller must invoke in kernel context with mapped `MEM_SOCKET_TABLE`.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_accept(fd: i64) -> i64 {
    let Some(listener_idx) = socket_slot_from_fd(fd) else {
        return ERRNO_EBADF;
    };
    let listener_base = MEM_SOCKET_TABLE + listener_idx * SOCKET_ENTRY_SIZE;
    if read_u32(listener_base) != SOCK_STATE_LISTEN {
        return ERRNO_EBADF;
    }
    let local_port = read_u32(listener_base + 8);
    if let Some(accepted_fd) = try_accept_loopback(fd) {
        return accepted_fd;
    }

    for &b in b"\r\n[TCP] accept() waiting for connection...\r\n" {
        serial_putchar(b);
    }
    let pkt_buf = rx_pkt_scratch_addr();
    let serial_guard = StructHandleGuard(hr_struct_new());
    if serial_guard.0 > 0 {
        hr_struct_set_field(serial_guard.0, c"lsr_port".as_ptr().cast(), 0x3FD);
        hr_struct_set_field(serial_guard.0, c"data_port".as_ptr().cast(), 0x3F8);
    }
    let conn_guard = StructHandleGuard(tcp_conn_new());

    let mut polls: u64 = 0;
    loop {
        if let Some(accepted_fd) = try_accept_loopback(fd) {
            return accepted_fd;
        }
        let recv_len = e1000_recv(pkt_buf);
        if recv_len > 0 {
            let _result = net_dispatch(pkt_buf, recv_len, conn_guard.0, serial_guard.0);
            let conn_state = hr_struct_get_field(conn_guard.0, c"state".as_ptr().cast());
            if conn_state == 2 {
                let child_idx = match alloc_socket_slot() {
                    Ok(idx) => idx,
                    Err(err) => return err,
                };
                let flags = irq_spin_lock(&SOCKET_LOCK);
                let child_base = MEM_SOCKET_TABLE + child_idx * SOCKET_ENTRY_SIZE;
                write_u32(child_base + 4, 0);
                write_u32(child_base + 8, local_port);
                write_u32(child_base, SOCK_STATE_ESTABLISHED);

                let copy_hdr = (recv_len as usize).min(SOCKET_PKT_HDR_SIZE);
                for hi in 0..SOCKET_PKT_HDR_SIZE {
                    let hb = if hi < copy_hdr {
                        read_u8_vol(pkt_buf as usize + hi)
                    } else {
                        0
                    };
                    write_u8_vol(
                        MEM_SOCKET_PKT_HDR + child_idx * SOCKET_PKT_HDR_SIZE + hi,
                        hb,
                    );
                }

                let our_seq = hr_struct_get_field(conn_guard.0, c"our_seq".as_ptr().cast());
                let peer_seq = hr_struct_get_field(conn_guard.0, c"peer_seq".as_ptr().cast());
                let peer_port = hr_struct_get_field(conn_guard.0, c"peer_port".as_ptr().cast());
                let conn_base = MEM_SOCKET_CONN_STATE + child_idx * SOCKET_CONN_SIZE;
                write_u32(conn_base, SOCK_STATE_ESTABLISHED);
                write_u32(conn_base + 4, our_seq as u32);
                write_u32(conn_base + 8, peer_seq as u32);
                write_u32(conn_base + 12, peer_port as u32);
                reset_socket_rx_state_locked(child_idx);
                irq_spin_unlock(&SOCKET_LOCK, flags);

                for &b in b"[TCP] Connection established!\r\n" {
                    serial_putchar(b);
                }
                return SOCKET_FD_BASE + child_idx as i64;
            }
        }

        polls += 1;
        if polls > TCP_ACCEPT_POLL_LIMIT {
            for &b in b"[TCP] accept: timeout\r\n" {
                serial_putchar(b);
            }
            return ERRNO_ETIMEDOUT;
        }
    }
}

/// Sends `[buf, buf + len)` over an established TCP socket.
///
/// # Safety
/// When `len > 0`, `buf` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_send(fd: i64, buf: i64, len: i64) -> i64 {
    if len < 0 {
        return ERRNO_EINVAL;
    }
    if len == 0 {
        return 0;
    }
    if buf == 0 {
        return ERRNO_EFAULT;
    }
    if hr_loopback_is_loopback(fd) == 1 {
        return hr_loopback_send(fd, buf, len);
    }

    let Some(idx) = socket_slot_from_fd(fd) else {
        return ERRNO_EBADF;
    };
    let flags = irq_spin_lock(&SOCKET_LOCK);
    let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
    if read_u32(base) != SOCK_STATE_ESTABLISHED {
        irq_spin_unlock(&SOCKET_LOCK, flags);
        return ERRNO_ENOTCONN;
    }

    let conn_base = MEM_SOCKET_CONN_STATE + idx * SOCKET_CONN_SIZE;
    let our_seq = read_u32(conn_base + 4) as i64;
    let peer_seq = read_u32(conn_base + 8) as i64;
    let peer_port = read_u32(conn_base + 12) as i64;
    let our_port = read_u32(base + 8) as i64;
    let pkt = (MEM_SOCKET_PKT_HDR + idx * SOCKET_PKT_HDR_SIZE) as i64;
    let send_len = len.min(1460 * 64);
    write_u32(conn_base + 4, (our_seq.wrapping_add(send_len)) as u32);
    irq_spin_unlock(&SOCKET_LOCK, flags);

    tcp_send_response(
        pkt,
        our_port,
        peer_port,
        our_seq,
        peer_seq,
        i64::from(TCP_FLAG_PSH | TCP_FLAG_ACK),
        buf,
        send_len,
    );
    send_len
}

/// Closes a TCP connection, validating any inbound peer FIN against the socket's 4-tuple & seq.
///
/// # Safety
/// Caller must invoke in kernel context with mapped `MEM_SOCKET_TABLE`.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_close(fd: i64) -> i64 {
    if let Some(idx) = socket_slot_from_fd(fd) {
        let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
        let flags = irq_spin_lock(&SOCKET_LOCK);
        if read_u32(base) == SOCK_STATE_LISTEN {
            close_socket_slot_locked(idx);
            irq_spin_unlock(&SOCKET_LOCK, flags);
            close_listener_loopback_pairs(fd);
            return 0;
        }
        irq_spin_unlock(&SOCKET_LOCK, flags);
    }

    if hr_loopback_is_loopback(fd) == 1 {
        return hr_loopback_close(fd);
    }

    let Some(idx) = socket_slot_from_fd(fd) else {
        return ERRNO_EBADF;
    };
    let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
    let conn_base = MEM_SOCKET_CONN_STATE + idx * SOCKET_CONN_SIZE;

    let flags = irq_spin_lock(&SOCKET_LOCK);
    if read_u32(base) != SOCK_STATE_ESTABLISHED {
        close_socket_slot_locked(idx);
        irq_spin_unlock(&SOCKET_LOCK, flags);
        return 0;
    }
    let our_seq = read_u32(conn_base + 4);
    let peer_seq = read_u32(conn_base + 8);
    let peer_port = read_u32(conn_base + 12) as i64;
    let our_port = read_u32(base + 8) as i64;
    let already_eof = SOCKET_PEER_EOF[idx];
    let pkt = (MEM_SOCKET_PKT_HDR + idx * SOCKET_PKT_HDR_SIZE) as i64;
    irq_spin_unlock(&SOCKET_LOCK, flags);

    tcp_send_response(
        pkt,
        our_port,
        peer_port,
        i64::from(our_seq),
        i64::from(peer_seq),
        i64::from(TCP_FLAG_FIN | TCP_FLAG_ACK),
        0,
        0,
    );

    if !already_eof {
        let pkt_buf = rx_pkt_scratch_addr();
        let mut drain_polls: u64 = 0;
        loop {
            let recv_len = e1000_recv(pkt_buf);
            if recv_len > 0 {
                if let Some(seg) = parse_inbound_ipv4_tcp(pkt_buf as usize, recv_len) {
                    if segment_matches_socket_4tuple(idx, &seg) {
                        if (seg.tcp_flags & TCP_FLAG_RST) != 0 && seg.seq == peer_seq {
                            break;
                        }
                        if (seg.tcp_flags & TCP_FLAG_FIN) != 0 && seg.seq == peer_seq {
                            let ack_next = peer_seq
                                .wrapping_add(seg.payload_len as u32)
                                .wrapping_add(1);
                            tcp_send_response(
                                pkt,
                                our_port,
                                peer_port,
                                i64::from(our_seq.wrapping_add(1)),
                                i64::from(ack_next),
                                i64::from(TCP_FLAG_ACK),
                                0,
                                0,
                            );
                            break;
                        }
                    }
                }
            }
            drain_polls += 1;
            if drain_polls > TCP_CLOSE_DRAIN_POLL_LIMIT {
                break;
            }
        }
    }

    let end_flags = irq_spin_lock(&SOCKET_LOCK);
    close_socket_slot_locked(idx);
    irq_spin_unlock(&SOCKET_LOCK, end_flags);
    0
}

/// Receives up to `max_len` validated in-order TCP payload bytes into `buf`, draining buffered
/// unread bytes before polling `e1000_recv` and enforcing full 4-tuple/checksum/seq/RST/FIN rules.
///
/// # Safety
/// When `max_len > 0`, `buf` must point to `max_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn hr_tcp_recv(fd: i64, buf: i64, max_len: i64) -> i64 {
    if max_len <= 0 {
        return 0;
    }
    if buf == 0 {
        return ERRNO_EFAULT;
    }
    if hr_loopback_is_loopback(fd) == 1 {
        let mut lo_polls: u64 = 0;
        loop {
            let n = hr_loopback_recv(fd, buf, max_len);
            if n > 0 {
                return n;
            }
            if n < 0 && n != -1 {
                return n;
            }
            if hr_loopback_peer_closed(fd) == 1 {
                return 0;
            }
            core::hint::spin_loop();
            lo_polls += 1;
            if lo_polls > LOOPBACK_POLL_LIMIT {
                return ERRNO_ETIMEDOUT;
            }
        }
    }

    let Some(idx) = socket_slot_from_fd(fd) else {
        return ERRNO_EBADF;
    };
    let base = MEM_SOCKET_TABLE + idx * SOCKET_ENTRY_SIZE;
    let conn_base = MEM_SOCKET_CONN_STATE + idx * SOCKET_CONN_SIZE;
    let dst_addr = crate::hw_io::translate_addr(buf);

    // 1. Drain any buffered unread bytes from a prior larger TCP segment first.
    let init_flags = irq_spin_lock(&SOCKET_LOCK);
    let state = read_u32(base);
    let buffered = drain_buffered_rx_locked(idx, dst_addr, max_len as usize);
    if buffered > 0 {
        irq_spin_unlock(&SOCKET_LOCK, init_flags);
        return buffered as i64;
    }
    if SOCKET_PEER_EOF[idx] {
        irq_spin_unlock(&SOCKET_LOCK, init_flags);
        return 0;
    }
    if state != SOCK_STATE_ESTABLISHED {
        irq_spin_unlock(&SOCKET_LOCK, init_flags);
        return ERRNO_ENOTCONN;
    }
    irq_spin_unlock(&SOCKET_LOCK, init_flags);

    let pkt_buf = rx_pkt_scratch_addr();
    let saved_pkt = (MEM_SOCKET_PKT_HDR + idx * SOCKET_PKT_HDR_SIZE) as i64;
    let mut polls: u64 = 0;

    loop {
        let recv_len = e1000_recv(pkt_buf);
        if recv_len > 0 {
            if let Some(seg) = parse_inbound_ipv4_tcp(pkt_buf as usize, recv_len) {
                let flags = irq_spin_lock(&SOCKET_LOCK);
                if read_u32(base) != SOCK_STATE_ESTABLISHED
                    || !segment_matches_socket_4tuple(idx, &seg)
                {
                    irq_spin_unlock(&SOCKET_LOCK, flags);
                    polls += 1;
                    if polls > TCP_RECV_POLL_LIMIT {
                        return ERRNO_ETIMEDOUT;
                    }
                    continue;
                }

                let our_seq = read_u32(conn_base + 4);
                let expected_seq = read_u32(conn_base + 8);
                let our_port = read_u32(base + 8) as i64;
                let peer_port = read_u32(conn_base + 12) as i64;

                // RFC 5961 exact-sequence RST check.
                if (seg.tcp_flags & TCP_FLAG_RST) != 0 {
                    if seg.seq == expected_seq {
                        close_socket_slot_locked(idx);
                        irq_spin_unlock(&SOCKET_LOCK, flags);
                        return ERRNO_ECONNRESET;
                    }
                    irq_spin_unlock(&SOCKET_LOCK, flags);
                } else if seg.seq != expected_seq {
                    // Duplicate already-consumed segment: re-emit current ACK without advancing.
                    let retransmit = seg.payload_len > 0
                        && seg.seq.wrapping_add(seg.payload_len as u32) == expected_seq;
                    irq_spin_unlock(&SOCKET_LOCK, flags);
                    if retransmit {
                        tcp_send_response(
                            saved_pkt,
                            our_port,
                            peer_port,
                            i64::from(our_seq),
                            i64::from(expected_seq),
                            i64::from(TCP_FLAG_ACK),
                            0,
                            0,
                        );
                    }
                } else {
                    let has_fin = (seg.tcp_flags & TCP_FLAG_FIN) != 0;
                    let copy_len = seg.payload_len.min(max_len as usize);
                    for i in 0..copy_len {
                        let b = read_u8_vol(seg.payload_addr + i);
                        core::ptr::write_volatile((dst_addr + i) as *mut u8, b);
                    }
                    let rem = seg.payload_len - copy_len;
                    let stashed = if rem > 0 {
                        stash_unread_rx_locked(idx, seg.payload_addr + copy_len, rem)
                    } else {
                        0
                    };
                    let accepted_bytes = copy_len + stashed;
                    let fin_consumed = has_fin && accepted_bytes == seg.payload_len;
                    let new_peer_seq = expected_seq
                        .wrapping_add(accepted_bytes as u32)
                        .wrapping_add(u32::from(fin_consumed));
                    if accepted_bytes > 0 || fin_consumed {
                        write_u32(conn_base + 8, new_peer_seq);
                        if fin_consumed {
                            SOCKET_PEER_EOF[idx] = true;
                        }
                        irq_spin_unlock(&SOCKET_LOCK, flags);
                        tcp_send_response(
                            saved_pkt,
                            our_port,
                            peer_port,
                            i64::from(our_seq),
                            i64::from(new_peer_seq),
                            i64::from(TCP_FLAG_ACK),
                            0,
                            0,
                        );
                        return copy_len as i64;
                    }
                    irq_spin_unlock(&SOCKET_LOCK, flags);
                }
            }
        }

        polls += 1;
        if polls > TCP_RECV_POLL_LIMIT {
            return ERRNO_ETIMEDOUT;
        }
    }
}

mod loopback;
pub use loopback::*;
pub(crate) use loopback::{close_listener_loopback_pairs, try_accept_loopback};

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_MOCK_QUEUE: usize = 12;
    static NET_TEST_LOCK: AtomicBool = AtomicBool::new(false);
    static mut MOCK_RX_QUEUE: [([u8; 160], usize); MAX_MOCK_QUEUE] =
        [([0u8; 160], 0); MAX_MOCK_QUEUE];
    static mut MOCK_RX_HEAD: usize = 0;
    static mut MOCK_RX_LEN: usize = 0;

    pub(crate) struct NetTestGuard;
    impl NetTestGuard {
        pub(crate) fn acquire() -> Self {
            while NET_TEST_LOCK.load(Ordering::Relaxed)
                || NET_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            Self
        }
    }
    impl Drop for NetTestGuard {
        fn drop(&mut self) {
            unsafe {
                MOCK_RX_HEAD = 0;
                MOCK_RX_LEN = 0;
            }
            NET_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    pub(super) unsafe fn pop_mock_e1000_rx_frame(dst_addr: usize) -> i64 {
        if MOCK_RX_HEAD >= MOCK_RX_LEN || dst_addr == 0 {
            return 0;
        }
        let idx = MOCK_RX_HEAD;
        MOCK_RX_HEAD += 1;
        let q_ptr = &raw const MOCK_RX_QUEUE;
        let (ref frame, len) = (*q_ptr)[idx];
        let dst = dst_addr as *mut u8;
        core::ptr::write_bytes(dst, 0xDE, 256);
        core::ptr::copy_nonoverlapping(frame.as_ptr(), dst, len);
        len as i64
    }

    fn compute_checksum(bytes: &[u8], init: u32) -> u16 {
        let mut sum = init;
        let mut i = 0;
        while i + 1 < bytes.len() {
            sum = sum.wrapping_add(u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]])));
            i += 2;
        }
        if i < bytes.len() {
            sum = sum.wrapping_add((bytes[i] as u32) << 8);
        }
        !fold_ones_complement(sum)
    }

    #[derive(Clone, Copy)]
    struct TcpFrameSpec<'a> {
        ethertype: u16,
        version: u8,
        ihl_words: u8,
        frag_field: u16,
        proto: u8,
        src_ip: u32,
        dst_ip: u32,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        doff_words: u8,
        tcp_flags: u8,
        ip_total_override: Option<u16>,
        corrupt_ip_csum: bool,
        corrupt_tcp_csum: bool,
        payload: &'a [u8],
    }

    impl<'a> TcpFrameSpec<'a> {
        fn valid(seq: u32, tcp_flags: u8, payload: &'a [u8]) -> Self {
            Self {
                ethertype: ETHERTYPE_IPV4,
                version: 4,
                ihl_words: 5,
                frag_field: 0x4000, // DF=1, MF=0, frag_off=0
                proto: IPPROTO_TCP,
                src_ip: 0x0A00_0202,
                dst_ip: 0x0A00_020F,
                src_port: 51_234,
                dst_port: 8080,
                seq,
                doff_words: 5,
                tcp_flags,
                ip_total_override: None,
                corrupt_ip_csum: false,
                corrupt_tcp_csum: false,
                payload,
            }
        }
    }

    fn build_tcp_frame(spec: TcpFrameSpec<'_>) -> ([u8; 160], usize) {
        let mut frame = [0u8; 160];
        frame[12..14].copy_from_slice(&spec.ethertype.to_be_bytes());
        let ip_hdr_len = (spec.ihl_words as usize).max(5) * 4;
        let tcp_hdr_len = (spec.doff_words as usize).max(5) * 4;
        let real_ip_total = (ip_hdr_len + tcp_hdr_len + spec.payload.len()) as u16;
        let wire_ip_total = match spec.ip_total_override {
            Some(ov) => ov,
            None => real_ip_total,
        };

        let ip = &mut frame[14..];
        ip[0] = (spec.version << 4) | (spec.ihl_words & 0x0F);
        ip[2..4].copy_from_slice(&wire_ip_total.to_be_bytes());
        ip[6..8].copy_from_slice(&spec.frag_field.to_be_bytes());
        ip[8] = 64;
        ip[9] = spec.proto;
        ip[12..16].copy_from_slice(&spec.src_ip.to_be_bytes());
        ip[16..20].copy_from_slice(&spec.dst_ip.to_be_bytes());
        let mut ip_csum = compute_checksum(&ip[..ip_hdr_len], 0);
        if spec.corrupt_ip_csum {
            ip_csum ^= 0x00FF;
        }
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let tcp_off = 14 + ip_hdr_len;
        frame[tcp_off..tcp_off + 2].copy_from_slice(&spec.src_port.to_be_bytes());
        frame[tcp_off + 2..tcp_off + 4].copy_from_slice(&spec.dst_port.to_be_bytes());
        frame[tcp_off + 4..tcp_off + 8].copy_from_slice(&spec.seq.to_be_bytes());
        frame[tcp_off + 12] = (spec.doff_words & 0x0F) << 4;
        frame[tcp_off + 13] = spec.tcp_flags;
        frame[tcp_off + 14..tcp_off + 16].copy_from_slice(&8192u16.to_be_bytes());
        let p_off = tcp_off + tcp_hdr_len;
        frame[p_off..p_off + spec.payload.len()].copy_from_slice(spec.payload);

        let tcp_len = tcp_hdr_len + spec.payload.len();
        let pseudo = ((spec.src_ip >> 16) & 0xFFFF)
            + (spec.src_ip & 0xFFFF)
            + ((spec.dst_ip >> 16) & 0xFFFF)
            + (spec.dst_ip & 0xFFFF)
            + u32::from(spec.proto)
            + (tcp_len as u32);
        let mut tcp_csum = compute_checksum(&frame[tcp_off..tcp_off + tcp_len], pseudo);
        if spec.corrupt_tcp_csum {
            tcp_csum ^= 0xFF00;
        }
        frame[tcp_off + 16..tcp_off + 18].copy_from_slice(&tcp_csum.to_be_bytes());
        (frame, p_off + spec.payload.len())
    }

    unsafe fn setup_established_slot(slot: usize, peer_seq: u32) -> i64 {
        let base = MEM_SOCKET_TABLE + slot * SOCKET_ENTRY_SIZE;
        let conn = MEM_SOCKET_CONN_STATE + slot * SOCKET_CONN_SIZE;
        let hdr = MEM_SOCKET_PKT_HDR + slot * SOCKET_PKT_HDR_SIZE;
        write_u32(base, SOCK_STATE_ESTABLISHED);
        write_u32(base + 8, 8080);
        write_u32(conn, SOCK_STATE_ESTABLISHED);
        write_u32(conn + 4, 500);
        write_u32(conn + 8, peer_seq);
        write_u32(conn + 12, 51_234);
        reset_socket_rx_state_locked(slot);
        let (tmpl, _) = build_tcp_frame(TcpFrameSpec::valid(peer_seq, TCP_FLAG_ACK, b""));
        for (i, &b) in tmpl.iter().take(SOCKET_PKT_HDR_SIZE).enumerate() {
            write_u8_vol(hdr + i, b);
        }
        SOCKET_FD_BASE + slot as i64
    }

    #[test]
    fn test_tcp_4tuple_checksum_seq_fragment_unread_buffering_fin_and_rst() {
        let _g = NetTestGuard::acquire();
        assert_eq!(SOCKET_CONN_SIZE, 48);
        unsafe {
            let fd = setup_established_slot(2, 1000);
            let mut out = [0xAAu8; 32];
            assert_eq!(hr_tcp_recv(fd, out.as_mut_ptr() as i64, 0), 0);
            assert_eq!(hr_tcp_recv(fd, out.as_mut_ptr() as i64, -8), 0);
            assert_eq!(hr_tcp_recv(fd, 0, 8), ERRNO_EFAULT);
            assert_eq!(hr_tcp_recv(-999, out.as_mut_ptr() as i64, 16), ERRNO_EBADF);

            // Queue 9 forged/invalid packets before 1 genuine 10-byte "HELLOWORLD" segment!
            let q = &raw mut MOCK_RX_QUEUE;
            (*q)[0] = build_tcp_frame(TcpFrameSpec {
                ethertype: 0x0806, // ARP
                ..TcpFrameSpec::valid(1000, 0x18, b"BAD")
            });
            (*q)[1] = build_tcp_frame(TcpFrameSpec {
                version: 6,
                ..TcpFrameSpec::valid(1000, 0x18, b"BAD")
            });
            (*q)[2] = build_tcp_frame(TcpFrameSpec {
                frag_field: 0x2000, // MF=1 fragment
                ..TcpFrameSpec::valid(1000, 0x18, b"BAD")
            });
            (*q)[3] = build_tcp_frame(TcpFrameSpec {
                proto: 17, // UDP
                ..TcpFrameSpec::valid(1000, 0x18, b"BAD")
            });
            (*q)[4] = build_tcp_frame(TcpFrameSpec {
                ip_total_override: Some(65_535),
                ..TcpFrameSpec::valid(1000, 0x18, b"BAD")
            });
            (*q)[5] = build_tcp_frame(TcpFrameSpec {
                corrupt_ip_csum: true,
                ..TcpFrameSpec::valid(1000, 0x18, b"BAD")
            });
            (*q)[6] = build_tcp_frame(TcpFrameSpec {
                corrupt_tcp_csum: true,
                ..TcpFrameSpec::valid(1000, 0x18, b"BAD")
            });
            (*q)[7] = build_tcp_frame(TcpFrameSpec {
                src_ip: 0xC0A8_0199, // spoofed peer IP
                ..TcpFrameSpec::valid(1000, 0x18, b"SPOOF")
            });
            (*q)[8] = build_tcp_frame(TcpFrameSpec {
                src_port: 9999, // wrong peer port
                ..TcpFrameSpec::valid(1000, 0x18, b"SPOOF")
            });
            (*q)[9] = build_tcp_frame(TcpFrameSpec::valid(9999, TCP_FLAG_RST, b"")); // off-seq RST!
            (*q)[10] = build_tcp_frame(TcpFrameSpec::valid(1000, 0x18, b"HELLOWORLD"));
            (*q)[11] = build_tcp_frame(TcpFrameSpec::valid(1010, TCP_FLAG_FIN | TCP_FLAG_ACK, b""));
            MOCK_RX_HEAD = 0;
            MOCK_RX_LEN = 12;

            // Partial read of 4 bytes gets "HELL" and buffers "OWORLD" without dropping!
            assert_eq!(hr_tcp_recv(fd, out.as_mut_ptr() as i64, 4), 4);
            assert_eq!(&out[..4], b"HELL");
            assert_eq!(out[4], 0xAA);
            assert_eq!(hr_tcp_recv(fd, out.as_mut_ptr() as i64, 16), 6);
            assert_eq!(&out[..6], b"OWORLD");
            // Next recv processes valid in-sequence FIN -> returns clean EOF (0)!
            assert_eq!(hr_tcp_recv(fd, out.as_mut_ptr() as i64, 16), 0);
            assert_eq!(hr_tcp_close(fd), 0);

            // Exact-sequence RST tears down established connection with ECONNRESET (-104).
            let fd2 = setup_established_slot(3, 4200);
            (*q)[0] = build_tcp_frame(TcpFrameSpec::valid(4200, TCP_FLAG_RST, b""));
            MOCK_RX_HEAD = 0;
            MOCK_RX_LEN = 1;
            assert_eq!(
                hr_tcp_recv(fd2, out.as_mut_ptr() as i64, 8),
                ERRNO_ECONNRESET
            );
            assert_eq!(
                read_u32(MEM_SOCKET_TABLE + 3 * SOCKET_ENTRY_SIZE),
                SOCK_STATE_CLOSED
            );
        }
    }
}
