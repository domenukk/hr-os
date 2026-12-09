//! Central locked E1000 RX frame demuxer, RFC 791/793 IPv4 & TCP checksum verifiers,
//! RFC 5961 `RST` sequence/ACK validators, bounds-checked ARP handler, and CSPRNG ephemeral ports.

use core::sync::atomic::{AtomicBool, Ordering};

use super::*;

const ETH_HDR_LEN: usize = 14;
const IPV4_MIN_HDR_LEN: usize = 20;
const TCP_MIN_HDR_LEN: usize = 20;
const UDP_HDR_LEN: usize = 8;
const ETH_TYPE_IPV4: u16 = 0x0800;
const ETH_TYPE_ARP: u16 = 0x0806;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
pub(crate) const TCP_FLAG_FIN: u8 = 0x01;
pub(crate) const TCP_FLAG_SYN: u8 = 0x02;
pub(crate) const TCP_FLAG_RST: u8 = 0x04;
pub(crate) const TCP_FLAG_ACK: u8 = 0x10;
const IANA_EPHEMERAL_START: u16 = 49_152;
const IANA_EPHEMERAL_SPAN: u32 = 16_384; // 49152..=65535
const MAX_DNS_MAILBOX_FRAME: usize = 1514;

static E1000_RX_LOCK: AtomicBool = AtomicBool::new(false);

/// Per-socket latest cumulative `SEG.ACK` observed by the central demuxer.
pub(crate) static mut SOCKET_LAST_RX_ACK: [u32; KERN_MAX_SOCKETS] = [0; KERN_MAX_SOCKETS];
pub(crate) static mut SOCKET_HAS_RX_ACK: [bool; KERN_MAX_SOCKETS] = [false; KERN_MAX_SOCKETS];
/// Per-socket flag indicating an RFC 5961 exact-match `RST` tore down the connection.
pub(crate) static mut SOCKET_RST_RECEIVED: [bool; KERN_MAX_SOCKETS] = [false; KERN_MAX_SOCKETS];

#[derive(Copy, Clone)]
pub(crate) struct PendingSynControl {
    pub(crate) valid: bool,
    pub(crate) flags: u8,
    pub(crate) server_seq: u32,
    pub(crate) server_ack: u32,
    pub(crate) hdr_len: usize,
    pub(crate) hdr_bytes: [u8; KERN_SOCKET_PKT_HDR_SIZE],
}

const EMPTY_PENDING_SYN: PendingSynControl = PendingSynControl {
    valid: false,
    flags: 0,
    server_seq: 0,
    server_ack: 0,
    hdr_len: 0,
    hdr_bytes: [0; KERN_SOCKET_PKT_HDR_SIZE],
};

static mut SOCKET_SYN_EXPECTED_ISN: [u32; KERN_MAX_SOCKETS] = [0; KERN_MAX_SOCKETS];
static mut SOCKET_SYN_WAITING: [bool; KERN_MAX_SOCKETS] = [false; KERN_MAX_SOCKETS];
static mut SOCKET_PENDING_SYN: [PendingSynControl; KERN_MAX_SOCKETS] =
    [EMPTY_PENDING_SYN; KERN_MAX_SOCKETS];

struct DnsRxMailbox {
    active: bool,
    expected_dns_ip: [u8; 4],
    expected_local_ip: [u8; 4],
    client_port: u16,
    frame_len: usize,
    frame: [u8; MAX_DNS_MAILBOX_FRAME],
}

static mut DNS_MAILBOX: DnsRxMailbox = DnsRxMailbox {
    active: false,
    expected_dns_ip: [0; 4],
    expected_local_ip: [0; 4],
    client_port: 0,
    frame_len: 0,
    frame: [0; MAX_DNS_MAILBOX_FRAME],
};

static UNHANDLED_RX_FRAMES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static UNHANDLED_ARP_FRAMES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static DROPPED_INBOUND_TCP_SEGS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[inline]
pub(crate) fn record_dropped_inbound_tcp_seg() {
    DROPPED_INBOUND_TCP_SEGS.fetch_add(1, Ordering::Relaxed);
}

#[inline]
pub(crate) unsafe fn demux_or_count_non_target_frame(
    exclude_idx: Option<usize>,
    pkt_buf: usize,
    pkt_len: usize,
    arp_scratch: usize,
) {
    if !demux_non_target_frame(exclude_idx, pkt_buf, pkt_len, arp_scratch) {
        UNHANDLED_RX_FRAMES.fetch_add(1, Ordering::Relaxed);
    }
}

#[inline]
pub(crate) unsafe fn handle_arp_or_count(pkt_buf: usize, pkt_len: usize, scratch: usize) {
    if !handle_arp_frame_checked(pkt_buf, pkt_len, scratch) {
        UNHANDLED_ARP_FRAMES.fetch_add(1, Ordering::Relaxed);
    }
}

/// RAII lock serializing E1000 RX descriptor ring reads and shared socket demux state.
pub(crate) struct E1000RxLockGuard;

impl E1000RxLockGuard {
    #[inline]
    pub(crate) fn acquire() -> Self {
        while E1000_RX_LOCK.load(Ordering::Relaxed) || E1000_RX_LOCK.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for E1000RxLockGuard {
    #[inline]
    fn drop(&mut self) {
        E1000_RX_LOCK.store(false, Ordering::Release);
    }
}

pub(crate) unsafe fn reset_socket_demux_state(idx: usize) {
    if idx < KERN_MAX_SOCKETS {
        SOCKET_LAST_RX_ACK[idx] = 0;
        SOCKET_HAS_RX_ACK[idx] = false;
        SOCKET_RST_RECEIVED[idx] = false;
        SOCKET_SYN_WAITING[idx] = false;
        SOCKET_SYN_EXPECTED_ISN[idx] = 0;
        SOCKET_PENDING_SYN[idx] = EMPTY_PENDING_SYN;
    }
}

pub(crate) unsafe fn register_syn_waiter(idx: usize, dest_ip: [u8; 4], dest_port: u16, isn: u32) {
    if idx < KERN_MAX_SOCKETS {
        let _lock = E1000RxLockGuard::acquire();
        SOCKET_PEER_IPS[idx] = dest_ip;
        let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
        kern_write_u32(conn_base + 12, u32::from(dest_port));
        SOCKET_SYN_EXPECTED_ISN[idx] = isn;
        SOCKET_PENDING_SYN[idx] = EMPTY_PENDING_SYN;
        SOCKET_SYN_WAITING[idx] = true;
    }
}

pub(crate) unsafe fn unregister_syn_waiter(idx: usize) {
    if idx < KERN_MAX_SOCKETS {
        let _lock = E1000RxLockGuard::acquire();
        SOCKET_SYN_WAITING[idx] = false;
        SOCKET_PENDING_SYN[idx] = EMPTY_PENDING_SYN;
    }
}

pub(crate) unsafe fn take_pending_syn_control(idx: usize) -> Option<PendingSynControl> {
    if idx >= KERN_MAX_SOCKETS {
        return None;
    }
    let _lock = E1000RxLockGuard::acquire();
    if SOCKET_PENDING_SYN[idx].valid {
        let out = SOCKET_PENDING_SYN[idx];
        SOCKET_PENDING_SYN[idx].valid = false;
        Some(out)
    } else {
        None
    }
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
pub(crate) unsafe fn arm_dns_rx_mailbox(dns_ip: [u8; 4], local_ip: [u8; 4], client_port: u16) {
    let _lock = lock_dns_mailbox();
    DNS_MAILBOX.active = true;
    DNS_MAILBOX.expected_dns_ip = dns_ip;
    DNS_MAILBOX.expected_local_ip = local_ip;
    DNS_MAILBOX.client_port = client_port;
    DNS_MAILBOX.frame_len = 0;
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
pub(crate) unsafe fn disarm_dns_rx_mailbox() {
    let _lock = lock_dns_mailbox();
    DNS_MAILBOX.active = false;
    DNS_MAILBOX.frame_len = 0;
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
pub(crate) unsafe fn take_dns_mailbox_frame(dst: &mut [u8]) -> usize {
    let _lock = lock_dns_mailbox();
    if DNS_MAILBOX.active && DNS_MAILBOX.frame_len > 0 {
        let n = DNS_MAILBOX.frame_len.min(dst.len());
        dst[..n].copy_from_slice(&DNS_MAILBOX.frame[..n]);
        DNS_MAILBOX.frame_len = 0;
        n
    } else {
        0
    }
}

/// Result of atomically draining a kernel socket's RX ring or observing EOF/RST under `E1000_RX_LOCK`.
pub(crate) enum RxDrainOutcome {
    Bytes(usize),
    FinEof,
    RstErr,
    Empty,
}

/// Atomically drains unread bytes OR reports `RstErr`/`FinEof` under a single `E1000RxLockGuard`,
/// preventing concurrent `demux_non_target_frame` payload+FIN delivery from being truncated on EOF.
pub(crate) unsafe fn drain_socket_rx_or_status(
    idx: usize,
    buf: *mut u8,
    max_len: usize,
    fin_before_rst: bool,
) -> RxDrainOutcome {
    let _rx = E1000RxLockGuard::acquire();
    let head = SOCKET_RX_HEADS[idx];
    let tail = SOCKET_RX_LENS[idx];
    if head < tail {
        let copy_len = max_len.min(tail - head);
        if copy_len > 0 {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(SOCKET_RX_BUFS[idx].as_ptr().add(head), buf, copy_len);
        }
        let new_head = head + copy_len;
        if new_head >= tail {
            SOCKET_RX_HEADS[idx] = 0;
            SOCKET_RX_LENS[idx] = 0;
            kern_write_u32(MEM_SOCKET_RX_LEN + idx * 4, 0);
        } else {
            SOCKET_RX_HEADS[idx] = new_head;
            kern_write_u32(MEM_SOCKET_RX_LEN + idx * 4, (tail - new_head) as u32);
        }
        return RxDrainOutcome::Bytes(copy_len);
    }
    SOCKET_RX_HEADS[idx] = 0;
    SOCKET_RX_LENS[idx] = 0;
    if fin_before_rst {
        if SOCKET_FIN_RECEIVED[idx] {
            return RxDrainOutcome::FinEof;
        }
        if SOCKET_RST_RECEIVED[idx] {
            return RxDrainOutcome::RstErr;
        }
    } else {
        if SOCKET_RST_RECEIVED[idx] {
            return RxDrainOutcome::RstErr;
        }
        if SOCKET_FIN_RECEIVED[idx] {
            return RxDrainOutcome::FinEof;
        }
    }
    RxDrainOutcome::Empty
}

/// Draws a single frame from `recv_fn(pkt_buf)` under `E1000_RX_LOCK`.
#[inline]
pub(crate) unsafe fn locked_e1000_recv(pkt_buf: i64) -> i64 {
    let _lock = E1000RxLockGuard::acquire();
    e1000_recv(pkt_buf)
}

/// Allocates an unpredictable RFC 6056 ephemeral port in `49152..=65535` from the 256-bit CSPRNG,
/// avoiding collisions with active `MEM_SOCKET_TABLE` slots.
pub(crate) unsafe fn alloc_csprng_ephemeral_port() -> u16 {
    let mut rnd = [0u8; 2];
    crate::file_io::fill_prng_bytes(rnd.as_mut_ptr(), rnd.len());
    let seed = u16::from_le_bytes(rnd) as u32;
    for probe in 0..32u32 {
        let cand = IANA_EPHEMERAL_START + ((seed.wrapping_add(probe)) % IANA_EPHEMERAL_SPAN) as u16;
        let mut in_use = false;
        for i in 0..KERN_MAX_SOCKETS {
            let entry = MEM_SOCKET_TABLE + i * KERN_SOCKET_ENTRY_SIZE;
            if kern_read_u32(entry) != SOCK_STATE_CLOSED
                && (kern_read_u32(entry + 8) as u16) == cand
            {
                in_use = true;
                break;
            }
        }
        if !in_use {
            return cand;
        }
    }
    IANA_EPHEMERAL_START + (seed % IANA_EPHEMERAL_SPAN) as u16
}

#[inline]
fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the RFC 1071 ones'-complement checksum over an IPv4 header slice (zeroing bytes 10..12).
pub fn compute_ipv4_header_checksum_slice(ip_hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i < ip_hdr.len() {
        if i == 10 {
            i += 2;
            continue;
        }
        let hi = ip_hdr[i] as u32;
        let lo = if i + 1 < ip_hdr.len() {
            ip_hdr[i + 1] as u32
        } else {
            0
        };
        sum = sum.wrapping_add((hi << 8) | lo);
        i += 2;
    }
    fold_ones_complement(sum)
}

/// Computes the RFC 793 TCP checksum over `(src_ip, dst_ip, tcp_segment)` (zeroing bytes 16..18).
pub fn compute_tcp_checksum_slice(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_seg: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = sum.wrapping_add(u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32);
    sum = sum.wrapping_add(u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32);
    sum = sum.wrapping_add(u32::from(IP_PROTO_TCP));
    sum = sum.wrapping_add(tcp_seg.len() as u32);
    let mut i = 0usize;
    while i < tcp_seg.len() {
        if i == 16 {
            i += 2;
            continue;
        }
        let hi = tcp_seg[i] as u32;
        let lo = if i + 1 < tcp_seg.len() {
            tcp_seg[i + 1] as u32
        } else {
            0
        };
        sum = sum.wrapping_add((hi << 8) | lo);
        i += 2;
    }
    fold_ones_complement(sum)
}

/// Verifies the RFC 791 IPv4 header checksum across `ip_start .. ip_start + ip_ihl`.
#[inline]
pub(crate) unsafe fn verify_ipv4_header_checksum(ip_start: usize, ip_ihl: usize) -> bool {
    if ip_ihl < IPV4_MIN_HDR_LEN || (ip_ihl & 3) != 0 || ip_ihl > 60 {
        return false;
    }
    ip_checksum(ip_start, ip_ihl) == 0
}

/// Verifies the RFC 793 IPv4 pseudo-header + TCP segment checksum.
pub(crate) unsafe fn verify_tcp_checksum(
    ip_start: usize,
    tcp_start: usize,
    tcp_len: usize,
) -> bool {
    if tcp_len < TCP_MIN_HDR_LEN {
        return false;
    }
    let mut sum = 0u32;
    for off in [12usize, 14, 16, 18] {
        let w = ((kern_read_u8(ip_start + off) as u32) << 8)
            | (kern_read_u8(ip_start + off + 1) as u32);
        sum = sum.wrapping_add(w);
    }
    sum = sum.wrapping_add(u32::from(IP_PROTO_TCP));
    sum = sum.wrapping_add(tcp_len as u32);

    let mut i = 0usize;
    while i + 1 < tcp_len {
        let w =
            ((kern_read_u8(tcp_start + i) as u32) << 8) | (kern_read_u8(tcp_start + i + 1) as u32);
        sum = sum.wrapping_add(w);
        i += 2;
    }
    if i < tcp_len {
        sum = sum.wrapping_add((kern_read_u8(tcp_start + i) as u32) << 8);
    }
    fold_ones_complement(sum) == 0
}

/// Verifies optional RFC 768 IPv4 UDP checksum (`0` means transmitter omitted checksum in IPv4).
pub(crate) unsafe fn verify_udp_checksum_if_present(
    ip_start: usize,
    udp_start: usize,
    udp_len: usize,
) -> bool {
    if udp_len < UDP_HDR_LEN {
        return false;
    }
    let rx_ck = ((kern_read_u8(udp_start + 6) as u16) << 8) | (kern_read_u8(udp_start + 7) as u16);
    if rx_ck == 0 {
        return true;
    }
    let mut sum = 0u32;
    for off in [12usize, 14, 16, 18] {
        let w = ((kern_read_u8(ip_start + off) as u32) << 8)
            | (kern_read_u8(ip_start + off + 1) as u32);
        sum = sum.wrapping_add(w);
    }
    sum = sum.wrapping_add(u32::from(IP_PROTO_UDP));
    sum = sum.wrapping_add(udp_len as u32);
    let mut i = 0usize;
    while i + 1 < udp_len {
        let w =
            ((kern_read_u8(udp_start + i) as u32) << 8) | (kern_read_u8(udp_start + i + 1) as u32);
        sum = sum.wrapping_add(w);
        i += 2;
    }
    if i < udp_len {
        sum = sum.wrapping_add((kern_read_u8(udp_start + i) as u32) << 8);
    }
    fold_ones_complement(sum) == 0
}

/// RFC 5961 §3.2 `RST` classification for `ESTABLISHED` / `CLOSE_WAIT` connections.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RstDisposition {
    /// Out-of-window `RST`: silently drop without modifying socket state.
    Drop,
    /// In-window non-exact `RST` (`RCV.NXT < SEG.SEQ < RCV.NXT + RCV.WND`): emit challenge ACK.
    ChallengeAck,
    /// Exact sequence match (`SEG.SEQ == RCV.NXT`): accept connection reset.
    AcceptReset,
}

/// RFC 793 §3.4 / RFC 5961 §3.2: on `SYN_SENT`, a `RST` is valid ONLY when `ACK` is set and
/// `SEG.ACK == SND.NXT` (`isn.wrapping_add(1)`).
#[inline]
pub const fn is_valid_rfc5961_syn_sent_rst(flags: u8, seg_ack: u32, snd_nxt: u32) -> bool {
    (flags & TCP_FLAG_RST) != 0 && (flags & TCP_FLAG_ACK) != 0 && seg_ack == snd_nxt
}

/// RFC 5961 §3.2 & §5.2: classifies an inbound `RST` on an `ESTABLISHED` connection, requiring
/// exact `SEG.SEQ == RCV.NXT` to reset, sending a challenge `ACK` for in-window non-exact
/// sequence numbers, and rejecting blind out-of-window `SEG.ACK` values when `ACK` is set.
#[inline]
pub const fn classify_rfc5961_established_rst(
    flags: u8,
    seg_seq: u32,
    seg_ack: u32,
    rcv_nxt: u32,
    rcv_wnd: u32,
    snd_nxt: u32,
) -> RstDisposition {
    if (flags & TCP_FLAG_RST) == 0 {
        return RstDisposition::Drop;
    }
    let delta = seg_seq.wrapping_sub(rcv_nxt);
    if delta == 0 {
        if (flags & TCP_FLAG_ACK) != 0 {
            // RFC 5961 §5.2: ACK must fall within `[SND.UNA - MAX.SND.WND, SND.NXT]`.
            let behind = snd_nxt.wrapping_sub(seg_ack);
            if behind > 65_536 {
                return RstDisposition::ChallengeAck;
            }
        }
        RstDisposition::AcceptReset
    } else if delta < rcv_wnd {
        RstDisposition::ChallengeAck
    } else {
        RstDisposition::Drop
    }
}

#[inline]
unsafe fn read_be_u16_kern(addr: usize) -> u16 {
    ((kern_read_u8(addr) as u16) << 8) | (kern_read_u8(addr + 1) as u16)
}

#[inline]
unsafe fn read_be_u32_kern(addr: usize) -> u32 {
    ((kern_read_u8(addr) as u32) << 24)
        | ((kern_read_u8(addr + 1) as u32) << 16)
        | ((kern_read_u8(addr + 2) as u32) << 8)
        | (kern_read_u8(addr + 3) as u32)
}

/// Bounds-checked ARP responder validating `pkt_len >= 42` and Ethernet/IPv4 field sizes.
#[inline]
pub(crate) unsafe fn handle_arp_frame_checked(
    pkt_buf: usize,
    pkt_len: usize,
    reply_buf: usize,
) -> bool {
    if pkt_len < ARP_FRAME_LEN {
        return false;
    }
    let arp_base = pkt_buf + ETH_HDR_LEN;
    let htype = read_be_u16_kern(arp_base);
    let ptype = read_be_u16_kern(arp_base + 2);
    let hlen = kern_read_u8(arp_base + 4);
    let plen = kern_read_u8(arp_base + 5);
    if htype != 1 || ptype != ETH_TYPE_IPV4 || hlen != 6 || plen != 4 {
        return false;
    }
    handle_arp_request(pkt_buf, reply_buf);
    true
}

/// Demultiplexes an Ethernet frame that did not match the current caller's target socket/query
/// into the matching active TCP, `SYN_SENT`, DNS, or UDP socket receive buffer so concurrent
/// pollers never silently drop each other's inbound traffic.
pub(crate) unsafe fn demux_non_target_frame(
    skip_idx: Option<usize>,
    pkt_buf: usize,
    pkt_len: usize,
    arp_reply_buf: usize,
) -> bool {
    if pkt_len < ETH_HDR_LEN {
        return false;
    }
    let eth_type = read_be_u16_kern(pkt_buf + 12);
    if eth_type == ETH_TYPE_ARP {
        return handle_arp_frame_checked(pkt_buf, pkt_len, arp_reply_buf);
    }
    if eth_type != ETH_TYPE_IPV4 || pkt_len < ETH_HDR_LEN + IPV4_MIN_HDR_LEN {
        return false;
    }
    let ip_start = pkt_buf + ETH_HDR_LEN;
    let ver_ihl = kern_read_u8(ip_start);
    let ip_ihl = ((ver_ihl & 0x0F) as usize) * 4;
    let ip_total = read_be_u16_kern(ip_start + 2) as usize;
    if (ver_ihl >> 4) != 4
        || ip_ihl < IPV4_MIN_HDR_LEN
        || ip_total < ip_ihl
        || ETH_HDR_LEN.saturating_add(ip_total) > pkt_len
        || !verify_ipv4_header_checksum(ip_start, ip_ihl)
    {
        return false;
    }
    let proto = kern_read_u8(ip_start + 9);
    let ip_src = [
        kern_read_u8(ip_start + 12),
        kern_read_u8(ip_start + 13),
        kern_read_u8(ip_start + 14),
        kern_read_u8(ip_start + 15),
    ];
    let ip_dst = [
        kern_read_u8(ip_start + 16),
        kern_read_u8(ip_start + 17),
        kern_read_u8(ip_start + 18),
        kern_read_u8(ip_start + 19),
    ];

    if proto == IP_PROTO_TCP && ip_total >= ip_ihl + TCP_MIN_HDR_LEN {
        let tcp_start = ip_start + ip_ihl;
        let tcp_len = ip_total - ip_ihl;
        if !verify_tcp_checksum(ip_start, tcp_start, tcp_len) {
            return false;
        }
        let tcp_src = read_be_u16_kern(tcp_start);
        let tcp_dst = read_be_u16_kern(tcp_start + 2);
        let seg_seq = read_be_u32_kern(tcp_start + 4);
        let seg_ack = read_be_u32_kern(tcp_start + 8);
        let flags = kern_read_u8(tcp_start + 13);

        let _lock = E1000RxLockGuard::acquire();
        for idx in 0..KERN_MAX_SOCKETS {
            if skip_idx == Some(idx) {
                continue;
            }
            let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
            let state = kern_read_u32(sk_base);
            let local_port = kern_read_u32(sk_base + 8) as u16;
            if local_port == 0 || local_port != tcp_dst {
                continue;
            }
            let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
            let peer_port = kern_read_u32(conn_base + 12) as u16;
            let peer_ip = SOCKET_PEER_IPS[idx];
            if peer_port != tcp_src || (peer_ip != [0, 0, 0, 0] && peer_ip != ip_src) {
                continue;
            }
            if state == SOCK_STATE_ESTABLISHED {
                match kernel_buffer_inbound_tcp_opts(
                    idx, pkt_len, ip_start, ip_ihl, tcp_start, true,
                ) {
                    Ok(_need_ack) => {
                        if (flags & TCP_FLAG_ACK) != 0 {
                            SOCKET_LAST_RX_ACK[idx] = seg_ack;
                            SOCKET_HAS_RX_ACK[idx] = true;
                        }
                        return true;
                    }
                    Err(_rejected) => {
                        record_dropped_inbound_tcp_seg();
                    }
                }
            } else if state == SOCK_STATE_BOUND && SOCKET_SYN_WAITING[idx] {
                let snd_nxt = SOCKET_SYN_EXPECTED_ISN[idx].wrapping_add(1);
                let is_syn_ack = (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK))
                    == (TCP_FLAG_SYN | TCP_FLAG_ACK)
                    && seg_ack == snd_nxt;
                let is_rst = is_valid_rfc5961_syn_sent_rst(flags, seg_ack, snd_nxt);
                if is_syn_ack || is_rst {
                    let hlen = pkt_len.min(KERN_SOCKET_PKT_HDR_SIZE);
                    let src_ptr = super::kern_ptr_const(pkt_buf);
                    SOCKET_PENDING_SYN[idx].hdr_bytes[..hlen]
                        .copy_from_slice(core::slice::from_raw_parts(src_ptr, hlen));
                    SOCKET_PENDING_SYN[idx].hdr_len = hlen;
                    SOCKET_PENDING_SYN[idx].flags = flags;
                    SOCKET_PENDING_SYN[idx].server_seq = seg_seq;
                    SOCKET_PENDING_SYN[idx].server_ack = seg_ack;
                    SOCKET_PENDING_SYN[idx].valid = true;
                    return true;
                }
            }
        }
        return false;
    }

    if proto == IP_PROTO_UDP && ip_total >= ip_ihl + UDP_HDR_LEN {
        let udp_start = ip_start + ip_ihl;
        let udp_len = read_be_u16_kern(udp_start + 4) as usize;
        if udp_len < UDP_HDR_LEN
            || udp_len > ip_total - ip_ihl
            || !verify_udp_checksum_if_present(ip_start, udp_start, udp_len)
        {
            return false;
        }
        let udp_src = read_be_u16_kern(udp_start);
        let udp_dst = read_be_u16_kern(udp_start + 2);
        let payload_len = udp_len - UDP_HDR_LEN;

        {
            let _mb_lock = lock_dns_mailbox();
            if DNS_MAILBOX.active
                && DNS_MAILBOX.frame_len == 0
                && udp_src == 53
                && udp_dst == DNS_MAILBOX.client_port
                && ip_src == DNS_MAILBOX.expected_dns_ip
                && ip_dst == DNS_MAILBOX.expected_local_ip
            {
                let copy_n = pkt_len.min(MAX_DNS_MAILBOX_FRAME);
                let src_ptr = super::kern_ptr_const(pkt_buf);
                DNS_MAILBOX.frame[..copy_n]
                    .copy_from_slice(core::slice::from_raw_parts(src_ptr, copy_n));
                DNS_MAILBOX.frame_len = copy_n;
                return true;
            }
        }

        let _lock = E1000RxLockGuard::acquire();

        for idx in 0..KERN_MAX_SOCKETS {
            if skip_idx == Some(idx) {
                continue;
            }
            let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
            let state = kern_read_u32(sk_base);
            let local_port = kern_read_u32(sk_base + 8) as u16;
            if state == SOCK_STATE_BOUND && !SOCKET_SYN_WAITING[idx] && local_port == udp_dst {
                let copy_n = payload_len.min(KERN_SOCKET_RX_BUF_SIZE);
                if copy_n > 0 {
                    let src_ptr = super::kern_ptr_const(udp_start + UDP_HDR_LEN);
                    core::ptr::copy_nonoverlapping(
                        src_ptr,
                        SOCKET_RX_BUFS[idx].as_mut_ptr(),
                        copy_n,
                    );
                }
                SOCKET_RX_HEADS[idx] = 0;
                SOCKET_RX_LENS[idx] = copy_n;
                SOCKET_PEER_IPS[idx] = ip_src;
                let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
                kern_write_u32(conn_base + 12, u32::from(udp_src));
                kern_write_u32(MEM_SOCKET_RX_LEN + idx * 4, copy_n as u32);
                return true;
            }
        }
    }
    false
}
