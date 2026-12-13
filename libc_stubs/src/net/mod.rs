//! Network stubs for HR-OS bare-metal kernel.
//!
//! Routes socket operations to either:
//! - Kernel socket table (fd range 100-115) for real TCP via E1000 NIC
//! - VNET virtual sockets (fd range 20000+) for HTTP simulation
//! - IPC socketpairs (fd range 10000+) for inter-thread communication

use crate::errno_impl::*;

const SOCKET_BASE: i32 = 10000;
const MAX_SOCKETS: usize = 1024;

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_net_packet_count() -> u64 {
    E1000_TX_PKTS
        .load(core::sync::atomic::Ordering::Relaxed)
        .wrapping_add(E1000_RX_PKTS.load(core::sync::atomic::Ordering::Relaxed))
}

#[no_mangle]
pub extern "C" fn hr_net_fetch_active() -> i32 {
    use core::sync::atomic::Ordering::Acquire;
    i32::from(
        net_http_fetch::ACTIVE_NET_FETCH_COUNT.load(Acquire) > 0
            || net_http_fetch::NET_FETCH_LOCK.load(Acquire),
    )
}

/// Kernel socket fd range (matches `libhr_common::SOCKET_FD_BASE`)
const KERNEL_FD_BASE: i32 = libhr_common::kernel_layout::SOCKET_FD_BASE as i32;
const KERNEL_FD_MAX: i32 = KERNEL_FD_BASE + (libhr_common::kernel_layout::MAX_SOCKETS as i32) - 1;

/// Flag: attempt real kernel TCP sockets before falling back to VNET.
/// Set to true once E1000 NIC initialization succeeds (absent on AArch64 EL0t `servo_user`).
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
static mut USE_KERNEL_SOCKETS: bool = true;

// ==========================================================================
// E1000 NIC + kernel socket table FFI and constants
// ==========================================================================

extern "C" {
    #[link_name = "e1000_send"]
    pub(super) fn raw_e1000_send(buf: i64, len: i64) -> i64;
    fn e1000_recv(buf: i64) -> i64;
    #[link_name = "tcp_send_response"]
    fn raw_tcp_send_response(
        pkt: i64,
        src: i64,
        dst: i64,
        seq: i64,
        ack: i64,
        flags: i64,
        payload: i64,
        payload_len: i64,
    );
    pub(crate) fn hr_get_ticks() -> i64;
    #[cfg(all(not(test), not(feature = "servo_user")))]
    pub(crate) fn hr_fb_width() -> i64;
    #[cfg(all(not(test), not(feature = "servo_user")))]
    pub(crate) fn hr_fb_height() -> i64;
    #[cfg(all(not(test), not(feature = "servo_user")))]
    pub(crate) fn hr_fb_pitch() -> i64;
}

/// Serializes all E1000 TX descriptor ring submissions under leaf `E1000_TX_LOCK`.
#[inline]
pub(super) unsafe fn e1000_send(buf: i64, len: i64) -> i64 {
    let _tx = lock_e1000_tx();
    raw_e1000_send(buf, len)
}

/// Serializes all `tcp_send_response` E1000 TX ring / fallback scratch writes under `E1000_TX_LOCK`.
#[inline]
pub(super) unsafe fn tcp_send_response(
    pkt: i64,
    src: i64,
    dst: i64,
    seq: i64,
    ack: i64,
    flags: i64,
    payload: i64,
    payload_len: i64,
) {
    let _tx = lock_e1000_tx();
    raw_tcp_send_response(pkt, src, dst, seq, ack, flags, payload, payload_len);
}

/// Kernel socket table memory layout imported from `libhr_common::kernel_layout` SSOT.
#[cfg(not(all(not(test), feature = "servo_user")))]
use libhr_common::kernel_layout::MEM_NET_MMIO_BASE;
pub(crate) use libhr_common::kernel_layout::{
    MEM_SOCKET_CONN_STATE, MEM_SOCKET_COUNT, MEM_SOCKET_PKT_HDR, MEM_SOCKET_RX_LEN,
    MEM_SOCKET_TABLE, SOCK_STATE_BOUND, SOCK_STATE_CLOSED, SOCK_STATE_CREATED,
    SOCK_STATE_ESTABLISHED, SOCK_STATE_LISTEN,
};
/// Half-closed TCP state entered after peer `FIN` is received and buffered payload is drained.
/// Keeps the socket table slot reserved (and returning idempotent `0` EOF) until `close(fd)`
/// transmits our outbound `FIN+ACK` and releases the slot.
pub(crate) const SOCK_STATE_CLOSE_WAIT: u32 = 5;
const KERN_SOCKET_ENTRY_SIZE: usize = libhr_common::kernel_layout::SOCKET_ENTRY_SIZE;
const KERN_MAX_SOCKETS: usize = libhr_common::kernel_layout::MAX_SOCKETS;
const KERN_SOCKET_CONN_SIZE: usize = libhr_common::kernel_layout::SOCKET_CONN_SIZE;
const KERN_SOCKET_PKT_HDR_SIZE: usize = libhr_common::kernel_layout::SOCKET_PKT_HDR_SIZE;

/// Maximum poll iterations in kernel_tcp_recv before timing out (~3s monotonic deadline on bare metal)
#[cfg(test)]
const RECV_POLL_LIMIT: u64 = 300_000;
#[cfg(not(test))]
const RECV_POLL_LIMIT: u64 = 50_000_000_000;
const KERN_SOCKET_RX_BUF_SIZE: usize = 65536;

/// Per-socket 64 KB receive buffers in .bss so multi-segment HTTP/TLS payloads never truncate.
pub(crate) static mut SOCKET_RX_BUFS: [[u8; KERN_SOCKET_RX_BUF_SIZE]; 16] =
    [[0; KERN_SOCKET_RX_BUF_SIZE]; 16];
pub(crate) static mut SOCKET_RX_HEADS: [usize; 16] = [0; 16];
pub(crate) static mut SOCKET_RX_LENS: [usize; 16] = [0; 16];
pub(crate) static mut SOCKET_PEER_IPS: [[u8; 4]; 16] = [[0; 4]; 16];

/// Per-socket flag: FIN was received. Next recv() after draining buffer returns 0 (EOF).
pub(crate) static mut SOCKET_FIN_RECEIVED: [bool; 16] = [false; 16];
static mut SOCKET_NONBLOCKING: [bool; 16] = [false; 16];

/// Per-socket leading HTTP request reassembly state so split `send()` calls (e.g. `"GET /api/"` +
/// `"kernel/..."`) cannot bypass `/api/kernel/*` origin/method interception.
pub(crate) const HTTP_INSPECT_PENDING: u8 = 0;
pub(crate) const HTTP_INSPECT_PASSTHROUGH: u8 = 1;
pub(crate) const HTTP_INSPECT_BLOCKED: u8 = 2;
pub(crate) const HTTP_INTERCEPT_BUF_CAP: usize = 4096;
pub(crate) static mut SOCKET_HTTP_INSPECT_STATE: [u8; 16] = [HTTP_INSPECT_PENDING; 16];
pub(crate) static mut SOCKET_HTTP_HDR_LENS: [usize; 16] = [0; 16];
pub(crate) static mut SOCKET_HTTP_HDR_BUFS: [[u8; HTTP_INTERCEPT_BUF_CAP]; 16] =
    [[0; HTTP_INTERCEPT_BUF_CAP]; 16];

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn set_kernel_socket_nonblocking(fd: i32, nonblocking: bool) {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx < KERN_MAX_SOCKETS {
        SOCKET_NONBLOCKING[idx] = nonblocking;
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn is_kernel_socket_nonblocking(fd: i32) -> bool {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx < KERN_MAX_SOCKETS {
        SOCKET_NONBLOCKING[idx]
    } else {
        false
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn kernel_is_connected(fd: i32) -> bool {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return false;
    }
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    kern_read_u32(sk_base) == SOCK_STATE_ESTABLISHED
}

pub(crate) unsafe fn kernel_socket_local_addr(fd: i32) -> ([u8; 4], u16) {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return (OUR_IP, 0);
    }
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    let our_port = kern_read_u32(sk_base + 8) as u16;
    let ip = if SOCKET_LOCAL_IPS[idx] != [0, 0, 0, 0] {
        SOCKET_LOCAL_IPS[idx]
    } else {
        OUR_IP
    };
    (ip, our_port)
}

pub(crate) unsafe fn kernel_socket_peer_addr(fd: i32) -> ([u8; 4], u16) {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return ([10, 0, 2, 2], 80);
    }
    let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
    let peer_port = kern_read_u32(conn_base + 12) as u16;
    (SOCKET_PEER_IPS[idx], peer_port)
}

unsafe fn clear_kernel_socket_state(idx: usize) {
    if idx >= KERN_MAX_SOCKETS {
        return;
    }
    let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
    for k in 0..(KERN_SOCKET_CONN_SIZE / 4) {
        kern_write_u32(conn_base + k * 4, 0);
    }
    kern_write_u32(MEM_SOCKET_RX_LEN + idx * 4, 0);
    SOCKET_RX_HEADS[idx] = 0;
    SOCKET_RX_LENS[idx] = 0;
    SOCKET_PEER_IPS[idx] = [0; 4];
    SOCKET_FIN_RECEIVED[idx] = false;
    SOCKET_NONBLOCKING[idx] = false;
    SOCKET_HTTP_INSPECT_STATE[idx] = HTTP_INSPECT_PENDING;
    SOCKET_HTTP_HDR_LENS[idx] = 0;
    reset_socket_demux_state(idx);
    reset_inet_slot_listen_state(idx);
}

pub const MSG_DONTWAIT: i32 = 0x40;
pub const SOL_SOCKET: i32 = 1;
pub const SO_RCVTIMEO: i32 = 20;

#[inline]
pub(crate) fn is_local_kernel_api_host(host: &[u8]) -> bool {
    host.eq_ignore_ascii_case(b"127.0.0.1")
        || host.eq_ignore_ascii_case(b"localhost")
        || host.eq_ignore_ascii_case(b"[::1]")
        || host.eq_ignore_ascii_case(b"::1")
        || host.eq_ignore_ascii_case(b"10.0.2.2")
        || host.eq_ignore_ascii_case(b"10.0.2.15")
}

#[inline]
pub(crate) fn is_local_kernel_peer_ip(ip: [u8; 4]) -> bool {
    ip[0] == 127 || (ip[0] == 10 && ip[1] == 0 && ip[2] == 2)
}

/// QEMU user-mode gateway MAC address (52:54:00:12:34:02 in QEMU slirp)
const GATEWAY_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x02];
/// Our MAC address (must match boot/src/net/constants.hr OUR_MAC_0..5)
const OUR_MAC: [u8; 6] = [82, 84, 0, 18, 52, 86]; // 0x52,0x54,0x00,0x12,0x34,0x56
/// Our IP address
const OUR_IP: [u8; 4] = [10, 0, 2, 15];
/// DNS server (QEMU user-mode)
const DNS_SERVER_IP: [u8; 4] = [10, 0, 2, 3];
/// Disjoint sub-windows inside the 16,384-byte `NET_PKT_SCRATCH` DMA region:
/// - `+0..+2048`: E1000 RX parse frame (`NET_SCRATCH_RX_LOCK`)
/// - `+2048..+3072`: DNS UDP query template (`DNS_WIRE_LOCK`)
/// - `+3072..+5120`: DNS UDP recv buffer (`DNS_WIRE_LOCK` + `E1000_RX_LOCK`)
/// - `+6144..+8192`: ARP reply TX buffer (`NET_PKT_ARP_REPLY`, `NET_SCRATCH_RX_LOCK`)
/// - `+8192..+10240`: UDP/TCP outbound TX buffer (`NET_PKT_UDP_TX`, `E1000_TX_LOCK`)
const NET_PKT_SCRATCH: usize = 11_534_336;
#[cfg(not(all(not(test), target_arch = "aarch64", feature = "servo_user")))]
const NET_PKT_OUTBOUND: usize = NET_PKT_SCRATCH + 2048;
const NET_PKT_ARP_REPLY: usize = NET_PKT_SCRATCH + 6144;
const NET_PKT_UDP_TX: usize = NET_PKT_SCRATCH + 8192;
/// E1000 status register offset (MMIO read triggers QEMU VM exit)
#[cfg(not(all(not(test), feature = "servo_user")))]
const E1000_STATUS_OFFSET: usize = 8;

#[cfg(any(test, feature = "servo_user"))]
const LOCAL_NET_KERN_BASE: usize = 11_500_000;
#[cfg(any(test, feature = "servo_user"))]
const LOCAL_NET_KERN_END: usize = LOCAL_NET_KERN_BASE + 524_288;

#[cfg(any(test, feature = "servo_user"))]
#[repr(C, align(8))]
struct AlignedTestKernMem([u8; 524288]);

#[cfg(any(test, feature = "servo_user"))]
static mut TEST_NET_KERN_MEM: AlignedTestKernMem = AlignedTestKernMem([0; 524288]);

#[cfg(test)]
#[inline]
pub(crate) unsafe fn map_kern_addr_for_test(addr: usize) -> usize {
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    map_kern_ptr_mut(addr) as usize
}

#[cfg(any(test, feature = "servo_user"))]
#[inline]
unsafe fn map_kern_ptr_const(addr: usize) -> *const u8 {
    if (LOCAL_NET_KERN_BASE..LOCAL_NET_KERN_END).contains(&addr) {
        core::ptr::addr_of!(TEST_NET_KERN_MEM.0)
            .cast::<u8>()
            .add(addr - LOCAL_NET_KERN_BASE)
    } else {
        addr as *const u8
    }
}

#[cfg(any(test, feature = "servo_user"))]
#[inline]
unsafe fn map_kern_ptr_mut(addr: usize) -> *mut u8 {
    if (LOCAL_NET_KERN_BASE..LOCAL_NET_KERN_END).contains(&addr) {
        core::ptr::addr_of_mut!(TEST_NET_KERN_MEM.0)
            .cast::<u8>()
            .add(addr - LOCAL_NET_KERN_BASE)
    } else {
        addr as *mut u8
    }
}

/// QEMU `virt` Normal RAM base offset applied to low shared `MEM_SOCKET_*` / `MEM_NET_*` /
/// `NET_PKT_*` kernel regions (`< 0x0800_0000`) on `aarch64` (matching `runtime_nostd`).
#[cfg(all(target_arch = "aarch64", not(feature = "servo_user")))]
pub(crate) const AARCH64_KERN_SHARED_RAM_OFFSET: usize = 0x4000_0000;
#[cfg(all(target_arch = "aarch64", not(feature = "servo_user")))]
const AARCH64_LOW_SHARED_LIMIT: usize = 0x0800_0000;

#[cfg(all(not(test), not(feature = "servo_user")))]
#[inline(always)]
const fn translate_kern_shared_addr(addr: usize) -> usize {
    #[cfg(target_arch = "aarch64")]
    {
        if addr < AARCH64_LOW_SHARED_LIMIT {
            addr + AARCH64_KERN_SHARED_RAM_OFFSET
        } else {
            addr
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        addr
    }
}

#[inline(always)]
pub(crate) unsafe fn kern_ptr_const(addr: usize) -> *const u8 {
    #[cfg(any(test, feature = "servo_user"))]
    {
        map_kern_ptr_const(addr)
    }
    #[cfg(all(not(test), not(feature = "servo_user")))]
    {
        translate_kern_shared_addr(addr) as *const u8
    }
}

#[inline(always)]
pub(crate) unsafe fn kern_ptr_mut(addr: usize) -> *mut u8 {
    #[cfg(any(test, feature = "servo_user"))]
    {
        map_kern_ptr_mut(addr)
    }
    #[cfg(all(not(test), not(feature = "servo_user")))]
    {
        translate_kern_shared_addr(addr) as *mut u8
    }
}

/// Volatile memory helpers matching `runtime_nostd::hw_io::translate_addr` on both `x86_64` and `aarch64`.
pub(crate) unsafe fn kern_read_u32(addr: usize) -> u32 {
    #[cfg(test)]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    core::ptr::read_volatile(kern_ptr_const(addr).cast::<u32>())
}

pub(crate) unsafe fn kern_write_u32(addr: usize, val: u32) {
    core::ptr::write_volatile(kern_ptr_mut(addr).cast::<u32>(), val);
    #[cfg(test)]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

pub(crate) unsafe fn kern_read_u8(addr: usize) -> u8 {
    #[cfg(test)]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    core::ptr::read_volatile(kern_ptr_const(addr))
}

pub(crate) unsafe fn kern_write_u8(addr: usize, val: u8) {
    core::ptr::write_volatile(kern_ptr_mut(addr), val);
    #[cfg(test)]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Write a u16 in big-endian to memory
pub(crate) unsafe fn net_write_u16_be(addr: usize, val: u16) {
    kern_write_u8(addr, (val >> 8) as u8);
    kern_write_u8(addr + 1, (val & 0xFF) as u8);
}

/// Yield to QEMU's event loop by performing an E1000 MMIO register read.
/// In QEMU TCG mode, the CPU and slirp network stack share a single thread.
/// MMIO reads trigger a VM exit, allowing QEMU to process pending I/O including
/// ARP and TCP packets. Call this between network operations.
#[inline(never)]
pub(crate) unsafe fn qemu_yield() {
    #[cfg(all(not(test), feature = "servo_user"))]
    {
        crate::pthread::schedule();
    }
    #[cfg(not(all(not(test), feature = "servo_user")))]
    {
        let mmio_base = kern_read_u32(MEM_NET_MMIO_BASE) as usize;
        if mmio_base != 0 {
            let _status = core::ptr::read_volatile((mmio_base + E1000_STATUS_OFFSET) as *const u32);
        }
        for _ in 0..256 {
            core::hint::spin_loop();
        }
    }
}

/// Yield multiple times to give QEMU enough time to process network events
#[inline(never)]
pub(crate) unsafe fn qemu_yield_many(count: u32) {
    for _ in 0..count {
        qemu_yield();
    }
}

/// Allocate a kernel socket from the socket table.
/// Returns fd (100+) on success, -1 on failure.
/// Scans for freed slots (state == 0) before appending to avoid exhaustion.
#[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
pub(crate) unsafe fn kernel_socket_alloc(_domain: u32) -> i32 {
    -1
}

#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
pub(crate) unsafe fn kernel_socket_alloc(domain: u32) -> i32 {
    let _alloc_lock = lock_socket_alloc();
    let raw_count = kern_read_u32(MEM_SOCKET_COUNT) as usize;
    // Clamp to valid range: if memory was never initialized, count may be garbage
    let sk_count = if raw_count > KERN_MAX_SOCKETS {
        crate::serial_write(b"[NET] kernel_socket_alloc: resetting garbage count=");
        let mut cbuf = [0u8; 10];
        let s = crate::format_u32(raw_count as u32, &mut cbuf);
        crate::serial_write(s);
        crate::serial_write(b"\r\n");
        kern_write_u32(MEM_SOCKET_COUNT, 0);
        0usize
    } else {
        raw_count
    };

    // First scan for a freed slot (state == SOCK_STATE_CLOSED) in the existing table
    for i in 0..sk_count {
        let entry = MEM_SOCKET_TABLE + i * KERN_SOCKET_ENTRY_SIZE;
        if kern_read_u32(entry) == SOCK_STATE_CLOSED {
            // Reuse this freed slot
            clear_kernel_socket_state(i);
            kern_write_u32(entry, SOCK_STATE_CREATED);
            kern_write_u32(entry + 4, domain);
            kern_write_u32(entry + 8, 0); // port
            kern_write_u32(entry + 12, 0); // reserved
            let fd = KERNEL_FD_BASE + i as i32;
            crate::serial_write(b"[NET] kernel socket reused fd=");
            let mut buf = [0u8; 10];
            let s = crate::format_u32(fd as u32, &mut buf);
            crate::serial_write(s);
            crate::serial_write(b"\r\n");
            return fd;
        }
    }

    // No free slot found, append if room
    if sk_count >= KERN_MAX_SOCKETS {
        crate::serial_log(b"[NET] kernel_socket_alloc: table full\r\n");
        return -1;
    }
    let sk_idx = sk_count;
    clear_kernel_socket_state(sk_idx);
    let sk_base = MEM_SOCKET_TABLE + sk_idx * KERN_SOCKET_ENTRY_SIZE;
    kern_write_u32(sk_base, SOCK_STATE_CREATED);
    kern_write_u32(sk_base + 4, domain);
    kern_write_u32(sk_base + 8, 0); // port
    kern_write_u32(sk_base + 12, 0); // reserved
    kern_write_u32(MEM_SOCKET_COUNT, (sk_count + 1) as u32);
    let fd = KERNEL_FD_BASE + sk_idx as i32;
    crate::serial_write(b"[NET] kernel socket allocated fd=");
    let mut buf = [0u8; 10];
    let s = crate::format_u32(fd as u32, &mut buf);
    crate::serial_write(s);
    crate::serial_write(b"\r\n");
    fd
}

/// Check if fd is a kernel socket
pub(crate) fn is_kernel_fd(fd: i32) -> bool {
    (KERNEL_FD_BASE..=KERNEL_FD_MAX).contains(&fd)
}

/// Handle an incoming ARP request by sending an ARP reply.
/// When QEMU slirp needs to send a TCP response, it first sends an ARP request
/// to resolve our IP to a MAC address. We must reply for TCP to work.
/// `pkt_buf` is the memory address where the received packet was placed.
/// `reply_buf` is a scratch area to build the reply (must not overlap pkt_buf).
pub(crate) const ARP_FRAME_LEN: usize = 42;

pub(crate) unsafe fn handle_arp_request(pkt_buf: usize, reply_buf: usize) {
    debug_assert!(
        pkt_buf.abs_diff(reply_buf) >= ARP_FRAME_LEN,
        "ARP reply_buf must not overlap received pkt_buf"
    );
    let arp_base = pkt_buf + 14; // skip Ethernet header

    // Check operation = ARP_REQUEST (opcode at offset 6-7, big-endian)
    let op_hi = kern_read_u8(arp_base + 6);
    let op_lo = kern_read_u8(arp_base + 7);
    if op_hi != 0 || op_lo != 1 {
        return; // Not an ARP request
    }

    // Check if target IP matches ours (TPA at offset 24)
    let tpa_base = arp_base + 24;
    if kern_read_u8(tpa_base) != OUR_IP[0]
        || kern_read_u8(tpa_base + 1) != OUR_IP[1]
        || kern_read_u8(tpa_base + 2) != OUR_IP[2]
        || kern_read_u8(tpa_base + 3) != OUR_IP[3]
    {
        return; // Not for us
    }

    crate::serial_log(b"[NET] ARP: replying to ARP request for our IP\r\n");

    // Read sender MAC (SHA at offset 8) for reply destination
    let sha_base = arp_base + 8;
    let sender_mac: [u8; 6] = [
        kern_read_u8(sha_base),
        kern_read_u8(sha_base + 1),
        kern_read_u8(sha_base + 2),
        kern_read_u8(sha_base + 3),
        kern_read_u8(sha_base + 4),
        kern_read_u8(sha_base + 5),
    ];

    // Read sender IP (SPA at offset 14)
    let spa_base = arp_base + 14;
    let sender_ip: [u8; 4] = [
        kern_read_u8(spa_base),
        kern_read_u8(spa_base + 1),
        kern_read_u8(spa_base + 2),
        kern_read_u8(spa_base + 3),
    ];

    // Build Ethernet header (14 bytes)
    // Dst MAC = sender MAC
    for (i, &b) in sender_mac.iter().enumerate() {
        kern_write_u8(reply_buf + i, b);
    }
    // Src MAC = our MAC
    for (i, &b) in OUR_MAC.iter().enumerate() {
        kern_write_u8(reply_buf + 6 + i, b);
    }
    // EtherType = ARP (0x0806)
    kern_write_u8(reply_buf + 12, 0x08);
    kern_write_u8(reply_buf + 13, 0x06);

    // Build ARP reply body (28 bytes)
    let rb = reply_buf + 14;
    // HTYPE = 1 (Ethernet)
    kern_write_u8(rb, 0);
    kern_write_u8(rb + 1, 1);
    // PTYPE = 0x0800 (IPv4)
    kern_write_u8(rb + 2, 0x08);
    kern_write_u8(rb + 3, 0x00);
    // HLEN = 6, PLEN = 4
    kern_write_u8(rb + 4, 6);
    kern_write_u8(rb + 5, 4);
    // OPER = 2 (reply)
    kern_write_u8(rb + 6, 0);
    kern_write_u8(rb + 7, 2);
    // SHA = our MAC (sender hardware address in reply = us)
    for (i, &b) in OUR_MAC.iter().enumerate() {
        kern_write_u8(rb + 8 + i, b);
    }
    // SPA = our IP
    for (i, &b) in OUR_IP.iter().enumerate() {
        kern_write_u8(rb + 14 + i, b);
    }
    // THA = sender MAC (target hardware address in reply)
    for (i, &b) in sender_mac.iter().enumerate() {
        kern_write_u8(rb + 18 + i, b);
    }
    // TPA = sender IP (target protocol address in reply)
    for (i, &b) in sender_ip.iter().enumerate() {
        kern_write_u8(rb + 24 + i, b);
    }

    // Send the ARP reply (14 + 28 = 42 bytes)
    e1000_send(reply_buf as i64, 42);
}

/// Build a fake packet header in memory for outbound connections.
/// tcp_send_response reads dest MAC and IP from this header (as if it were
/// a received packet whose src we're replying to).
static EPHEMERAL_PORT_COUNTER: core::sync::atomic::AtomicU16 =
    core::sync::atomic::AtomicU16::new(0);
pub(crate) static E1000_TX_PKTS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub(crate) static E1000_RX_PKTS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub(crate) static E1000_TX_BYTES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
pub(crate) static E1000_RX_BYTES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Perform TCP connect (SYN → SYN-ACK → ACK handshake) on a kernel socket.
/// Sets up the socket connection state and packet header for future send/recv.
/// Returns 0 on success, negative errno on failure.
pub(super) struct SynAckAttemptParams {
    pub(super) idx: usize,
    pub(super) sk_base: usize,
    pub(super) pkt_hdr_addr: usize,
    pub(super) src_port: u16,
    pub(super) dest_ip: [u8; 4],
    pub(super) dest_port: u16,
    pub(super) isn: u32,
    pub(super) limit: u64,
}

const MAX_SYN_ARP_RETRIES: u32 = 4;
#[cfg(not(test))]
const SYN_ATTEMPT_TIMEOUT_NS: u128 = 2_500_000_000;

unsafe fn poll_tcp_syn_ack_attempt(p: &SynAckAttemptParams) -> Option<i32> {
    let pkt_buf: i64 = NET_PKT_SCRATCH as i64;
    tcp_send_response(
        p.pkt_hdr_addr as i64,
        p.src_port as i64,
        p.dest_port as i64,
        p.isn as i64,
        0,
        2,
        0,
        0,
    );
    qemu_yield_many(8);

    let mut polls: u64 = 0;
    let mut arp_retries: u32 = 0;
    let expected_ack = p.isn.wrapping_add(1);
    #[cfg(not(test))]
    let mut deadline_ns =
        crate::pthread::read_clock_nanos(1).saturating_add(SYN_ATTEMPT_TIMEOUT_NS);
    loop {
        if let Some(pending) = take_pending_syn_control(p.idx) {
            if (pending.flags & TCP_FLAG_RST) != 0 {
                crate::serial_log(b"[NET] TCP connect: demuxed RFC 5961 RST (refused)\r\n");
                return Some(-111);
            }
            if (pending.flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK)
                && pending.server_ack == expected_ack
            {
                let peer_seq = pending.server_seq.wrapping_add(1);
                let dst_hdr_ptr = kern_ptr_mut(p.pkt_hdr_addr);
                core::ptr::copy_nonoverlapping(
                    pending.hdr_bytes.as_ptr(),
                    dst_hdr_ptr,
                    pending.hdr_len,
                );
                tcp_send_response(
                    p.pkt_hdr_addr as i64,
                    p.src_port as i64,
                    p.dest_port as i64,
                    pending.server_ack as i64,
                    peer_seq as i64,
                    16,
                    0,
                    0,
                );
                let _rx = E1000RxLockGuard::acquire();
                let conn_base = MEM_SOCKET_CONN_STATE + p.idx * KERN_SOCKET_CONN_SIZE;
                kern_write_u32(conn_base + 4, pending.server_ack);
                kern_write_u32(conn_base + 8, peer_seq);
                kern_write_u32(conn_base + 12, p.dest_port as u32);
                kern_write_u32(MEM_SOCKET_RX_LEN + p.idx * 4, 0);
                SOCKET_PEER_IPS[p.idx] = p.dest_ip;
                SOCKET_RX_HEADS[p.idx] = 0;
                SOCKET_RX_LENS[p.idx] = 0;
                SOCKET_FIN_RECEIVED[p.idx] = false;
                SOCKET_RST_RECEIVED[p.idx] = false;
                kern_write_u32(conn_base, SOCK_STATE_ESTABLISHED);
                kern_write_u32(p.sk_base, SOCK_STATE_ESTABLISHED);
                return Some(0);
            }
        }
        if polls.is_multiple_of(64) && polls > 0 {
            qemu_yield();
            #[cfg(not(test))]
            if crate::pthread::read_clock_nanos(1) >= deadline_ns {
                return None;
            }
        }
        let mut retry_syn_after_arp = false;
        {
            let _scratch = lock_net_scratch_rx();
            let recv_len = locked_e1000_recv(pkt_buf);
            if recv_len >= 14 {
                let pkt_len = recv_len as usize;
                let eth_type_hi = kern_read_u8(pkt_buf as usize + 12);
                let eth_type_lo = kern_read_u8(pkt_buf as usize + 13);
                if eth_type_hi == 0x08 && eth_type_lo == 0x06 {
                    if handle_arp_frame_checked(pkt_buf as usize, pkt_len, NET_PKT_ARP_REPLY)
                        && arp_retries < MAX_SYN_ARP_RETRIES
                    {
                        retry_syn_after_arp = true;
                    }
                } else if eth_type_hi == 0x08 && eth_type_lo == 0x00 && pkt_len >= 14 + 20 + 20 {
                    let ip_start = pkt_buf as usize + 14;
                    let ip_ver = kern_read_u8(ip_start) >> 4;
                    let ip_ihl = (kern_read_u8(ip_start) & 0x0F) as usize * 4;
                    let ip_total = ((kern_read_u8(ip_start + 2) as usize) << 8)
                        | (kern_read_u8(ip_start + 3) as usize);
                    if ip_ver == 4
                        && kern_read_u8(ip_start + 9) == 6
                        && ip_ihl >= 20
                        && ip_total >= ip_ihl + 20
                        && 14usize.saturating_add(ip_total) <= pkt_len
                        && verify_ipv4_header_checksum(ip_start, ip_ihl)
                    {
                        let tcp_start = ip_start + ip_ihl;
                        let tcp_len = ip_total - ip_ihl;
                        if verify_tcp_checksum(ip_start, tcp_start, tcp_len) {
                            let ip_src = [
                                kern_read_u8(ip_start + 12),
                                kern_read_u8(ip_start + 13),
                                kern_read_u8(ip_start + 14),
                                kern_read_u8(ip_start + 15),
                            ];
                            let tcp_src = ((kern_read_u8(tcp_start) as u16) << 8)
                                | (kern_read_u8(tcp_start + 1) as u16);
                            let tcp_dst = ((kern_read_u8(tcp_start + 2) as u16) << 8)
                                | (kern_read_u8(tcp_start + 3) as u16);
                            let server_ack = ((kern_read_u8(tcp_start + 8) as u32) << 24)
                                | ((kern_read_u8(tcp_start + 9) as u32) << 16)
                                | ((kern_read_u8(tcp_start + 10) as u32) << 8)
                                | (kern_read_u8(tcp_start + 11) as u32);
                            let flags = kern_read_u8(tcp_start + 13);
                            if ip_src == p.dest_ip
                                && tcp_src == p.dest_port
                                && tcp_dst == p.src_port
                            {
                                if (flags & TCP_FLAG_SYN) != 0
                                    && (flags & TCP_FLAG_ACK) != 0
                                    && (flags & TCP_FLAG_RST) == 0
                                    && server_ack == expected_ack
                                {
                                    return Some(complete_syn_ack_handshake(
                                        p, pkt_buf, recv_len, tcp_start,
                                    ));
                                }
                                if is_valid_rfc5961_syn_sent_rst(flags, server_ack, expected_ack) {
                                    crate::serial_log(
                                        b"[NET] TCP connect: received verified RST (refused)\r\n",
                                    );
                                    return Some(-111);
                                }
                                // Drop blind/spoofed RST or out-of-window ACK on SYN_SENT per RFC 5961.
                            } else {
                                demux_or_count_non_target_frame(
                                    Some(p.idx),
                                    pkt_buf as usize,
                                    pkt_len,
                                    NET_PKT_ARP_REPLY,
                                );
                            }
                        }
                    } else {
                        demux_or_count_non_target_frame(
                            Some(p.idx),
                            pkt_buf as usize,
                            pkt_len,
                            NET_PKT_ARP_REPLY,
                        );
                    }
                }
            }
        }
        if retry_syn_after_arp {
            arp_retries += 1;
            qemu_yield_many(16);
            tcp_send_response(
                p.pkt_hdr_addr as i64,
                p.src_port as i64,
                p.dest_port as i64,
                p.isn as i64,
                0,
                2,
                0,
                0,
            );
            qemu_yield_many(16);
            polls = 0;
            #[cfg(not(test))]
            {
                deadline_ns =
                    crate::pthread::read_clock_nanos(1).saturating_add(SYN_ATTEMPT_TIMEOUT_NS);
            }
            continue;
        }
        polls += 1;
        if polls > p.limit {
            return None;
        }
    }
}

#[inline]
pub(crate) fn strip_trailing_cr(line: &[u8]) -> &[u8] {
    match line.strip_suffix(b"\r") {
        Some(trimmed) => trimmed,
        None => line,
    }
}

#[inline]
pub(crate) fn try_reserve_net_vec(buf: &mut alloc::vec::Vec<u8>, cap: usize) -> Option<()> {
    match buf.try_reserve_exact(cap) {
        Ok(()) => Some(()),
        Err(_oom) => {
            if crate::is_serial_verbose() {
                crate::serial_log(b"[NET] Vec try_reserve_exact failed (OOM)\r\n");
            }
            None
        }
    }
}

pub(crate) unsafe fn kernel_tcp_connect(fd: i32, dest_ip: [u8; 4], dest_port: u16) -> i32 {
    let idx = (fd - KERNEL_FD_BASE) as usize;
    if idx >= KERN_MAX_SOCKETS {
        return -9;
    }
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;

    let mut isn_bytes = [0u8; 4];
    crate::file_io::fill_prng_bytes(isn_bytes.as_mut_ptr(), isn_bytes.len());
    let _prev_ephemeral =
        EPHEMERAL_PORT_COUNTER.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let src_port: u16 = alloc_csprng_ephemeral_port();
    kern_write_u32(sk_base + 8, src_port as u32);
    kern_write_u32(sk_base, SOCK_STATE_BOUND);

    let pkt_hdr_addr = MEM_SOCKET_PKT_HDR + idx * KERN_SOCKET_PKT_HDR_SIZE;
    build_outbound_pkt_header(pkt_hdr_addr, dest_ip);

    let isn = u32::from_le_bytes(isn_bytes);
    register_syn_waiter(idx, dest_ip, dest_port, isn);

    crate::serial_write(b"[NET] TCP connect: sending SYN to ");
    let mut buf = [0u8; 10];
    for (i, &octet) in dest_ip.iter().enumerate() {
        if i > 0 {
            crate::serial_write(b".");
        }
        crate::serial_write(crate::format_u32(octet as u32, &mut buf));
    }
    crate::serial_write(b":");
    crate::serial_write(crate::format_u32(dest_port as u32, &mut buf));
    crate::serial_write(b"\r\n");

    #[cfg(test)]
    let poll_limits: [u64; 3] = [300_000, 900_000, 2_700_000];
    #[cfg(not(test))]
    let poll_limits: [u64; 3] = [10_000_000_000; 3];
    for (attempt, &limit) in poll_limits.iter().enumerate() {
        if attempt > 0 {
            crate::serial_write(b"[NET] TCP connect: SYN retransmit attempt ");
            let mut abuf = [0u8; 10];
            crate::serial_write(crate::format_u32((attempt + 1) as u32, &mut abuf));
            crate::serial_write(b"\r\n");
        }
        let params = SynAckAttemptParams {
            idx,
            sk_base,
            pkt_hdr_addr,
            src_port,
            dest_ip,
            dest_port,
            isn,
            limit,
        };
        if let Some(rc) = poll_tcp_syn_ack_attempt(&params) {
            unregister_syn_waiter(idx);
            return rc;
        }
    }

    unregister_syn_waiter(idx);
    crate::serial_write(b"[NET] TCP connect: timeout waiting for SYN-ACK after 3 attempts\r\n");
    -110
}

unsafe fn append_inbound_tcp_payload(
    idx: usize,
    payload_start: usize,
    tcp_payload_len: usize,
) -> usize {
    if SOCKET_RX_HEADS[idx] > 0 && SOCKET_RX_LENS[idx] + tcp_payload_len > KERN_SOCKET_RX_BUF_SIZE {
        let head = SOCKET_RX_HEADS[idx];
        let tail = SOCKET_RX_LENS[idx];
        let unread = tail.saturating_sub(head);
        if unread > 0 {
            core::ptr::copy(
                SOCKET_RX_BUFS[idx].as_ptr().add(head),
                SOCKET_RX_BUFS[idx].as_mut_ptr(),
                unread,
            );
        }
        SOCKET_RX_HEADS[idx] = 0;
        SOCKET_RX_LENS[idx] = unread;
    }
    let curr_rx = SOCKET_RX_LENS[idx];
    let copy_rx = tcp_payload_len.min(KERN_SOCKET_RX_BUF_SIZE.saturating_sub(curr_rx));
    if copy_rx > 0 {
        #[cfg(test)]
        let payload_ptr = map_kern_ptr_const(payload_start);
        #[cfg(not(test))]
        let payload_ptr = payload_start as *const u8;
        core::ptr::copy_nonoverlapping(
            payload_ptr,
            SOCKET_RX_BUFS[idx].as_mut_ptr().add(curr_rx),
            copy_rx,
        );
    }
    SOCKET_RX_LENS[idx] = curr_rx + copy_rx;
    kern_write_u32(
        MEM_SOCKET_RX_LEN + idx * 4,
        SOCKET_RX_LENS[idx].saturating_sub(SOCKET_RX_HEADS[idx]) as u32,
    );
    copy_rx
}
pub(crate) unsafe fn kernel_send_tcp_ack(idx: usize) {
    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    let our_port = kern_read_u32(sk_base + 8) as i64;
    let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
    let our_seq = kern_read_u32(conn_base + 4) as i64;
    let peer_seq = kern_read_u32(conn_base + 8) as i64;
    let peer_port = kern_read_u32(conn_base + 12) as i64;
    let pkt_hdr = (MEM_SOCKET_PKT_HDR + idx * KERN_SOCKET_PKT_HDR_SIZE) as i64;
    E1000_TX_PKTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    E1000_TX_BYTES.fetch_add(54, core::sync::atomic::Ordering::Relaxed);
    tcp_send_response(pkt_hdr, our_port, peer_port, our_seq, peer_seq, 0x10, 0, 0);
}

pub(crate) static TCP_DROPPED_MALFORMED_PKTS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundTcpDropError {
    InvalidSocket,
    FrameTooShort,
    BadIpv4Header,
    BadIpv4Checksum,
    BadTcpHeader,
    BadTcpChecksum,
    TotalLengthExceedsFrame,
    PeerTupleMismatch,
    SpoofedReset,
}

fn reject_inbound_tcp<T>(err: InboundTcpDropError) -> Result<T, InboundTcpDropError> {
    TCP_DROPPED_MALFORMED_PKTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    Err(err)
}

unsafe fn validate_inbound_tcp_frame_bounds(
    idx: usize,
    recv_len: usize,
    ip_start: usize,
    ip_ihl: usize,
    tcp_start: usize,
) -> Result<(usize, usize), InboundTcpDropError> {
    if idx >= KERN_MAX_SOCKETS {
        return reject_inbound_tcp(InboundTcpDropError::InvalidSocket);
    }
    if recv_len < 14 + 20 {
        return reject_inbound_tcp(InboundTcpDropError::FrameTooShort);
    }
    if (kern_read_u8(ip_start) >> 4) != 4 || ip_ihl < 20 {
        return reject_inbound_tcp(InboundTcpDropError::BadIpv4Header);
    }
    if ip_start.checked_add(ip_ihl) != Some(tcp_start) {
        return reject_inbound_tcp(InboundTcpDropError::BadIpv4Header);
    }
    let Some(min_tcp_frame) = 14usize.checked_add(ip_ihl).and_then(|v| v.checked_add(20)) else {
        return reject_inbound_tcp(InboundTcpDropError::BadIpv4Header);
    };
    if min_tcp_frame > recv_len {
        return reject_inbound_tcp(InboundTcpDropError::FrameTooShort);
    }
    let tcp_data_offset = ((kern_read_u8(tcp_start + 12) >> 4) as usize) * 4;
    if tcp_data_offset < 20 {
        return reject_inbound_tcp(InboundTcpDropError::BadTcpHeader);
    }
    let Some(hdr_sum) = ip_ihl.checked_add(tcp_data_offset) else {
        return reject_inbound_tcp(InboundTcpDropError::BadTcpHeader);
    };
    let ip_total =
        ((kern_read_u8(ip_start + 2) as usize) << 8) | (kern_read_u8(ip_start + 3) as usize);
    if ip_total < hdr_sum {
        return reject_inbound_tcp(InboundTcpDropError::BadIpv4Header);
    }
    let Some(frame_end) = 14usize.checked_add(ip_total) else {
        return reject_inbound_tcp(InboundTcpDropError::TotalLengthExceedsFrame);
    };
    if frame_end > recv_len {
        return reject_inbound_tcp(InboundTcpDropError::TotalLengthExceedsFrame);
    }
    if !verify_ipv4_header_checksum(ip_start, ip_ihl) {
        return reject_inbound_tcp(InboundTcpDropError::BadIpv4Checksum);
    }
    if !verify_tcp_checksum(ip_start, tcp_start, ip_total - ip_ihl) {
        return reject_inbound_tcp(InboundTcpDropError::BadTcpChecksum);
    }
    Ok((tcp_data_offset, ip_total - hdr_sum))
}

/// Process an inbound IPv4 TCP segment for socket `idx`, validating `recv_len >= 14 + 20`,
/// `ip_hdr_len >= 20`, `tcp_hdr_len >= 20`, `ip_total >= ip_hdr_len + tcp_hdr_len`, and
/// `14 + ip_total <= recv_len` before computing `tcp_payload_len`.
pub(crate) unsafe fn kernel_buffer_inbound_tcp_opts(
    idx: usize,
    recv_len: usize,
    ip_start: usize,
    ip_ihl: usize,
    tcp_start: usize,
    send_ack: bool,
) -> Result<bool, InboundTcpDropError> {
    let (tcp_data_offset, tcp_payload_len) =
        validate_inbound_tcp_frame_bounds(idx, recv_len, ip_start, ip_ihl, tcp_start)?;

    let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
    let our_port = kern_read_u32(sk_base + 8) as i64;
    let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
    let our_seq = kern_read_u32(conn_base + 4) as i64;
    let expected_seq = kern_read_u32(conn_base + 8);
    let peer_port = kern_read_u32(conn_base + 12) as i64;
    let peer_ip = SOCKET_PEER_IPS[idx];
    let ip_src = [
        kern_read_u8(ip_start + 12),
        kern_read_u8(ip_start + 13),
        kern_read_u8(ip_start + 14),
        kern_read_u8(ip_start + 15),
    ];
    let tcp_src = ((kern_read_u8(tcp_start) as u16) << 8) | (kern_read_u8(tcp_start + 1) as u16);
    let tcp_dst =
        ((kern_read_u8(tcp_start + 2) as u16) << 8) | (kern_read_u8(tcp_start + 3) as u16);
    if tcp_src != (peer_port as u16)
        || tcp_dst != (our_port as u16)
        || (peer_ip != [0, 0, 0, 0] && ip_src != peer_ip)
    {
        return reject_inbound_tcp(InboundTcpDropError::PeerTupleMismatch);
    }
    let pkt_hdr = (MEM_SOCKET_PKT_HDR + idx * KERN_SOCKET_PKT_HDR_SIZE) as i64;

    let flags = kern_read_u8(tcp_start + 13);
    let has_fin = flags & TCP_FLAG_FIN != 0;
    let pkt_seq = ((kern_read_u8(tcp_start + 4) as u32) << 24)
        | ((kern_read_u8(tcp_start + 5) as u32) << 16)
        | ((kern_read_u8(tcp_start + 6) as u32) << 8)
        | (kern_read_u8(tcp_start + 7) as u32);
    let pkt_ack = ((kern_read_u8(tcp_start + 8) as u32) << 24)
        | ((kern_read_u8(tcp_start + 9) as u32) << 16)
        | ((kern_read_u8(tcp_start + 10) as u32) << 8)
        | (kern_read_u8(tcp_start + 11) as u32);

    if (flags & TCP_FLAG_RST) != 0 {
        let unread = SOCKET_RX_LENS[idx].saturating_sub(SOCKET_RX_HEADS[idx]);
        let rcv_wnd = KERN_SOCKET_RX_BUF_SIZE.saturating_sub(unread) as u32;
        return match classify_rfc5961_established_rst(
            flags,
            pkt_seq,
            pkt_ack,
            expected_seq,
            rcv_wnd,
            our_seq as u32,
        ) {
            RstDisposition::AcceptReset => {
                SOCKET_RST_RECEIVED[idx] = true;
                kern_write_u32(sk_base, SOCK_STATE_CLOSED);
                Ok(false)
            }
            RstDisposition::ChallengeAck => {
                kernel_send_tcp_ack(idx);
                reject_inbound_tcp(InboundTcpDropError::SpoofedReset)
            }
            RstDisposition::Drop => reject_inbound_tcp(InboundTcpDropError::SpoofedReset),
        };
    }

    if tcp_payload_len == 0 && !has_fin {
        return Ok(false);
    }

    if pkt_seq != expected_seq {
        E1000_TX_PKTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        E1000_TX_BYTES.fetch_add(54, core::sync::atomic::Ordering::Relaxed);
        tcp_send_response(
            pkt_hdr,
            our_port,
            peer_port,
            our_seq,
            expected_seq as i64,
            0x10,
            0,
            0,
        );
        return Ok(false);
    }

    let copy_rx = append_inbound_tcp_payload(idx, tcp_start + tcp_data_offset, tcp_payload_len);
    E1000_RX_PKTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    E1000_RX_BYTES.fetch_add((copy_rx + 54) as u64, core::sync::atomic::Ordering::Relaxed);

    let fin_accepted = has_fin && copy_rx == tcp_payload_len;
    let fin_extra: u32 = if fin_accepted { 1 } else { 0 };
    let new_peer_seq = expected_seq
        .wrapping_add(copy_rx as u32)
        .wrapping_add(fin_extra);
    kern_write_u32(conn_base + 8, new_peer_seq);

    if fin_accepted {
        SOCKET_FIN_RECEIVED[idx] = true;
    }

    if send_ack || fin_accepted {
        E1000_TX_PKTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        E1000_TX_BYTES.fetch_add(54, core::sync::atomic::Ordering::Relaxed);
        tcp_send_response(
            pkt_hdr,
            our_port,
            peer_port,
            our_seq,
            new_peer_seq as i64,
            0x10,
            0,
            0,
        );
        return Ok(false);
    }
    Ok(true)
}

mod net_sync;
pub(crate) use net_sync::*;

mod net_rx_demux;
pub use net_rx_demux::*;

mod net_api_security;
pub(crate) use net_api_security::*;

mod net_kernel_tcp;
pub use net_kernel_tcp::*;

mod net_listen;
pub use net_listen::*;

mod net_vnet;
pub use net_vnet::*;

mod net_posix;
pub use net_posix::*;

mod net_addrinfo;
pub use net_addrinfo::*;

mod net_dns;
pub use net_dns::*;

mod net_dhcp;
pub use net_dhcp::*;

mod net_http_assets;
pub use net_http_assets::*;

mod net_cookies;
pub use net_cookies::*;
pub use net_sync::{
    hr_cookie_jar_clear_partition, hr_cookie_jar_count_partition, hr_cookie_jar_set_script_cookie,
    hr_http_request, hr_http_request_partitioned, hr_net_copy_last_error,
};

mod net_avf_bridge;
pub(crate) mod net_http_pool;

mod net_http_fetch;
pub use net_http_fetch::*;

mod net_http_subresources;
pub use net_http_subresources::*;

#[cfg(test)]
mod net_posix_tests;
#[cfg(test)]
mod net_tests;
#[cfg(test)]
mod net_tests_crypto;
#[cfg(test)]
mod net_tests_f2;
#[cfg(test)]
mod net_tests_r5;
#[cfg(test)]
mod net_tests_security;
