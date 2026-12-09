//! 🌐 Host OS Networking FFI Bridge (HOST-02)
//!
//! Provides a real Linux POSIX UDP / loopback socket network bridge for HR-OS.
//! Enables running HR-OS network protocols (Ethernet, IPv4, ARP, ICMP, TCP, UDP, HTTP)
//! directly against real host OS sockets without QEMU or hardware emulation.

use std::{
    collections::VecDeque,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{OnceLock, RwLock},
};

use hr_lang::{
    interpreter::value::Value,
    stdlib::rust_bridge::{self, sim_read_bytes, sim_write_bytes},
};

/// Maximum transmission unit / buffer size for host network packets.
pub const HOST_NET_MTU: usize = 2048;

/// Internal state of the Host Network driver bridge.
pub struct HostNetState {
    pub socket: Option<UdpSocket>,
    pub local_addr: Option<SocketAddr>,
    pub peer_addr: Option<SocketAddr>,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    /// Loopback buffer for direct test packet injection/eavesdropping
    pub loopback_queue: VecDeque<Vec<u8>>,
}

impl Default for HostNetState {
    fn default() -> Self {
        Self::new()
    }
}

impl HostNetState {
    pub const fn new() -> Self {
        Self {
            socket: None,
            local_addr: None,
            peer_addr: None,
            tx_packets: 0,
            rx_packets: 0,
            tx_bytes: 0,
            rx_bytes: 0,
            loopback_queue: VecDeque::new(),
        }
    }
}

static HOST_NET: OnceLock<RwLock<HostNetState>> = OnceLock::new();

fn host_net() -> &'static RwLock<HostNetState> {
    HOST_NET.get_or_init(|| RwLock::new(HostNetState::new()))
}

/// Helper to read a byte from interpreter memory, respecting either custom
/// test bridge registrations or the default SIM_MEMORY.
fn read_mem_byte(addr: i64) -> u8 {
    if let Some(Ok(Value::Int(b))) = rust_bridge::call("hr_memory_read_u8", vec![Value::Int(addr)])
    {
        (b & 0xFF) as u8
    } else {
        sim_read_bytes(addr, 1) as u8
    }
}

/// Helper to write a byte into interpreter memory.
fn write_mem_byte(addr: i64, val: u8) {
    if rust_bridge::is_registered("hr_memory_write_u8") {
        if let Some(Err(e)) = rust_bridge::call(
            "hr_memory_write_u8",
            vec![Value::Int(addr), Value::Int(val as i64)],
        ) {
            eprintln!("[host_net] hr_memory_write_u8 failed at {addr:#x}: {e}");
        }
    } else {
        sim_write_bytes(addr, val as i64, 1);
    }
}

/// Public API for host networking management from Rust tests and runtime.
pub struct HostNetBridge;

impl HostNetBridge {
    /// Initializes host network socket.
    ///
    /// If `bind_port` is 0, an ephemeral loopback port is chosen.
    /// If `peer_port` is `Some(p)`, the peer is set to `127.0.0.1:p`.
    pub fn init(bind_port: u16, peer_port: Option<u16>) -> io::Result<u16> {
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bind_port);
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_nonblocking(true)?;
        let local_addr = socket.local_addr()?;

        let peer_addr = peer_port.map(|p| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p));

        let mut guard = host_net().write().unwrap();
        guard.socket = Some(socket);
        guard.local_addr = Some(local_addr);
        guard.peer_addr = peer_addr;
        guard.loopback_queue.clear();
        guard.tx_packets = 0;
        guard.rx_packets = 0;
        guard.tx_bytes = 0;
        guard.rx_bytes = 0;

        Ok(local_addr.port())
    }

    /// Sets the target destination address for outgoing packets.
    pub fn set_peer(addr: SocketAddr) {
        let mut guard = host_net().write().unwrap();
        guard.peer_addr = Some(addr);
    }

    /// Sets the target destination port on loopback (127.0.0.1).
    pub fn set_peer_port(port: u16) {
        Self::set_peer(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }

    /// Returns the local bound port.
    pub fn get_local_port() -> Option<u16> {
        host_net().read().unwrap().local_addr.map(|a| a.port())
    }

    /// Injects a packet directly into the HostNet driver receive queue.
    pub fn inject_packet(packet: &[u8]) {
        let mut guard = host_net().write().unwrap();
        guard.loopback_queue.push_back(packet.to_vec());
    }

    /// Checks if a packet is available to be received.
    pub fn poll_readable() -> bool {
        let guard = host_net().read().unwrap();
        if !guard.loopback_queue.is_empty() {
            return true;
        }
        if let Some(socket) = &guard.socket {
            let mut buf = [0u8; 1];
            match socket.peek_from(&mut buf) {
                Ok(_) => true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
                Err(err) => {
                    eprintln!("warning: host net peek_from failed: {err}");
                    false
                }
            }
        } else {
            false
        }
    }

    /// Receives a raw packet into a buffer, returning bytes read.
    pub fn recv_raw(buf: &mut [u8]) -> io::Result<usize> {
        let mut guard = host_net().write().unwrap();
        if let Some(pkt) = guard.loopback_queue.pop_front() {
            let len = pkt.len().min(buf.len());
            buf[..len].copy_from_slice(&pkt[..len]);
            guard.rx_packets += 1;
            guard.rx_bytes += len as u64;
            return Ok(len);
        }

        if let Some(socket) = &guard.socket {
            match socket.recv_from(buf) {
                Ok((len, sender)) => {
                    if guard.peer_addr.is_none() {
                        guard.peer_addr = Some(sender);
                    }
                    guard.rx_packets += 1;
                    guard.rx_bytes += len as u64;
                    Ok(len)
                }
                Err(e) => Err(e),
            }
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "HostNet bridge socket not initialized",
            ))
        }
    }

    /// Returns statistics: (tx_packets, rx_packets, tx_bytes, rx_bytes).
    pub fn get_stats() -> (u64, u64, u64, u64) {
        let guard = host_net().read().unwrap();
        (
            guard.tx_packets,
            guard.rx_packets,
            guard.tx_bytes,
            guard.rx_bytes,
        )
    }

    /// Resets the host network bridge state and closes any open sockets.
    pub fn reset() {
        let mut guard = host_net().write().unwrap();
        guard.socket = None;
        guard.local_addr = None;
        guard.peer_addr = None;
        guard.tx_packets = 0;
        guard.rx_packets = 0;
        guard.tx_bytes = 0;
        guard.rx_bytes = 0;
        guard.loopback_queue.clear();
    }
}

// ═══════════════════════════════════════════════════════════════════
// Built-in HR-Lang Bridge Functions
// ═══════════════════════════════════════════════════════════════════

/// `hr_host_net_init(port)` or `hr_host_net_init()`
///
/// Binds a Linux POSIX UDP socket on loopback (`127.0.0.1:port`).
/// If `port` is 0, an ephemeral port is selected.
/// Returns 1 on success (or port number).
pub fn builtin_hr_host_net_init(args: Vec<Value>) -> Result<Value, String> {
    let port = if let Some(Value::Int(p)) = args.first() {
        if *p < 0 || *p > 65535 {
            return Err(format!("💥 hr_host_net_init port out of range: {p}"));
        }
        *p as u16
    } else {
        0
    };

    let peer_port = if let Some(Value::Int(p)) = args.get(1) {
        if *p > 0 && *p <= 65535 {
            Some(*p as u16)
        } else {
            None
        }
    } else {
        None
    };

    match HostNetBridge::init(port, peer_port) {
        Ok(bound_port) => Ok(Value::Int(bound_port as i64)),
        Err(e) => Err(format!("💥 hr_host_net_init failed: {e}")),
    }
}

/// `hr_host_net_send(pkt_addr, pkt_len)`
///
/// Reads `pkt_len` bytes from interpreter memory starting at `pkt_addr`
/// and transmits them via the host Linux POSIX UDP socket / loopback.
/// Returns number of bytes sent.
pub fn builtin_hr_host_net_send(args: Vec<Value>) -> Result<Value, String> {
    if args.len() < 2 {
        return Err(format!(
            "💥 hr_host_net_send expects at least 2 arguments (pkt_addr, pkt_len), got {}",
            args.len()
        ));
    }

    let (pkt_addr, pkt_len) = match (&args[0], &args[1]) {
        (Value::Int(addr), Value::Int(len)) => {
            if *addr < 0 || *len < 0 || (*len as usize) > HOST_NET_MTU * 32 {
                return Err(format!(
                    "💥 hr_host_net_send invalid address ({addr}) or packet length ({len})"
                ));
            }
            (*addr, *len as usize)
        }
        _ => return Err("💥 hr_host_net_send expects (int, int)".to_string()),
    };

    if pkt_len == 0 {
        return Ok(Value::Int(0));
    }

    let mut buf = Vec::with_capacity(pkt_len);
    for i in 0..pkt_len {
        let Some(cur_addr) = pkt_addr.checked_add(i as i64) else {
            return Err("💥 hr_host_net_send address overflow".to_string());
        };
        buf.push(read_mem_byte(cur_addr));
    }

    let mut guard = host_net().write().unwrap();
    guard.tx_packets += 1;
    guard.tx_bytes += pkt_len as u64;

    if let (Some(socket), Some(peer)) = (&guard.socket, &guard.peer_addr) {
        match socket.send_to(&buf, peer) {
            Ok(sent) => Ok(Value::Int(sent as i64)),
            Err(e) => Err(format!("💥 hr_host_net_send failed: {e}")),
        }
    } else if let Some(socket) = &guard.socket {
        if let Some(local) = guard.local_addr {
            match socket.send_to(&buf, local) {
                Ok(sent) => Ok(Value::Int(sent as i64)),
                Err(e) => Err(format!("💥 hr_host_net_send fallback failed: {e}")),
            }
        } else {
            // Store in internal loopback queue if no peer
            guard.loopback_queue.push_back(buf);
            Ok(Value::Int(pkt_len as i64))
        }
    } else {
        // Socket not initialized — store in loopback queue
        guard.loopback_queue.push_back(buf);
        Ok(Value::Int(pkt_len as i64))
    }
}

/// `hr_host_net_recv(out_buf_addr)`
///
/// Non-blocking reception of a packet from the host Linux POSIX UDP socket.
/// If a packet is available, writes bytes to interpreter memory at `out_buf_addr`
/// and returns the packet length in bytes. Returns 0 if no packet is ready.
pub fn builtin_hr_host_net_recv(args: Vec<Value>) -> Result<Value, String> {
    if args.is_empty() {
        return Err("💥 hr_host_net_recv expects at least 1 argument (out_buf_addr)".to_string());
    }

    let out_buf_addr = match &args[0] {
        Value::Int(addr) if *addr >= 0 => *addr,
        Value::Int(addr) => {
            return Err(format!("💥 hr_host_net_recv negative out_buf_addr: {addr}"))
        }
        _ => return Err("💥 hr_host_net_recv expects int out_buf_addr".to_string()),
    };

    let mut guard = host_net().write().unwrap();

    // Check injected loopback queue first
    if let Some(pkt) = guard.loopback_queue.pop_front() {
        for (i, &byte) in pkt.iter().enumerate() {
            write_mem_byte(out_buf_addr + i as i64, byte);
        }
        guard.rx_packets += 1;
        guard.rx_bytes += pkt.len() as u64;
        return Ok(Value::Int(pkt.len() as i64));
    }

    // Try reading from real POSIX socket
    if let Some(socket) = &guard.socket {
        let mut buf = [0u8; HOST_NET_MTU];
        match socket.recv_from(&mut buf) {
            Ok((len, sender)) => {
                if guard.peer_addr.is_none() {
                    guard.peer_addr = Some(sender);
                }
                for (i, &byte) in buf[..len].iter().enumerate() {
                    write_mem_byte(out_buf_addr + i as i64, byte);
                }
                guard.rx_packets += 1;
                guard.rx_bytes += len as u64;
                Ok(Value::Int(len as i64))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Value::Int(0)),
            Err(e) => Err(format!("💥 hr_host_net_recv failed: {e}")),
        }
    } else {
        Ok(Value::Int(0))
    }
}

/// `hr_host_net_poll()`
///
/// Checks whether a packet is ready to be received without blocking.
/// Returns 1 if ready, 0 otherwise.
pub fn builtin_hr_host_net_poll(_args: Vec<Value>) -> Result<Value, String> {
    let ready = HostNetBridge::poll_readable();
    Ok(Value::Int(if ready { 1 } else { 0 }))
}

/// `hr_host_net_get_port()`
///
/// Returns the currently bound local host UDP port, or 0 if not bound.
pub fn builtin_hr_host_net_get_port(_args: Vec<Value>) -> Result<Value, String> {
    const UNBOUND_PORT: u16 = 0;
    let port = match HostNetBridge::get_local_port() {
        Some(p) => p,
        None => UNBOUND_PORT,
    };
    Ok(Value::Int(port as i64))
}

/// `hr_host_net_set_peer(port)`
///
/// Sets destination peer port on loopback.
pub fn builtin_hr_host_net_set_peer(args: Vec<Value>) -> Result<Value, String> {
    if let Some(Value::Int(p)) = args.first() {
        if *p < 0 || *p > 65535 {
            return Err(format!("💥 hr_host_net_set_peer port out of range: {p}"));
        }
        HostNetBridge::set_peer_port(*p as u16);
        Ok(Value::Int(1))
    } else {
        Err("💥 hr_host_net_set_peer expects int port".to_string())
    }
}

/// `hr_host_net_get_stats(tx_out_addr, rx_out_addr)`
///
/// Writes total transmitted and received packet counts to memory.
pub fn builtin_hr_host_net_get_stats(args: Vec<Value>) -> Result<Value, String> {
    if args.len() < 2 {
        return Err("💥 hr_host_net_get_stats expects 2 address arguments".to_string());
    }
    let (tx_addr, rx_addr) = match (&args[0], &args[1]) {
        (Value::Int(t), Value::Int(r)) => (*t, *r),
        _ => return Err("💥 hr_host_net_get_stats expects (int, int)".to_string()),
    };
    let (tx_pkts, rx_pkts, _, _) = HostNetBridge::get_stats();

    for i in 0..4 {
        write_mem_byte(tx_addr + i, ((tx_pkts >> (i * 8)) & 0xFF) as u8);
        write_mem_byte(rx_addr + i, ((rx_pkts >> (i * 8)) & 0xFF) as u8);
    }
    Ok(Value::Int(0))
}

/// `hr_host_net_reset()`
///
/// Resets host network driver state.
pub fn builtin_hr_host_net_reset(_args: Vec<Value>) -> Result<Value, String> {
    HostNetBridge::reset();
    Ok(Value::Int(0))
}

/// Registers all host networking bridge functions into the global Rust bridge.
pub fn register_host_net_bridge() {
    rust_bridge::register("hr_host_net_init", builtin_hr_host_net_init);
    rust_bridge::register("hr_host_net_send", builtin_hr_host_net_send);
    rust_bridge::register("hr_host_net_recv", builtin_hr_host_net_recv);
    rust_bridge::register("hr_host_net_poll", builtin_hr_host_net_poll);
    rust_bridge::register("hr_host_net_get_port", builtin_hr_host_net_get_port);
    rust_bridge::register("hr_host_net_set_peer", builtin_hr_host_net_set_peer);
    rust_bridge::register("hr_host_net_get_stats", builtin_hr_host_net_get_stats);
    rust_bridge::register("hr_host_net_reset", builtin_hr_host_net_reset);
}
