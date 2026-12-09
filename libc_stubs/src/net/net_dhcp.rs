//! RFC 2131 DHCPv4 Client (`DISCOVER` / `OFFER` / `REQUEST` / `ACK`) for `libc_stubs`.

use super::*;

pub const DHCP_MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
pub const DHCP_MSG_DISCOVER: u8 = 1;
pub const DHCP_MSG_OFFER: u8 = 2;
pub const DHCP_MSG_REQUEST: u8 = 3;
pub const DHCP_MSG_ACK: u8 = 5;
pub const DHCP_CLIENT_PORT: u16 = 68;
pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_MAX_RETRIES: usize = 3;
pub const DHCP_BASE_POLL_STEPS: usize = 8;
pub const MSG_DONTWAIT_FLAG: i32 = 0x40;

#[cfg(test)]
static DHCP_DROP_FIRST_ATTEMPTS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

static mut ACTIVE_DHCP_LEASE: Option<DhcpLease> = None;
#[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
static DHCP_INIT_ATTEMPTED: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn active_dhcp_lease() -> Option<DhcpLease> {
    let _lease_lock = lock_dhcp_lease();
    ACTIVE_DHCP_LEASE
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub msg_type: u8,
    pub xid: u32,
    pub yiaddr: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub router: [u8; 4],
    pub dns_server: [u8; 4],
    pub server_id: [u8; 4],
    pub lease_seconds: u32,
}

/// Builds an RFC 2131 DHCPv4 client packet (`DISCOVER` or `REQUEST`) in `out`,
/// returning the total packet length in bytes.
pub fn build_dhcp_packet(
    msg_type: u8,
    xid: u32,
    mac: &[u8; 6],
    requested_ip: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
    out: &mut [u8],
) -> usize {
    if out.len() < 264 {
        return 0;
    }
    out[..240].fill(0);
    out[0] = 1; // BOOTREQUEST
    out[1] = 1; // Ethernet (10Mb)
    out[2] = 6; // Hardware address length
    out[3] = 0; // Hops
    out[4..8].copy_from_slice(&xid.to_be_bytes());
    out[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // Broadcast flag
    out[28..34].copy_from_slice(mac);
    out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    let mut pos = 240usize;
    out[pos..pos + 3].copy_from_slice(&[53, 1, msg_type]);
    pos += 3;
    if let Some(ip) = requested_ip {
        out[pos..pos + 2].copy_from_slice(&[50, 4]);
        out[pos + 2..pos + 6].copy_from_slice(&ip);
        pos += 6;
    }
    if let Some(sid) = server_id {
        out[pos..pos + 2].copy_from_slice(&[54, 4]);
        out[pos + 2..pos + 6].copy_from_slice(&sid);
        pos += 6;
    }
    out[pos..pos + 6].copy_from_slice(&[55, 3, 1, 3, 6, 255]);
    pos + 6
}

/// Builds a DHCPDISCOVER packet in `out`.
pub fn build_dhcp_discover(xid: u32, mac: &[u8; 6], out: &mut [u8]) -> usize {
    build_dhcp_packet(DHCP_MSG_DISCOVER, xid, mac, None, None, out)
}

/// Builds a DHCPREQUEST packet in `out`.
pub fn build_dhcp_request(
    xid: u32,
    mac: &[u8; 6],
    requested_ip: [u8; 4],
    server_id: [u8; 4],
    out: &mut [u8],
) -> usize {
    build_dhcp_packet(
        DHCP_MSG_REQUEST,
        xid,
        mac,
        Some(requested_ip),
        Some(server_id),
        out,
    )
}

/// Parses an RFC 2131 DHCPv4 server reply (`OFFER` or `ACK`), verifying `op == BOOTREPLY`,
/// Ethernet `htype == 1`, `hlen == 6`, `xid == expected_xid`, and `chaddr == expected_mac`.
pub fn parse_dhcp_packet_for_mac(
    pkt: &[u8],
    expected_xid: u32,
    expected_mac: &[u8; 6],
) -> Option<DhcpLease> {
    if pkt.len() < 240
        || pkt[0] != 2
        || pkt[1] != 1
        || pkt[2] != 6
        || pkt[236..240] != DHCP_MAGIC_COOKIE
    {
        return None;
    }
    let xid = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if xid != expected_xid {
        return None;
    }
    // Verify client hardware address (`chaddr`, RFC 2131 offset 28..44) matches our NIC MAC.
    if &pkt[28..34] != expected_mac || pkt[34..44] != [0u8; 10] {
        return None;
    }
    let yiaddr = [pkt[16], pkt[17], pkt[18], pkt[19]];
    let (mut msg_type, mut lease_seconds) = (0u8, 0u32);
    let (mut subnet_mask, mut router, mut dns_server, mut server_id) =
        ([0u8; 4], [0u8; 4], [0u8; 4], [0u8; 4]);
    let mut pos = 240usize;
    while pos < pkt.len() {
        let code = pkt[pos];
        if code == 0 {
            pos += 1;
            continue;
        }
        if code == 255 || pos + 2 > pkt.len() {
            break;
        }
        let opt_len = pkt[pos + 1] as usize;
        let (val_start, val_end) = (pos + 2, pos + 2 + opt_len);
        if val_end > pkt.len() {
            break;
        }
        let val = &pkt[val_start..val_end];
        match code {
            53 if opt_len >= 1 => msg_type = val[0],
            1 if opt_len >= 4 => subnet_mask.copy_from_slice(&val[..4]),
            3 if opt_len >= 4 => router.copy_from_slice(&val[..4]),
            6 if opt_len >= 4 => dns_server.copy_from_slice(&val[..4]),
            54 if opt_len >= 4 => server_id.copy_from_slice(&val[..4]),
            51 if opt_len >= 4 => {
                lease_seconds = u32::from_be_bytes([val[0], val[1], val[2], val[3]])
            }
            _ => {}
        }
        pos = val_end;
    }
    (msg_type == DHCP_MSG_OFFER || msg_type == DHCP_MSG_ACK).then_some(DhcpLease {
        msg_type,
        xid,
        yiaddr,
        subnet_mask,
        router,
        dns_server,
        server_id,
        lease_seconds,
    })
}

/// Parses an RFC 2131 DHCPv4 server reply (`OFFER` or `ACK`) matching `OUR_MAC` and `expected_xid`.
pub fn parse_dhcp_packet(pkt: &[u8], expected_xid: u32) -> Option<DhcpLease> {
    parse_dhcp_packet_for_mac(pkt, expected_xid, &OUR_MAC)
}

/// Alias for `parse_dhcp_packet` validating `DHCPOFFER` or `DHCPACK` replies.
pub fn parse_dhcp_offer_or_ack(pkt: &[u8], expected_xid: u32) -> Option<DhcpLease> {
    parse_dhcp_packet(pkt, expected_xid)
}

/// Encodes an RFC 2131 `BOOTREPLY` (`DHCPOFFER` or `DHCPACK`) packet carrying `chaddr = client_mac`.
pub fn encode_dhcp_server_reply_for_mac(msg_type: u8, xid: u32, client_mac: &[u8; 6]) -> [u8; 300] {
    let mut pkt = [0u8; 300];
    pkt[0..3].copy_from_slice(&[2, 1, 6]);
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[16..20].copy_from_slice(&OUR_IP);
    pkt[28..34].copy_from_slice(client_mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    let mut p = 240usize;
    pkt[p..p + 4].copy_from_slice(&[53, 1, msg_type, 0]);
    p += 4;
    for (code, ip) in [
        (1u8, [255, 255, 255, 0]),
        (3, [10, 0, 2, 2]),
        (6, DNS_SERVER_IP),
        (54, [10, 0, 2, 2]),
        (51, 86_400u32.to_be_bytes()),
    ] {
        pkt[p..p + 2].copy_from_slice(&[code, 4]);
        pkt[p + 2..p + 6].copy_from_slice(&ip);
        p += 6;
    }
    pkt[p] = 255;
    pkt
}

/// Encodes an RFC 2131 `BOOTREPLY` (`DHCPOFFER` or `DHCPACK`) packet addressed to `OUR_MAC`.
pub fn encode_dhcp_server_reply(msg_type: u8, xid: u32) -> [u8; 300] {
    encode_dhcp_server_reply_for_mac(msg_type, xid, &OUR_MAC)
}

unsafe fn udp_dhcp_exchange_step(_sock: i32, _xid: u32, _mac: &[u8; 6], _reply_type: u8) {
    #[cfg(test)]
    {
        let drop_rem = DHCP_DROP_FIRST_ATTEMPTS.load(core::sync::atomic::Ordering::SeqCst);
        if drop_rem > 0 {
            DHCP_DROP_FIRST_ATTEMPTS.store(drop_rem - 1, core::sync::atomic::Ordering::SeqCst);
            return;
        }
        if (KERNEL_FD_BASE..=KERNEL_FD_MAX).contains(&_sock) {
            let idx = (_sock - KERNEL_FD_BASE) as usize;
            let reply = encode_dhcp_server_reply_for_mac(_reply_type, _xid, _mac);
            SOCKET_RX_BUFS[idx][..reply.len()].copy_from_slice(&reply);
            SOCKET_RX_HEADS[idx] = 0;
            SOCKET_RX_LENS[idx] = reply.len();
            SOCKET_PEER_IPS[idx] = [10, 0, 2, 2];
            let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
            kern_write_u32(conn_base + 12, u32::from(DHCP_SERVER_PORT));
            kern_write_u32(MEM_SOCKET_RX_LEN + idx * 4, reply.len() as u32);
        }
    }
    #[cfg(not(test))]
    {
        qemu_yield_many(16);
    }
}

unsafe fn close_dhcp_socket_checked(sock: i32) {
    if crate::file_io::close(sock) < 0 {
        crate::serial_log(b"[DHCP] close(sock) failed\r\n");
    }
}

unsafe fn poll_dhcp_reply_matching(
    sock: i32,
    xid: u32,
    expected_mac: &[u8; 6],
    expected_msg_type: u8,
    max_polls: usize,
) -> Option<DhcpLease> {
    let mut rx_buf = [0u8; 300];
    for _ in 0..max_polls {
        let mut peer_sa = sockaddr_in {
            sin_family: 0,
            sin_port: 0,
            sin_addr: 0,
            sin_zero: [0; 8],
        };
        let mut peer_len: u32 = core::mem::size_of::<sockaddr_in>() as u32;
        let n = crate::net::recvfrom(
            sock,
            rx_buf.as_mut_ptr(),
            rx_buf.len(),
            MSG_DONTWAIT_FLAG,
            &mut peer_sa as *mut sockaddr_in as *mut u8,
            &mut peer_len,
        );
        if n > 0 {
            // Strictly enforce RFC 2131 DHCPv4 server UDP source port 67 (never port 0 or unpriv).
            let src_port_ok =
                peer_sa.sin_family == 2 && u16::from_be(peer_sa.sin_port) == DHCP_SERVER_PORT;
            if src_port_ok {
                if let Some(lease) =
                    parse_dhcp_packet_for_mac(&rx_buf[..(n as usize)], xid, expected_mac)
                {
                    if lease.msg_type == expected_msg_type {
                        return Some(lease);
                    }
                }
            }
        }
        crate::pthread::sleep_yield();
    }
    None
}

/// Acquires an RFC 2131 DHCPv4 lease over a live UDP socket bound to `0.0.0.0:68` (`DHCP_CLIENT_PORT`).
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn dhcp_acquire_lease_via_udp(mac: &[u8; 6], xid: u32) -> Option<DhcpLease> {
    let sock = crate::net::socket(2, 2, 17);
    if sock < 0 {
        crate::serial_log(b"[DHCP] socket(AF_INET, SOCK_DGRAM) failed\r\n");
        return None;
    }
    let rcv_timeo: [i64; 2] = [0, 200_000];
    if crate::net::setsockopt(
        sock,
        SOL_SOCKET,
        SO_RCVTIMEO,
        rcv_timeo.as_ptr() as *const u8,
        core::mem::size_of_val(&rcv_timeo) as u32,
    ) < 0
    {
        crate::serial_log(b"[DHCP] setsockopt(SO_RCVTIMEO) failed\r\n");
        close_dhcp_socket_checked(sock);
        return None;
    }
    let bind_addr = sockaddr_in {
        sin_family: 2,
        sin_port: DHCP_CLIENT_PORT.to_be(),
        sin_addr: 0,
        sin_zero: [0; 8],
    };
    if crate::net::bind(sock, &bind_addr as *const _ as *const u8, 16) < 0 {
        crate::serial_log(b"[DHCP] bind(0.0.0.0:68) failed\r\n");
        close_dhcp_socket_checked(sock);
        return None;
    }

    let bcast_addr = sockaddr_in {
        sin_family: 2,
        sin_port: DHCP_SERVER_PORT.to_be(),
        sin_addr: 0xFFFF_FFFF,
        sin_zero: [0; 8],
    };
    let bcast_ptr = &bcast_addr as *const _ as *const u8;
    let mut tx_buf = [0u8; 300];
    let mut offer_opt: Option<DhcpLease> = None;
    for attempt in 0..DHCP_MAX_RETRIES {
        let disc_len = build_dhcp_discover(xid, mac, &mut tx_buf);
        if crate::net::sendto(sock, tx_buf.as_ptr(), disc_len, 0, bcast_ptr, 16)
            != disc_len as isize
        {
            crate::serial_log(b"[DHCP] sendto(DHCPDISCOVER) failed\r\n");
            continue;
        }
        udp_dhcp_exchange_step(sock, xid, mac, DHCP_MSG_OFFER);
        offer_opt = poll_dhcp_reply_matching(
            sock,
            xid,
            mac,
            DHCP_MSG_OFFER,
            DHCP_BASE_POLL_STEPS << attempt,
        );
        if offer_opt.is_some() {
            break;
        }
    }
    let Some(offer) = offer_opt else {
        close_dhcp_socket_checked(sock);
        return None;
    };

    for attempt in 0..DHCP_MAX_RETRIES {
        let req_len = build_dhcp_request(xid, mac, offer.yiaddr, offer.server_id, &mut tx_buf);
        if crate::net::sendto(sock, tx_buf.as_ptr(), req_len, 0, bcast_ptr, 16) != req_len as isize
        {
            crate::serial_log(b"[DHCP] sendto(DHCPREQUEST) failed\r\n");
            continue;
        }
        udp_dhcp_exchange_step(sock, xid, mac, DHCP_MSG_ACK);
        if let Some(lease) = poll_dhcp_reply_matching(
            sock,
            xid,
            mac,
            DHCP_MSG_ACK,
            DHCP_BASE_POLL_STEPS << attempt,
        ) {
            {
                let _lease_lock = lock_dhcp_lease();
                ACTIVE_DHCP_LEASE = Some(lease);
            }
            close_dhcp_socket_checked(sock);
            return Some(lease);
        }
    }
    close_dhcp_socket_checked(sock);
    None
}

/// Ensures DHCPv4 lease acquisition over UDP port 68 has been executed once with a CSPRNG XID.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
pub unsafe fn ensure_dhcp_lease_configured() -> Option<DhcpLease> {
    #[cfg(all(not(test), feature = "servo_user", target_arch = "aarch64"))]
    {
        return None;
    }
    #[cfg(not(all(not(test), feature = "servo_user", target_arch = "aarch64")))]
    {
        if !DHCP_INIT_ATTEMPTED.swap(true, core::sync::atomic::Ordering::SeqCst) {
            let mut xid_bytes = [0u8; 4];
            crate::file_io::fill_prng_bytes(xid_bytes.as_mut_ptr(), xid_bytes.len());
            let xid = u32::from_le_bytes(xid_bytes);
            if dhcp_acquire_lease_via_udp(&OUR_MAC, xid).is_none() {
                crate::serial_debug_log(b"[DHCP] using static fallback network parameters\r\n");
            }
        }
        let _lease_lock = lock_dhcp_lease();
        ACTIVE_DHCP_LEASE
    }
}

#[cfg(test)]
mod dhcp_tests {
    use super::*;

    #[test]
    fn test_dhcp_discover_offer_request_ack_lifecycle() {
        let _guard = crate::test_mocks::lock_test();
        let mac: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let xid: u32 = 0x1337_cafe;
        let mut out = [0u8; 300];

        let disc_len = build_dhcp_discover(xid, &mac, &mut out);
        assert_eq!(disc_len, 249);
        assert_eq!(&out[4..8], &xid.to_be_bytes());
        assert_eq!(&out[28..34], &mac);
        assert_eq!(
            &out[236..243],
            &[0x63, 0x82, 0x53, 0x63, 53, 1, DHCP_MSG_DISCOVER]
        );

        let offer_pkt = encode_dhcp_server_reply(DHCP_MSG_OFFER, xid);
        let offer = parse_dhcp_packet(&offer_pkt, xid).expect("valid DHCPOFFER must parse");
        assert_eq!(offer.msg_type, DHCP_MSG_OFFER);
        assert_eq!(offer.yiaddr, [10, 0, 2, 15]);

        let req_len = build_dhcp_request(xid, &mac, offer.yiaddr, offer.server_id, &mut out);
        assert_eq!(req_len, 261);
        assert_eq!(
            &out[240..249],
            &[53, 1, DHCP_MSG_REQUEST, 50, 4, 10, 0, 2, 15]
        );

        let ack_pkt = encode_dhcp_server_reply(DHCP_MSG_ACK, xid);
        let ack = parse_dhcp_offer_or_ack(&ack_pkt, xid).expect("valid DHCPACK must parse");
        assert_eq!(ack.msg_type, DHCP_MSG_ACK);
        assert!(parse_dhcp_packet(&ack_pkt, xid ^ 1).is_none());

        unsafe {
            ACTIVE_DHCP_LEASE = None;
            DHCP_INIT_ATTEMPTED.store(false, core::sync::atomic::Ordering::SeqCst);
            let lease = dhcp_acquire_lease_via_udp(&mac, xid)
                .expect("UDP port 68 DHCP client must acquire lease");
            assert_eq!(lease.msg_type, DHCP_MSG_ACK);
            assert_eq!(lease.yiaddr, [10, 0, 2, 15]);
            assert_eq!(lease.dns_server, [10, 0, 2, 3]);
            assert_eq!(active_dhcp_lease(), Some(lease));

            ACTIVE_DHCP_LEASE = None;
            DHCP_DROP_FIRST_ATTEMPTS.store(1, core::sync::atomic::Ordering::SeqCst);
            let retry_lease = dhcp_acquire_lease_via_udp(&mac, xid)
                .expect("DHCP client must recover on retry after dropped 1st packet");
            assert_eq!(retry_lease.yiaddr, [10, 0, 2, 15]);
            assert_eq!(
                DHCP_DROP_FIRST_ATTEMPTS.load(core::sync::atomic::Ordering::SeqCst),
                0
            );

            ACTIVE_DHCP_LEASE = None;
            DHCP_DROP_FIRST_ATTEMPTS.store(99, core::sync::atomic::Ordering::SeqCst);
            assert!(dhcp_acquire_lease_via_udp(&mac, xid).is_none());
            DHCP_DROP_FIRST_ATTEMPTS.store(0, core::sync::atomic::Ordering::SeqCst);

            ACTIVE_DHCP_LEASE = None;
            reset_dns_cache();
            DHCP_INIT_ATTEMPTED.store(false, core::sync::atomic::Ordering::SeqCst);
            assert_eq!(resolve_hostname_ipv4(b"example.org", 11), 0);
            assert!(DHCP_INIT_ATTEMPTED.load(core::sync::atomic::Ordering::SeqCst));
            assert!(active_dhcp_lease().is_some());
        }
    }
}
