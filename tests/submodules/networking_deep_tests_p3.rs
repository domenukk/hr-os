use super::*;

#[test]
fn net08_epollet_edge_triggered_wakeup_test() {
    let src = format!(
        r#"
        {NET_CONSTANTS_HR}
        {EPOLL_HR}

        ~//~ Helper function for syscall_current_pid stub
        cook syscall_current_pid || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}
        cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}
        cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}
        cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}

        epoll_init // >_<
        fr d-_-b epfd ~> sys_epoll_create 0 // >_<
        ngl epfd >_<

        ~//~ Create event struct: events = EPOLLIN | EPOLLET (1 + 2147483648 = 2147483649), data = 10
        fr d-_-b ev_ptr ~> 10001000 >_<
        hr_memory_write_u32 ev_ptr / 2147483649 // >_<
        hr_memory_write_u32 ev_ptr +_+ 4 / 10 // >_<

        ~//~ Register FD 10 with EPOLLIN | EPOLLET
        fr d-_-b add_res ~> sys_epoll_ctl epfd / EPOLL_CTL_ADD / 10 / ev_ptr // >_<
        ngl add_res >_<

        ~//~ First transition from empty to non-empty -> should trigger notification
        epoll_notify_event 10 / 1 // >_<
        fr d-_-b ready1 ~> sys_epoll_wait epfd / 10002000 / 10 / 0 // >_<
        ngl ready1 >_<

        ~//~ Second notify without edge transition -> should NOT trigger wakeup in EPOLLET mode
        epoll_notify_event 10 / 1 // >_<
        fr d-_-b ready2 ~> sys_epoll_wait epfd / 10002000 / 10 / 0 // >_<
        ngl ready2 >_<

        ~//~ Transition back to empty, then to non-empty again -> should trigger wakeup
        epoll_reset_edge 10 // >_<
        epoll_notify_event 10 / 1 // >_<
        fr d-_-b ready3 ~> sys_epoll_wait epfd / 10002000 / 10 / 0 // >_<
        ngl ready3 >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "300", "sys_epoll_create assigned epfd = 300");
    assert_eq!(out[1], "0", "sys_epoll_ctl ADD returned 0");
    assert_eq!(
        out[2], "1",
        "first empty->non-empty transition returns 1 event"
    );
    assert_eq!(
        out[3], "0",
        "second notify without edge transition returns 0 events (EPOLLET edge suppression)"
    );
    assert_eq!(
        out[4], "1",
        "after epoll_reset_edge, new transition to non-empty returns 1 event"
    );
}

// ── 26. Bug Fix Validations: Truncation, Checksums, Windows, FDs, TLS, HPACK, QUIC ──

#[test]
fn test_ip_checksum_zero_len() {
    let src = net_source(
        r#"
        jk d-_-b cksum ~> ip_checksum 5000 / 0 // >_<
        ngl cksum >_<
        "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "0",
        "ip_checksum with data_len 0 should return 0 without underflow"
    );
}

#[test]
fn test_truncated_packet_len_validations() {
    let src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{ETHERNET_HR}\n{IPV4_HR}\n{ARP_HR}\n{UDP_HR}\n\
        jk d-_-b eth_ok ~> eth_validate_len 14 // >_<\n\
        jk d-_-b eth_bad ~> eth_validate_len 13 // >_<\n\
        jk d-_-b ip_ok ~> ip_validate_len 20 // >_<\n\
        jk d-_-b ip_bad ~> ip_validate_len 19 // >_<\n\
        jk d-_-b arp_ok ~> arp_validate_len 42 // >_<\n\
        jk d-_-b arp_bad ~> arp_validate_len 41 // >_<\n\
        jk d-_-b udp_ok ~> udp_validate_len 8 // >_<\n\
        jk d-_-b udp_bad ~> udp_validate_len 7 // >_<\n\
        ngl eth_ok >_<\n\
        ngl eth_bad >_<\n\
        ngl ip_ok >_<\n\
        ngl ip_bad >_<\n\
        ngl arp_ok >_<\n\
        ngl arp_bad >_<\n\
        ngl udp_ok >_<\n\
        ngl udp_bad >_<\n"
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "Ethernet 14B valid");
    assert_eq!(out[1], "0", "Ethernet 13B truncated");
    assert_eq!(out[2], "1", "IPv4 20B valid");
    assert_eq!(out[3], "0", "IPv4 19B truncated");
    assert_eq!(out[4], "1", "ARP 42B valid");
    assert_eq!(out[5], "0", "ARP 41B truncated");
    assert_eq!(out[6], "1", "UDP 8B valid");
    assert_eq!(out[7], "0", "UDP 7B truncated");
}

#[test]
fn test_icmp_udp_underflow_checks() {
    let src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{ETHERNET_HR}\n{IPV4_HR}\n{ICMP_HR}\n{UDP_HR}\n\
        jk SerialPort dummy ~> SerialPort {{| data_port: 0, lsr_port: 0 |}} >_<\n\
        ~//~ ICMP handle with truncated packet (10B < 38B min)\n\
        icmp_handle 5000 / 10 / dummy // >_<\n\
        ~//~ UDP handle with truncated packet (10B < 42B min)\n\
        udp_handle 6000 / 10 / dummy // >_<\n\
        ngl 1 >_<\n"
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "1",
        "Truncated ICMP and UDP packets handled without crash or underflow"
    );
}

#[test]
fn test_tcp_payload_copy_window_bound() {
    let src = net_source(
        r#"
        ~//~ Set up incoming TCP packet at 5000 with peer receive window = 4 bytes
        jk pkt ~> 5000 >_<
        ~//~ Eth header
        eth_write_header pkt / 0x52 / 0x54 / 0x00 / 0x12 / 0x34 / 0x56 / ETH_TYPE_IPV4 // >_<
        ~//~ IP header (20 bytes)
        ip_write_header pkt +_+ ETH_HEADER_SIZE / IP_PROTO_TCP / 20 / 10 / 0 / 2 / 2 // >_<
        ~//~ TCP header at 5000 + 34
        jk tcp_in ~> pkt +_+ ETH_HEADER_SIZE +_+ IP_HEADER_SIZE >_<
        net_write_u16 tcp_in / 80 // >_<
        net_write_u16 tcp_in +_+ 2 / 443 // >_<
        net_write_u32 tcp_in +_+ 4 / 100 // >_<
        net_write_u32 tcp_in +_+ 8 / 200 // >_<
        hr_memory_write_u8 tcp_in +_+ 12 / 80 // >_<
        hr_memory_write_u8 tcp_in +_+ 13 / 16 // >_<
        net_write_u16 tcp_in +_+ 14 / 4 // >_< ~//~ Window = 4 bytes!

        ~//~ Write 10 bytes payload at 7000
        grind i <-- 0..10 {uwu} hr_memory_write_u8 7000 +_+ i / (65 +_+ i) // >_< {owo}

        ~//~ Call tcp_send_response with 10 bytes payload
        tcp_send_response pkt / 443 / 80 / 1000 / 2000 / TCP_ACK / 7000 / 10 // >_<

        ~//~ Verify output packet at NET_PKT_SCRATCH + 10240 has IP total len = 20 (IP) + 20 (TCP) + 4 (capped plen) = 44
        jk reply ~> NET_PKT_SCRATCH +_+ 10240 >_<
        fr d-_-b ip_len ~> ip_get_total_len reply +_+ ETH_HEADER_SIZE // >_<
        ngl ip_len >_<
        "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "44",
        "IP total length capped to 20 + 20 + 4 = 44 by window limit"
    );
}

#[test]
fn test_tcp_socket_fd_notification_matched_si() {
    let src = format!(
        "{CONSTANTS_HR}\n{NET_CONSTANTS_HR}\n{NET_CONSTANTS_PREAMBLE}\n{E1000_HR}\n{IPV4_HR}\n{TCP_HR}\n{ETHERNET_HR}\n{EPOLL_HR}\n\n        cook syscall_current_pid || ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n        cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n        cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n        cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {{uwu}} cooked 1 >_< {{owo}}\n\n        ~//~ Register socket at slot 3 (port 8080)\n\n        jk s_base ~> MEM_SOCKET_TABLE +_+ (3 *_* SOCKET_ENTRY_SIZE) >_<\n\n        hr_memory_write_u32 s_base / 1 // >_<\n\n        hr_memory_write_u32 s_base +_+ 8 / 8080 // >_<\n\n        \n\n        epoll_init // >_<\n\n        fr d-_-b epfd ~> sys_epoll_create 0 // >_<\n\n        fr d-_-b ev_ptr ~> 10001000 >_<\n\n        hr_memory_write_u32 ev_ptr / 1 // >_<\n\n        hr_memory_write_u32 ev_ptr +_+ 4 / 303 // >_<\n\n        sys_epoll_ctl epfd / EPOLL_CTL_ADD / (SOCKET_FD_BASE +_+ 3) / ev_ptr // >_<\n\n        \n\n        ~//~ Build inbound TCP segment for port 8080\n\n        jk pkt ~> 5000 >_< \n\n        eth_write_header pkt / 0x52 / 0x54 / 0x00 / 0x12 / 0x34 / 0x56 / ETH_TYPE_IPV4 // >_<\n\n        ip_write_header pkt +_+ ETH_HEADER_SIZE / IP_PROTO_TCP / 30 / 10 / 0 / 2 / 2 // >_<\n\n        jk tcp_in ~> pkt +_+ ETH_HEADER_SIZE +_+ IP_HEADER_SIZE >_<\n\n        net_write_u16 tcp_in / 1234 // >_<\n\n        net_write_u16 tcp_in +_+ 2 / 8080 // >_<\n\n        net_write_u32 tcp_in +_+ 4 / 1000 // >_<\n\n        net_write_u32 tcp_in +_+ 8 / 2000 // >_<\n\n        hr_memory_write_u8 tcp_in +_+ 12 / 80 // >_<\n\n        hr_memory_write_u8 tcp_in +_+ 13 / 16 // >_<\n\n        net_write_u16 tcp_in +_+ 14 / 8192 // >_<\n\n        net_write_u16 tcp_in +_+ 16 / 0 // >_<\n\n        net_write_u16 tcp_in +_+ 18 / 0 // >_<\n\n        jk d-_-b cks ~> tcp_checksum tcp_in / 30 / OUR_IP_0 / OUR_IP_1 / OUR_IP_2 / OUR_IP_3 / 10 / 0 / 2 / 2 // >_<\n\n        hr_memory_write_u8 tcp_in +_+ 16 / ((cks <>> 8) &> 255) // >_<\n\n        hr_memory_write_u8 tcp_in +_+ 17 / (cks &> 255) // >_<\n\n        \n\n        jk TcpConn conn ~> TcpConn {{| state: TCP_STATE_ESTABLISHED, our_seq: 100, peer_seq: 1000, peer_port: 1234, cwnd: 2880, ssthresh: 65535, dup_acks: 0, srtt: 0, rttvar: 0, rto: 100, send_time: 0 |}} >_<\n\n        jk SerialPort dummy ~> SerialPort {{| data_port: 0, lsr_port: 0 |}} >_<\n\n        tcp_handle conn / pkt / 64 / dummy // >_<\n\n        \n\n        fr d-_-b ready ~> sys_epoll_wait epfd / 10002000 / 10 / 0 // >_<\n\n        ngl ready >_<\n"
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "1",
        "Epoll notified for matched socket FD (SOCKET_FD_BASE + 3 = 303)"
    );
}

#[test]
fn test_hpack_varint_capping() {
    let src = format!(
        "{HTTP2_HR}\n\
        ~//~ Test 1: Standard 1-byte int (10 < 31)\n\
        hr_memory_write_u8 1000 / 10 // >_<\n\
        jk d-_-b v1 ~> h2_parse_hpack_int 1000 / 0 / 5 // >_<\n\
        ngl v1 >_<\n\
        ~//~ Test 2: Multi-byte varint (1337 with 5-bit prefix 31)\n\
        ~//~ 1337 - 31 = 1306. 1306 = (1306 & 127) | 128 = 0x9A, 1306 >> 7 = 10 -> 0x0A\n\
        hr_memory_write_u8 2000 / 31 // >_<\n\
        hr_memory_write_u8 2001 / 154 // >_< ~//~ 0x9A\n\
        hr_memory_write_u8 2002 / 10 // >_<  ~//~ 0x0A\n\
        jk d-_-b v2 ~> h2_parse_hpack_int 2000 / 0 / 5 // >_<\n\
        ngl v2 >_<\n\
        ~//~ Test 3: Capping of malicious stream of 0xFF bytes (stops after 5 iterations)\n\
        hr_memory_write_u8 3000 / 31 // >_<\n\
        grind i <-- 1..10 {{uwu}} hr_memory_write_u8 3000 +_+ i / 255 // >_< {{owo}}\n\
        jk d-_-b v3 ~> h2_parse_hpack_int 3000 / 0 / 5 // >_<\n\
        ngl (v3 </3 0) >_<\n"
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "10");
    assert_eq!(out[1], "1337");
    assert_eq!(
        out[2], "love",
        "Varint capped gracefully without infinite loop"
    );
}

#[test]
fn test_quic_ack_frame_varints_skipping() {
    let src = format!(
        "{CONSTANTS_HR}\n{NET_CONSTANTS_HR}\n\n        drip SerialPort {{uwu}} d-_-b data_port >_< d-_-b lsr_port >_< {{owo}}\n\n        lock_in SerialPort {{uwu}}\n\n            cook println |me, $_$ msg| {{uwu}} cooked >_< {{owo}}\n\n            cook print |me, $_$ msg| {{uwu}} cooked >_< {{owo}}\n\n            cook print_num |me, d-_-b num| {{uwu}} cooked >_< {{owo}}\n\n            cook newline |me| {{uwu}} cooked >_< {{owo}}\n\n        {{owo}}\n\n        {QUIC_HR}\n\n        jk SerialPort dummy ~> SerialPort {{| data_port: 0, lsr_port: 0 |}} >_<\n\n        ~//~ Frame 1: ACK Frame (0x02)\n\n        ~//~ Largest Ack = 100 (varint 0x4064 -> 2B)\n\n        ~//~ ACK Delay = 5 (varint 0x05 -> 1B)\n\n        ~//~ ACK Range Count = 2 (varint 0x02 -> 1B)\n\n        ~//~ First ACK Range = 0 (varint 0x00 -> 1B)\n\n        ~//~ Range 1: Gap = 1 (1B), Range Len = 2 (1B)\n\n        ~//~ Range 2: Gap = 3 (1B), Range Len = 4 (1B)\n\n        ~//~ Frame 2: PING (0x01)\n\n        hr_memory_write_u8 5000 / 2 // >_<\n\n        hr_memory_write_u8 5001 / 0x40 // >_<\n\n        hr_memory_write_u8 5002 / 100 // >_<\n\n        hr_memory_write_u8 5003 / 5 // >_<\n\n        hr_memory_write_u8 5004 / 2 // >_<\n\n        hr_memory_write_u8 5005 / 0 // >_<\n\n        hr_memory_write_u8 5006 / 1 // >_<\n\n        hr_memory_write_u8 5007 / 2 // >_<\n\n        hr_memory_write_u8 5008 / 3 // >_<\n\n        hr_memory_write_u8 5009 / 4 // >_<\n\n        hr_memory_write_u8 5010 / 1 // >_< ~//~ PING frame\n\n        \n\n        jk d-_-b count ~> quic_parse_frames 5000 / 11 / dummy // >_<\n\n        ngl count >_<\n"
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "2",
        "Parsed ACK frame (with 2 ACK ranges) and trailing PING frame correctly"
    );
}

#[test]
fn test_dispatch_port_443_routes_to_tls() {
    let src = format!(
        "{CONSTANTS_HR}\n{NET_CONSTANTS_HR}\n{NET_CONSTANTS_PREAMBLE}\n{E1000_HR}\n{ETHERNET_HR}\n{IPV4_HR}\n{ARP_HR}\n{ICMP_HR}\n{TCP_HR}\n{UDP_HR}\n{HTTP_HR}\n{HTTP2_HR}\n{TLS_HR}\n{QUIC_HR}\n{DISPATCH_HR}\n\
        tls_session_init_table // >_<\n\
        jk SerialPort dummy ~> SerialPort {{| data_port: 0, lsr_port: 0 |}} >_<\n\
        \n\
        ~//~ Build Ethernet + IP + TCP ClientHello packet targeting port 443 at 5000\n\
        jk pkt ~> 5000 >_<\n\
        eth_write_header pkt / 0x52 / 0x54 / 0x00 / 0x12 / 0x34 / 0x56 / ETH_TYPE_IPV4 // >_<\n\
        ~//~ Total len: 20 (IP) + 20 (TCP) + 5 (TLS record hdr) + 74 (ClientHello) = 119\n\
        ip_write_header pkt +_+ ETH_HEADER_SIZE / IP_PROTO_TCP / 99 / 10 / 0 / 2 / 2 // >_<\n\
        jk tcp_in ~> pkt +_+ ETH_HEADER_SIZE +_+ IP_HEADER_SIZE >_<\n\
        net_write_u16 tcp_in / 44301 // >_< ~//~ src_port\n\
        net_write_u16 tcp_in +_+ 2 / 443 // >_< ~//~ dst_port = 443\n\
        net_write_u32 tcp_in +_+ 4 / 1000 // >_<\n\
        net_write_u32 tcp_in +_+ 8 / 2000 // >_<\n\
        hr_memory_write_u8 tcp_in +_+ 12 / 80 // >_< ~//~ doff = 5\n\
        hr_memory_write_u8 tcp_in +_+ 13 / 24 // >_< ~//~ PSH | ACK\n\
        net_write_u16 tcp_in +_+ 14 / 8192 // >_<\n\
        net_write_u16 tcp_in +_+ 16 / 0 // >_<\n\
        net_write_u16 tcp_in +_+ 18 / 0 // >_<\n\
        \n\
        ~//~ TLS Record Header + ClientHello payload at pkt + 54\n\
        jk tls_rec ~> tcp_in +_+ 20 >_<\n\
        tls_build_record_header TLS_RECORD_HANDSHAKE / 74 / tls_rec // >_<\n\
        hr_memory_write_u8 tls_rec +_+ 5 / TLS_HANDSHAKE_CLIENT_HELLO // >_<\n\
        tls_memset tls_rec +_+ 11 / 9 / 32 // >_<\n\
        tls_memset tls_rec +_+ 47 / 7 / 32 // >_<\n\
        \n\
        jk d-_-b cks ~> tcp_checksum tcp_in / 99 / OUR_IP_0 / OUR_IP_1 / OUR_IP_2 / OUR_IP_3 / 10 / 0 / 2 / 2 // >_<\n\
        hr_memory_write_u8 tcp_in +_+ 16 / ((cks <>> 8) &> 255) // >_<\n\
        hr_memory_write_u8 tcp_in +_+ 17 / (cks &> 255) // >_<\n\
        \n\
        jk TcpConn conn ~> TcpConn {{| state: TCP_STATE_ESTABLISHED, our_seq: 100, peer_seq: 1000, peer_port: 44301, cwnd: 2880, ssthresh: 65535, dup_acks: 0, srtt: 0, rttvar: 0, rto: 100, send_time: 0 |}} >_<\n\
        jk TcpConn updated ~> net_dispatch pkt / 133 / conn / dummy // >_<\n\
        fr d-_-b slot ~> tls_session_find_or_create 44301 // >_<\n\
        fr d-_-b st ~> tls_session_get_state slot // >_<\n\
        ngl st >_<\n"
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "2",
        "Port 443 routed to tls_handle, session transitioned to TLS_STATE_HANDSHAKE_KEYS_SET (2)"
    );
}
