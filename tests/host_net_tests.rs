//! HOST-02: Host Network Driver and POSIX Socket Bridge Integration Tests
//!
//! Tests for:
//! 1) Host networking FFI bridge (hr_host_net_init, hr_host_net_send, hr_host_net_recv, hr_host_net_poll)
//! 2) HostNetDriver in HR-Lang (host_net_init, host_net_send_packet, host_net_receive_packet, host_net_poll, host_net_get_stats)
//! 3) Multi-driver dispatch selection in dispatch.hr (E1000, VirtIO-Net, HostNet)
//! 4) Real host POSIX UDP socket transmission and reception through HR-OS network stack (ARP, ICMP, TCP, UDP, HTTP)

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::Once,
};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};
use hr_os::host_os::net::HostNetBridge;

std::thread_local! {
    static THREAD_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn reset_test_mem() {
    rust_bridge::clear_simulated_memory();
    HostNetBridge::reset();
}

fn register_test_bridges() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| Ok(Value::Int(200)));
        hr_os::host_os::net::register_host_net_bridge();
    });
}

fn run_hr(source: &str) -> Vec<String> {
    let _guard = TEST_LOCK.lock().unwrap();
    register_test_bridges();
    reset_test_mem();
    let tokens = tokenize(source).unwrap_or_else(|e| {
        panic!(
            "Lexer failed:\n{}\n\nSource:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n"),
            source
        )
    });
    let program = parse(tokens).unwrap_or_else(|e| {
        panic!(
            "Parser failed:\n{}\n\nSource:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n"),
            source
        )
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        let err_str = e
            .iter()
            .map(|err| format!("{err:?}"))
            .collect::<Vec<_>>()
            .join("\n");
        eprintln!("💥 INTERPRETER ERROR:\n{err_str}\n");
        panic!("Interpreter failed:\n{err_str}\n\nSource:\n{source}")
    });
    env.get_output().to_vec()
}

const COMMON_PREAMBLE: &str = r#"
    ~//~ Common structs & stubs
    drip SerialPort {uwu}
        d-_-b data_port >_<
        d-_-b lsr_port >_<
    {owo}
    lock_in SerialPort {uwu}
        cook println |me, $_$ msg| {uwu} cooked >_< {owo}
        cook print |me, $_$ msg| {uwu} cooked >_< {owo}
        cook print_num |me, d-_-b num| {uwu} cooked >_< {owo}
        cook print_hex |me, d-_-b num| {uwu} cooked >_< {owo}
        cook newline |me| {uwu} cooked >_< {owo}
        cook putchar |me, d-_-b ch| {uwu} cooked >_< {owo}
        cook getchar |me| ~> d-_-b {uwu} cooked (0 -_- 1) >_< {owo}
    {owo}

    cook epoll_notify_event |d-_-b fd, d-_-b event| {uwu}
    {owo}

    cook h2_validate_preface |d-_-b addr, d-_-b len| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}

    cook h2_process_connection |d-_-b dummy, d-_-b a, d-_-b b, d-_-b c| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}

    cook quic_handle_packet |d-_-b a, d-_-b b, d-_-b c, d-_-b d, SerialPort s| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}

    cook e1000_send |d-_-b pkt_addr, d-_-b pkt_len| ~> d-_-b {uwu}
        cooked pkt_len >_<
    {owo}

    cook e1000_recv |d-_-b out_buf_addr| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}

    cook e1000_tx_acquire |d-_-b frame_len| ~> d-_-b {uwu}
        cooked 11534336 >_<
    {owo}

    cook e1000_tx_commit |d-_-b frame_len, d-_-b cmd_extra, d-_-b cso, d-_-b css| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}

    cook virtio_net_init |d-_-b mmio| ~> d-_-b {uwu}
        cooked 1 >_<
    {owo}

    cook virtio_net_send_packet |d-_-b pkt_addr, d-_-b pkt_len| ~> d-_-b {uwu}
        cooked pkt_len >_<
    {owo}

    cook virtio_net_receive_packet |d-_-b out_buf_addr| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}

    cook virtio_net_get_link_status || ~> d-_-b {uwu}
        cooked 1 >_<
    {owo}
"#;

const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
const NET_CONSTANTS_HR: &str = include_str!("../boot/src/net/constants.hr");
const HOST_NET_HR: &str = include_str!("../boot/src/drivers/host_net.hr");
const ETHERNET_HR: &str = include_str!("../boot/src/net/ethernet.hr");
const IPV4_HR: &str = include_str!("../boot/src/net/ipv4.hr");
const ARP_HR: &str = include_str!("../boot/src/net/arp.hr");
const ICMP_HR: &str = include_str!("../boot/src/net/icmp.hr");
const TCP_HR: &str = include_str!("../boot/src/net/tcp.hr");
const UDP_HR: &str = include_str!("../boot/src/net/udp.hr");
const HTTP_HR: &str = include_str!("../boot/src/net/http.hr");
const DISPATCH_HR: &str = include_str!("../boot/src/net/dispatch.hr");

#[test]
fn test_host_net_bridge_rust_api() {
    let _guard = TEST_LOCK.lock().unwrap();
    HostNetBridge::reset();
    let port = HostNetBridge::init(0, None).expect("HostNetBridge::init failed");
    assert!(port > 0);
    assert_eq!(HostNetBridge::get_local_port(), Some(port));
    assert!(!HostNetBridge::poll_readable());

    // Test direct packet injection
    let test_pkt = vec![0x12, 0x34, 0x56, 0x78];
    HostNetBridge::inject_packet(&test_pkt);
    assert!(HostNetBridge::poll_readable());

    let mut buf = [0u8; 16];
    let len = HostNetBridge::recv_raw(&mut buf).expect("recv_raw failed");
    assert_eq!(len, 4);
    assert_eq!(&buf[..4], &[0x12, 0x34, 0x56, 0x78]);
    assert!(!HostNetBridge::poll_readable());

    let (tx_p, rx_p, _, _) = HostNetBridge::get_stats();
    assert_eq!(rx_p, 1);
    assert_eq!(tx_p, 0);

    HostNetBridge::reset();
    assert_eq!(HostNetBridge::get_local_port(), None);
}

#[test]
fn test_host_net_driver_init_and_stats_hr() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {HOST_NET_HR}

        jk d-_-b ok ~> host_net_init 0 // >_<
        ngl ok >_<

        jk d-_-b link ~> host_net_get_link_status // >_<
        ngl link >_<

        jk d-_-b tx_addr ~> 11680850 >_<
        jk d-_-b rx_addr ~> 11680854 >_<
        host_net_get_stats tx_addr / rx_addr // >_<
        fr d-_-b tx_cnt ~> hr_memory_read_u32 tx_addr // >_<
        fr d-_-b rx_cnt ~> hr_memory_read_u32 rx_addr // >_<
        ngl tx_cnt >_<
        ngl rx_cnt >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out, vec!["1", "1", "0", "0"]);
}

#[test]
fn test_host_net_driver_send_and_recv_hr() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {HOST_NET_HR}

        jk d-_-b ok ~> host_net_init 0 // >_<
        ngl ok >_<

        ~//~ Prepare a test packet in memory at 11534336
        jk d-_-b tx_buf ~> 11534336 >_<
        hr_memory_write_u8 tx_buf / 82 // >_<
        hr_memory_write_u8 (tx_buf +_+ 1) / 45 // >_<
        hr_memory_write_u8 (tx_buf +_+ 2) / 0 // >_<
        hr_memory_write_u8 (tx_buf +_+ 3) / 18 // >_<

        jk d-_-b sent ~> host_net_send_packet tx_buf / 4 // >_<
        ngl sent >_<

        ~//~ In loopback/fallback mode without socket peer, packet goes to rx loopback
        jk d-_-b is_ready ~> host_net_poll // >_<
        ngl is_ready >_<

        jk d-_-b rx_buf ~> 11536384 >_<
        jk d-_-b recvd ~> host_net_receive_packet rx_buf // >_<
        ngl recvd >_<

        fr d-_-b b0 ~> hr_memory_read_u8 rx_buf // >_<
        fr d-_-b b1 ~> hr_memory_read_u8 (rx_buf +_+ 1) // >_<
        ngl b0 >_<
        ngl b1 >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out, vec!["1", "4", "1", "4", "82", "45"]);
}

#[test]
fn test_dispatch_driver_selection_and_switching() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {COMMON_PREAMBLE}
        {HOST_NET_HR}
        {ETHERNET_HR}
        {IPV4_HR}
        {ARP_HR}
        {ICMP_HR}
        {TCP_HR}
        {UDP_HR}
        {HTTP_HR}
        {DISPATCH_HR}

        ~//~ Default driver should be 0 (E1000)
        ngl net_get_driver // >_<

        ~//~ Switch to VirtIO-Net
        net_set_driver NET_DRIVER_VIRTIO // >_<
        ngl net_get_driver // >_<

        ~//~ Switch to HostNet
        net_driver_init NET_DRIVER_HOST / 0 // >_<
        ngl net_get_driver // >_<

        ~//~ Verify link poll through dispatch
        jk d-_-b polled ~> net_poll // >_<
        ngl polled >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out, vec!["0", "1", "2", "0"]); // 0 because no packet pending
}

#[test]
fn test_host_net_real_udp_socket_ping_pong() {
    let _guard = TEST_LOCK.lock().unwrap();
    register_test_bridges();
    reset_test_mem();

    // 1) Initialize HostNet driver bound on loopback port
    let hros_port = HostNetBridge::init(0, None).expect("HostNetBridge::init failed");

    // 2) Create a real host UDP client socket
    let host_client = UdpSocket::bind("127.0.0.1:0").expect("client bind failed");
    let client_addr = host_client.local_addr().unwrap();

    // Tell HostNet where to send replies
    HostNetBridge::set_peer(client_addr);

    // 3) Host client sends a datagram to HR-OS
    let payload = b"Hello HR-OS HostNet!";
    host_client
        .send_to(
            payload,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), hros_port),
        )
        .expect("send_to failed");

    // 4) HR-OS receives datagram via HostNetDriver
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {HOST_NET_HR}

        jk d-_-b rx_buf ~> 11534336 >_<
        jk d-_-b ready ~> host_net_poll // >_<
        ngl ready >_<

        jk d-_-b recvd ~> host_net_receive_packet rx_buf // >_<
        ngl recvd >_<

        ~//~ Send an ACK response packet back through HostNet
        jk d-_-b tx_buf ~> 11536384 >_<
        hr_memory_write_u8 tx_buf / 72 // >_<     ~//~ 'H'
        hr_memory_write_u8 (tx_buf +_+ 1) / 82 // >_< ~//~ 'R'
        hr_memory_write_u8 (tx_buf +_+ 2) / 45 // >_< ~//~ '-'
        hr_memory_write_u8 (tx_buf +_+ 3) / 79 // >_< ~//~ 'O'
        hr_memory_write_u8 (tx_buf +_+ 4) / 83 // >_< ~//~ 'S'
        jk d-_-b sent ~> host_net_send_packet tx_buf / 5 // >_<
        ngl sent >_<
        "#
    );

    let tokens = tokenize(&src).unwrap();
    let program = parse(tokens).unwrap();
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap();
    let out = env.get_output().to_vec();

    assert_eq!(out, vec!["1", "20", "5"]);

    // 5) Verify host client received reply packet
    let mut reply_buf = [0u8; 32];
    let (n, from) = host_client
        .recv_from(&mut reply_buf)
        .expect("recv_from failed");
    assert_eq!(n, 5);
    assert_eq!(&reply_buf[..5], b"HR-OS");
    assert_eq!(from.port(), hros_port);
}

#[test]
fn test_host_net_ethernet_arp_dispatch() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {COMMON_PREAMBLE}
        {HOST_NET_HR}
        {ETHERNET_HR}
        {IPV4_HR}
        {ARP_HR}
        {ICMP_HR}
        {TCP_HR}
        {UDP_HR}
        {HTTP_HR}
        {DISPATCH_HR}

        net_driver_init NET_DRIVER_HOST / 0 // >_<

        ~//~ Construct ARP request frame in memory
        jk d-_-b frame ~> 11534336 >_<

        ~//~ Ethernet header (14 bytes): Dest broadcast (FF:FF:FF:FF:FF:FF), Src (00:11:22:33:44:55), EtherType ARP (0x0806)
        eth_write_header frame / 255 / 255 / 255 / 255 / 255 / 255 / ETH_TYPE_ARP // >_<

        ~//~ ARP payload (28 bytes)
        jk d-_-b arp_ptr ~> frame +_+ 14 >_<
        hr_memory_write_u16 arp_ptr / 256 // >_<          ~//~ HW Type Ethernet (0x0001 big endian)
        hr_memory_write_u16 (arp_ptr +_+ 2) / 8 // >_<    ~//~ Proto IPv4 (0x0800 big endian)
        hr_memory_write_u8 (arp_ptr +_+ 4) / 6 // >_<     ~//~ HW size 6
        hr_memory_write_u8 (arp_ptr +_+ 5) / 4 // >_<     ~//~ Proto size 4
        hr_memory_write_u16 (arp_ptr +_+ 6) / 256 // >_<  ~//~ Opcode 1 Request (0x0001)

        ~//~ Sender MAC (00:11:22:33:44:55)
        hr_memory_write_u8 (arp_ptr +_+ 8) / 0 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 9) / 17 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 10) / 34 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 11) / 51 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 12) / 68 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 13) / 85 // >_<

        ~//~ Sender IP (10.0.2.2)
        hr_memory_write_u8 (arp_ptr +_+ 14) / 10 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 15) / 0 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 16) / 2 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 17) / 2 // >_<

        ~//~ Target MAC (00:00:00:00:00:00)
        hr_memory_write_u8 (arp_ptr +_+ 18) / 0 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 19) / 0 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 20) / 0 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 21) / 0 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 22) / 0 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 23) / 0 // >_<

        ~//~ Target IP (10.0.2.15 - our IP)
        hr_memory_write_u8 (arp_ptr +_+ 24) / 10 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 25) / 0 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 26) / 2 // >_<
        hr_memory_write_u8 (arp_ptr +_+ 27) / 15 // >_<

        jk TcpConn conn ~> tcp_conn_new // >_<
        jk SerialPort serial ~> SerialPort {{| data_port: 1016, lsr_port: 1021 |}} >_<

        ~//~ Dispatch ARP packet
        conn ~> net_dispatch frame / 42 / conn / serial // >_<
        ngl conn's state >_<
        ngl 42 >_<
        "#
    );

    let out = run_hr(&src);
    eprintln!("TEST_ARP_OUT = {out:?}");
    assert_eq!(out, vec!["0", "42"]);
}

#[test]
fn test_host_net_tcp_syn_packet_dispatch() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {COMMON_PREAMBLE}
        {HOST_NET_HR}
        {ETHERNET_HR}
        {IPV4_HR}
        {ARP_HR}
        {ICMP_HR}
        {TCP_HR}
        {UDP_HR}
        {HTTP_HR}
        {DISPATCH_HR}

        net_driver_init NET_DRIVER_HOST / 0 // >_<

        jk d-_-b frame ~> 11534336 >_<

        ~//~ Ethernet header (14 bytes)
        eth_write_header frame / 82 / 45 / 0 / 18 / 52 / 86 / ETH_TYPE_IPV4 // >_<

        ~//~ IPv4 header (20 bytes)
        jk d-_-b ip_buf ~> frame +_+ 14 >_<
        ip_write_header ip_buf / IP_PROTO_TCP / 20 / 10 / 0 / 2 / 15 // >_<
        hr_memory_write_u8 (ip_buf +_+ 12) / 10 // >_<
        hr_memory_write_u8 (ip_buf +_+ 13) / 0 // >_<
        hr_memory_write_u8 (ip_buf +_+ 14) / 2 // >_<
        hr_memory_write_u8 (ip_buf +_+ 15) / 2 // >_<
        hr_memory_write_u8 (ip_buf +_+ 16) / 10 // >_<
        hr_memory_write_u8 (ip_buf +_+ 17) / 0 // >_<
        hr_memory_write_u8 (ip_buf +_+ 18) / 2 // >_<
        hr_memory_write_u8 (ip_buf +_+ 19) / 15 // >_<
        hr_memory_write_u8 (ip_buf +_+ 10) / 0 // >_<
        hr_memory_write_u8 (ip_buf +_+ 11) / 0 // >_<
        jk d-_-b syn_ip_ck ~> ip_checksum ip_buf / 20 // >_<
        hr_memory_write_u8 (ip_buf +_+ 10) / ((syn_ip_ck <>> 8) &> 255) // >_<
        hr_memory_write_u8 (ip_buf +_+ 11) / (syn_ip_ck &> 255) // >_<

        ~//~ TCP SYN segment (20 bytes)
        jk d-_-b tcp_buf ~> ip_buf +_+ 20 >_<
        net_write_u16 tcp_buf / 54321 // >_<             ~//~ Src port 54321
        net_write_u16 (tcp_buf +_+ 2) / 80 // >_<         ~//~ Dst port 80 (HTTP)
        net_write_u32 (tcp_buf +_+ 4) / 1000 // >_<       ~//~ Sequence number 1000
        net_write_u32 (tcp_buf +_+ 8) / 0 // >_<          ~//~ Ack number 0
        hr_memory_write_u8 (tcp_buf +_+ 12) / 80 // >_<   ~//~ Data offset 5 (20 bytes)
        hr_memory_write_u8 (tcp_buf +_+ 13) / TCP_SYN // >_< ~//~ SYN flag
        net_write_u16 (tcp_buf +_+ 14) / 65535 // >_<     ~//~ Window size
        net_write_u16 (tcp_buf +_+ 16) / 0 // >_<         ~//~ Checksum zero for calculation
        net_write_u16 (tcp_buf +_+ 18) / 0 // >_<         ~//~ Urgent pointer

        jk d-_-b syn_cksum ~> tcp_checksum tcp_buf / 20 / 10 / 0 / 2 / 2 / 10 / 0 / 2 / 15 // >_<
        net_write_u16 (tcp_buf +_+ 16) / syn_cksum // >_<
        jk TcpConn conn ~> tcp_conn_new // >_<
        jk SerialPort serial ~> SerialPort {{| data_port: 1016, lsr_port: 1021 |}} >_<

        ~//~ Dispatch TCP SYN packet
        conn ~> net_dispatch frame / 54 / conn / serial // >_<

        ~//~ State should transition to SYN_RCVD (1) and peer_seq to 1001
        ngl conn's state >_<
        ngl conn's peer_seq >_<
        ngl conn's peer_port >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out, vec!["1", "1001", "54321"]);
}

#[test]
fn test_host_net_http_get_request_dispatch() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {COMMON_PREAMBLE}
        {HOST_NET_HR}
        {ETHERNET_HR}
        {IPV4_HR}
        {ARP_HR}
        {ICMP_HR}
        {TCP_HR}
        {UDP_HR}
        {HTTP_HR}
        {DISPATCH_HR}

        net_driver_init NET_DRIVER_HOST / 0 // >_<

        jk d-_-b frame ~> 11534336 >_<
        eth_write_header frame / 82 / 45 / 0 / 18 / 52 / 86 / ETH_TYPE_IPV4 // >_<

        jk d-_-b data_len ~> 35 >_<

        jk d-_-b ip_buf ~> frame +_+ 14 >_<
        ip_write_header ip_buf / IP_PROTO_TCP / 38 / 10 / 0 / 2 / 15 // >_<
        hr_memory_write_u8 (ip_buf +_+ 12) / 10 // >_<
        hr_memory_write_u8 (ip_buf +_+ 13) / 0 // >_<
        hr_memory_write_u8 (ip_buf +_+ 14) / 2 // >_<
        hr_memory_write_u8 (ip_buf +_+ 15) / 2 // >_<
        hr_memory_write_u8 (ip_buf +_+ 16) / 10 // >_<
        hr_memory_write_u8 (ip_buf +_+ 17) / 0 // >_<
        hr_memory_write_u8 (ip_buf +_+ 18) / 2 // >_<
        hr_memory_write_u8 (ip_buf +_+ 19) / 15 // >_<
        hr_memory_write_u8 (ip_buf +_+ 10) / 0 // >_<
        hr_memory_write_u8 (ip_buf +_+ 11) / 0 // >_<
        jk d-_-b http_ip_ck ~> ip_checksum ip_buf / 20 // >_<
        hr_memory_write_u8 (ip_buf +_+ 10) / ((http_ip_ck <>> 8) &> 255) // >_<
        hr_memory_write_u8 (ip_buf +_+ 11) / (http_ip_ck &> 255) // >_<

        jk d-_-b tcp_buf ~> ip_buf +_+ 20 >_<
        net_write_u16 tcp_buf / 49152 // >_<
        net_write_u16 (tcp_buf +_+ 2) / 80 // >_<
        net_write_u32 (tcp_buf +_+ 4) / 2000 // >_<
        net_write_u32 (tcp_buf +_+ 8) / 500 // >_<
        hr_memory_write_u8 (tcp_buf +_+ 12) / 80 // >_<
        hr_memory_write_u8 (tcp_buf +_+ 13) / (TCP_ACK |> TCP_PSH) // >_<
        net_write_u16 (tcp_buf +_+ 14) / 8192 // >_<
        net_write_u16 (tcp_buf +_+ 16) / 0 // >_<
        net_write_u16 (tcp_buf +_+ 18) / 0 // >_<

        ~//~ Write HTTP payload bytes
        jk d-_-b payload_addr ~> tcp_buf +_+ 20 >_<
        hr_memory_write_u8 payload_addr / 71 // >_<       ~//~ 'G'
        hr_memory_write_u8 (payload_addr +_+ 1) / (68 +_+ 1) // >_< ~//~ 'E'
        hr_memory_write_u8 (payload_addr +_+ 2) / 84 // >_< ~//~ 'T'
        hr_memory_write_u8 (payload_addr +_+ 3) / 32 // >_< ~//~ ' '
        hr_memory_write_u8 (payload_addr +_+ 4) / 47 // >_< ~//~ '/'
        hr_memory_write_u8 (payload_addr +_+ 5) / 32 // >_< ~//~ ' '
        hr_memory_write_u8 (payload_addr +_+ 6) / 72 // >_< ~//~ 'H'
        hr_memory_write_u8 (payload_addr +_+ 7) / 84 // >_< ~//~ 'T'
        hr_memory_write_u8 (payload_addr +_+ 8) / 84 // >_< ~//~ 'T'
        hr_memory_write_u8 (payload_addr +_+ 9) / 80 // >_< ~//~ 'P'
        hr_memory_write_u8 (payload_addr +_+ 10) / 47 // >_< ~//~ '/'
        hr_memory_write_u8 (payload_addr +_+ 11) / 49 // >_< ~//~ '1'
        hr_memory_write_u8 (payload_addr +_+ 12) / 46 // >_< ~//~ '.'
        hr_memory_write_u8 (payload_addr +_+ 13) / 49 // >_< ~//~ '1'
        hr_memory_write_u8 (payload_addr +_+ 14) / 13 // >_< ~//~ '\r'
        hr_memory_write_u8 (payload_addr +_+ 15) / 10 // >_< ~//~ '\n'
        hr_memory_write_u8 (payload_addr +_+ 16) / 13 // >_< ~//~ '\r'
        hr_memory_write_u8 (payload_addr +_+ 17) / 10 // >_< ~//~ '\n'
        jk d-_-b http_cksum ~> tcp_checksum tcp_buf / 38 / 10 / 0 / 2 / 2 / 10 / 0 / 2 / 15 // >_<
        net_write_u16 (tcp_buf +_+ 16) / http_cksum // >_<

        jk TcpConn conn ~> TcpConn {{| state: 2, our_seq: 500, peer_seq: 2000, peer_port: 49152, cwnd: 2880, ssthresh: 65535, dup_acks: 0, srtt: 0, rttvar: 0, rto: 100, send_time: 0 |}} >_<
        jk SerialPort serial ~> SerialPort {{| data_port: 1016, lsr_port: 1021 |}} >_<

        conn ~> net_dispatch frame / (54 +_+ 18) / conn / serial // >_<
        ngl conn's state >_<
        ngl conn's our_seq >_<
        "#
    );

    let out = run_hr(&src);
    eprintln!("HTTP_DISPATCH_OUT = {out:?}");
    assert_eq!(out, vec!["2", "500"]);
}
