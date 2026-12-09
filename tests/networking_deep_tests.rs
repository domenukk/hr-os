//! Networking deep tests — verify ACTUAL HR-Lang networking code through the interpreter.
//!
//! Each test loads the real .hr source files (ipv4.hr, tcp.hr, ethernet.hr)
//! via include_str!, defines the required constants in a preamble, writes
//! packet bytes into interpreter memory using hr_memory_write_u8, calls
//! the real HR-Lang functions, and checks ngl output.
//!
//! The default hr_memory_read/write_u8 bridge functions are stubs that always
//! return 0. We replace them with real memory-backed implementations via
//! rust_bridge::register() so that the networking code can actually work.

use std::{collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

// ═══════════════════════════════════════════════════════════════
//  Memory-backed bridge functions
// ═══════════════════════════════════════════════════════════════

std::thread_local! {
    static THREAD_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

/// Register real memory-backed implementations of hr_memory_{read,write}_u8
/// that store values in a thread-local map instead of the default stubs that return 0.
/// Also registers u16 and u32 variants.
pub(crate) fn register_memory_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u8 expects 2 arguments, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        mem.borrow_mut().insert(*addr, (*val & 0xFF) as u8);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u8 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u8 expects 1 argument, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| mem.borrow().get(addr).map_or(0, |&v| v));
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_memory_read_u8 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u32 expects 2 arguments, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        let mut store = mem.borrow_mut();
                        store.insert(*addr, (*val & 0xFF) as u8);
                        store.insert(*addr + 1, ((*val >> 8) & 0xFF) as u8);
                        store.insert(*addr + 2, ((*val >> 16) & 0xFF) as u8);
                        store.insert(*addr + 3, ((*val >> 24) & 0xFF) as u8);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u32 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u32", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u32 expects 1 argument, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| {
                        let store = mem.borrow();
                        let b0 = store.get(addr).map_or(0, |&v| v) as i64;
                        let b1 = store.get(&(*addr + 1)).map_or(0, |&v| v) as i64;
                        let b2 = store.get(&(*addr + 2)).map_or(0, |&v| v) as i64;
                        let b3 = store.get(&(*addr + 3)).map_or(0, |&v| v) as i64;
                        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                    });
                    Ok(Value::Int(val))
                }
                _ => Err("hr_memory_read_u32 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_memory_write_u16", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u16 expects 2 arguments, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        let mut store = mem.borrow_mut();
                        store.insert(*addr, (*val & 0xFF) as u8);
                        store.insert(*addr + 1, ((*val >> 8) & 0xFF) as u8);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u16 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u16", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u16 expects 1 argument, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| {
                        let store = mem.borrow();
                        let lo = store.get(addr).map_or(0, |&v| v) as i64;
                        let hi = store.get(&(*addr + 1)).map_or(0, |&v| v) as i64;
                        lo | (hi << 8)
                    });
                    Ok(Value::Int(val))
                }
                _ => Err("hr_memory_read_u16 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| Ok(Value::Int(150)));
    });
}

/// Clear the global memory between tests to avoid cross-test pollution.
pub(crate) fn clear_memory() {
    THREAD_MEM.with(|mem| {
        mem.borrow_mut().clear();
    });
}

// ═══════════════════════════════════════════════════════════════
//  Helper: run HR-Lang source through the interpreter
// ═══════════════════════════════════════════════════════════════

pub(crate) fn run_hr(source: &str) -> Vec<String> {
    register_memory_bridge();
    clear_memory();

    let tokens = tokenize(source).unwrap_or_else(|e| {
        panic!(
            "Lexer failed:\n{}\n\nSource (first 500 chars):\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n"),
            source.chars().take(500).collect::<String>()
        )
    });
    let program = parse(tokens).unwrap_or_else(|e| {
        panic!(
            "Parser failed:\n{}\n\nSource (first 500 chars):\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n"),
            source.chars().take(500).collect::<String>()
        )
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        panic!(
            "Interpreter failed:\n{}\n\nSource (first 500 chars):\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n"),
            source.chars().take(500).collect::<String>()
        )
    });
    env.get_output().to_vec()
}

// ═══════════════════════════════════════════════════════════════
//  Load real HR-Lang source files at compile time
// ═══════════════════════════════════════════════════════════════

pub(crate) const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
pub(crate) const NET_CONSTANTS_HR: &str = include_str!("../boot/src/net/constants.hr");
pub(crate) const IPV4_HR: &str = include_str!("../boot/src/net/ipv4.hr");
pub(crate) const TCP_HR: &str = include_str!("../boot/src/net/tcp.hr");
pub(crate) const ETHERNET_HR: &str = include_str!("../boot/src/net/ethernet.hr");
pub(crate) const E1000_HR: &str = include_str!("../boot/src/drivers/e1000.hr");
pub(crate) const EPOLL_HR: &str = include_str!("../boot/src/kernel/epoll.hr");
pub(crate) const HTTP2_HR: &str = include_str!("../boot/src/net/http2.hr");
pub(crate) const HTTP_HR: &str = include_str!("../boot/src/net/http.hr");
pub(crate) const ARP_HR: &str = include_str!("../boot/src/net/arp.hr");
pub(crate) const UDP_HR: &str = include_str!("../boot/src/net/udp.hr");
pub(crate) const ICMP_HR: &str = include_str!("../boot/src/net/icmp.hr");
pub(crate) const TLS_HR: &str = concat!(
    include_str!("../boot/src/net/tls_crypto.hr"),
    "\n",
    include_str!("../boot/src/net/tls.hr")
);
pub(crate) const QUIC_HR: &str = include_str!("../boot/src/net/quic.hr");
pub(crate) const DISPATCH_HR: &str = include_str!("../boot/src/net/dispatch.hr");

/// Constants needed by the networking code but not defined in constants.hr.
/// These are normally set by the build system's concatenation step.
pub(crate) const NET_CONSTANTS_PREAMBLE: &str = r#"
    ~//~ Network protocol constants
    og d-_-b ETH_HEADER_SIZE   ~> 14 >_<
    og d-_-b IP_HEADER_SIZE    ~> 20 >_<
    og d-_-b TCP_HEADER_SIZE   ~> 20 >_<
    og d-_-b MASK_U16          ~> 65535 >_<
    og d-_-b ETH_TYPE_IPV4     ~> 2048 >_<
    og d-_-b ETH_TYPE_ARP      ~> 2054 >_<
    og d-_-b IP_PROTO_TCP      ~> 6 >_<
    og d-_-b IP_PROTO_ICMP     ~> 1 >_<
    og d-_-b IP_PROTO_UDP      ~> 17 >_<
    og d-_-b TCP_FIN           ~> 1 >_<
    og d-_-b TCP_SYN           ~> 2 >_<
    og d-_-b TCP_PSH           ~> 8 >_<
    og d-_-b TCP_ACK           ~> 16 >_<
    og d-_-b TCP_MSS           ~> 1440 >_<
    og d-_-b NET_PKT_SCRATCH   ~> 4194304 >_<
    og d-_-b MEM_SOCKET_CONN_STATE ~> 11798528 >_<
    og d-_-b SOCKET_CONN_SIZE      ~> 48 >_<

    ~//~ Dummy SerialPort stub for tests
    drip SerialPort {uwu}
        d-_-b data_port >_<
        d-_-b lsr_port >_<
    {owo}
    lock_in SerialPort {uwu}
        cook println |me, $_$ msg| {uwu} cooked >_< {owo}
        cook print |me, $_$ msg| {uwu} cooked >_< {owo}
        cook print_num |me, d-_-b num| {uwu} cooked >_< {owo}
        cook newline |me| {uwu} cooked >_< {owo}
    {owo}

    ~//~ Our MAC address (52:54:00:12:34:56)
    og d-_-b OUR_MAC_0  ~> 82 >_<
    og d-_-b OUR_MAC_1  ~> 84 >_<
    og d-_-b OUR_MAC_2  ~> 0 >_<
    og d-_-b OUR_MAC_3  ~> 18 >_<
    og d-_-b OUR_MAC_4  ~> 52 >_<
    og d-_-b OUR_MAC_5  ~> 86 >_<

    ~//~ Our IP address (10.0.2.15)
    og d-_-b OUR_IP_0  ~> 10 >_<
    og d-_-b OUR_IP_1  ~> 0 >_<
    og d-_-b OUR_IP_2  ~> 2 >_<
    og d-_-b OUR_IP_3  ~> 15 >_<

    ~//~ E1000 NIC constants
    og d-_-b E1000_TDH         ~> 14352 >_<
    og d-_-b E1000_TDT         ~> 14360 >_<
    og d-_-b E1000_TXD_CMD_EOP ~> 1 >_<
    og d-_-b E1000_TXD_CMD_RS  ~> 8 >_<
    og d-_-b NET_PKT_BUF_SIZE  ~> 2048 >_<
    og d-_-b NET_NUM_RX_DESC   ~> 256 >_<
    og d-_-b NET_NUM_TX_DESC   ~> 32 >_<
    og d-_-b NET_RX_DESC_BASE  ~> 10809344 >_<
    og d-_-b NET_RX_BUF_BASE   ~> 10813440 >_<
    og d-_-b NET_TX_DESC_BASE  ~> 11608064 >_<
    og d-_-b NET_TX_BUF_BASE   ~> 11612160 >_<
    og d-_-b MEM_NET_MMIO_BASE ~> 11680768 >_<
    og d-_-b MEM_NET_ENABLED   ~> 11680772 >_<
    og d-_-b MEM_NET_RX_TAIL   ~> 11680776 >_<
    og d-_-b MEM_NET_TX_TAIL   ~> 11680780 >_<
    og d-_-b MEM_NET_DRV_STATE ~> 11864576 >_<
    og d-_-b HTTP_RESP_BUF     ~> 11681792 >_<

    cook dma_translate_phys |d-_-b addr, d-_-b flags| ~> d-_-b {uwu}
        cooked addr >_<
    {owo}
"#;

/// Build source with constants + networking libraries + test code.
pub(crate) fn net_source(test_code: &str) -> String {
    format!(
        "{CONSTANTS_HR}\n{NET_CONSTANTS_HR}\n{NET_CONSTANTS_PREAMBLE}\n{E1000_HR}\n{IPV4_HR}\n{TCP_HR}\n{ETHERNET_HR}\n{test_code}"
    )
}

pub(crate) fn net_http_source(test_code: &str) -> String {
    format!(
        "{CONSTANTS_HR}\n{NET_CONSTANTS_HR}\n{NET_CONSTANTS_PREAMBLE}\n{E1000_HR}\n{IPV4_HR}\n{TCP_HR}\n{ETHERNET_HR}\n{HTTP_HR}\n{test_code}"
    )
}

// ═══════════════════════════════════════════════════════════════
//  1. net_write_u16 / net_write_u32 round-trip tests
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn net_write_u16_roundtrip() {
    let src = net_source(
        r#"
        ~//~ Write 0x1234 at address 1000, read back
        net_write_u16 1000 / 4660 // >_<
        jk d-_-b hi ~> hr_memory_read_u8 1000 // >_<
        jk d-_-b lo ~> hr_memory_read_u8 1001 // >_<
        jk d-_-b val ~> (hi <<> 8) |> lo >_<
        ngl val >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "4660",
        "net_write_u16 round-trip: 0x1234 = 4660"
    );
}

#[test]
pub(crate) fn net_write_u16_zero() {
    let src = net_source(
        r#"
        net_write_u16 1000 / 0 // >_<
        jk d-_-b hi ~> hr_memory_read_u8 1000 // >_<
        jk d-_-b lo ~> hr_memory_read_u8 1001 // >_<
        ngl hi >_<
        ngl lo >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0");
    assert_eq!(out[1], "0");
}

#[test]
pub(crate) fn net_write_u16_max() {
    let src = net_source(
        r#"
        net_write_u16 1000 / 65535 // >_<
        jk d-_-b hi ~> hr_memory_read_u8 1000 // >_<
        jk d-_-b lo ~> hr_memory_read_u8 1001 // >_<
        ngl hi >_<
        ngl lo >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "255", "high byte of 0xFFFF");
    assert_eq!(out[1], "255", "low byte of 0xFFFF");
}

#[test]
pub(crate) fn net_write_u32_roundtrip() {
    let src = net_source(
        r#"
        ~//~ Write 0xDEADBEEF at address 2000, read back
        net_write_u32 2000 / 3735928559 // >_<
        jk d-_-b b0 ~> hr_memory_read_u8 2000 // >_<
        jk d-_-b b1 ~> hr_memory_read_u8 2001 // >_<
        jk d-_-b b2 ~> hr_memory_read_u8 2002 // >_<
        jk d-_-b b3 ~> hr_memory_read_u8 2003 // >_<
        jk d-_-b val ~> (b0 <<> 24) |> (b1 <<> 16) |> (b2 <<> 8) |> b3 >_<
        ngl val >_<
        ~//~ Also verify individual bytes: 0xDE=222, 0xAD=173, 0xBE=190, 0xEF=239
        ngl b0 >_<
        ngl b1 >_<
        ngl b2 >_<
        ngl b3 >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "3735928559", "net_write_u32 round-trip: 0xDEADBEEF");
    assert_eq!(out[1], "222", "0xDE = 222");
    assert_eq!(out[2], "173", "0xAD = 173");
    assert_eq!(out[3], "190", "0xBE = 190");
    assert_eq!(out[4], "239", "0xEF = 239");
}

// ═══════════════════════════════════════════════════════════════
//  2. IP checksum tests (RFC 1071)
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn ip_checksum_rfc1071_test_vector() {
    // RFC 1071 example: 0x0001, 0xF203, 0xF4F5, 0xF6F7
    // Expected checksum: 0x220D = 8717
    let src = net_source(
        r#"
        ~//~ Write RFC 1071 test vector bytes into memory at address 5000
        hr_memory_write_u8 5000 / 0 // >_<
        hr_memory_write_u8 5001 / 1 // >_<
        hr_memory_write_u8 5002 / 242 // >_<
        hr_memory_write_u8 5003 / 3 // >_<
        hr_memory_write_u8 5004 / 244 // >_<
        hr_memory_write_u8 5005 / 245 // >_<
        hr_memory_write_u8 5006 / 246 // >_<
        hr_memory_write_u8 5007 / 247 // >_<
        jk d-_-b cksum ~> ip_checksum 5000 / 8 // >_<
        ngl cksum >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "8717",
        "RFC 1071 test vector: 0x220D = 8717"
    );
}

#[test]
pub(crate) fn ip_checksum_all_zeros() {
    let src = net_source(
        r#"
        ~//~ 20 bytes of zeros at address 6000
        grind i <-- 0..20 {uwu}
            hr_memory_write_u8 6000 +_+ i / 0 // >_<
        {owo}
        jk d-_-b cksum ~> ip_checksum 6000 / 20 // >_<
        ngl cksum >_<
    "#,
    );
    let out = run_hr(&src);
    // sum = 0, ~0 & 0xFFFF = 0xFFFF = 65535
    assert_eq!(
        out.last().unwrap(),
        "65535",
        "All-zeros checksum should be 0xFFFF"
    );
}

#[test]
pub(crate) fn ip_checksum_verification_round_trip() {
    // Build an IP header, compute checksum, set it, then verify the whole
    // thing checksums to 0.
    let src = net_source(
        r#"
        ~//~ Build a minimal IP header at address 7000
        ~//~ Byte 0: version+IHL = 0x45
        jk d-_-b ver_ihl ~> 68 +_+ 1 >_<
        hr_memory_write_u8 7000 / ver_ihl // >_<
        hr_memory_write_u8 7001 / 0 // >_<
        ~//~ Total length = 40 (0x0028)
        hr_memory_write_u8 7002 / 0 // >_<
        hr_memory_write_u8 7003 / 40 // >_<
        ~//~ ID = 0
        hr_memory_write_u8 7004 / 0 // >_<
        hr_memory_write_u8 7005 / 0 // >_<
        ~//~ Flags+frag = 0x4000 = DF
        hr_memory_write_u8 7006 / 64 // >_<
        hr_memory_write_u8 7007 / 0 // >_<
        ~//~ TTL = 64
        hr_memory_write_u8 7008 / 64 // >_<
        ~//~ Protocol = TCP (6)
        hr_memory_write_u8 7009 / 6 // >_<
        ~//~ Checksum = 0 (will compute)
        hr_memory_write_u8 7010 / 0 // >_<
        hr_memory_write_u8 7011 / 0 // >_<
        ~//~ Source IP: 192.168.1.1
        hr_memory_write_u8 7012 / 192 // >_<
        hr_memory_write_u8 7013 / 168 // >_<
        hr_memory_write_u8 7014 / 1 // >_<
        hr_memory_write_u8 7015 / 1 // >_<
        ~//~ Dest IP: 10.0.0.1
        hr_memory_write_u8 7016 / 10 // >_<
        hr_memory_write_u8 7017 / 0 // >_<
        hr_memory_write_u8 7018 / 0 // >_<
        hr_memory_write_u8 7019 / 1 // >_<

        ~//~ Compute checksum
        jk d-_-b cksum ~> ip_checksum 7000 / 20 // >_<
        ~//~ Set checksum bytes
        jk d-_-b ck_hi ~> (cksum <>> 8) &> 255 >_<
        jk d-_-b ck_lo ~> cksum &> 255 >_<
        hr_memory_write_u8 7010 / ck_hi // >_<
        hr_memory_write_u8 7011 / ck_lo // >_<

        ~//~ Verify: checksum of complete header should be 0
        jk d-_-b verify ~> ip_checksum 7000 / 20 // >_<
        ngl verify >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "0",
        "IP checksum verification must yield 0"
    );
}

// ═══════════════════════════════════════════════════════════════
//  3. TCP port parsing tests
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn tcp_get_src_port_big_endian() {
    // TCP src port at bytes 0-1 of TCP header, big-endian
    // Port 8080 = 0x1F90 -> bytes: 0x1F=31, 0x90=144
    let src = net_source(
        r#"
        ~//~ Write TCP header at address 8000
        hr_memory_write_u8 8000 / 31 // >_<
        hr_memory_write_u8 8001 / 144 // >_<
        jk d-_-b port ~> tcp_get_src_port 8000 // >_<
        ngl port >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "8080",
        "TCP src port 8080 from big-endian bytes"
    );
}

#[test]
pub(crate) fn tcp_get_dst_port_big_endian() {
    // TCP dst port at bytes 2-3 of TCP header
    // Port 443 = 0x01BB -> bytes: 0x01=1, 0xBB=187
    let src = net_source(
        r#"
        hr_memory_write_u8 8002 / 1 // >_<
        hr_memory_write_u8 8003 / 187 // >_<
        jk d-_-b port ~> tcp_get_dst_port 8000 // >_<
        ngl port >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "443",
        "TCP dst port 443 from big-endian bytes"
    );
}

#[test]
pub(crate) fn tcp_get_port_80() {
    // Port 80 = 0x0050 -> bytes: 0x00=0, 0x50=80
    let src = net_source(
        r#"
        hr_memory_write_u8 9000 / 0 // >_<
        hr_memory_write_u8 9001 / 80 // >_<
        jk d-_-b port ~> tcp_get_src_port 9000 // >_<
        ngl port >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "80",
        "TCP port 80 from big-endian bytes"
    );
}

// ═══════════════════════════════════════════════════════════════
//  4. TCP seq/ack parsing tests
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn tcp_get_seq_parsing() {
    // Seq number at bytes 4-7 of TCP header, big-endian
    // Seq = 0x00001000 = 4096 -> bytes: 0, 0, 16, 0
    let src = net_source(
        r#"
        jk d-_-b base ~> 10000 >_<
        hr_memory_write_u8 base +_+ 4 / 0 // >_<
        hr_memory_write_u8 base +_+ 5 / 0 // >_<
        hr_memory_write_u8 base +_+ 6 / 16 // >_<
        hr_memory_write_u8 base +_+ 7 / 0 // >_<
        jk d-_-b seq ~> tcp_get_seq base // >_<
        ngl seq >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out.last().unwrap(), "4096", "TCP seq 4096");
}

#[test]
pub(crate) fn tcp_get_ack_parsing() {
    // Ack number at bytes 8-11 of TCP header, big-endian
    // Ack = 0x00002000 = 8192 -> bytes: 0, 0, 32, 0
    let src = net_source(
        r#"
        jk d-_-b base ~> 11000 >_<
        hr_memory_write_u8 base +_+ 8 / 0 // >_<
        hr_memory_write_u8 base +_+ 9 / 0 // >_<
        hr_memory_write_u8 base +_+ 10 / 32 // >_<
        hr_memory_write_u8 base +_+ 11 / 0 // >_<
        jk d-_-b ack ~> tcp_get_ack base // >_<
        ngl ack >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out.last().unwrap(), "8192", "TCP ack 8192");
}

#[test]
pub(crate) fn tcp_get_seq_large_value() {
    // Seq = 0xCAFEBABE = 3405691582 -> bytes: 202, 254, 186, 190
    let src = net_source(
        r#"
        jk d-_-b base ~> 12000 >_<
        hr_memory_write_u8 base +_+ 4 / 202 // >_<
        hr_memory_write_u8 base +_+ 5 / 254 // >_<
        hr_memory_write_u8 base +_+ 6 / 186 // >_<
        hr_memory_write_u8 base +_+ 7 / 190 // >_<
        jk d-_-b seq ~> tcp_get_seq base // >_<
        ngl seq >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out.last().unwrap(), "3405691582", "TCP seq 0xCAFEBABE");
}

// ═══════════════════════════════════════════════════════════════
//  5. TCP flags parsing tests
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn tcp_get_flags_syn() {
    // Flags byte at offset 13 of TCP header
    // SYN = 0x02
    let src = net_source(
        r#"
        jk d-_-b base ~> 13000 >_<
        hr_memory_write_u8 base +_+ 13 / 2 // >_<
        jk d-_-b flags ~> tcp_get_flags base // >_<
        ngl flags >_<
        ~//~ Check SYN flag is set
        ngl flags &> TCP_SYN >_<
        ~//~ Check ACK is not set
        ngl flags &> TCP_ACK >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "2", "Flags byte = SYN (2)");
    assert_eq!(out[1], "2", "SYN flag is set");
    assert_eq!(out[2], "0", "ACK flag is not set");
}

#[test]
pub(crate) fn tcp_get_flags_syn_ack() {
    // SYN+ACK = 0x12 = 18
    let src = net_source(
        r#"
        jk d-_-b base ~> 14000 >_<
        hr_memory_write_u8 base +_+ 13 / 18 // >_<
        jk d-_-b flags ~> tcp_get_flags base // >_<
        ngl flags &> TCP_SYN >_<
        ngl flags &> TCP_ACK >_<
        ngl flags &> TCP_FIN >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "2", "SYN flag set in SYN+ACK");
    assert_eq!(out[1], "16", "ACK flag set in SYN+ACK");
    assert_eq!(out[2], "0", "FIN flag not set in SYN+ACK");
}

#[test]
pub(crate) fn tcp_get_flags_fin_ack() {
    // FIN+ACK = 0x11 = 17
    let src = net_source(
        r#"
        jk d-_-b base ~> 15000 >_<
        hr_memory_write_u8 base +_+ 13 / 17 // >_<
        jk d-_-b flags ~> tcp_get_flags base // >_<
        ngl flags &> TCP_FIN >_<
        ngl flags &> TCP_ACK >_<
        ngl flags &> TCP_SYN >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "FIN flag set");
    assert_eq!(out[1], "16", "ACK flag set");
    assert_eq!(out[2], "0", "SYN flag not set");
}

// ═══════════════════════════════════════════════════════════════
//  6. TCP header length tests
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn tcp_get_header_len_standard() {
    // Data offset at byte 12, high nibble
    // data_offset = 5 -> header len = 20
    // Byte = 0x50 = 80
    let src = net_source(
        r#"
        jk d-_-b base ~> 16000 >_<
        hr_memory_write_u8 base +_+ 12 / 80 // >_<
        jk d-_-b hlen ~> tcp_get_header_len base // >_<
        ngl hlen >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out.last().unwrap(), "20", "data_offset=5 -> header_len=20");
}

#[test]
pub(crate) fn tcp_get_header_len_with_options() {
    // data_offset = 8 -> header len = 32
    // Byte = 0x80 = 128
    let src = net_source(
        r#"
        jk d-_-b base ~> 17000 >_<
        hr_memory_write_u8 base +_+ 12 / 128 // >_<
        jk d-_-b hlen ~> tcp_get_header_len base // >_<
        ngl hlen >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out.last().unwrap(), "32", "data_offset=8 -> header_len=32");
}

#[test]
pub(crate) fn tcp_get_header_len_maximum() {
    // data_offset = 15 -> header len = 60
    // Byte = 0xF0 = 240
    let src = net_source(
        r#"
        jk d-_-b base ~> 18000 >_<
        hr_memory_write_u8 base +_+ 12 / 240 // >_<
        jk d-_-b hlen ~> tcp_get_header_len base // >_<
        ngl hlen >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "60",
        "data_offset=15 -> header_len=60 (max)"
    );
}

// ═══════════════════════════════════════════════════════════════
//  7. TCP checksum tests
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn tcp_checksum_verification_round_trip() {
    // Build a TCP segment with known src/dst IP, compute checksum,
    // set it, then verify the whole thing checksums to 0.
    let src = net_source(
        r#"
        jk d-_-b tcp_base ~> 20000 >_<

        ~//~ Build a 20-byte TCP header: src_port=49152, dst_port=80
        net_write_u16 tcp_base / 49152 // >_<
        jk d-_-b dp_addr ~> tcp_base +_+ 2 >_<
        net_write_u16 dp_addr / 80 // >_<
        ~//~ seq = 1000
        jk d-_-b seq_addr ~> tcp_base +_+ 4 >_<
        net_write_u32 seq_addr / 1000 // >_<
        ~//~ ack = 0
        jk d-_-b ack_addr ~> tcp_base +_+ 8 >_<
        net_write_u32 ack_addr / 0 // >_<
        ~//~ data_offset = 5 (0x50), flags = SYN (2)
        jk d-_-b doff_addr ~> tcp_base +_+ 12 >_<
        hr_memory_write_u8 doff_addr / 80 // >_<
        jk d-_-b flags_addr ~> tcp_base +_+ 13 >_<
        hr_memory_write_u8 flags_addr / 2 // >_<
        ~//~ window = 8192
        jk d-_-b win_addr ~> tcp_base +_+ 14 >_<
        net_write_u16 win_addr / 8192 // >_<
        ~//~ checksum = 0 (placeholder)
        jk d-_-b ck_addr ~> tcp_base +_+ 16 >_<
        net_write_u16 ck_addr / 0 // >_<
        ~//~ urgent = 0
        jk d-_-b urg_addr ~> tcp_base +_+ 18 >_<
        net_write_u16 urg_addr / 0 // >_<

        ~//~ Compute checksum with pseudo-header
        ~//~ src IP: 192.168.1.1, dst IP: 10.0.0.1
        jk d-_-b cksum ~> tcp_checksum tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        ~//~ Set checksum
        jk d-_-b ck_hi ~> (cksum <>> 8) &> 255 >_<
        jk d-_-b ck_lo ~> cksum &> 255 >_<
        hr_memory_write_u8 ck_addr / ck_hi // >_<
        jk d-_-b ck_addr2 ~> ck_addr +_+ 1 >_<
        hr_memory_write_u8 ck_addr2 / ck_lo // >_<

        ~//~ Verify
        jk d-_-b verify ~> tcp_checksum tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        ngl verify >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "0",
        "TCP checksum verification must yield 0"
    );
}

#[test]
pub(crate) fn tcp_validate_window_valid_in_window() {
    let src = net_source(
        r#"
        jk d-_-b tcp_base ~> 21000 >_<
        net_write_u16 tcp_base / 49152 // >_<
        jk d-_-b dp_addr ~> tcp_base +_+ 2 >_<
        net_write_u16 dp_addr / 80 // >_<
        jk d-_-b seq_addr ~> tcp_base +_+ 4 >_<
        net_write_u32 seq_addr / 1000 // >_<
        jk d-_-b ack_addr ~> tcp_base +_+ 8 >_<
        net_write_u32 ack_addr / 0 // >_<
        jk d-_-b doff_addr ~> tcp_base +_+ 12 >_<
        hr_memory_write_u8 doff_addr / 80 // >_<
        jk d-_-b flags_addr ~> tcp_base +_+ 13 >_<
        hr_memory_write_u8 flags_addr / 2 // >_<
        jk d-_-b win_addr ~> tcp_base +_+ 14 >_<
        net_write_u16 win_addr / 8192 // >_<
        jk d-_-b ck_addr ~> tcp_base +_+ 16 >_<
        net_write_u16 ck_addr / 0 // >_<
        jk d-_-b urg_addr ~> tcp_base +_+ 18 >_<
        net_write_u16 urg_addr / 0 // >_<

        jk d-_-b cksum ~> tcp_checksum tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        ngl cksum >_<
        jk d-_-b ck_hi ~> (cksum <>> 8) &> 255 >_<
        jk d-_-b ck_lo ~> cksum &> 255 >_<
        hr_memory_write_u8 ck_addr / ck_hi // >_<
        jk d-_-b ck_addr2 ~> ck_addr +_+ 1 >_<
        hr_memory_write_u8 ck_addr2 / ck_lo // >_<

        jk d-_-b check_zero ~> tcp_checksum tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        ngl check_zero >_<

        ~//~ Validate sequence 1000 against rcv_nxt=1000, rcv_wnd=8192
        jk d-_-b valid ~> tcp_validate_window 1000 / 0 / 1000 / 8192 / tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        ngl valid >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "1",
        "In-window sequence + valid checksum -> 1"
    );
}

#[test]
pub(crate) fn tcp_validate_window_out_of_window_rejected() {
    let src = net_source(
        r#"
        jk d-_-b tcp_base ~> 21500 >_<
        net_write_u16 tcp_base / 49152 // >_<
        jk d-_-b dp_addr ~> tcp_base +_+ 2 >_<
        net_write_u16 dp_addr / 80 // >_<
        jk d-_-b seq_addr ~> tcp_base +_+ 4 >_<
        net_write_u32 seq_addr / 500 // >_<
        jk d-_-b ack_addr ~> tcp_base +_+ 8 >_<
        net_write_u32 ack_addr / 0 // >_<
        jk d-_-b doff_addr ~> tcp_base +_+ 12 >_<
        hr_memory_write_u8 doff_addr / 80 // >_<
        jk d-_-b flags_addr ~> tcp_base +_+ 13 >_<
        hr_memory_write_u8 flags_addr / 2 // >_<
        jk d-_-b win_addr ~> tcp_base +_+ 14 >_<
        net_write_u16 win_addr / 8192 // >_<
        jk d-_-b ck_addr ~> tcp_base +_+ 16 >_<
        net_write_u16 ck_addr / 0 // >_<
        jk d-_-b urg_addr ~> tcp_base +_+ 18 >_<
        net_write_u16 urg_addr / 0 // >_<

        jk d-_-b cksum ~> tcp_checksum tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        jk d-_-b ck_hi ~> (cksum <>> 8) &> 255 >_<
        jk d-_-b ck_lo ~> cksum &> 255 >_<
        hr_memory_write_u8 ck_addr / ck_hi // >_<
        jk d-_-b ck_addr2 ~> ck_addr +_+ 1 >_<
        hr_memory_write_u8 ck_addr2 / ck_lo // >_<

        ~//~ Sequence 500 is below rcv_nxt=1000
        jk d-_-b valid_low ~> tcp_validate_window 500 / 0 / 1000 / 8192 / tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        ngl valid_low >_<

        ~//~ Sequence 10000 is above rcv_nxt+rcv_wnd (1000 + 8192 = 9192)
        jk d-_-b valid_high ~> tcp_validate_window 10000 / 0 / 1000 / 8192 / tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        ngl valid_high >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "Sequence below rcv_nxt rejected (0)");
    assert_eq!(out[1], "0", "Sequence above rcv_nxt+rcv_wnd rejected (0)");
}

#[test]
pub(crate) fn tcp_validate_window_invalid_checksum_rejected() {
    let src = net_source(
        r#"
        jk d-_-b tcp_base ~> 21800 >_<
        net_write_u16 tcp_base / 49152 // >_<
        jk d-_-b dp_addr ~> tcp_base +_+ 2 >_<
        net_write_u16 dp_addr / 80 // >_<
        jk d-_-b seq_addr ~> tcp_base +_+ 4 >_<
        net_write_u32 seq_addr / 1000 // >_<
        jk d-_-b ack_addr ~> tcp_base +_+ 8 >_<
        net_write_u32 ack_addr / 0 // >_<
        jk d-_-b doff_addr ~> tcp_base +_+ 12 >_<
        hr_memory_write_u8 doff_addr / 80 // >_<
        jk d-_-b flags_addr ~> tcp_base +_+ 13 >_<
        hr_memory_write_u8 flags_addr / 2 // >_<
        jk d-_-b win_addr ~> tcp_base +_+ 14 >_<
        net_write_u16 win_addr / 8192 // >_<
        ~//~ Corrupt checksum field
        jk d-_-b ck_addr ~> tcp_base +_+ 16 >_<
        net_write_u16 ck_addr / 12345 // >_<
        jk d-_-b urg_addr ~> tcp_base +_+ 18 >_<
        net_write_u16 urg_addr / 0 // >_<

        ~//~ Checksum is corrupt -> should fail
        jk d-_-b valid ~> tcp_validate_window 1000 / 0 / 1000 / 8192 / tcp_base / 20 / 192 / 168 / 1 / 1 / 10 / 0 / 0 / 1 // >_<
        ngl valid >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out.last().unwrap(), "0", "Invalid checksum rejected (0)");
}

#[test]
pub(crate) fn tcp_send_response_zero_copy_e1000() {
    let src = net_source(
        r#"
        ~//~ Enable network driver in memory
        hr_memory_write_u32 MEM_NET_ENABLED / 1 // >_<
        hr_memory_write_u32 MEM_NET_MMIO_BASE / 4036608000 // >_<
        hr_memory_write_u32 MEM_NET_TX_TAIL / 0 // >_<

        ~//~ Build mock incoming packet at 30000
        jk d-_-b pkt ~> 30000 >_<
        ~//~ Src MAC: 00:11:22:33:44:55
        hr_memory_write_u8 pkt +_+ 6 / 0 // >_<
        hr_memory_write_u8 pkt +_+ 7 / 17 // >_<
        hr_memory_write_u8 pkt +_+ 8 / 34 // >_<
        hr_memory_write_u8 pkt +_+ 9 / 51 // >_<
        hr_memory_write_u8 pkt +_+ 10 / 68 // >_<
        hr_memory_write_u8 pkt +_+ 11 / 85 // >_<
        ~//~ Src IP at pkt + ETH_HEADER_SIZE (14) + 12: 192.168.1.100 (192, 168, 1, 100)
        hr_memory_write_u8 pkt +_+ 26 / 192 // >_<
        hr_memory_write_u8 pkt +_+ 27 / 168 // >_<
        hr_memory_write_u8 pkt +_+ 28 / 1 // >_<
        hr_memory_write_u8 pkt +_+ 29 / 100 // >_<

        ~//~ Send response (0 payload)
        tcp_send_response pkt / 80 / 49152 / 1000 / 2000 / TCP_ACK / 0 / 0 // >_<

        ~//~ Verify TX buffer was written directly inside DMA ring (NET_TX_BUF_BASE = 11612160)
        jk d-_-b buf ~> NET_TX_BUF_BASE >_<
        ~//~ Dest MAC should match incoming Src MAC: 00:11:22:33:44:55
        ngl hr_memory_read_u8 buf +_+ 0 // >_<
        ngl hr_memory_read_u8 buf +_+ 1 // >_<
        ngl hr_memory_read_u8 buf +_+ 5 // >_<
        ~//~ Ethernet type: IPv4 (0x0800 = 2048 -> high byte 8, low byte 0)
        ngl hr_memory_read_u8 buf +_+ 12 // >_<
        ngl hr_memory_read_u8 buf +_+ 13 // >_<
        ~//~ IP Dest should match incoming Src IP (192.168.1.100)
        ngl hr_memory_read_u8 buf +_+ 30 // >_<
        ngl hr_memory_read_u8 buf +_+ 33 // >_<
        ~//~ TCP Src Port should be 80 (high=0, low=80)
        ngl hr_memory_read_u8 buf +_+ 34 // >_<
        ngl hr_memory_read_u8 buf +_+ 35 // >_<
        ~//~ Check descriptor offset 8 for len_cmd: cso should be 50 (0x32) at byte offset 16..23 inside len_cmd
        jk d-_-b desc ~> NET_TX_DESC_BASE >_<
        jk d-_-b len_cmd ~> hr_memory_read_u32 desc +_+ 8 // >_<
        jk d-_-b cso ~> (len_cmd <>> 16) &> 255 >_<
        ngl cso >_<
        ~//~ Descriptor offset 12: css should be 34 (0x22)
        jk d-_-b css_stat ~> hr_memory_read_u32 desc +_+ 12 // >_<
        jk d-_-b css ~> (css_stat <>> 8) &> 255 >_<
        ngl css >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "Dest MAC byte 0");
    assert_eq!(out[1], "17", "Dest MAC byte 1");
    assert_eq!(out[2], "85", "Dest MAC byte 5");
    assert_eq!(out[3], "8", "Ethertype high byte 0x08");
    assert_eq!(out[4], "0", "Ethertype low byte 0x00");
    assert_eq!(out[5], "192", "IP Dest byte 0");
    assert_eq!(out[6], "100", "IP Dest byte 3");
    assert_eq!(out[7], "0", "TCP Src Port high byte");
    assert_eq!(out[8], "80", "TCP Src Port low byte");
    assert_eq!(out[9], "50", "E1000 TX Descriptor CSO = 50");
    assert_eq!(out[10], "34", "E1000 TX Descriptor CSS = 34");
}

// ═══════════════════════════════════════════════════════════════
//  8. IP header read functions
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn ip_get_protocol_reads_byte_9() {
    let src = net_source(
        r#"
        jk d-_-b base ~> 22000 >_<
        hr_memory_write_u8 base +_+ 9 / 6 // >_<
        jk d-_-b proto ~> ip_get_protocol base // >_<
        ngl proto >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out.last().unwrap(), "6", "ip_get_protocol reads TCP (6)");
}

#[test]
pub(crate) fn ip_get_src_reads_bytes_12_to_15() {
    let src = net_source(
        r#"
        jk d-_-b base ~> 23000 >_<
        hr_memory_write_u8 base +_+ 12 / 192 // >_<
        hr_memory_write_u8 base +_+ 13 / 168 // >_<
        hr_memory_write_u8 base +_+ 14 / 1 // >_<
        hr_memory_write_u8 base +_+ 15 / 100 // >_<
        ngl ip_get_src base / 0 // >_<
        ngl ip_get_src base / 1 // >_<
        ngl ip_get_src base / 2 // >_<
        ngl ip_get_src base / 3 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "192");
    assert_eq!(out[1], "168");
    assert_eq!(out[2], "1");
    assert_eq!(out[3], "100");
}

#[test]
pub(crate) fn ip_get_total_len_reads_bytes_2_3() {
    // Total length at bytes 2-3, big-endian
    // 0x0028 = 40
    let src = net_source(
        r#"
        jk d-_-b base ~> 24000 >_<
        hr_memory_write_u8 base +_+ 2 / 0 // >_<
        hr_memory_write_u8 base +_+ 3 / 40 // >_<
        jk d-_-b tlen ~> ip_get_total_len base // >_<
        ngl tlen >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "40",
        "ip_get_total_len for 40-byte packet"
    );
}

// ═══════════════════════════════════════════════════════════════
//  9. Ethernet ethertype parsing
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn eth_get_ethertype_ipv4() {
    // EtherType at bytes 12-13, big-endian
    // IPv4 = 0x0800 = 2048 -> bytes: 8, 0
    let src = net_source(
        r#"
        jk d-_-b base ~> 25000 >_<
        hr_memory_write_u8 base +_+ 12 / 8 // >_<
        hr_memory_write_u8 base +_+ 13 / 0 // >_<
        jk d-_-b etype ~> eth_get_ethertype base // >_<
        ngl etype >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "2048",
        "eth_get_ethertype returns IPv4 (0x0800 = 2048)"
    );
}

#[test]
pub(crate) fn eth_get_ethertype_arp() {
    // ARP = 0x0806 = 2054 -> bytes: 8, 6
    let src = net_source(
        r#"
        jk d-_-b base ~> 26000 >_<
        hr_memory_write_u8 base +_+ 12 / 8 // >_<
        hr_memory_write_u8 base +_+ 13 / 6 // >_<
        jk d-_-b etype ~> eth_get_ethertype base // >_<
        ngl etype >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(
        out.last().unwrap(),
        "2054",
        "eth_get_ethertype returns ARP (0x0806 = 2054)"
    );
}

// ═══════════════════════════════════════════════════════════════
//  10. Ethernet source MAC parsing
// ═══════════════════════════════════════════════════════════════

#[path = "submodules/networking_deep_tests_p2.rs"]
mod networking_deep_tests_p2;
#[path = "submodules/networking_deep_tests_p3.rs"]
mod networking_deep_tests_p3;
