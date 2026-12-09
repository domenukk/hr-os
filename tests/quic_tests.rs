//! QUIC Protocol Deep Tests (NET-09)
//!
//! Tests QUIC Long and Short Header parsing, Connection ID demuxing,
//! Packet Number decoding, and QUIC Frames (PADDING, PING, ACK, STREAM, CRYPTO).

use std::{collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

std::thread_local! {
    static THREAD_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

fn register_memory_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u8 expects 2 args, got {}",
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
                    "hr_memory_read_u8 expects 1 arg, got {}",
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
                    "hr_memory_write_u32 expects 2 args, got {}",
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
                    "hr_memory_read_u32 expects 1 arg, got {}",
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
                    "hr_memory_write_u16 expects 2 args, got {}",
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
                    "hr_memory_read_u16 expects 1 arg, got {}",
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

        rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| Ok(Value::Int(200)));
    });
}

fn clear_memory() {
    THREAD_MEM.with(|mem| {
        mem.borrow_mut().clear();
    });
}

fn run_hr(source: &str) -> Vec<String> {
    register_memory_bridge();
    clear_memory();

    let tokens = tokenize(source).unwrap_or_else(|e| {
        panic!("Lexer failed: {:?}", e);
    });
    let program = parse(tokens).unwrap_or_else(|e| {
        panic!("Parser failed: {:?}", e);
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        panic!("Interpreter failed: {:?}", e);
    });
    env.get_output().to_vec()
}

const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
const NET_CONSTANTS_HR: &str = include_str!("../boot/src/net/constants.hr");
const QUIC_HR: &str = include_str!("../boot/src/net/quic.hr");
const ETHERNET_HR: &str = include_str!("../boot/src/net/ethernet.hr");
const IPV4_HR: &str = include_str!("../boot/src/net/ipv4.hr");
const UDP_HR: &str = include_str!("../boot/src/net/udp.hr");
const DISPATCH_HR: &str = include_str!("../boot/src/net/dispatch.hr");
const ARP_HR: &str = include_str!("../boot/src/net/arp.hr");
const ICMP_HR: &str = include_str!("../boot/src/net/icmp.hr");
const TCP_HR: &str = include_str!("../boot/src/net/tcp.hr");
const HTTP_HR: &str = include_str!("../boot/src/net/http.hr");
const HTTP2_HR: &str = include_str!("../boot/src/net/http2.hr");

const PREAMBLE: &str = r#"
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

    cook dma_translate_phys |d-_-b addr, d-_-b flags| ~> d-_-b {uwu}
        cooked addr >_<
    {owo}

    cook epoll_notify_event |d-_-b fd, d-_-b events| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
"#;

fn quic_source(test_code: &str) -> String {
    format!("{CONSTANTS_HR}\n{NET_CONSTANTS_HR}\n{PREAMBLE}\n{QUIC_HR}\n{test_code}")
}

fn full_dispatch_source(test_code: &str) -> String {
    format!("{CONSTANTS_HR}\n{NET_CONSTANTS_HR}\n{PREAMBLE}\n{ETHERNET_HR}\n{IPV4_HR}\n{ARP_HR}\n{ICMP_HR}\n{TCP_HR}\n{UDP_HR}\n{HTTP_HR}\n{HTTP2_HR}\n{QUIC_HR}\n{DISPATCH_HR}\n{test_code}")
}

#[test]
fn test_quic_varint_decoder() {
    let src = quic_source(
        r#"
        ~//~ 1-byte varint: 0x25 = 37
        hr_memory_write_u8 1000 / 37 // >_<
        jk d-_-b v1_len ~> quic_read_varint_len 1000 / 0 // >_<
        jk d-_-b v1_val ~> quic_read_varint_val 1000 / 0 // >_<
        ngl v1_len >_<
        ngl v1_val >_<

        ~//~ 2-byte varint: 0x7B40 = 15296 -> 0x40 0x00 + 0x3B = 0x7B40 (prefix 01 = 0x40)
        hr_memory_write_u8 2000 / 0x7B // >_< ~//~ 0x7B = 01111011 (prefix 01, val 0x3B)
        hr_memory_write_u8 2001 / 0x40 // >_<
        jk d-_-b v2_len ~> quic_read_varint_len 2000 / 0 // >_<
        jk d-_-b v2_val ~> quic_read_varint_val 2000 / 0 // >_<
        ngl v2_len >_<
        ngl v2_val >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1");
    assert_eq!(out[1], "37");
    assert_eq!(out[2], "2");
    assert_eq!(out[3], "15168"); // 0x3B * 256 + 0x40 = 15168
}

#[test]
fn test_quic_pn_decoding() {
    let src = quic_source(
        r#"
        ~//~ max_pn = 100, truncated_pn = 101, pn_len = 1
        jk d-_-b pn1 ~> quic_decode_packet_number 101 / 1 / 100 // >_<
        ngl pn1 >_<

        ~//~ max_pn = 65530, truncated_pn = 5, pn_len = 2 -> wrap over 65536
        jk d-_-b pn2 ~> quic_decode_packet_number 5 / 2 / 65530 // >_<
        ngl pn2 >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "101");
    assert_eq!(out[1], "65541");
}

#[test]
fn test_quic_long_header_parsing() {
    let src = quic_source(
        r#"
        ~//~ Long Header packet at 5000:
        ~//~ Byte 0: 0xC0 (Form=1, Fixed=1, Type=Initial 0x00, PN_len=1 (0))
        hr_memory_write_u8 5000 / 192 // >_<
        ~//~ Version: 0x00000001 (QUIC v1)
        hr_memory_write_u8 5001 / 0 // >_<
        hr_memory_write_u8 5002 / 0 // >_<
        hr_memory_write_u8 5003 / 0 // >_<
        hr_memory_write_u8 5004 / 1 // >_<
        ~//~ DCID len = 8
        hr_memory_write_u8 5005 / 8 // >_<
        grind i <-- 0..8 {uwu} hr_memory_write_u8 5006 +_+ i / (i +_+ 1) // >_< {owo}
        ~//~ SCID len = 8
        hr_memory_write_u8 5014 / 8 // >_<
        grind i <-- 0..8 {uwu} hr_memory_write_u8 5015 +_+ i / (i +_+ 10) // >_< {owo}

        jk d-_-b is_long ~> quic_is_long_header 5000 // >_<
        jk d-_-b type_code ~> quic_get_long_header_type 5000 // >_<
        jk d-_-b version ~> quic_get_version 5000 // >_<
        jk d-_-b dcid_l ~> quic_get_dcid_len 5000 // >_<
        jk d-_-b scid_l ~> quic_get_scid_len 5000 // >_<

        ngl is_long >_<
        ngl type_code >_<
        ngl version >_<
        ngl dcid_l >_<
        ngl scid_l >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "is_long_header must be 1");
    assert_eq!(out[1], "0", "Long header type Initial = 0");
    assert_eq!(out[2], "1", "QUIC Version 1");
    assert_eq!(out[3], "8", "DCID len = 8");
    assert_eq!(out[4], "8", "SCID len = 8");
}

#[test]
fn test_quic_short_header_parsing() {
    let src = quic_source(
        r#"
        ~//~ Short Header packet at 6000:
        ~//~ Byte 0: 0x40 (Form=0, Fixed=1, PN_len=1)
        hr_memory_write_u8 6000 / 64 // >_<
        ~//~ DCID 8 bytes: 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8
        grind i <-- 0..8 {uwu} hr_memory_write_u8 6001 +_+ i / (161 +_+ i) // >_< {owo}

        jk d-_-b is_long ~> quic_is_long_header 6000 // >_<
        jk d-_-b dcid_l ~> quic_get_dcid_len 6000 // >_<
        jk d-_-b pn_l ~> quic_get_pn_len 6000 // >_<

        ngl is_long >_<
        ngl dcid_l >_<
        ngl pn_l >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "is_long_header must be 0 for short header");
    assert_eq!(out[1], "8", "DCID len = 8");
    assert_eq!(out[2], "1", "PN len = 1");
}

#[test]
fn test_quic_connection_demuxing() {
    let src = quic_source(
        r#"
        quic_init // >_<

        ~//~ Create DCID at address 7000 and SCID at 7010
        grind i <-- 0..8 {uwu} hr_memory_write_u8 7000 +_+ i / (i +_+ 1) // >_< {owo}
        grind i <-- 0..8 {uwu} hr_memory_write_u8 7010 +_+ i / (i +_+ 10) // >_< {owo}

        ~//~ Initial packet demuxing: should allocate slot 0
        jk d-_-b slot1 ~> quic_demux_connection 7000 / 8 / 7010 / 8 / 49152 / 1 // >_<
        ngl slot1 >_<

        ~//~ Second demuxing with same DCID: should return existing slot 0
        jk d-_-b slot2 ~> quic_demux_connection 7000 / 8 / 7010 / 8 / 49152 / 0 // >_<
        ngl slot2 >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "Initial allocation gets slot 0");
    assert_eq!(out[1], "0", "Subsequent lookup matches slot 0");
}

#[test]
fn test_quic_frame_parsing() {
    let src = quic_source(
        r#"
        jk SerialPort dummy ~> SerialPort {| data_port: 0, lsr_port: 0 |} >_<

        ~//~ Payload at address 8000:
        ~//~ Frame 1: PADDING (0x00)
        hr_memory_write_u8 8000 / 0 // >_<
        ~//~ Frame 2: PING (0x01)
        hr_memory_write_u8 8001 / 1 // >_<
        ~//~ Frame 3: CRYPTO (0x06), offset=0 (varint 0x00), len=4 (varint 0x04), payload=4 bytes
        hr_memory_write_u8 8002 / 6 // >_<
        hr_memory_write_u8 8003 / 0 // >_<
        hr_memory_write_u8 8004 / 4 // >_<
        hr_memory_write_u8 8005 / 1 // >_<
        hr_memory_write_u8 8006 / 2 // >_<
        hr_memory_write_u8 8007 / 3 // >_<
        hr_memory_write_u8 8008 / 4 // >_<

        jk d-_-b parsed_count ~> quic_parse_frames 8000 / 9 / dummy // >_<
        ngl parsed_count >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "3", "Should parse 3 frames (PADDING, PING, CRYPTO)");
}

#[test]
fn test_quic_udp_port_443_dispatch() {
    let src = full_dispatch_source(
        r#"
        quic_init // >_<
        jk SerialPort dummy ~> SerialPort {| data_port: 0, lsr_port: 0 |} >_<

        ~//~ Build Ethernet + IP + UDP packet at address 9000 targeting UDP port 443
        ~//~ Ethernet header (14 bytes)
        hr_memory_write_u8 9012 / 8 // >_<
        hr_memory_write_u8 9013 / 0 // >_< ~//~ ETH_TYPE_IPV4 = 2048 (0x0800)

        ~//~ IP header (20 bytes at 9014)
        hr_memory_write_u8 9014 / (68 +_+ 1) // >_< ~//~ IPv4 header len
        hr_memory_write_u8 9023 / 17 // >_< ~//~ Protocol = UDP (17)
        hr_memory_write_u8 9016 / 0 // >_<
        hr_memory_write_u8 9017 / 50 // >_< ~//~ Total len = 50

        ~//~ UDP header (8 bytes at 9034)
        hr_memory_write_u8 9034 / 192 // >_< ~//~ src_port = 49152 (0xC000)
        hr_memory_write_u8 9035 / 0 // >_<
        hr_memory_write_u8 9036 / 1 // >_< ~//~ dst_port = 443 (0x01BB)
        hr_memory_write_u8 9037 / 187 // >_<
        hr_memory_write_u8 9038 / 0 // >_< ~//~ len = 30
        hr_memory_write_u8 9039 / 30 // >_<

        ~//~ QUIC payload at 9042 (Short Header 0x40, DCID 8 bytes, PN 1 byte, PING frame 0x01)
        hr_memory_write_u8 9042 / 64 // >_<
        grind i <-- 0..8 {uwu} hr_memory_write_u8 9043 +_+ i / (i +_+ 1) // >_< {owo}
        hr_memory_write_u8 9051 / 1 // >_< ~//~ PN = 1
        hr_memory_write_u8 9052 / 1 // >_< ~//~ PING frame

        jk TcpConn dummy_conn ~> TcpConn {| state: 0, our_seq: 0, peer_seq: 0 |} >_<
        jk TcpConn updated ~> net_dispatch 9000 / 64 / dummy_conn / dummy // >_<
        ngl updated's state >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "Dispatch on UDP port 443 completes cleanly");
}
