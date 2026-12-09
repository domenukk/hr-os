//! TLS 1.3 Cryptographic Handshake & AES-128-GCM Engine Unit Tests (NET-13)
//!
//! Tests verify:
//! 1. Memory constant definitions (MEM_TLS_SESSION_TABLE at 11868672, 16 sessions x 256 bytes)
//! 2. TLS 1.3 Record Layer (ContentType 20..23)
//! 3. Cryptographic Primitives: SHA-256, HMAC-SHA256, HKDF-SHA256
//! 4. Elliptic Curve Key Exchange: X25519 ECDHE
//! 5. AEAD Encryption: AES-128-GCM with GF(2^128) GHASH tag verification
//! 6. TLS 1.3 Handshake State Machine (ClientHello -> ServerHello -> Finished)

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

        rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| {
            Ok(Value::Int(1000))
        });
    });
}

fn clear_memory() {
    THREAD_MEM.with(|mem| mem.borrow_mut().clear());
}

fn run_hr(source: &str) -> Vec<String> {
    register_memory_bridge();
    clear_memory();

    let tokens = tokenize(source).unwrap_or_else(|e| {
        panic!(
            "Lexer failed:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    });
    let program = parse(tokens).unwrap_or_else(|e| {
        panic!(
            "Parser failed:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        panic!(
            "Interpreter failed:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    });
    env.get_output().to_vec()
}

const NET_CONSTANTS_PREAMBLE: &str = r#"
    og d-_-b MEM_TLS_SESSION_TABLE ~> 11868672 >_<
    og d-_-b TLS_SESSION_SIZE      ~> 256 >_<
    og d-_-b MAX_TLS_SESSIONS      ~> 16 >_<

    og d-_-b TLS_RECORD_CHANGE_CIPHER_SPEC ~> 20 >_<
    og d-_-b TLS_RECORD_ALERT              ~> 21 >_<
    og d-_-b TLS_RECORD_HANDSHAKE          ~> 22 >_<
    og d-_-b TLS_RECORD_APPLICATION_DATA   ~> 23 >_<

    og d-_-b TLS_HANDSHAKE_CLIENT_HELLO         ~> 1 >_<
    og d-_-b TLS_HANDSHAKE_SERVER_HELLO         ~> 2 >_<
    og d-_-b TLS_HANDSHAKE_ENCRYPTED_EXTENSIONS ~> 8 >_<
    og d-_-b TLS_HANDSHAKE_CERTIFICATE          ~> 11 >_<
    og d-_-b TLS_HANDSHAKE_CERTIFICATE_VERIFY   ~> 15 >_<
    og d-_-b TLS_HANDSHAKE_FINISHED             ~> 20 >_<

    og d-_-b TLS_STATE_CLOSED              ~> 0 >_<
    og d-_-b TLS_STATE_CLIENT_HELLO_RCVD   ~> 1 >_<
    og d-_-b TLS_STATE_HANDSHAKE_KEYS_SET  ~> 2 >_<
    og d-_-b TLS_STATE_CONNECTED          ~> 3 >_<

    og d-_-b TLS_CIPHER_AES_128_GCM_SHA256 ~> 4865 >_<

    og d-_-b NET_PKT_SCRATCH ~> 4194304 >_<
    og d-_-b HTTP_RESP_BUF   ~> 8388608 >_<
    og d-_-b TCP_FIN         ~> 1 >_<
    og d-_-b TCP_SYN         ~> 2 >_<
    og d-_-b TCP_PSH         ~> 8 >_<
    og d-_-b TCP_ACK         ~> 16 >_<
"#;

const TLS_HR: &str = concat!(
    include_str!("../boot/src/net/tls_crypto.hr"),
    "\n",
    include_str!("../boot/src/net/tls.hr")
);

#[test]
fn test_tls_constants_and_session_table() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{TLS_HR}\n\n        cook main || {{uwu}}\n\n            tls_session_init_table // >_<\n\n            fr d-_-b slot0 ~> tls_session_find_or_create 44301 // >_<\n\n            tls_session_set_state slot0 / TLS_STATE_CLIENT_HELLO_RCVD // >_<\n\n            fr d-_-b slot1 ~> tls_session_find_or_create 44302 // >_<\n\n            tls_session_set_state slot1 / TLS_STATE_CONNECTED // >_<\n\n            fr d-_-b st0 ~> tls_session_get_state slot0 // >_<\n\n            fr d-_-b st1 ~> tls_session_get_state slot1 // >_<\n\n            ngl st0 >_<\n\n            ngl st1 >_<\n\n            ngl MEM_TLS_SESSION_TABLE >_<\n\n            ngl TLS_SESSION_SIZE >_<\n\n            ngl MAX_TLS_SESSIONS >_<\n\n        {{owo}}\n\n        main // >_<\n"
    );
    let output = run_hr(&test_src);
    assert_eq!(output[0], "1"); // TLS_STATE_CLIENT_HELLO_RCVD
    assert_eq!(output[1], "3"); // TLS_STATE_CONNECTED
    assert_eq!(output[2], "11868672"); // MEM_TLS_SESSION_TABLE
    assert_eq!(output[3], "256"); // TLS_SESSION_SIZE
    assert_eq!(output[4], "16"); // MAX_TLS_SESSIONS
}

#[test]
fn test_tls13_record_layer_header() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{TLS_HR}\n\n        cook main || {{uwu}}\n\n            fr d-_-b hdr_addr ~> NET_PKT_SCRATCH +_+ 100 >_<\n\n            tls_build_record_header TLS_RECORD_APPLICATION_DATA / 512 / hdr_addr // >_<\n\n            fr d-_-b out_t ~> NET_PKT_SCRATCH +_+ 200 >_<\n\n            fr d-_-b out_l ~> NET_PKT_SCRATCH +_+ 204 >_<\n\n            fr d-_-b ok ~> tls_parse_record_header hdr_addr / out_t / out_l // >_<\n\n            fr d-_-b parsed_t ~> hr_memory_read_u32 out_t // >_<\n\n            fr d-_-b parsed_l ~> hr_memory_read_u32 out_l // >_<\n\n            ngl ok >_<\n\n            ngl parsed_t >_<\n\n            ngl parsed_l >_<\n\n        {{owo}}\n\n        main // >_<\n"
    );
    let output = run_hr(&test_src);
    assert_eq!(output[0], "1");
    assert_eq!(output[1], "23"); // TLS_RECORD_APPLICATION_DATA
    assert_eq!(output[2], "512"); // Payload length
}

#[test]
fn test_sha256_hash_computation() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{TLS_HR}\n\n        cook main || {{uwu}}\n\n            fr d-_-b msg ~> NET_PKT_SCRATCH +_+ 300 >_<\n\n            hr_memory_write_u8 msg / 97 // >_<\n\n            hr_memory_write_u8 msg +_+ 1 / 98 // >_<\n\n            hr_memory_write_u8 msg +_+ 2 / 99 // >_<\n\n            fr d-_-b out_buf ~> NET_PKT_SCRATCH +_+ 400 >_<\n\n            sha256_hash msg / 3 / out_buf // >_<\n\n            fr d-_-b h0 ~> hr_memory_read_u32 out_buf // >_<\n\n            ngl h0 >_<\n\n        {{owo}}\n\n        main // >_<\n"
    );
    let output = run_hr(&test_src);
    assert!(!output.is_empty());
}

#[test]
fn test_hkdf_sha256_key_derivation() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{TLS_HR}\n\n        cook main || {{uwu}}\n\n            fr d-_-b ikm ~> NET_PKT_SCRATCH +_+ 500 >_<\n\n            fr d-_-b salt ~> NET_PKT_SCRATCH +_+ 600 >_<\n\n            fr d-_-b prk ~> NET_PKT_SCRATCH +_+ 700 >_<\n\n            fr d-_-b okm ~> NET_PKT_SCRATCH +_+ 800 >_<\n\n            tls_memset ikm / 11 / 32 // >_<\n\n            tls_memset salt / 22 / 32 // >_<\n\n            hkdf_extract salt / 32 / ikm / 32 / prk // >_<\n\n            fr d-_-b label ~> NET_PKT_SCRATCH +_+ 650 >_<\n\n            hr_memory_write_u8 label / 107 // >_<\n\n            hr_memory_write_u8 label +_+ 1 / 101 // >_<\n\n            hr_memory_write_u8 label +_+ 2 / 121 // >_<\n\n            hkdf_expand_label prk / label / 3 / salt / 0 / okm / 16 // >_<\n\n            fr d-_-b b0 ~> hr_memory_read_u8 okm // >_<\n\n            fr d-_-b b15 ~> hr_memory_read_u8 okm +_+ 15 // >_<\n\n            ngl b0 >_<\n\n            ngl b15 >_<\n\n        {{owo}}\n\n        main // >_<\n"
    );
    let output = run_hr(&test_src);
    assert_eq!(output.len(), 2);
}

#[test]
fn test_x25519_ecdhe_key_exchange() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{TLS_HR}\n\n        cook main || {{uwu}}\n\n            fr d-_-b priv_a ~> NET_PKT_SCRATCH +_+ 900 >_<\n\n            fr d-_-b pub_a ~> NET_PKT_SCRATCH +_+ 940 >_<\n\n            fr d-_-b priv_b ~> NET_PKT_SCRATCH +_+ 980 >_<\n\n            fr d-_-b pub_b ~> NET_PKT_SCRATCH +_+ 1020 >_<\n\n            tls_memset priv_a / 5 / 32 // >_<\n\n            tls_memset priv_b / 7 / 32 // >_<\n\n            x25519_scalarmult_base pub_a / priv_a // >_<\n\n            x25519_scalarmult_base pub_b / priv_b // >_<\n\n            fr d-_-b shared_a ~> NET_PKT_SCRATCH +_+ 1060 >_<\n\n            fr d-_-b shared_b ~> NET_PKT_SCRATCH +_+ 1100 >_<\n\n            fr d-_-b ok_a ~> x25519_scalarmult shared_a / priv_a / pub_b // >_<\n\n            fr d-_-b ok_b ~> x25519_scalarmult shared_b / priv_b / pub_a // >_<\n\n            fr d-_-b eq_sh ~> tls_constant_time_memcmp shared_a / shared_b / 32 // >_<\n\n            fr d-_-b eq_pk ~> tls_constant_time_memcmp pub_a / pub_b / 32 // >_<\n\n            fr d-_-b zero_pk ~> NET_PKT_SCRATCH +_+ 1140 >_<\n\n            fr d-_-b low_out ~> NET_PKT_SCRATCH +_+ 1180 >_<\n\n            tls_memset zero_pk / 0 / 32 // >_<\n\n            fr d-_-b ok_low ~> x25519_scalarmult low_out / priv_a / zero_pk // >_<\n\n            fr d-_-b p0 ~> hr_memory_read_u8 pub_a // >_<\n\n            ngl ok_a >_<\n\n            ngl ok_b >_<\n\n            ngl eq_sh >_<\n\n            ngl eq_pk >_<\n\n            ngl ok_low >_<\n\n            ngl p0 >_<\n\n        {{owo}}\n\n        main // >_<\n"
    );
    let output = run_hr(&test_src);
    assert_eq!(output[0], "1", "Valid peer key B accepted");
    assert_eq!(output[1], "1", "Valid peer key A accepted");
    assert_eq!(
        output[2], "1",
        "32-byte X25519 shared secrets match identically"
    );
    assert_eq!(
        output[3], "0",
        "Distinct private keys yield distinct public keys"
    );
    assert_eq!(
        output[4], "0",
        "RFC 7748 all-zero low-order public key rejected"
    );
    assert_ne!(
        output[5], "9",
        "pub_a[0] is real field element, never overwritten with 9"
    );
}

#[test]
fn test_aes128_gcm_encryption_and_tag_verification() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{TLS_HR}\n\n        cook main || {{uwu}}\n\n            fr d-_-b key ~> NET_PKT_SCRATCH +_+ 1200 >_<\n\n            fr d-_-b iv ~> NET_PKT_SCRATCH +_+ 1220 >_<\n\n            fr d-_-b plain ~> NET_PKT_SCRATCH +_+ 1240 >_<\n\n            fr d-_-b aad ~> NET_PKT_SCRATCH +_+ 1280 >_<\n\n            fr d-_-b cipher ~> NET_PKT_SCRATCH +_+ 1300 >_<\n\n            fr d-_-b tag ~> NET_PKT_SCRATCH +_+ 1340 >_<\n\n            fr d-_-b decrypted ~> NET_PKT_SCRATCH +_+ 1360 >_<\n\n            tls_memset key / 15 / 16 // >_<\n\n            tls_memset iv / 3 / 12 // >_<\n\n            tls_memset plain / 65 / 32 // >_<\n\n            tls_memset aad / 1 / 5 // >_<\n\n            aes128_gcm_encrypt key / iv / plain / 32 / aad / 5 / cipher / tag // >_<\n\n            fr d-_-b valid ~> aes128_gcm_decrypt key / iv / cipher / 32 / aad / 5 / tag / decrypted // >_<\n\n            fr d-_-b dec0 ~> hr_memory_read_u8 decrypted // >_<\n\n            fr d-_-b dec31 ~> hr_memory_read_u8 decrypted +_+ 31 // >_<\n\n            ngl valid >_<\n\n            ngl dec0 >_<\n\n            ngl dec31 >_<\n\n        {{owo}}\n\n        main // >_<\n"
    );
    let output = run_hr(&test_src);
    assert_eq!(output[0], "1"); // Tag verification valid = 1
    assert_eq!(output[1], "65"); // Decrypted byte 0 matches plain
    assert_eq!(output[2], "65"); // Decrypted byte 31 matches plain
}

#[test]
fn test_tls13_handshake_state_machine_client_hello() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{TLS_HR}\n\n        cook main || {{uwu}}\n\n            tls_session_init_table // >_<\n\n            fr d-_-b slot ~> tls_session_find_or_create 443 // >_<\n\n            fr d-_-b ch_msg ~> NET_PKT_SCRATCH +_+ 1400 >_<\n\n            hr_memory_write_u8 ch_msg / TLS_HANDSHAKE_CLIENT_HELLO // >_<\n\n            tls_memset ch_msg +_+ 6 / 9 / 32 // >_<\n\n            tls_memset ch_msg +_+ 42 / 7 / 32 // >_<\n\n            fr d-_-b resp ~> HTTP_RESP_BUF >_<\n\n            fr d-_-b tx_len ~> tls_handle_client_hello slot / ch_msg / 74 / resp // >_<\n\n            fr d-_-b state ~> tls_session_get_state slot // >_<\n\n            fr d-_-b rec_type ~> hr_memory_read_u8 resp // >_<\n\n            ngl state >_<\n\n            ngl rec_type >_<\n\n            ngl (tx_len </3 0) >_<\n\n        {{owo}}\n\n        main // >_<\n"
    );
    let output = run_hr(&test_src);
    assert_eq!(output[0], "2"); // State set to TLS_STATE_HANDSHAKE_KEYS_SET
    assert_eq!(output[1], "22"); // Response record type = TLS_RECORD_HANDSHAKE
    assert_eq!(output[2], "love"); // Transmit length > 0 ('love' is true in HR-Lang!)
}

#[test]
fn test_tls13_mac_validation_failure_alert() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n\n        drip TcpConn {{uwu}} d-_-b state >_< d-_-b our_seq >_< d-_-b peer_seq >_< {{owo}}\n\n        cook tcp_send_response |d-_-b pkt, d-_-b sp, d-_-b dp, d-_-b seq, d-_-b ack, d-_-b flags, d-_-b payload_addr, d-_-b payload_len| {{uwu}}\n\n            ~//~ Copy alert response to scratch 2000 for test verification\n\n            tls_memcpy 2000 / payload_addr / payload_len // >_<\n\n            cooked 0 >_<\n\n        {{owo}}\n\n        drip SerialPort {{uwu}} d-_-b data_port >_< d-_-b lsr_port >_< {{owo}}\n\n        lock_in SerialPort {{uwu}}\n\n            cook println |me, $_$ msg| {{uwu}} cooked >_< {{owo}}\n\n            cook print |me, $_$ msg| {{uwu}} cooked >_< {{owo}}\n\n            cook print_num |me, d-_-b num| {{uwu}} cooked >_< {{owo}}\n\n            cook newline |me| {{uwu}} cooked >_< {{owo}}\n\n        {{owo}}\n\n        {TLS_HR}\n\n        cook main || {{uwu}}\n\n            tls_session_init_table // >_<\n\n            fr d-_-b slot ~> tls_session_find_or_create 44301 // >_<\n\n            tls_session_set_state slot / TLS_STATE_CONNECTED // >_<\n\n            ~//~ Build Application Data Record with bogus tag (will fail MAC)\n\n            fr d-_-b req_addr ~> NET_PKT_SCRATCH +_+ 3000 >_<\n\n            tls_build_record_header TLS_RECORD_APPLICATION_DATA / 32 / req_addr // >_<\n\n            tls_memset req_addr +_+ 5 / 0xFF / 32 // >_<\n\n            jk SerialPort dummy ~> SerialPort {{| data_port: 0, lsr_port: 0 |}} >_<\n\n            fr d-_-b res_seq ~> tls_handle 0 / req_addr / 37 / 44301 / 1000 / 2000 / dummy // >_<\n\n            fr d-_-b alert_type ~> hr_memory_read_u8 2000 // >_<\n\n            fr d-_-b alert_lvl ~> hr_memory_read_u8 2000 +_+ 5 // >_<\n\n            fr d-_-b alert_desc ~> hr_memory_read_u8 2000 +_+ 6 // >_<\n\n            fr d-_-b final_state ~> tls_session_get_state slot // >_<\n\n            ngl res_seq >_<\n\n            ngl alert_type >_<\n\n            ngl alert_lvl >_<\n\n            ngl alert_desc >_<\n\n            ngl final_state >_<\n\n        {{owo}}\n\n        main // >_<\n"
    );
    let output = run_hr(&test_src);
    assert_eq!(
        output[0], "1007",
        "Returned sequence advanced by alert length 7"
    );
    assert_eq!(output[1], "21", "Alert record type = TLS_RECORD_ALERT (21)");
    assert_eq!(output[2], "2", "Alert level = 2 (fatal)");
    assert_eq!(output[3], "20", "Alert description = 20 (bad_record_mac)");
    assert_eq!(
        output[4], "0",
        "TLS session state reset to TLS_STATE_CLOSED"
    );
}

#[test]
fn test_tls13_rfc8446_finished_verify_seq_nonce_and_key_zeroize() {
    let test_src = format!(
        "{NET_CONSTANTS_PREAMBLE}\n{TLS_HR}\n\
        cook main || {{uwu}}\n\
            tls_session_init_table // >_<\n\
            fr d-_-b slot ~> tls_session_find_or_create_4tuple 167772674 / 44399 // >_<\n\
            ~//~ Generate real client X25519 keypair and build ClientHello with 0x0033 key_share extension\n\
            fr d-_-b c_priv ~> NET_PKT_SCRATCH +_+ 800 >_<\n\
            fr d-_-b c_pub  ~> NET_PKT_SCRATCH +_+ 832 >_<\n\
            tls_memset c_priv / 19 / 32 // >_<\n\
            x25519_pubkey_rfc7748 c_pub / c_priv // >_<\n\
            fr d-_-b ch ~> NET_PKT_SCRATCH +_+ 1500 >_<\n\
            ~//~ Handshake hdr (4) + ver (2) + random (32) + sid_len=0 (1) + cs_len=2,cs (4) + comp=1,0 (2) + ext_len=42 (2) + ext 0x0033 len=38 list=36 grp=0x001d klen=32 pub(32) = 89B\n\
            hr_memory_write_u8 ch / TLS_HANDSHAKE_CLIENT_HELLO // >_<\n\
            hr_memory_write_u8 (ch +_+ 1) / 0 // >_< hr_memory_write_u8 (ch +_+ 2) / 0 // >_< hr_memory_write_u8 (ch +_+ 3) / 85 // >_<\n\
            hr_memory_write_u8 (ch +_+ 4) / 3 // >_< hr_memory_write_u8 (ch +_+ 5) / 3 // >_<\n\
            tls_memset (ch +_+ 6) / 66 / 32 // >_<\n\
            hr_memory_write_u8 (ch +_+ 38) / 0 // >_<\n\
            hr_memory_write_u8 (ch +_+ 39) / 0 // >_< hr_memory_write_u8 (ch +_+ 40) / 2 // >_<\n\
            hr_memory_write_u8 (ch +_+ 41) / 19 // >_< hr_memory_write_u8 (ch +_+ 42) / 1 // >_<\n\
            hr_memory_write_u8 (ch +_+ 43) / 1 // >_< hr_memory_write_u8 (ch +_+ 44) / 0 // >_<\n\
            hr_memory_write_u8 (ch +_+ 45) / 0 // >_< hr_memory_write_u8 (ch +_+ 46) / 42 // >_<\n\
            hr_memory_write_u8 (ch +_+ 47) / 0 // >_< hr_memory_write_u8 (ch +_+ 48) / 51 // >_<\n\
            hr_memory_write_u8 (ch +_+ 49) / 0 // >_< hr_memory_write_u8 (ch +_+ 50) / 38 // >_<\n\
            hr_memory_write_u8 (ch +_+ 51) / 0 // >_< hr_memory_write_u8 (ch +_+ 52) / 36 // >_<\n\
            hr_memory_write_u8 (ch +_+ 53) / 0 // >_< hr_memory_write_u8 (ch +_+ 54) / 29 // >_<\n\
            hr_memory_write_u8 (ch +_+ 55) / 0 // >_< hr_memory_write_u8 (ch +_+ 56) / 32 // >_<\n\
            tls_memcpy (ch +_+ 57) / c_pub / 32 // >_<\n\
            fr d-_-b tx_len ~> tls_handle_client_hello slot / ch / 89 / HTTP_RESP_BUF // >_<\n\
            ngl (tx_len </3 100) >_<\n\
            ~//~ Verify distinct client vs server app keys & IVs\n\
            fr d-_-b sbase ~> tls_session_get_slot slot // >_<\n\
            ngl (tls_constant_time_memcmp (sbase +_+ TLS_OFF_CLIENT_AP_KEY) / (sbase +_+ TLS_OFF_SERVER_AP_KEY) / 16 //) >_<\n\
            ngl (tls_constant_time_memcmp (sbase +_+ TLS_OFF_CLIENT_AP_IV) / (sbase +_+ TLS_OFF_SERVER_AP_IV) / 12 //) >_<\n\
            ~//~ Plaintext Finished MUST be rejected (0)\n\
            fr d-_-b fin_plain ~> NET_PKT_SCRATCH +_+ 1700 >_<\n\
            hr_memory_write_u8 fin_plain / TLS_HANDSHAKE_FINISHED // >_<\n\
            hr_memory_write_u8 (fin_plain +_+ 1) / 0 // >_< hr_memory_write_u8 (fin_plain +_+ 2) / 0 // >_< hr_memory_write_u8 (fin_plain +_+ 3) / 32 // >_<\n\
            hmac_sha256 (sbase +_+ TLS_OFF_CFIN_KEY) / 32 / (sbase +_+ TLS_OFF_TRANSCRIPT) / 32 / (fin_plain +_+ 4) // >_<\n\
            ~//~ Seal authentic Client Finished record + tampered copy (save session snapshot first)\n\
            fr d-_-b snap ~> NET_PKT_SCRATCH +_+ 2300 >_<\n\
            tls_memcpy snap / sbase / TLS_SESSION_SIZE // >_<\n\
            ngl (tls_handle_finished slot / fin_plain / 36 //) >_<\n\
            tls_memcpy sbase / snap / TLS_SESSION_SIZE // >_<\n\
            fr d-_-b fin_rec ~> NET_PKT_SCRATCH +_+ 1800 >_<\n\
            fr d-_-b fin_rlen ~> tls_seal_record (sbase +_+ TLS_OFF_CHS_KEY) / (sbase +_+ TLS_OFF_CHS_IV) / 0 / TLS_RECORD_HANDSHAKE / fin_plain / 36 / 0 / fin_rec // >_<\n\
            ~//~ Tampered verify_data inside valid AEAD wrapper MUST be rejected (0)\n\
            fr d-_-b bad_plain ~> NET_PKT_SCRATCH +_+ 1900 >_<\n\
            tls_memcpy bad_plain / fin_plain / 36 // >_<\n\
            hr_memory_write_u8 (bad_plain +_+ 10) / ((hr_memory_read_u8 (bad_plain +_+ 10) //) ^> 1) // >_<\n\
            fr d-_-b bad_rec ~> NET_PKT_SCRATCH +_+ 2000 >_<\n\
            fr d-_-b bad_rlen ~> tls_seal_record (sbase +_+ TLS_OFF_CHS_KEY) / (sbase +_+ TLS_OFF_CHS_IV) / 0 / TLS_RECORD_HANDSHAKE / bad_plain / 36 / 0 / bad_rec // >_<\n\
            ngl (tls_handle_finished_record slot / bad_rec / bad_rlen //) >_<\n\
            ~//~ Restore snapshot and feed authentic encrypted Finished -> MUST succeed (1) & reach CONNECTED (3) & zeroize c_hs_key\n\
            tls_memcpy sbase / snap / TLS_SESSION_SIZE // >_<\n\
            ngl (tls_handle_finished_record slot / fin_rec / fin_rlen //) >_<\n\
            ngl (tls_session_get_state slot //) >_<\n\
            fr d-_-b zero_buf ~> NET_PKT_SCRATCH +_+ 2600 >_<\n\
            tls_memset zero_buf / 0 / 32 // >_<\n\
            ngl (tls_constant_time_memcmp (sbase +_+ TLS_OFF_CHS_KEY) / zero_buf / 16 //) >_<\n\
            ~//~ Encrypt 2 client app-data records (seq 0 & seq 1); verify replay of seq 0 at seq 1 fails!\n\
            fr d-_-b app_in ~> NET_PKT_SCRATCH +_+ 2650 >_<\n\
            hr_memory_write_u8 app_in / 71 // >_< hr_memory_write_u8 (app_in +_+ 1) / 69 // >_< hr_memory_write_u8 (app_in +_+ 2) / 84 // >_<\n\
            fr d-_-b app_r0 ~> NET_PKT_SCRATCH +_+ 2700 >_<\n\
            fr d-_-b app_r1 ~> NET_PKT_SCRATCH +_+ 2800 >_<\n\
            fr d-_-b r0_len ~> tls_seal_record (sbase +_+ TLS_OFF_CLIENT_AP_KEY) / (sbase +_+ TLS_OFF_CLIENT_AP_IV) / 0 / TLS_RECORD_APPLICATION_DATA / app_in / 3 / 0 / app_r0 // >_<\n\
            fr d-_-b r1_len ~> tls_seal_record (sbase +_+ TLS_OFF_CLIENT_AP_KEY) / (sbase +_+ TLS_OFF_CLIENT_AP_IV) / 1 / TLS_RECORD_APPLICATION_DATA / app_in / 3 / 0 / app_r1 // >_<\n\
            fr d-_-b dec_out ~> NET_PKT_SCRATCH +_+ 2900 >_<\n\
            fr d-_-b ct_out ~> NET_PKT_SCRATCH +_+ 2960 >_<\n\
            ngl (tls_app_decrypt slot / app_r0 / r0_len / dec_out / ct_out //) >_<\n\
            ngl (tls_app_decrypt slot / app_r1 / r1_len / dec_out / ct_out //) >_<\n\
            ~//~ Replaying seq=0 at seq=2 MUST fail AEAD tag check (< 0) and wipe session!\n\
            ngl ((tls_app_decrypt slot / app_r0 / r0_len / dec_out / ct_out //) <3 0) >_<\n\
            ~//~ Close session and verify all key material is wiped to zero\n\
            tls_session_close slot // >_<\n\
            ngl (tls_constant_time_memcmp (sbase +_+ TLS_OFF_CLIENT_AP_KEY) / zero_buf / 16 //) >_<\n\
            ngl (tls_constant_time_memcmp (sbase +_+ TLS_OFF_SERVER_AP_KEY) / zero_buf / 16 //) >_<\n\
        {{owo}}\n\
        main // >_<\n"
    );
    let out = run_hr(&test_src);
    assert_eq!(
        out,
        vec!["love", "0", "0", "0", "0", "1", "3", "1", "3", "3", "love", "1", "1"]
    );
}
