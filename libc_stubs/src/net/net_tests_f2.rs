//! Regression tests for F2 audit fixes:
//! - H-2: Outbound HTTP header smuggling guards (CL.CL, CL.TE, Host, Cookie, Proxy-*, Sec-*, CRLF)
//!   and WHATWG Fetch §4.4 cross-origin / 303 redirect header stripping.
//! - H-6: Kernel TCP `SOCK_STATE_CLOSE_WAIT` lifetime, idempotent EOF, slot preservation, & `FIN+ACK`.
//! - M-2: Zero synthetic wildcard CORS header on VNET `/api/jsonp_fetch`.
//! - L-4: Non-overlapping ARP reply scratch buffer during DNS UDP polling.

use super::*;
use crate::tls_client::{build_tls_http_request_headers, TlsHttpRequestSpec};

fn captured_wire_traffic() -> &'static str {
    unsafe {
        let len = core::ptr::read(&raw const crate::test_mocks::MOCK_SENT_TCP_BYTES);
        let slice = core::slice::from_raw_parts(
            (&raw const crate::test_mocks::MOCK_SENT_TCP_BUF).cast::<u8>(),
            len,
        );
        core::str::from_utf8(slice).expect("valid UTF-8 HTTP wire traffic")
    }
}

#[test]
fn test_h2_cleartext_and_tls_block_cl_cl_cl_te_duplicate_host_cookie_proxy_sec_and_crlf() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_cookie_jar();
    }

    let smuggle_headers = concat!(
        "Host: attacker.example\r\n",
        "Content-Length: 999\r\n",
        "Transfer-Encoding: chunked\r\n",
        "Connection: keep-alive\r\n",
        "Keep-Alive: timeout=99\r\n",
        "Upgrade: h2c\r\n",
        "TE: trailers\r\n",
        "Trailer: X-Smuggle\r\n",
        "Cookie: sid=forged\r\n",
        "Cookie2: $Version=1\r\n",
        "Proxy-Authorization: Basic c2VjcmV0\r\n",
        "Proxy-Connection: keep-alive\r\n",
        "Sec-Fetch-Site: same-origin\r\n",
        "Sec-Custom-Token: injected\r\n",
        "Content-Type: application/json\r\n",
        "Authorization: Bearer tok123\r\n",
        "Origin: https://app.example\r\n",
        "X-Safe-Header: allowed\r\n",
    );
    let body = br#"{"hello":"world"}"#;
    let parsed = parse_http_or_https_url(b"http://api.example.com:8080/v1/submit")
        .expect("parse cleartext URL");
    let mut clear_buf = [0u8; 4096];
    let clear_len = build_cleartext_http_request(
        b"POST",
        &parsed,
        b"/v1/submit",
        smuggle_headers.as_bytes(),
        body,
        &mut clear_buf,
    )
    .expect("build sanitized cleartext request");
    let clear_str = core::str::from_utf8(&clear_buf[..clear_len]).expect("utf8");

    assert!(clear_str.starts_with("POST /v1/submit HTTP/1.1\r\nHost: api.example.com:8080\r\n"));
    assert_eq!(clear_str.matches("Host:").count(), 1);
    assert!(!clear_str.contains("attacker.example"));
    assert_eq!(clear_str.matches("Content-Length:").count(), 1);
    assert!(clear_str.contains(&std::format!("Content-Length: {}\r\n", body.len())));
    assert!(!clear_str.contains("999"));
    assert_eq!(clear_str.matches("Connection:").count(), 1);
    assert!(clear_str.contains("Connection: close\r\n"));
    for forbidden in [
        "Transfer-Encoding",
        "Keep-Alive",
        "Upgrade:",
        "TE:",
        "Trailer:",
        "Cookie:",
        "Cookie2:",
        "Proxy-",
        "Sec-",
    ] {
        assert!(
            !clear_str.contains(forbidden),
            "cleartext leaked forbidden header {forbidden}: {clear_str:?}"
        );
    }
    assert!(clear_str.contains("Content-Type: application/json\r\n"));
    assert!(clear_str.contains("Authorization: Bearer tok123\r\n"));
    assert!(clear_str.contains("Origin: https://app.example\r\n"));
    assert!(clear_str.contains("X-Safe-Header: allowed\r\n"));

    // Empty POST/PUT/PATCH emits Content-Length: 0 even if caller passed Content-Length: 42.
    let zero_len = build_cleartext_http_request(
        b"PUT",
        &parsed,
        b"/v1/submit",
        b"Content-Length: 42\r\n",
        b"",
        &mut clear_buf,
    )
    .expect("empty PUT");
    let zero_str = core::str::from_utf8(&clear_buf[..zero_len]).expect("utf8");
    assert_eq!(zero_str.matches("Content-Length:").count(), 1);
    assert!(zero_str.contains("Content-Length: 0\r\n"));

    // TLS 1.3 request builder enforces identical header stripping and authoritative Content-Length.
    let tls_spec = TlsHttpRequestSpec {
        dest_ip: [93, 184, 216, 34],
        port: 8443,
        method: b"PATCH",
        host: b"secure.example.com",
        path: b"/v1/item",
        extra_headers: smuggle_headers.as_bytes(),
        body,
        preserve_response_headers: true,
    };
    let mut tls_buf = [0u8; 4096];
    let tls_len = build_tls_http_request_headers(&tls_spec, b"/v1/item", &mut tls_buf)
        .expect("build sanitized TLS headers");
    let tls_str = core::str::from_utf8(&tls_buf[..tls_len]).expect("utf8");
    assert!(tls_str.starts_with("PATCH /v1/item HTTP/1.1\r\nHost: secure.example.com:8443\r\n"));
    assert_eq!(tls_str.matches("Host:").count(), 1);
    assert_eq!(tls_str.matches("Content-Length:").count(), 1);
    assert!(tls_str.contains(&std::format!("Content-Length: {}\r\n", body.len())));
    for forbidden in [
        "attacker.example",
        "Transfer-Encoding",
        "Keep-Alive",
        "Upgrade:",
        "TE:",
        "Trailer:",
        "Cookie:",
        "Cookie2:",
        "Proxy-",
        "Sec-",
    ] {
        assert!(
            !tls_str.contains(forbidden),
            "TLS leaked forbidden header {forbidden}: {tls_str:?}"
        );
    }
    assert!(tls_str.contains("Authorization: Bearer tok123\r\n"));
    assert!(tls_str.contains("X-Safe-Header: allowed\r\n"));

    // CRLF, bare CR, NUL, control bytes, obs-fold, and malformed header lines fail closed.
    let bad_inputs: &[&[u8]] = &[
        b"X-A: 1\r\n\r\nGET /smuggled HTTP/1.1\r\n",
        b"\r\nX-A: 1\r\n",
        b"X-A: 1\rX-B: 2\r\n",
        b"X-A: 1\r\n\r",
        b"X-A: ok\0bad\r\n",
        b"X-A: ok\x07bad\r\n",
        b"Host: ok\0bad\r\n",
        b"X-A: 1\r\n obs-fold: 2\r\n",
        b"Bad Header: 1\r\n",
        b"MissingColon\r\n",
    ];
    for bad in bad_inputs {
        assert!(
            build_cleartext_http_request(b"GET", &parsed, b"/v1", bad, b"", &mut clear_buf)
                .is_none(),
            "cleartext must reject malformed header input {bad:?}"
        );
        let bad_tls = TlsHttpRequestSpec {
            extra_headers: bad,
            ..tls_spec
        };
        assert!(
            build_tls_http_request_headers(&bad_tls, b"/v1/item", &mut tls_buf).is_none(),
            "TLS must reject malformed header input {bad:?}"
        );
    }
}

#[test]
fn test_h2_redirect_cross_origin_strips_auth_and_nulls_origin_same_origin_keeps_and_303_strips_body_hdrs(
) {
    let _guard = crate::test_mocks::lock_test();

    // 1. Live cross-origin 302: strips Authorization & Proxy-Authorization, rewrites Origin -> null.
    unsafe {
        crate::test_mocks::clear_mock_http_response();
        reset_cookie_jar();
        crate::test_mocks::arm_mock_http_two_hop(
            b"HTTP/1.1 302 Found\r\nLocation: http://198.51.100.42/landed\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok",
            false,
        );
        let url = b"http://93.184.216.34/start";
        let hdrs =
            b"Authorization: Bearer secret-jwt\r\nOrigin: about:desktop\r\nX-Trace: keep-me\r\n";
        let mut out = [0u8; 1024];
        let n = hr_http_request(
            b"GET".as_ptr(),
            3,
            url.as_ptr(),
            url.len(),
            hdrs.as_ptr(),
            hdrs.len(),
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len(),
        );
        assert!(n > 0);
        let wire = captured_wire_traffic();
        let hop2_idx = wire
            .find("GET /landed HTTP/1.1\r\n")
            .expect("second hop request present");
        let hop1 = &wire[..hop2_idx];
        let hop2 = &wire[hop2_idx..];
        assert!(hop1.contains("Authorization: Bearer secret-jwt\r\n"));
        assert!(hop1.contains("Origin: about:desktop\r\n"));
        assert!(hop2.contains("Host: 198.51.100.42\r\n"));
        assert!(!hop2.contains("Authorization"));
        assert!(!hop2.contains("secret-jwt"));
        assert!(!hop2.contains("Origin: about:desktop"));
        assert!(hop2.contains("Origin: null\r\n"));
        assert!(hop2.contains("X-Trace: keep-me\r\n"));

        // 2. Live same-origin 302 (explicit default :80): preserves Authorization & Origin!
        crate::test_mocks::clear_mock_http_response();
        crate::test_mocks::arm_mock_http_two_hop(
            b"HTTP/1.1 302 Found\r\nLocation: http://93.184.216.34:80/same\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            false,
        );
        let n_same = hr_http_request(
            b"GET".as_ptr(),
            3,
            url.as_ptr(),
            url.len(),
            hdrs.as_ptr(),
            hdrs.len(),
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len(),
        );
        assert!(n_same > 0);
        let wire_same = captured_wire_traffic();
        let same_hop2 = &wire_same[wire_same
            .find("GET /same HTTP/1.1\r\n")
            .expect("same-origin hop2")..];
        assert!(same_hop2.contains("Authorization: Bearer secret-jwt\r\n"));
        assert!(same_hop2.contains("Origin: about:desktop\r\n"));

        // 3. Live 303 POST -> GET (same-origin): strips Content-Type/Encoding/Language/Location/Length & body,
        //    while preserving same-origin Authorization and Origin.
        crate::test_mocks::clear_mock_http_response();
        crate::test_mocks::arm_mock_http_two_hop(
            b"HTTP/1.1 303 See Other\r\nLocation: /after-post\r\nContent-Length: 0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone",
            true,
        );
        let post_hdrs = concat!(
            "Authorization: Bearer keep-same\r\n",
            "Origin: http://93.184.216.34\r\n",
            "Content-Type: application/json\r\n",
            "Content-Encoding: identity\r\n",
            "Content-Language: en-US\r\n",
            "Content-Location: /upload\r\n",
            "X-Req-Id: 77\r\n",
        );
        let post_body = b"{\"k\":1}";
        let n_303 = hr_http_request(
            b"POST".as_ptr(),
            4,
            url.as_ptr(),
            url.len(),
            post_hdrs.as_ptr(),
            post_hdrs.len(),
            post_body.as_ptr(),
            post_body.len(),
            out.as_mut_ptr(),
            out.len(),
        );
        assert!(n_303 > 0);
        let wire_303 = captured_wire_traffic();
        let hop2_303 = &wire_303[wire_303
            .find("GET /after-post HTTP/1.1\r\n")
            .expect("303 rewrote POST to GET")..];
        assert!(hop2_303.contains("Authorization: Bearer keep-same\r\n"));
        assert!(hop2_303.contains("Origin: http://93.184.216.34\r\n"));
        assert!(hop2_303.contains("X-Req-Id: 77\r\n"));
        for stripped_body_hdr in [
            "Content-Type",
            "Content-Encoding",
            "Content-Language",
            "Content-Location",
            "Content-Length",
            "{\"k\":1}",
        ] {
            assert!(
                !hop2_303.contains(stripped_body_hdr),
                "303 POST->GET leaked {stripped_body_hdr}: {hop2_303:?}"
            );
        }

        // 4. Cross-port (:80 -> :8080) 307 POST: keeps POST + Content-Type + body, strips Auth, Origin -> null.
        let mut rw_buf = [0u8; 1024];
        let u_a = parse_http_or_https_url(b"http://alpha.example/a").expect("u_a");
        let u_b = parse_http_or_https_url(b"http://alpha.example:8080/b").expect("u_b");
        assert!(!is_same_http_origin(&u_a, &u_b));
        assert!(!should_rewrite_redirect_method_to_get(307, b"POST"));
        assert!(should_rewrite_redirect_method_to_get(302, b"POST"));
        assert!(!should_rewrite_redirect_method_to_get(302, b"PUT"));
        assert!(should_rewrite_redirect_method_to_get(303, b"PUT"));
        let rw_len = rewrite_headers_for_redirect(
            b"Authorization: Basic abc\r\nProxy-Authorization: Basic xyz\r\nCookie: a=1\r\nOrigin: about:desktop\r\nContent-Type: text/plain\r\n",
            true,
            false,
            &mut rw_buf,
        )
        .expect("rewrite 307 cross-origin");
        assert_eq!(
            core::str::from_utf8(&rw_buf[..rw_len]).expect("utf8"),
            "Origin: null\r\nContent-Type: text/plain\r\n"
        );
        crate::test_mocks::clear_mock_http_response();
    }
}

#[test]
fn test_h6_tcp_close_wait_idempotent_eof_blocks_slot_reuse_and_emits_fin_ack_on_close() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        crate::test_mocks::clear_mock_http_response();
        kern_write_u32(MEM_SOCKET_COUNT, 0);
        for i in 0..KERN_MAX_SOCKETS {
            kern_write_u32(
                MEM_SOCKET_TABLE + i * KERN_SOCKET_ENTRY_SIZE,
                SOCK_STATE_CLOSED,
            );
            clear_kernel_socket_state(i);
        }

        // Allocate fd1 (100) and bring it to ESTABLISHED with payload + FIN from peer.
        let fd1 = kernel_socket_alloc(2);
        assert_eq!(fd1, KERNEL_FD_BASE);
        let idx1 = (fd1 - KERNEL_FD_BASE) as usize;
        let sk1 = MEM_SOCKET_TABLE + idx1 * KERN_SOCKET_ENTRY_SIZE;
        let conn1 = MEM_SOCKET_CONN_STATE + idx1 * KERN_SOCKET_CONN_SIZE;
        kern_write_u32(sk1, SOCK_STATE_ESTABLISHED);
        kern_write_u32(sk1 + 8, 41234);
        kern_write_u32(conn1, SOCK_STATE_ESTABLISHED);
        kern_write_u32(conn1 + 4, 7000); // our_seq
        kern_write_u32(conn1 + 8, 9000); // expected peer_seq
        kern_write_u32(conn1 + 12, 80); // peer_port
        SOCKET_PEER_IPS[idx1] = [93, 184, 216, 34];

        // Queue inbound PSH+FIN+ACK ("hi", 2 bytes + 1 FIN => new peer_seq = 9003).
        crate::test_mocks::queue_mock_tcp_frame_from_ip(
            [93, 184, 216, 34],
            80,
            41234,
            9000,
            7000,
            0x19,
            b"hi",
        );
        let mut rbuf = [0u8; 16];
        assert_eq!(kernel_tcp_recv(fd1, rbuf.as_mut_ptr(), rbuf.len()), 2);
        assert_eq!(&rbuf[..2], b"hi");

        // (a) Repeat kernel_tcp_recv after peer FIN returns 0 twice (and under O_NONBLOCK), never -107/-11.
        assert_eq!(kernel_tcp_recv(fd1, rbuf.as_mut_ptr(), rbuf.len()), 0);
        assert_eq!(kern_read_u32(sk1), SOCK_STATE_CLOSE_WAIT);
        assert_eq!(kernel_tcp_recv(fd1, rbuf.as_mut_ptr(), rbuf.len()), 0);
        set_kernel_socket_nonblocking(fd1, true);
        assert_eq!(kernel_tcp_recv(fd1, rbuf.as_mut_ptr(), rbuf.len()), 0);
        assert!(kernel_has_data(fd1));

        // (b) Concurrent kernel_socket_alloc MUST NOT reuse fd1 while fd1 is in CLOSE_WAIT!
        let fd2 = kernel_socket_alloc(2);
        assert_ne!(fd2, fd1);
        assert_eq!(fd2, fd1 + 1);
        assert_eq!(kern_read_u32(sk1), SOCK_STATE_CLOSE_WAIT);
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_FIN_ACK_COUNT),
            0
        );

        // (c) close_kernel_socket(fd1) emits FIN+ACK (0x11) with exact seq=7000, ack=9003, then frees slot!
        close_kernel_socket(fd1);
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_FIN_ACK_COUNT),
            1
        );
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_LAST_FIN_SEQ),
            7000
        );
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_LAST_FIN_ACK),
            9003
        );
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_LAST_FIN_PORTS),
            (41234, 80)
        );
        assert_eq!(kern_read_u32(sk1), SOCK_STATE_CLOSED);

        let fd3 = kernel_socket_alloc(2);
        assert_eq!(
            fd3, fd1,
            "closed slot must be reusable after FIN+ACK teardown"
        );

        // Also verify standalone empty-payload FIN (0x11) transitions directly to CLOSE_WAIT.
        let idx3 = (fd3 - KERNEL_FD_BASE) as usize;
        let sk3 = MEM_SOCKET_TABLE + idx3 * KERN_SOCKET_ENTRY_SIZE;
        let conn3 = MEM_SOCKET_CONN_STATE + idx3 * KERN_SOCKET_CONN_SIZE;
        kern_write_u32(sk3, SOCK_STATE_ESTABLISHED);
        kern_write_u32(sk3 + 8, 41235);
        kern_write_u32(conn3, SOCK_STATE_ESTABLISHED);
        kern_write_u32(conn3 + 4, 500);
        kern_write_u32(conn3 + 8, 600);
        kern_write_u32(conn3 + 12, 443);
        SOCKET_PEER_IPS[idx3] = [93, 184, 216, 34];
        crate::test_mocks::queue_mock_tcp_frame_from_ip(
            [93, 184, 216, 34],
            443,
            41235,
            600,
            500,
            0x11,
            b"",
        );
        assert_eq!(kernel_tcp_recv(fd3, rbuf.as_mut_ptr(), rbuf.len()), 0);
        assert_eq!(kern_read_u32(sk3), SOCK_STATE_CLOSE_WAIT);
        assert_eq!(kernel_tcp_recv(fd3, rbuf.as_mut_ptr(), rbuf.len()), 0);
        close_kernel_socket(fd3);
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_FIN_ACK_COUNT),
            2
        );
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_LAST_FIN_SEQ),
            500
        );
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_LAST_FIN_ACK),
            601
        );
        close_kernel_socket(fd2);
        crate::test_mocks::clear_mock_http_response();
    }
}

#[test]
fn test_m2_vnet_jsonp_omits_wildcard_cors_and_l4_dns_arp_reply_buffer_is_disjoint() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // M-2: VNET /api/jsonp_fetch omits Access-Control-Allow-Origin: * and blocks foreign/null Origin.
        let vfd = vnet_socket();
        assert!(vfd >= 0);
        vnet_connect(vfd);
        let req = b"GET /api/jsonp_fetch?url=%2Facid2.html&cb=__hros_j_9 HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n";
        assert_eq!(vnet_send(vfd, req.as_ptr(), req.len()), req.len() as isize);
        let mut resp = [0u8; 2048];
        let n = vnet_recv(vfd, resp.as_mut_ptr(), resp.len());
        assert!(n > 0);
        assert_eq!(vnet_close(vfd), 0);
        let resp_str = core::str::from_utf8(&resp[..n as usize]).expect("utf8");
        assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!resp_str
            .to_ascii_lowercase()
            .contains("access-control-allow-origin"));
        assert!(resp_str.contains("__hros_j_9"));
        assert!(resp_str.contains("\"status\":502"));
        assert!(resp_str.contains("\"error\":\"Host gateway unreachable\""));
        assert!(resp_str.contains("\"body\":\"\""));
        assert!(!resp_str.contains("<div"));

        for bad_origin in ["null", "https://evil.example"] {
            let bfd = vnet_socket();
            vnet_connect(bfd);
            let bad_req = std::format!(
                "GET /api/jsonp_fetch?url=%2Facid2.html&cb=x HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: {bad_origin}\r\n\r\n"
            );
            vnet_send(bfd, bad_req.as_ptr(), bad_req.len());
            let bn = vnet_recv(bfd, resp.as_mut_ptr(), resp.len());
            vnet_close(bfd);
            let bad_str = core::str::from_utf8(&resp[..bn as usize]).expect("utf8");
            assert!(
                bad_str.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "expected 403 for Origin: {bad_origin}, got {bad_str:?}"
            );
        }

        // L-4: ARP request received during DNS poll writes reply to NET_PKT_SCRATCH, strictly disjoint
        // from both recv_base (NET_PKT_OUTBOUND + 1024) and ctx.pkt_base (NET_PKT_OUTBOUND).
        crate::test_mocks::clear_mock_http_response();
        let query_sentinel = 0xA5u8;
        for i in 0..64 {
            kern_write_u8(NET_PKT_OUTBOUND + i, query_sentinel);
            kern_write_u8(NET_PKT_SCRATCH + i, 0);
        }
        let ctx = DnsUdpQueryCtx {
            pkt_base: NET_PKT_OUTBOUND,
            total_len: 64,
            expected_dns_ip: [10, 0, 2, 3],
            expected_local_ip: [10, 0, 2, 15],
            src_port: 53000,
            txid: 0x1234,
        };
        let mut step = 0u32;
        let mut cname = [0u8; 256];
        let (poll_status, follow_cname) = poll_dns_udp_response_with(
            &ctx,
            b"example.com",
            &mut |recv_buf| {
                step += 1;
                if step == 1 {
                    let rb = recv_buf as usize;
                    assert_eq!(rb, NET_PKT_OUTBOUND + 1024);
                    // Build valid 42-byte ARP who-has 10.0.2.15 tell 10.0.2.2.
                    for k in 0..42 {
                        kern_write_u8(rb + k, 0);
                    }
                    let gw_mac = [0x52u8, 0x54, 0x00, 0x12, 0x34, 0x02];
                    for (i, &b) in gw_mac.iter().enumerate() {
                        kern_write_u8(rb + 6 + i, b);
                        kern_write_u8(rb + 22 + i, b);
                    }
                    kern_write_u8(rb + 12, 0x08);
                    kern_write_u8(rb + 13, 0x06);
                    kern_write_u8(rb + 15, 0x01); // HTYPE = Ethernet (1)
                    kern_write_u8(rb + 16, 0x08); // PTYPE = IPv4 (0x0800)
                    kern_write_u8(rb + 18, 6); // HLEN = 6
                    kern_write_u8(rb + 19, 4); // PLEN = 4
                    kern_write_u8(rb + 21, 1); // ARP request
                    for (i, &b) in [10u8, 0, 2, 2].iter().enumerate() {
                        kern_write_u8(rb + 28 + i, b);
                    }
                    for (i, &b) in OUR_IP.iter().enumerate() {
                        kern_write_u8(rb + 38 + i, b);
                    }
                    42
                } else {
                    0
                }
            },
            &mut |_buf, _len| 0,
            &mut |_y| {},
            &mut cname,
        );
        assert_eq!(poll_status, DnsWireQueryStatus::TransportUnreachable);
        assert_eq!(follow_cname, None);
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_LAST_E1000_TX),
            (NET_PKT_SCRATCH, ARP_FRAME_LEN)
        );
        // ARP reply at NET_PKT_SCRATCH has opcode=2, while recv_base still retains opcode=1 untouched!
        assert_eq!(kern_read_u8(NET_PKT_SCRATCH + 21), 2);
        assert_eq!(kern_read_u8(NET_PKT_OUTBOUND + 1024 + 21), 1);
        for i in 0..64 {
            assert_eq!(kern_read_u8(NET_PKT_OUTBOUND + i), query_sentinel);
        }
        crate::test_mocks::clear_mock_http_response();
    }
}

#[test]
fn test_vnet_direct_proxy_fetch_security_and_validation() {
    let _guard = crate::test_mocks::lock_test();
    let cases: [(&str, &str, &str); 7] = [
        (
            "GET /api/proxy_fetch?url=https%3A%2F%2Fexample.org HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: null\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n",
            "forbidden",
        ),
        (
            "GET /api/proxy_fetch?url=https%3A%2F%2Fexample.org HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: https://evil.example\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n",
            "forbidden",
        ),
        (
            "GET /api/proxy_fetch HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n",
            "HTTP/1.1 400 Bad Request\r\n",
            "missing_url",
        ),
        (
            "GET /api/proxy_fetch?url=https%3A%2F%2Fexample.org%2F%0d%0aX-Injected%3A%201 HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n",
            "HTTP/1.1 400 Bad Request\r\n",
            "invalid_url",
        ),
        (
            "GET /api/proxy_fetch?url=http%3A%2F%2F10.0.2.2%3A18080%2Fapi%2Fkernel%2Fstatus HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n",
            "ssrf_blocked",
        ),
        (
            "GET /api/proxy_fetch?url=http%3A%2F%2F127.0.0.1%2Fsecret HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n",
            "HTTP/1.1 403 Forbidden\r\n",
            "ssrf_blocked",
        ),
        (
            "DELETE /api/proxy_fetch?url=https%3A%2F%2Fexample.org HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n",
            "HTTP/1.1 405 Method Not Allowed\r\n",
            "method_not_allowed",
        ),
    ];
    let mut resp = [0u8; 2048];
    for (req, expected_status, expected_body_sub) in cases {
        unsafe {
            let vfd = vnet_socket();
            assert!(vfd >= 0);
            vnet_connect(vfd);
            assert_eq!(vnet_send(vfd, req.as_ptr(), req.len()), req.len() as isize);
            let n = vnet_recv(vfd, resp.as_mut_ptr(), resp.len());
            assert!(n > 0);
            assert_eq!(vnet_close(vfd), 0);
            let resp_str = core::str::from_utf8(&resp[..n as usize]).expect("utf8");
            assert!(
                resp_str.starts_with(expected_status),
                "expected {expected_status:?} for {req:?}, got {resp_str:?}"
            );
            assert!(
                resp_str.contains(expected_body_sub),
                "expected {expected_body_sub:?} in {resp_str:?}"
            );
            assert!(
                !resp_str
                    .to_ascii_lowercase()
                    .contains("access-control-allow-origin"),
                "proxy_fetch must never emit wildcard CORS: {resp_str:?}"
            );
        }
    }
}

#[test]
fn test_active_fetch_guard_allows_concurrent_fetches() {
    let _guard = crate::test_mocks::lock_test();
    assert_eq!(
        net_http_fetch::ACTIVE_NET_FETCH_COUNT.load(core::sync::atomic::Ordering::Acquire),
        0
    );
    let entered = std::sync::Arc::new(std::sync::Barrier::new(2));
    let release = std::sync::Arc::new(std::sync::Barrier::new(2));
    let e2 = std::sync::Arc::clone(&entered);
    let r2 = std::sync::Arc::clone(&release);
    let t = std::thread::spawn(move || {
        let _g = net_http_fetch::ActiveFetchGuard::enter();
        e2.wait();
        let observed =
            net_http_fetch::ACTIVE_NET_FETCH_COUNT.load(core::sync::atomic::Ordering::Acquire);
        r2.wait();
        observed
    });
    let observed_main = {
        let _g = net_http_fetch::ActiveFetchGuard::enter();
        entered.wait();
        assert_ne!(hr_net_fetch_active(), 0);
        let observed =
            net_http_fetch::ACTIVE_NET_FETCH_COUNT.load(core::sync::atomic::Ordering::Acquire);
        release.wait();
        observed
    };
    let observed_worker = t.join().expect("worker thread panicked");
    assert_eq!(observed_main, 2);
    assert_eq!(observed_worker, 2);
    assert_eq!(
        net_http_fetch::ACTIVE_NET_FETCH_COUNT.load(core::sync::atomic::Ordering::Acquire),
        0
    );
}

#[test]
fn test_vnet_proxy_fetch_long_300b_url_post_redirect_final_url_and_no_panic() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        crate::test_mocks::clear_mock_http_response();
        reset_cookie_jar();

        let seg_a = "a".repeat(290);
        let seg_b = "b".repeat(310);
        let start_url = std::format!("http://93.184.216.34/{seg_a}");
        let final_url = std::format!("http://198.51.100.42/{seg_b}");
        assert!(start_url.len() >= 300);
        assert!(final_url.len() >= 320);

        let hop1 = std::format!(
            "HTTP/1.1 302 Found\r\nLocation: {final_url}\r\nContent-Length: 0\r\n\r\n"
        );
        crate::test_mocks::arm_mock_http_two_hop(
            hop1.as_bytes(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nLONG_OK",
            false,
        );

        let enc_start = std::format!("http%3A%2F%2F93.184.216.34%2F{seg_a}");
        let req = std::format!(
            "GET /api/proxy_fetch?url={enc_start} HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n"
        );
        let vfd = vnet_socket();
        assert!(vfd >= 0);
        assert_eq!(vnet_connect(vfd), 0);
        assert_eq!(vnet_send(vfd, req.as_ptr(), req.len()), req.len() as isize);
        let mut resp = std::vec![0u8; 4096];
        let n = vnet_recv(vfd, resp.as_mut_ptr(), resp.len());
        assert!(n > 0);
        assert_eq!(vnet_close(vfd), 0);
        let resp_str = core::str::from_utf8(&resp[..n as usize]).expect("utf8");
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
            "expected 200 OK for long 300B URL, got {resp_str:?}"
        );
        assert!(
            resp_str.contains(&std::format!("X-HROS-Final-URL: {final_url}\r\n")),
            "X-HROS-Final-URL must emit post-redirect URL: {resp_str:?}"
        );
        assert!(resp_str.ends_with("LONG_OK"));
        assert!(!resp_str
            .to_ascii_lowercase()
            .contains("access-control-allow-origin"));
        crate::test_mocks::clear_mock_http_response();
    }
}

#[test]
fn test_vnet_proxy_fetch_rejects_ascii_control_bytes_in_url_and_content_type() {
    let _guard = crate::test_mocks::lock_test();
    let cases: [(&str, &str); 6] = [
        (
            "GET /api/proxy_fetch?url=https%3A%2F%2Fexample.org%2F%01a HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n",
            "invalid_url",
        ),
        (
            "GET /api/proxy_fetch?url=https%3A%2F%2Fexample.org%2F%1fb HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n",
            "invalid_url",
        ),
        (
            "GET /api/proxy_fetch?url=https%3A%2F%2Fexample.org%2F%7fc HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\n\r\n",
            "invalid_url",
        ),
        (
            "POST /api/proxy_fetch?url=https%3A%2F%2Fexample.org%2Fok HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\nContent-Type: text/plain\x01\r\n\r\n",
            "invalid_content_type",
        ),
        (
            "POST /api/proxy_fetch?url=https%3A%2F%2Fexample.org%2Fok HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\nContent-Type: text/plain\x1f\r\n\r\n",
            "invalid_content_type",
        ),
        (
            "POST /api/proxy_fetch?url=https%3A%2F%2Fexample.org%2Fok HTTP/1.1\r\nHost: 10.0.2.2:18080\r\nOrigin: about:desktop\r\nContent-Type: text/plain\x7f\r\n\r\n",
            "invalid_content_type",
        ),
    ];
    let mut resp = [0u8; 2048];
    for (req, expected_err) in cases {
        unsafe {
            let vfd = vnet_socket();
            assert!(vfd >= 0);
            assert_eq!(vnet_connect(vfd), 0);
            assert_eq!(vnet_send(vfd, req.as_ptr(), req.len()), req.len() as isize);
            let n = vnet_recv(vfd, resp.as_mut_ptr(), resp.len());
            assert!(n > 0);
            assert_eq!(vnet_close(vfd), 0);
            let resp_str = core::str::from_utf8(&resp[..n as usize]).expect("utf8");
            assert!(
                resp_str.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "expected 400 Bad Request for {req:?}, got {resp_str:?}"
            );
            assert!(
                resp_str.contains(expected_err),
                "expected {expected_err:?} in {resp_str:?}"
            );
            assert!(!resp_str
                .to_ascii_lowercase()
                .contains("access-control-allow-origin"));
        }
    }
}

#[test]
fn test_concurrent_vnet_and_kernel_socket_alloc_with_active_fetch_guard_distinct_fds() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        super::net_http_pool::close_all_pooled_http_sockets();
        kern_write_u32(MEM_SOCKET_COUNT, 0);
        for i in 0..KERN_MAX_SOCKETS {
            kern_write_u32(
                MEM_SOCKET_TABLE + i * KERN_SOCKET_ENTRY_SIZE,
                SOCK_STATE_CLOSED,
            );
            clear_kernel_socket_state(i);
        }
    }

    const THREADS: usize = 4;
    const VNET_PER_THREAD: usize = 32;
    const KERN_PER_THREAD: usize = 3;
    let start_bar = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
    let hold_bar = std::sync::Arc::new(std::sync::Barrier::new(THREADS));
    let mut handles = std::vec::Vec::with_capacity(THREADS);

    for _ in 0..THREADS {
        let sb = std::sync::Arc::clone(&start_bar);
        let hb = std::sync::Arc::clone(&hold_bar);
        handles.push(std::thread::spawn(move || {
            sb.wait();
            let _active = net_http_fetch::ActiveFetchGuard::enter();
            let mut vfds = std::vec::Vec::with_capacity(VNET_PER_THREAD);
            let mut kfds = std::vec::Vec::with_capacity(KERN_PER_THREAD);
            for _ in 0..VNET_PER_THREAD {
                let fd = unsafe { vnet_socket() };
                assert!(fd >= VNET_BASE, "unexpected vnet_socket failure: {fd}");
                vfds.push(fd);
            }
            for _ in 0..KERN_PER_THREAD {
                let fd = unsafe { kernel_socket_alloc(2) };
                assert!(
                    fd >= KERNEL_FD_BASE,
                    "unexpected kernel_socket_alloc failure: {fd}"
                );
                kfds.push(fd);
            }
            assert_ne!(hr_net_fetch_active(), 0);
            hb.wait();
            (vfds, kfds)
        }));
    }

    let mut all_vfds = std::collections::BTreeSet::new();
    let mut all_kfds = std::collections::BTreeSet::new();
    for h in handles {
        let (vfds, kfds) = h.join().expect("stress worker panicked");
        for fd in vfds {
            assert!(all_vfds.insert(fd), "duplicate VNET fd allocated: {fd}");
        }
        for fd in kfds {
            assert!(all_kfds.insert(fd), "duplicate kernel fd allocated: {fd}");
        }
    }
    assert_eq!(all_vfds.len(), THREADS * VNET_PER_THREAD);
    assert_eq!(all_kfds.len(), THREADS * KERN_PER_THREAD);

    unsafe {
        for fd in all_vfds {
            assert_eq!(vnet_close(fd), 0);
        }
        for fd in all_kfds {
            close_kernel_socket(fd);
        }
    }
    assert_eq!(
        net_http_fetch::ACTIVE_NET_FETCH_COUNT.load(core::sync::atomic::Ordering::Acquire),
        0
    );
}

#[test]
fn test_vnet_socket_generation_prevents_aba_and_net_pkt_windows_disjoint() {
    let _guard = crate::test_mocks::lock_test();
    let windows: [(&str, usize, usize); 5] = [
        ("rx_scratch", NET_PKT_SCRATCH, 2048),
        ("dns_outbound", NET_PKT_OUTBOUND, 1024),
        ("dns_recv", NET_PKT_OUTBOUND + 1024, 2048),
        ("arp_reply", NET_PKT_ARP_REPLY, 2048),
        ("udp_tx", NET_PKT_UDP_TX, 2048),
    ];
    for &(name, base, len) in &windows {
        assert!(
            base >= NET_PKT_SCRATCH && base + len <= NET_PKT_SCRATCH + 16_384,
            "{name} outside 16 KiB NET_PKT_SCRATCH window"
        );
    }
    for i in 0..windows.len() {
        for j in (i + 1)..windows.len() {
            let (na, ba, la) = windows[i];
            let (nb, bb, lb) = windows[j];
            assert!(
                ba + la <= bb || bb + lb <= ba,
                "overlapping NET_PKT windows: {na} [{ba}..{}) vs {nb} [{bb}..{})",
                ba + la,
                bb + lb
            );
        }
    }
    unsafe {
        let fd1 = vnet_socket();
        assert!(fd1 >= VNET_BASE);
        let g1 = {
            let _lock = lock_vnet_sockets();
            crate::static_ref(&raw const net_vnet::VNET_SOCKETS)[(fd1 - VNET_BASE) as usize].gen
        };
        assert_eq!(vnet_close(fd1), 0);
        let fd2 = vnet_socket();
        assert_eq!(fd2, fd1, "closed slot should be reused");
        let g2 = {
            let _lock = lock_vnet_sockets();
            crate::static_ref(&raw const net_vnet::VNET_SOCKETS)[(fd2 - VNET_BASE) as usize].gen
        };
        assert!(
            g2 > g1 && g1 > 0,
            "generation must strictly increase on reuse: g1={g1} g2={g2}"
        );
        assert_eq!(vnet_close(fd2), 0);

        // Atomic drain_socket_rx_or_status must yield pending payload bytes BEFORE reporting FinEof.
        let idx = 3usize;
        clear_kernel_socket_state(idx);
        let payload = b"final-body";
        SOCKET_RX_BUFS[idx][..payload.len()].copy_from_slice(payload);
        SOCKET_RX_HEADS[idx] = 0;
        SOCKET_RX_LENS[idx] = payload.len();
        SOCKET_FIN_RECEIVED[idx] = true;
        let mut out = [0u8; 32];
        assert!(matches!(
            drain_socket_rx_or_status(idx, out.as_mut_ptr(), out.len(), true),
            RxDrainOutcome::Bytes(10)
        ));
        assert_eq!(&out[..10], payload);
        assert!(matches!(
            drain_socket_rx_or_status(idx, out.as_mut_ptr(), out.len(), true),
            RxDrainOutcome::FinEof
        ));
        clear_kernel_socket_state(idx);
    }
}
