//! Track R.5 security regression tests for ExFAT subresource isolation, `<base>`/`</style>`
//! XSS escaping, `/api/{kernel,status,telemetry,apps}` origin guards, truncated TCP ingress
//! `14 + ip_total <= recv_len`, RFC 1918/6598 SSRF redirect blocks, DNS NXDOMAIN + source IP/port +
//! owner-name checks, RFC 6265bis cookie hardening, and VNET 404 escaping.

use super::*;

#[test]
fn test_r5_https_subresource_never_reads_exfat_and_html_css_xss_escaped() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_asset_cache();
        crate::test_mocks::set_mock_exfat_file(b"secret.txt", b"TOP_SECRET_EXFAT_DATA");

        let mut out = [0u8; 256];
        for remote_url in [
            &b"https://attacker.example/secret.txt"[..],
            &b"http://attacker.example/secret.txt"[..],
            &b"//attacker.example/secret.txt"[..],
            &b"secret.txt"[..],
            &b"/disk/secret.txt"[..],
        ] {
            assert_eq!(
                try_read_exfat_asset(remote_url, out.as_mut_ptr(), out.len()),
                0,
                "try_read_exfat_asset must reject non-explicit-local URL {:?}",
                core::str::from_utf8(remote_url)
            );
            assert_eq!(
                fetch_or_cache_subresource(remote_url, out.as_mut_ptr(), out.len()),
                0,
                "fetch_or_cache_subresource must never read ExFAT for {:?}",
                core::str::from_utf8(remote_url)
            );
        }

        // Explicit local schemes (exfat://, file://, about:) DO load local ExFAT assets
        let n_exfat = try_read_exfat_asset(b"exfat://secret.txt", out.as_mut_ptr(), out.len());
        assert_eq!(&out[..n_exfat], b"TOP_SECRET_EXFAT_DATA");
        let n_about = try_read_exfat_asset(b"about:secret.txt", out.as_mut_ptr(), out.len());
        assert_eq!(&out[..n_about], b"TOP_SECRET_EXFAT_DATA");

        let mut css_out = [0u8; 512];
        let css_n = inline_css_urls(
            b"https://attacker.example/dir/",
            b"body { background: url('secret.txt'); }",
            &mut css_out,
        );
        let css_str = core::str::from_utf8(&css_out[..css_n]).unwrap();
        assert!(!css_str.contains("data:"));
        crate::test_mocks::clear_mock_exfat_file();

        // <base href="..."> attribute breakout escaping + </style> & </script> breakout escaping
        asset_cache_insert(
            b"https://x/evil.css",
            b"body{color:red}</sTyLe><script>alert(1)</script>",
        );
        asset_cache_insert(
            b"https://x/evil.js",
            b"var x = '</ScRiPt><img src=x onerror=alert(1)>';",
        );
        let html_in = b"<!DOCTYPE html><html><head><link rel=\"stylesheet\" href=\"/evil.css\"><script src=\"/evil.js\"></script></head><body>ok</body></html>";
        let mut html_out = [0u8; 2048];
        let hn = inline_html_subresources(
            b"https://x/\"onload=\"alert(1)'<> &",
            html_in,
            html_out.as_mut_ptr(),
            html_out.len(),
        );
        let rendered = core::str::from_utf8(&html_out[..hn]).unwrap();
        assert!(!rendered.contains("<base href=\"https://x/\"onload="));
        assert!(rendered
            .contains("<base href=\"https://x/&quot;onload=&quot;alert(1)&#39;&lt;&gt; &amp;\">"));
        assert!(!rendered.contains("</sTyLe><script>"));
        assert!(rendered.contains("\\3c /sTyLe><script>"));
        assert!(!rendered.contains("</ScRiPt><img"));
        assert!(rendered.contains("<\\/ScRiPt><img"));
        reset_asset_cache();
    }
}

#[test]
fn test_r5_truncated_ethernet_frame_ip_total_65535_rejected_zero_overread() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let idx = 2usize;
        clear_kernel_socket_state(idx);
        let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
        let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
        kern_write_u32(sk_base, SOCK_STATE_ESTABLISHED);
        kern_write_u32(sk_base + 8, 42424);
        kern_write_u32(conn_base, SOCK_STATE_ESTABLISHED);
        kern_write_u32(conn_base + 4, 5000);
        kern_write_u32(conn_base + 8, 9000);
        kern_write_u32(conn_base + 12, 80);

        // Build a 60-byte truncated Ethernet frame in NET_PKT_SCRATCH whose IPv4 total_length
        // lies as 65535 (0xFFFF), placing canary secret bytes immediately past byte 60!
        let pkt = NET_PKT_SCRATCH;
        for off in 0..256usize {
            kern_write_u8(pkt + off, 0xAA);
        }
        kern_write_u8(pkt + 12, 0x08);
        kern_write_u8(pkt + 13, 0x00);
        let ip_start = pkt + 14;
        kern_write_u8(ip_start, 0x45); // IPv4, IHL = 20
        kern_write_u8(ip_start + 2, 0xff); // ip_total = 65535!
        kern_write_u8(ip_start + 3, 0xff);
        kern_write_u8(ip_start + 9, 6); // TCP

        let tcp_start = ip_start + 20;
        net_write_u16_be(tcp_start, 80);
        net_write_u16_be(tcp_start + 2, 42424);
        let seq_bytes = 9000u32.to_be_bytes();
        for (i, &b) in seq_bytes.iter().enumerate() {
            kern_write_u8(tcp_start + 4 + i, b);
        }
        kern_write_u8(tcp_start + 12, 0x50); // data_offset = 20
        kern_write_u8(tcp_start + 13, 0x18); // PSH|ACK

        let dropped_before = TCP_DROPPED_MALFORMED_PKTS.load(core::sync::atomic::Ordering::Relaxed);
        let res = kernel_buffer_inbound_tcp_opts(idx, 60, ip_start, 20, tcp_start, false);
        assert_eq!(res, Err(InboundTcpDropError::TotalLengthExceedsFrame));
        assert_eq!(
            SOCKET_RX_LENS[idx], 0,
            "0 bytes may be over-read into RX buffer"
        );
        assert_eq!(
            TCP_DROPPED_MALFORMED_PKTS.load(core::sync::atomic::Ordering::Relaxed),
            dropped_before + 1
        );

        // Also reject tcp_hdr_len < 20 and ip_total < ip_ihl + tcp_hdr_len
        kern_write_u8(ip_start + 2, 0x00);
        kern_write_u8(ip_start + 3, 40);
        kern_write_u8(tcp_start + 12, 0x20); // tcp_hdr_len = 8 (< 20)
        assert_eq!(
            kernel_buffer_inbound_tcp_opts(idx, 60, ip_start, 20, tcp_start, false),
            Err(InboundTcpDropError::BadTcpHeader)
        );
        kern_write_u32(sk_base, SOCK_STATE_CLOSED);
        clear_kernel_socket_state(idx);
    }
}

#[test]
fn test_r5_apps_telemetry_status_origin_guards_and_rfc1918_redirects() {
    let _guard = crate::test_mocks::lock_test();
    for p in [
        &b"/api/apps"[..],
        &b"/api/apps/upload?name=x"[..],
        &b"/foo/../api/%61pps/upload"[..],
        &b"/api/telemetry"[..],
        &b"/api/status"[..],
    ] {
        assert!(is_kernel_api_endpoint_path(p));
    }
    assert!(is_allowed_kernel_api_origin_value(b"about:desktop"));
    assert!(!is_allowed_kernel_api_origin_value(b"file://"));
    assert!(!is_allowed_kernel_api_origin_value(
        b"file:///disk/index.html"
    ));
    assert!(!headers_allow_kernel_api_origin(
        b"Referer: file:///disk/evil.html\r\n"
    ));
    assert!(!is_allowed_kernel_api_origin_value(
        b"file://evil.example/x"
    ));
    assert!(!is_allowed_kernel_api_origin_value(b"null"));
    assert!(!is_allowed_kernel_api_origin_value(b"https://evil.example"));
    assert!(!headers_allow_kernel_api_origin(
        b"Referer: https://evil.example/attack.html\r\n"
    ));

    unsafe {
        let mut resp = [0u8; 2048];
        for endpoint in [
            &b"http://127.0.0.1/api/telemetry"[..],
            &b"http://127.0.0.1/api/status"[..],
            &b"http://127.0.0.1/api/apps"[..],
        ] {
            let evil_origin = b"Origin: https://evil.example\r\n";
            assert_eq!(
                hr_http_request(
                    b"GET".as_ptr(),
                    3,
                    endpoint.as_ptr(),
                    endpoint.len(),
                    evil_origin.as_ptr(),
                    evil_origin.len(),
                    core::ptr::null(),
                    0,
                    resp.as_mut_ptr(),
                    resp.len(),
                ),
                0
            );
        }
        let desktop_origin = b"Origin: about:desktop\r\n";
        let tel_url = b"http://127.0.0.1/api/telemetry";
        assert!(
            hr_http_request(
                b"GET".as_ptr(),
                3,
                tel_url.as_ptr(),
                tel_url.len(),
                desktop_origin.as_ptr(),
                desktop_origin.len(),
                core::ptr::null(),
                0,
                resp.as_mut_ptr(),
                resp.len(),
            ) > 64
        );
    }

    for blocked_host in [
        &b"10.0.2.15"[..],
        &b"192.168.1.1"[..],
        &b"172.16.0.1"[..],
        &b"172.31.255.254"[..],
        &b"100.64.0.1"[..],
        &b"198.18.0.1"[..],
        &b"[::ffff:192.168.1.1]"[..],
    ] {
        assert!(is_any_local_redirect_host(blocked_host));
    }
}

#[test]
fn test_r5_dns_nxdomain_owner_name_and_source_ip_port_enforcement() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_dns_cache();
        assert_eq!(resolve_hostname_opt(b"nxdomain.attacker.example"), None);
        assert_eq!(resolve_hostname(b"nxdomain.attacker.example", 25), 0);
        let mut ai_out: *mut u8 = core::ptr::null_mut();
        assert_eq!(
            getaddrinfo(
                c"nxdomain.attacker.example".as_ptr().cast::<u8>(),
                core::ptr::null(),
                core::ptr::null(),
                &mut ai_out,
            ),
            EAI_NONAME
        );
        assert!(ai_out.is_null());
    }

    let mismatched_owner_dns: [u8; 53] = [
        0x44, 0x55, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0x04,
        b'e', b'v', b'i', b'l', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x3c, 0x00, 0x04, 1, 2, 3, 4,
    ];
    let mut cname_buf = [0u8; 256];
    assert_eq!(
        parse_dns_response_packet(&mismatched_owner_dns, 0x4455, &mut cname_buf),
        DnsResponseOutcome::InvalidOrNoAnswer
    );

    let valid_dns_payload: [u8; 45] = [
        0x77, 0x88, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01, 0xc0,
        0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x04, 93, 184, 216, 34,
    ];
    let mut eth_dns = [0u8; 14 + 20 + 8 + 45];
    eth_dns[12..14].copy_from_slice(&[0x08, 0x00]);
    eth_dns[14] = 0x45;
    eth_dns[16..18].copy_from_slice(&((20 + 8 + 45) as u16).to_be_bytes());
    eth_dns[23] = 17;
    eth_dns[26..30].copy_from_slice(&[10, 0, 2, 3]);
    eth_dns[30..34].copy_from_slice(&[10, 0, 2, 15]);
    eth_dns[34..36].copy_from_slice(&53u16.to_be_bytes());
    eth_dns[36..38].copy_from_slice(&50000u16.to_be_bytes());
    eth_dns[38..40].copy_from_slice(&((8 + 45) as u16).to_be_bytes());
    eth_dns[42..].copy_from_slice(&valid_dns_payload);

    assert_eq!(
        verify_and_parse_dns_udp_frame(
            &eth_dns,
            [10, 0, 2, 3],
            [10, 0, 2, 15],
            50000,
            0x7788,
            b"example.com",
            &mut cname_buf,
        ),
        Some(DnsResponseOutcome::ResolvedIpv4(pack_ipv4_le(
            93, 184, 216, 34
        )))
    );
    let mut spoofed_ip_dns = eth_dns;
    spoofed_ip_dns[29] = 99;
    assert_eq!(
        verify_and_parse_dns_udp_frame(
            &spoofed_ip_dns,
            [10, 0, 2, 3],
            [10, 0, 2, 15],
            50000,
            0x7788,
            b"example.com",
            &mut cname_buf,
        ),
        None
    );
}

#[test]
fn test_r5_cookie_prefixes_crlf_public_suffix_and_vnet_404_escaping() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        reset_cookie_jar();
        for rejected in [
            (&b"__Host-sid=bad1; Path=/"[..], &b"app.example.com"[..]),
            (
                &b"__Host-sid=bad2; Secure; Domain=app.example.com; Path=/"[..],
                &b"app.example.com"[..],
            ),
            (
                &b"__Host-sid=bad3; Secure; Path=/sub"[..],
                &b"app.example.com"[..],
            ),
            (&b"__Secure-tok=bad4; Path=/"[..], &b"app.example.com"[..]),
            (&b"crlf=1\r\nX-Injected: pwn"[..], &b"app.example.com"[..]),
            (&b"nul=1\0evil"[..], &b"app.example.com"[..]),
            (
                &b"psl=1; Domain=co.uk; Path=/; Secure"[..],
                &b"shop.co.uk"[..],
            ),
            (&b"tld=1; Domain=com; Path=/; Secure"[..], &b"shop.com"[..]),
            (
                &b"gh=1; Domain=github.io; Path=/; Secure"[..],
                &b"user.github.io"[..],
            ),
        ] {
            process_set_cookie_header_for_origin(rejected.0, rejected.1, b"/sub", true);
        }
        let mut cbuf = [0u8; 256];
        assert_eq!(
            write_cookie_header_for_origin(b"app.example.com", b"/sub", true, &mut cbuf),
            0
        );
        assert_eq!(
            write_cookie_header_for_origin(b"victim.co.uk", b"/", true, &mut cbuf),
            0
        );
        assert_eq!(
            write_cookie_header_for_origin(b"victim.github.io", b"/", true, &mut cbuf),
            0
        );

        process_set_cookie_header_for_origin(
            b"__Host-ok=v1; Secure; Path=/",
            b"app.example.com",
            b"/",
            true,
        );
        process_set_cookie_header_for_origin(
            b"__Secure-ok=v2; Secure; Domain=example.com; Path=/",
            b"app.example.com",
            b"/",
            true,
        );
        let cn = write_cookie_header_for_origin(b"app.example.com", b"/", true, &mut cbuf);
        let cstr = core::str::from_utf8(&cbuf[..cn]).unwrap();
        assert!(cstr.contains("__Host-ok=v1") && cstr.contains("__Secure-ok=v2"));
        reset_cookie_jar();

        let vfd = vnet_socket();
        assert_eq!(vnet_connect(vfd), 0);
        let xss_req = b"GET /<script>alert(1)</script> HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(vnet_send(vfd, xss_req.as_ptr(), xss_req.len()) > 0);
        let mut resp = [0u8; 1024];
        let rn = vnet_recv(vfd, resp.as_mut_ptr(), resp.len());
        assert_eq!(vnet_close(vfd), 0);
        let resp_str = core::str::from_utf8(&resp[..rn as usize]).unwrap();
        assert!(!resp_str.contains("<script>alert(1)</script>"));
        assert!(resp_str.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    }
}

#[test]
fn test_tcp_4tuple_synack_ack_loop_send_subresource_ssrf_and_fetch_lock() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        crate::test_mocks::clear_mock_http_response();

        // 1. Inbound TCP 4-tuple validation rejects spoofed ip_src or tcp_src
        let idx = 4usize;
        let fd = KERNEL_FD_BASE + idx as i32;
        let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
        let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
        kern_write_u32(sk_base, SOCK_STATE_ESTABLISHED);
        kern_write_u32(sk_base + 8, 50505);
        kern_write_u32(conn_base, SOCK_STATE_ESTABLISHED);
        kern_write_u32(conn_base + 4, 1000);
        kern_write_u32(conn_base + 8, 2000);
        kern_write_u32(conn_base + 12, 443);
        SOCKET_PEER_IPS[idx] = [93, 184, 216, 34];

        let pkt = NET_PKT_SCRATCH;
        kern_write_u8(pkt + 12, 0x08);
        kern_write_u8(pkt + 13, 0x00);
        let ip_start = pkt + 14;
        kern_write_u8(ip_start, 0x45);
        net_write_u16_be(ip_start + 2, 45);
        kern_write_u8(ip_start + 9, 6);
        for (i, &b) in [198u8, 51, 100, 99].iter().enumerate() {
            kern_write_u8(ip_start + 12 + i, b);
        }
        let tcp_start = ip_start + 20;
        net_write_u16_be(tcp_start, 443);
        net_write_u16_be(tcp_start + 2, 50505);
        for (i, &b) in 2000u32.to_be_bytes().iter().enumerate() {
            kern_write_u8(tcp_start + 4 + i, b);
        }
        kern_write_u8(tcp_start + 12, 0x50);
        kern_write_u8(tcp_start + 13, 0x18);
        for (i, &b) in b"SPOOF".iter().enumerate() {
            kern_write_u8(tcp_start + 20 + i, b);
        }
        let recompute_cksums = |ip_s: usize, tcp_s: usize, tcp_l: usize| {
            let mut ip_b = [0u8; 20];
            for (i, slot) in ip_b.iter_mut().enumerate() {
                *slot = kern_read_u8(ip_s + i);
            }
            let ip_ck = compute_ipv4_header_checksum_slice(&ip_b);
            net_write_u16_be(ip_s + 10, ip_ck);
            let src = [ip_b[12], ip_b[13], ip_b[14], ip_b[15]];
            let dst = [ip_b[16], ip_b[17], ip_b[18], ip_b[19]];
            let mut tcp_b = alloc::vec![0u8; tcp_l];
            for (i, slot) in tcp_b.iter_mut().enumerate() {
                *slot = kern_read_u8(tcp_s + i);
            }
            let tcp_ck = compute_tcp_checksum_slice(src, dst, &tcp_b);
            net_write_u16_be(tcp_s + 16, tcp_ck);
        };
        for (i, &b) in OUR_IP.iter().enumerate() {
            kern_write_u8(ip_start + 16 + i, b);
        }
        assert_eq!(
            kernel_buffer_inbound_tcp_opts(idx, 59, ip_start, 20, tcp_start, false),
            Err(InboundTcpDropError::BadIpv4Checksum)
        );
        recompute_cksums(ip_start, tcp_start, 25);
        assert_eq!(
            kernel_buffer_inbound_tcp_opts(idx, 59, ip_start, 20, tcp_start, false),
            Err(InboundTcpDropError::PeerTupleMismatch)
        );
        // Fix ip_src to legitimate peer, spoof tcp_src=80 -> still rejected
        for (i, &b) in [93u8, 184, 216, 34].iter().enumerate() {
            kern_write_u8(ip_start + 12 + i, b);
        }
        net_write_u16_be(tcp_start, 80);
        recompute_cksums(ip_start, tcp_start, 25);
        assert_eq!(
            kernel_buffer_inbound_tcp_opts(idx, 59, ip_start, 20, tcp_start, false),
            Err(InboundTcpDropError::PeerTupleMismatch)
        );
        // Matching 4-tuple succeeds; corrupted TCP checksum fails with BadTcpChecksum.
        net_write_u16_be(tcp_start, 443);
        recompute_cksums(ip_start, tcp_start, 25);
        let good_tcp_ck =
            u16::from_be_bytes([kern_read_u8(tcp_start + 16), kern_read_u8(tcp_start + 17)]);
        net_write_u16_be(tcp_start + 16, good_tcp_ck ^ 0x0001);
        assert_eq!(
            kernel_buffer_inbound_tcp_opts(idx, 59, ip_start, 20, tcp_start, false),
            Err(InboundTcpDropError::BadTcpChecksum)
        );
        net_write_u16_be(tcp_start + 16, good_tcp_ck);
        assert_eq!(
            kernel_buffer_inbound_tcp_opts(idx, 59, ip_start, 20, tcp_start, false),
            Ok(true)
        );

        // 2. SYN-ACK validation rejects mismatched server_ack != isn + 1 or spoofed ip_src
        let syn_params = SynAckAttemptParams {
            idx,
            sk_base,
            pkt_hdr_addr: MEM_SOCKET_PKT_HDR + idx * KERN_SOCKET_PKT_HDR_SIZE,
            src_port: 50505,
            dest_ip: [93, 184, 216, 34],
            dest_port: 443,
            isn: 0x1234_5678,
            limit: 4,
        };
        build_outbound_pkt_header(syn_params.pkt_hdr_addr, syn_params.dest_ip);
        crate::test_mocks::queue_mock_tcp_frame_from_ip(
            [93, 184, 216, 34],
            443,
            50505,
            9999,
            0x1234_5600, // wrong server_ack != isn + 1
            0x12,
            &[],
        );
        assert_eq!(poll_tcp_syn_ack_attempt(&syn_params), None);

        // 3. >1400B loop send in kernel_tcp_send transmits all 3200 bytes across 3 MSS segments
        kern_write_u32(sk_base, SOCK_STATE_ESTABLISHED);
        kern_write_u32(conn_base + 4, 5000);
        kern_write_u32(conn_base + 8, 2005);
        kern_write_u32(conn_base + 12, 443);
        SOCKET_PEER_IPS[idx] = [93, 184, 216, 34];
        crate::test_mocks::clear_mock_http_response();
        crate::test_mocks::MOCK_AUTO_ACK_ALL_SENDS = true;
        let mut big_payload = [0u8; 3200];
        for (i, b) in big_payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let sent_n = kernel_tcp_send(fd, big_payload.as_ptr(), big_payload.len());
        assert_eq!(sent_n, 3200);
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_SENT_TCP_BYTES),
            3200
        );
        assert_eq!(
            &crate::test_mocks::MOCK_SENT_TCP_BUF[..3200],
            &big_payload[..]
        );
        assert_eq!(kern_read_u32(conn_base + 4), 5000 + 3200);
        crate::test_mocks::clear_mock_http_response();
        kern_write_u32(sk_base, SOCK_STATE_CLOSED);
        clear_kernel_socket_state(idx);

        // 4. Remote subresource SSRF guard blocks cached/network local subresources from remote base_url
        reset_asset_cache();
        asset_cache_insert(b"http://127.0.0.1:8080/secret.js", b"window.SECRET=1;");
        assert!(!origin_allows_local_subresources(
            b"https://evil.example/index.html"
        ));
        assert!(origin_allows_local_subresources(
            b"http://127.0.0.1:8080/index.html"
        ));
        let remote_html =
            b"<!doctype html><html><head><script src=\"http://127.0.0.1:8080/secret.js\"></script></head><body>ok</body></html>";
        let mut inlined_out = [0u8; 1024];
        let inlined_len = inline_html_subresources(
            b"https://evil.example/index.html",
            remote_html,
            inlined_out.as_mut_ptr(),
            inlined_out.len(),
        );
        let inlined_str = core::str::from_utf8(&inlined_out[..inlined_len]).unwrap();
        assert!(
            !inlined_str.contains("window.SECRET=1;"),
            "Remote page must never inline local loopback/private subresources!"
        );
        reset_asset_cache();
    }
}

#[test]
fn test_tcp_burst_grace_coalescing_and_bounded_dns_poll_efficiency() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // 1. Split SLIRP response (headers in pkt1, empty descriptor -> 1 yield -> JSONP body + FIN in pkt2)
        // drains completely in one burst with a single cumulative ACK.
        let idx = 6usize;
        let sk_base = MEM_SOCKET_TABLE + idx * KERN_SOCKET_ENTRY_SIZE;
        let conn_base = MEM_SOCKET_CONN_STATE + idx * KERN_SOCKET_CONN_SIZE;
        clear_kernel_socket_state(idx);
        kern_write_u32(sk_base, SOCK_STATE_ESTABLISHED);
        kern_write_u32(sk_base + 8, 52_000);
        kern_write_u32(conn_base, SOCK_STATE_ESTABLISHED);
        kern_write_u32(conn_base + 4, 2_000);
        kern_write_u32(conn_base + 8, 9_000);
        kern_write_u32(conn_base + 12, 18080);
        let peer_ip = [10, 0, 2, 2];
        SOCKET_PEER_IPS[idx] = peer_ip;

        let build_tcp_frame = |seq: u32, flags: u8, payload: &[u8]| -> ([u8; 256], usize) {
            let mut f = [0u8; 256];
            f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            f[14] = 0x45;
            let ip_total = (40 + payload.len()) as u16;
            f[16..18].copy_from_slice(&ip_total.to_be_bytes());
            f[22] = 64;
            f[23] = 6;
            f[26..30].copy_from_slice(&peer_ip);
            f[30..34].copy_from_slice(&OUR_IP);
            f[34..36].copy_from_slice(&18080u16.to_be_bytes());
            f[36..38].copy_from_slice(&52_000u16.to_be_bytes());
            f[38..42].copy_from_slice(&seq.to_be_bytes());
            f[42..46].copy_from_slice(&2_000u32.to_be_bytes());
            f[46] = 0x50;
            f[47] = flags;
            f[48..50].copy_from_slice(&65535u16.to_be_bytes());
            f[54..54 + payload.len()].copy_from_slice(payload);
            let ip_ck = compute_ipv4_header_checksum_slice(&f[14..34]);
            f[24..26].copy_from_slice(&ip_ck.to_be_bytes());
            let tcp_end = 54 + payload.len();
            let tcp_ck = compute_tcp_checksum_slice(peer_ip, OUR_IP, &f[34..tcp_end]);
            f[50..52].copy_from_slice(&tcp_ck.to_be_bytes());
            (f, tcp_end)
        };

        let hdr_seg = b"HTTP/1.1 200 OK\r\n\r\n";
        let body_seg = b"__cb({\"fast\":1});";
        let (pkt1, len1) = build_tcp_frame(9_000, 0x18, hdr_seg);
        let (pkt2, len2) = build_tcp_frame(9_000 + hdr_seg.len() as u32, 0x19, body_seg);

        let mut step = 0u32;
        let mut yields = 0u32;
        let mut acks = 0u32;
        poll_inbound_tcp_burst_with(
            TcpBurstPollParams {
                idx,
                pkt_buf: NET_PKT_SCRATCH as i64,
                our_port: 52_000,
                need_ack: false,
                max_empty_yields: 1,
            },
            &mut |buf| {
                step += 1;
                let dst = map_kern_addr_for_test(buf as usize) as *mut u8;
                match step {
                    1 => {
                        core::ptr::copy_nonoverlapping(pkt1.as_ptr(), dst, len1);
                        len1 as i64
                    }
                    2 => 0, // Transient empty descriptor before SLIRP enqueues pkt2
                    3 => {
                        core::ptr::copy_nonoverlapping(pkt2.as_ptr(), dst, len2);
                        len2 as i64
                    }
                    _ => 0,
                }
            },
            &mut || yields += 1,
            &mut |_| acks += 1,
        );
        assert_eq!(yields, 1);
        assert_eq!(
            acks, 1,
            "Expected single cumulative ACK across coalesced burst"
        );
        assert!(SOCKET_FIN_RECEIVED[idx]);
        let mut drained = [0u8; 128];
        let got = drain_socket_rx_buf(idx, drained.as_mut_ptr(), drained.len());
        assert_eq!(
            &drained[..got],
            b"HTTP/1.1 200 OK\r\n\r\n__cb({\"fast\":1});"
        );
        kern_write_u32(sk_base, SOCK_STATE_CLOSED);
        clear_kernel_socket_state(idx);

        // 2. Unreachable DNS and repeated ARP storms terminate strictly within bounded iterations.
        let qctx = DnsUdpQueryCtx {
            pkt_base: NET_PKT_OUTBOUND,
            total_len: 64,
            expected_dns_ip: DNS_SERVER_IP,
            expected_local_ip: OUR_IP,
            txid: 0x4242,
            src_port: 44_444,
        };
        let mut dns_polls = 0u64;
        let mut dns_sends = 0u32;
        let mut cname_out = [0u8; 256];
        let (status, follow) = poll_dns_udp_response_with(
            &qctx,
            b"offline.example",
            &mut |_| {
                dns_polls += 1;
                0
            },
            &mut |_, _| {
                dns_sends += 1;
                0
            },
            &mut |_| {},
            &mut cname_out,
        );
        assert_eq!(status, DnsWireQueryStatus::TransportUnreachable);
        assert_eq!(follow, None);
        assert!(dns_polls <= DNS_MAX_POLL_ITERS);
        assert!(dns_sends <= 1);

        // Flood with ARP requests — must cap resets at MAX_DNS_ARP_RETRIES and terminate cleanly.
        let mut arp_polls = 0u64;
        let mut arp_retransmits = 0u32;
        let (arp_status, _) = poll_dns_udp_response_with(
            &qctx,
            b"arp-storm.example",
            &mut |buf| {
                arp_polls += 1;
                if arp_polls <= 12 {
                    let dst = map_kern_addr_for_test(buf as usize) as *mut u8;
                    core::ptr::write_bytes(dst, 0, 42);
                    *dst.add(12) = 0x08;
                    *dst.add(13) = 0x06;
                    *dst.add(15) = 0x01; // HTYPE = Ethernet
                    *dst.add(16) = 0x08; // PTYPE = IPv4
                    *dst.add(18) = 6; // HLEN = 6
                    *dst.add(19) = 4; // PLEN = 4
                    *dst.add(21) = 1; // ARP request
                    for (k, &b) in OUR_IP.iter().enumerate() {
                        *dst.add(38 + k) = b;
                    }
                    42
                } else {
                    0
                }
            },
            &mut |_, _| {
                arp_retransmits += 1;
                0
            },
            &mut |_| {},
            &mut cname_out,
        );
        assert_eq!(arp_status, DnsWireQueryStatus::TransportUnreachable);
        assert_eq!(arp_retransmits, MAX_DNS_ARP_RETRIES + 1);
        assert!(arp_polls <= DNS_MAX_POLL_ITERS + u64::from(MAX_DNS_ARP_RETRIES));
    }
}
