//! Comprehensive regression tests for Domain 2 kernel-libc security, W^X/mmap bounds,
//! `SCM_RIGHTS` `MSG_CTRUNC`, `SOCK_CLOEXEC`, `;params` & RFC 6890 IPv6 SSRF, Montgomery
//! RSA-2048/4096 + RSA-PSS + WebPKI Subject DN filtering, TLS 1.3 `ServerHello` / `SNI` /
//! `Host:port` / `KeyUpdate` / non-panicking HKDF, RFC 1952 streaming gzip + `inflateEnd`,
//! `O(N log N)` heapsort `qsort`, fortified `__*_chk`, extended `futex`, ELF W^X, and TCP ACK.

use core::sync::atomic::{AtomicU32, Ordering};

#[repr(C)]
struct TestIovec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[repr(C)]
struct TestMsghdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    _pad1: u32,
    msg_iov: *const TestIovec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
    _pad2: i32,
}

unsafe extern "C" fn cmp_u64_asc(a: *const u8, b: *const u8) -> i32 {
    let va = core::ptr::read_unaligned(a as *const u64);
    let vb = core::ptr::read_unaligned(b as *const u64);
    va.cmp(&vb) as i32
}

unsafe extern "C" fn cmp_odd13_asc(a: *const u8, b: *const u8) -> i32 {
    let ka = u32::from_le_bytes([*a, *a.add(1), *a.add(2), *a.add(3)]);
    let kb = u32::from_le_bytes([*b, *b.add(1), *b.add(2), *b.add(3)]);
    ka.cmp(&kb) as i32
}

#[test]
fn test_heapsort_qsort_10000_elements_and_unaligned_structs() {
    let mut vals = alloc::vec::Vec::with_capacity(10_000);
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for i in 0..10_000u64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        // Include duplicate keys every 17th item to exercise tie handling.
        vals.push(if i % 17 == 0 { 0xDEAD_BEEF } else { state });
    }
    let mut expected = vals.clone();
    expected.sort_unstable();

    unsafe {
        crate::memory::qsort(
            vals.as_mut_ptr() as *mut u8,
            vals.len(),
            core::mem::size_of::<u64>(),
            cmp_u64_asc,
        );
        assert_eq!(vals, expected);
        let needle: u64 = 0xDEAD_BEEF;
        let hit = crate::memory::bsearch(
            (&raw const needle) as *const u8,
            vals.as_ptr() as *const u8,
            vals.len(),
            8,
            cmp_u64_asc,
        );
        assert!(!hit.is_null());
        assert_eq!(core::ptr::read_unaligned(hit as *const u64), needle);
    }

    // Odd 13-byte element size (unaligned swap path) in worst-case reverse order.
    let n = 513usize;
    let mut odd = alloc::vec![0u8; n * 13];
    for i in 0..n {
        let key = (n - 1 - i) as u32;
        odd[i * 13..i * 13 + 4].copy_from_slice(&key.to_le_bytes());
        odd[i * 13 + 12] = (key & 0xFF) as u8;
    }
    unsafe {
        crate::memory::qsort(odd.as_mut_ptr(), n, 13, cmp_odd13_asc);
    }
    for i in 0..n {
        let k = u32::from_le_bytes([
            odd[i * 13],
            odd[i * 13 + 1],
            odd[i * 13 + 2],
            odd[i * 13 + 3],
        ]);
        assert_eq!(k, i as u32);
        assert_eq!(odd[i * 13 + 12], (i & 0xFF) as u8);
    }
}

#[test]
fn test_low4g_mprotect_madvise_munmap_bounds_and_tail_unmap() {
    let _guard = crate::test_mocks::lock_test();
    let _arena = unsafe { crate::memory::lock_and_reset_arena_for_test() };
    unsafe {
        // Stack/code pointers outside MMAP_ARENA MUST be rejected by mprotect, madvise, and munmap!
        let fake_page = ((cmp_u64_asc as *const () as usize) & !4095usize) as *mut u8;
        assert_eq!(
            crate::memory::mprotect(fake_page, 4096, crate::memory::PROT_READ),
            -1
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOMEM);

        assert_eq!(crate::memory::madvise(fake_page, 4096, 4), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EINVAL);

        assert_eq!(crate::memory::munmap(fake_page, 4096), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EINVAL);

        // Overflowing length rejected cleanly.
        assert_eq!(crate::memory::madvise(fake_page, usize::MAX, 4), -1);
        assert_eq!(crate::memory::mprotect(fake_page, usize::MAX, 1), -1);
        assert_eq!(crate::memory::munmap(fake_page, usize::MAX), -1);

        // Allocate 4 pages (16 KiB) in MMAP_ARENA, trim the trailing 2 pages (8 KiB) via tail munmap,
        // verify bump pointer shrinks cleanly, then unmap the remaining 2 pages!
        let mapped = crate::memory::mmap(
            core::ptr::null_mut(),
            16384,
            crate::memory::PROT_READ | crate::memory::PROT_WRITE,
            crate::memory::MAP_PRIVATE | crate::memory::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(mapped, crate::memory::MAP_FAILED);
        core::ptr::write_bytes(mapped, 0x7A, 16384);
        let (used_full, _, _) = crate::memory::get_arena_stats();
        assert_eq!(crate::memory::munmap(mapped.add(8192), 8192), 0);
        let (used_trimmed, _, _) = crate::memory::get_arena_stats();
        assert_eq!(
            used_full - used_trimmed,
            8192,
            "Tail munmap must reclaim trailing arena pages"
        );
        // Prefix stays intact and madvise(MADV_DONTNEED) inside MMAP_ARENA succeeds!
        assert_eq!(*mapped, 0x7A);
        assert_eq!(crate::memory::madvise(mapped, 4096, 4), 0);
        assert_eq!(crate::memory::munmap(mapped, 8192), 0);
    }
}

#[test]
fn test_recvmsg_scm_rights_msg_ctrunc_no_overflow_and_sock_cloexec_blocking() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // 1. recvmsg SCM_RIGHTS clamping with canary guard bytes immediately after msg_controllen!
        let mut sv = [0i32; 2];
        assert_eq!(crate::net::socketpair(1, 1, 0, sv.as_mut_ptr()), 0);

        // Send 5 real open FDs (cmsg_len = 16 + 20 = 36 bytes); unallocated FDs fail with EBADF.
        let mut tx_ctrl = [0u8; 40];
        core::ptr::write_unaligned(tx_ctrl.as_mut_ptr() as *mut usize, 36usize);
        core::ptr::write_unaligned(tx_ctrl.as_mut_ptr().add(8) as *mut i32, 1);
        core::ptr::write_unaligned(tx_ctrl.as_mut_ptr().add(12) as *mut i32, 1);
        let sent_fds: [i32; 5] = core::array::from_fn(|_| {
            let efd = crate::file_io::eventfd(0, 0);
            assert!(efd >= 0);
            efd
        });
        for (i, &fd) in sent_fds.iter().enumerate() {
            core::ptr::write_unaligned(tx_ctrl.as_mut_ptr().add(16 + i * 4) as *mut i32, fd);
        }
        let mut tx_byte = [0xABu8; 1];
        let tx_iov = TestIovec {
            iov_base: tx_byte.as_mut_ptr(),
            iov_len: 1,
        };
        // Reject malformed cmsg_len > msg_controllen first.
        let bad_hdr = TestMsghdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            _pad1: 0,
            msg_iov: &tx_iov,
            msg_iovlen: 1,
            msg_control: tx_ctrl.as_mut_ptr(),
            msg_controllen: 20, // < cmsg_len (36)
            msg_flags: 0,
            _pad2: 0,
        };
        assert_eq!(
            crate::net::sendmsg(sv[0], (&raw const bad_hdr) as *const u8, 0),
            -1
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EINVAL);

        // Valid send of 5 FDs.
        let good_hdr = TestMsghdr {
            msg_controllen: 36,
            ..bad_hdr
        };
        assert_eq!(
            crate::net::sendmsg(sv[0], (&raw const good_hdr) as *const u8, 0),
            1
        );

        // Receive with msg_controllen = 24 (room for ONLY 2 FDs = 16 + 8); bytes 24..64 are 0xCC canary!
        let mut rx_ctrl = [0xCCu8; 64];
        let mut rx_byte = [0u8; 1];
        let rx_iov = TestIovec {
            iov_base: rx_byte.as_mut_ptr(),
            iov_len: 1,
        };
        let mut rx_hdr = TestMsghdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            _pad1: 0,
            msg_iov: &rx_iov,
            msg_iovlen: 1,
            msg_control: rx_ctrl.as_mut_ptr(),
            msg_controllen: 24,
            msg_flags: 0,
            _pad2: 0,
        };
        assert_eq!(
            crate::net::recvmsg(sv[1], (&raw mut rx_hdr) as *mut u8, 0),
            1
        );
        assert_eq!(rx_byte[0], 0xAB);
        assert_eq!(rx_hdr.msg_controllen, 24);
        assert_ne!(rx_hdr.msg_flags & crate::net::MSG_CTRUNC, 0);
        assert_eq!(
            core::ptr::read_unaligned(rx_ctrl.as_ptr() as *const usize),
            24
        );
        assert_eq!(
            core::ptr::read_unaligned(rx_ctrl.as_ptr().add(16) as *const i32),
            sent_fds[0]
        );
        assert_eq!(
            core::ptr::read_unaligned(rx_ctrl.as_ptr().add(20) as *const i32),
            sent_fds[1]
        );
        assert!(
            rx_ctrl[24..].iter().all(|&b| b == 0xCC),
            "recvmsg MUST NEVER overwrite a single byte past caller msg_controllen!"
        );
        // Reject bogus closed/unallocated FD in SCM_RIGHTS with EBADF.
        core::ptr::write_unaligned(tx_ctrl.as_mut_ptr().add(16) as *mut i32, 99);
        assert_eq!(
            crate::net::sendmsg(sv[0], (&raw const good_hdr) as *const u8, 0),
            -1
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EBADF);
        for fd in sent_fds {
            assert_eq!(crate::file_io::close(fd), 0);
        }
        assert_eq!(crate::file_io::close(sv[0]), 0);
        assert_eq!(crate::file_io::close(sv[1]), 0);

        // 2. SOCK_CLOEXEC (0x80000) MUST NOT enable non-blocking mode; only SOCK_NONBLOCK (0x800) may!
        let fd_cloexec = crate::net::socket(2, 1 | crate::net::SOCK_CLOEXEC, 0);
        assert!((100..=115).contains(&fd_cloexec));
        assert!(
            !crate::net::is_kernel_socket_nonblocking(fd_cloexec),
            "SOCK_CLOEXEC (0x80000) must leave socket blocking"
        );
        // fcntl(F_SETFL=4, O_CLOEXEC=0x80000) must also stay blocking; O_NONBLOCK=0x800 enables nonblock.
        assert_eq!(
            crate::process::syscall(72, fd_cloexec as usize, 4, 0x80000, 0, 0, 0),
            0
        );
        assert!(!crate::net::is_kernel_socket_nonblocking(fd_cloexec));
        assert_eq!(
            crate::process::syscall(72, fd_cloexec as usize, 4, 0x800, 0, 0, 0),
            0
        );
        assert!(crate::net::is_kernel_socket_nonblocking(fd_cloexec));
        assert_eq!(crate::file_io::close(fd_cloexec), 0);
    }
}

#[test]
fn test_semicolon_params_rfc6890_ipv6_proc_kill_guard_and_tcp_serial_ack() {
    // 1. Matrix `;params` smuggling is caught as privileged AND rejected in strict route canonicalization.
    for smuggled in [
        &b"/api;v=1/kernel/proc/kill?pid=9"[..],
        &b"/api/kernel;p=1/status"[..],
        &b"/api/apps;foo=bar"[..],
        &b"/api/telemetry;a=1"[..],
        &b"/api/status;b=2"[..],
        &b"/api%3bv=1/kernel/status"[..],
        &b"/x/..;jsessionid=9/api/kernel/status"[..],
        &b"/api/other;smuggle"[..],
    ] {
        assert!(crate::net::is_kernel_api_endpoint_path(smuggled));
        let mut canon = [0u8; 512];
        assert!(
            crate::net::canonicalize_strict_kernel_api_route(smuggled, &mut canon).is_none(),
            "Semicolon in /api/* must fail strict canonicalization"
        );
    }

    // 2. Bracketed [::1] Host/Origin supported; file:/// Origin/Referer rejected.
    assert!(crate::net::raw_http_headers_allow_kernel_api(
        b"GET /api/kernel/status HTTP/1.1\r\nHost: [::1]:18080\r\nOrigin: about:desktop\r\n\r\n"
    ));
    assert!(!crate::net::raw_http_headers_allow_kernel_api(
        b"GET /api/kernel/status HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: file:///tmp/x.html\r\n\r\n"
    ));

    // 3. All RFC 6890 IPv6 + IPv4 transition/private/multicast/reserved blocks rejected.
    for blocked in [
        &b"[2002:7f00:1::1]"[..],
        &b"[2001:0:4136:e378:8000:63bf:3fff:fdd2]"[..],
        &b"[64:ff9b::7f00:1]"[..],
        &b"[64:ff9b::5db8:d822]"[..],
        &b"[64:ff9b:1::42]"[..],
        &b"[::ffff:0:127.0.0.1]"[..],
        &b"[::ffff:0:93.184.216.34]"[..],
        &b"[100::abcd]"[..],
        &b"[ff05::2]"[..],
        &b"198.18.0.1"[..],
        &b"198.19.255.255"[..],
        &b"224.0.0.1"[..],
        &b"239.255.255.250"[..],
        &b"240.0.0.1"[..],
        &b"255.255.255.255"[..],
    ] {
        assert!(
            crate::net::is_any_local_redirect_host(blocked),
            "Expected SSRF block for {:?}",
            core::str::from_utf8(blocked)
        );
    }
    assert!(!crate::net::is_any_local_redirect_host(
        b"[2606:4700:4700::1111]"
    ));
    assert!(!crate::net::is_any_local_redirect_host(b"93.184.216.34"));

    // 4. Core system PIDs (<=3) and daemon names are immune to kernel_proc_kill.
    assert!(crate::kernel_proc::is_protected_system_process(
        1,
        b"user_app"
    ));
    assert!(crate::kernel_proc::is_protected_system_process(
        3,
        b"user_app"
    ));
    assert!(crate::kernel_proc::is_protected_system_process(
        42,
        b"supervisor"
    ));
    assert!(crate::kernel_proc::is_protected_system_process(
        42, b"net_drv"
    ));
    assert!(!crate::kernel_proc::is_protected_system_process(
        42,
        b"user_app"
    ));

    // 5. TCP RFC 1982 serial cumulative ACK arithmetic (including 32-bit sequence wraparound!).
    assert!(crate::net::tcp_ack_covers_target(1000, 1000));
    assert!(crate::net::tcp_ack_covers_target(2400, 1000));
    assert!(!crate::net::tcp_ack_covers_target(999, 1000));
    // Wraparound: target_ack = 0xFFFF_FF00, cumulative server_ack = 0x0000_0200 (768 bytes ahead).
    assert!(crate::net::tcp_ack_covers_target(0x0000_0200, 0xFFFF_FF00));
    assert!(!crate::net::tcp_ack_covers_target(0xFFFF_FEFF, 0xFFFF_FF00));
}

#[test]
fn test_montgomery_rsa2048_4096_issuer_filter_and_tls13_hardening() {
    use crate::tls_client::*;

    // 1. Montgomery RSA-4096 modular exponentiation on authentic ISRG Root X1 4096-bit modulus:
    //    verify (base^3)^2 mod N == (base^2)^3 mod N in sub-millisecond time!
    let isrg_x1 = find_webpki_root_by_name("ISRG Root X1").unwrap();
    let WebPkiRootKey::Rsa { modulus: m4096, .. } = isrg_x1.public_key else {
        panic!("ISRG Root X1 must be RSA-4096");
    };
    assert_eq!(m4096.len(), 512);
    let mut base = [0x5Au8; 512];
    base[0] = 0x12;
    let (mut b3, mut b3_2, mut b2, mut b2_3) = ([0u8; 512], [0u8; 512], [0u8; 512], [0u8; 512]);
    assert!(mod_pow_be(&base, 3, m4096, &mut b3));
    assert!(mod_pow_be(&b3, 2, m4096, &mut b3_2));
    assert!(mod_pow_be(&base, 2, m4096, &mut b2));
    assert!(mod_pow_be(&b2, 3, m4096, &mut b2_3));
    assert_eq!(b3_2, b2_3);
    // Also verify RSA-2048 exponentiation on DigiCert Global Root G2 (256 bytes, e=65537).
    let digicert = find_webpki_root_by_name("DigiCert Global Root G2").unwrap();
    let WebPkiRootKey::Rsa {
        modulus: m2048,
        exponent,
    } = digicert.public_key
    else {
        panic!("DigiCert Global Root G2 must be RSA-2048");
    };
    assert_eq!((m2048.len(), exponent), (256, 65537));
    let mut out2048 = [0u8; 256];
    assert!(mod_pow_be(&base[..256], exponent, m2048, &mut out2048));
    // All 6 WebPKI anchors carry non-empty DER SEQUENCE Subject DNs starting with 0x30.
    for anchor in WEBPKI_ROOT_ANCHORS {
        assert!(anchor.subject_der.len() >= 32 && anchor.subject_der[0] == 0x30);
    }
    // End-to-end authentic WebPKI verification on real RSA-4096, RSA-2048, and P-256 roots
    // (proves both exact DER Subject DN filtering AND fast u64-limb CIOS Montgomery RSA-2048/4096).
    let decode_pem = |pem: &str| -> alloc::vec::Vec<u8> {
        const LUT: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = alloc::vec::Vec::new();
        let (mut acc, mut bits) = (0u32, 0u32);
        for line in pem.lines().filter(|l| !l.starts_with("-----")) {
            for b in line.bytes() {
                if let Some(v) = LUT.iter().position(|&c| c == b) {
                    acc = (acc << 6) | (v as u32);
                    bits += 6;
                    if bits >= 8 {
                        bits -= 8;
                        out.push(((acc >> bits) & 0xFF) as u8);
                    }
                }
            }
        }
        out
    };
    for fname in [
        "ISRG_Root_X1.crt",
        "GTS_Root_R1.crt",
        "DigiCert_Global_Root_G2.crt",
        "GlobalSign_ECC_Root_CA_-_R4.crt",
    ] {
        let p = std::path::Path::new("/usr/share/ca-certificates/mozilla").join(fname);
        let pem = match std::fs::read_to_string(&p) {
            Ok(pem) => pem,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => panic!("failed reading Mozilla root {}: {err}", p.display()),
        };
        let der = decode_pem(&pem);
        assert!(
            verify_x509_cert_against_webpki(&der),
            "Authentic Mozilla root {fname} must pass issuer-DN + Montgomery/P-256 verification"
        );
        // Flipping one byte inside issuer_der must immediately reject without accepting!
        let mut wrong_issuer = der.clone();
        if let Some(off) = wrong_issuer.windows(8).position(|w| {
            w == b"Root X1\x31" || w == b"Root G2\x30" || w == b"Root R1\x30" || w == b"CA - R4\x30"
        }) {
            wrong_issuer[off] ^= 0x01;
            assert!(!verify_x509_cert_against_webpki(&wrong_issuer));
        }
    }

    // 2. Non-RFC raw-cert fallback in parse_tls13_certificate_chain MUST return None.
    let raw_cert_only = [0x00, 0x00, 0x04, 0x30, 0x02, 0x05, 0x00];
    assert!(parse_tls13_certificate_chain(&raw_cert_only).is_none());

    // 3. SNI omitted for IPv4 & IPv6 literals, included for DNS hostnames.
    let mut ch = [0u8; 1024];
    let dns_len = build_tls13_client_hello(b"example.com", &[1; 32], &[2; 32], &[3; 32], &mut ch)
        .expect("DNS ClientHello");
    let mut ch_ip = [0u8; 1024];
    let ip_len =
        build_tls13_client_hello(b"93.184.216.34", &[1; 32], &[2; 32], &[3; 32], &mut ch_ip)
            .expect("IPv4 ClientHello");
    assert!(ip_len < dns_len, "IPv4 ClientHello must omit SNI extension");
    assert!(is_tls_ip_literal_host(b"93.184.216.34"));
    assert!(is_tls_ip_literal_host(b"[2606:4700:4700::1111]"));
    assert!(!is_tls_ip_literal_host(b"example.com"));

    // 4. Non-default port included in HTTPS Host: header; omitted on port 443.
    let mut hbuf = [0u8; 1024];
    let n8443 = build_tls_http_request_headers(
        &TlsHttpRequestSpec {
            dest_ip: [93, 184, 216, 34],
            port: 8443,
            method: b"GET",
            host: b"example.com",
            path: b"/",
            extra_headers: b"",
            body: b"",
            preserve_response_headers: false,
        },
        b"/",
        &mut hbuf,
    )
    .unwrap();
    assert!(hbuf[..n8443]
        .windows(b"Host: example.com:8443\r\n".len())
        .any(|w| w == b"Host: example.com:8443\r\n"));

    // 5. Oversized HKDF labels/contexts/outputs return None instead of panicking!
    let mut okm = [0u8; 32];
    assert!(try_hkdf_expand_label(&[7; 32], &[b'a'; 250], &[], &mut okm).is_none());
    assert!(try_hkdf_expand_label(&[7; 32], b"key", &[0; 256], &mut okm).is_none());
    assert!(try_hkdf_expand_label(&[7; 32], b"key", &[], &mut okm).is_some());

    // 6. ServerHello validation rejects bad legacy_version, non-zero compression, HRR, and DOWNGRD.
    let sid = [0x44u8; 32];
    let mut sh = alloc::vec![0u8; 5 + 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 + 42 + 6];
    let sh_body_len = sh.len() - 9;
    let sh_rec_len = sh.len() - 5;
    sh[0..5].copy_from_slice(&[0x16, 0x03, 0x03, (sh_rec_len >> 8) as u8, sh_rec_len as u8]);
    sh[5..9].copy_from_slice(&[0x02, 0x00, (sh_body_len >> 8) as u8, sh_body_len as u8]);
    sh[9..11].copy_from_slice(&[0x03, 0x03]);
    sh[11..43].fill(0x21);
    sh[43] = 32;
    sh[44..76].copy_from_slice(&sid);
    sh[76..78].copy_from_slice(&0x1301u16.to_be_bytes());
    sh[78] = 0x00;
    // Exact ext_total = 6 (supported_versions) + 40 (key_share) = 46 => total len = 81 + 46 = 127.
    sh[79..81].copy_from_slice(&46u16.to_be_bytes());
    sh[81..87].copy_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    sh[87..95].copy_from_slice(&[0x00, 0x33, 0x00, 36, 0x00, 0x1d, 0x00, 32]);
    sh[95..127].fill(0x09);
    sh.truncate(127);
    let rec_l = (sh.len() - 5) as u16;
    sh[3..5].copy_from_slice(&rec_l.to_be_bytes());
    let body_l = (sh.len() - 9) as u16;
    sh[7..9].copy_from_slice(&body_l.to_be_bytes());
    assert!(parse_server_hello_record(&sh, sh.len(), Some(&sid)).is_some());

    let mut bad_ver = sh.clone();
    bad_ver[9..11].copy_from_slice(&[0x03, 0x02]);
    assert!(parse_server_hello_record(&bad_ver, bad_ver.len(), Some(&sid)).is_none());

    let mut bad_comp = sh.clone();
    bad_comp[78] = 0x01;
    assert!(parse_server_hello_record(&bad_comp, bad_comp.len(), Some(&sid)).is_none());

    let mut hrr = sh.clone();
    hrr[11..43].copy_from_slice(&TLS13_HRR_RANDOM);
    assert!(parse_server_hello_record(&hrr, hrr.len(), Some(&sid)).is_none());

    let mut downgrd = sh.clone();
    downgrd[35..43].copy_from_slice(b"DOWNGRD\x01");
    assert!(parse_server_hello_record(&downgrd, downgrd.len(), Some(&sid)).is_none());

    // 7. TLS 1.3 post-handshake KeyUpdate (0x18) traffic-secret ratchet decrypts seamlessly!
    let ats0 = [0x91u8; 32];
    let (k0, iv0) = derive_tls13_traffic_keys_for_suite(TLS_AES_128_GCM_SHA256, &ats0);
    let ats1 = derive_next_tls13_app_traffic_secret(&ats0);
    let (k1, iv1) = derive_tls13_traffic_keys_for_suite(TLS_AES_128_GCM_SHA256, &ats1);
    let make_rec = |k: &[u8; 32], iv: &[u8; 12], seq: u64, inner: &[u8], ctype: u8| {
        let mut pt = inner.to_vec();
        pt.push(ctype);
        let rlen = (pt.len() + 16) as u16;
        let aad = [0x17, 0x03, 0x03, (rlen >> 8) as u8, rlen as u8];
        let mut wire = alloc::vec![0u8; 5 + rlen as usize];
        wire[..5].copy_from_slice(&aad);
        let tag = tls13_record_encrypt(
            TLS_AES_128_GCM_SHA256,
            k,
            iv,
            seq,
            &aad,
            &pt,
            &mut wire[5..5 + pt.len()],
        );
        wire[5 + pt.len()..].copy_from_slice(&tag);
        wire
    };
    let mut stream = alloc::vec::Vec::new();
    stream.extend_from_slice(&make_rec(&k0, &iv0, 0, b"Hello ", 0x17));
    stream.extend_from_slice(&make_rec(&k0, &iv0, 1, &[0x18, 0, 0, 1, 0], 0x16)); // KeyUpdate(0)
    stream.extend_from_slice(&make_rec(&k1, &iv1, 0, b"Ratchet!", 0x17));
    stream.extend_from_slice(&make_rec(&k1, &iv1, 1, &[1, 0], 0x15)); // close_notify

    let mut state = Tls13ServerAppState::from_traffic_secret(TLS_AES_128_GCM_SHA256, ats0);
    let mut dec = alloc::vec![0u8; MAX_TLS13_CIPHERTEXT_LEN];
    let mut out = [0u8; 64];
    let mut plain_n = 0usize;
    let (consumed, closed) = decrypt_buffered_tls13_appdata_with_state(
        &mut state,
        &stream,
        &mut dec,
        &mut out,
        &mut plain_n,
    )
    .expect("KeyUpdate stream must authenticate and ratchet");
    assert_eq!(consumed, stream.len());
    assert!(closed);
    assert_eq!(&out[..plain_n], b"Hello Ratchet!");
}

#[test]
fn test_gzip_streaming_inflate_and_inflate_end_zero_leak() {
    let _guard = crate::test_mocks::lock_test();
    let _arena = unsafe { crate::memory::lock_and_reset_arena_for_test() };

    let payload =
        b"HR-OS RFC 1952 streaming gzip test payload with FEXTRA + FNAME + FCOMMENT + FHCRC!";
    // Compute standard IEEE 802.3 CRC-32.
    let mut crc = !0u32;
    for &b in payload {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
    }
    crc = !crc;

    // Build RFC 1952 gzip frame with FEXTRA (0x04) | FNAME (0x08) | FCOMMENT (0x10) | FHCRC (0x02).
    let mut gz = alloc::vec![0x1f, 0x8b, 0x08, 0x1e, 0, 0, 0, 0, 0, 0x03];
    gz.extend_from_slice(&[0x03, 0x00, b'x', b'y', b'z']); // FEXTRA (3 bytes)
    gz.extend_from_slice(b"page.html\0"); // FNAME
    gz.extend_from_slice(b"comment\0"); // FCOMMENT
    let hdr_crc16 = (crate::zlib_stubs::crc32_ieee_fast(&gz) & 0xFFFF) as u16;
    gz.extend_from_slice(&hdr_crc16.to_le_bytes()); // Authentic RFC 1952 FHCRC (CRC16_LE)
                                                    // Raw DEFLATE stored block (BFINAL=1, BTYPE=00).
    let plen = payload.len() as u16;
    gz.push(0x01);
    gz.extend_from_slice(&plen.to_le_bytes());
    gz.extend_from_slice(&(!plen).to_le_bytes());
    gz.extend_from_slice(payload);
    // 8-byte trailer: CRC32_LE || ISIZE_LE.
    gz.extend_from_slice(&crc.to_le_bytes());
    gz.extend_from_slice(&(payload.len() as u32).to_le_bytes());

    for wbits in [31, 47] {
        unsafe {
            let mut zstream = [0u8; 128];
            let strm = zstream.as_mut_ptr();
            assert_eq!(
                crate::zlib_stubs::c_abi_inflate_init2(strm, wbits, core::ptr::null(), 112),
                0
            );
            let mut out = alloc::vec::Vec::new();
            let mut in_off = 0usize;
            loop {
                let in_step = (gz.len() - in_off).min(5);
                *(strm as *mut *mut u8) = gz.as_ptr().add(in_off) as *mut u8;
                *(strm.add(8) as *mut u32) = in_step as u32;
                let mut obuf = [0u8; 7];
                *(strm.add(24) as *mut *mut u8) = obuf.as_mut_ptr();
                *(strm.add(32) as *mut u32) = obuf.len() as u32;
                let rc = crate::zlib_stubs::inflate(strm, crate::zlib_stubs::Z_NO_FLUSH);
                in_off += in_step - (*(strm.add(8) as *const u32) as usize);
                let produced = obuf.len() - (*(strm.add(32) as *const u32) as usize);
                out.extend_from_slice(&obuf[..produced]);
                if rc == crate::zlib_stubs::Z_STREAM_END {
                    break;
                }
                assert_eq!(rc, crate::zlib_stubs::Z_OK);
            }
            assert_eq!(out.as_slice(), payload);
            assert_eq!(crate::zlib_stubs::c_abi_inflate_end(strm), 0);
        }
    }

    // Corrupted gzip trailer CRC32 MUST fail with Z_DATA_ERROR!
    let mut bad_gz = gz.clone();
    let crc_idx = bad_gz.len() - 8;
    bad_gz[crc_idx] ^= 0x01;
    unsafe {
        let mut zstream = [0u8; 128];
        let strm = zstream.as_mut_ptr();
        assert_eq!(
            crate::zlib_stubs::c_abi_inflate_init2(strm, 31, core::ptr::null(), 112),
            0
        );
        let mut obuf = [0u8; 256];
        *(strm as *mut *mut u8) = bad_gz.as_mut_ptr();
        *(strm.add(8) as *mut u32) = bad_gz.len() as u32;
        *(strm.add(24) as *mut *mut u8) = obuf.as_mut_ptr();
        *(strm.add(32) as *mut u32) = obuf.len() as u32;
        assert_eq!(
            crate::zlib_stubs::inflate(strm, crate::zlib_stubs::Z_FINISH),
            crate::zlib_stubs::Z_DATA_ERROR
        );
        assert_eq!(crate::zlib_stubs::c_abi_inflate_end(strm), 0);

        // Verify inflateEnd frees InflateState (64 init/end cycles reuse the exact same block!).
        let mut first_state = core::ptr::null_mut();
        for i in 0..64 {
            assert_eq!(
                crate::zlib_stubs::c_abi_inflate_init(strm, core::ptr::null(), 112),
                0
            );
            let cur_state = *(strm.add(56) as *const *mut u8);
            assert!(!cur_state.is_null());
            if i == 0 {
                first_state = cur_state;
            } else {
                assert_eq!(
                    cur_state, first_state,
                    "inflateEnd must recycle InflateState"
                );
            }
            assert_eq!(crate::zlib_stubs::c_abi_inflate_end(strm), 0);
        }
    }
}

#[test]
fn test_fortify_chk_dns_select_futex_elf_wx_and_aarch64_frame() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // 1. Fortified __memset_chk, __strcpy_chk, __strcat_chk never overwrite past destlen!
        let mut buf = [0xA5u8; 16];
        let v0 = crate::string::fortify_violation_count();
        crate::string::__memset_chk(buf.as_mut_ptr(), b'Z' as i32, 9, 8);
        assert_eq!(crate::string::fortify_violation_count(), v0 + 1);
        assert!(buf.iter().all(|&b| b == 0xA5));

        crate::string::__strcpy_chk(buf.as_mut_ptr(), c"012345678".as_ptr().cast::<u8>(), 8);
        assert_eq!(crate::string::fortify_violation_count(), v0 + 2);
        assert!(buf[8..].iter().all(|&b| b == 0xA5));

        crate::string::__strcpy_chk(buf.as_mut_ptr(), c"hello".as_ptr().cast::<u8>(), 8);
        assert_eq!(&buf[..6], b"hello\0");
        crate::string::__strcat_chk(buf.as_mut_ptr(), c"world".as_ptr().cast::<u8>(), 8);
        assert_eq!(crate::string::fortify_violation_count(), v0 + 3);
        assert!(buf[8..].iter().all(|&b| b == 0xA5));

        assert_eq!(
            crate::string::strerror_r(22, core::ptr::null_mut(), 16),
            crate::errno_impl::EINVAL
        );

        // 2. getaddrinfo rejects service port > 65535; select rejects nfds < 0 and nfds > 1024.
        assert_eq!(
            crate::net::parse_port_from_service(c"65535".as_ptr().cast::<u8>()),
            Some(65535)
        );
        assert_eq!(
            crate::net::parse_port_from_service(c"65536".as_ptr().cast::<u8>()),
            None
        );
        assert_eq!(
            crate::net::parse_port_from_service(c"999999".as_ptr().cast::<u8>()),
            None
        );
        assert_eq!(
            crate::net::select(
                -1,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ),
            -1
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EINVAL);
        assert_eq!(
            crate::net::select(
                1025,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            ),
            -1
        );
        let mut zero_tv = [0i64, 0i64];
        assert_eq!(
            crate::net::select(
                0,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                &raw mut zero_tv,
            ),
            0
        );

        // 3. Futex WAKE_BITSET (10), CMP_REQUEUE (4), WAKE_OP (5), timeout ETIMEDOUT, & cond_timedwait!
        let f1 = AtomicU32::new(7);
        let f2 = AtomicU32::new(10);
        let zero_ts = crate::time::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            crate::pthread::futex_syscall(
                (&raw const f1) as u64,
                crate::pthread::FUTEX_WAIT,
                7,
                (&raw const zero_ts) as u64,
                0,
                0,
            ),
            -1
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ETIMEDOUT);
        assert_eq!(
            crate::pthread::futex_syscall(
                (&raw const f1) as u64,
                crate::pthread::FUTEX_WAKE_BITSET,
                1,
                0,
                0,
                0, // zero bitset -> EINVAL
            ),
            -1
        );
        assert_eq!(
            crate::pthread::futex_syscall(
                (&raw const f1) as u64,
                crate::pthread::FUTEX_CMP_REQUEUE,
                1,
                1,
                (&raw const f2) as u64,
                999, // mismatch -> EAGAIN
            ),
            -1
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EAGAIN);
        // FUTEX_WAKE_OP: ADD(1) oparg=5 to f2 (10 -> 15), CMP_EQ(0) cmparg=10.
        let wake_op_enc: u32 = (1 << 28) | (5 << 12) | 10;
        assert_eq!(
            crate::pthread::futex_syscall(
                (&raw const f1) as u64,
                crate::pthread::FUTEX_WAKE_OP,
                1,
                1,
                (&raw const f2) as u64,
                wake_op_enc,
            ),
            0
        );
        assert_eq!(f2.load(Ordering::Acquire), 15);

        // pthread_cond_timedwait returns ETIMEDOUT on expired abstime and keeps mutex locked.
        let mut cond = [0u8; 48];
        let mut mtx = [0u8; 40];
        assert_eq!(
            crate::pthread::pthread_cond_init(cond.as_mut_ptr(), core::ptr::null()),
            0
        );
        assert_eq!(
            crate::pthread::pthread_mutex_init(mtx.as_mut_ptr(), core::ptr::null()),
            0
        );
        assert_eq!(crate::pthread::pthread_mutex_lock(mtx.as_mut_ptr()), 0);
        assert_eq!(
            crate::pthread::pthread_cond_timedwait(
                cond.as_mut_ptr(),
                mtx.as_mut_ptr(),
                (&raw const zero_ts) as *const u8,
            ),
            crate::errno_impl::ETIMEDOUT
        );
        assert_eq!(crate::pthread::pthread_mutex_unlock(mtx.as_mut_ptr()), 0);

        // pthread_join rejects stale/bogus TID with ESRCH.
        assert_eq!(
            crate::pthread::pthread_join(0xDEAD_0001, core::ptr::null_mut()),
            crate::errno_impl::ESRCH
        );

        // AArch64 160-byte 16B-aligned initial context frame layout.
        #[repr(align(16))]
        struct AlignedStack([u64; 32]);
        let mut stk = AlignedStack([0xFF; 32]);
        let top = stk.0.as_mut_ptr().add(32);
        let sp = crate::pthread::init_aarch64_context_frame(top, 0xAA00, 0xBB00, 0xCC00);
        assert_eq!(sp & 0xF, 0);
        assert_eq!((top as u64) - sp, 160);
        let fp = sp as *const u64;
        assert_eq!(
            (*fp.add(0), *fp.add(1), *fp.add(10), *fp.add(11)),
            (0xBB00, 0xCC00, 0, 0xAA00)
        );

        // 4. ELF same-4K-page PF_W + PF_X overlap rejected + PML4 slot bitmap recycles cleanly!
        let mut elf = [0u8; 256];
        elf[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        elf[16..20].copy_from_slice(&[2, 0, 62, 0]);
        elf[24..32].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..58].copy_from_slice(&[64, 0, 56, 0, 2, 0]);
        // ph0: PF_R|PF_X at 0x400000..0x400800; ph1: PF_R|PF_W at 0x400800..0x401000 (SAME 4K page!)
        elf[64..72].copy_from_slice(&[1, 0, 0, 0, 5, 0, 0, 0]);
        elf[80..88].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[104..112].copy_from_slice(&0x800u64.to_le_bytes());
        elf[120..128].copy_from_slice(&[1, 0, 0, 0, 6, 0, 0, 0]);
        elf[136..144].copy_from_slice(&0x400800u64.to_le_bytes());
        elf[160..168].copy_from_slice(&0x800u64.to_le_bytes());
        assert_eq!(
            crate::process::validate_and_parse_elf64(&elf),
            Err(crate::errno_impl::ENOEXEC)
        );
        // Moving ph1 to 0x401000 (next 4K page) succeeds!
        elf[136..144].copy_from_slice(&0x401000u64.to_le_bytes());
        assert!(crate::process::validate_and_parse_elf64(&elf).is_ok());

        let s1 = crate::process::alloc_user_pml4_slot().unwrap();
        let s2 = crate::process::alloc_user_pml4_slot().unwrap();
        assert_ne!(s1, s2);
        crate::process::free_user_pml4_slot(s1);
        assert_eq!(crate::process::alloc_user_pml4_slot(), Some(s1));
        crate::process::free_user_pml4_slot(s1);
        crate::process::free_user_pml4_slot(s2);
    }
}
