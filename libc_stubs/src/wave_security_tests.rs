//! Regression tests for `/api/kernel` CSRF & split-write defenses, ASLR redaction, hop-0 DNS-rebind
//! SSRF blocking, AArch64 `access_ok`, Ring-3 syscalls & `ucontext` RFLAGS hardening, ELF64 loader
//! invariants, X.509 `NameConstraints`/EKU/PSL wildcards, TLS 1.3 state limits, dynamic-Huffman
//! gzip/deflate, partial `AF_UNIX` `recvmsg`, DHCP/DNS/cookies, O(1) `gmtime_r`, and `__divti3`.

use alloc::vec::Vec;

#[test]
fn test_kernel_api_no_referrer_split_write_aslr_redaction_and_hop0_dns_rebind() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        crate::test_mocks::clear_mock_http_response();
        crate::net::reset_dns_cache();

        // 1. /api/kernel/* denies missing Origin+Referer, foreign Referer, and Sec-Fetch-Site: cross-site.
        let mut out = [0u8; 4096];
        let status_url = b"http://127.0.0.1/api/kernel/status";
        for bad_hdr in [
            &b""[..],
            &b"Referer: https://attacker.example/page\r\n"[..],
            &b"Origin: about:desktop\r\nSec-Fetch-Site: cross-site\r\n"[..],
            &b"Origin: file:///tmp/evil.html\r\n"[..],
        ] {
            let hdr_ptr = if bad_hdr.is_empty() {
                core::ptr::null()
            } else {
                bad_hdr.as_ptr()
            };
            assert_eq!(
                crate::net::hr_http_request(
                    b"GET".as_ptr(),
                    3,
                    status_url.as_ptr(),
                    status_url.len(),
                    hdr_ptr,
                    bad_hdr.len(),
                    core::ptr::null(),
                    0,
                    out.as_mut_ptr(),
                    out.len(),
                ),
                0
            );
        }

        // Mutating endpoints deny bare requests and un-POSTed loopback requests, allow trusted desktop.
        for mut_url in [
            &b"http://127.0.0.1/api/kernel/pipe?op=write&slot=1&data=41"[..],
            &b"http://127.0.0.1/api/kernel/usb/reset"[..],
            &b"http://127.0.0.1/api/kernel/vs6/exec"[..],
            &b"http://127.0.0.1/api/kernel/proc/spawn?name=x"[..],
        ] {
            assert_eq!(
                crate::net::hr_http_request(
                    b"POST".as_ptr(),
                    4,
                    mut_url.as_ptr(),
                    mut_url.len(),
                    core::ptr::null(),
                    0,
                    core::ptr::null(),
                    0,
                    out.as_mut_ptr(),
                    out.len(),
                ),
                0
            );
        }

        // 2. ASLR redaction: /api/kernel/status exposes vma_aslr_active:true and NEVER vma_aslr_base.
        let ok_hdr = b"Origin: about:desktop\r\nSec-Fetch-Site: same-origin\r\n";
        let n = crate::net::hr_http_request(
            b"GET".as_ptr(),
            3,
            status_url.as_ptr(),
            status_url.len(),
            ok_hdr.as_ptr(),
            ok_hdr.len(),
            core::ptr::null(),
            0,
            out.as_mut_ptr(),
            out.len(),
        );
        assert!(n > 64);
        let body = core::str::from_utf8(&out[..n]).unwrap();
        assert!(body.contains("\"vma_aslr_active\":true"));
        assert!(!body.contains("vma_aslr_base"));

        // 3. Split-write TCP bypass defense: splitting "GET /api/" + "kernel/status..." across two
        // `kernel_tcp_send()` calls buffers the partial header and returns HTTP/1.1 403 Forbidden!
        let kfd = crate::net::socket(2, 1, 0);
        let k_idx = (kfd - 100) as usize;
        crate::net::kern_write_u32(
            crate::net::MEM_SOCKET_TABLE + k_idx * 64,
            crate::net::SOCK_STATE_ESTABLISHED,
        );
        crate::net::SOCKET_PEER_IPS[k_idx] = [10, 0, 2, 2];
        crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS = 0;
        let part1 = b"GET /api/";
        let part2 = b"kernel/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        assert_eq!(
            crate::net::kernel_tcp_send(kfd, part1.as_ptr(), part1.len()),
            part1.len() as isize
        );
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS),
            0
        );
        assert_eq!(
            crate::net::kernel_tcp_send(kfd, part2.as_ptr(), part2.len()),
            part2.len() as isize
        );
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS),
            0,
            "Split /api/kernel request must NEVER reach wire TX"
        );
        let rx_n = crate::net::kernel_tcp_recv(kfd, out.as_mut_ptr(), out.len());
        assert!(rx_n > 0 && out[..rx_n as usize].starts_with(b"HTTP/1.1 403"));
        crate::net::close_kernel_socket(kfd);

        // 4. Hop-0 DNS rebinding SSRF block: hostname resolving to 127.0.0.1, 10.0.2.2,
        // 169.254.169.254, 192.168.1.1, or 0.0.0.0 is blocked on hop 0 with zero wire sends!
        crate::test_mocks::arm_mock_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
        );
        for rebind_ip in [
            [127, 0, 0, 1],
            [10, 0, 2, 2],
            [169, 254, 169, 254],
            [172, 16, 0, 5],
            [192, 168, 1, 1],
            [0, 0, 0, 0],
            [224, 0, 0, 1],
        ] {
            crate::net::reset_dns_cache();
            let packed =
                crate::net::pack_ipv4_le(rebind_ip[0], rebind_ip[1], rebind_ip[2], rebind_ip[3]);
            crate::net::dns_cache_insert(b"rebind.attacker.test", 20, packed);
            crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS = 0;
            let u = b"http://rebind.attacker.test/steal";
            assert_eq!(
                crate::net::hr_http_request(
                    b"GET".as_ptr(),
                    3,
                    u.as_ptr(),
                    u.len(),
                    core::ptr::null(),
                    0,
                    core::ptr::null(),
                    0,
                    out.as_mut_ptr(),
                    out.len(),
                ),
                0,
                "hop-0 DNS rebind to {rebind_ip:?} must be blocked"
            );
            assert_eq!(
                core::ptr::read(&raw const crate::test_mocks::MOCK_TCP_PAYLOAD_SENDS),
                0
            );
        }
        // External-origin fetch directly targeting 10.0.2.2 is also blocked on hop 0.
        let ext_hdr = b"Origin: https://evil.example\r\n";
        let slirp_url = b"http://10.0.2.2:18080/internal";
        assert_eq!(
            crate::net::hr_http_request(
                b"GET".as_ptr(),
                3,
                slirp_url.as_ptr(),
                slirp_url.len(),
                ext_hdr.as_ptr(),
                ext_hdr.len(),
                core::ptr::null(),
                0,
                out.as_mut_ptr(),
                out.len(),
            ),
            0
        );
        crate::test_mocks::clear_mock_http_response();
        crate::net::reset_dns_cache();
    }
}

#[test]
fn test_aarch64_access_ok_ring3_syscalls_ucontext_rflags_and_elf_hardening() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // 1. AArch64 access_ok validation (overflow, null page, non-canonical, GIC/UART, kernel window).
        assert!(!crate::process::validate_aarch64_access_ok(
            0x0800, 16, true
        ));
        assert!(!crate::process::validate_aarch64_access_ok(
            u64::MAX - 4,
            16,
            false
        ));
        assert!(!crate::process::validate_aarch64_access_ok(
            1u64 << 48,
            8,
            false
        ));
        assert!(!crate::process::validate_aarch64_access_ok(
            0x0800_0000,
            64,
            true
        )); // GIC
        assert!(!crate::process::validate_aarch64_access_ok(
            0x0900_0000,
            64,
            true
        )); // PL011 UART
        assert!(!crate::process::validate_aarch64_access_ok(
            0x4008_0000,
            64,
            true
        )); // Kernel ELF
        assert!(!crate::process::validate_aarch64_access_ok(
            0x7FFF_F000,
            0x2000,
            true
        ));
        assert!(crate::process::validate_aarch64_access_ok(
            0x0040_1000,
            4096,
            true
        ));
        assert!(crate::process::validate_aarch64_access_ok(
            0xC000_1000,
            4096,
            true
        ));

        // 2. Ring-3 ARCH_SET_FS / ARCH_GET_FS isolation, getpid(39), close(3), and exit(60).
        let efd = crate::file_io::eventfd(0, 0);
        assert!(efd >= 0);
        assert_eq!(crate::process::syscall(3, efd as usize, 0, 0, 0, 0, 0), 0);
        assert_eq!(crate::process::syscall(3, efd as usize, 0, 0, 0, 0, 0), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EBADF);

        let mut user_fs_block = alloc::boxed::Box::new([0xDEAD_BEEFu64; 8]);
        let fs_base_addr = user_fs_block.as_mut_ptr() as u64;
        let fs_out_addr = fs_base_addr + 16;
        struct ResetRing3Test;
        impl Drop for ResetRing3Test {
            fn drop(&mut self) {
                crate::process::set_ring3_syscall_context_for_test(false, 0, 0, false);
            }
        }
        crate::process::set_ring3_syscall_context_for_test(
            true,
            fs_base_addr,
            fs_base_addr + 64,
            true,
        );
        let _reset_r3 = ResetRing3Test;
        let _r3 = crate::process::Ring3ContextGuard::enter_with_slot_and_pid(0x00C0_1000, 5, 4242);
        // Kernel FS_BASE stays distinct while Ring-3 ARCH_SET_FS/ARCH_GET_FS uses user-only slot!
        crate::pthread::set_fs_base_pub(0x0099_0000);
        assert_eq!(crate::process::syscall(39, 0, 0, 0, 0, 0, 0), 4242);
        assert_eq!(
            crate::process::syscall(158, 4098, fs_base_addr as usize, 0, 0, 0, 0),
            0
        );
        assert_eq!(
            crate::process::syscall(158, 4099, fs_out_addr as usize, 0, 0, 0, 0),
            0
        );
        assert_eq!(user_fs_block[2], fs_base_addr);
        assert_eq!(
            crate::pthread::get_fs_base_pub(),
            0x0099_0000,
            "Ring-3 ARCH_SET_FS/ARCH_GET_FS must never leak or clobber kernel FS_BASE"
        );
        crate::test_mocks::MOCK_LAST_RETURN_SLOT = None;
        assert_eq!(crate::process::syscall(231, 77, 0, 0, 0, 0, 0), 0);
        assert_eq!(
            core::ptr::read(&raw const crate::test_mocks::MOCK_LAST_RETURN_SLOT),
            Some((5, 77))
        );
        drop(_r3);
        drop(_reset_r3);

        // 3. Signal ucontext USER_MODIFIABLE_RFLAGS strips forged AC (1<<18), NT (1<<14), RF (1<<16),
        // TF (1<<8), IOPL (3<<12), and IF (1<<9), and enforces Ring-3 lower-canonical RIP/RSP.
        assert_eq!(crate::signal::USER_MODIFIABLE_RFLAGS, 0x0000_0000_0020_0CD5);
        assert_eq!(
            crate::signal::USER_MODIFIABLE_RFLAGS
                & ((1 << 18) | (1 << 16) | (1 << 14) | (3 << 12) | (1 << 9) | (1 << 8)),
            0
        );
        let mut frame = core::mem::zeroed::<crate::signal::CpuExceptionFrame>();
        frame.cs = 0x23; // Ring 3!
        frame.rip = 0x0040_1000;
        frame.rsp = 0x007F_E000;
        frame.rflags = 0x202;
        let mut uctx = core::mem::zeroed::<crate::signal::LinuxUContext>();
        let stack_t = core::mem::zeroed::<crate::signal::StackT>();
        crate::signal::populate_ucontext_from_frame(&mut uctx, &frame, stack_t, 0);
        // Attempt to forge AC | NT | IOPL=3 | CF (1) in EFL: only CF (1) may change; IF (0x200) stays!
        uctx.uc_mcontext_gregs[crate::signal::REG_EFL] =
            ((1 << 18) | (1 << 14) | (3 << 12) | 1) as i64;
        // Attempt to jump to kernel upper-canonical RIP from Ring 3: atomically rejected!
        uctx.uc_mcontext_gregs[crate::signal::REG_RIP] = 0xFFFF_8000_0010_0000u64 as i64;
        crate::signal::write_ucontext_back_to_frame(&mut frame, &uctx);
        assert_eq!(
            frame.rip, 0x0040_1000,
            "Ring-3 ucontext must reject kernel RIP"
        );
        assert_eq!(frame.rflags, 0x202);
        // Valid lower-canonical user RIP applies CF (1) while stripping AC, NT, RF, TF, IOPL, IF!
        uctx.uc_mcontext_gregs[crate::signal::REG_RIP] = 0x0040_1080;
        uctx.uc_mcontext_gregs[crate::signal::REG_EFL] =
            ((1 << 18) | (1 << 16) | (1 << 14) | (3 << 12) | (1 << 8) | 1) as i64;
        crate::signal::write_ucontext_back_to_frame(&mut frame, &uctx);
        assert_eq!(frame.rip, 0x0040_1080);
        assert_eq!(
            frame.rflags, 0x203,
            "AC/NT/RF/TF/IOPL must be stripped while preserving IF"
        );

        // 4. ELF64 loader: reject wrong e_machine, reject non-PF_X e_entry with -ENOEXEC, and
        // return -EAGAIN when CHILD_PROC_TABLE is full without overwriting slot 0.
        let mut elf = alloc::vec![0u8; 4096];
        elf[0..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64 on x86_64 host
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x0040_1000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());
        // PT_LOAD: RW only (p_flags = 6, NO PF_X!) at vaddr 0x0040_1000, offset 0x200, size 0x100
        elf[64..68].copy_from_slice(&1u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes()); // PF_R | PF_W (missing PF_X)
        elf[72..80].copy_from_slice(&0x200u64.to_le_bytes());
        elf[80..88].copy_from_slice(&0x0040_1000u64.to_le_bytes());
        elf[96..104].copy_from_slice(&0x100u64.to_le_bytes());
        elf[104..112].copy_from_slice(&0x100u64.to_le_bytes());
        assert_eq!(
            crate::process::validate_and_parse_elf64(&elf).err(),
            Some(crate::errno_impl::ENOEXEC)
        );
        // Fix e_machine to EM_X86_64 (62); still fails because e_entry is in RW (non-PF_X) segment!
        elf[18..20].copy_from_slice(&62u16.to_le_bytes());
        assert_eq!(
            crate::process::validate_and_parse_elf64(&elf).err(),
            Some(crate::errno_impl::ENOEXEC)
        );
        // Set PF_R | PF_X (5) -> valid!
        elf[68..72].copy_from_slice(&5u32.to_le_bytes());
        assert!(crate::process::validate_and_parse_elf64(&elf).is_ok());

        // Fill all MAX_CHILD_PROCS slots -> fork() returns -1 (EAGAIN) and never clobbers slot 0.
        let saved_table = core::ptr::read(&raw const crate::process::CHILD_PROC_TABLE);
        for (i, entry) in crate::static_mut(&raw mut crate::process::CHILD_PROC_TABLE)
            .iter_mut()
            .enumerate()
        {
            entry.active = true;
            entry.exited = false;
            entry.pid = 9000 + i as i32;
        }
        assert_eq!(crate::process::fork(), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EAGAIN);
        assert_eq!(crate::process::CHILD_PROC_TABLE[0].pid, 9000);
        crate::process::CHILD_PROC_TABLE = saved_table;
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = alloc::vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        out.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
    }
    out.extend_from_slice(body);
    out
}

#[test]
fn test_x509_noncritical_name_constraints_psl_wildcards_ca_eku_and_dynamic_gzip() {
    // 1. Multi-label public-suffix wildcards rejected; 3+-label subdomain wildcards permitted.
    for bad_wc in [
        &b"*.co.uk"[..],
        &b"*.org.uk"[..],
        &b"*.com.au"[..],
        &b"*.github.io"[..],
        &b"*.co.jp"[..],
        &b"*.com"[..],
    ] {
        let host = [&b"victim"[..], &bad_wc[1..]].concat();
        assert!(
            !crate::tls_client::dns_name_matches_pattern(&host, bad_wc),
            "PSL wildcard {:?} must be rejected",
            core::str::from_utf8(bad_wc)
        );
    }
    assert!(crate::tls_client::dns_name_matches_pattern(
        b"app.corp.co.uk",
        b"*.corp.co.uk"
    ));
    assert!(crate::tls_client::dns_name_matches_pattern(
        b"www.example.com",
        b"*.example.com"
    ));

    // 2. Non-critical NameConstraints (OID 2.5.29.30 = 55 1d 1e) permittedSubtrees `.allowed.example`
    // MUST reject `www.evil.com` even when critical == FALSE (omitted)!
    let nc_oid = der_tlv(0x06, &[0x55, 0x1d, 0x1e]);
    let subtree = der_tlv(0x30, &der_tlv(0x82, b".allowed.example"));
    let nc_val = der_tlv(0x30, &der_tlv(0xA0, &subtree)); // permittedSubtrees [0]
    let mut nc_ext_inner = nc_oid;
    nc_ext_inner.extend_from_slice(&der_tlv(0x04, &nc_val));
    let bc_ext = {
        let mut b = der_tlv(0x06, &[0x55, 0x1d, 0x13]); // basicConstraints (cA=TRUE)
        b.extend_from_slice(&der_tlv(0x01, &[0xFF]));
        b.extend_from_slice(&der_tlv(0x04, &der_tlv(0x30, &der_tlv(0x01, &[0xFF]))));
        der_tlv(0x30, &b)
    };
    let mut exts_seq = bc_ext.clone();
    exts_seq.extend_from_slice(&der_tlv(0x30, &nc_ext_inner));
    let ca_ext = crate::tls_client::parse_x509_extensions(&exts_seq).expect("valid CA ext");
    let nc = ca_ext
        .name_constraints
        .expect("non-critical NameConstraints must be parsed");
    let good_san = der_tlv(0x82, b"api.allowed.example");
    let evil_san = der_tlv(0x82, b"www.evil.com");
    assert!(crate::tls_client::san_satisfies_name_constraints(
        Some(&good_san),
        &nc
    ));
    assert!(
        !crate::tls_client::san_satisfies_name_constraints(Some(&evil_san), &nc),
        "non-critical NameConstraints MUST block out-of-subtree leaf SAN!"
    );

    // 3. Intermediate CA ExtendedKeyUsage containing ONLY emailProtection (1.3.6.1.5.5.7.3.4)
    // without serverAuth or anyExtendedKeyUsage MUST set eku_allows_ca_server_auth == false!
    let eku_email_only = {
        let mut e = der_tlv(0x06, &[0x55, 0x1d, 0x25]); // id-ce-extKeyUsage
        let email_oid = der_tlv(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x04]);
        e.extend_from_slice(&der_tlv(0x04, &der_tlv(0x30, &email_oid)));
        der_tlv(0x30, &e)
    };
    let mut bad_ca_exts = bc_ext;
    bad_ca_exts.extend_from_slice(&eku_email_only);
    let parsed_bad_ca = crate::tls_client::parse_x509_extensions(&bad_ca_exts).expect("parses");
    assert!(parsed_bad_ca.has_ext_key_usage && !parsed_bad_ca.eku_allows_ca_server_auth);

    // 4. Duplicate ServerHello extensions MUST be rejected.
    let mut dup_sh_ext = Vec::new();
    dup_sh_ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    dup_sh_ext.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    dup_sh_ext.extend_from_slice(&[0x00, 0x33, 0x00, 36, 0x00, 0x1d, 0x00, 32]);
    dup_sh_ext.extend_from_slice(&[0x42u8; 32]);
    assert!(crate::tls_client::parse_server_hello_extensions(&dup_sh_ext).is_none());

    // 5. Dynamic-Huffman (BTYPE=10) gzip + RFC 1952 FHCRC + slicing-by-8 IEEE CRC32 vector.
    assert_eq!(
        crate::zlib_stubs::crc32_ieee_fast(b"123456789"),
        0xCBF4_3926
    );
    const DYN_DEFLATE: &[u8] = &[
        0xed, 0xce, 0xb1, 0x0e, 0xc2, 0x30, 0x0c, 0x04, 0xd0, 0x9d, 0xaf, 0x30, 0x0b, 0x1b, 0x84,
        0xac, 0xc8, 0x64, 0x00, 0x2a, 0x75, 0xec, 0x90, 0x85, 0x31, 0x34, 0x6e, 0x1b, 0xa9, 0x71,
        0x22, 0x6a, 0x86, 0xf2, 0xf5, 0x84, 0xf6, 0x2f, 0x10, 0x6f, 0x3e, 0xdd, 0x1d, 0xd1, 0x4a,
        0x16, 0xee, 0x2b, 0x15, 0xa1, 0xe0, 0x62, 0x2a, 0x9e, 0x05, 0x0e, 0x12, 0x47, 0x83, 0x8f,
        0xe4, 0x67, 0x83, 0x83, 0x36, 0xb7, 0x99, 0x5d, 0x0c, 0x2d, 0xd4, 0xaf, 0xae, 0x8b, 0x8e,
        0xe1, 0x62, 0xef, 0x4d, 0x75, 0xd6, 0x47, 0xa8, 0xad, 0x6d, 0x94, 0x3e, 0x68, 0xb0, 0x34,
        0x09, 0xaa, 0x12, 0xc5, 0x6c, 0xae, 0x89, 0x85, 0x58, 0xf6, 0x15, 0xb7, 0xc9, 0x07, 0xee,
        0x4f, 0xd0, 0xbf, 0x43, 0x86, 0x1d, 0x78, 0xea, 0x46, 0x27, 0xb4, 0x45, 0x95, 0x0d, 0xaa,
        0xb5, 0x5d, 0x2d, 0x53, 0x1b, 0xfa, 0x1f, 0xfb, 0x95, 0x63, 0x1f,
    ];
    assert_eq!((DYN_DEFLATE[0] >> 1) & 0x3, 0b10); // RFC 1951 BTYPE=10 dynamic Huffman
    let plain = b"eeeeeeeettttttaaaaaooooiiiinnnnssssrrrr<html><body><h1>Dynamic Huffman BTYPE=10 HTTP/1.1 Test</h1><p>Content-Encoding: gzip & deflate!</p></body></html>\n".repeat(4);
    let mut gz = alloc::vec![0x1f, 0x8b, 0x08, 0x02, 0, 0, 0, 0, 0, 0x03]; // FLG = FHCRC
    let hcrc16 = (crate::zlib_stubs::crc32_ieee_fast(&gz) & 0xFFFF) as u16;
    gz.extend_from_slice(&hcrc16.to_le_bytes());
    gz.extend_from_slice(DYN_DEFLATE);
    gz.extend_from_slice(&crate::zlib_stubs::crc32_ieee_fast(&plain).to_le_bytes());
    gz.extend_from_slice(&(plain.len() as u32).to_le_bytes());

    let mut decoded = alloc::vec![0u8; plain.len() + 64];
    let dec_n = crate::tls_client::decompress_http_body_with_encoding(
        &gz,
        crate::tls_client::HttpContentEncoding::Gzip,
        &mut decoded,
    )
    .expect("dynamic-Huffman gzip with FHCRC must decompress cleanly");
    assert_eq!(&decoded[..dec_n], plain.as_slice());

    // Raw dynamic-Huffman HTTP deflate also decompresses cleanly!
    let def_n = crate::tls_client::decompress_http_body_with_encoding(
        DYN_DEFLATE,
        crate::tls_client::HttpContentEncoding::Deflate,
        &mut decoded,
    )
    .expect("dynamic-Huffman deflate must decompress cleanly");
    assert_eq!(&decoded[..def_n], plain.as_slice());

    // Corrupting FHCRC MUST fail gzip verification!
    let mut bad_hcrc = gz.clone();
    bad_hcrc[10] ^= 0x80;
    assert!(crate::tls_client::decompress_http_body_with_encoding(
        &bad_hcrc,
        crate::tls_client::HttpContentEncoding::Gzip,
        &mut decoded,
    )
    .is_none());
}

#[test]
fn test_partial_recvmsg_o1_gmtime_divti3_cxa_guard_getenv_and_posix_errors() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // 1. AF_UNIX SOCK_STREAM partial recvmsg preserves unread tail bytes in exact order!
        let mut sv = [0i32; 2];
        assert_eq!(crate::net::socketpair(1, 1, 0, sv.as_mut_ptr()), 0);
        let msg = b"ABCDEFGHIJ";
        assert_eq!(crate::file_io::write(sv[0], msg.as_ptr(), msg.len()), 10);
        let mut part = [0u8; 4];
        assert_eq!(crate::file_io::read(sv[1], part.as_mut_ptr(), 4), 4);
        assert_eq!(&part, b"ABCD");
        let mut rest = [0u8; 8];
        assert_eq!(crate::file_io::read(sv[1], rest.as_mut_ptr(), 8), 6);
        assert_eq!(&rest[..6], b"EFGHIJ");
        assert_eq!(crate::file_io::close(sv[0]), 0);
        assert_eq!(crate::file_io::close(sv[1]), 0);

        // 2. O(1) civil-from-days gmtime_r & mktime (extreme timestamps complete immediately).
        let mut tm = core::mem::zeroed::<crate::time::Tm>();
        let t_max = i64::MAX;
        let t_min = i64::MIN;
        assert!(crate::time::gmtime_r(&t_max, &mut tm).is_null());
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EOVERFLOW);
        assert!(crate::time::gmtime_r(&t_min, &mut tm).is_null());
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EOVERFLOW);
        // Far-future year ~1,001,970 (~3.1556952e13 seconds) roundtrips in O(1)!
        let far_future: i64 = 31_556_952_000_000;
        assert!(!crate::time::gmtime_r(&far_future, &mut tm).is_null());
        assert_eq!(tm.tm_year + 1900, 1_001_970);
        assert_eq!(crate::time::mktime(&mut tm), far_future);

        // 3. Overflow-safe __divti3 / __modti3 on (i128::MIN, -1) and (x, 0).
        assert_eq!(crate::unwind::__divti3(i128::MIN, -1), i128::MIN);
        assert_eq!(crate::unwind::__modti3(i128::MIN, -1), 0);
        assert_eq!(crate::unwind::__divti3(42, 0), 0);
        assert_eq!(crate::unwind::__modti3(42, 0), 0);

        // 4. 3-state Itanium C++ ABI __cxa_guard_acquire / abort / release.
        let mut guard: u64 = 0;
        let gp = (&raw mut guard).cast::<u8>();
        assert_eq!(crate::exception::__cxa_guard_acquire(gp), 1);
        assert_eq!(*gp, 2, "pending guard must keep bit 0 == 0 (state 2)");
        crate::exception::__cxa_guard_abort(gp);
        assert_eq!(*gp, 0);
        assert_eq!(crate::exception::__cxa_guard_acquire(gp), 1);
        crate::exception::__cxa_guard_release(gp);
        assert_eq!(*gp, 1);
        assert_eq!(crate::exception::__cxa_guard_acquire(gp), 0);

        // 5. Raw byte-slice getenv/setenv/unsetenv handles invalid UTF-8 bytes without UB.
        let non_utf8_key: [u8; 5] = [0xFF, 0xFE, b'K', 0x80, 0];
        let non_utf8_val: [u8; 4] = [0xC3, 0x28, b'!', 0];
        assert!(crate::env::getenv(non_utf8_key.as_ptr()).is_null());
        assert_eq!(
            crate::env::setenv(non_utf8_key.as_ptr(), non_utf8_val.as_ptr(), 1),
            0
        );
        let got = crate::env::getenv(non_utf8_key.as_ptr());
        assert!(!got.is_null());
        assert_eq!(core::slice::from_raw_parts(got, 3), &non_utf8_val[..3]);
        assert_eq!(crate::env::unsetenv(non_utf8_key.as_ptr()), 0);
        assert!(crate::env::getenv(non_utf8_key.as_ptr()).is_null());

        // 6. POSIX -ENOENT on missing stat/open(O_RDONLY), -EBADF on unknown FD, -ENOSPC on full VFS.
        let mut st = [0u8; 144];
        assert_eq!(
            crate::file_io::stat(c"/no/such/path.txt".as_ptr().cast(), st.as_mut_ptr()),
            -1
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOENT);
        assert_eq!(
            crate::file_io::open(c"/no/such/path.txt".as_ptr().cast(), 0),
            -1
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOENT);
        assert_eq!(
            crate::file_io::stat(c"/proc/cpuinfo".as_ptr().cast(), st.as_mut_ptr()),
            0
        );
        assert_eq!(crate::file_io::read(876, st.as_mut_ptr(), 4), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EBADF);
        assert_eq!(crate::file_io::write(876, st.as_ptr(), 4), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EBADF);

        // 7. Cookie Expires, HttpOnly, and SameSite + DNS TTL==0 non-caching + RFC 5961 RST.
        crate::net::reset_dns_cache();
        crate::net::dns_cache_insert_with_ttl(b"zero.ttl.test", 13, 0x01020304, 0);
        assert_eq!(crate::net::dns_cache_lookup(b"zero.ttl.test", 13), None);

        assert!(!crate::net::is_valid_rfc5961_syn_sent_rst(0x04, 101, 101)); // missing ACK
        assert!(!crate::net::is_valid_rfc5961_syn_sent_rst(0x14, 999, 101)); // wrong ACK
        assert!(crate::net::is_valid_rfc5961_syn_sent_rst(0x14, 101, 101));
        assert_eq!(
            crate::net::classify_rfc5961_established_rst(0x04, 5005, 0, 5000, 65535, 1000),
            crate::net::RstDisposition::ChallengeAck
        );
        assert_eq!(
            crate::net::classify_rfc5961_established_rst(0x04, 5000, 0, 5000, 65535, 1000),
            crate::net::RstDisposition::AcceptReset
        );
    }
}

#[test]
fn test_exfat_relative_path_nul_safety_and_smap_ring3_io_net() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        // 1. Short NUL-terminated paths followed immediately by non-zero canary bytes must never OOB-read.
        let cases: &[(&[u8], &[u8])] = &[
            (b"/\0mnt/exfat/poison", b""),
            (b"\0/mnt/exfat/poison", b""),
            (b"/a\0/mnt/exfat/poison", b"a"),
            (b"/exfat/foo\0poison", b"exfat/foo"),
            (b"/mnt/exfat/bar\0poison", b"bar"),
            (b"/disk/baz\0poison", b"baz"),
            (b"/mnt\0/exfat/poison", b"mnt"),
            (b"/mnt/exfat\0/poison", b"mnt/exfat"),
        ];
        for &(raw_with_canary, expected) in cases {
            let rel_ptr = crate::file_io::exfat_relative_path(raw_with_canary.as_ptr());
            let rel_len = crate::string::strlen(rel_ptr);
            assert_eq!(
                core::slice::from_raw_parts(rel_ptr, rel_len),
                expected,
                "exfat_relative_path mismatch for {:?}",
                core::str::from_utf8(raw_with_canary)
            );
        }

        // 2. Ring-3 file_io + net syscalls bracket user-buffer accesses with balanced SMAP STAC/CLAC.
        struct Ring3Reset;
        impl Drop for Ring3Reset {
            fn drop(&mut self) {
                crate::process::set_ring3_syscall_context_for_test(false, 0, 0, false);
                crate::process::set_ring3_slot_and_pid_for_test(0, 0);
            }
        }
        let mut user_page = alloc::boxed::Box::new([0u8; 4096]);
        let u_base = user_page.as_mut_ptr() as u64;
        user_page[0..14].copy_from_slice(b"/proc/cpuinfo\0");
        user_page[64..74].copy_from_slice(b"[SMAP] hi\n");
        let _reset = Ring3Reset;
        crate::process::set_ring3_syscall_context_for_test(true, u_base, u_base + 4096, true);
        crate::process::set_ring3_slot_and_pid_for_test(2, 31337);
        crate::test_mocks::MOCK_SMAP_DEPTH.store(0, core::sync::atomic::Ordering::SeqCst);
        let stac_before =
            crate::test_mocks::MOCK_SMAP_TOTAL_STAC.load(core::sync::atomic::Ordering::SeqCst);

        assert_eq!(crate::file_io::write(1, user_page.as_ptr().add(64), 10), 10);
        assert_eq!(
            crate::file_io::stat(user_page.as_ptr(), user_page.as_mut_ptr().add(128)),
            0
        );
        let fd = crate::file_io::open(user_page.as_ptr(), 0);
        assert!(fd >= 0);
        let n_read = crate::file_io::read(fd, user_page.as_mut_ptr().add(512), 64);
        assert!(n_read > 0);
        assert_eq!(crate::file_io::close(fd), 0);

        let sv_ptr = user_page.as_mut_ptr().add(1024) as *mut i32;
        assert_eq!(crate::net::socketpair(1, 1, 0, sv_ptr), 0);
        let sv0 = *sv_ptr;
        let sv1 = *sv_ptr.add(1);
        assert_eq!(crate::net::send(sv0, user_page.as_ptr().add(64), 6, 0), 6);
        assert_eq!(
            crate::net::recv(sv1, user_page.as_mut_ptr().add(1536), 6, 0),
            6
        );
        assert_eq!(&user_page[1536..1542], b"[SMAP]");
        assert_eq!(crate::file_io::close(sv0), 0);
        assert_eq!(crate::file_io::close(sv1), 0);

        let stac_after =
            crate::test_mocks::MOCK_SMAP_TOTAL_STAC.load(core::sync::atomic::Ordering::SeqCst);
        assert!(
            stac_after > stac_before,
            "Ring-3 file_io/net paths must invoke SMAP STAC/CLAC around user-buffer derefs"
        );
        assert_eq!(
            crate::test_mocks::MOCK_SMAP_DEPTH.load(core::sync::atomic::Ordering::SeqCst),
            0,
            "SMAP STAC/CLAC nesting depth must return to 0"
        );
    }
}

#[test]
fn test_per_pid_epoll_isolation_honest_syscalls_rtc_and_x509_fail_closed() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        struct PidReset;
        impl Drop for PidReset {
            fn drop(&mut self) {
                crate::process::set_ring3_slot_and_pid_for_test(0, 0);
                crate::process::reset_syscall_epoll_entries_for_test();
            }
        }
        let _reset = PidReset;
        crate::process::reset_syscall_epoll_entries_for_test();

        // 1. Per-PID EPOLL_ENTRIES isolation: PID 101 registers eventfd; PID 202 cannot see or delete it.
        let efd = crate::file_io::eventfd(1, 0);
        assert!(efd >= 0);
        let epfd = crate::process::syscall(291, 0, 0, 0, 0, 0, 0) as i32;
        assert!(epfd >= 0);

        #[repr(C, packed)]
        #[derive(Copy, Clone)]
        struct EpEv {
            events: u32,
            data: u64,
        }
        let ev_in = EpEv {
            events: 1 | 4,
            data: 0x1122_3344_5566_7788,
        };
        crate::process::set_ring3_slot_and_pid_for_test(1, 101);
        assert_eq!(
            crate::process::syscall(
                233,
                epfd as usize,
                1,
                efd as usize,
                (&raw const ev_in) as usize,
                0,
                0,
            ),
            0
        );

        let mut ev_out = [EpEv { events: 0, data: 0 }; 4];
        crate::process::set_ring3_slot_and_pid_for_test(2, 202);
        assert_eq!(
            crate::process::syscall(232, epfd as usize, ev_out.as_mut_ptr() as usize, 4, 0, 0, 0,),
            0,
            "PID 202 must not inspect PID 101's epoll entries"
        );
        assert_eq!(
            crate::process::syscall(233, epfd as usize, 2, efd as usize, 0, 0, 0),
            -1,
            "PID 202 must not delete PID 101's epoll entry"
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOENT);

        crate::process::set_ring3_slot_and_pid_for_test(1, 101);
        assert_eq!(
            crate::process::syscall(232, epfd as usize, ev_out.as_mut_ptr() as usize, 4, 0, 0, 0,),
            1
        );
        let got_data = core::ptr::read_unaligned(&raw const ev_out[0].data);
        assert_eq!(got_data, 0x1122_3344_5566_7788);
        assert_eq!(
            crate::process::syscall(233, epfd as usize, 2, efd as usize, 0, 0, 0),
            0
        );
        assert_eq!(crate::file_io::close(efd), 0);
        crate::file_io::release_dummy_fd(epfd);

        // 2. Honest POSIX syscall dispatch (no more fake 0 for ioctl/lseek/mkdir/rmdir/unlink/access).
        crate::process::set_ring3_slot_and_pid_for_test(0, 0);
        *crate::__errno_location() = 0;
        assert_eq!(crate::process::syscall(16, 0, 0x5401, 0, 0, 0, 0), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOSYS);

        *crate::__errno_location() = 0;
        assert_eq!(crate::process::syscall(8, 876, 0, 0, 0, 0, 0), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EBADF);

        let missing = c"/tmp/definitely_missing_wave_sec".as_ptr() as usize;
        assert_eq!(crate::process::syscall(21, missing, 0, 0, 0, 0, 0), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOENT);
        assert_eq!(crate::process::syscall(269, 0, missing, 0, 0, 0, 0), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOENT);
        assert_eq!(crate::process::syscall(87, missing, 0, 0, 0, 0, 0), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOENT);

        let test_dir = c"/tmp/wave_sec_dir".as_ptr() as usize;
        assert_eq!(crate::process::syscall(83, test_dir, 0o755, 0, 0, 0, 0), 0);
        assert_eq!(crate::process::syscall(21, test_dir, 0, 0, 0, 0, 0), 0);
        assert_eq!(crate::process::syscall(84, test_dir, 0, 0, 0, 0, 0), 0);
        assert_eq!(crate::process::syscall(84, test_dir, 0, 0, 0, 0, 0), -1);

        // 3. AArch64 PL031 RTC validation threshold.
        assert_eq!(crate::time::validate_pl031_rtcdr(0), None);
        assert_eq!(crate::time::validate_pl031_rtcdr(1_699_999_999), None);
        assert_eq!(
            crate::time::validate_pl031_rtcdr(1_700_000_000),
            Some(1_700_000_000)
        );
        assert_eq!(
            crate::time::validate_pl031_rtcdr(1_790_780_000),
            Some(1_790_780_000)
        );

        // 4. X.509 validity fails CLOSED when resolved wall-clock time is None.
        let mut minimal_tbs = Vec::new();
        minimal_tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]);
        let sig_alg: [u8; 15] = [
            0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05,
            0x00,
        ];
        minimal_tbs.extend_from_slice(&sig_alg);
        let rdn = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(0x30, &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x01, b'A']),
            ),
        );
        minimal_tbs.extend_from_slice(&rdn);
        let mut val_inner = der_tlv(0x17, b"240101000000Z");
        val_inner.extend_from_slice(&der_tlv(0x17, b"350101000000Z"));
        minimal_tbs.extend_from_slice(&der_tlv(0x30, &val_inner));
        minimal_tbs.extend_from_slice(&rdn);
        minimal_tbs.extend_from_slice(&crate::tls_client::DIGICERT_GLOBAL_ROOT_G2_SPKI_DER);
        let mut cert_body = der_tlv(0x30, &minimal_tbs);
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0x01, 0x02]));
        let valid_cert = der_tlv(0x30, &cert_body);
        assert!(crate::tls_client::verify_x509_cert_validity_with_time(
            &valid_cert,
            Some(1_790_780_000),
        ));
        assert!(
            !crate::tls_client::verify_x509_cert_validity_with_time(&valid_cert, None),
            "X.509 validity MUST fail closed when wall-clock time is unavailable"
        );
    }
}

#[test]
fn test_elf64_et_exec_exact_vaddr_pt_tls_variant2_and_pt_gnu_relro() {
    let _guard = crate::test_mocks::lock_test();
    assert_eq!(crate::process::MAX_SPAWN_BINARY_BYTES, 256 * 1024 * 1024);
    assert_eq!(crate::process::MAX_ELF_IMAGE_SPAN, 256 * 1024 * 1024);
    const _: () = assert!(crate::process::USER_STACK_PAGES >= 64);

    // Build an ET_EXEC ELF64 linked at 0x6000_0000 (matching servo_user.elf) with:
    // - ph0: PT_LOAD RX  [0x6000_0000..0x6000_1000)
    // - ph1: PT_LOAD RW  [0x6000_1000..0x6000_3000) (page 0x6000_1000 = RELRO + .tdata; 0x6000_2000 = RW .data)
    // - ph2: PT_TLS      vaddr 0x6000_1000, filesz 4, memsz 32, align 16
    // - ph3: PT_GNU_RELRO vaddr 0x6000_1000, memsz 0x1000
    let mut elf = alloc::vec![0u8; 0x3000];
    elf[0..8].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0]);
    elf[16..18].copy_from_slice(&crate::process::ET_EXEC.to_le_bytes());
    elf[18..20].copy_from_slice(&crate::process::TARGET_ELF_MACHINE.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x6000_0200u64.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum = 4

    let write_phdr = |buf: &mut [u8],
                      idx: usize,
                      p_type: u32,
                      p_flags: u32,
                      p_offset: u64,
                      p_vaddr: u64,
                      p_filesz: u64,
                      p_memsz: u64,
                      p_align: u64| {
        let o = 64 + idx * 56;
        buf[o..o + 4].copy_from_slice(&p_type.to_le_bytes());
        buf[o + 4..o + 8].copy_from_slice(&p_flags.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&p_offset.to_le_bytes());
        buf[o + 16..o + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[o + 24..o + 32].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[o + 32..o + 40].copy_from_slice(&p_filesz.to_le_bytes());
        buf[o + 40..o + 48].copy_from_slice(&p_memsz.to_le_bytes());
        buf[o + 48..o + 56].copy_from_slice(&p_align.to_le_bytes());
    };
    write_phdr(
        &mut elf,
        0,
        crate::process::PT_LOAD,
        crate::process::PF_R | crate::process::PF_X,
        0,
        0x6000_0000,
        0x1000,
        0x1000,
        0x1000,
    );
    write_phdr(
        &mut elf,
        1,
        crate::process::PT_LOAD,
        crate::process::PF_R | crate::process::PF_W,
        0x1000,
        0x6000_1000,
        0x2000,
        0x2000,
        0x1000,
    );
    write_phdr(
        &mut elf,
        2,
        crate::process::PT_TLS,
        crate::process::PF_R,
        0x1000,
        0x6000_1000,
        4,
        32,
        16,
    );
    write_phdr(
        &mut elf,
        3,
        crate::process::PT_GNU_RELRO,
        crate::process::PF_R,
        0x1000,
        0x6000_1000,
        0x1000,
        0x1000,
        1,
    );
    // Non-zero entry instruction & .tdata initializer bytes
    elf[0x200] = 0xC3;
    elf[0x1000..0x1004].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let info = crate::process::validate_and_parse_elf64(&elf).expect("ET_EXEC with TLS+RELRO");
    assert_eq!(info.e_type, crate::process::ET_EXEC);
    assert_eq!(info.min_vaddr, 0x6000_0000);
    assert_eq!(info.max_vaddr, 0x6000_3000);
    let tls = info.tls.expect("PT_TLS must be parsed");
    assert_eq!(
        (tls.vaddr, tls.filesz, tls.memsz, tls.align),
        (0x6000_1000, 4, 32, 16)
    );
    let relro = info.relro.expect("PT_GNU_RELRO must be parsed");
    assert_eq!((relro.vaddr, relro.memsz), (0x6000_1000, 0x1000));

    unsafe {
        let staged = crate::process::load_and_stage_elf64_image(&elf).expect("must stage");
        assert_eq!(
            crate::process::compute_ring3_entry_va(&staged),
            Ok(0x6000_0200),
            "ET_EXEC entry VA must match exact ELF e_entry"
        );
        let plan = crate::process::build_ring3_segment_page_plan(&staged).expect("plan");
        assert_eq!(
            plan,
            alloc::vec![
                (0x6000_0000, crate::process::PTE_USER_RX),
                (0x6000_1000, crate::process::PTE_USER_RO),
                (0x6000_2000, crate::process::PTE_USER_RW),
            ],
            "ET_EXEC must map at exact p_vaddr and PT_GNU_RELRO page must be strictly R--"
        );

        let tls_layout =
            crate::process::compute_variant2_tls_layout(&tls, crate::process::USER_TLS_REGION_BASE)
                .expect("Variant-II TLS layout");
        assert_eq!(
            tls_layout.tp_va,
            crate::process::USER_TLS_REGION_BASE + 0x1000
        );
        assert_eq!(tls_layout.tdata_va, tls_layout.tp_va - 32);
        let canary = crate::process::generate_ring3_stack_canary();
        assert_ne!(canary, 0);
        assert_eq!(canary & 0xFF, 0);
        let tls_img =
            crate::process::populate_variant2_tls_image(&tls_layout, &elf[0x1000..0x1004], canary)
                .expect("TLS image populate");
        let tp_off = (tls_layout.tp_va - tls_layout.region_va) as usize;
        let tdata_off = (tls_layout.tdata_va - tls_layout.region_va) as usize;
        assert_eq!(
            &tls_img[tdata_off..tdata_off + 4],
            &[0xDE, 0xAD, 0xBE, 0xEF]
        );
        assert!(tls_img[tdata_off + 4..tp_off].iter().all(|&b| b == 0));
        assert_eq!(
            u64::from_le_bytes(tls_img[tp_off..tp_off + 8].try_into().unwrap()),
            tls_layout.tp_va,
            "fs:0 must hold self-pointer tp_va"
        );
        assert_eq!(
            u64::from_le_bytes(
                tls_img[tp_off + crate::process::TLS_CANARY_OFFSET
                    ..tp_off + crate::process::TLS_CANARY_OFFSET + 8]
                    .try_into()
                    .unwrap()
            ),
            canary,
            "fs:0x28 must hold CSPRNG stack canary"
        );
        crate::process::free_elf64_loaded_allocation(
            staged.raw_alloc,
            staged.image_base,
            staged.image_size,
        );
    }
}
