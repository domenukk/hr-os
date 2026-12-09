//! TLS 1.3 crypto, DNS cache FNV-1a, and AF_UNIX `socketpair` tests for `libc_stubs::net`.

use super::*;

#[test]
fn test_tls13_x25519_rfc7748_clamp_and_scalarmult() {
    use crate::tls_client::{clamp_x25519_scalar, x25519_base, x25519_scalarmult};

    let raw_scalar = [0xFFu8; 32];
    let clamped = clamp_x25519_scalar(raw_scalar);
    assert_eq!(clamped[0] & 0b0000_0111, 0, "bits 0..2 must be cleared");
    assert_eq!(clamped[31] & 0b1000_0000, 0, "bit 255 must be cleared");
    assert_ne!(clamped[31] & 0b0100_0000, 0, "bit 254 must be set");

    let zero_scalar = [0x00u8; 32];
    let clamped_zero = clamp_x25519_scalar(zero_scalar);
    assert_eq!(clamped_zero[0], 0);
    assert_eq!(clamped_zero[31], 0x40);

    let scalar: [u8; 32] = [
        0xa5, 0x46, 0xe3, 0x6b, 0xf0, 0x52, 0x7c, 0x9d, 0x3b, 0x16, 0x15, 0x4b, 0x82, 0x46, 0x5e,
        0xdd, 0x62, 0x14, 0x4c, 0x0a, 0xc1, 0xfc, 0x5a, 0x18, 0x50, 0x6a, 0x22, 0x44, 0xba, 0x44,
        0x9a, 0xc4,
    ];
    let u_coord: [u8; 32] = [
        0xe6, 0xdb, 0x68, 0x67, 0x58, 0x30, 0x30, 0xdb, 0x35, 0x94, 0xc1, 0xa4, 0x24, 0xb1, 0x5f,
        0x7c, 0x72, 0x66, 0x24, 0xec, 0x26, 0xb3, 0x35, 0x3b, 0x10, 0xa9, 0x03, 0xa6, 0xd0, 0xab,
        0x1c, 0x4c,
    ];
    let expected_out: [u8; 32] = [
        0xc3, 0xda, 0x55, 0x37, 0x9d, 0xe9, 0xc6, 0x90, 0x8e, 0x94, 0xea, 0x4d, 0xf2, 0x8d, 0x08,
        0x4f, 0x32, 0xec, 0xcf, 0x03, 0x49, 0x1c, 0x71, 0xf7, 0x54, 0xb4, 0x07, 0x55, 0x77, 0xa2,
        0x85, 0x52,
    ];
    let mut out = [0u8; 32];
    assert!(x25519_scalarmult(&mut out, &scalar, &u_coord));
    assert_eq!(out, expected_out);

    let alice_priv: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1, 0x72, 0x51, 0xb2, 0x66,
        0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0, 0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9,
        0x2c, 0x2a,
    ];
    let expected_alice_pub: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d, 0xdc, 0xb4, 0x3e, 0xf7,
        0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38, 0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b,
        0x4e, 0x6a,
    ];
    let bob_priv: [u8; 32] = [
        0x5d, 0xab, 0x08, 0x7e, 0x62, 0x4a, 0x8a, 0x4b, 0x79, 0xe1, 0x7f, 0x8b, 0x83, 0x80, 0x0e,
        0xe6, 0x6f, 0x3b, 0xb1, 0x29, 0x26, 0x18, 0xb6, 0xfd, 0x1c, 0x2f, 0x8b, 0x27, 0xff, 0x88,
        0xe0, 0xeb,
    ];
    let expected_shared: [u8; 32] = [
        0x4a, 0x5d, 0x9d, 0x5b, 0xa4, 0xce, 0x2d, 0xe1, 0x72, 0x8e, 0x3b, 0xf4, 0x80, 0x35, 0x0f,
        0x25, 0xe0, 0x7e, 0x21, 0xc9, 0x47, 0xd1, 0x9e, 0x33, 0x76, 0xf0, 0x9b, 0x3c, 0x1e, 0x16,
        0x17, 0x42,
    ];

    let mut alice_pub = [0u8; 32];
    let mut bob_pub = [0u8; 32];
    assert!(x25519_base(&mut alice_pub, &alice_priv));
    assert!(x25519_base(&mut bob_pub, &bob_priv));
    assert_eq!(alice_pub, expected_alice_pub);

    let mut shared_ab = [0u8; 32];
    let mut shared_ba = [0u8; 32];
    assert!(x25519_scalarmult(&mut shared_ab, &alice_priv, &bob_pub));
    assert!(x25519_scalarmult(&mut shared_ba, &bob_priv, &alice_pub));
    assert_eq!(shared_ab, expected_shared);
    assert_eq!(shared_ba, expected_shared);
}

#[test]
fn test_tls13_aes128_gcm_roundtrip_and_tamper_rejection() {
    use crate::tls_client::{derive_tls13_traffic_keys, hkdf_expand_label, AesGcm128};

    let traffic_secret: [u8; 32] = [
        0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3, 0xab, 0xf4, 0x5e, 0x2d,
        0x8f, 0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5, 0x2e, 0x96, 0x00, 0x74, 0x6a, 0x0e, 0x27, 0xa5,
        0x5a, 0x21,
    ];
    let (key, iv) = derive_tls13_traffic_keys(&traffic_secret);
    let mut expected_key = [0u8; 16];
    let mut expected_iv = [0u8; 12];
    hkdf_expand_label(&traffic_secret, b"key", &[], &mut expected_key);
    hkdf_expand_label(&traffic_secret, b"iv", &[], &mut expected_iv);
    assert_eq!(key, expected_key);
    assert_eq!(iv, expected_iv);

    let gcm = AesGcm128::new(&key);
    let plaintext = b"GET / HTTP/1.1\r\nHost: docs.example.org\r\n\r\n\x17";
    let aad = [0x17, 0x03, 0x03, 0x00, (plaintext.len() + 16) as u8];
    let seq = 7u64;

    let mut ciphertext = [0u8; 64];
    let tag = gcm.encrypt(
        &iv,
        seq,
        &aad,
        plaintext,
        &mut ciphertext[..plaintext.len()],
    );

    let mut decrypted = [0u8; 64];
    assert!(gcm.decrypt(
        &iv,
        seq,
        &aad,
        &ciphertext[..plaintext.len()],
        &tag,
        &mut decrypted[..plaintext.len()],
    ));
    assert_eq!(&decrypted[..plaintext.len()], plaintext);

    let mut bad_tag = tag;
    bad_tag[15] ^= 0x01;
    assert!(!gcm.decrypt(
        &iv,
        seq,
        &aad,
        &ciphertext[..plaintext.len()],
        &bad_tag,
        &mut decrypted[..plaintext.len()],
    ));

    let mut bad_ct = ciphertext;
    bad_ct[0] ^= 0x80;
    assert!(!gcm.decrypt(
        &iv,
        seq,
        &aad,
        &bad_ct[..plaintext.len()],
        &tag,
        &mut decrypted[..plaintext.len()],
    ));
}

#[test]
fn test_tls13_handshake_transcript_stops_at_server_finished_ignoring_new_session_ticket() {
    use crate::tls_client::{
        parse_tls13_handshake_messages, update_tls13_handshake_transcript_until_finished, Sha256,
    };

    let ee_msg: [u8; 6] = [0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
    let cert_msg: [u8; 8] = [0x0b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
    let cv_msg: [u8; 8] = [0x0f, 0x00, 0x00, 0x04, 0x08, 0x04, 0x00, 0x00];
    let mut fin_msg = [0u8; 36];
    fin_msg[0] = 0x14;
    fin_msg[3] = 32;
    for i in 0..32 {
        fin_msg[4 + i] = (i as u8).wrapping_mul(7).wrapping_add(3);
    }
    let nst_msg: [u8; 12] = [
        0x04, 0x00, 0x00, 0x08, 0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44,
    ];

    let mut coalesced = [0u8; 128];
    let mut off = 0usize;
    coalesced[off..off + ee_msg.len()].copy_from_slice(&ee_msg);
    off += ee_msg.len();
    coalesced[off..off + fin_msg.len()].copy_from_slice(&fin_msg);
    off += fin_msg.len();
    coalesced[off..off + nst_msg.len()].copy_from_slice(&nst_msg);
    off += nst_msg.len();

    let mut actual_hasher = Sha256::new();
    let reached_fin =
        update_tls13_handshake_transcript_until_finished(&mut actual_hasher, &coalesced[..off]);
    assert!(reached_fin, "Server Finished (0x14) must be detected");

    let mut expected_hasher = Sha256::new();
    expected_hasher.update(&ee_msg);
    expected_hasher.update(&fin_msg);
    assert_eq!(actual_hasher.finalize(), expected_hasher.finalize());

    let mut full_flight = [0u8; 128];
    let mut f_off = 0usize;
    for msg in [
        &ee_msg[..],
        &cert_msg[..],
        &cv_msg[..],
        &fin_msg[..],
        &nst_msg[..],
    ] {
        full_flight[f_off..f_off + msg.len()].copy_from_slice(msg);
        f_off += msg.len();
    }
    let mut full_hasher = Sha256::new();
    let (count, fin) = parse_tls13_handshake_messages(&mut full_hasher, &full_flight[..f_off]);
    assert_eq!(count, 4);
    assert!(fin);

    let mut expected_full = Sha256::new();
    expected_full.update(&ee_msg);
    expected_full.update(&cert_msg);
    expected_full.update(&cv_msg);
    expected_full.update(&fin_msg);
    assert_eq!(full_hasher.finalize(), expected_full.finalize());
}

#[test]
fn test_ghash_mul_block_branchless_u128_parity_and_nist_vectors() {
    use crate::tls_client::ghash_mul_block;

    fn ref_ghash_mul_bytewise(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
        let mut z = [0u8; 16];
        let mut v = *y;
        for i in 0..128 {
            let byte_idx = i / 8;
            let bit_idx = 7 - (i % 8);
            if (x[byte_idx] >> bit_idx) & 1 != 0 {
                for j in 0..16 {
                    z[j] ^= v[j];
                }
            }
            let lsb = v[15] & 1;
            for j in (1..16).rev() {
                v[j] = (v[j] >> 1) | ((v[j - 1] & 1) << 7);
            }
            v[0] >>= 1;
            if lsb != 0 {
                v[0] ^= 0xe1;
            }
        }
        z
    }

    let zero = [0u8; 16];
    let mut identity_msb = [0u8; 16];
    identity_msb[0] = 0x80;
    let mut lsb_one = [0u8; 16];
    lsb_one[15] = 0x01;

    let h_nist: [u8; 16] = [
        0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34, 0x2b,
        0x2e,
    ];
    let c1_nist: [u8; 16] = [
        0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2, 0xfe,
        0x78,
    ];
    let mut len_block = [0u8; 16];
    len_block[15] = 0x80;

    assert_eq!(ghash_mul_block(&zero, &h_nist), zero);
    assert_eq!(ghash_mul_block(&identity_msb, &h_nist), h_nist);
    assert_eq!(ghash_mul_block(&h_nist, &identity_msb), h_nist);

    let vectors = [zero, identity_msb, lsb_one, h_nist, c1_nist, len_block];
    for a in &vectors {
        for b in &vectors {
            assert_eq!(ghash_mul_block(a, b), ref_ghash_mul_bytewise(a, b));
        }
    }
}

#[test]
fn test_aes128_mix_columns_fips197_appendix_b_vector() {
    use crate::tls_client::aes128_mix_columns;

    let mut state: [u8; 16] = [
        0xd4, 0xbf, 0x5d, 0x30, 0xe0, 0xb4, 0x52, 0xae, 0xb8, 0x41, 0x11, 0xf1, 0x1e, 0x27, 0x98,
        0xe5,
    ];
    let expected: [u8; 16] = [
        0x04, 0x66, 0x81, 0xe5, 0xe0, 0xcb, 0x19, 0x9a, 0x48, 0xf8, 0xd3, 0x7a, 0x28, 0x06, 0x26,
        0x4c,
    ];
    aes128_mix_columns(&mut state);
    assert_eq!(state, expected);
}

#[test]
fn test_dns_cache_fnv1a_hash_and_in_place_dedup_update() {
    let _guard = crate::test_mocks::lock_test();
    assert_eq!(DNS_CACHE_CAP, 16);
    assert_eq!(
        fnv1a_ascii_lower(b"Docs.Example.Org"),
        fnv1a_ascii_lower(b"docs.example.org")
    );
    assert_eq!(
        fnv1a_ascii_lower(b"DOCS.EXAMPLE.ORG"),
        fnv1a_ascii_lower(b"docs.example.org")
    );
    assert_ne!(
        fnv1a_ascii_lower(b"docs.example.org"),
        fnv1a_ascii_lower(b"api.open-meteo.com")
    );

    unsafe {
        let base_ip = 0x1400_0000u32;
        for i in 0..16u32 {
            let host = std::format!("dedup-host-{i:02}.org");
            dns_cache_insert(host.as_bytes(), host.len(), base_ip + i + 1);
        }

        let updated_base = 0x2800_0000u32;
        for step in 0..20u32 {
            let host = b"DeDuP-HoSt-05.OrG";
            dns_cache_insert(host, host.len(), updated_base + step + 1);
        }

        for i in 0..16u32 {
            let host = std::format!("dedup-host-{i:02}.org");
            let expected = if i == 5 {
                updated_base + 20
            } else {
                base_ip + i + 1
            };
            assert_eq!(
                dns_cache_lookup(host.as_bytes(), host.len()),
                Some(expected),
                "host {host} should remain cached after in-place dedup updates"
            );
        }
    }
}

#[test]
fn test_socket_af_unix_socketpair_alignment_and_recvmsg_deallocation() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { crate::memory::lock_and_reset_arena_for_test() };
    unsafe {
        let single_fd = socket(1, 1, 0);
        assert!(single_fd >= SOCKET_BASE && single_fd < SOCKET_BASE + MAX_SOCKETS as i32);

        let mut sv = [0i32; 2];
        assert_eq!(socketpair(1, 1, 0, sv.as_mut_ptr()), 0);
        assert!(sv[0] >= SOCKET_BASE && sv[1] >= SOCKET_BASE && sv[0] != sv[1]);

        // Verify close recycles AF_UNIX slots across >MAX_SOCKETS/2 socketpairs without EMFILE or leak!
        for _ in 0..600 {
            let mut tmp_sv = [0i32; 2];
            assert_eq!(socketpair(1, 1, 0, tmp_sv.as_mut_ptr()), 0);
            // Queue an unread packet and close: unix_close_socket must drain and free it!
            let tiny = [0x42u8; 16];
            assert_eq!(send(tmp_sv[0], tiny.as_ptr(), tiny.len(), 0), 16);
            assert_eq!(crate::file_io::close(tmp_sv[0]), 0);
            assert_eq!(crate::file_io::close(tmp_sv[1]), 0);
        }

        let msg = [0x5Au8; 128];
        let mut rx = [0u8; 128];
        assert_eq!(send(sv[0], msg.as_ptr(), msg.len(), 0), 128);
        assert_eq!(recv(sv[1], rx.as_mut_ptr(), rx.len(), 0), 128);
        assert_eq!(rx, msg);

        let probe_before = crate::memory::malloc(128);
        crate::memory::free(probe_before);

        for step in 0..32u8 {
            let mut tx = [step; 128];
            tx[0] = step.wrapping_mul(3);
            tx[127] = step.wrapping_add(7);
            assert_eq!(send(sv[0], tx.as_ptr(), tx.len(), 0), 128);
            assert_eq!(recv(sv[1], rx.as_mut_ptr(), rx.len(), 0), 128);
            assert_eq!(rx, tx);

            assert_eq!(send(sv[1], tx.as_ptr(), tx.len(), 0), 128);
            assert_eq!(recv(sv[0], rx.as_mut_ptr(), rx.len(), 0), 128);
            assert_eq!(rx, tx);
        }

        let probe_after = crate::memory::malloc(128);
        crate::memory::free(probe_after);
        assert_eq!(
            probe_before, probe_after,
            "recvmsg must free PacketNode and payload buffer back to freelist without leaking"
        );

        assert_eq!(crate::file_io::close(single_fd), 0);
        assert_eq!(crate::file_io::close(sv[0]), 0);
        assert_eq!(crate::file_io::close(sv[1]), 0);
    }
}

#[test]
fn test_aes_gcm_nist_vector_and_throughput() {
    use crate::tls_client::{Aes256Gcm, AesGcm128};

    // NIST SP 800-38D Test Case 4 (AES-128-GCM with AAD + 60-byte plaintext)
    let key: [u8; 16] = [
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c, 0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83,
        0x08,
    ];
    let iv: [u8; 12] = [
        0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
    ];
    let aad: [u8; 20] = [
        0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe, 0xef, 0xfe, 0xed, 0xfa, 0xce, 0xde, 0xad, 0xbe,
        0xef, 0xab, 0xad, 0xda, 0xd2,
    ];
    let pt: [u8; 60] = [
        0xd9, 0x31, 0x32, 0x25, 0xf8, 0x84, 0x06, 0xe5, 0xa5, 0x59, 0x09, 0xc5, 0xaf, 0xf5, 0x26,
        0x9a, 0x86, 0xa7, 0xa9, 0x53, 0x15, 0x34, 0xf7, 0xda, 0x2e, 0x4c, 0x30, 0x3d, 0x8a, 0x31,
        0x8a, 0x72, 0x1c, 0x3c, 0x0c, 0x95, 0x95, 0x68, 0x09, 0x53, 0x2f, 0xcf, 0x0e, 0x24, 0x49,
        0xa6, 0xb5, 0x25, 0xb1, 0x6a, 0xed, 0xf5, 0xaa, 0x0d, 0xe6, 0x57, 0xba, 0x63, 0x7b, 0x39,
    ];
    let expected_ct: [u8; 60] = [
        0x42, 0x83, 0x1e, 0xc2, 0x21, 0x77, 0x74, 0x24, 0x4b, 0x72, 0x21, 0xb7, 0x84, 0xd0, 0xd4,
        0x9c, 0xe3, 0xaa, 0x21, 0x2f, 0x2c, 0x02, 0xa4, 0xe0, 0x35, 0xc1, 0x7e, 0x23, 0x29, 0xac,
        0xa1, 0x2e, 0x21, 0xd5, 0x14, 0xb2, 0x54, 0x66, 0x93, 0x1c, 0x7d, 0x8f, 0x6a, 0x5a, 0xac,
        0x84, 0xaa, 0x05, 0x1b, 0xa3, 0x0b, 0x39, 0x6a, 0x0a, 0xac, 0x97, 0x3d, 0x58, 0xe0, 0x91,
    ];
    let expected_tag: [u8; 16] = [
        0x5b, 0xc9, 0x4f, 0xbc, 0x32, 0x21, 0xa5, 0xdb, 0x94, 0xfa, 0xe9, 0x5a, 0xe7, 0x12, 0x1a,
        0x47,
    ];
    let gcm128 = AesGcm128::new(&key);
    let mut ct = [0u8; 60];
    let tag = gcm128.encrypt(&iv, 0, &aad, &pt, &mut ct);
    assert_eq!(ct, expected_ct);
    assert_eq!(tag, expected_tag);
    let mut dec = [0u8; 60];
    assert!(gcm128.decrypt(&iv, 0, &aad, &ct, &tag, &mut dec));
    assert_eq!(dec, pt);

    const REC_LEN: usize = 16_384;
    const ITERS: usize = 64;
    let src = std::vec![0x5Au8; REC_LEN];
    let mut dst = std::vec![0u8; REC_LEN];
    let t0 = std::time::Instant::now();
    let mut tag_acc = 0u8;
    for seq in 0..ITERS as u64 {
        let t = gcm128.encrypt(&iv, seq, &aad, &src, &mut dst);
        tag_acc ^= t[0];
    }
    let dt128 = t0.elapsed();
    let total_bytes = (REC_LEN * ITERS) as f64;
    let mbps128 = (total_bytes / (1024.0 * 1024.0)) / dt128.as_secs_f64().max(1e-9);

    let key256 = [0x3Cu8; 32];
    let gcm256 = Aes256Gcm::new(&key256);
    let mut buf256 = std::vec![0xA5u8; REC_LEN];
    let t1 = std::time::Instant::now();
    for seq in 0..ITERS as u64 {
        let mut nonce = iv;
        nonce[11] ^= seq as u8;
        let t = gcm256.encrypt_in_place(&nonce, &aad, &mut buf256);
        tag_acc ^= t[15];
    }
    let dt256 = t1.elapsed();
    let mbps256 = (total_bytes / (1024.0 * 1024.0)) / dt256.as_secs_f64().max(1e-9);
    assert_ne!(core::hint::black_box(tag_acc), tag_acc.wrapping_add(1));
    std::eprintln!(
        "[BENCH] AES-128-GCM 1MiB: {:.2} MiB/s ({:.2} ms) | AES-256-GCM 1MiB: {:.2} MiB/s ({:.2} ms)",
        mbps128,
        dt128.as_secs_f64() * 1000.0,
        mbps256,
        dt256.as_secs_f64() * 1000.0,
    );
}
