//! Track R.5 security regression tests for X.509 sequential DER `TBSCertificate` parsing,
//! OID-in-Subject/Issuer spoofing rejection, SAN-only hostname & IP matching, `Validity` window
//! (`UTCTime`/`GeneralizedTime`) enforcement, `KeyUsage` / `ExtendedKeyUsage`, WebPKI root-trust
//! isolation, and fail-closed TLS 1.3 AEAD record / truncation handling.

use super::*;

#[cfg(test)]
const R5_TEST_ROOT_PRIV_D: [u8; 64] = [
    0x08, 0xb7, 0xeb, 0x48, 0x14, 0xb7, 0xeb, 0x48, 0x14, 0xb7, 0xeb, 0x48, 0x14, 0xb7, 0xeb, 0x48,
    0x14, 0xb7, 0xeb, 0x48, 0x14, 0xb7, 0xf2, 0x6e, 0x64, 0xf3, 0xc0, 0xcb, 0x48, 0x3d, 0xe2, 0x67,
    0xf9, 0x48, 0xa6, 0xb7, 0x59, 0x48, 0xa6, 0xb7, 0x59, 0x48, 0xa6, 0xb7, 0x59, 0xe9, 0x7e, 0x20,
    0xaa, 0x82, 0x19, 0xd2, 0xc3, 0x82, 0x75, 0x00, 0x47, 0xfb, 0x93, 0x9e, 0x24, 0x9a, 0x03, 0x17,
];

#[cfg(test)]
const R5_LEAF_RSA1024_MOD: [u8; 128] = [
    0xc5, 0x73, 0xc1, 0x56, 0x38, 0x6c, 0xb4, 0x14, 0x3c, 0x69, 0x0a, 0xef, 0x8e, 0x7f, 0x37, 0x86,
    0x6e, 0x06, 0x69, 0xba, 0xc9, 0xe7, 0xe6, 0xd4, 0xe2, 0x18, 0x14, 0xe9, 0xfe, 0x99, 0x44, 0xe1,
    0xcd, 0xc7, 0x54, 0x7a, 0xf2, 0x48, 0x40, 0xd9, 0xfa, 0xc8, 0x75, 0xd1, 0xe1, 0xcd, 0xe4, 0xae,
    0x89, 0x3a, 0x64, 0x19, 0x23, 0xdb, 0x2c, 0x2b, 0x5a, 0x87, 0xb3, 0xbd, 0xe9, 0xe3, 0x0d, 0x20,
    0x6b, 0x32, 0x8a, 0x59, 0x60, 0x07, 0xe7, 0xc3, 0x91, 0x6f, 0xbd, 0x45, 0xaa, 0x9c, 0xd6, 0xee,
    0xc5, 0x2d, 0x15, 0xc6, 0x17, 0xfe, 0x2c, 0x12, 0xd9, 0x95, 0x79, 0x2d, 0xf0, 0xfa, 0x69, 0x8f,
    0x13, 0x06, 0xe0, 0x54, 0xd5, 0x15, 0xbc, 0xeb, 0x94, 0x52, 0x8b, 0xbc, 0xec, 0xc4, 0xf8, 0xbc,
    0xca, 0x88, 0xcd, 0x31, 0xd7, 0x54, 0x92, 0x26, 0x21, 0x40, 0xaa, 0x4c, 0x63, 0x74, 0x6c, 0xbb,
];

fn der_wrap(tag: u8, content: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::with_capacity(4 + content.len());
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn encode_rdn_cn(cn_bytes: &[u8]) -> alloc::vec::Vec<u8> {
    let mut atv = alloc::vec![0x06, 0x03, 0x55, 0x04, 0x03];
    atv.extend_from_slice(&der_wrap(0x0c, cn_bytes));
    let rdn_set = der_wrap(0x31, &der_wrap(0x30, &atv));
    der_wrap(0x30, &rdn_set)
}

fn encode_rsa_spki_vec(modulus: &[u8]) -> alloc::vec::Vec<u8> {
    let mut mod_int = alloc::vec::Vec::new();
    if (modulus[0] & 0x80) != 0 {
        mod_int.push(0x00);
    }
    mod_int.extend_from_slice(modulus);
    let mut pk_seq_inner = der_wrap(0x02, &mod_int);
    pk_seq_inner.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
    let pk_seq = der_wrap(0x30, &pk_seq_inner);
    let mut bit_str_inner = alloc::vec![0x00];
    bit_str_inner.extend_from_slice(&pk_seq);
    let alg_id: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut spki_inner = alloc::vec::Vec::from(&alg_id[..]);
    spki_inner.extend_from_slice(&der_wrap(0x03, &bit_str_inner));
    der_wrap(0x30, &spki_inner)
}

struct FullDerCertParams<'a> {
    issuer_cn: &'a [u8],
    subject_cn: &'a [u8],
    time_tag: u8,
    not_before_str: &'a [u8],
    not_after_str: &'a [u8],
    subject_modulus: &'a [u8],
    extensions_seq_items: &'a [u8],
    issuer_modulus: &'a [u8],
    issuer_priv_d: &'a [u8],
}

fn build_signed_rfc5280_cert_vec(p: &FullDerCertParams<'_>) -> alloc::vec::Vec<u8> {
    let sig_alg: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    let mut tbs_inner = alloc::vec![0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01];
    tbs_inner.extend_from_slice(&sig_alg);
    tbs_inner.extend_from_slice(&encode_rdn_cn(p.issuer_cn));

    let mut val_inner = der_wrap(p.time_tag, p.not_before_str);
    val_inner.extend_from_slice(&der_wrap(p.time_tag, p.not_after_str));
    tbs_inner.extend_from_slice(&der_wrap(0x30, &val_inner));

    tbs_inner.extend_from_slice(&encode_rdn_cn(p.subject_cn));
    tbs_inner.extend_from_slice(&encode_rsa_spki_vec(p.subject_modulus));

    if !p.extensions_seq_items.is_empty() {
        let ext_seq = der_wrap(0x30, p.extensions_seq_items);
        tbs_inner.extend_from_slice(&der_wrap(0xa3, &ext_seq));
    }

    let tbs_der = der_wrap(0x30, &tbs_inner);
    let tbs_hash = Sha256::digest(&tbs_der);
    let mut sig = alloc::vec![0u8; p.issuer_modulus.len()];
    assert!(rsa_sign_sha256(
        p.issuer_modulus,
        p.issuer_priv_d,
        &tbs_hash,
        &mut sig
    ));
    let mut sig_bits = alloc::vec![0x00];
    sig_bits.extend_from_slice(&sig);

    let mut cert_inner = tbs_der;
    cert_inner.extend_from_slice(&sig_alg);
    cert_inner.extend_from_slice(&der_wrap(0x03, &sig_bits));
    der_wrap(0x30, &cert_inner)
}

#[test]
fn test_r5_x509_rejects_oid_spoofing_in_subject_cn_fallback_and_test_ca() {
    let mut spoofed_subject_cn = alloc::vec::Vec::from(&b"benign "[..]);
    spoofed_subject_cn.extend_from_slice(&[
        0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x14, 0x30, 0x12, 0x82, 0x10, b'e', b'n', b'.', b'w',
        b'i', b'k', b'i', b'p', b'e', b'd', b'i', b'a', b'.', b'o', b'r', b'g',
    ]);
    spoofed_subject_cn.extend_from_slice(&[
        0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff,
    ]);
    spoofed_subject_cn.extend_from_slice(&encode_rsa_spki_vec(&PINNED_ROOT_CA_MODULUS));

    let spoofed_cert = build_signed_rfc5280_cert_vec(&FullDerCertParams {
        issuer_cn: b"Test Root CA",
        subject_cn: &spoofed_subject_cn,
        time_tag: 0x17,
        not_before_str: b"250101000000Z",
        not_after_str: b"300101000000Z",
        subject_modulus: &R5_LEAF_RSA1024_MOD,
        extensions_seq_items: &[],
        issuer_modulus: &PINNED_ROOT_CA_MODULUS,
        issuer_priv_d: &R5_TEST_ROOT_PRIV_D,
    });

    assert_eq!(x509_extract_basic_constraints(&spoofed_cert), None);
    assert!(!verify_x509_der_hostname(
        &spoofed_cert,
        b"docs.example.org"
    ));
    let (ext_mod, _) = extract_x509_rsa_pubkey(&spoofed_cert).expect("leaf SPKI must extract");
    assert_eq!(ext_mod, &R5_LEAF_RSA1024_MOD[..]);

    let cn_only_cert = build_signed_rfc5280_cert_vec(&FullDerCertParams {
        issuer_cn: b"docs.example.org",
        subject_cn: b"docs.example.org",
        time_tag: 0x17,
        not_before_str: b"250101000000Z",
        not_after_str: b"300101000000Z",
        subject_modulus: &R5_LEAF_RSA1024_MOD,
        extensions_seq_items: &[],
        issuer_modulus: &PINNED_ROOT_CA_MODULUS,
        issuer_priv_d: &R5_TEST_ROOT_PRIV_D,
    });
    assert!(!verify_x509_der_hostname(
        &cn_only_cert,
        b"docs.example.org"
    ));
    assert!(!verify_x509_cert_against_webpki(&cn_only_cert));
}

#[test]
fn test_r5_x509_validity_utctime_generalizedtime_expired_and_future_rejected() {
    let mut san_items = alloc::vec::Vec::new();
    let gn = der_wrap(0x82, b"api.example.org");
    let mut san_ext = alloc::vec![0x06, 0x03, 0x55, 0x1d, 0x11];
    san_ext.extend_from_slice(&der_wrap(0x04, &der_wrap(0x30, &gn)));
    san_items.extend_from_slice(&der_wrap(0x30, &san_ext));

    let valid_2026_cert = build_signed_rfc5280_cert_vec(&FullDerCertParams {
        issuer_cn: b"Test Root CA",
        subject_cn: b"Leaf",
        time_tag: 0x18,
        not_before_str: b"20260101000000Z",
        not_after_str: b"20270101000000Z",
        subject_modulus: &R5_LEAF_RSA1024_MOD,
        extensions_seq_items: &san_items,
        issuer_modulus: &PINNED_ROOT_CA_MODULUS,
        issuer_priv_d: &R5_TEST_ROOT_PRIV_D,
    });
    let explicit_test_ca = X509PublicKey::Rsa {
        modulus: &PINNED_ROOT_CA_MODULUS,
        exponent: PINNED_ROOT_CA_EXP,
    };
    assert!(verify_x509_cert_validity_at(
        &valid_2026_cert,
        Some(1_780_272_000)
    ));
    assert!(verify_x509_certificate_chain_at(
        &[&valid_2026_cert],
        Some(&explicit_test_ca),
        Some(1_780_272_000),
    ));
    assert!(!verify_x509_cert_validity_at(
        &valid_2026_cert,
        Some(1_748_736_000)
    ));
    assert!(!verify_x509_certificate_chain_at(
        &[&valid_2026_cert],
        Some(&explicit_test_ca),
        Some(1_748_736_000),
    ));
    assert!(!verify_x509_cert_validity_at(
        &valid_2026_cert,
        Some(1_830_297_600)
    ));
    assert!(!verify_x509_certificate_chain_at(
        &[&valid_2026_cert],
        Some(&explicit_test_ca),
        Some(1_830_297_600),
    ));
}

#[test]
fn test_r5_x509_ip_san_eku_keyusage_and_wildcard_tld_rejection() {
    assert!(!dns_name_matches_pattern(b"evil.com", b"*.com"));
    assert!(!dns_name_matches_pattern(b"evil.com", b"*"));
    assert!(dns_name_matches_pattern(
        b"docs.example.org",
        b"*.example.org"
    ));

    // IP SAN [7] matches exact IPv4 octets and rejects DNS SAN for IP literal targets
    let mut ip_san_gn = der_wrap(0x87, &[93, 184, 216, 34]);
    ip_san_gn.extend_from_slice(&der_wrap(0x82, b"1.2.3.4"));
    let mut san_ext = alloc::vec![0x06, 0x03, 0x55, 0x1d, 0x11];
    san_ext.extend_from_slice(&der_wrap(0x04, &der_wrap(0x30, &ip_san_gn)));
    let ip_cert = build_signed_rfc5280_cert_vec(&FullDerCertParams {
        issuer_cn: b"Test Root CA",
        subject_cn: b"IP Leaf",
        time_tag: 0x17,
        not_before_str: b"250101000000Z",
        not_after_str: b"300101000000Z",
        subject_modulus: &R5_LEAF_RSA1024_MOD,
        extensions_seq_items: &der_wrap(0x30, &san_ext),
        issuer_modulus: &PINNED_ROOT_CA_MODULUS,
        issuer_priv_d: &R5_TEST_ROOT_PRIV_D,
    });
    assert!(verify_x509_der_hostname(&ip_cert, b"93.184.216.34"));
    assert!(
        !verify_x509_der_hostname(&ip_cert, b"1.2.3.4"),
        "IPv4 target host must not match dNSName [2] entry"
    );

    // Leaf with ExtendedKeyUsage = id-kp-clientAuth ONLY (missing id-kp-serverAuth) MUST be rejected
    let gn_dns = der_wrap(0x82, b"srv.example.org");
    let mut exts_bad_eku = alloc::vec::Vec::new();
    let mut s_ext = alloc::vec![0x06, 0x03, 0x55, 0x1d, 0x11];
    s_ext.extend_from_slice(&der_wrap(0x04, &der_wrap(0x30, &gn_dns)));
    exts_bad_eku.extend_from_slice(&der_wrap(0x30, &s_ext));
    let client_auth_oid = der_wrap(0x06, &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]);
    let mut eku_ext = alloc::vec![0x06, 0x03, 0x55, 0x1d, 0x25];
    eku_ext.extend_from_slice(&der_wrap(0x04, &der_wrap(0x30, &client_auth_oid)));
    exts_bad_eku.extend_from_slice(&der_wrap(0x30, &eku_ext));

    let bad_eku_cert = build_signed_rfc5280_cert_vec(&FullDerCertParams {
        issuer_cn: b"Test Root CA",
        subject_cn: b"Client Only",
        time_tag: 0x17,
        not_before_str: b"250101000000Z",
        not_after_str: b"300101000000Z",
        subject_modulus: &R5_LEAF_RSA1024_MOD,
        extensions_seq_items: &exts_bad_eku,
        issuer_modulus: &PINNED_ROOT_CA_MODULUS,
        issuer_priv_d: &R5_TEST_ROOT_PRIV_D,
    });
    assert!(
        !verify_x509_der_hostname(&bad_eku_cert, b"srv.example.org"),
        "Leaf certificate with EKU missing id-kp-serverAuth must be rejected"
    );
}

fn encrypt_tls13_test_record(
    key32: &[u8; 32],
    iv: &[u8; 12],
    seq: u64,
    inner_type: u8,
    payload: &[u8],
) -> alloc::vec::Vec<u8> {
    let mut inner = alloc::vec::Vec::from(payload);
    inner.push(inner_type);
    let rec_len = (inner.len() + 16) as u16;
    let aad = [
        0x17,
        0x03,
        0x03,
        (rec_len >> 8) as u8,
        (rec_len & 0xff) as u8,
    ];
    let mut ct = alloc::vec![0u8; inner.len()];
    let tag = tls13_record_encrypt(
        TLS_AES_128_GCM_SHA256,
        key32,
        iv,
        seq,
        &aad,
        &inner,
        &mut ct,
    );
    let mut wire = alloc::vec::Vec::from(&aad[..]);
    wire.extend_from_slice(&ct);
    wire.extend_from_slice(&tag);
    wire
}

#[test]
fn test_r5_tls13_appdata_mid_body_aead_corruption_outer_alert_and_truncation_rejected() {
    let key32 = [0x33u8; 32];
    let iv = [0x44u8; 12];
    let cipher = Tls13TrafficCipher {
        cipher_suite: TLS_AES_128_GCM_SHA256,
        key32: &key32,
        iv: &iv,
    };

    let rec0 = encrypt_tls13_test_record(
        &key32,
        &iv,
        0,
        0x17,
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nHello",
    );
    let rec1 = encrypt_tls13_test_record(&key32, &iv, 1, 0x17, b"World");
    let rec_close = encrypt_tls13_test_record(&key32, &iv, 2, 0x15, &[0x01, 0x00]);

    // 1. Complete authenticated stream + close_notify succeeds
    let mut valid_wire = rec0.clone();
    valid_wire.extend_from_slice(&rec1);
    valid_wire.extend_from_slice(&rec_close);
    let mut out = [0u8; 256];
    let n_ok = decrypt_complete_tls13_http_stream(cipher, b"GET", &valid_wire, &mut out)
        .expect("authentic stream with close_notify must succeed");
    assert_eq!(
        &out[..n_ok],
        b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nHelloWorld"
    );

    // 2. AEAD tag corruption on 2nd record mid-body MUST fail closed with BadRecordMac!
    let mut corrupted_mid = valid_wire.clone();
    let rec1_tag_byte = rec0.len() + rec1.len() - 1;
    corrupted_mid[rec1_tag_byte] ^= 0x01;
    assert_eq!(
        decrypt_complete_tls13_http_stream(cipher, b"GET", &corrupted_mid, &mut out),
        Err(TlsAppDataError::BadRecordMac),
        "Mid-body AEAD tag failure must return Err(BadRecordMac), never truncated Ok"
    );

    // 3. Unauthenticated outer 0x15 alert injected after rec0 MUST fail closed!
    let mut injected_outer_alert = rec0.clone();
    injected_outer_alert.extend_from_slice(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00]);
    assert_eq!(
        decrypt_complete_tls13_http_stream(cipher, b"GET", &injected_outer_alert, &mut out),
        Err(TlsAppDataError::UnexpectedOuterRecord)
    );

    // 4. Premature TCP EOF after rec0 (5 of 10 Content-Length bytes, no close_notify) -> TruncatedHttpBody!
    assert_eq!(
        decrypt_complete_tls13_http_stream(cipher, b"GET", &rec0, &mut out),
        Err(TlsAppDataError::TruncatedHttpBody)
    );

    // 5. Clean TCP EOF without close_notify when full Content-Length (10 bytes) WAS received -> Ok!
    let mut complete_cl_wire = rec0;
    complete_cl_wire.extend_from_slice(&rec1);
    let n_cl = decrypt_complete_tls13_http_stream(cipher, b"GET", &complete_cl_wire, &mut out)
        .expect("complete Content-Length body at clean EOF must succeed");
    assert_eq!(n_cl, n_ok);
}
