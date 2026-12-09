//! Unit tests for X.509 certificate chains, `BasicConstraints`, SAN `ext_end` clamping,
//! PKCS#1 v1.5 `DigestInfo` enforcement, RFC 8017 EMSA-PSS (`0x0804`), running-transcript
//! TLS 1.3 `CertificateVerify`, and mandatory constant-time Server `Finished` HMAC.

use super::*;

/// Private exponent `d = e^-1 mod lambda(N)` corresponding to [`PINNED_ROOT_CA_MODULUS`].
const TEST_ROOT_CA_PRIV_D: [u8; 64] = [
    0x08, 0xb7, 0xeb, 0x48, 0x14, 0xb7, 0xeb, 0x48, 0x14, 0xb7, 0xeb, 0x48, 0x14, 0xb7, 0xeb, 0x48,
    0x14, 0xb7, 0xeb, 0x48, 0x14, 0xb7, 0xf2, 0x6e, 0x64, 0xf3, 0xc0, 0xcb, 0x48, 0x3d, 0xe2, 0x67,
    0xf9, 0x48, 0xa6, 0xb7, 0x59, 0x48, 0xa6, 0xb7, 0x59, 0x48, 0xa6, 0xb7, 0x59, 0xe9, 0x7e, 0x20,
    0xaa, 0x82, 0x19, 0xd2, 0xc3, 0x82, 0x75, 0x00, 0x47, 0xfb, 0x93, 0x9e, 0x24, 0x9a, 0x03, 0x17,
];

/// 1024-bit (`128`-byte) leaf RSA modulus (`e = 65537`) supporting EMSA-PSS (`0x0804`).
const TEST_LEAF_RSA1024_MODULUS: [u8; 128] = [
    0xc5, 0x73, 0xc1, 0x56, 0x38, 0x6c, 0xb4, 0x14, 0x3c, 0x69, 0x0a, 0xef, 0x8e, 0x7f, 0x37, 0x86,
    0x6e, 0x06, 0x69, 0xba, 0xc9, 0xe7, 0xe6, 0xd4, 0xe2, 0x18, 0x14, 0xe9, 0xfe, 0x99, 0x44, 0xe1,
    0xcd, 0xc7, 0x54, 0x7a, 0xf2, 0x48, 0x40, 0xd9, 0xfa, 0xc8, 0x75, 0xd1, 0xe1, 0xcd, 0xe4, 0xae,
    0x89, 0x3a, 0x64, 0x19, 0x23, 0xdb, 0x2c, 0x2b, 0x5a, 0x87, 0xb3, 0xbd, 0xe9, 0xe3, 0x0d, 0x20,
    0x6b, 0x32, 0x8a, 0x59, 0x60, 0x07, 0xe7, 0xc3, 0x91, 0x6f, 0xbd, 0x45, 0xaa, 0x9c, 0xd6, 0xee,
    0xc5, 0x2d, 0x15, 0xc6, 0x17, 0xfe, 0x2c, 0x12, 0xd9, 0x95, 0x79, 0x2d, 0xf0, 0xfa, 0x69, 0x8f,
    0x13, 0x06, 0xe0, 0x54, 0xd5, 0x15, 0xbc, 0xeb, 0x94, 0x52, 0x8b, 0xbc, 0xec, 0xc4, 0xf8, 0xbc,
    0xca, 0x88, 0xcd, 0x31, 0xd7, 0x54, 0x92, 0x26, 0x21, 0x40, 0xaa, 0x4c, 0x63, 0x74, 0x6c, 0xbb,
];

/// Private exponent `d` for [`TEST_LEAF_RSA1024_MODULUS`].
const TEST_LEAF_RSA1024_PRIV_D: [u8; 128] = [
    0x0c, 0x10, 0x3a, 0x6b, 0xae, 0x1e, 0xd6, 0x11, 0xb6, 0x6f, 0x24, 0x7f, 0xe6, 0x50, 0xd7, 0x6f,
    0x9b, 0x21, 0x41, 0x2c, 0x6c, 0x51, 0x82, 0xc4, 0xd6, 0xdb, 0x69, 0xcb, 0xb2, 0x06, 0x63, 0x32,
    0xf8, 0x83, 0x89, 0x21, 0xc9, 0xd3, 0xa8, 0x42, 0xa9, 0x13, 0xbe, 0x3f, 0x08, 0x70, 0xaf, 0xdc,
    0x09, 0xfe, 0x4b, 0x47, 0x4d, 0xed, 0x82, 0x11, 0x54, 0x02, 0x9e, 0x74, 0xa7, 0xe9, 0x7b, 0x4f,
    0xb8, 0x33, 0xe4, 0x92, 0x95, 0xbe, 0x0a, 0xf3, 0x2a, 0x7c, 0x34, 0x25, 0x69, 0x3c, 0x43, 0xbc,
    0xd9, 0x66, 0x7f, 0x92, 0x02, 0x0f, 0x3c, 0xeb, 0x2e, 0x86, 0xed, 0xa9, 0x32, 0x3f, 0x76, 0x42,
    0xec, 0x0b, 0x89, 0xa3, 0xe1, 0xb8, 0x2f, 0xe8, 0xb5, 0xe3, 0x7d, 0x2f, 0xf1, 0xc7, 0x53, 0xf1,
    0x8d, 0x40, 0xfc, 0xbe, 0x06, 0x4f, 0x0a, 0xf2, 0xeb, 0xe9, 0x7a, 0xbd, 0xa0, 0x67, 0xa4, 0x01,
];

/// 1024-bit (`128`-byte) Intermediate CA RSA modulus (`e = 65537`).
const TEST_INTERMEDIATE_RSA1024_MODULUS: [u8; 128] = [
    0xa2, 0x0e, 0x2a, 0x5c, 0x17, 0xe1, 0x25, 0xdc, 0xf4, 0x22, 0x05, 0x0a, 0x1a, 0xde, 0x81, 0xda,
    0x67, 0x8f, 0xe4, 0x1a, 0x71, 0xc5, 0xb5, 0x3c, 0xe8, 0xea, 0x0e, 0x98, 0x86, 0xa2, 0xaf, 0xf3,
    0x04, 0x69, 0x31, 0xb8, 0x40, 0xf8, 0xd1, 0x2a, 0x11, 0x13, 0x50, 0xcd, 0x1b, 0x16, 0x30, 0x07,
    0x1f, 0xf1, 0x35, 0x15, 0xc0, 0x98, 0x3a, 0x11, 0xf6, 0xfb, 0x06, 0x49, 0x71, 0x84, 0xa3, 0xf6,
    0x79, 0xfe, 0xc6, 0xb2, 0xaa, 0xaf, 0xa3, 0xaa, 0x4f, 0xfd, 0x18, 0x9b, 0x40, 0xe5, 0xef, 0x7e,
    0xf3, 0xfc, 0x2b, 0x5a, 0xcb, 0x62, 0xf5, 0x46, 0xe5, 0x44, 0xbf, 0xf2, 0x47, 0x5b, 0xb0, 0x27,
    0xe7, 0x06, 0xe4, 0xe4, 0x13, 0x7a, 0x61, 0xac, 0xc2, 0x48, 0xc9, 0x20, 0x1b, 0x83, 0xc9, 0x2e,
    0x5d, 0x43, 0x69, 0x00, 0xeb, 0x81, 0xbf, 0x55, 0xc8, 0xb8, 0xf0, 0x52, 0x67, 0x49, 0xe3, 0xfb,
];

/// Private exponent `d` for [`TEST_INTERMEDIATE_RSA1024_MODULUS`].
const TEST_INTERMEDIATE_RSA1024_PRIV_D: [u8; 128] = [
    0x4e, 0x1e, 0x55, 0xfd, 0x1e, 0xe5, 0xc1, 0xc2, 0xc9, 0x4c, 0xbc, 0xf1, 0x2a, 0x12, 0xa8, 0xb6,
    0x07, 0xc6, 0x2d, 0x47, 0x32, 0x21, 0x04, 0x44, 0xe0, 0x62, 0x33, 0xb7, 0x02, 0xef, 0xd9, 0xb1,
    0x64, 0x26, 0xf1, 0x78, 0xc8, 0x99, 0x28, 0xfb, 0x06, 0x50, 0x31, 0x5b, 0x2d, 0xfb, 0x7c, 0x1b,
    0x73, 0x22, 0x6b, 0x5c, 0x99, 0x02, 0xc8, 0xbb, 0x70, 0x3b, 0x81, 0xc4, 0x55, 0x9c, 0x83, 0x0c,
    0xc1, 0x45, 0xca, 0xcd, 0x72, 0xa3, 0xfa, 0x58, 0x0d, 0x61, 0x59, 0x57, 0x8b, 0x5b, 0xbc, 0x3c,
    0x64, 0x87, 0x70, 0xa6, 0x66, 0x07, 0xae, 0xf4, 0xd0, 0xbd, 0x82, 0x9c, 0xad, 0x22, 0x11, 0x9c,
    0xaf, 0xde, 0x49, 0x31, 0xc1, 0x0b, 0x2c, 0xb8, 0x4c, 0xa9, 0xcd, 0xf0, 0xfb, 0xc4, 0x50, 0x47,
    0x0d, 0x0b, 0xb8, 0x5f, 0xe3, 0xa4, 0x95, 0xa6, 0x1c, 0x8d, 0x96, 0xb2, 0x5b, 0x37, 0x71, 0x01,
];

fn write_asn1_len(len: usize, out: &mut [u8]) -> usize {
    if len < 0x80 {
        out[0] = len as u8;
        1
    } else if len <= 0xff {
        out[0] = 0x81;
        out[1] = len as u8;
        2
    } else {
        out[0] = 0x82;
        out[1] = ((len >> 8) & 0xff) as u8;
        out[2] = (len & 0xff) as u8;
        3
    }
}

fn encode_rsa_spki(modulus: &[u8], out: &mut [u8]) -> usize {
    let mut rsa_pk_seq = [0u8; 320];
    let mut rp = 0usize;
    rsa_pk_seq[rp] = 0x02;
    rp += 1;
    let mod_with_zero = (modulus[0] & 0x80) != 0;
    let mod_int_len = modulus.len() + usize::from(mod_with_zero);
    rp += write_asn1_len(mod_int_len, &mut rsa_pk_seq[rp..]);
    if mod_with_zero {
        rsa_pk_seq[rp] = 0x00;
        rp += 1;
    }
    rsa_pk_seq[rp..rp + modulus.len()].copy_from_slice(modulus);
    rp += modulus.len();
    rsa_pk_seq[rp..rp + 5].copy_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
    rp += 5;

    let mut bit_payload = [0u8; 328];
    bit_payload[0] = 0x00;
    bit_payload[1] = 0x30;
    let seq_hdr = write_asn1_len(rp, &mut bit_payload[2..]);
    bit_payload[2 + seq_hdr..2 + seq_hdr + rp].copy_from_slice(&rsa_pk_seq[..rp]);
    let bit_len = 2 + seq_hdr + rp;

    let alg_id: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let mut body = [0u8; 360];
    body[..alg_id.len()].copy_from_slice(&alg_id);
    let mut bp = alg_id.len();
    body[bp] = 0x03;
    bp += 1;
    bp += write_asn1_len(bit_len, &mut body[bp..]);
    body[bp..bp + bit_len].copy_from_slice(&bit_payload[..bit_len]);
    bp += bit_len;

    out[0] = 0x30;
    let hdr = 1 + write_asn1_len(bp, &mut out[1..]);
    out[hdr..hdr + bp].copy_from_slice(&body[..bp]);
    hdr + bp
}

fn encode_rdn_name(cn: &[u8], out: &mut [u8]) -> usize {
    let atv_len = 5 + 2 + cn.len();
    let set_len = 2 + atv_len;
    let seq_len = 2 + set_len;
    out[0..2].copy_from_slice(&[0x30, seq_len as u8]);
    out[2..4].copy_from_slice(&[0x31, set_len as u8]);
    out[4..6].copy_from_slice(&[0x30, atv_len as u8]);
    out[6..11].copy_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03]);
    out[11] = 0x0c;
    out[12] = cn.len() as u8;
    out[13..13 + cn.len()].copy_from_slice(cn);
    2 + seq_len
}

struct RsaCertSpec<'a> {
    issuer_cn: &'a [u8],
    common_name: &'a [u8],
    san_dns: Option<&'a [u8]>,
    basic_constraints_ca: Option<(bool, Option<u8>)>,
    extra_ext_bytes: &'a [u8],
    subject_modulus: &'a [u8],
    issuer_modulus: &'a [u8],
    issuer_priv_d: &'a [u8],
}

fn encode_v3_extensions_block(spec: &RsaCertSpec<'_>, out: &mut [u8]) -> usize {
    let mut exts_buf = [0u8; 256];
    let mut ep = 0usize;
    if let Some(san) = spec.san_dns {
        let gn_len = 2 + san.len();
        let oct_len = 2 + gn_len;
        let ext_seq_len = 5 + 2 + oct_len;
        exts_buf[ep..ep + 2].copy_from_slice(&[0x30, ext_seq_len as u8]);
        ep += 2;
        exts_buf[ep..ep + 5].copy_from_slice(&[0x06, 0x03, 0x55, 0x1d, 0x11]);
        ep += 5;
        exts_buf[ep..ep + 2].copy_from_slice(&[0x04, oct_len as u8]);
        ep += 2;
        exts_buf[ep..ep + 2].copy_from_slice(&[0x30, gn_len as u8]);
        ep += 2;
        exts_buf[ep..ep + 2].copy_from_slice(&[0x82, san.len() as u8]);
        ep += 2;
        exts_buf[ep..ep + san.len()].copy_from_slice(san);
        ep += san.len();
    }
    if let Some((is_ca, path_len_opt)) = spec.basic_constraints_ca {
        let mut bc_inner = [0u8; 8];
        let mut bi = 0usize;
        bc_inner[bi..bi + 3].copy_from_slice(&[0x01, 0x01, if is_ca { 0xff } else { 0x00 }]);
        bi += 3;
        if let Some(pl) = path_len_opt {
            bc_inner[bi..bi + 3].copy_from_slice(&[0x02, 0x01, pl]);
            bi += 3;
        }
        let oct_len = 2 + bi;
        let ext_seq_len = 5 + 3 + 2 + oct_len;
        exts_buf[ep..ep + 2].copy_from_slice(&[0x30, ext_seq_len as u8]);
        ep += 2;
        exts_buf[ep..ep + 8].copy_from_slice(&[0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff]);
        ep += 8;
        exts_buf[ep..ep + 2].copy_from_slice(&[0x04, oct_len as u8]);
        ep += 2;
        exts_buf[ep..ep + 2].copy_from_slice(&[0x30, bi as u8]);
        ep += 2;
        exts_buf[ep..ep + bi].copy_from_slice(&bc_inner[..bi]);
        ep += bi;
    }
    if !spec.extra_ext_bytes.is_empty() {
        exts_buf[ep..ep + spec.extra_ext_bytes.len()].copy_from_slice(spec.extra_ext_bytes);
        ep += spec.extra_ext_bytes.len();
    }
    if ep == 0 {
        return 0;
    }
    let mut seq_wrapped = [0u8; 264];
    seq_wrapped[0] = 0x30;
    let sh = 1 + write_asn1_len(ep, &mut seq_wrapped[1..]);
    seq_wrapped[sh..sh + ep].copy_from_slice(&exts_buf[..ep]);
    let seq_total = sh + ep;
    out[0] = 0xa3;
    let ah = 1 + write_asn1_len(seq_total, &mut out[1..]);
    out[ah..ah + seq_total].copy_from_slice(&seq_wrapped[..seq_total]);
    ah + seq_total
}

/// Builds a standards-compliant RFC 5280 ASN.1 DER X.509 v3 Certificate signed with
/// `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`) by `(issuer_modulus, issuer_priv_d)`.
fn build_rfc5280_rsa_cert(spec: &RsaCertSpec<'_>, out: &mut [u8]) -> (usize, usize) {
    let sig_alg: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    let mut tbs_body = [0u8; 896];
    let mut tp = 0usize;

    tbs_body[tp..tp + 8].copy_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01]);
    tp += 8;
    tbs_body[tp..tp + sig_alg.len()].copy_from_slice(&sig_alg);
    tp += sig_alg.len();

    tp += encode_rdn_name(spec.issuer_cn, &mut tbs_body[tp..]);
    let validity_der: [u8; 32] = [
        0x30, 0x1e, 0x17, 0x0d, b'2', b'4', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z', 0x17, 0x0d, b'3', b'5', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
        b'0', b'Z',
    ];
    tbs_body[tp..tp + validity_der.len()].copy_from_slice(&validity_der);
    tp += validity_der.len();
    tp += encode_rdn_name(spec.common_name, &mut tbs_body[tp..]);
    tp += encode_rsa_spki(spec.subject_modulus, &mut tbs_body[tp..]);
    tp += encode_v3_extensions_block(spec, &mut tbs_body[tp..]);

    let mut tbs_der = [0u8; 912];
    tbs_der[0] = 0x30;
    let tbs_hdr_len = 1 + write_asn1_len(tp, &mut tbs_der[1..]);
    tbs_der[tbs_hdr_len..tbs_hdr_len + tp].copy_from_slice(&tbs_body[..tp]);
    let tbs_total_len = tbs_hdr_len + tp;

    let tbs_hash = Sha256::digest(&tbs_der[..tbs_total_len]);
    let mut ca_sig = [0u8; MAX_RSA_BYTES];
    let sig_len = spec.issuer_modulus.len();
    assert!(rsa_sign_sha256(
        spec.issuer_modulus,
        spec.issuer_priv_d,
        &tbs_hash,
        &mut ca_sig[..sig_len],
    ));

    let sig_alg: [u8; 15] = [
        0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
    ];
    let mut sig_bit_hdr = [0u8; 5];
    sig_bit_hdr[0] = 0x03;
    let bit_hdr_len = 1 + write_asn1_len(1 + sig_len, &mut sig_bit_hdr[1..]);
    sig_bit_hdr[bit_hdr_len] = 0x00;
    let total_bit_hdr = bit_hdr_len + 1;

    let outer_body_len = tbs_total_len + sig_alg.len() + total_bit_hdr + sig_len;
    out[0] = 0x30;
    let outer_hdr_len = 1 + write_asn1_len(outer_body_len, &mut out[1..]);
    let mut p = outer_hdr_len;
    out[p..p + tbs_total_len].copy_from_slice(&tbs_der[..tbs_total_len]);
    p += tbs_total_len;
    out[p..p + sig_alg.len()].copy_from_slice(&sig_alg);
    p += sig_alg.len();
    out[p..p + total_bit_hdr].copy_from_slice(&sig_bit_hdr[..total_bit_hdr]);
    p += total_bit_hdr;
    let sig_offset = p;
    out[p..p + sig_len].copy_from_slice(&ca_sig[..sig_len]);
    p += sig_len;
    (p, sig_offset)
}

fn encode_tls13_certificate_msg(certs: &[&[u8]], out: &mut [u8]) -> (usize, usize) {
    let mut list_len = 0usize;
    for c in certs {
        list_len += 3 + c.len() + 2;
    }
    let body_len = 1 + 3 + list_len;
    out[0] = 0x0b;
    out[1] = ((body_len >> 16) & 0xff) as u8;
    out[2] = ((body_len >> 8) & 0xff) as u8;
    out[3] = (body_len & 0xff) as u8;
    out[4] = 0x00; // certificate_request_context = ""
    out[5] = ((list_len >> 16) & 0xff) as u8;
    out[6] = ((list_len >> 8) & 0xff) as u8;
    out[7] = (list_len & 0xff) as u8;
    let mut p = 8usize;
    let mut first_cert_off = 0usize;
    for (idx, c) in certs.iter().enumerate() {
        out[p] = ((c.len() >> 16) & 0xff) as u8;
        out[p + 1] = ((c.len() >> 8) & 0xff) as u8;
        out[p + 2] = (c.len() & 0xff) as u8;
        p += 3;
        if idx == 0 {
            first_cert_off = p;
        }
        out[p..p + c.len()].copy_from_slice(c);
        p += c.len();
        out[p..p + 2].copy_from_slice(&[0x00, 0x00]);
        p += 2;
    }
    (p, first_cert_off)
}

#[test]
fn test_rsa_pss_0x0804_and_pkcs1_v15_digest_info_strictness() {
    let digest = Sha256::digest(b"TLS 1.3 RFC 8446 EMSA-PSS verification vector");
    let salt = [0x42u8; 32];
    let mut pss_sig = [0u8; 128];
    assert!(rsa_pss_sign_sha256(
        &TEST_LEAF_RSA1024_MODULUS,
        &TEST_LEAF_RSA1024_PRIV_D,
        &digest,
        &salt,
        &mut pss_sig,
    ));
    assert!(rsa_pss_verify_sha256(
        &TEST_LEAF_RSA1024_MODULUS,
        65537,
        &digest,
        &pss_sig,
    ));

    // Different salt produces a distinct valid PSS signature
    let salt2 = [0x99u8; 32];
    let mut pss_sig2 = [0u8; 128];
    assert!(rsa_pss_sign_sha256(
        &TEST_LEAF_RSA1024_MODULUS,
        &TEST_LEAF_RSA1024_PRIV_D,
        &digest,
        &salt2,
        &mut pss_sig2,
    ));
    assert_ne!(pss_sig, pss_sig2);
    assert!(rsa_pss_verify_sha256(
        &TEST_LEAF_RSA1024_MODULUS,
        65537,
        &digest,
        &pss_sig2,
    ));

    // Tampered PSS signature or tampered digest must fail
    let mut bad_pss = pss_sig;
    bad_pss[63] ^= 0x01;
    assert!(!rsa_pss_verify_sha256(
        &TEST_LEAF_RSA1024_MODULUS,
        65537,
        &digest,
        &bad_pss,
    ));

    // PKCS#1 v1.5 signature WITHOUT DigestInfo ASN.1 prefix (bare 32-byte hash) MUST be rejected!
    let mut bare_em = [0u8; 64];
    bare_em[0] = 0x00;
    bare_em[1] = 0x01;
    let ps_len = 64 - 3 - 32;
    bare_em[2..2 + ps_len].fill(0xff);
    bare_em[2 + ps_len] = 0x00;
    bare_em[3 + ps_len..64].copy_from_slice(&digest);
    let mut bare_sig = [0u8; 64];
    assert!(mod_pow_bytes_be(
        &bare_em,
        &TEST_ROOT_CA_PRIV_D,
        &PINNED_ROOT_CA_MODULUS,
        &mut bare_sig,
    ));
    assert!(
        !rsa_verify_sha256(
            &PINNED_ROOT_CA_MODULUS,
            PINNED_ROOT_CA_EXP,
            &digest,
            &bare_sig
        ),
        "PKCS#1 v1.5 signature missing SHA-256 DigestInfo prefix must be rejected"
    );
}

#[test]
fn test_extract_x509_rsa_pubkey_no_silent_fallback_and_san_ext_end_clamp() {
    // Non-RSA DER (e.g. ECDSA SPKI) must return None instead of PINNED_ROOT_CA_MODULUS!
    assert_eq!(extract_x509_rsa_pubkey(&AMAZON_ROOT_CA_3_SPKI_DER), None);
    assert_eq!(
        extract_x509_rsa_pubkey(&GLOBALSIGN_ECC_ROOT_R4_SPKI_DER),
        None
    );

    // Valid RSA SPKI and TRUSTED_ROOT_CA_DER extract cleanly
    let (r_mod, r_exp) = extract_x509_rsa_pubkey(&TRUSTED_ROOT_CA_DER).unwrap();
    assert_eq!(r_mod, &PINNED_ROOT_CA_MODULUS[..]);
    assert_eq!(r_exp, PINNED_ROOT_CA_EXP);
    let (dc_mod, dc_exp) = extract_x509_rsa_pubkey(&DIGICERT_GLOBAL_ROOT_G2_SPKI_DER).unwrap();
    assert_eq!(dc_mod.len(), 256);
    assert_eq!(dc_exp, 65537);

    // Inject a fake [0x82, len, "evil.example.com"] OUTSIDE the SAN OCTET STRING ext_end:
    // verify_x509_der_hostname MUST clamp to ext_end and reject "evil.example.com"!
    let forged_trailing_ext: [u8; 27] = [
        0x30, 0x19, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x12, 0x82, 0x10, b'e', b'v', b'i', b'l',
        b'.', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
    ];
    let mut cert_der = [0u8; 1024];
    let (cert_len, _) = build_rfc5280_rsa_cert(
        &RsaCertSpec {
            issuer_cn: b"HR-OS Test Root CA",
            common_name: b"evil.example.com",
            san_dns: Some(b"*.example.org"),
            basic_constraints_ca: None,
            extra_ext_bytes: &forged_trailing_ext,
            subject_modulus: &TEST_LEAF_RSA1024_MODULUS,
            issuer_modulus: &PINNED_ROOT_CA_MODULUS,
            issuer_priv_d: &TEST_ROOT_CA_PRIV_D,
        },
        &mut cert_der,
    );
    assert!(verify_x509_der_hostname(
        &cert_der[..cert_len],
        b"docs.example.org"
    ));
    assert!(
        !verify_x509_der_hostname(&cert_der[..cert_len], b"evil.example.com"),
        "forged 0x82 outside SAN ext_end and CN when SAN is present must not match"
    );
}

struct BuiltPssFlight {
    flight: [u8; 3072],
    fp: usize,
    after_cv_off: usize,
    fin_vd_off: usize,
    cv_sig_off: usize,
    ee_msg: [u8; 6],
}

fn build_test_tls13_pss_flight(
    running_ch_sh: Sha256,
    server_hts: &[u8; 32],
    certs: &[&[u8]],
) -> BuiltPssFlight {
    let mut server_fin_key = [0u8; 32];
    hkdf_expand_label(server_hts, b"finished", &[], &mut server_fin_key);

    let mut flight = [0u8; 3072];
    let mut fp = 0usize;
    let ee_msg: [u8; 6] = [0x08, 0x00, 0x00, 0x02, 0x00, 0x00];
    flight[fp..fp + ee_msg.len()].copy_from_slice(&ee_msg);
    fp += ee_msg.len();

    let (cert_msg_len, _) = encode_tls13_certificate_msg(certs, &mut flight[fp..]);
    fp += cert_msg_len;

    let mut th_upto_cert = running_ch_sh;
    th_upto_cert.update(&flight[..fp]);
    let cv_digest = compute_tls13_certificate_verify_digest(&th_upto_cert.finalize());
    let mut cv_sig = [0u8; 128];
    assert!(rsa_pss_sign_sha256(
        &TEST_LEAF_RSA1024_MODULUS,
        &TEST_LEAF_RSA1024_PRIV_D,
        &cv_digest,
        &[0x77u8; 32],
        &mut cv_sig,
    ));
    let cv_body_len = 4 + cv_sig.len();
    flight[fp..fp + 4].copy_from_slice(&[
        0x0f,
        0x00,
        ((cv_body_len >> 8) & 0xff) as u8,
        (cv_body_len & 0xff) as u8,
    ]);
    fp += 4;
    flight[fp..fp + 2].copy_from_slice(&[0x08, 0x04]);
    flight[fp + 2..fp + 4].copy_from_slice(&(cv_sig.len() as u16).to_be_bytes());
    fp += 4;
    let cv_sig_off = fp;
    flight[fp..fp + cv_sig.len()].copy_from_slice(&cv_sig);
    fp += cv_sig.len();

    let after_cv_off = fp;
    let mut th_upto_cv = running_ch_sh;
    th_upto_cv.update(&flight[..after_cv_off]);
    let server_vd = hmac_sha256(&server_fin_key, &th_upto_cv.finalize());
    flight[fp..fp + 4].copy_from_slice(&[0x14, 0x00, 0x00, 32]);
    fp += 4;
    let fin_vd_off = fp;
    flight[fp..fp + 32].copy_from_slice(&server_vd);
    fp += 32;

    BuiltPssFlight {
        flight,
        fp,
        after_cv_off,
        fin_vd_off,
        cv_sig_off,
        ee_msg,
    }
}

#[test]
fn test_x509_intermediate_chain_and_basic_constraints_isolation() {
    let test_root_pk = X509PublicKey::Rsa {
        modulus: &PINNED_ROOT_CA_MODULUS,
        exponent: PINNED_ROOT_CA_EXP,
    };

    let mut inter_ca_der = [0u8; 1024];
    let (inter_len, _) = build_rfc5280_rsa_cert(
        &RsaCertSpec {
            issuer_cn: b"HR-OS Test Root CA",
            common_name: b"HR-OS Test Intermediate R3",
            san_dns: None,
            basic_constraints_ca: Some((true, Some(0))),
            extra_ext_bytes: &[],
            subject_modulus: &TEST_INTERMEDIATE_RSA1024_MODULUS,
            issuer_modulus: &PINNED_ROOT_CA_MODULUS,
            issuer_priv_d: &TEST_ROOT_CA_PRIV_D,
        },
        &mut inter_ca_der,
    );

    let mut leaf_der = [0u8; 1024];
    let (leaf_len, _) = build_rfc5280_rsa_cert(
        &RsaCertSpec {
            issuer_cn: b"HR-OS Test Intermediate R3",
            common_name: b"Wiki",
            san_dns: Some(b"*.example.org"),
            basic_constraints_ca: Some((false, None)),
            extra_ext_bytes: &[],
            subject_modulus: &TEST_LEAF_RSA1024_MODULUS,
            issuer_modulus: &TEST_INTERMEDIATE_RSA1024_MODULUS,
            issuer_priv_d: &TEST_INTERMEDIATE_RSA1024_PRIV_D,
        },
        &mut leaf_der,
    );

    assert!(x509_has_ca_basic_constraints(&inter_ca_der[..inter_len]));
    assert!(!x509_has_ca_basic_constraints(&leaf_der[..leaf_len]));
    assert!(
        !verify_x509_certificate_chain(&[&leaf_der[..leaf_len], &inter_ca_der[..inter_len]], None),
        "default WebPKI store must reject test 512-bit CA"
    );
    assert!(verify_x509_certificate_chain(
        &[&leaf_der[..leaf_len], &inter_ca_der[..inter_len]],
        Some(&test_root_pk),
    ));

    let mut non_ca_inter = [0u8; 1024];
    let (non_ca_len, _) = build_rfc5280_rsa_cert(
        &RsaCertSpec {
            issuer_cn: b"HR-OS Test Root CA",
            common_name: b"HR-OS Test Intermediate R3",
            san_dns: None,
            basic_constraints_ca: Some((false, None)),
            extra_ext_bytes: &[],
            subject_modulus: &TEST_INTERMEDIATE_RSA1024_MODULUS,
            issuer_modulus: &PINNED_ROOT_CA_MODULUS,
            issuer_priv_d: &TEST_ROOT_CA_PRIV_D,
        },
        &mut non_ca_inter,
    );
    assert!(!verify_x509_certificate_chain(
        &[&leaf_der[..leaf_len], &non_ca_inter[..non_ca_len]],
        Some(&test_root_pk),
    ));
}

#[test]
fn test_x509_intermediate_chain_running_transcript_pss_and_server_finished_hmac() {
    let test_root_pk = X509PublicKey::Rsa {
        modulus: &PINNED_ROOT_CA_MODULUS,
        exponent: PINNED_ROOT_CA_EXP,
    };
    let mut inter_ca_der = [0u8; 1024];
    let (inter_len, _) = build_rfc5280_rsa_cert(
        &RsaCertSpec {
            issuer_cn: b"HR-OS Test Root CA",
            common_name: b"HR-OS Test Intermediate R3",
            san_dns: None,
            basic_constraints_ca: Some((true, Some(0))),
            extra_ext_bytes: &[],
            subject_modulus: &TEST_INTERMEDIATE_RSA1024_MODULUS,
            issuer_modulus: &PINNED_ROOT_CA_MODULUS,
            issuer_priv_d: &TEST_ROOT_CA_PRIV_D,
        },
        &mut inter_ca_der,
    );
    let mut leaf_der = [0u8; 1024];
    let (leaf_len, _) = build_rfc5280_rsa_cert(
        &RsaCertSpec {
            issuer_cn: b"HR-OS Test Intermediate R3",
            common_name: b"Wiki",
            san_dns: Some(b"*.example.org"),
            basic_constraints_ca: Some((false, None)),
            extra_ext_bytes: &[],
            subject_modulus: &TEST_LEAF_RSA1024_MODULUS,
            issuer_modulus: &TEST_INTERMEDIATE_RSA1024_MODULUS,
            issuer_priv_d: &TEST_INTERMEDIATE_RSA1024_PRIV_D,
        },
        &mut leaf_der,
    );

    let client_hello_msg: [u8; 10] = [0x01, 0x00, 0x00, 0x06, 0x03, 0x03, 0xaa, 0xbb, 0xcc, 0xdd];
    let server_hello_msg: [u8; 10] = [0x02, 0x00, 0x00, 0x06, 0x03, 0x03, 0x11, 0x22, 0x33, 0x44];
    let mut running_ch_sh = Sha256::new();
    running_ch_sh.update(&client_hello_msg);
    running_ch_sh.update(&server_hello_msg);
    let server_hts = [0x5au8; 32];
    let bf = build_test_tls13_pss_flight(
        running_ch_sh,
        &server_hts,
        &[&leaf_der[..leaf_len], &inter_ca_der[..inter_len]],
    );
    let (flight, fp) = (bf.flight, bf.fp);

    // Valid full flight succeeds with chain_len == 2 when anchored to explicit test CA,
    // and fails with Err(-3) against production default WebPKI roots!
    assert_eq!(
        verify_tls13_server_handshake_flight(
            running_ch_sh,
            &server_hts,
            &flight[..fp],
            b"docs.example.org",
            None,
        ),
        Err(-3)
    );
    let (final_th, chain_count) = verify_tls13_server_handshake_flight(
        running_ch_sh,
        &server_hts,
        &flight[..fp],
        b"docs.example.org",
        Some(&test_root_pk),
    )
    .expect("valid TLS 1.3 chain + PSS + Finished must verify");
    assert_eq!(chain_count, 2);

    let mut expected_final_th = running_ch_sh;
    expected_final_th.update(&flight[..fp]);
    assert_eq!(final_th.finalize(), expected_final_th.finalize());

    // Multi-record fragmented reassembly (split every 73 bytes) must also verify identically
    let mut state_frag = Tls13ServerHandshakeState::new(running_ch_sh, Some(&server_hts));
    let mut reasm = [0u8; 4096];
    let mut reasm_len = 0usize;
    for chunk in flight[..fp].chunks(73) {
        state_frag
            .feed_decrypted_handshake_chunk(
                &mut reasm,
                &mut reasm_len,
                chunk,
                b"docs.example.org",
                Some(&test_root_pk),
            )
            .expect("fragmented chunk must succeed");
    }
    assert!(
        state_frag.saw_certificate && state_frag.saw_cert_verify && state_frag.saw_server_finished
    );

    assert_tampered_pss_flight_rejections(running_ch_sh, &server_hts, &bf, &test_root_pk);
}

fn assert_tampered_pss_flight_rejections(
    running_ch_sh: Sha256,
    server_hts: &[u8; 32],
    bf: &BuiltPssFlight,
    test_root_pk: &X509PublicKey<'_>,
) {
    let mut wrong_ch = Sha256::new();
    wrong_ch.update(b"different client hello");
    assert_eq!(
        verify_tls13_server_handshake_flight(
            wrong_ch,
            server_hts,
            &bf.flight[..bf.fp],
            b"docs.example.org",
            Some(test_root_pk),
        ),
        Err(-2)
    );
    assert_eq!(
        verify_tls13_server_handshake_flight(
            running_ch_sh,
            server_hts,
            &bf.flight[..bf.after_cv_off],
            b"docs.example.org",
            Some(test_root_pk),
        ),
        Err(-4)
    );
    let mut bad_fin = bf.flight;
    bad_fin[bf.fin_vd_off + 31] ^= 0x01;
    assert_eq!(
        verify_tls13_server_handshake_flight(
            running_ch_sh,
            server_hts,
            &bad_fin[..bf.fp],
            b"docs.example.org",
            Some(test_root_pk),
        ),
        Err(-4)
    );
    let mut bad_cv = bf.flight;
    bad_cv[bf.cv_sig_off + 10] ^= 0x80;
    assert_eq!(
        verify_tls13_server_handshake_flight(
            running_ch_sh,
            server_hts,
            &bad_cv[..bf.fp],
            b"docs.example.org",
            Some(test_root_pk),
        ),
        Err(-2)
    );
    assert_eq!(
        verify_tls13_certificate_and_verify_msgs(&bf.ee_msg, b"docs.example.org"),
        Err(-2)
    );
}

#[test]
fn test_rfc5280_critical_extensions_der_bool_and_gzip_zero_crc_enforced() {
    let root_pk = X509PublicKey::Rsa {
        modulus: &PINNED_ROOT_CA_MODULUS,
        exponent: 65537,
    };

    // 1. Critical unhandled extensions (NameConstraints 2.5.29.30, PolicyConstraints 2.5.29.36,
    //    InhibitAnyPolicy 2.5.29.54) and non-canonical DER booleans (0x01) must be rejected!
    for bad_ext in [
        // NameConstraints (2.5.29.30 = 55 1d 1e), critical = TRUE (0xFF)
        &[
            0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x1e, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
        ][..],
        // PolicyConstraints (2.5.29.36 = 55 1d 24), critical = TRUE (0xFF)
        &[
            0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x24, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
        ][..],
        // InhibitAnyPolicy (2.5.29.54 = 55 1d 36), critical = TRUE (0xFF)
        &[
            0x30, 0x0d, 0x06, 0x03, 0x55, 0x1d, 0x36, 0x01, 0x01, 0xff, 0x04, 0x03, 0x02, 0x01,
            0x00,
        ][..],
        // Non-canonical DER BOOLEAN (0x01 instead of 0xFF) on non-critical/known extension
        &[
            0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x01, 0x01, 0x01, 0x04, 0x02, 0x04, 0x00,
        ][..],
    ] {
        let mut cert_buf = [0u8; 1280];
        let (cert_len, _) = build_rfc5280_rsa_cert(
            &RsaCertSpec {
                issuer_cn: b"HR-OS Root CA",
                common_name: b"docs.example.org",
                san_dns: Some(b"docs.example.org"),
                basic_constraints_ca: Some((false, None)),
                extra_ext_bytes: bad_ext,
                subject_modulus: &TEST_LEAF_RSA1024_MODULUS,
                issuer_modulus: &PINNED_ROOT_CA_MODULUS,
                issuer_priv_d: &TEST_ROOT_CA_PRIV_D,
            },
            &mut cert_buf,
        );
        let chain = [&cert_buf[..cert_len]];
        assert!(
            !verify_x509_certificate_chain_at(&chain, Some(&root_pk), Some(1_750_000_000),),
            "Must reject unhandled critical extension or non-canonical DER BOOLEAN"
        );
    }

    // Non-critical informational extension (SubjectKeyIdentifier 2.5.29.14, critical=FALSE) still passes
    let ok_noncrit_ext: [u8; 14] = [
        0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x01, 0x01, 0x00, 0x04, 0x02, 0x04, 0x00,
    ];
    let mut ok_cert = [0u8; 1280];
    let (ok_len, _) = build_rfc5280_rsa_cert(
        &RsaCertSpec {
            issuer_cn: b"HR-OS Root CA",
            common_name: b"docs.example.org",
            san_dns: Some(b"docs.example.org"),
            basic_constraints_ca: Some((false, None)),
            extra_ext_bytes: &ok_noncrit_ext,
            subject_modulus: &TEST_LEAF_RSA1024_MODULUS,
            issuer_modulus: &PINNED_ROOT_CA_MODULUS,
            issuer_priv_d: &TEST_ROOT_CA_PRIV_D,
        },
        &mut ok_cert,
    );
    assert!(verify_x509_certificate_chain_at(
        &[&ok_cert[..ok_len]],
        Some(&root_pk),
        Some(1_750_000_000),
    ));

    // 2. GZIP trailer with forged expected_crc == 0 on non-empty payload must be rejected!
    let mut forged_gzip = [0u8; 28];
    forged_gzip[..10].copy_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0, 0xff]);
    // Stored DEFLATE block for b"HR-OS" (10 bytes)
    forged_gzip[10..20]
        .copy_from_slice(&[0x01, 0x05, 0x00, 0xfa, 0xff, b'H', b'R', b'-', b'O', b'S']);
    // Forged CRC32 = 0x00000000, ISIZE = 5
    forged_gzip[20..24].copy_from_slice(&0u32.to_le_bytes());
    forged_gzip[24..28].copy_from_slice(&5u32.to_le_bytes());
    let mut dec_out = [0u8; 32];
    assert!(
        decompress_http_encoded_body(&forged_gzip, &mut dec_out).is_none(),
        "GZIP expected_crc == 0 must not bypass CRC32 verification!"
    );

    // Genuine CRC32 passes
    let real_crc = crc32_ieee(b"HR-OS");
    forged_gzip[20..24].copy_from_slice(&real_crc.to_le_bytes());
    assert_eq!(
        decompress_http_encoded_body(&forged_gzip, &mut dec_out),
        Some(5)
    );
    assert_eq!(&dec_out[..5], b"HR-OS");
}
