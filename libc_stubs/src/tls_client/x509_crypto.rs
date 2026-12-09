//! X.509 ASN.1 DER certificate chain, `Validity` window, `BasicConstraints`, `KeyUsage`,
//! `ExtendedKeyUsage`, and SAN-only hostname verification, plus stateful TLS 1.3
//! `CertificateVerify` (`0x0804` EMSA-PSS & `0x0403` ECDSA P-256) and Server `Finished` HMAC.

use super::{
    x509_asn1::{
        dns_san_matches_hostname, parse_pkcs1_rsa_pubkey_der, parse_spki_rsa_pubkey,
        parse_tbs_certificate, parse_validated_sig_alg_id, parse_x509_extensions, read_der_tlv,
        read_exact_der_tlv, san_matches_target_host, san_satisfies_name_constraints,
        ParsedNameConstraints, ValidatedX509SigAlg, KEY_USAGE_DIGITAL_SIGNATURE,
        KEY_USAGE_KEY_CERT_SIGN,
    },
    *,
};

/// Maximum number of certificates accepted in a TLS 1.3 `Certificate` (`0x0b`) chain.
pub const MAX_CERT_CHAIN_LEN: usize = 8;

/// Minimum plausible wall-clock Unix epoch (`2023-11-14T22:13:20Z`) for enforcing RTC time.
pub const MIN_REALISTIC_RTC_UNIX_EPOCH: i64 = 1_700_000_000;

/// Queries the current wall-clock Unix epoch via `libc_stubs::time::time`, returning `Some(now)`
/// whenever the RTC / TSC epoch is calibrated (`>= MIN_REALISTIC_RTC_UNIX_EPOCH`).
#[inline]
pub fn current_x509_validation_unix_time() -> Option<i64> {
    let secs = unsafe { crate::time::time(core::ptr::null_mut()) };
    (secs >= MIN_REALISTIC_RTC_UNIX_EPOCH).then_some(secs)
}

/// Extracts `(tbsCertificate_full_der, signatureAlgorithm_full_der, signatureValue_bytes)`
/// from a strict ASN.1 DER X.509 `Certificate`.
pub fn extract_x509_tbs_alg_and_sig(cert_der: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let cert_inner = read_exact_der_tlv(cert_der, 0x30)?;
    let tbs_tlv = read_der_tlv(cert_inner, 0)?;
    if tbs_tlv.tag != 0x30 {
        return None;
    }
    let alg_tlv = read_der_tlv(cert_inner, tbs_tlv.next_pos)?;
    if alg_tlv.tag != 0x30 {
        return None;
    }
    let sig_tlv = read_der_tlv(cert_inner, alg_tlv.next_pos)?;
    if sig_tlv.tag != 0x03
        || sig_tlv.next_pos != cert_inner.len()
        || sig_tlv.value.len() < 2
        || sig_tlv.value[0] != 0x00
    {
        return None;
    }
    Some((tbs_tlv.full, alg_tlv.full, &sig_tlv.value[1..]))
}

/// Extracts `(tbsCertificate_full_der, signatureValue_bytes)` from an X.509 DER `Certificate`.
pub fn extract_x509_tbs_and_sig(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (tbs, _alg, sig) = extract_x509_tbs_alg_and_sig(cert_der)?;
    Some((tbs, sig))
}

/// Extracts the RSA `(modulus_be, exponent)` strictly from:
/// 1. A standalone PKCS#1 `RSAPublicKey` DER sequence,
/// 2. A standalone X.509 `SubjectPublicKeyInfo` DER sequence, or
/// 3. An X.509 `Certificate`'s sequentially parsed `TBSCertificate.subjectPublicKeyInfo`.
pub fn extract_x509_rsa_pubkey(cert_der: &[u8]) -> Option<(&[u8], u32)> {
    if let Some(pk) = parse_pkcs1_rsa_pubkey_der(cert_der) {
        return Some(pk);
    }
    if let Some(pk) = parse_spki_rsa_pubkey(cert_der) {
        return Some(pk);
    }
    let (tbs_slice, _, _) = extract_x509_tbs_alg_and_sig(cert_der)?;
    let tbs = parse_tbs_certificate(tbs_slice)?;
    parse_spki_rsa_pubkey(tbs.spki_full)
}

/// Extracts a typed [`X509PublicKey`] (`EcdsaP256`, `EcdsaP384`, or `Rsa`) strictly from `subjectPublicKeyInfo`.
pub fn extract_x509_pubkey(cert_der: &[u8]) -> Option<X509PublicKey<'_>> {
    if let Some(sec1_uncompressed) = extract_x509_p256_pubkey(cert_der) {
        return Some(X509PublicKey::EcdsaP256 { sec1_uncompressed });
    }
    if let Some(sec1_uncompressed) = extract_x509_p384_pubkey(cert_der) {
        return Some(X509PublicKey::EcdsaP384 { sec1_uncompressed });
    }
    let (modulus, exponent) = extract_x509_rsa_pubkey(cert_der)?;
    Some(X509PublicKey::Rsa { modulus, exponent })
}

/// Discriminator for `OwnedX509PublicKey`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnedX509KeyKind {
    Rsa,
    EcdsaP256,
    EcdsaP384,
}

/// Owned `#![no_std]` X.509 public key persisted across TLS 1.3 handshake records.
#[derive(Clone, Copy)]
pub struct OwnedX509PublicKey {
    pub kind: OwnedX509KeyKind,
    pub key_bytes: [u8; MAX_RSA_BYTES],
    pub key_len: usize,
    pub rsa_exponent: u32,
}

impl OwnedX509PublicKey {
    pub fn from_pubkey(pk: &X509PublicKey<'_>) -> Option<Self> {
        match pk {
            X509PublicKey::Rsa { modulus, exponent } => {
                if modulus.is_empty() || modulus.len() > MAX_RSA_BYTES {
                    return None;
                }
                let mut key_bytes = [0u8; MAX_RSA_BYTES];
                key_bytes[..modulus.len()].copy_from_slice(modulus);
                Some(Self {
                    kind: OwnedX509KeyKind::Rsa,
                    key_bytes,
                    key_len: modulus.len(),
                    rsa_exponent: *exponent,
                })
            }
            X509PublicKey::EcdsaP256 { sec1_uncompressed } => {
                let mut key_bytes = [0u8; MAX_RSA_BYTES];
                key_bytes[..P256_SEC1_PUBKEY_LEN].copy_from_slice(sec1_uncompressed);
                Some(Self {
                    kind: OwnedX509KeyKind::EcdsaP256,
                    key_bytes,
                    key_len: P256_SEC1_PUBKEY_LEN,
                    rsa_exponent: 0,
                })
            }
            X509PublicKey::EcdsaP384 { sec1_uncompressed } => {
                let mut key_bytes = [0u8; MAX_RSA_BYTES];
                key_bytes[..P384_SEC1_PUBKEY_LEN].copy_from_slice(sec1_uncompressed);
                Some(Self {
                    kind: OwnedX509KeyKind::EcdsaP384,
                    key_bytes,
                    key_len: P384_SEC1_PUBKEY_LEN,
                    rsa_exponent: 0,
                })
            }
        }
    }

    pub fn as_pubkey(&self) -> X509PublicKey<'_> {
        match self.kind {
            OwnedX509KeyKind::Rsa => X509PublicKey::Rsa {
                modulus: &self.key_bytes[..self.key_len],
                exponent: self.rsa_exponent,
            },
            OwnedX509KeyKind::EcdsaP256 => {
                let mut sec1_uncompressed = [0u8; P256_SEC1_PUBKEY_LEN];
                sec1_uncompressed.copy_from_slice(&self.key_bytes[..P256_SEC1_PUBKEY_LEN]);
                X509PublicKey::EcdsaP256 { sec1_uncompressed }
            }
            OwnedX509KeyKind::EcdsaP384 => {
                let mut sec1_uncompressed = [0u8; P384_SEC1_PUBKEY_LEN];
                sec1_uncompressed.copy_from_slice(&self.key_bytes[..P384_SEC1_PUBKEY_LEN]);
                X509PublicKey::EcdsaP384 { sec1_uncompressed }
            }
        }
    }
}

/// Extracts X.509 v3 `BasicConstraints` (`OID 2.5.29.19`) strictly from
/// `TBSCertificate.[3] extensions`, returning `Some((is_ca, optional_path_len_constraint))`.
pub fn x509_extract_basic_constraints(cert_der: &[u8]) -> Option<(bool, Option<usize>)> {
    let (tbs_slice, _, _) = extract_x509_tbs_alg_and_sig(cert_der)?;
    let tbs = parse_tbs_certificate(tbs_slice)?;
    let ext_seq = tbs.extensions_seq_inner?;
    let exts = parse_x509_extensions(ext_seq)?;
    exts.basic_constraints
}

/// Returns `true` iff `cert_der` carries X.509 v3 `BasicConstraints` with `cA = TRUE`.
pub fn x509_has_ca_basic_constraints(cert_der: &[u8]) -> bool {
    matches!(x509_extract_basic_constraints(cert_der), Some((true, _)))
}

/// Validates an X.509 certificate's `Validity` (`notBefore <= check_epoch <= notAfter`)
/// strictly against `resolved_now_unix`, failing CLOSED when `resolved_now_unix` is `None`.
pub(crate) fn verify_x509_cert_validity_with_time(
    cert_der: &[u8],
    resolved_now_unix: Option<i64>,
) -> bool {
    let Some((tbs_slice, alg_slice, _)) = extract_x509_tbs_alg_and_sig(cert_der) else {
        return false;
    };
    let Some(tbs) = parse_tbs_certificate(tbs_slice) else {
        return false;
    };
    if tbs.sig_alg_full != alg_slice {
        return false;
    }
    let Some(check_epoch) = resolved_now_unix else {
        crate::serial_log(b"[TLS] X.509 validity rejected: uncalibrated wall-clock RTC\r\n");
        return false;
    };
    check_epoch >= tbs.not_before_unix && check_epoch <= tbs.not_after_unix
}

/// Validates an X.509 certificate's `Validity` (`notBefore <= check_epoch <= notAfter`)
/// against `now_unix` (or current RTC/wall-clock time when `now_unix` is `None`), failing
/// CLOSED if no calibrated wall-clock time is available.
pub fn verify_x509_cert_validity_at(cert_der: &[u8], now_unix: Option<i64>) -> bool {
    verify_x509_cert_validity_with_time(
        cert_der,
        now_unix.or_else(current_x509_validation_unix_time),
    )
}

/// Verifies an X.509 certificate's `signatureValue` over its `tbsCertificate` enforcing
/// RFC 5280 §4.1.1.2 `AlgorithmIdentifier` equality and exact `OBJECT IDENTIFIER` matching.
pub fn verify_x509_cert_signature_against_ca(
    cert_der: &[u8],
    ca_modulus: &[u8],
    ca_exp: u32,
) -> bool {
    let Some((tbs_slice, alg_slice, sig_slice)) = extract_x509_tbs_alg_and_sig(cert_der) else {
        return false;
    };
    let Some(tbs) = parse_tbs_certificate(tbs_slice) else {
        return false;
    };
    if tbs.sig_alg_full != alg_slice {
        return false;
    }
    let Some(sig_alg) = parse_validated_sig_alg_id(alg_slice) else {
        return false;
    };
    match sig_alg {
        ValidatedX509SigAlg::EcdsaP256Sha256 => {
            let tbs_hash = Sha256::digest(tbs_slice);
            if ca_exp == 0 && ca_modulus.len() == P256_SEC1_PUBKEY_LEN {
                ecdsa_p256_verify_sha256(ca_modulus, &tbs_hash, sig_slice)
            } else {
                ca_exp == 0
                    && ca_modulus.len() == P384_SEC1_PUBKEY_LEN
                    && ecdsa_p384_verify_prehash(ca_modulus, &tbs_hash, sig_slice)
            }
        }
        ValidatedX509SigAlg::EcdsaSha384 => {
            let tbs_hash = Sha384::digest(tbs_slice);
            ca_exp == 0
                && ca_modulus.len() == P384_SEC1_PUBKEY_LEN
                && ecdsa_p384_verify_prehash(ca_modulus, &tbs_hash, sig_slice)
        }
        ValidatedX509SigAlg::RsaPkcs1Sha256 => {
            let tbs_hash = Sha256::digest(tbs_slice);
            ca_exp >= 3 && rsa_verify_sha256(ca_modulus, ca_exp, &tbs_hash, sig_slice)
        }
        ValidatedX509SigAlg::RsaPkcs1Sha384 => {
            let tbs_hash = Sha384::digest(tbs_slice);
            ca_exp >= 3 && rsa_verify_sha384(ca_modulus, ca_exp, &tbs_hash, sig_slice)
        }
        ValidatedX509SigAlg::RsaPkcs1Sha512 => {
            let tbs_hash = Sha512::digest(tbs_slice);
            ca_exp >= 3 && rsa_verify_sha512(ca_modulus, ca_exp, &tbs_hash, sig_slice)
        }
        ValidatedX509SigAlg::RsaPssSha256 => {
            let tbs_hash = Sha256::digest(tbs_slice);
            ca_exp >= 3 && rsa_pss_verify_sha256(ca_modulus, ca_exp, &tbs_hash, sig_slice)
        }
    }
}

/// Verifies `cert_der` against an explicit [`X509PublicKey`] CA anchor.
pub fn verify_x509_cert_against_ca_key(cert_der: &[u8], ca_key: &X509PublicKey<'_>) -> bool {
    match ca_key {
        X509PublicKey::Rsa { modulus, exponent } => {
            verify_x509_cert_signature_against_ca(cert_der, modulus, *exponent)
        }
        X509PublicKey::EcdsaP256 { sec1_uncompressed } => {
            verify_x509_cert_signature_against_ca(cert_der, sec1_uncompressed, 0)
        }
        X509PublicKey::EcdsaP384 { sec1_uncompressed } => {
            verify_x509_cert_signature_against_ca(cert_der, sec1_uncompressed, 0)
        }
    }
}

/// Verifies `cert_der` strictly against [`WEBPKI_ROOT_ANCHORS`] and Mozilla's CCADB
/// `webpki_roots::TLS_SERVER_ROOTS`, filtering root anchors by exact RFC 5280 Subject/Issuer DN
/// equality before checking cryptographic signatures.
pub fn verify_x509_cert_against_webpki(cert_der: &[u8]) -> bool {
    verify_x509_cert_against_webpki_with_subordinates(cert_der, &[cert_der])
}

fn verify_x509_cert_against_webpki_with_subordinates(
    cert_der: &[u8],
    subordinates: &[&[u8]],
) -> bool {
    let Some((tbs_slice, _, _)) = extract_x509_tbs_alg_and_sig(cert_der) else {
        return false;
    };
    let Some(tbs) = parse_tbs_certificate(tbs_slice) else {
        return false;
    };
    for anchor in WEBPKI_ROOT_ANCHORS {
        if anchor.subject_der != tbs.issuer_der {
            continue;
        }
        let matched = match anchor.public_key {
            WebPkiRootKey::Rsa { modulus, exponent } => {
                verify_x509_cert_signature_against_ca(cert_der, modulus, exponent)
            }
            WebPkiRootKey::EcdsaP256 { sec1_uncompressed } => {
                verify_x509_cert_signature_against_ca(cert_der, sec1_uncompressed, 0)
            }
            WebPkiRootKey::EcdsaP384 { sec1_uncompressed } => {
                verify_x509_cert_signature_against_ca(cert_der, sec1_uncompressed, 0)
            }
        };
        if matched {
            return true;
        }
    }
    super::verify_cert_against_mozilla_roots(cert_der, subordinates)
}

#[inline]
fn verify_cert_against_trust_store(
    cert_der: &[u8],
    subordinates: &[&[u8]],
    explicit_ca: Option<&X509PublicKey<'_>>,
) -> bool {
    match explicit_ca {
        Some(ca) => verify_x509_cert_against_ca_key(cert_der, ca),
        None => verify_x509_cert_against_webpki_with_subordinates(cert_der, subordinates),
    }
}

fn verify_ca_issuer_extensions<'a>(
    issuer_cert: &'a [u8],
    intermediates_below: usize,
) -> Option<Option<ParsedNameConstraints<'a>>> {
    let (tbs_slice, alg_slice, _) = extract_x509_tbs_alg_and_sig(issuer_cert)?;
    let tbs = parse_tbs_certificate(tbs_slice)?;
    if tbs.sig_alg_full != alg_slice {
        return None;
    }
    let ext_seq = tbs.extensions_seq_inner?;
    let exts = parse_x509_extensions(ext_seq)?;
    let (is_ca, max_path_len) = exts.basic_constraints?;
    if !is_ca || max_path_len.is_some_and(|limit| intermediates_below > limit) {
        return None;
    }
    if let Some(ku) = exts.key_usage_byte0 {
        if (ku & KEY_USAGE_KEY_CERT_SIGN) == 0 {
            return None;
        }
    }
    // Enforce intermediate CA ExtendedKeyUsage: if EKU is present, it MUST permit serverAuth
    // (or anyExtendedKeyUsage); clientAuth/emailProtection/codeSigning-only CAs are rejected.
    if exts.has_ext_key_usage && !exts.eku_allows_ca_server_auth {
        return None;
    }
    Some(exts.name_constraints)
}

pub(crate) fn verify_subordinate_against_name_constraints(
    cert_der: &[u8],
    nc: &ParsedNameConstraints<'_>,
) -> bool {
    let Some((tbs_slice, _, _)) = extract_x509_tbs_alg_and_sig(cert_der) else {
        return false;
    };
    let Some(tbs) = parse_tbs_certificate(tbs_slice) else {
        return false;
    };
    let san_opt = match tbs.extensions_seq_inner {
        Some(ext_seq) => match parse_x509_extensions(ext_seq) {
            Some(exts) => exts.san_general_names,
            None => return false,
        },
        None => None,
    };
    san_satisfies_name_constraints(san_opt, nc)
}

fn verify_leaf_extensions_well_formed(cert_der: &[u8]) -> bool {
    let Some((tbs_slice, alg_slice, _)) = extract_x509_tbs_alg_and_sig(cert_der) else {
        return false;
    };
    let Some(tbs) = parse_tbs_certificate(tbs_slice) else {
        return false;
    };
    if tbs.sig_alg_full != alg_slice {
        return false;
    }
    if let Some(ext_seq) = tbs.extensions_seq_inner {
        let Some(exts) = parse_x509_extensions(ext_seq) else {
            return false;
        };
        // RFC 5280 §4.2.1.10: NameConstraints MUST NOT appear on non-CA leaf certificates, and if
        // present on a self-issued CA leaf MUST still satisfy its own SANs.
        if let Some(nc) = &exts.name_constraints {
            let is_ca = matches!(exts.basic_constraints, Some((true, _)));
            if !is_ca || !san_satisfies_name_constraints(exts.san_general_names, nc) {
                return false;
            }
        }
    }
    true
}

/// Verifies an ordered TLS 1.3 X.509 certificate chain `[Leaf, Intermediate(s)...]` at
/// `now_unix` (or current RTC epoch when `None`), enforcing `Validity`, Subject/Issuer DN
/// chaining, `BasicConstraints`, `KeyUsage`, intermediate CA `ExtendedKeyUsage`, and both
/// critical and non-critical `NameConstraints` (`2.5.29.30`).
pub fn verify_x509_certificate_chain_at(
    chain: &[&[u8]],
    explicit_ca: Option<&X509PublicKey<'_>>,
    now_unix: Option<i64>,
) -> bool {
    if chain.is_empty()
        || chain.len() > MAX_CERT_CHAIN_LEN
        || !verify_x509_cert_validity_at(chain[0], now_unix)
        || !verify_leaf_extensions_well_formed(chain[0])
    {
        return false;
    }
    if verify_cert_against_trust_store(chain[0], &chain[..1], explicit_ca) {
        return true;
    }
    for idx in 1..chain.len() {
        let subject_cert = chain[idx - 1];
        let issuer_cert = chain[idx];
        if !verify_x509_cert_validity_at(issuer_cert, now_unix) {
            return false;
        }
        let Some(issuer_nc) = verify_ca_issuer_extensions(issuer_cert, idx - 1) else {
            return false;
        };
        if let Some(ref nc) = issuer_nc {
            for &sub_cert in &chain[..idx] {
                if !verify_subordinate_against_name_constraints(sub_cert, nc) {
                    return false;
                }
            }
        }
        let Some((subj_tbs_raw, _, _)) = extract_x509_tbs_alg_and_sig(subject_cert) else {
            return false;
        };
        let Some((iss_tbs_raw, _, _)) = extract_x509_tbs_alg_and_sig(issuer_cert) else {
            return false;
        };
        let (Some(subj_tbs), Some(iss_tbs)) = (
            parse_tbs_certificate(subj_tbs_raw),
            parse_tbs_certificate(iss_tbs_raw),
        ) else {
            return false;
        };
        if subj_tbs.issuer_der != iss_tbs.subject_der {
            return false;
        }
        let Some(issuer_pk) = extract_x509_pubkey(issuer_cert) else {
            return false;
        };
        if !verify_x509_cert_against_ca_key(subject_cert, &issuer_pk) {
            return false;
        }
        if verify_cert_against_trust_store(issuer_cert, &chain[..=idx], explicit_ca) {
            return true;
        }
    }
    false
}

/// Verifies an ordered TLS 1.3 X.509 certificate chain `[Leaf, Intermediate(s)...]` against
/// [`WEBPKI_ROOT_ANCHORS`] (or `explicit_ca`) at the current wall-clock epoch.
pub fn verify_x509_certificate_chain(
    chain: &[&[u8]],
    explicit_ca: Option<&X509PublicKey<'_>>,
) -> bool {
    verify_x509_certificate_chain_at(chain, explicit_ca, None)
}

/// Computes the RFC 8446 §4.4.3 server `CertificateVerify` SHA-256 message digest over:
/// `[0x20; 64] || "TLS 1.3, server CertificateVerify\0" || transcript_hash`.
pub fn compute_tls13_certificate_verify_digest(transcript_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(&[0x20u8; 64]);
    hasher.update(b"TLS 1.3, server CertificateVerify\0");
    hasher.update(transcript_hash);
    hasher.finalize()
}

/// Verifies a TLS 1.3 server `CertificateVerify` (`0x0f`) digital signature over
/// `transcript_hash`, supporting `ecdsa_secp256r1_sha256` (`0x0403`) and RSASSA-PSS
/// `rsa_pss_rsae_sha256` (`0x0804`).
pub fn verify_tls13_certificate_verify_sig(
    leaf_modulus: &[u8],
    leaf_exp: u32,
    transcript_hash: &[u8; 32],
    sig_bytes: &[u8],
) -> bool {
    let cv_digest = compute_tls13_certificate_verify_digest(transcript_hash);
    if leaf_exp == 0 || leaf_exp == u32::from(TLS_SIG_ECDSA_SECP256R1_SHA256) {
        ecdsa_p256_verify_sha256(leaf_modulus, &cv_digest, sig_bytes)
    } else {
        rsa_pss_verify_sha256(leaf_modulus, leaf_exp, &cv_digest, sig_bytes)
    }
}

/// Verifies a TLS 1.3 `CertificateVerify` (`0x0f`) signature enforcing strict RFC 8446 §4.4.3
/// alignment between `sig_scheme` (`0x0403` ECDSA P-256 vs `0x0804` EMSA-PSS) and `leaf_pubkey`.
pub fn verify_tls13_certificate_verify_sig_scheme(
    sig_scheme: u16,
    leaf_pubkey: &X509PublicKey<'_>,
    transcript_hash: &[u8; 32],
    sig_bytes: &[u8],
) -> bool {
    match (sig_scheme, leaf_pubkey) {
        (TLS_SIG_ECDSA_SECP256R1_SHA256, X509PublicKey::EcdsaP256 { sec1_uncompressed }) => {
            let cv_digest = compute_tls13_certificate_verify_digest(transcript_hash);
            ecdsa_p256_verify_sha256(sec1_uncompressed, &cv_digest, sig_bytes)
        }
        (TLS_SIG_ECDSA_SECP384R1_SHA384, X509PublicKey::EcdsaP384 { sec1_uncompressed }) => {
            let mut h = Sha384::new();
            h.update(&[0x20u8; 64]);
            h.update(b"TLS 1.3, server CertificateVerify\0");
            h.update(transcript_hash);
            let cv_digest = h.finalize();
            ecdsa_p384_verify_prehash(sec1_uncompressed, &cv_digest, sig_bytes)
        }
        (TLS_SIG_RSA_PSS_RSAE_SHA256, X509PublicKey::Rsa { modulus, exponent }) => {
            let cv_digest = compute_tls13_certificate_verify_digest(transcript_hash);
            rsa_pss_verify_sha256(modulus, *exponent, &cv_digest, sig_bytes)
        }
        _ => false,
    }
}

/// Case-insensitive ASCII DNS name matching supporting exact match and RFC 6125 single-label
/// wildcards (`*.example.org` matches `docs.example.org`, rejecting `*` and `*.com`).
pub fn dns_name_matches_pattern(hostname: &[u8], pattern: &[u8]) -> bool {
    dns_san_matches_hostname(hostname, pattern)
}

/// Validates that server leaf `cert_der` matches `hostname` strictly via X.509 v3
/// `SubjectAltName` (`OID 2.5.29.17`, `[2] dNSName` or `[7] iPAddress` inside
/// `TBSCertificate.[3] extensions`, with zero Subject/Issuer `CommonName` fallback), and
/// enforces `ExtendedKeyUsage` (`id-kp-serverAuth` `1.3.6.1.5.5.7.3.1`) + `KeyUsage` when present.
pub fn verify_x509_der_hostname(cert_der: &[u8], hostname: &[u8]) -> bool {
    if hostname.is_empty() {
        return false;
    }
    let Some((tbs_slice, alg_slice, _)) = extract_x509_tbs_alg_and_sig(cert_der) else {
        return false;
    };
    let Some(tbs) = parse_tbs_certificate(tbs_slice) else {
        return false;
    };
    if tbs.sig_alg_full != alg_slice {
        return false;
    }
    let Some(ext_seq) = tbs.extensions_seq_inner else {
        return false;
    };
    let Some(exts) = parse_x509_extensions(ext_seq) else {
        return false;
    };
    if exts.has_ext_key_usage && !exts.eku_allows_server_auth {
        return false;
    }
    if let Some(ku) = exts.key_usage_byte0 {
        if (ku & KEY_USAGE_DIGITAL_SIGNATURE) == 0 {
            return false;
        }
    }
    let Some(san_gn) = exts.san_general_names else {
        return false;
    };
    san_matches_target_host(san_gn, hostname)
}

/// Alias for [`verify_x509_der_hostname`].
pub fn verify_tls13_server_certificate_hostname(cert_der: &[u8], hostname: &[u8]) -> bool {
    verify_x509_der_hostname(cert_der, hostname)
}

#[inline]
pub(crate) fn read_u24_be(b: &[u8]) -> usize {
    ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize)
}

/// Parses a TLS 1.3 `Certificate` (`0x0b`) handshake message body into an ordered slice array
/// `[Leaf, Intermediate(s)...]` up to [`MAX_CERT_CHAIN_LEN`].
pub fn parse_tls13_certificate_chain(body: &[u8]) -> Option<([&[u8]; MAX_CERT_CHAIN_LEN], usize)> {
    let mut chain: [&[u8]; MAX_CERT_CHAIN_LEN] = [&[]; MAX_CERT_CHAIN_LEN];
    if body.len() < 7 {
        return None;
    }
    // RFC 8446 §4.4.2: For server authentication, `certificate_request_context` SHALL be empty (0).
    let ctx_len = body[0] as usize;
    if ctx_len != 0 {
        return None;
    }
    if 1 + ctx_len + 3 <= body.len() {
        let list_len = read_u24_be(&body[1 + ctx_len..4 + ctx_len]);
        let list_start = 4 + ctx_len;
        if list_len > 0 && list_start.checked_add(list_len) == Some(body.len()) {
            let list_slice = &body[list_start..list_start + list_len];
            let mut pos = 0usize;
            let mut count = 0usize;
            while pos < list_slice.len() {
                if count >= MAX_CERT_CHAIN_LEN || pos + 3 > list_slice.len() {
                    return None;
                }
                let cert_len = read_u24_be(&list_slice[pos..pos + 3]);
                let cert_start = pos + 3;
                let cert_end = cert_start.checked_add(cert_len)?;
                if cert_len < 4 || cert_end + 2 > list_slice.len() || list_slice[cert_start] != 0x30
                {
                    return None;
                }
                let ext_len =
                    u16::from_be_bytes([list_slice[cert_end], list_slice[cert_end + 1]]) as usize;
                let next_pos = (cert_end + 2).checked_add(ext_len)?;
                if next_pos > list_slice.len() {
                    return None;
                }
                chain[count] = &list_slice[cert_start..cert_end];
                count += 1;
                pos = next_pos;
            }
            if count > 0 {
                return Some((chain, count));
            }
        }
    }
    None
}

/// Stateful RFC 8446 §4.4 TLS 1.3 server handshake verifier tracking the running `Sha256` or
/// `Sha384` transcript, mandatory `EncryptedExtensions` + `Certificate` + `CertificateVerify`,
/// and Server `Finished` HMAC.
pub struct Tls13ServerHandshakeState {
    pub transcript_hasher: TlsTranscriptHash,
    server_finished_key: Option<TlsSecret>,
    leaf_pubkey: Option<OwnedX509PublicKey>,
    now_unix: Option<i64>,
    pub resumed_psk: bool,
    pub saw_encrypted_extensions: bool,
    pub saw_certificate: bool,
    pub saw_cert_verify: bool,
    pub saw_server_finished: bool,
    pub verified_cert_count: usize,
}

impl Drop for Tls13ServerHandshakeState {
    fn drop(&mut self) {
        self.server_finished_key = None;
    }
}

/// Verifies an RFC 8446 extension list contains well-formed bounds and zero duplicate types.
pub(crate) fn tls13_extension_list_has_unique_types(ext_slice: &[u8]) -> bool {
    const MAX_EXTS: usize = 64;
    let mut seen = [0u16; MAX_EXTS];
    let mut seen_len = 0usize;
    let mut pos = 0usize;
    while pos < ext_slice.len() {
        if pos + 4 > ext_slice.len() || seen_len >= MAX_EXTS {
            return false;
        }
        let ext_type = u16::from_be_bytes([ext_slice[pos], ext_slice[pos + 1]]);
        let elen = u16::from_be_bytes([ext_slice[pos + 2], ext_slice[pos + 3]]) as usize;
        let Some(next_pos) = (pos + 4).checked_add(elen) else {
            return false;
        };
        if next_pos > ext_slice.len() || seen[..seen_len].contains(&ext_type) {
            return false;
        }
        seen[seen_len] = ext_type;
        seen_len += 1;
        pos = next_pos;
    }
    true
}

impl Tls13ServerHandshakeState {
    pub fn new(running_transcript: Sha256, server_hts: Option<&[u8; 32]>) -> Self {
        Self::with_validation_time(running_transcript, server_hts, None)
    }

    pub fn with_validation_time(
        running_transcript: Sha256,
        server_hts: Option<&[u8; 32]>,
        now_unix: Option<i64>,
    ) -> Self {
        Self::with_transcript_and_time(
            TlsTranscriptHash::Sha256(running_transcript),
            server_hts.map(|s| &s[..]),
            now_unix,
        )
    }

    pub fn with_transcript_and_time(
        running_transcript: TlsTranscriptHash,
        server_hts: Option<&[u8]>,
        now_unix: Option<i64>,
    ) -> Self {
        let alg = running_transcript.alg();
        let server_finished_key = server_hts.map(|hts| {
            let mut fk = TlsSecret::zeroed(alg.hash_len());
            hkdf_expand_label_alg(alg, hts, b"finished", &[], fk.as_mut_slice());
            fk
        });
        Self {
            transcript_hasher: running_transcript,
            server_finished_key,
            leaf_pubkey: None,
            now_unix,
            resumed_psk: false,
            saw_encrypted_extensions: false,
            saw_certificate: false,
            saw_cert_verify: false,
            saw_server_finished: false,
            verified_cert_count: 0,
        }
    }

    fn handle_certificate_msg(
        &mut self,
        full_msg: &[u8],
        body: &[u8],
        hostname: &[u8],
        explicit_ca: Option<&X509PublicKey<'_>>,
    ) -> Result<(), i32> {
        if (self.server_finished_key.is_some() && !self.saw_encrypted_extensions)
            || self.saw_certificate
            || self.saw_cert_verify
            || self.saw_server_finished
        {
            return Err(-1);
        }
        let (chain, chain_len) = parse_tls13_certificate_chain(body).ok_or(-1)?;
        let leaf_der = chain[0];
        if !verify_x509_der_hostname(leaf_der, hostname) {
            return Err(-1);
        }
        let leaf_pk = extract_x509_pubkey(leaf_der).ok_or(-1)?;
        if !verify_x509_certificate_chain_at(&chain[..chain_len], explicit_ca, self.now_unix) {
            return Err(-3);
        }
        self.leaf_pubkey = Some(OwnedX509PublicKey::from_pubkey(&leaf_pk).ok_or(-1)?);
        self.saw_certificate = true;
        self.verified_cert_count = chain_len;
        self.transcript_hasher.update(full_msg);
        Ok(())
    }

    fn handle_cert_verify_msg(&mut self, full_msg: &[u8], body: &[u8]) -> Result<(), i32> {
        if !self.saw_certificate || self.saw_cert_verify || self.saw_server_finished {
            return Err(-2);
        }
        if body.len() < 4 {
            return Err(-2);
        }
        let sig_scheme = u16::from_be_bytes([body[0], body[1]]);
        let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
        if sig_len == 0 || sig_len != body.len() - 4 {
            return Err(-2);
        }
        let sig_bytes = &body[4..4 + sig_len];
        let transcript_hash = self.transcript_hasher.finalize_secret();
        let leaf_pk = self.leaf_pubkey.as_ref().ok_or(-2)?.as_pubkey();
        if !verify_tls13_certificate_verify_for_slice(
            sig_scheme,
            &leaf_pk,
            transcript_hash.as_slice(),
            sig_bytes,
        ) {
            return Err(-2);
        }
        self.saw_cert_verify = true;
        self.transcript_hasher.update(full_msg);
        Ok(())
    }

    fn handle_finished_msg(&mut self, full_msg: &[u8], body: &[u8]) -> Result<(), i32> {
        if self.saw_server_finished {
            return Err(-4);
        }
        if self.resumed_psk {
            if !self.saw_encrypted_extensions || self.saw_certificate || self.saw_cert_verify {
                return Err(-4);
            }
        } else if !self.saw_certificate || !self.saw_cert_verify {
            return Err(-4);
        }
        let alg = self.transcript_hasher.alg();
        if body.len() != alg.hash_len() {
            return Err(-4);
        }
        if let Some(fin_key) = &self.server_finished_key {
            let th_upto_cv = self.transcript_hasher.finalize_secret();
            let expected_vd = hmac_for_alg(alg, fin_key.as_slice(), th_upto_cv.as_slice());
            if !constant_time_eq(body, expected_vd.as_slice()) {
                return Err(-4);
            }
        }
        self.saw_server_finished = true;
        self.transcript_hasher.update(full_msg);
        Ok(())
    }

    pub fn process_handshake_message(
        &mut self,
        msg_type: u8,
        full_msg: &[u8],
        hostname: &[u8],
        explicit_ca: Option<&X509PublicKey<'_>>,
    ) -> Result<(), i32> {
        let body = &full_msg[4..];
        match msg_type {
            0x08 => {
                if self.saw_encrypted_extensions
                    || self.saw_certificate
                    || self.saw_cert_verify
                    || self.saw_server_finished
                    || body.len() < 2
                {
                    return Err(-4);
                }
                let ext_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                if 2 + ext_len != body.len() || !tls13_extension_list_has_unique_types(&body[2..]) {
                    return Err(-4);
                }
                self.saw_encrypted_extensions = true;
                self.transcript_hasher.update(full_msg);
                Ok(())
            }
            0x0d => {
                if (self.server_finished_key.is_some() && !self.saw_encrypted_extensions)
                    || self.saw_certificate
                    || self.saw_cert_verify
                    || self.saw_server_finished
                {
                    return Err(-4);
                }
                self.transcript_hasher.update(full_msg);
                Ok(())
            }
            0x01 | 0x02 => {
                if self.server_finished_key.is_some()
                    || self.saw_encrypted_extensions
                    || self.saw_certificate
                    || self.saw_cert_verify
                    || self.saw_server_finished
                {
                    return Err(-4);
                }
                self.transcript_hasher.update(full_msg);
                Ok(())
            }
            0x0b => self.handle_certificate_msg(full_msg, body, hostname, explicit_ca),
            0x0f => self.handle_cert_verify_msg(full_msg, body),
            0x14 => {
                if self.server_finished_key.is_some() && !self.saw_encrypted_extensions {
                    return Err(-4);
                }
                self.handle_finished_msg(full_msg, body)
            }
            // RFC 8446 §4.6.1: `NewSessionTicket` is strictly post-handshake; reject pre-`Finished`!
            0x04 if self.saw_server_finished => Ok(()),
            0x04 => Err(-4),
            _ => Err(-4),
        }
    }

    /// Appends a decrypted `0x16` handshake payload chunk into `reassembly_buf`, verifying
    /// complete handshake messages incrementally across TLS record boundaries.
    pub fn feed_decrypted_handshake_chunk(
        &mut self,
        reassembly_buf: &mut [u8],
        reassembly_len: &mut usize,
        chunk: &[u8],
        hostname: &[u8],
        explicit_ca: Option<&X509PublicKey<'_>>,
    ) -> Result<bool, i32> {
        let new_len = reassembly_len.checked_add(chunk.len()).ok_or(-4)?;
        if new_len > reassembly_buf.len() {
            return Err(-4);
        }
        reassembly_buf[*reassembly_len..new_len].copy_from_slice(chunk);
        *reassembly_len = new_len;

        let mut pos = 0usize;
        while pos + 4 <= *reassembly_len {
            let msg_type = reassembly_buf[pos];
            if !matches!(
                msg_type,
                0x01 | 0x02 | 0x04 | 0x08 | 0x0b | 0x0d | 0x0f | 0x14
            ) {
                return Err(-4);
            }
            let msg_len = read_u24_be(&reassembly_buf[pos + 1..pos + 4]);
            let frame_end = (pos + 4).checked_add(msg_len).ok_or(-4)?;
            if 4 + msg_len > reassembly_buf.len() {
                return Err(-4);
            }
            if frame_end > *reassembly_len {
                break;
            }
            self.process_handshake_message(
                msg_type,
                &reassembly_buf[pos..frame_end],
                hostname,
                explicit_ca,
            )?;
            pos = frame_end;
            if self.saw_server_finished {
                break;
            }
        }

        if pos > 0 {
            let rem = *reassembly_len - pos;
            reassembly_buf.copy_within(pos..*reassembly_len, 0);
            *reassembly_len = rem;
        }
        Ok(self.saw_server_finished)
    }
}

/// Verifies a complete TLS 1.3 server handshake flight at optional epoch `now_unix`.
pub fn verify_tls13_server_handshake_flight_at(
    running_transcript: Sha256,
    server_hts: &[u8; 32],
    decrypted_handshake_stream: &[u8],
    hostname: &[u8],
    explicit_ca: Option<&X509PublicKey<'_>>,
    now_unix: Option<i64>,
) -> Result<(Sha256, usize), i32> {
    let mut state = Tls13ServerHandshakeState::with_validation_time(
        running_transcript,
        Some(server_hts),
        now_unix,
    );
    let mut pos = 0usize;
    while pos + 4 <= decrypted_handshake_stream.len() {
        let msg_type = decrypted_handshake_stream[pos];
        let msg_len = read_u24_be(&decrypted_handshake_stream[pos + 1..pos + 4]);
        let frame_end = (pos + 4).checked_add(msg_len).ok_or(-4)?;
        if frame_end > decrypted_handshake_stream.len() {
            return Err(-4);
        }
        state.process_handshake_message(
            msg_type,
            &decrypted_handshake_stream[pos..frame_end],
            hostname,
            explicit_ca,
        )?;
        pos = frame_end;
        if state.saw_server_finished {
            break;
        }
    }
    if !state.saw_encrypted_extensions {
        return Err(-4);
    }
    if !state.saw_certificate || !state.saw_cert_verify {
        return Err(-2);
    }
    if !state.saw_server_finished {
        return Err(-4);
    }
    Ok((
        state.transcript_hasher.as_sha256().ok_or(-4)?,
        state.verified_cert_count,
    ))
}

/// Verifies a complete TLS 1.3 server handshake flight (`EncryptedExtensions`, `Certificate`
/// chain, `CertificateVerify` over the cloned running `ClientHello || ServerHello` transcript,
/// and constant-time Server `Finished` HMAC), returning `(transcript_up_to_server_finished, chain_len)`.
pub fn verify_tls13_server_handshake_flight(
    running_transcript: Sha256,
    server_hts: &[u8; 32],
    decrypted_handshake_stream: &[u8],
    hostname: &[u8],
    explicit_ca: Option<&X509PublicKey<'_>>,
) -> Result<(Sha256, usize), i32> {
    verify_tls13_server_handshake_flight_at(
        running_transcript,
        server_hts,
        decrypted_handshake_stream,
        hostname,
        explicit_ca,
        None,
    )
}

/// Parses TLS 1.3 handshake messages inside `handshake_records`, requiring BOTH `Certificate`
/// (`0x0b`, verified against `hostname` and CA chain) AND `CertificateVerify` (`0x0f`, verified
/// over the running transcript hash).
pub fn verify_tls13_certificate_and_verify_msgs_with_ca(
    handshake_records: &[u8],
    hostname: &[u8],
    explicit_ca: Option<&X509PublicKey<'_>>,
) -> Result<usize, i32> {
    let mut state = Tls13ServerHandshakeState::new(Sha256::new(), None);
    let mut pos = 0usize;
    while pos + 4 <= handshake_records.len() {
        let msg_type = handshake_records[pos];
        let msg_len = read_u24_be(&handshake_records[pos + 1..pos + 4]);
        let frame_end = (pos + 4).checked_add(msg_len).ok_or(-2)?;
        if frame_end > handshake_records.len() {
            return Err(-2);
        }
        state.process_handshake_message(
            msg_type,
            &handshake_records[pos..frame_end],
            hostname,
            explicit_ca,
        )?;
        pos = frame_end;
    }
    if pos != handshake_records.len() || !state.saw_certificate || !state.saw_cert_verify {
        return Err(-2);
    }
    Ok(state.verified_cert_count)
}

/// Verifies TLS 1.3 `Certificate` (`0x0b`) + `CertificateVerify` (`0x0f`) handshake records
/// against [`WEBPKI_ROOT_ANCHORS`].
pub fn verify_tls13_certificate_and_verify_msgs(
    handshake_records: &[u8],
    hostname: &[u8],
) -> Result<usize, i32> {
    verify_tls13_certificate_and_verify_msgs_with_ca(handshake_records, hostname, None)
}
