//! NIST P-384 (`secp384r1`) ECDSA signature verification (via RustCrypto `p384`) and full
//! Mozilla CCADB WebPKI Root Trust Store verification (`webpki-roots`).

use super::x509_asn1::{
    extract_spki_or_cert_p384_sec1, parse_name_constraints_inner, parse_spki_inner_ec_sec1,
    parse_spki_inner_rsa_pubkey, parse_tbs_certificate, read_exact_der_tlv, ASN1_TAG_SEQUENCE,
};
use super::{
    extract_x509_p256_pubkey_from_sec1, extract_x509_tbs_alg_and_sig,
    verify_subordinate_against_name_constraints, verify_x509_cert_against_ca_key, X509PublicKey,
    OID_PRIME256V1, P256_SEC1_PUBKEY_LEN,
};
use p384::ecdsa::{signature::hazmat::PrehashVerifier, DerSignature, VerifyingKey};

/// Length in bytes of an uncompressed SEC 1 P-384 public key (`0x04 || X[48] || Y[48]`).
pub const P384_SEC1_PUBKEY_LEN: usize = 97;

/// TLS 1.3 `SignatureScheme` code point for `ecdsa_secp384r1_sha384` (RFC 8446 §4.2.3).
pub const TLS_SIG_ECDSA_SECP384R1_SHA384: u16 = 0x0503;

/// ASN.1 DER `OBJECT IDENTIFIER` value bytes for `secp384r1` (`1.3.132.0.34`).
pub const OID_ECDSA_SECP384R1: [u8; 5] = [0x2b, 0x81, 0x04, 0x00, 0x22];

/// ASN.1 DER `OBJECT IDENTIFIER` value bytes for `ecdsa-with-SHA384` (`1.2.840.10045.4.3.3`).
pub const OID_ECDSA_WITH_SHA384: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];

/// Validates a raw 97-byte SEC 1 uncompressed P-384 point (`0x04 || X || Y`) on `secp384r1`.
pub fn validate_p384_sec1_pubkey(raw_sec1: &[u8]) -> Option<[u8; P384_SEC1_PUBKEY_LEN]> {
    if raw_sec1.len() != P384_SEC1_PUBKEY_LEN || raw_sec1[0] != 0x04 {
        return None;
    }
    let Ok(vk) = VerifyingKey::from_sec1_bytes(raw_sec1) else {
        return None;
    };
    core::hint::black_box(&vk);
    let mut out = [0u8; P384_SEC1_PUBKEY_LEN];
    out.copy_from_slice(raw_sec1);
    Some(out)
}

/// Extracts and curve-validates a 97-byte uncompressed SEC 1 P-384 public key from an X.509
/// `Certificate` or `SubjectPublicKeyInfo` DER slice.
pub fn extract_x509_p384_pubkey(cert_or_spki_der: &[u8]) -> Option<[u8; P384_SEC1_PUBKEY_LEN]> {
    let raw_sec1 = extract_spki_or_cert_p384_sec1(cert_or_spki_der)?;
    validate_p384_sec1_pubkey(raw_sec1)
}

/// Verifies an ASN.1 DER `ECDSA-Sig-Value` NIST P-384 signature over a prehashed message digest
/// (e.g., 48-byte SHA-384 or 32-byte SHA-256) against a 97-byte uncompressed SEC 1 public key.
pub fn ecdsa_p384_verify_prehash(pubkey_sec1: &[u8], digest: &[u8], sig_der: &[u8]) -> bool {
    let Ok(vk) = VerifyingKey::from_sec1_bytes(pubkey_sec1) else {
        return false;
    };
    let Ok(sig) = DerSignature::from_bytes(sig_der) else {
        return false;
    };
    matches!(vk.verify_prehash(digest, &sig), Ok(()))
}

fn parse_trust_anchor_spki_inner(spki_inner: &[u8]) -> Option<X509PublicKey<'_>> {
    if let Some((modulus, exponent)) = parse_spki_inner_rsa_pubkey(spki_inner) {
        return Some(X509PublicKey::Rsa { modulus, exponent });
    }
    if let Some(sec1_raw) =
        parse_spki_inner_ec_sec1(spki_inner, &OID_PRIME256V1, P256_SEC1_PUBKEY_LEN)
    {
        let sec1_uncompressed = extract_x509_p256_pubkey_from_sec1(sec1_raw)?;
        return Some(X509PublicKey::EcdsaP256 { sec1_uncompressed });
    }
    if let Some(sec1_raw) =
        parse_spki_inner_ec_sec1(spki_inner, &OID_ECDSA_SECP384R1, P384_SEC1_PUBKEY_LEN)
    {
        let sec1_uncompressed = validate_p384_sec1_pubkey(sec1_raw)?;
        return Some(X509PublicKey::EcdsaP384 { sec1_uncompressed });
    }
    None
}

/// Verifies `cert_der` against Mozilla's full CCADB `webpki_roots::TLS_SERVER_ROOTS` trust store,
/// enforcing exact RFC 5280 Subject/Issuer DN equality and root `NameConstraints` across all
/// `subordinates` when present on the matching root anchor.
pub(crate) fn verify_cert_against_mozilla_roots(cert_der: &[u8], subordinates: &[&[u8]]) -> bool {
    let Some((tbs_slice, _, _)) = extract_x509_tbs_alg_and_sig(cert_der) else {
        return false;
    };
    let Some(tbs) = parse_tbs_certificate(tbs_slice) else {
        return false;
    };
    let Some(issuer_inner) = read_exact_der_tlv(tbs.issuer_der, ASN1_TAG_SEQUENCE) else {
        return false;
    };
    for anchor in webpki_roots::TLS_SERVER_ROOTS {
        if anchor.subject.as_ref() != issuer_inner {
            continue;
        }
        let Some(root_pk) = parse_trust_anchor_spki_inner(anchor.subject_public_key_info.as_ref())
        else {
            continue;
        };
        if let Some(ref nc_der) = anchor.name_constraints {
            let Some(nc) = parse_name_constraints_inner(nc_der.as_ref()) else {
                continue;
            };
            if subordinates
                .iter()
                .any(|sub| !verify_subordinate_against_name_constraints(sub, &nc))
            {
                continue;
            }
        }
        if verify_x509_cert_against_ca_key(cert_der, &root_pk) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::super::ISRG_ROOT_X2_SPKI_DER;
    use super::*;

    #[test]
    fn test_p384_spki_extraction_and_mozilla_webpki_roots_parse() {
        let x2_pk = extract_x509_p384_pubkey(&ISRG_ROOT_X2_SPKI_DER)
            .expect("ISRG Root X2 P-384 SPKI must parse and validate on secp384r1");
        assert_eq!(x2_pk[0], 0x04);

        let mut bad = x2_pk;
        bad[48] ^= 0x01;
        assert!(
            validate_p384_sec1_pubkey(&bad).is_none(),
            "off-curve P-384 point must be rejected"
        );

        let parsed_roots = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .filter(|a| parse_trust_anchor_spki_inner(a.subject_public_key_info.as_ref()).is_some())
            .count();
        assert!(
            parsed_roots >= 100,
            "expected >=100 Mozilla WebPKI roots parsed across RSA/P-256/P-384, got {parsed_roots}"
        );
    }
}
