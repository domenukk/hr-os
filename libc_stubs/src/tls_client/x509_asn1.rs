//! Sequential RFC 5280 ASN.1 DER `TBSCertificate` parser, `UTCTime`/`GeneralizedTime`
//! Unix-epoch converter, `SubjectPublicKeyInfo` extractor, v3 `Extensions` walker, and
//! RFC 6125 / RFC 5280 `SubjectAltName` (`dNSName` & `iPAddress`) matcher.

use super::*;

const ASN1_TAG_BOOLEAN: u8 = 0x01;
const ASN1_TAG_INTEGER: u8 = 0x02;
const ASN1_TAG_BIT_STRING: u8 = 0x03;
const ASN1_TAG_OCTET_STRING: u8 = 0x04;
const ASN1_TAG_NULL: u8 = 0x05;
const ASN1_TAG_OID: u8 = 0x06;
const ASN1_TAG_UTC_TIME: u8 = 0x17;
const ASN1_TAG_GENERALIZED_TIME: u8 = 0x18;
pub(crate) const ASN1_TAG_SEQUENCE: u8 = 0x30;
const ASN1_TAG_CTX_EXPLICIT_0: u8 = 0xa0;
const ASN1_TAG_CTX_EXPLICIT_1: u8 = 0xa1;
const ASN1_TAG_CTX_EXPLICIT_2: u8 = 0xa2;
const ASN1_TAG_CTX_EXPLICIT_3: u8 = 0xa3;
const ASN1_TAG_CTX_IMPLICIT_0: u8 = 0x80;
const ASN1_TAG_CTX_IMPLICIT_1: u8 = 0x81;
const ASN1_TAG_CTX_IMPLICIT_2: u8 = 0x82;
const SAN_TAG_DNS_NAME: u8 = 0x82;
const SAN_TAG_IP_ADDRESS: u8 = 0x87;

/// Bit 0 (`0x80` in DER `BIT STRING` first octet): `digitalSignature`.
pub const KEY_USAGE_DIGITAL_SIGNATURE: u8 = 0x80;
/// Bit 5 (`0x04` in DER `BIT STRING` first octet): `keyCertSign`.
pub const KEY_USAGE_KEY_CERT_SIGN: u8 = 0x04;

#[derive(Clone, Copy, Debug)]
pub(crate) struct DerTlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub full: &'a [u8],
    pub next_pos: usize,
}

#[inline]
pub(crate) fn decode_der_len_strict(buf: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos >= buf.len() {
        return None;
    }
    let b0 = buf[pos];
    if b0 < 0x80 {
        Some((b0 as usize, pos + 1))
    } else if b0 == 0x81 && pos + 1 < buf.len() {
        let len = buf[pos + 1] as usize;
        (len >= 0x80).then_some((len, pos + 2))
    } else if b0 == 0x82 && pos + 2 < buf.len() {
        let len = ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
        (len >= 0x100).then_some((len, pos + 3))
    } else if b0 == 0x83 && pos + 3 < buf.len() {
        let len = ((buf[pos + 1] as usize) << 16)
            | ((buf[pos + 2] as usize) << 8)
            | (buf[pos + 3] as usize);
        (len >= 0x1_0000).then_some((len, pos + 4))
    } else {
        None
    }
}

#[inline]
pub(crate) fn read_der_tlv(buf: &[u8], pos: usize) -> Option<DerTlv<'_>> {
    if pos >= buf.len() {
        return None;
    }
    let tag = buf[pos];
    let (len, val_start) = decode_der_len_strict(buf, pos + 1)?;
    let val_end = val_start.checked_add(len)?;
    if val_end > buf.len() {
        return None;
    }
    Some(DerTlv {
        tag,
        value: &buf[val_start..val_end],
        full: &buf[pos..val_end],
        next_pos: val_end,
    })
}

#[inline]
pub(crate) fn read_exact_der_tlv(buf: &[u8], expected_tag: u8) -> Option<&[u8]> {
    let tlv = read_der_tlv(buf, 0)?;
    (tlv.tag == expected_tag && tlv.next_pos == buf.len()).then_some(tlv.value)
}

/// Strictly validated RFC 5280 / RFC 4055 / RFC 5758 X.509 signature `AlgorithmIdentifier`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ValidatedX509SigAlg {
    EcdsaP256Sha256,
    EcdsaSha384,
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha512,
    RsaPssSha256,
}

fn parse_hash_alg_id_oid(alg_der: &[u8]) -> Option<&[u8]> {
    let inner = read_exact_der_tlv(alg_der, ASN1_TAG_SEQUENCE)?;
    let oid_tlv = read_der_tlv(inner, 0)?;
    if oid_tlv.tag != ASN1_TAG_OID || oid_tlv.value.is_empty() {
        return None;
    }
    if oid_tlv.next_pos < inner.len() {
        let param = read_der_tlv(inner, oid_tlv.next_pos)?;
        if param.tag != ASN1_TAG_NULL || !param.value.is_empty() || param.next_pos != inner.len() {
            return None;
        }
    }
    Some(oid_tlv.value)
}

fn parse_small_nonneg_der_int(der: &[u8]) -> Option<usize> {
    let v = read_exact_der_tlv(der, ASN1_TAG_INTEGER)?;
    if v.is_empty() || v.len() > 2 || (v[0] & 0x80) != 0 || (v.len() > 1 && v[0] == 0) {
        return None;
    }
    let mut out = 0usize;
    for &b in v {
        out = (out << 8) | (b as usize);
    }
    Some(out)
}

/// Validates RFC 4055 §3.1 `RSASSA-PSS-params ::= SEQUENCE`, requiring exact agreement between
/// `[0] hashAlgorithm` (`id-sha256`), `[1] maskGenAlgorithm` (`id-mgf1(id-sha256)`),
/// `[2] saltLength` (`32`), and `[3] trailerField` (`DEFAULT 1`), rejecting missing/SHA-1
/// defaults, hash mismatches (`SHA-384`/`SHA-512`), or trailing bytes.
pub(crate) fn validate_rsassa_pss_sha256_params(param_seq_inner: &[u8]) -> bool {
    if param_seq_inner.is_empty() {
        // Empty `RSASSA-PSS-params` implies deprecated SHA-1 / sLen=20 defaults — reject!
        return false;
    }
    let mut pos = 0usize;
    let mut last_ctx_tag: Option<u8> = None;
    let mut hash_oid: Option<&[u8]> = None;
    let mut mgf_hash_oid: Option<&[u8]> = None;
    let mut salt_len: Option<usize> = None;

    while pos < param_seq_inner.len() {
        let Some(field) = read_der_tlv(param_seq_inner, pos) else {
            return false;
        };
        if last_ctx_tag.is_some_and(|prev| field.tag <= prev) {
            return false;
        }
        last_ctx_tag = Some(field.tag);
        match field.tag {
            ASN1_TAG_CTX_EXPLICIT_0 => {
                let Some(h) = parse_hash_alg_id_oid(field.value) else {
                    return false;
                };
                hash_oid = Some(h);
            }
            ASN1_TAG_CTX_EXPLICIT_1 => {
                let Some(mgf_inner) = read_exact_der_tlv(field.value, ASN1_TAG_SEQUENCE) else {
                    return false;
                };
                let Some(mgf_oid) = read_der_tlv(mgf_inner, 0) else {
                    return false;
                };
                if mgf_oid.tag != ASN1_TAG_OID || mgf_oid.value != OID_MGF1 {
                    return false;
                }
                let Some(mgf_param) = read_der_tlv(mgf_inner, mgf_oid.next_pos) else {
                    return false;
                };
                if mgf_param.next_pos != mgf_inner.len() {
                    return false;
                }
                let Some(mh) = parse_hash_alg_id_oid(mgf_param.full) else {
                    return false;
                };
                mgf_hash_oid = Some(mh);
            }
            ASN1_TAG_CTX_EXPLICIT_2 => {
                let Some(slen) = parse_small_nonneg_der_int(field.value) else {
                    return false;
                };
                salt_len = Some(slen);
            }
            ASN1_TAG_CTX_EXPLICIT_3 => {
                if parse_small_nonneg_der_int(field.value) != Some(1) {
                    return false;
                }
            }
            _ => return false,
        }
        pos = field.next_pos;
    }

    hash_oid == Some(&OID_SHA256[..])
        && mgf_hash_oid == Some(&OID_SHA256[..])
        && salt_len == Some(RSA_PSS_SHA256_SALT_LEN)
}

/// Strictly parses and validates an X.509 signature `AlgorithmIdentifier`, rejecting any trailing
/// bytes, forbidden parameters on `ecdsa-with-SHA256`, non-`NULL` garbage on PKCS#1 v1.5 RSA, and
/// mismatched/missing `RSASSA-PSS-params`.
pub(crate) fn parse_validated_sig_alg_id(alg_der: &[u8]) -> Option<ValidatedX509SigAlg> {
    let alg_inner = read_exact_der_tlv(alg_der, ASN1_TAG_SEQUENCE)?;
    let oid_tlv = read_der_tlv(alg_inner, 0)?;
    if oid_tlv.tag != ASN1_TAG_OID || oid_tlv.value.is_empty() {
        return None;
    }
    let rem_pos = oid_tlv.next_pos;
    let oid = oid_tlv.value;
    if oid == OID_ECDSA_WITH_SHA256 {
        // RFC 5758 §3.2: parameters MUST be absent for ecdsa-with-SHA256.
        (rem_pos == alg_inner.len()).then_some(ValidatedX509SigAlg::EcdsaP256Sha256)
    } else if oid == OID_ECDSA_WITH_SHA384 {
        // RFC 5758 §3.2: parameters MUST be absent for ecdsa-with-SHA384.
        (rem_pos == alg_inner.len()).then_some(ValidatedX509SigAlg::EcdsaSha384)
    } else if oid == OID_SHA256_WITH_RSA_ENCRYPTION
        || oid == OID_SHA384_WITH_RSA_ENCRYPTION
        || oid == OID_SHA512_WITH_RSA_ENCRYPTION
    {
        // RFC 4055 §5: PKCS#1 v1.5 RSA signature AlgorithmIdentifier MUST have explicit DER NULL.
        let param = read_der_tlv(alg_inner, rem_pos)?;
        if param.tag != ASN1_TAG_NULL
            || !param.value.is_empty()
            || param.next_pos != alg_inner.len()
        {
            return None;
        }
        if oid == OID_SHA256_WITH_RSA_ENCRYPTION {
            Some(ValidatedX509SigAlg::RsaPkcs1Sha256)
        } else if oid == OID_SHA384_WITH_RSA_ENCRYPTION {
            Some(ValidatedX509SigAlg::RsaPkcs1Sha384)
        } else {
            Some(ValidatedX509SigAlg::RsaPkcs1Sha512)
        }
    } else if oid == OID_RSASSA_PSS {
        let param = read_der_tlv(alg_inner, rem_pos)?;
        if param.tag != ASN1_TAG_SEQUENCE
            || param.next_pos != alg_inner.len()
            || !validate_rsassa_pss_sha256_params(param.value)
        {
            return None;
        }
        Some(ValidatedX509SigAlg::RsaPssSha256)
    } else {
        None
    }
}

#[inline]
fn validate_spki_rsa_alg_id(alg_der: &[u8]) -> bool {
    let Some(alg_inner) = read_exact_der_tlv(alg_der, ASN1_TAG_SEQUENCE) else {
        return false;
    };
    let Some(oid_tlv) = read_der_tlv(alg_inner, 0) else {
        return false;
    };
    if oid_tlv.tag != ASN1_TAG_OID || oid_tlv.value.is_empty() {
        return false;
    }
    let rem_pos = oid_tlv.next_pos;
    if oid_tlv.value == OID_RSA_ENCRYPTION {
        let Some(param) = read_der_tlv(alg_inner, rem_pos) else {
            return false;
        };
        param.tag == ASN1_TAG_NULL && param.value.is_empty() && param.next_pos == alg_inner.len()
    } else if oid_tlv.value == OID_RSASSA_PSS {
        if rem_pos == alg_inner.len() {
            return true;
        }
        let Some(param) = read_der_tlv(alg_inner, rem_pos) else {
            return false;
        };
        param.tag == ASN1_TAG_SEQUENCE
            && param.next_pos == alg_inner.len()
            && validate_rsassa_pss_sha256_params(param.value)
    } else {
        false
    }
}

fn parse_ascii_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 4 {
        return None;
    }
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + u32::from(b - b'0');
    }
    Some(acc)
}

fn days_in_month_utc(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Converts a proleptic Gregorian UTC date `(year, month 1..=12, day 1..=31)` into days since
/// `1970-01-01` (Howard Hinnant's civil-from-days inverse).
fn days_from_civil_utc(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Parses an RFC 5280 DER `UTCTime` (`0x17`, `YYMMDDHHMMSSZ`) or `GeneralizedTime`
/// (`0x18`, `YYYYMMDDHHMMSSZ`) TLV into Unix epoch seconds (`i64`).
pub(crate) fn parse_x509_time_unix(tlv: &DerTlv<'_>) -> Option<i64> {
    let v = tlv.value;
    let (year, rest) = match tlv.tag {
        ASN1_TAG_UTC_TIME => {
            if v.len() != 13 || v[12] != b'Z' {
                return None;
            }
            let yy = parse_ascii_digits(&v[0..2])? as i64;
            let full_year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (full_year, &v[2..12])
        }
        ASN1_TAG_GENERALIZED_TIME => {
            if v.len() != 15 || v[14] != b'Z' {
                return None;
            }
            let yyyy = parse_ascii_digits(&v[0..4])? as i64;
            (yyyy, &v[4..14])
        }
        _ => return None,
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let minute = parse_ascii_digits(&rest[6..8])?;
    let second = parse_ascii_digits(&rest[8..10])?;
    let max_day = days_in_month_utc(year, month);
    if !(1..=12).contains(&month)
        || day == 0
        || day > max_day
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil_utc(year, month, day);
    let secs_in_day = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    days.checked_mul(86_400)?.checked_add(secs_in_day)
}

fn parse_validity_window(validity_inner: &[u8]) -> Option<(i64, i64)> {
    let nb_tlv = read_der_tlv(validity_inner, 0)?;
    let na_tlv = read_der_tlv(validity_inner, nb_tlv.next_pos)?;
    if na_tlv.next_pos != validity_inner.len() {
        return None;
    }
    let not_before = parse_x509_time_unix(&nb_tlv)?;
    let not_after = parse_x509_time_unix(&na_tlv)?;
    (not_before <= not_after).then_some((not_before, not_after))
}

/// Sequentially parsed RFC 5280 `TBSCertificate` fields.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ParsedTbsCertificate<'a> {
    pub sig_alg_full: &'a [u8],
    pub issuer_der: &'a [u8],
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub subject_der: &'a [u8],
    pub spki_full: &'a [u8],
    pub extensions_seq_inner: Option<&'a [u8]>,
}

/// Walks an X.509 `TBSCertificate ::= SEQUENCE` sequentially in strict field order.
pub(crate) fn parse_tbs_certificate(tbs_der: &[u8]) -> Option<ParsedTbsCertificate<'_>> {
    let inner = read_exact_der_tlv(tbs_der, ASN1_TAG_SEQUENCE)?;
    let mut cursor = 0usize;
    let first = read_der_tlv(inner, cursor)?;
    let version = if first.tag == ASN1_TAG_CTX_EXPLICIT_0 {
        let ver_int = read_exact_der_tlv(first.value, ASN1_TAG_INTEGER)?;
        if ver_int.len() != 1 || ver_int[0] > 2 {
            return None;
        }
        cursor = first.next_pos;
        ver_int[0]
    } else {
        0
    };

    let serial = read_der_tlv(inner, cursor)?;
    if serial.tag != ASN1_TAG_INTEGER || serial.value.is_empty() || serial.value.len() > 21 {
        return None;
    }
    let sig_alg = read_der_tlv(inner, serial.next_pos)?;
    if sig_alg.tag != ASN1_TAG_SEQUENCE || parse_validated_sig_alg_id(sig_alg.full).is_none() {
        return None;
    }
    let issuer = read_der_tlv(inner, sig_alg.next_pos)?;
    if issuer.tag != ASN1_TAG_SEQUENCE || issuer.value.is_empty() {
        return None;
    }
    let validity = read_der_tlv(inner, issuer.next_pos)?;
    if validity.tag != ASN1_TAG_SEQUENCE {
        return None;
    }
    let (not_before_unix, not_after_unix) = parse_validity_window(validity.value)?;
    let subject = read_der_tlv(inner, validity.next_pos)?;
    if subject.tag != ASN1_TAG_SEQUENCE {
        return None;
    }
    let spki = read_der_tlv(inner, subject.next_pos)?;
    if spki.tag != ASN1_TAG_SEQUENCE || spki.value.is_empty() {
        return None;
    }
    cursor = spki.next_pos;

    if cursor < inner.len() {
        let next = read_der_tlv(inner, cursor)?;
        if matches!(next.tag, ASN1_TAG_CTX_IMPLICIT_1 | ASN1_TAG_CTX_EXPLICIT_1) {
            if version == 0 {
                return None;
            }
            cursor = next.next_pos;
        }
    }
    if cursor < inner.len() {
        let next = read_der_tlv(inner, cursor)?;
        if matches!(next.tag, ASN1_TAG_CTX_IMPLICIT_2 | ASN1_TAG_CTX_EXPLICIT_2) {
            if version == 0 {
                return None;
            }
            cursor = next.next_pos;
        }
    }
    let mut extensions_seq_inner = None;
    if cursor < inner.len() {
        let ext_wrap = read_der_tlv(inner, cursor)?;
        if ext_wrap.tag != ASN1_TAG_CTX_EXPLICIT_3 || version != 2 {
            return None;
        }
        let ext_seq = read_exact_der_tlv(ext_wrap.value, ASN1_TAG_SEQUENCE)?;
        if ext_seq.is_empty() {
            return None;
        }
        extensions_seq_inner = Some(ext_seq);
        cursor = ext_wrap.next_pos;
    }
    if cursor != inner.len() {
        return None;
    }
    Some(ParsedTbsCertificate {
        sig_alg_full: sig_alg.full,
        issuer_der: issuer.full,
        not_before_unix,
        not_after_unix,
        subject_der: subject.full,
        spki_full: spki.full,
        extensions_seq_inner,
    })
}

/// Parses a PKCS#1 `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
pub(crate) fn parse_pkcs1_rsa_pubkey_der(der: &[u8]) -> Option<(&[u8], u32)> {
    let seq_inner = read_exact_der_tlv(der, ASN1_TAG_SEQUENCE)?;
    let mod_tlv = read_der_tlv(seq_inner, 0)?;
    if mod_tlv.tag != ASN1_TAG_INTEGER || mod_tlv.value.len() < 43 {
        return None;
    }
    let exp_tlv = read_der_tlv(seq_inner, mod_tlv.next_pos)?;
    if exp_tlv.tag != ASN1_TAG_INTEGER
        || exp_tlv.next_pos != seq_inner.len()
        || !(1..=4).contains(&exp_tlv.value.len())
        || (exp_tlv.value[0] & 0x80) != 0
    {
        return None;
    }
    let raw_mod = mod_tlv.value;
    if (raw_mod[0] & 0x80) != 0 {
        return None;
    }
    let modulus = if raw_mod[0] == 0x00 {
        if raw_mod.len() < 44 {
            return None;
        }
        &raw_mod[1..]
    } else {
        raw_mod
    };
    if modulus.len() > MAX_RSA_BYTES || modulus[0] == 0 || (modulus[modulus.len() - 1] & 1) == 0 {
        return None;
    }
    let mut exp = 0u32;
    for &b in exp_tlv.value {
        exp = (exp << 8) | u32::from(b);
    }
    (exp >= 3 && (exp & 1) == 1).then_some((modulus, exp))
}

/// Extracts `(modulus_be, exponent)` strictly from an X.509 `SubjectPublicKeyInfo` DER sequence.
pub(crate) fn parse_spki_inner_rsa_pubkey(spki_inner: &[u8]) -> Option<(&[u8], u32)> {
    let alg_tlv = read_der_tlv(spki_inner, 0)?;
    if alg_tlv.tag != ASN1_TAG_SEQUENCE || !validate_spki_rsa_alg_id(alg_tlv.full) {
        return None;
    }
    let bit_tlv = read_der_tlv(spki_inner, alg_tlv.next_pos)?;
    if bit_tlv.tag != ASN1_TAG_BIT_STRING
        || bit_tlv.next_pos != spki_inner.len()
        || bit_tlv.value.len() < 2
        || bit_tlv.value[0] != 0x00
    {
        return None;
    }
    parse_pkcs1_rsa_pubkey_der(&bit_tlv.value[1..])
}

pub(crate) fn parse_spki_rsa_pubkey(spki_der: &[u8]) -> Option<(&[u8], u32)> {
    let spki_inner = read_exact_der_tlv(spki_der, ASN1_TAG_SEQUENCE)?;
    parse_spki_inner_rsa_pubkey(spki_inner)
}

pub(crate) fn parse_spki_inner_ec_sec1<'a>(
    spki_inner: &'a [u8],
    curve_oid: &[u8],
    sec1_len: usize,
) -> Option<&'a [u8]> {
    let alg_tlv = read_der_tlv(spki_inner, 0)?;
    if alg_tlv.tag != ASN1_TAG_SEQUENCE {
        return None;
    }
    let oid1 = read_der_tlv(alg_tlv.value, 0)?;
    let oid2 = read_der_tlv(alg_tlv.value, oid1.next_pos)?;
    if oid1.tag != ASN1_TAG_OID
        || oid2.tag != ASN1_TAG_OID
        || oid2.next_pos != alg_tlv.value.len()
        || oid1.value != OID_ID_EC_PUBLIC_KEY
        || oid2.value != curve_oid
    {
        return None;
    }
    let bit_tlv = read_der_tlv(spki_inner, alg_tlv.next_pos)?;
    if bit_tlv.tag != ASN1_TAG_BIT_STRING
        || bit_tlv.next_pos != spki_inner.len()
        || bit_tlv.value.len() != 1 + sec1_len
        || bit_tlv.value[0] != 0x00
    {
        return None;
    }
    Some(&bit_tlv.value[1..])
}

fn parse_spki_p256_sec1(spki_der: &[u8]) -> Option<&[u8]> {
    let spki_inner = read_exact_der_tlv(spki_der, ASN1_TAG_SEQUENCE)?;
    parse_spki_inner_ec_sec1(spki_inner, &OID_PRIME256V1, P256_SEC1_PUBKEY_LEN)
}

fn parse_spki_p384_sec1(spki_der: &[u8]) -> Option<&[u8]> {
    let spki_inner = read_exact_der_tlv(spki_der, ASN1_TAG_SEQUENCE)?;
    parse_spki_inner_ec_sec1(spki_inner, &OID_ECDSA_SECP384R1, P384_SEC1_PUBKEY_LEN)
}

/// Extracts the 65-byte SEC 1 uncompressed P-256 point from either a standalone `SubjectPublicKeyInfo`
/// or a full X.509 `Certificate`'s `TBSCertificate.subjectPublicKeyInfo`.
pub(crate) fn extract_spki_or_cert_p256_sec1(der: &[u8]) -> Option<&[u8]> {
    if let Some(sec1) = parse_spki_p256_sec1(der) {
        return Some(sec1);
    }
    let (tbs_slice, _, _) = extract_x509_tbs_alg_and_sig(der)?;
    let tbs = parse_tbs_certificate(tbs_slice)?;
    parse_spki_p256_sec1(tbs.spki_full)
}

/// Extracts the 97-byte SEC 1 uncompressed P-384 point from either a standalone `SubjectPublicKeyInfo`
/// or a full X.509 `Certificate`'s `TBSCertificate.subjectPublicKeyInfo`.
pub(crate) fn extract_spki_or_cert_p384_sec1(der: &[u8]) -> Option<&[u8]> {
    if let Some(sec1) = parse_spki_p384_sec1(der) {
        return Some(sec1);
    }
    let (tbs_slice, _, _) = extract_x509_tbs_alg_and_sig(der)?;
    let tbs = parse_tbs_certificate(tbs_slice)?;
    parse_spki_p384_sec1(tbs.spki_full)
}

/// Parsed RFC 5280 §4.2.1.10 `NameConstraints` (`OID 2.5.29.30`, critical OR non-critical).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ParsedNameConstraints<'a> {
    pub permitted_subtrees: Option<&'a [u8]>,
    pub excluded_subtrees: Option<&'a [u8]>,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ParsedX509Extensions<'a> {
    pub basic_constraints: Option<(bool, Option<usize>)>,
    pub key_usage_byte0: Option<u8>,
    pub has_ext_key_usage: bool,
    pub eku_allows_server_auth: bool,
    pub eku_allows_ca_server_auth: bool,
    pub san_general_names: Option<&'a [u8]>,
    pub name_constraints: Option<ParsedNameConstraints<'a>>,
}

#[inline]
fn parse_canonical_der_bool(val: &[u8]) -> Option<bool> {
    if val.len() != 1 {
        return None;
    }
    match val[0] {
        0x00 => Some(false),
        0xff => Some(true),
        _ => None,
    }
}

fn parse_basic_constraints_value(ext_val: &[u8]) -> Option<(bool, Option<usize>)> {
    let bc_seq = read_exact_der_tlv(ext_val, ASN1_TAG_SEQUENCE)?;
    if bc_seq.is_empty() {
        return Some((false, None));
    }
    let mut pos = 0usize;
    let first = read_der_tlv(bc_seq, pos)?;
    let is_ca = if first.tag == ASN1_TAG_BOOLEAN {
        let b = parse_canonical_der_bool(first.value)?;
        pos = first.next_pos;
        b
    } else {
        false
    };
    let path_len = if pos < bc_seq.len() {
        let pl_tlv = read_der_tlv(bc_seq, pos)?;
        if pl_tlv.tag != ASN1_TAG_INTEGER
            || pl_tlv.next_pos != bc_seq.len()
            || !(1..=4).contains(&pl_tlv.value.len())
            || (pl_tlv.value[0] & 0x80) != 0
        {
            return None;
        }
        let mut val = 0usize;
        for &b in pl_tlv.value {
            val = (val << 8) | (b as usize);
        }
        Some(val)
    } else {
        None
    };
    Some((is_ca, path_len))
}

fn parse_key_usage_value(ext_val: &[u8]) -> Option<u8> {
    let bit_str = read_exact_der_tlv(ext_val, ASN1_TAG_BIT_STRING)?;
    if bit_str.is_empty() || bit_str[0] > 7 {
        return None;
    }
    if bit_str.len() == 1 {
        return (bit_str[0] == 0).then_some(0);
    }
    let unused = bit_str[0];
    if unused > 0 && (bit_str[bit_str.len() - 1] & ((1u8 << unused) - 1)) != 0 {
        return None;
    }
    Some(bit_str[1])
}

fn parse_ext_key_usage_value(ext_val: &[u8]) -> Option<(bool, bool)> {
    let seq_inner = read_exact_der_tlv(ext_val, ASN1_TAG_SEQUENCE)?;
    if seq_inner.is_empty() {
        return None;
    }
    let mut pos = 0usize;
    let mut has_server_auth = false;
    let mut has_any_eku = false;
    while pos < seq_inner.len() {
        let oid_tlv = read_der_tlv(seq_inner, pos)?;
        if oid_tlv.tag != ASN1_TAG_OID || oid_tlv.value.is_empty() {
            return None;
        }
        if oid_tlv.value == OID_KP_SERVER_AUTH {
            has_server_auth = true;
        } else if oid_tlv.value == OID_ANY_EXT_KEY_USAGE {
            has_any_eku = true;
        }
        pos = oid_tlv.next_pos;
    }
    Some((has_server_auth, has_server_auth || has_any_eku))
}

fn validate_general_subtrees(subtrees_inner: &[u8]) -> bool {
    if subtrees_inner.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    while pos < subtrees_inner.len() {
        let Some(gs) = read_der_tlv(subtrees_inner, pos) else {
            return false;
        };
        if gs.tag != ASN1_TAG_SEQUENCE || gs.value.is_empty() {
            return false;
        }
        let Some(base) = read_der_tlv(gs.value, 0) else {
            return false;
        };
        // Only support well-formed DNS (`[2]`) and IPv4/IPv6 CIDR (`[7]`, 8 or 32 B) subtrees;
        // fail closed on unsupported name forms so unknown constraints are never bypassed.
        match base.tag {
            SAN_TAG_DNS_NAME => {
                if base
                    .value
                    .iter()
                    .any(|&b| b <= 0x20 || b >= 0x7f || b == b'*')
                {
                    return false;
                }
            }
            SAN_TAG_IP_ADDRESS => {
                if base.value.len() != 8 && base.value.len() != 32 {
                    return false;
                }
            }
            _ => return false,
        }
        // RFC 5280 §4.2.1.10: `minimum` MUST be 0 (default, omitted in DER) and `maximum` absent.
        if base.next_pos != gs.value.len() {
            let Some(min_tlv) = read_der_tlv(gs.value, base.next_pos) else {
                return false;
            };
            if min_tlv.tag != ASN1_TAG_CTX_IMPLICIT_0
                || min_tlv.value != [0x00]
                || min_tlv.next_pos != gs.value.len()
            {
                return false;
            }
        }
        pos = gs.next_pos;
    }
    true
}

pub(crate) fn parse_name_constraints_inner(seq_inner: &[u8]) -> Option<ParsedNameConstraints<'_>> {
    // RFC 5280 §4.2.1.10: empty NameConstraints SEQUENCE MUST be rejected.
    if seq_inner.is_empty() {
        return None;
    }
    let mut out = ParsedNameConstraints::default();
    let mut pos = 0usize;
    let mut saw_excluded = false;
    while pos < seq_inner.len() {
        let tlv = read_der_tlv(seq_inner, pos)?;
        match tlv.tag {
            ASN1_TAG_CTX_EXPLICIT_0 if out.permitted_subtrees.is_none() && !saw_excluded => {
                if !validate_general_subtrees(tlv.value) {
                    return None;
                }
                out.permitted_subtrees = Some(tlv.value);
            }
            ASN1_TAG_CTX_EXPLICIT_1 if out.excluded_subtrees.is_none() => {
                if !validate_general_subtrees(tlv.value) {
                    return None;
                }
                saw_excluded = true;
                out.excluded_subtrees = Some(tlv.value);
            }
            _ => return None,
        }
        pos = tlv.next_pos;
    }
    Some(out)
}

fn parse_name_constraints_value(ext_val: &[u8]) -> Option<ParsedNameConstraints<'_>> {
    let seq_inner = read_exact_der_tlv(ext_val, ASN1_TAG_SEQUENCE)?;
    parse_name_constraints_inner(seq_inner)
}

#[inline]
fn strip_trailing_dns_dot(name: &[u8]) -> &[u8] {
    match name.strip_suffix(b".") {
        Some(trimmed) => trimmed,
        None => name,
    }
}

fn dns_name_within_subtree(candidate: &[u8], constraint: &[u8], for_exclusion: bool) -> bool {
    let cand = strip_trailing_dns_dot(candidate);
    let cons = strip_trailing_dns_dot(constraint);
    if cons.is_empty() {
        return true;
    }
    // Wildcard SAN `*.a.example.com`: for permitted, `a.example.com` must lie in subtree;
    // for excluded, also reject if an excluded subdomain `bad.a.example.com` sits under `a.example.com`!
    if let Some(wild_base) = cand.strip_prefix(b"*.") {
        if let Some(dot_cons) = cons.strip_prefix(b".") {
            if wild_base.eq_ignore_ascii_case(dot_cons) {
                return true;
            }
            if wild_base.len() > dot_cons.len() + 1 {
                let sp = wild_base.len() - dot_cons.len();
                if wild_base[sp - 1] == b'.' && wild_base[sp..].eq_ignore_ascii_case(dot_cons) {
                    return true;
                }
            }
            return for_exclusion
                && dot_cons.len() > wild_base.len() + 1
                && dot_cons[dot_cons.len() - wild_base.len() - 1] == b'.'
                && dot_cons[dot_cons.len() - wild_base.len()..].eq_ignore_ascii_case(wild_base);
        }
        if wild_base.eq_ignore_ascii_case(cons) {
            return true;
        }
        if wild_base.len() > cons.len() + 1 {
            let sp = wild_base.len() - cons.len();
            if wild_base[sp - 1] == b'.' && wild_base[sp..].eq_ignore_ascii_case(cons) {
                return true;
            }
        }
        return for_exclusion
            && cons.len() > wild_base.len() + 1
            && cons[cons.len() - wild_base.len() - 1] == b'.'
            && cons[cons.len() - wild_base.len()..].eq_ignore_ascii_case(wild_base);
    }

    if let Some(dot_cons) = cons.strip_prefix(b".") {
        if cand.len() <= dot_cons.len() + 1 {
            return false;
        }
        let sp = cand.len() - dot_cons.len();
        cand[sp - 1] == b'.' && cand[sp..].eq_ignore_ascii_case(dot_cons)
    } else if cand.eq_ignore_ascii_case(cons) {
        true
    } else if cand.len() > cons.len() + 1 {
        let sp = cand.len() - cons.len();
        cand[sp - 1] == b'.' && cand[sp..].eq_ignore_ascii_case(cons)
    } else {
        false
    }
}

fn ip_within_cidr_subtree(ip: &[u8], addr_and_mask: &[u8]) -> bool {
    let n = ip.len();
    if addr_and_mask.len() != n * 2 {
        return false;
    }
    let net = &addr_and_mask[..n];
    let mask = &addr_and_mask[n..];
    for i in 0..n {
        if (ip[i] & mask[i]) != (net[i] & mask[i]) {
            return false;
        }
    }
    true
}

fn check_single_name_against_nc(gn_tag: u8, gn_val: &[u8], nc: &ParsedNameConstraints<'_>) -> bool {
    if let Some(excl) = nc.excluded_subtrees {
        let mut pos = 0usize;
        while pos < excl.len() {
            let Some(gs) = read_der_tlv(excl, pos) else {
                return false;
            };
            let Some(base) = read_der_tlv(gs.value, 0) else {
                return false;
            };
            if base.tag == gn_tag {
                let hit = match gn_tag {
                    SAN_TAG_DNS_NAME => dns_name_within_subtree(gn_val, base.value, true),
                    SAN_TAG_IP_ADDRESS => ip_within_cidr_subtree(gn_val, base.value),
                    _ => true,
                };
                if hit {
                    return false;
                }
            }
            pos = gs.next_pos;
        }
    }
    if let Some(perm) = nc.permitted_subtrees {
        let mut has_type_constraint = false;
        let mut matched_any = false;
        let mut pos = 0usize;
        while pos < perm.len() {
            let Some(gs) = read_der_tlv(perm, pos) else {
                return false;
            };
            let Some(base) = read_der_tlv(gs.value, 0) else {
                return false;
            };
            if base.tag == gn_tag {
                has_type_constraint = true;
                let ok = match gn_tag {
                    SAN_TAG_DNS_NAME => dns_name_within_subtree(gn_val, base.value, false),
                    SAN_TAG_IP_ADDRESS => ip_within_cidr_subtree(gn_val, base.value),
                    _ => false,
                };
                if ok {
                    matched_any = true;
                }
            }
            pos = gs.next_pos;
        }
        if has_type_constraint && !matched_any {
            return false;
        }
    }
    true
}

/// Enforces a CA's `NameConstraints` (critical OR non-critical) over every `GeneralName` in a
/// subordinate certificate's `SubjectAltName` extension.
pub(crate) fn san_satisfies_name_constraints(
    san_seq_opt: Option<&[u8]>,
    nc: &ParsedNameConstraints<'_>,
) -> bool {
    let Some(san_seq) = san_seq_opt else {
        return true;
    };
    let mut pos = 0usize;
    while pos < san_seq.len() {
        let Some(gn) = read_der_tlv(san_seq, pos) else {
            return false;
        };
        if !check_single_name_against_nc(gn.tag, gn.value, nc) {
            return false;
        }
        pos = gn.next_pos;
    }
    true
}

fn parse_single_extension<'a>(ext_inner: &'a [u8], out: &mut ParsedX509Extensions<'a>) -> bool {
    let Some(oid_tlv) = read_der_tlv(ext_inner, 0) else {
        return false;
    };
    if oid_tlv.tag != ASN1_TAG_OID || oid_tlv.value.is_empty() {
        return false;
    }
    let Some(second) = read_der_tlv(ext_inner, oid_tlv.next_pos) else {
        return false;
    };
    let (critical, val_tlv) = if second.tag == ASN1_TAG_BOOLEAN {
        let Some(crit) = parse_canonical_der_bool(second.value) else {
            return false;
        };
        let Some(third) = read_der_tlv(ext_inner, second.next_pos) else {
            return false;
        };
        (crit, third)
    } else {
        (false, second)
    };
    if val_tlv.tag != ASN1_TAG_OCTET_STRING || val_tlv.next_pos != ext_inner.len() {
        return false;
    }

    let oid = oid_tlv.value;
    if oid == OID_BASIC_CONSTRAINTS {
        if out.basic_constraints.is_some() {
            return false;
        }
        let Some(bc) = parse_basic_constraints_value(val_tlv.value) else {
            return false;
        };
        out.basic_constraints = Some(bc);
    } else if oid == OID_KEY_USAGE {
        if out.key_usage_byte0.is_some() {
            return false;
        }
        let Some(ku) = parse_key_usage_value(val_tlv.value) else {
            return false;
        };
        out.key_usage_byte0 = Some(ku);
    } else if oid == OID_EXT_KEY_USAGE {
        if out.has_ext_key_usage {
            return false;
        }
        let Some((allows_leaf, allows_ca)) = parse_ext_key_usage_value(val_tlv.value) else {
            return false;
        };
        out.has_ext_key_usage = true;
        out.eku_allows_server_auth = allows_leaf;
        out.eku_allows_ca_server_auth = allows_ca;
    } else if oid == OID_NAME_CONSTRAINTS {
        // Enforce RFC 5280 §4.2.1.10 NameConstraints (2.5.29.30) even when marked non-critical!
        if out.name_constraints.is_some() {
            return false;
        }
        let Some(nc) = parse_name_constraints_value(val_tlv.value) else {
            return false;
        };
        out.name_constraints = Some(nc);
    } else if oid == OID_SUBJECT_ALT_NAME {
        if out.san_general_names.is_some() {
            return false;
        }
        let Some(gn_seq) = read_exact_der_tlv(val_tlv.value, ASN1_TAG_SEQUENCE) else {
            return false;
        };
        if gn_seq.is_empty() {
            return false;
        }
        out.san_general_names = Some(gn_seq);
    } else if critical {
        // RFC 5280 §4.2: Reject any unhandled critical extension (including NameConstraints
        // 2.5.29.30, PolicyConstraints 2.5.29.36, InhibitAnyPolicy 2.5.29.54, or unknown OIDs).
        return false;
    }
    true
}

/// Walks `TBSCertificate.[3] extensions` (`SEQUENCE SIZE (1..MAX) OF Extension`).
pub(crate) fn parse_x509_extensions(ext_seq_inner: &[u8]) -> Option<ParsedX509Extensions<'_>> {
    let mut out = ParsedX509Extensions::default();
    let mut pos = 0usize;
    while pos < ext_seq_inner.len() {
        let ext_tlv = read_der_tlv(ext_seq_inner, pos)?;
        if ext_tlv.tag != ASN1_TAG_SEQUENCE || !parse_single_extension(ext_tlv.value, &mut out) {
            return None;
        }
        pos = ext_tlv.next_pos;
    }
    Some(out)
}

enum TargetHostKind<'a> {
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    Dns(&'a [u8]),
}

fn parse_ipv4_exact_octets(s: &[u8]) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut idx = 0usize;
    for part in s.split(|&b| b == b'.') {
        if idx >= 4 || part.is_empty() || part.len() > 3 || (part.len() > 1 && part[0] == b'0') {
            return None;
        }
        let val = parse_ascii_digits(part)?;
        if val > 255 {
            return None;
        }
        octets[idx] = val as u8;
        idx += 1;
    }
    (idx == 4).then_some(octets)
}

fn parse_ipv6_exact_octets(raw: &[u8]) -> Option<[u8; 16]> {
    let s = match raw.strip_prefix(b"[").and_then(|r| r.strip_suffix(b"]")) {
        Some(inner) => inner,
        None => raw,
    };
    if !s.contains(&b':') {
        return None;
    }
    let words = crate::net::parse_ipv6_words_for_tls(s)?;
    let mut out = [0u8; 16];
    for (i, &w) in words.iter().enumerate() {
        out[i * 2] = (w >> 8) as u8;
        out[i * 2 + 1] = (w & 0xff) as u8;
    }
    Some(out)
}

fn classify_target_hostname(hostname: &[u8]) -> Option<TargetHostKind<'_>> {
    let trimmed = strip_trailing_dns_dot(hostname);
    if trimmed.is_empty()
        || trimmed
            .iter()
            .any(|&b| b <= 0x20 || b >= 0x7f || matches!(b, b'/' | b'\\' | b'@'))
    {
        return None;
    }
    if trimmed.starts_with(b"[") || trimmed.contains(&b':') {
        return parse_ipv6_exact_octets(trimmed).map(TargetHostKind::Ipv6);
    }
    if let Some(ip4) = parse_ipv4_exact_octets(trimmed) {
        return Some(TargetHostKind::Ipv4(ip4));
    }
    if trimmed
        .split(|&b| b == b'.')
        .all(|l| !l.is_empty() && l.iter().all(u8::is_ascii_digit))
    {
        return None;
    }
    Some(TargetHostKind::Dns(trimmed))
}

fn is_valid_dns_label(lbl: &[u8]) -> bool {
    !lbl.is_empty()
        && lbl.len() <= 63
        && !lbl.starts_with(b"-")
        && !lbl.ends_with(b"-")
        && lbl
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// RFC 6125 §6.4.3 single-label DNS name matcher (forbidding partial-label wildcards and
/// single-label TLD wildcards such as `*` or `*.com`).
pub(crate) fn dns_san_matches_hostname(hostname: &[u8], pattern: &[u8]) -> bool {
    let host = strip_trailing_dns_dot(hostname);
    if host.is_empty() || pattern.is_empty() || pattern.ends_with(b".") {
        return false;
    }
    if !host.split(|&b| b == b'.').all(is_valid_dns_label) {
        return false;
    }
    if let Some(suffix_no_dot) = pattern.strip_prefix(b"*.") {
        // Reject single-label TLD (`*.com`) AND multi-label Public Suffix List wildcards
        // (`*.co.uk`, `*.com.au`, `*.github.io`, `*.org.uk`, etc.), plus XN-- wildcard labels.
        if suffix_no_dot.contains(&b'*')
            || !suffix_no_dot.contains(&b'.')
            || crate::net::is_public_suffix_cookie_domain(suffix_no_dot)
            || !suffix_no_dot.split(|&b| b == b'.').all(is_valid_dns_label)
        {
            return false;
        }
        let suffix_with_dot = &pattern[1..];
        if host.len() <= suffix_with_dot.len() {
            return false;
        }
        let prefix_len = host.len() - suffix_with_dot.len();
        let left_label = &host[..prefix_len];
        if left_label.is_empty() || left_label.contains(&b'.') {
            return false;
        }
        host[prefix_len..].eq_ignore_ascii_case(suffix_with_dot)
    } else {
        !pattern.contains(&b'*')
            && pattern.split(|&b| b == b'.').all(is_valid_dns_label)
            && host.eq_ignore_ascii_case(pattern)
    }
}

/// Matches `hostname` strictly against `SubjectAltName` `GeneralNames` (`[2] dNSName` for
/// DNS names, `[7] iPAddress` exact 4- or 16-byte octets for IP literals).
pub(crate) fn san_matches_target_host(san_seq_inner: &[u8], hostname: &[u8]) -> bool {
    let Some(target) = classify_target_hostname(hostname) else {
        return false;
    };
    let mut pos = 0usize;
    let mut matched = false;
    while pos < san_seq_inner.len() {
        let Some(gn) = read_der_tlv(san_seq_inner, pos) else {
            return false;
        };
        match (&target, gn.tag) {
            (TargetHostKind::Dns(dns_host), SAN_TAG_DNS_NAME)
                if dns_san_matches_hostname(dns_host, gn.value) =>
            {
                matched = true;
            }
            (TargetHostKind::Ipv4(ip4), SAN_TAG_IP_ADDRESS) if gn.value == ip4 => {
                matched = true;
            }
            (TargetHostKind::Ipv6(ip6), SAN_TAG_IP_ADDRESS) if gn.value == ip6 => {
                matched = true;
            }
            _ => {}
        }
        pos = gn.next_pos;
    }
    matched
}
