//! Bare-metal `#![no_std]` RSA big-integer modular exponentiation, RFC 8017 §9.2
//! EMSA-PKCS1-v1_5 (requiring mandatory SHA-256 `DigestInfo` ASN.1 DER prefix), and
//! RFC 8017 §9.1 / RFC 8446 §4.2.3 EMSA-PSS (`rsa_pss_rsae_sha256`, `0x0804`).

use core::cmp::Ordering;

use super::{constant_time_eq, Sha256};

pub const MAX_RSA_BYTES: usize = 512;
const MAX_RSA_LIMBS: usize = MAX_RSA_BYTES / 8;

/// Minimum production RSA modulus size (`2048` bits = `256` bytes, NIST SP 800-131A).
pub const MIN_PROD_RSA_MOD_BYTES: usize = 256;

/// RFC 8446 §4.2.3 salt length for `rsa_pss_rsae_sha256` (`sLen == hLen == 32`).
pub const RSA_PSS_SHA256_SALT_LEN: usize = 32;
const SHA256_HASH_LEN: usize = 32;
const EMSA_PSS_TRAILER_BYTE: u8 = 0xbc;
/// Minimum RSA modulus byte length for EMSA-PKCS1-v1_5 SHA-256 (`11 + 19 + 32 = 62`).
const MIN_PKCS1_V15_SHA256_MOD_BYTES: usize = 62;
/// Minimum encoded message byte length for EMSA-PSS SHA-256 (`32 + 32 + 2 = 66`).
const MIN_PSS_SHA256_EM_BYTES: usize = SHA256_HASH_LEN + RSA_PSS_SHA256_SALT_LEN + 2;

/// Standard ASN.1 DER `DigestInfo` prefix for SHA-256 (RFC 8017 §9.2).
pub const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Standard ASN.1 DER `DigestInfo` prefix for SHA-384 (RFC 8017 §9.2).
pub const SHA384_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05,
    0x00, 0x04, 0x30,
];

/// Standard ASN.1 DER `DigestInfo` prefix for SHA-512 (RFC 8017 §9.2).
pub const SHA512_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

/// Test-only Root CA RSA public exponent (`e = 65537`), gated strictly out of production builds.
#[cfg(test)]
pub const PINNED_ROOT_CA_EXP: u32 = 65537;

/// Test-only 512-bit (64-byte) Root CA RSA modulus `N = p * q`, gated strictly behind `#[cfg(test)]`.
#[cfg(test)]
pub const PINNED_ROOT_CA_MODULUS: [u8; 64] = [
    0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x68, 0x52, 0xe9, 0xb3, 0x70, 0xef, 0x35, 0x20, 0x9b,
    0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0xa5, 0xcf, 0xe3,
    0xa5, 0x80, 0x6f, 0x3b, 0x4b, 0x18, 0x9c, 0xb6, 0x13, 0x52, 0xd0, 0x26, 0x2c, 0x73, 0x0a, 0x19,
];

/// Test-only ASN.1 DER RSA public key (`SEQUENCE { modulus INTEGER, publicExponent INTEGER }`),
/// gated strictly behind `#[cfg(test)]` and never included in [`super::WEBPKI_ROOT_ANCHORS`].
#[cfg(test)]
pub const TRUSTED_ROOT_CA_DER: [u8; 74] = [
    0x30, 0x48, 0x02, 0x41, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x68, 0x52, 0xe9, 0xb3,
    0x70, 0xef, 0x35, 0x20, 0x9b, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x08, 0xa5, 0xcf, 0xe3, 0xa5, 0x80, 0x6f, 0x3b, 0x4b, 0x18, 0x9c, 0xb6, 0x13, 0x52, 0xd0,
    0x26, 0x2c, 0x73, 0x0a, 0x19, 0x02, 0x03, 0x01, 0x00, 0x01,
];

#[inline]
pub(crate) fn big_cmp_be(a: &[u8], b: &[u8]) -> Ordering {
    for i in 0..a.len() {
        if a[i] != b[i] {
            return if a[i] < b[i] {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }
    }
    Ordering::Equal
}

#[inline]
fn limbs_ge(a: &[u64], b: &[u64]) -> bool {
    let mut i = a.len();
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

#[inline]
fn limbs_sub_assign(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        a[i] = d2;
        borrow = u64::from(b1 || b2);
    }
}

#[inline]
fn limbs_sub_into(a: &[u64], b: &[u64], out: &mut [u64]) {
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        out[i] = d2;
        borrow = u64::from(b1 || b2);
    }
}

#[inline]
fn limbs_shl1_mod(a: &mut [u64], n: &[u64]) {
    let mut carry = 0u64;
    for slot in a.iter_mut() {
        let next = *slot >> 63;
        *slot = (*slot << 1) | carry;
        carry = next;
    }
    if carry != 0 || limbs_ge(a, n) {
        limbs_sub_assign(a, n);
    }
}

fn load_be_into_le_limbs(bytes: &[u8], out: &mut [u64]) {
    out.fill(0);
    let len = bytes.len();
    for (idx, &b) in bytes.iter().enumerate() {
        let rev = len - 1 - idx;
        out[rev / 8] |= u64::from(b) << ((rev % 8) * 8);
    }
}

fn store_le_limbs_into_be(limbs: &[u64], out: &mut [u8]) {
    out.fill(0);
    let out_len = out.len();
    for (idx, dst) in out.iter_mut().enumerate() {
        let rev = out_len - 1 - idx;
        let limb_idx = rev / 8;
        if limb_idx < limbs.len() {
            *dst = (limbs[limb_idx] >> ((rev % 8) * 8)) as u8;
        }
    }
}

fn reduce_be_bytes_mod_limbs(val: &[u8], n: &[u64], rem: &mut [u64]) {
    let mut first_nz = 0usize;
    while first_nz < val.len() && val[first_nz] == 0 {
        first_nz += 1;
    }
    let trimmed = &val[first_nz..];
    if trimmed.len() <= n.len() * 8 {
        load_be_into_le_limbs(trimmed, rem);
        while limbs_ge(rem, n) {
            limbs_sub_assign(rem, n);
        }
        return;
    }
    rem.fill(0);
    for &byte in trimmed {
        for bit in (0..8).rev() {
            limbs_shl1_mod(rem, n);
            if ((byte >> bit) & 1) != 0 {
                rem[0] |= 1;
                if limbs_ge(rem, n) {
                    limbs_sub_assign(rem, n);
                }
            }
        }
    }
}

/// Computes `-n0^{-1} mod 2^64` for odd `n0` via 6 quadratic Newton-Raphson iterations.
#[inline]
const fn mont_neg_inv_u64(n0: u64) -> u64 {
    let mut inv: u64 = 1;
    let mut step = 0;
    while step < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
        step += 1;
    }
    inv.wrapping_neg()
}

/// Coarsely Integrated Operand Scanning (CIOS) `u64`-limb Montgomery multiplication:
/// computes `out = (a * b * R^{-1}) mod n` for `R = 2^{64 * n.len()}` (`1 <= n.len() <= 64`).
fn mont_mul_limbs(a: &[u64], b: &[u64], n: &[u64], n0_inv: u64, out: &mut [u64]) {
    let l = n.len();
    let mut t = [0u64; MAX_RSA_LIMBS + 2];
    for &ai_u64 in a.iter().take(l) {
        let ai = u128::from(ai_u64);
        let mut carry = 0u128;
        for j in 0..l {
            let prod = u128::from(t[j]) + ai * u128::from(b[j]) + carry;
            t[j] = prod as u64;
            carry = prod >> 64;
        }
        let s1 = u128::from(t[l]) + carry;
        t[l] = s1 as u64;
        t[l + 1] = t[l + 1].wrapping_add((s1 >> 64) as u64);

        let u = u128::from(t[0].wrapping_mul(n0_inv));
        let mut rcarry = (u128::from(t[0]) + u * u128::from(n[0])) >> 64;
        for j in 1..l {
            let prod = u128::from(t[j]) + u * u128::from(n[j]) + rcarry;
            t[j - 1] = prod as u64;
            rcarry = prod >> 64;
        }
        let s2 = u128::from(t[l]) + rcarry;
        t[l - 1] = s2 as u64;
        let s3 = u128::from(t[l + 1]) + (s2 >> 64);
        t[l] = s3 as u64;
        t[l + 1] = (s3 >> 64) as u64;
    }
    if t[l] != 0 || limbs_ge(&t[..l], n) {
        limbs_sub_into(&t[..l], n, out);
    } else {
        out.copy_from_slice(&t[..l]);
    }
}

/// Computes big-endian modular exponentiation `out = (base ^ exp_be) mod modulus` using
/// `u64`-limb CIOS Montgomery multiplication for odd moduli up to 4096 bits (`MAX_RSA_BYTES = 512`).
pub fn mod_pow_bytes_be(base: &[u8], exp_be: &[u8], modulus: &[u8], out: &mut [u8]) -> bool {
    let k = modulus.len();
    if k == 0 || k > MAX_RSA_BYTES || out.len() != k {
        return false;
    }
    let mut mod_nz = 0usize;
    while mod_nz < k && modulus[mod_nz] == 0 {
        mod_nz += 1;
    }
    if mod_nz == k || (modulus[k - 1] & 1) == 0 {
        return false;
    }
    let mod_trim = &modulus[mod_nz..];
    if mod_trim == [1] {
        out.fill(0);
        return true;
    }
    let l = mod_trim.len().div_ceil(8);
    let mut n_buf = [0u64; MAX_RSA_LIMBS];
    load_be_into_le_limbs(mod_trim, &mut n_buf[..l]);
    let n = &n_buf[..l];
    let n0_inv = mont_neg_inv_u64(n[0]);

    let mut exp_nz = 0usize;
    while exp_nz < exp_be.len() && exp_be[exp_nz] == 0 {
        exp_nz += 1;
    }
    if exp_nz == exp_be.len() {
        out.fill(0);
        out[k - 1] = 1;
        return true;
    }

    // Compute R mod N (`2^(64*l) mod N`) and R^2 mod N (`2^(128*l) mod N`).
    let mut r_mod_n = [0u64; MAX_RSA_LIMBS];
    r_mod_n[0] = 1;
    for _ in 0..(l * 64) {
        limbs_shl1_mod(&mut r_mod_n[..l], n);
    }
    let mut r2_mod_n = [0u64; MAX_RSA_LIMBS];
    r2_mod_n[..l].copy_from_slice(&r_mod_n[..l]);
    for _ in 0..(l * 64) {
        limbs_shl1_mod(&mut r2_mod_n[..l], n);
    }

    let mut base_rem = [0u64; MAX_RSA_LIMBS];
    reduce_be_bytes_mod_limbs(base, n, &mut base_rem[..l]);
    let mut base_mont = [0u64; MAX_RSA_LIMBS];
    mont_mul_limbs(
        &base_rem[..l],
        &r2_mod_n[..l],
        n,
        n0_inv,
        &mut base_mont[..l],
    );

    // Initialize accumulator to base_mont at highest set bit of exp_be to avoid redundant leading squarings.
    let mut acc = [0u64; MAX_RSA_LIMBS];
    acc[..l].copy_from_slice(&base_mont[..l]);
    let mut tmp = [0u64; MAX_RSA_LIMBS];

    let first_byte = exp_be[exp_nz];
    let top_bit = 7 - (first_byte.leading_zeros() as usize);
    for bit in (0..top_bit).rev() {
        mont_mul_limbs(&acc[..l], &acc[..l], n, n0_inv, &mut tmp[..l]);
        acc[..l].copy_from_slice(&tmp[..l]);
        if ((first_byte >> bit) & 1) != 0 {
            mont_mul_limbs(&acc[..l], &base_mont[..l], n, n0_inv, &mut tmp[..l]);
            acc[..l].copy_from_slice(&tmp[..l]);
        }
    }
    for &byte in &exp_be[exp_nz + 1..] {
        for bit in (0..8).rev() {
            mont_mul_limbs(&acc[..l], &acc[..l], n, n0_inv, &mut tmp[..l]);
            acc[..l].copy_from_slice(&tmp[..l]);
            if ((byte >> bit) & 1) != 0 {
                mont_mul_limbs(&acc[..l], &base_mont[..l], n, n0_inv, &mut tmp[..l]);
                acc[..l].copy_from_slice(&tmp[..l]);
            }
        }
    }

    let mut one = [0u64; MAX_RSA_LIMBS];
    one[0] = 1;
    mont_mul_limbs(&acc[..l], &one[..l], n, n0_inv, &mut tmp[..l]);
    store_le_limbs_into_be(&tmp[..l], out);
    true
}

/// Computes big-endian modular exponentiation `out = (sig ^ exp) mod modulus`.
pub fn mod_pow_be(sig: &[u8], exp: u32, modulus: &[u8], out: &mut [u8]) -> bool {
    let exp_bytes = exp.to_be_bytes();
    mod_pow_bytes_be(sig, &exp_bytes, modulus, out)
}

/// Encodes a 32-byte SHA-256 `digest` using RFC 8017 §9.2 EMSA-PKCS1-v1_5 padding
/// with mandatory 19-byte ASN.1 `DigestInfo` prefix into `out` (`k >= 62`).
pub fn rsa_pkcs1_v15_sha256_encode(digest: &[u8; 32], out: &mut [u8]) -> bool {
    let k = out.len();
    if !(MIN_PKCS1_V15_SHA256_MOD_BYTES..=MAX_RSA_BYTES).contains(&k) {
        return false;
    }
    let t_len = SHA256_DIGEST_INFO_PREFIX.len() + SHA256_HASH_LEN;
    let ps_len = k - 3 - t_len;
    out[0] = 0x00;
    out[1] = 0x01;
    out[2..2 + ps_len].fill(0xff);
    out[2 + ps_len] = 0x00;
    let t_start = 3 + ps_len;
    out[t_start..t_start + SHA256_DIGEST_INFO_PREFIX.len()]
        .copy_from_slice(&SHA256_DIGEST_INFO_PREFIX);
    out[t_start + SHA256_DIGEST_INFO_PREFIX.len()..k].copy_from_slice(digest);
    true
}

/// Computes an RSA-PKCS#1 v1.5 SHA-256 signature `sig_out = (EM(digest) ^ priv_exp_be) mod modulus`.
pub fn rsa_sign_sha256(
    modulus: &[u8],
    priv_exp_be: &[u8],
    digest: &[u8; 32],
    sig_out: &mut [u8],
) -> bool {
    let k = modulus.len();
    if !(MIN_PKCS1_V15_SHA256_MOD_BYTES..=MAX_RSA_BYTES).contains(&k) || sig_out.len() != k {
        return false;
    }
    let mut em = [0u8; MAX_RSA_BYTES];
    if !rsa_pkcs1_v15_sha256_encode(digest, &mut em[..k]) {
        return false;
    }
    mod_pow_bytes_be(&em[..k], priv_exp_be, modulus, sig_out)
}

fn rsa_verify_pkcs1_v15_with_prefix(
    modulus: &[u8],
    exp: u32,
    digest_info_prefix: &[u8],
    digest: &[u8],
    sig: &[u8],
) -> bool {
    let k = modulus.len();
    let min_pkcs1 = 11 + digest_info_prefix.len() + digest.len();
    #[cfg(not(test))]
    let min_mod = MIN_PROD_RSA_MOD_BYTES.max(min_pkcs1);
    #[cfg(test)]
    let min_mod = min_pkcs1.max(MIN_PKCS1_V15_SHA256_MOD_BYTES);
    if !(min_mod..=MAX_RSA_BYTES).contains(&k)
        || modulus[0] == 0
        || (modulus[k - 1] & 1) == 0
        || sig.len() != k
        || big_cmp_be(sig, modulus) != Ordering::Less
        || exp < 3
        || (exp & 1) == 0
    {
        return false;
    }
    let mut em = [0u8; MAX_RSA_BYTES];
    if !mod_pow_be(sig, exp, modulus, &mut em[..k]) {
        return false;
    }
    if em[0] != 0x00 || em[1] != 0x01 {
        return false;
    }
    let mut sep_idx = 2usize;
    while sep_idx < k && em[sep_idx] == 0xff {
        sep_idx += 1;
    }
    let ps_len = sep_idx - 2;
    if ps_len < 8 || sep_idx >= k || em[sep_idx] != 0x00 {
        return false;
    }
    let payload = &em[sep_idx + 1..k];
    if payload.len() != digest_info_prefix.len() + digest.len() {
        return false;
    }
    let prefix_ok = constant_time_eq(&payload[..digest_info_prefix.len()], digest_info_prefix);
    let digest_ok = constant_time_eq(&payload[digest_info_prefix.len()..], digest);
    prefix_ok && digest_ok
}

/// Verifies an RSA-PKCS#1 v1.5 / SHA-256 signature (RFC 8017 §8.2.2 / §9.2) by computing
/// `em = sig^exp mod modulus` and requiring the exact 19-byte ASN.1 `DigestInfo` prefix
/// followed by the 32-byte SHA-256 `digest` (constant-time comparison).
pub fn rsa_verify_sha256(modulus: &[u8], exp: u32, digest: &[u8; 32], sig: &[u8]) -> bool {
    rsa_verify_pkcs1_v15_with_prefix(modulus, exp, &SHA256_DIGEST_INFO_PREFIX, digest, sig)
}

/// Verifies an RSA-PKCS#1 v1.5 / SHA-384 signature (RFC 8017 §8.2.2 / §9.2).
pub fn rsa_verify_sha384(modulus: &[u8], exp: u32, digest: &[u8; 48], sig: &[u8]) -> bool {
    rsa_verify_pkcs1_v15_with_prefix(modulus, exp, &SHA384_DIGEST_INFO_PREFIX, digest, sig)
}

/// Verifies an RSA-PKCS#1 v1.5 / SHA-512 signature (RFC 8017 §8.2.2 / §9.2).
pub fn rsa_verify_sha512(modulus: &[u8], exp: u32, digest: &[u8; 64], sig: &[u8]) -> bool {
    rsa_verify_pkcs1_v15_with_prefix(modulus, exp, &SHA512_DIGEST_INFO_PREFIX, digest, sig)
}

/// RFC 8017 §B.2.1 MGF1 mask generation function instantiated with SHA-256.
pub fn mgf1_sha256(seed: &[u8], out: &mut [u8]) {
    let mut generated = 0usize;
    let mut counter = 0u32;
    while generated < out.len() {
        let mut hasher = Sha256::new();
        hasher.update(seed);
        hasher.update(&counter.to_be_bytes());
        let block = hasher.finalize();
        let copy_len = (out.len() - generated).min(SHA256_HASH_LEN);
        out[generated..generated + copy_len].copy_from_slice(&block[..copy_len]);
        generated += copy_len;
        counter = counter.wrapping_add(1);
    }
}

#[inline]
fn rsa_pss_em_geometry(modulus: &[u8]) -> Option<(usize, usize, u8)> {
    let k = modulus.len();
    if !(MIN_PSS_SHA256_EM_BYTES..=MAX_RSA_BYTES).contains(&k)
        || modulus[0] == 0
        || (modulus[k - 1] & 1) == 0
    {
        return None;
    }
    let mod_bits = (k - 1) * 8 + (8 - modulus[0].leading_zeros() as usize);
    if mod_bits < 8 * MIN_PSS_SHA256_EM_BYTES - 7 + 1 {
        return None;
    }
    let em_bits = mod_bits - 1;
    let em_len = em_bits.div_ceil(8);
    if em_len < MIN_PSS_SHA256_EM_BYTES || em_len > k {
        return None;
    }
    let zero_bits = 8 * em_len - em_bits;
    let top_mask = if zero_bits == 0 {
        0xffu8
    } else {
        0xffu8 >> zero_bits
    };
    Some((em_bits, em_len, top_mask))
}

/// Computes an RSASSA-PSS (`rsa_pss_rsae_sha256`, `0x0804`) signature over a 32-byte
/// SHA-256 `digest` (`mHash`) using RFC 8017 §8.1.1 / §9.1.1 with `sLen = 32`.
pub fn rsa_pss_sign_sha256(
    modulus: &[u8],
    priv_exp_be: &[u8],
    digest: &[u8; 32],
    salt: &[u8; RSA_PSS_SHA256_SALT_LEN],
    sig_out: &mut [u8],
) -> bool {
    let k = modulus.len();
    if sig_out.len() != k {
        return false;
    }
    let Some((_em_bits, em_len, top_mask)) = rsa_pss_em_geometry(modulus) else {
        return false;
    };

    let mut m_prime = [0u8; 8 + SHA256_HASH_LEN + RSA_PSS_SHA256_SALT_LEN];
    m_prime[8..8 + SHA256_HASH_LEN].copy_from_slice(digest);
    m_prime[8 + SHA256_HASH_LEN..].copy_from_slice(salt);
    let h = Sha256::digest(&m_prime);

    let db_len = em_len - SHA256_HASH_LEN - 1;
    let ps_len = db_len - RSA_PSS_SHA256_SALT_LEN - 1;

    let mut db = [0u8; MAX_RSA_BYTES];
    db[ps_len] = 0x01;
    db[ps_len + 1..db_len].copy_from_slice(salt);

    let mut db_mask = [0u8; MAX_RSA_BYTES];
    mgf1_sha256(&h, &mut db_mask[..db_len]);

    let mut em_full = [0u8; MAX_RSA_BYTES];
    let em_off = k - em_len;
    for i in 0..db_len {
        em_full[em_off + i] = db[i] ^ db_mask[i];
    }
    em_full[em_off] &= top_mask;
    em_full[em_off + db_len..em_off + db_len + SHA256_HASH_LEN].copy_from_slice(&h);
    em_full[em_off + em_len - 1] = EMSA_PSS_TRAILER_BYTE;

    mod_pow_bytes_be(&em_full[..k], priv_exp_be, modulus, sig_out)
}

/// Verifies an RSASSA-PSS (`rsa_pss_rsae_sha256`, `0x0804`) signature over a 32-byte
/// SHA-256 `digest` (`mHash`) per RFC 8017 §8.1.2 / §9.1.2 and RFC 8446 §4.2.3 (`sLen = 32`).
pub fn rsa_pss_verify_sha256(modulus: &[u8], exp: u32, digest: &[u8; 32], sig: &[u8]) -> bool {
    let k = modulus.len();
    #[cfg(not(test))]
    if k < MIN_PROD_RSA_MOD_BYTES {
        return false;
    }
    if sig.len() != k || exp < 3 || (exp & 1) == 0 {
        return false;
    }
    let Some((_em_bits, em_len, top_mask)) = rsa_pss_em_geometry(modulus) else {
        return false;
    };
    if big_cmp_be(sig, modulus) != Ordering::Less {
        return false;
    }

    let mut m_buf = [0u8; MAX_RSA_BYTES];
    if !mod_pow_be(sig, exp, modulus, &mut m_buf[..k]) {
        return false;
    }
    let lead_zeros = k - em_len;
    for &b in &m_buf[..lead_zeros] {
        if b != 0 {
            return false;
        }
    }
    let em = &m_buf[lead_zeros..k];
    if em[em_len - 1] != EMSA_PSS_TRAILER_BYTE {
        return false;
    }

    let db_len = em_len - SHA256_HASH_LEN - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + SHA256_HASH_LEN];
    if (masked_db[0] & !top_mask) != 0 {
        return false;
    }

    let mut db = [0u8; MAX_RSA_BYTES];
    mgf1_sha256(h, &mut db[..db_len]);
    for i in 0..db_len {
        db[i] ^= masked_db[i];
    }
    db[0] &= top_mask;

    let ps_len = db_len - RSA_PSS_SHA256_SALT_LEN - 1;
    let mut pad_mismatch_mask = 0u8;
    for &b in &db[..ps_len] {
        pad_mismatch_mask |= b;
    }
    pad_mismatch_mask |= db[ps_len] ^ 0x01;
    if core::hint::black_box(pad_mismatch_mask) != 0 {
        return false;
    }

    let salt = &db[ps_len + 1..db_len];
    let mut m_prime = [0u8; 8 + SHA256_HASH_LEN + RSA_PSS_SHA256_SALT_LEN];
    m_prime[8..8 + SHA256_HASH_LEN].copy_from_slice(digest);
    m_prime[8 + SHA256_HASH_LEN..].copy_from_slice(salt);
    let h_prime = Sha256::digest(&m_prime);
    constant_time_eq(&h_prime, h)
}

const SHA384_HASH_LEN: usize = 48;
const RSA_PSS_SHA384_SALT_LEN: usize = 48;
const MIN_PSS_SHA384_EM_BYTES: usize = SHA384_HASH_LEN + RSA_PSS_SHA384_SALT_LEN + 2;

fn mgf1_sha384(seed: &[u8], out: &mut [u8]) {
    let mut counter: u32 = 0;
    let mut pos = 0usize;
    while pos < out.len() {
        let mut hasher = super::Sha384::new();
        hasher.update(seed);
        hasher.update(&counter.to_be_bytes());
        let block = hasher.finalize();
        let take = (out.len() - pos).min(SHA384_HASH_LEN);
        out[pos..pos + take].copy_from_slice(&block[..take]);
        pos += take;
        counter = counter.wrapping_add(1);
    }
}

/// Verifies an RSASSA-PSS (`rsa_pss_rsae_sha384`, `0x0805`) signature over a 48-byte
/// SHA-384 `digest` (`mHash`) per RFC 8017 §8.1.2 / §9.1.2 and RFC 8446 §4.2.3 (`sLen = 48`).
pub fn rsa_pss_verify_sha384(modulus: &[u8], exp: u32, digest: &[u8; 48], sig: &[u8]) -> bool {
    let k = modulus.len();
    #[cfg(not(test))]
    if k < MIN_PROD_RSA_MOD_BYTES {
        return false;
    }
    if sig.len() != k || exp < 3 || (exp & 1) == 0 {
        return false;
    }
    let Some((_em_bits, em_len, top_mask)) = rsa_pss_em_geometry(modulus) else {
        return false;
    };
    if em_len < MIN_PSS_SHA384_EM_BYTES || big_cmp_be(sig, modulus) != Ordering::Less {
        return false;
    }

    let mut m_buf = [0u8; MAX_RSA_BYTES];
    if !mod_pow_be(sig, exp, modulus, &mut m_buf[..k]) {
        return false;
    }
    let lead_zeros = k - em_len;
    for &b in &m_buf[..lead_zeros] {
        if b != 0 {
            return false;
        }
    }
    let em = &m_buf[lead_zeros..k];
    if em[em_len - 1] != EMSA_PSS_TRAILER_BYTE {
        return false;
    }

    let db_len = em_len - SHA384_HASH_LEN - 1;
    let masked_db = &em[..db_len];
    let h = &em[db_len..db_len + SHA384_HASH_LEN];
    if (masked_db[0] & !top_mask) != 0 {
        return false;
    }

    let mut db = [0u8; MAX_RSA_BYTES];
    mgf1_sha384(h, &mut db[..db_len]);
    for i in 0..db_len {
        db[i] ^= masked_db[i];
    }
    db[0] &= top_mask;

    let ps_len = db_len - RSA_PSS_SHA384_SALT_LEN - 1;
    let mut pad_mismatch_mask = 0u8;
    for &b in &db[..ps_len] {
        pad_mismatch_mask |= b;
    }
    pad_mismatch_mask |= db[ps_len] ^ 0x01;
    if core::hint::black_box(pad_mismatch_mask) != 0 {
        return false;
    }

    let salt = &db[ps_len + 1..db_len];
    let mut m_prime = [0u8; 8 + SHA384_HASH_LEN + RSA_PSS_SHA384_SALT_LEN];
    m_prime[8..8 + SHA384_HASH_LEN].copy_from_slice(digest);
    m_prime[8 + SHA384_HASH_LEN..].copy_from_slice(salt);
    let h_prime = super::Sha384::digest(&m_prime);
    constant_time_eq(&h_prime, h)
}
