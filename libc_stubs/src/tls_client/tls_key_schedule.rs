//! RFC 8446 TLS 1.3 multi-hash key schedule (SHA-256 for `0x1301`/`0x1303` and SHA-384 for
//! `0x1302`), `X25519`/`secp256r1` key-share dispatch, and `HelloRetryRequest` (`message_hash` +
//! `cookie`) helpers for bare-metal HR-OS.

use alloc::vec::Vec;

use super::*;

/// Maximum cookie length accepted from an RFC 8446 §4.2.2 `HelloRetryRequest` `cookie` extension.
pub const MAX_TLS13_COOKIE_LEN: usize = 256;

/// Hash algorithm bound to a negotiated TLS 1.3 cipher suite (RFC 8446 Appendix B.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsHashAlg {
    Sha256,
    Sha384,
}

impl TlsHashAlg {
    #[inline]
    pub const fn for_cipher_suite(cipher_suite: u16) -> Option<Self> {
        match cipher_suite {
            TLS_AES_128_GCM_SHA256 | TLS_CHACHA20_POLY1305_SHA256 => Some(Self::Sha256),
            TLS_AES_256_GCM_SHA384 => Some(Self::Sha384),
            _ => None,
        }
    }

    #[inline]
    pub const fn hash_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => SHA384_DIGEST_LEN,
        }
    }

    #[inline]
    pub fn empty_digest(self) -> TlsSecret {
        match self {
            Self::Sha256 => TlsSecret::from_slice(&Sha256::digest(&[])),
            Self::Sha384 => TlsSecret::from_slice(&Sha384::digest(&[])),
        }
    }
}

/// Zeroized fixed-capacity TLS 1.3 secret or transcript hash (`32` bytes for SHA-256,
/// `48` bytes for SHA-384).
#[derive(Clone)]
pub struct TlsSecret {
    bytes: [u8; SHA384_DIGEST_LEN],
    len: usize,
}

impl Drop for TlsSecret {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl TlsSecret {
    #[inline]
    pub const fn zeroed(len: usize) -> Self {
        let clamped = if len > SHA384_DIGEST_LEN {
            SHA384_DIGEST_LEN
        } else {
            len
        };
        Self {
            bytes: [0u8; SHA384_DIGEST_LEN],
            len: clamped,
        }
    }

    #[inline]
    pub fn from_slice(src: &[u8]) -> Self {
        let mut out = Self::zeroed(src.len());
        out.bytes[..out.len].copy_from_slice(&src[..out.len]);
        out
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Running TLS 1.3 handshake transcript hasher supporting both SHA-256 and SHA-384.
#[derive(Clone, Copy)]
pub enum TlsTranscriptHash {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl TlsTranscriptHash {
    #[inline]
    pub const fn new(alg: TlsHashAlg) -> Self {
        match alg {
            TlsHashAlg::Sha256 => Self::Sha256(Sha256::new()),
            TlsHashAlg::Sha384 => Self::Sha384(Sha384::new()),
        }
    }

    #[inline]
    pub const fn alg(&self) -> TlsHashAlg {
        match self {
            Self::Sha256(_) => TlsHashAlg::Sha256,
            Self::Sha384(_) => TlsHashAlg::Sha384,
        }
    }

    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    #[inline]
    pub fn finalize_secret(self) -> TlsSecret {
        match self {
            Self::Sha256(h) => TlsSecret::from_slice(&h.finalize()),
            Self::Sha384(h) => TlsSecret::from_slice(&h.finalize()),
        }
    }

    #[inline]
    pub fn as_sha256(&self) -> Option<Sha256> {
        match self {
            Self::Sha256(h) => Some(*h),
            Self::Sha384(_) => None,
        }
    }
}

/// RFC 2104 HMAC-SHA384 (`128`-byte block, `48`-byte digest).
pub fn hmac_sha384_slices(key: &[u8], parts: &[&[u8]]) -> [u8; SHA384_DIGEST_LEN] {
    let mut key_block = [0u8; 128];
    if key.len() > 128 {
        let hashed = Sha384::digest(key);
        key_block[..SHA384_DIGEST_LEN].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 128];
    let mut opad = [0u8; 128];
    for i in 0..128 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }
    let mut inner = Sha384::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();
    let mut outer = Sha384::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    let out = outer.finalize();
    zeroize_bytes(&mut key_block);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    out
}

pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; SHA384_DIGEST_LEN] {
    hmac_sha384_slices(key, &[data])
}

pub fn hmac_for_alg(alg: TlsHashAlg, key: &[u8], data: &[u8]) -> TlsSecret {
    match alg {
        TlsHashAlg::Sha256 => TlsSecret::from_slice(&hmac_sha256(key, data)),
        TlsHashAlg::Sha384 => TlsSecret::from_slice(&hmac_sha384(key, data)),
    }
}

/// RFC 5869 `HKDF-Extract` parameterized by [`TlsHashAlg`].
pub fn hkdf_extract_alg(alg: TlsHashAlg, salt: &[u8], ikm: &[u8]) -> TlsSecret {
    let zero_salt = [0u8; SHA384_DIGEST_LEN];
    let actual_salt = if salt.is_empty() {
        &zero_salt[..alg.hash_len()]
    } else {
        salt
    };
    hmac_for_alg(alg, actual_salt, ikm)
}

/// RFC 5869 `HKDF-Expand` parameterized by [`TlsHashAlg`].
pub fn hkdf_expand_alg(alg: TlsHashAlg, prk: &[u8], info: &[u8], out: &mut [u8]) {
    let hlen = alg.hash_len();
    if out.is_empty() || out.len() > 255 * hlen {
        return;
    }
    let mut t = [0u8; SHA384_DIGEST_LEN];
    let mut t_len = 0usize;
    let mut pos = 0usize;
    let mut counter: u8 = 1;
    while pos < out.len() {
        let ctr = [counter];
        let block = match alg {
            TlsHashAlg::Sha256 => {
                let mut msg = Vec::with_capacity(t_len + info.len() + 1);
                msg.extend_from_slice(&t[..t_len]);
                msg.extend_from_slice(info);
                msg.push(counter);
                let digest = hmac_sha256(prk, &msg);
                zeroize_bytes(&mut msg);
                TlsSecret::from_slice(&digest)
            }
            TlsHashAlg::Sha384 => {
                let digest = hmac_sha384_slices(prk, &[&t[..t_len], info, &ctr]);
                TlsSecret::from_slice(&digest)
            }
        };
        t[..hlen].copy_from_slice(block.as_slice());
        t_len = hlen;
        let to_copy = (out.len() - pos).min(hlen);
        out[pos..pos + to_copy].copy_from_slice(&t[..to_copy]);
        pos += to_copy;
        counter = counter.wrapping_add(1);
    }
    zeroize_bytes(&mut t);
}

/// RFC 8446 §7.1 `HKDF-Expand-Label` supporting both SHA-256 and SHA-384 suites.
pub fn hkdf_expand_label_alg(
    alg: TlsHashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) {
    if out.is_empty()
        || out.len() > (u16::MAX as usize)
        || label.len() > MAX_TLS13_HKDF_LABEL_LEN
        || context.len() > MAX_TLS13_HKDF_CONTEXT_LEN
    {
        return;
    }
    let full_label_len = 6 + label.len();
    let mut hkdf_label = [0u8; 516];
    let mut pos = 0usize;
    hkdf_label[pos] = ((out.len() >> 8) & 0xFF) as u8;
    hkdf_label[pos + 1] = (out.len() & 0xFF) as u8;
    pos += 2;
    hkdf_label[pos] = full_label_len as u8;
    pos += 1;
    hkdf_label[pos..pos + 6].copy_from_slice(b"tls13 ");
    pos += 6;
    hkdf_label[pos..pos + label.len()].copy_from_slice(label);
    pos += label.len();
    hkdf_label[pos] = context.len() as u8;
    pos += 1;
    hkdf_label[pos..pos + context.len()].copy_from_slice(context);
    pos += context.len();
    hkdf_expand_alg(alg, secret, &hkdf_label[..pos], out);
    zeroize_bytes(&mut hkdf_label[..pos]);
}

/// Derives AEAD key (`16` or `32` bytes) and `12`-byte IV from `traffic_secret` using the
/// suite's RFC 8446 hash algorithm (`SHA-256` for `0x1301`/`0x1303`, `SHA-384` for `0x1302`).
pub fn derive_tls13_traffic_keys_alg(
    cipher_suite: u16,
    traffic_secret: &[u8],
) -> ([u8; 32], [u8; 12]) {
    let alg = match TlsHashAlg::for_cipher_suite(cipher_suite) {
        Some(alg) => alg,
        None => TlsHashAlg::Sha256,
    };
    let mut key32 = [0u8; 32];
    let mut iv = [0u8; 12];
    let key_len = if cipher_suite == TLS_AES_128_GCM_SHA256 {
        16
    } else {
        32
    };
    hkdf_expand_label_alg(alg, traffic_secret, b"key", &[], &mut key32[..key_len]);
    hkdf_expand_label_alg(alg, traffic_secret, b"iv", &[], &mut iv);
    (key32, iv)
}

/// RFC 8446 §7.2 `KeyUpdate` ratchet supporting both SHA-256 and SHA-384 traffic secrets.
pub fn derive_next_tls13_app_traffic_secret_alg(alg: TlsHashAlg, current: &TlsSecret) -> TlsSecret {
    let mut next = TlsSecret::zeroed(alg.hash_len());
    hkdf_expand_label_alg(
        alg,
        current.as_slice(),
        b"traffic upd",
        &[],
        next.as_mut_slice(),
    );
    next
}

/// RFC 8446 §4.4.1 synthetic `message_hash || HelloRetryRequest` transcript initializer.
pub fn compute_hrr_synthetic_transcript(
    alg: TlsHashAlg,
    client_hello_1_msg: &[u8],
    hrr_msg: &[u8],
) -> TlsTranscriptHash {
    let mut ch1_hasher = TlsTranscriptHash::new(alg);
    ch1_hasher.update(client_hello_1_msg);
    let ch1_hash = ch1_hasher.finalize_secret();

    let mut transcript = TlsTranscriptHash::new(alg);
    let header: [u8; 4] = [0xfe, 0x00, 0x00, alg.hash_len() as u8];
    transcript.update(&header);
    transcript.update(ch1_hash.as_slice());
    transcript.update(hrr_msg);
    transcript
}

/// Supported TLS 1.3 ECDHE key-share payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tls13KeySharePub {
    X25519([u8; 32]),
    Secp256r1([u8; P256_SEC1_PUBKEY_LEN]),
}

impl Tls13KeySharePub {
    #[inline]
    pub const fn group_id(&self) -> u16 {
        match self {
            Self::X25519(_) => TLS_GROUP_X25519,
            Self::Secp256r1(_) => TLS_GROUP_SECP256R1,
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::X25519(k) => k,
            Self::Secp256r1(k) => k,
        }
    }
}

/// Parsed RFC 8446 §4.1.4 `HelloRetryRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HelloRetryParsed {
    pub negotiated_suite: u16,
    pub selected_group: u16,
    pub cookie: Option<Vec<u8>>,
    pub hrr_len: usize,
    pub hrr_rec_len: usize,
}

/// Outcome of parsing the server's first handshake message (`ServerHello` or `HelloRetryRequest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerHelloOutcome {
    ServerHello(ServerHelloParsed),
    HelloRetryRequest(HelloRetryParsed),
}

pub(crate) fn parse_server_hello_extensions_any(
    ext_slice: &[u8],
) -> Option<(Tls13KeySharePub, Option<u16>)> {
    const MAX_SH_EXTS: usize = 32;
    let mut seen_types = [0u16; MAX_SH_EXTS];
    let mut seen_len = 0usize;
    let mut server_key: Option<Tls13KeySharePub> = None;
    let mut selected_psk_identity: Option<u16> = None;
    let mut saw_tls13_version = false;
    let mut ep = 0usize;
    while ep < ext_slice.len() {
        if ep + 4 > ext_slice.len() || seen_len >= MAX_SH_EXTS {
            return None;
        }
        let ext_type = u16::from_be_bytes([ext_slice[ep], ext_slice[ep + 1]]);
        if seen_types[..seen_len].contains(&ext_type) {
            return None;
        }
        seen_types[seen_len] = ext_type;
        seen_len += 1;
        let elen = u16::from_be_bytes([ext_slice[ep + 2], ext_slice[ep + 3]]) as usize;
        let eval_start = ep + 4;
        let eval_end = eval_start.checked_add(elen)?;
        if eval_end > ext_slice.len() {
            return None;
        }
        match ext_type {
            0x0033 => {
                if elen < 4 {
                    return None;
                }
                let grp = u16::from_be_bytes([ext_slice[eval_start], ext_slice[eval_start + 1]]);
                let klen =
                    u16::from_be_bytes([ext_slice[eval_start + 2], ext_slice[eval_start + 3]])
                        as usize;
                if 4 + klen != elen {
                    return None;
                }
                let kslice = &ext_slice[eval_start + 4..eval_end];
                server_key = match (grp, klen) {
                    (TLS_GROUP_X25519, 32) => {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(kslice);
                        Some(Tls13KeySharePub::X25519(k))
                    }
                    (TLS_GROUP_SECP256R1, P256_SEC1_PUBKEY_LEN) => {
                        let mut k = [0u8; P256_SEC1_PUBKEY_LEN];
                        k.copy_from_slice(kslice);
                        Some(Tls13KeySharePub::Secp256r1(k))
                    }
                    _ => return None,
                };
            }
            0x002b => {
                if elen != 2 || ext_slice[eval_start] != 0x03 || ext_slice[eval_start + 1] != 0x04 {
                    return None;
                }
                saw_tls13_version = true;
            }
            0x0029 => {
                if elen != 2 {
                    return None;
                }
                selected_psk_identity = Some(u16::from_be_bytes([
                    ext_slice[eval_start],
                    ext_slice[eval_start + 1],
                ]));
            }
            _ => return None,
        }
        ep = eval_end;
    }
    if saw_tls13_version {
        Some((server_key?, selected_psk_identity))
    } else {
        None
    }
}

pub(crate) fn parse_hrr_extensions(ext_slice: &[u8]) -> Option<(u16, Option<Vec<u8>>)> {
    const MAX_HRR_EXTS: usize = 32;
    let mut seen_types = [0u16; MAX_HRR_EXTS];
    let mut seen_len = 0usize;
    let mut selected_group: Option<u16> = None;
    let mut cookie: Option<Vec<u8>> = None;
    let mut saw_tls13_version = false;
    let mut ep = 0usize;
    while ep < ext_slice.len() {
        if ep + 4 > ext_slice.len() || seen_len >= MAX_HRR_EXTS {
            return None;
        }
        let ext_type = u16::from_be_bytes([ext_slice[ep], ext_slice[ep + 1]]);
        if seen_types[..seen_len].contains(&ext_type) {
            return None;
        }
        seen_types[seen_len] = ext_type;
        seen_len += 1;
        let elen = u16::from_be_bytes([ext_slice[ep + 2], ext_slice[ep + 3]]) as usize;
        let eval_start = ep + 4;
        let eval_end = eval_start.checked_add(elen)?;
        if eval_end > ext_slice.len() {
            return None;
        }
        match ext_type {
            0x0033 => {
                if elen != 2 {
                    return None;
                }
                let grp = u16::from_be_bytes([ext_slice[eval_start], ext_slice[eval_start + 1]]);
                if !matches!(grp, TLS_GROUP_X25519 | TLS_GROUP_SECP256R1) {
                    return None;
                }
                selected_group = Some(grp);
            }
            0x002c => {
                if elen < 3 {
                    return None;
                }
                let clen =
                    u16::from_be_bytes([ext_slice[eval_start], ext_slice[eval_start + 1]]) as usize;
                if clen == 0 || clen > MAX_TLS13_COOKIE_LEN || 2 + clen != elen {
                    return None;
                }
                cookie = Some(ext_slice[eval_start + 2..eval_end].to_vec());
            }
            0x002b => {
                if elen != 2 || ext_slice[eval_start] != 0x03 || ext_slice[eval_start + 1] != 0x04 {
                    return None;
                }
                saw_tls13_version = true;
            }
            _ => return None,
        }
        ep = eval_end;
    }
    if !saw_tls13_version {
        return None;
    }
    let grp = match selected_group {
        Some(g) => g,
        None if cookie.is_some() => TLS_GROUP_X25519,
        None => return None,
    };
    Some((grp, cookie))
}

/// Parses an RFC 8446 §4.1.3/§4.1.4 `ServerHello` or `HelloRetryRequest` record supporting
/// `0x1301`/`0x1302`/`0x1303` cipher suites and `X25519`/`secp256r1` key shares.
pub(crate) fn parse_server_hello_or_hrr(
    s_buf: &[u8],
    s_total: usize,
    expected_session_id: Option<&[u8; 32]>,
) -> Option<ServerHelloOutcome> {
    if s_total < 44 || s_buf[0] != 0x16 || s_buf[1] != 0x03 || !matches!(s_buf[2], 0x01 | 0x03) {
        return None;
    }
    let sh_rec_len = u16::from_be_bytes([s_buf[3], s_buf[4]]) as usize;
    if sh_rec_len > MAX_TLS13_CIPHERTEXT_LEN || 5 + sh_rec_len > s_total || s_buf[5] != 0x02 {
        return None;
    }
    let sh_start = 5usize;
    let sh_body_len = read_u24_be(&s_buf[6..9]);
    let sh_len = 4 + sh_body_len;
    if sh_body_len < 38 || sh_start + sh_len > 5 + sh_rec_len {
        return None;
    }
    if s_buf[sh_start + 4] != 0x03 || s_buf[sh_start + 5] != 0x03 {
        return None;
    }
    let sh_random = &s_buf[sh_start + 6..sh_start + 38];
    let is_hrr = constant_time_eq(sh_random, &TLS13_HRR_RANDOM);
    if !is_hrr && sh_random[24..31] == *b"DOWNGRD" && sh_random[31] <= 0x01 {
        return None;
    }
    let sid_len = s_buf[sh_start + 38] as usize;
    let cs_off = sh_start + 39 + sid_len;
    if sid_len > 32 || cs_off + 3 > sh_start + sh_len {
        return None;
    }
    if let Some(exp_sid) = expected_session_id {
        if !constant_time_eq(&s_buf[sh_start + 39..cs_off], exp_sid) {
            return None;
        }
    }
    let negotiated_suite = u16::from_be_bytes([s_buf[cs_off], s_buf[cs_off + 1]]);
    TlsHashAlg::for_cipher_suite(negotiated_suite)?;
    if s_buf[cs_off + 2] != 0x00 {
        return None;
    }
    let ext_vec_off = cs_off + 3;
    if ext_vec_off + 2 > sh_start + sh_len {
        return None;
    }
    let ext_total = u16::from_be_bytes([s_buf[ext_vec_off], s_buf[ext_vec_off + 1]]) as usize;
    let ext_end = (ext_vec_off + 2).checked_add(ext_total)?;
    if ext_end != sh_start + sh_len {
        return None;
    }
    let ext_slice = &s_buf[ext_vec_off + 2..ext_end];
    if is_hrr {
        let (selected_group, cookie) = parse_hrr_extensions(ext_slice)?;
        Some(ServerHelloOutcome::HelloRetryRequest(HelloRetryParsed {
            negotiated_suite,
            selected_group,
            cookie,
            hrr_len: sh_len,
            hrr_rec_len: sh_rec_len,
        }))
    } else {
        let (server_key, selected_psk_identity) = parse_server_hello_extensions_any(ext_slice)?;
        Some(ServerHelloOutcome::ServerHello(ServerHelloParsed {
            negotiated_suite,
            server_key,
            selected_psk_identity,
            sh_len,
            sh_rec_len,
        }))
    }
}

/// Computes the RFC 8446 §4.4.3 server `CertificateVerify` digest using either SHA-256 or SHA-384
/// over `[0x20; 64] || "TLS 1.3, server CertificateVerify\0" || transcript_hash`.
pub fn verify_tls13_certificate_verify_for_slice(
    sig_scheme: u16,
    leaf_pubkey: &X509PublicKey<'_>,
    transcript_hash: &[u8],
    sig_bytes: &[u8],
) -> bool {
    match (sig_scheme, leaf_pubkey) {
        (TLS_SIG_ECDSA_SECP256R1_SHA256, X509PublicKey::EcdsaP256 { sec1_uncompressed }) => {
            let mut h = Sha256::new();
            h.update(&[0x20u8; 64]);
            h.update(b"TLS 1.3, server CertificateVerify\0");
            h.update(transcript_hash);
            let digest = h.finalize();
            ecdsa_p256_verify_sha256(sec1_uncompressed, &digest, sig_bytes)
        }
        (TLS_SIG_ECDSA_SECP384R1_SHA384, X509PublicKey::EcdsaP384 { sec1_uncompressed }) => {
            let mut h = Sha384::new();
            h.update(&[0x20u8; 64]);
            h.update(b"TLS 1.3, server CertificateVerify\0");
            h.update(transcript_hash);
            let digest = h.finalize();
            ecdsa_p384_verify_prehash(sec1_uncompressed, &digest, sig_bytes)
        }
        (TLS_SIG_RSA_PSS_RSAE_SHA256, X509PublicKey::Rsa { modulus, exponent }) => {
            let mut h = Sha256::new();
            h.update(&[0x20u8; 64]);
            h.update(b"TLS 1.3, server CertificateVerify\0");
            h.update(transcript_hash);
            let digest = h.finalize();
            rsa_pss_verify_sha256(modulus, *exponent, &digest, sig_bytes)
        }
        (TLS_SIG_RSA_PSS_RSAE_SHA384, X509PublicKey::Rsa { modulus, exponent }) => {
            let mut h = Sha384::new();
            h.update(&[0x20u8; 64]);
            h.update(b"TLS 1.3, server CertificateVerify\0");
            h.update(transcript_hash);
            let digest = h.finalize();
            rsa_pss_verify_sha384(modulus, *exponent, &digest, sig_bytes)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_p256_ecdhe_shared_secret_agreement_and_off_curve_rejection() {
        let alice_priv = p256_clamp_private_scalar(&[
            0x21, 0x9b, 0x7c, 0x33, 0x45, 0x18, 0xaa, 0x09, 0x55, 0x10, 0xfe, 0xdc, 0xba, 0x98,
            0x76, 0x54, 0x32, 0x10, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x01,
            0xde, 0xad, 0xbe, 0xef,
        ]);
        let bob_priv = p256_clamp_private_scalar(&[
            0x7a, 0x44, 0x12, 0x90, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x23, 0x45, 0x67, 0x89,
            0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0,
            0xc0, 0xd0, 0xe0, 0x07,
        ]);
        let alice_pub = p256_ecdh_public_key(&alice_priv).expect("valid Alice P-256 pubkey");
        let bob_pub = p256_ecdh_public_key(&bob_priv).expect("valid Bob P-256 pubkey");
        assert_eq!(alice_pub[0], P256_UNCOMPRESSED_TAG);
        assert_eq!(bob_pub[0], P256_UNCOMPRESSED_TAG);

        let shared_ab =
            p256_ecdh_shared_secret(&alice_priv, &bob_pub).expect("Alice shared secret");
        let shared_ba = p256_ecdh_shared_secret(&bob_priv, &alice_pub).expect("Bob shared secret");
        assert_eq!(shared_ab, shared_ba);
        assert!(shared_ab.iter().any(|&b| b != 0));

        // Flip a bit in Y so peer key is off-curve -> MUST reject!
        let mut bad_pub = bob_pub;
        bad_pub[64] ^= 0x01;
        assert!(p256_ecdh_shared_secret(&alice_priv, &bad_pub).is_none());
    }

    #[test]
    fn test_tls13_sha384_key_schedule_and_aes256_gcm_roundtrip() {
        let alg = TlsHashAlg::for_cipher_suite(TLS_AES_256_GCM_SHA384).unwrap();
        assert_eq!(alg, TlsHashAlg::Sha384);
        assert_eq!(alg.hash_len(), 48);

        let early = hkdf_extract_alg(alg, &[], &[0u8; 48]);
        assert_eq!(early.len(), 48);
        let mut derived = TlsSecret::zeroed(48);
        hkdf_expand_label_alg(
            alg,
            early.as_slice(),
            b"derived",
            alg.empty_digest().as_slice(),
            derived.as_mut_slice(),
        );
        let hs_secret = hkdf_extract_alg(alg, derived.as_slice(), &[0x42u8; 32]);
        let mut s_hts = TlsSecret::zeroed(48);
        hkdf_expand_label_alg(
            alg,
            hs_secret.as_slice(),
            b"s hs traffic",
            &[0x11u8; 48],
            s_hts.as_mut_slice(),
        );
        let keys = TrafficKeys::from_traffic_secret_slice(TLS_AES_256_GCM_SHA384, s_hts.as_slice());

        let aad = [0x17, 0x03, 0x03, 0x00, 0x20];
        let pt = b"HTTP/1.1 200 OK\r\n\r\nTLS-0x1302";
        let mut ct = [0u8; 64];
        let tag = keys.encrypt_record(0, &aad, pt, &mut ct[..pt.len()]);
        let mut dec = [0u8; 64];
        assert!(keys.decrypt_record(0, &aad, &ct[..pt.len()], &tag, &mut dec[..pt.len()]));
        assert_eq!(&dec[..pt.len()], pt);

        // KeyUpdate ratchet produces distinct 48-byte traffic secret
        let next_s = derive_next_tls13_app_traffic_secret_alg(alg, &s_hts);
        assert_eq!(next_s.len(), 48);
        assert_ne!(next_s.as_slice(), s_hts.as_slice());
    }

    #[test]
    fn test_hrr_synthetic_transcript_matches_rfc8446_message_hash() {
        let ch1 = [0x01, 0x00, 0x00, 0x04, 0xaa, 0xbb, 0xcc, 0xdd];
        let hrr = [0x02, 0x00, 0x00, 0x04, 0x11, 0x22, 0x33, 0x44];
        let syn = compute_hrr_synthetic_transcript(TlsHashAlg::Sha384, &ch1, &hrr);
        let got = syn.finalize_secret();

        let ch1_hash = Sha384::digest(&ch1);
        let mut expected = Sha384::new();
        expected.update(&[0xfe, 0x00, 0x00, 48]);
        expected.update(&ch1_hash);
        expected.update(&hrr);
        assert_eq!(got.as_slice(), &expected.finalize());
    }
}
