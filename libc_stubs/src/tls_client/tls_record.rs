//! TLS 1.3 key-schedule derivation, AEAD record framing, handshake transcript
//! message walking, and bounds-checked `ClientHello` serialization.

use super::*;

/// Maximum buffer capacity for outbound TLS 1.3 ClientHello handshake message.
pub(super) const CLIENT_HELLO_BUF_CAP: usize = 1024;
/// Maximum DNS hostname length permitted in TLS SNI (`RFC 6066 §3`).
pub(super) const MAX_SNI_HOST_LEN: usize = 253;

/// Derives the 16-byte AES-128-GCM key and 12-byte IV from a 32-byte TLS 1.3
/// traffic secret per RFC 8446 Section 7.3.
pub fn derive_tls13_traffic_keys(traffic_secret: &[u8; 32]) -> ([u8; 16], [u8; 12]) {
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    hkdf_expand_label(traffic_secret, b"key", &[], &mut key);
    hkdf_expand_label(traffic_secret, b"iv", &[], &mut iv);
    (key, iv)
}

/// Derives the 16- or 32-byte AEAD traffic key and 12-byte IV for a negotiated
/// TLS 1.3 cipher suite (`0x1301` or `0x1303`; `0x1302` retained only for unit tests).
pub fn derive_tls13_traffic_keys_for_suite(
    cipher_suite: u16,
    traffic_secret: &[u8; 32],
) -> ([u8; 32], [u8; 12]) {
    if cipher_suite == TLS_CHACHA20_POLY1305_SHA256 || cipher_suite == TLS_AES_256_GCM_SHA384 {
        let mut key32 = [0u8; 32];
        let mut iv = [0u8; 12];
        hkdf_expand_label(traffic_secret, b"key", &[], &mut key32);
        hkdf_expand_label(traffic_secret, b"iv", &[], &mut iv);
        (key32, iv)
    } else {
        let (mut key16, iv) = derive_tls13_traffic_keys(traffic_secret);
        let mut key32 = [0u8; 32];
        key32[..16].copy_from_slice(&key16);
        zeroize_bytes(&mut key16);
        (key32, iv)
    }
}

/// RFC 8446 §7.2 `KeyUpdate` application-traffic-secret ratchet:
/// `application_traffic_secret_N+1 = HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", 32)`.
pub fn derive_next_tls13_app_traffic_secret(current_secret: &[u8; 32]) -> [u8; 32] {
    let mut next = [0u8; 32];
    hkdf_expand_label(current_secret, b"traffic upd", &[], &mut next);
    next
}

/// Returns `true` iff `host` is an IPv4 or IPv6 literal (with or without `[...]` brackets),
/// which MUST NOT be sent inside a TLS `server_name` (`SNI`, `0x0000`) extension per RFC 6066 §3.
pub fn is_tls_ip_literal_host(host: &[u8]) -> bool {
    if host.is_empty() {
        return false;
    }
    let unbracketed = if host.starts_with(b"[") && host.ends_with(b"]") && host.len() > 2 {
        &host[1..host.len() - 1]
    } else {
        host
    };
    if crate::net::parse_ipv4(unbracketed, unbracketed.len()).is_some() {
        return true;
    }
    unbracketed.contains(&b':') && crate::net::parse_ipv6_words_for_tls(unbracketed).is_some()
}

#[inline]
fn build_tls13_record_nonce(iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut nonce = *iv;
    for i in 0..8 {
        nonce[4 + i] ^= ((seq >> (56 - i * 8)) & 0xFF) as u8;
    }
    nonce
}

enum PrecomputedTrafficAead {
    Aes128Gcm(AesGcm128),
    Aes256Gcm(Aes256Gcm),
    ChaCha20Poly1305,
}

/// TLS 1.3 unidirectional traffic key material caching expanded AES round keys + GHASH subkey `H`
/// so multi-record transfers never re-run key expansion, and zeroizing all secrets on `Drop`.
pub struct TrafficKeys {
    cipher_suite: u16,
    key32: [u8; 32],
    iv: [u8; 12],
    aead: PrecomputedTrafficAead,
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key32);
        zeroize_bytes(&mut self.iv);
    }
}

impl TrafficKeys {
    /// Expands AEAD round keys and GHASH subkey once from `(cipher_suite, key32, iv)`.
    pub fn new(cipher_suite: u16, key32: [u8; 32], iv: [u8; 12]) -> Self {
        let aead = if cipher_suite == TLS_CHACHA20_POLY1305_SHA256 {
            PrecomputedTrafficAead::ChaCha20Poly1305
        } else if cipher_suite == TLS_AES_256_GCM_SHA384 {
            PrecomputedTrafficAead::Aes256Gcm(Aes256Gcm::new(&key32))
        } else {
            let mut key16 = ZeroizeBuf::<16>::zeroed();
            key16.0.copy_from_slice(&key32[..16]);
            PrecomputedTrafficAead::Aes128Gcm(AesGcm128::new(&key16.0))
        };
        Self {
            cipher_suite,
            key32,
            iv,
            aead,
        }
    }

    /// Derives traffic key + IV from `traffic_secret` and precomputes the AEAD schedule.
    pub fn from_traffic_secret(cipher_suite: u16, traffic_secret: &[u8; 32]) -> Self {
        Self::from_traffic_secret_slice(cipher_suite, traffic_secret)
    }

    /// Derives traffic key + IV from a 32-byte (SHA-256) or 48-byte (SHA-384) `traffic_secret`.
    pub fn from_traffic_secret_slice(cipher_suite: u16, traffic_secret: &[u8]) -> Self {
        let (key32, iv) = derive_tls13_traffic_keys_alg(cipher_suite, traffic_secret);
        Self::new(cipher_suite, key32, iv)
    }

    #[inline]
    pub const fn cipher_suite(&self) -> u16 {
        self.cipher_suite
    }

    #[inline]
    pub const fn key_bytes(&self) -> &[u8; 32] {
        &self.key32
    }

    #[inline]
    pub const fn iv_bytes(&self) -> &[u8; 12] {
        &self.iv
    }

    /// Encrypts one TLS 1.3 record using the cached AEAD round keys and GHASH subkey.
    pub fn encrypt_record(
        &self,
        seq: u64,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> [u8; 16] {
        match &self.aead {
            PrecomputedTrafficAead::ChaCha20Poly1305 => {
                let nonce = build_tls13_record_nonce(&self.iv, seq);
                ciphertext[..plaintext.len()].copy_from_slice(plaintext);
                chacha20_poly1305_encrypt(
                    &self.key32,
                    &nonce,
                    aad,
                    &mut ciphertext[..plaintext.len()],
                )
            }
            PrecomputedTrafficAead::Aes256Gcm(gcm256) => {
                let nonce = build_tls13_record_nonce(&self.iv, seq);
                ciphertext[..plaintext.len()].copy_from_slice(plaintext);
                gcm256.encrypt_in_place(&nonce, aad, &mut ciphertext[..plaintext.len()])
            }
            PrecomputedTrafficAead::Aes128Gcm(gcm128) => {
                gcm128.encrypt(&self.iv, seq, aad, plaintext, ciphertext)
            }
        }
    }

    /// Authenticates and decrypts one TLS 1.3 record using cached AEAD round keys.
    pub fn decrypt_record(
        &self,
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
        plaintext: &mut [u8],
    ) -> bool {
        match &self.aead {
            PrecomputedTrafficAead::ChaCha20Poly1305 => {
                let nonce = build_tls13_record_nonce(&self.iv, seq);
                plaintext[..ciphertext.len()].copy_from_slice(ciphertext);
                chacha20_poly1305_decrypt(
                    &self.key32,
                    &nonce,
                    aad,
                    &mut plaintext[..ciphertext.len()],
                    tag,
                )
            }
            PrecomputedTrafficAead::Aes256Gcm(gcm256) => {
                let nonce = build_tls13_record_nonce(&self.iv, seq);
                plaintext[..ciphertext.len()].copy_from_slice(ciphertext);
                gcm256.decrypt_in_place(&nonce, aad, &mut plaintext[..ciphertext.len()], tag)
            }
            PrecomputedTrafficAead::Aes128Gcm(gcm128) => {
                gcm128.decrypt(&self.iv, seq, aad, ciphertext, tag, plaintext)
            }
        }
    }
}

pub fn tls13_record_encrypt(
    cipher_suite: u16,
    key32: &[u8; 32],
    iv: &[u8; 12],
    seq: u64,
    aad: &[u8],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> [u8; 16] {
    TrafficKeys::new(cipher_suite, *key32, *iv).encrypt_record(seq, aad, plaintext, ciphertext)
}

#[derive(Clone, Copy)]
pub struct Tls13TrafficCipher<'a> {
    pub cipher_suite: u16,
    pub key32: &'a [u8; 32],
    pub iv: &'a [u8; 12],
}

pub fn tls13_record_decrypt(
    cipher: Tls13TrafficCipher<'_>,
    seq: u64,
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    plaintext: &mut [u8],
) -> bool {
    TrafficKeys::new(cipher.cipher_suite, *cipher.key32, *cipher.iv)
        .decrypt_record(seq, aad, ciphertext, tag, plaintext)
}

/// Walks one or more TLS 1.3 Handshake messages inside a decrypted `0x16`
/// record payload, updating `hs_hasher` up to and including `Server Finished` (`0x14`)
/// while rejecting pre-`Finished` `NewSessionTicket` (`0x04`) messages.
pub fn parse_tls13_handshake_messages(hs_hasher: &mut Sha256, payload: &[u8]) -> (usize, bool) {
    let mut pos = 0usize;
    let mut messages_hashed = 0usize;
    while pos + 4 <= payload.len() {
        let msg_type = payload[pos];
        let msg_len = read_u24_be(&payload[pos + 1..pos + 4]);
        let Some(frame_end) = (pos + 4).checked_add(msg_len) else {
            break;
        };
        if frame_end <= payload.len() && matches!(msg_type, 0x02 | 0x08 | 0x0b | 0x0d | 0x0f | 0x14)
        {
            hs_hasher.update(&payload[pos..frame_end]);
            messages_hashed += 1;
            if msg_type == 0x14 {
                return (messages_hashed, true);
            }
            pos = frame_end;
        } else {
            return (messages_hashed, false);
        }
    }
    if pos < payload.len() && payload[pos] != 0x04 {
        hs_hasher.update(&payload[pos..]);
        messages_hashed += 1;
    }
    (messages_hashed, false)
}

/// Updates `hs_hasher` with decrypted TLS 1.3 handshake messages until `Server Finished` (`0x14`).
#[inline(never)]
pub fn update_tls13_handshake_transcript_until_finished(
    hs_hasher: &mut Sha256,
    payload: &[u8],
) -> bool {
    parse_tls13_handshake_messages(hs_hasher, payload).1
}

/// Writes the 16-byte TLS 1.3 `signature_algorithms` (`0x000d`) ClientHello extension
/// advertising `ecdsa_secp256r1_sha256` (`0x0403`), `ecdsa_secp384r1_sha384` (`0x0503`),
/// `rsa_pss_rsae_sha256` (`0x0804`), `rsa_pss_rsae_sha384` (`0x0805`), and `rsa_pkcs1_sha256` (`0x0401`).
pub fn write_tls13_signature_algorithms_ext(out: &mut [u8]) -> usize {
    let ext: [u8; 16] = [
        0x00,
        0x0d,
        0x00,
        0x0c,
        0x00,
        0x0a,
        (TLS_SIG_ECDSA_SECP256R1_SHA256 >> 8) as u8,
        (TLS_SIG_ECDSA_SECP256R1_SHA256 & 0xff) as u8,
        (TLS_SIG_ECDSA_SECP384R1_SHA384 >> 8) as u8,
        (TLS_SIG_ECDSA_SECP384R1_SHA384 & 0xff) as u8,
        (TLS_SIG_RSA_PSS_RSAE_SHA256 >> 8) as u8,
        (TLS_SIG_RSA_PSS_RSAE_SHA256 & 0xff) as u8,
        (TLS_SIG_RSA_PSS_RSAE_SHA384 >> 8) as u8,
        (TLS_SIG_RSA_PSS_RSAE_SHA384 & 0xff) as u8,
        (TLS_SIG_RSA_PKCS1_SHA256 >> 8) as u8,
        (TLS_SIG_RSA_PKCS1_SHA256 & 0xff) as u8,
    ];
    if out.len() < ext.len() {
        return 0;
    }
    out[..ext.len()].copy_from_slice(&ext);
    ext.len()
}

/// Builds a bounds-checked TLS 1.3 `ClientHello` handshake message advertising all three
/// RFC 8446 cipher suites (`0x1301` AES-128-GCM-SHA256, `0x1302` AES-256-GCM-SHA384, and
/// `0x1303` ChaCha20-Poly1305-SHA256), both `X25519` (`0x001d`) and `secp256r1` (`0x0017`)
/// named groups, the supplied key share, and an optional `HelloRetryRequest` `cookie`.
pub fn build_tls13_client_hello_ext(
    host: &[u8],
    random32: &[u8; 32],
    session_id32: &[u8; 32],
    key_share: &Tls13KeySharePub,
    cookie: Option<&[u8]>,
    ch_buf: &mut [u8],
) -> Option<usize> {
    if host.is_empty() || host.len() > MAX_SNI_HOST_LEN || ch_buf.len() < CLIENT_HELLO_BUF_CAP {
        return None;
    }
    if let Some(c) = cookie {
        if c.is_empty() || c.len() > MAX_TLS13_COOKIE_LEN {
            return None;
        }
    }
    let include_sni = !is_tls_ip_literal_host(host);
    let sni_total = if include_sni { 9 + host.len() } else { 0 };
    let ks_bytes = key_share.as_bytes();
    let ks_total = 10 + ks_bytes.len();
    let cookie_total = cookie.map_or(0, |c| 6 + c.len());
    let required =
        4 + 2 + 32 + 1 + 32 + 8 + 2 + 2 + sni_total + 10 + 7 + ks_total + cookie_total + 14;
    if required > ch_buf.len() {
        return None;
    }

    ch_buf[0] = 0x01;
    let mut ch_len = 4usize;

    // Legacy version TLS 1.2 (0x0303)
    ch_buf[ch_len..ch_len + 2].copy_from_slice(&[0x03, 0x03]);
    ch_len += 2;

    // Client random (32 bytes)
    ch_buf[ch_len..ch_len + 32].copy_from_slice(random32);
    ch_len += 32;

    // Legacy Session ID (32 bytes)
    ch_buf[ch_len] = 32;
    ch_len += 1;
    ch_buf[ch_len..ch_len + 32].copy_from_slice(session_id32);
    ch_len += 32;

    // Cipher suites: 0x1301 (AES-128-GCM-SHA256), 0x1302 (AES-256-GCM-SHA384), 0x1303 (ChaCha20-Poly1305)
    ch_buf[ch_len..ch_len + 8].copy_from_slice(&[
        0x00,
        0x06,
        (TLS_AES_128_GCM_SHA256 >> 8) as u8,
        (TLS_AES_128_GCM_SHA256 & 0xff) as u8,
        (TLS_AES_256_GCM_SHA384 >> 8) as u8,
        (TLS_AES_256_GCM_SHA384 & 0xff) as u8,
        (TLS_CHACHA20_POLY1305_SHA256 >> 8) as u8,
        (TLS_CHACHA20_POLY1305_SHA256 & 0xff) as u8,
    ]);
    ch_len += 8;

    // Legacy compression methods (null = 0x00)
    ch_buf[ch_len..ch_len + 2].copy_from_slice(&[0x01, 0x00]);
    ch_len += 2;

    let ext_len_pos = ch_len;
    ch_len += 2;

    // 1. SNI extension (0x0000) — omitted for IPv4/IPv6 literals per RFC 6066 §3.
    if include_sni {
        let sni_ext_len = 5 + host.len();
        let sni_list_len = 3 + host.len();
        ch_buf[ch_len..ch_len + 9].copy_from_slice(&[
            0x00,
            0x00,
            (sni_ext_len >> 8) as u8,
            (sni_ext_len & 0xff) as u8,
            (sni_list_len >> 8) as u8,
            (sni_list_len & 0xff) as u8,
            0x00,
            (host.len() >> 8) as u8,
            (host.len() & 0xff) as u8,
        ]);
        ch_len += 9;
        ch_buf[ch_len..ch_len + host.len()].copy_from_slice(host);
        ch_len += host.len();
    }

    // 2. Supported Groups (0x000a: x25519 = 0x001d, secp256r1 = 0x0017)
    ch_buf[ch_len..ch_len + 10].copy_from_slice(&[
        0x00,
        0x0a,
        0x00,
        0x06,
        0x00,
        0x04,
        (TLS_GROUP_X25519 >> 8) as u8,
        (TLS_GROUP_X25519 & 0xff) as u8,
        (TLS_GROUP_SECP256R1 >> 8) as u8,
        (TLS_GROUP_SECP256R1 & 0xff) as u8,
    ]);
    ch_len += 10;

    // 3. Supported Versions (0x002b: TLS 1.3 = 0x0304)
    ch_buf[ch_len..ch_len + 7].copy_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    ch_len += 7;

    // 4. Key Share (0x0033)
    let group_id = key_share.group_id();
    let ks_entry_len = (4 + ks_bytes.len()) as u16;
    let ks_ext_len = 2 + ks_entry_len;
    ch_buf[ch_len..ch_len + 10].copy_from_slice(&[
        0x00,
        0x33,
        (ks_ext_len >> 8) as u8,
        (ks_ext_len & 0xff) as u8,
        (ks_entry_len >> 8) as u8,
        (ks_entry_len & 0xff) as u8,
        (group_id >> 8) as u8,
        (group_id & 0xff) as u8,
        (ks_bytes.len() >> 8) as u8,
        (ks_bytes.len() & 0xff) as u8,
    ]);
    ch_len += 10;
    ch_buf[ch_len..ch_len + ks_bytes.len()].copy_from_slice(ks_bytes);
    ch_len += ks_bytes.len();

    // 4b. Optional HelloRetryRequest cookie extension (0x002c)
    if let Some(c) = cookie {
        let ext_len = (2 + c.len()) as u16;
        let c_len = c.len() as u16;
        ch_buf[ch_len..ch_len + 6].copy_from_slice(&[
            0x00,
            0x2c,
            (ext_len >> 8) as u8,
            (ext_len & 0xff) as u8,
            (c_len >> 8) as u8,
            (c_len & 0xff) as u8,
        ]);
        ch_len += 6;
        ch_buf[ch_len..ch_len + c.len()].copy_from_slice(c);
        ch_len += c.len();
    }

    // 5. Signature Algorithms (0x000d)
    let sig_ext_written = write_tls13_signature_algorithms_ext(&mut ch_buf[ch_len..]);
    if sig_ext_written == 0 {
        return None;
    }
    ch_len += sig_ext_written;

    let total_ext_len = (ch_len - (ext_len_pos + 2)) as u16;
    ch_buf[ext_len_pos..ext_len_pos + 2].copy_from_slice(&total_ext_len.to_be_bytes());

    let hs_body_len = (ch_len - 4) as u32;
    ch_buf[1] = ((hs_body_len >> 16) & 0xff) as u8;
    ch_buf[2] = ((hs_body_len >> 8) & 0xff) as u8;
    ch_buf[3] = (hs_body_len & 0xff) as u8;
    Some(ch_len)
}

/// Builds a standard initial TLS 1.3 `ClientHello` offering an `X25519` key share and advertising
/// `0x1301` (`AES-128-GCM-SHA256`), `0x1302` (`AES-256-GCM-SHA384`), and `0x1303`
/// (`ChaCha20-Poly1305-SHA256`) alongside both `X25519` and `secp256r1` named groups.
pub fn build_tls13_client_hello(
    host: &[u8],
    random32: &[u8; 32],
    session_id32: &[u8; 32],
    client_pub: &[u8; 32],
    ch_buf: &mut [u8],
) -> Option<usize> {
    build_tls13_client_hello_ext(
        host,
        random32,
        session_id32,
        &Tls13KeySharePub::X25519(*client_pub),
        None,
        ch_buf,
    )
}

/// Maximum TLS plaintext chunk per outbound `0x17` record (`16384` per RFC 8446 §5.1).
const MAX_TLS13_PLAINTEXT_CHUNK: usize = 16384;

pub(crate) unsafe fn send_tls13_inner_record_stream(
    fd: i32,
    traffic_keys: &TrafficKeys,
    client_seq: &mut u64,
    inner_type: u8,
    data: &[u8],
) -> bool {
    let chunk_cap = data.len().clamp(1, MAX_TLS13_PLAINTEXT_CHUNK);
    // Heap-allocated record buffers keep TLS stack usage < 4 KiB on AArch64 and Ring-3 workers.
    let mut rec_plain = alloc::vec![0u8; chunk_cap + 1];
    let mut full_rec = alloc::vec![0u8; 5 + chunk_cap + 1 + 16];
    let mut offset = 0usize;
    let mut ok = true;
    while offset < data.len() || (offset == 0 && data.is_empty()) {
        let Some(next_seq) = client_seq.checked_add(1) else {
            ok = false;
            break;
        };
        let chunk_len = (data.len() - offset).min(chunk_cap);
        rec_plain[..chunk_len].copy_from_slice(&data[offset..offset + chunk_len]);
        rec_plain[chunk_len] = inner_type;
        let plain_len = chunk_len + 1;
        let rec_len = (plain_len + 16) as u16;
        let aad = [
            0x17,
            0x03,
            0x03,
            (rec_len >> 8) as u8,
            (rec_len & 0xff) as u8,
        ];
        full_rec[..5].copy_from_slice(&aad);
        let tag = traffic_keys.encrypt_record(
            *client_seq,
            &aad,
            &rec_plain[..plain_len],
            &mut full_rec[5..5 + plain_len],
        );
        full_rec[5 + plain_len..5 + plain_len + 16].copy_from_slice(&tag);
        *client_seq = next_seq;
        let total_wire = 5 + (rec_len as usize);
        if kernel_tcp_send(fd, full_rec.as_ptr(), total_wire) != total_wire as isize {
            ok = false;
            break;
        }
        offset += chunk_len;
        if data.is_empty() {
            break;
        }
    }
    zeroize_bytes(&mut rec_plain);
    ok
}

pub(crate) unsafe fn send_tls13_appdata_stream(
    fd: i32,
    traffic_keys: &TrafficKeys,
    client_seq: &mut u64,
    data: &[u8],
) -> bool {
    send_tls13_inner_record_stream(fd, traffic_keys, client_seq, 0x17, data)
}
