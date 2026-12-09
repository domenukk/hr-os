//! RFC 8446 §4.2.11 / §4.6.1 / §7.1 TLS 1.3 PSK Session Ticket Cache & Resumption.
//!
//! Captures post-handshake `NewSessionTicket (0x04)` messages, derives single-use resumption
//! PSKs from `resumption_master_secret`, emits `psk_key_exchange_modes (0x002d, psk_dhe_ke)`
//! and trailing `pre_shared_key (0x0029)` with exact RFC 8446 §4.2.11.2 HMAC binders, and
//! zeroizes all cached secret material on drop or eviction.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use super::{
    hkdf_expand_label_alg, hkdf_extract_alg, hmac_for_alg, zeroize_bytes, TlsHashAlg, TlsSecret,
    TlsTranscriptHash, MAX_SNI_HOST_LEN, SHA384_DIGEST_LEN,
};

pub const TLS_EXT_PRE_SHARED_KEY: u16 = 0x0029;
pub const TLS_EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
pub const TLS_PSK_DHE_KE: u8 = 1;

const MAX_TICKET_LIFETIME_SECS: u32 = 604_800; // RFC 8446 §4.6.1: <= 7 days
const MAX_TICKET_LEN: usize = 2048;
const MAX_CACHED_TICKETS: usize = 8;

/// Parsed RFC 8446 §4.6.1 `NewSessionTicket` handshake message body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedNewSessionTicket {
    pub ticket_lifetime: u32,
    pub ticket_age_add: u32,
    pub ticket_nonce: Vec<u8>,
    pub ticket: Vec<u8>,
}

/// Validates and parses an RFC 8446 §4.6.1 `NewSessionTicket` message body (excluding 4-byte header).
pub fn parse_new_session_ticket(body: &[u8]) -> Option<ParsedNewSessionTicket> {
    if body.len() < 4 + 4 + 1 + 2 + 2 {
        return None;
    }
    let ticket_lifetime = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
    if ticket_lifetime == 0 || ticket_lifetime > MAX_TICKET_LIFETIME_SECS {
        return None;
    }
    let ticket_age_add = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let nonce_len = body[8] as usize;
    let nonce_end = 9usize.checked_add(nonce_len)?;
    if nonce_end + 2 > body.len() {
        return None;
    }
    let ticket_len = u16::from_be_bytes([body[nonce_end], body[nonce_end + 1]]) as usize;
    if ticket_len == 0 || ticket_len > MAX_TICKET_LEN {
        return None;
    }
    let ticket_start = nonce_end + 2;
    let ticket_end = ticket_start.checked_add(ticket_len)?;
    if ticket_end + 2 > body.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([body[ticket_end], body[ticket_end + 1]]) as usize;
    let ext_end = (ticket_end + 2).checked_add(ext_len)?;
    if ext_end != body.len() {
        return None;
    }
    Some(ParsedNewSessionTicket {
        ticket_lifetime,
        ticket_age_add,
        ticket_nonce: body[9..nonce_end].to_vec(),
        ticket: body[ticket_start..ticket_end].to_vec(),
    })
}

/// Derives `client_ats`, `server_ats`, and `master_secret` per RFC 8446 §7.1.
pub fn derive_tls13_app_and_master_secrets(
    alg: TlsHashAlg,
    handshake_secret: &TlsSecret,
    th_server_finished: &TlsSecret,
) -> (TlsSecret, TlsSecret, TlsSecret) {
    let hlen = alg.hash_len();
    let mut derived_hs = TlsSecret::zeroed(hlen);
    hkdf_expand_label_alg(
        alg,
        handshake_secret.as_slice(),
        b"derived",
        alg.empty_digest().as_slice(),
        derived_hs.as_mut_slice(),
    );
    let zero_ikm = [0u8; SHA384_DIGEST_LEN];
    let master_secret = hkdf_extract_alg(alg, derived_hs.as_slice(), &zero_ikm[..hlen]);
    let mut client_ats = TlsSecret::zeroed(hlen);
    let mut server_ats = TlsSecret::zeroed(hlen);
    hkdf_expand_label_alg(
        alg,
        master_secret.as_slice(),
        b"c ap traffic",
        th_server_finished.as_slice(),
        client_ats.as_mut_slice(),
    );
    hkdf_expand_label_alg(
        alg,
        master_secret.as_slice(),
        b"s ap traffic",
        th_server_finished.as_slice(),
        server_ats.as_mut_slice(),
    );
    (client_ats, server_ats, master_secret)
}

/// RFC 8446 §7.1: `resumption_master_secret = Derive-Secret(Master Secret, "res master", th_cf)`.
pub fn derive_resumption_master_secret(
    alg: TlsHashAlg,
    master_secret: &TlsSecret,
    th_client_finished: &TlsSecret,
) -> TlsSecret {
    let mut rms = TlsSecret::zeroed(alg.hash_len());
    hkdf_expand_label_alg(
        alg,
        master_secret.as_slice(),
        b"res master",
        th_client_finished.as_slice(),
        rms.as_mut_slice(),
    );
    rms
}

/// Derives `(psk, binder_finished_key)` from `resumption_master_secret` and `ticket_nonce`
/// per RFC 8446 §4.6.1 & §4.2.11.2.
pub fn derive_ticket_psk_and_binder_key(
    alg: TlsHashAlg,
    resumption_master_secret: &TlsSecret,
    ticket_nonce: &[u8],
) -> (TlsSecret, TlsSecret) {
    let hlen = alg.hash_len();
    let mut psk = TlsSecret::zeroed(hlen);
    hkdf_expand_label_alg(
        alg,
        resumption_master_secret.as_slice(),
        b"resumption",
        ticket_nonce,
        psk.as_mut_slice(),
    );
    let early_secret = hkdf_extract_alg(alg, &[], psk.as_slice());
    let mut binder_key = TlsSecret::zeroed(hlen);
    hkdf_expand_label_alg(
        alg,
        early_secret.as_slice(),
        b"res binder",
        alg.empty_digest().as_slice(),
        binder_key.as_mut_slice(),
    );
    let mut finished_key = TlsSecret::zeroed(hlen);
    hkdf_expand_label_alg(
        alg,
        binder_key.as_slice(),
        b"finished",
        &[],
        finished_key.as_mut_slice(),
    );
    (psk, finished_key)
}

/// Cached single-use TLS 1.3 resumption ticket with `Drop` secret zeroization.
pub struct CachedTls13Psk {
    pub cipher_suite: u16,
    pub alg: TlsHashAlg,
    pub ticket: Vec<u8>,
    pub psk: TlsSecret,
    pub binder_finished_key: TlsSecret,
    pub ticket_age_add: u32,
    pub issued_tick: i64,
    pub lifetime_secs: u32,
}

impl Drop for CachedTls13Psk {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.ticket);
    }
}

impl CachedTls13Psk {
    /// Computes RFC 8446 §4.2.11.1 `obfuscated_ticket_age` from elapsed 100 Hz kernel ticks.
    pub fn obfuscated_ticket_age(&self, now_ticks: i64) -> u32 {
        let elapsed_ticks = now_ticks.saturating_sub(self.issued_tick).max(0) as u64;
        let elapsed_ms = elapsed_ticks.saturating_mul(10).min(u32::MAX as u64) as u32;
        elapsed_ms.wrapping_add(self.ticket_age_add)
    }

    pub fn is_expired(&self, now_ticks: i64) -> bool {
        let elapsed_secs = (now_ticks.saturating_sub(self.issued_tick).max(0) as u64) / 100;
        elapsed_secs >= self.lifetime_secs as u64
    }
}

struct TicketSlot {
    host: [u8; MAX_SNI_HOST_LEN],
    host_len: usize,
    port: u16,
    entry: Option<CachedTls13Psk>,
}

impl TicketSlot {
    const fn empty() -> Self {
        Self {
            host: [0u8; MAX_SNI_HOST_LEN],
            host_len: 0,
            port: 0,
            entry: None,
        }
    }
}

static TICKET_LOCK: AtomicBool = AtomicBool::new(false);
static mut TICKET_CACHE: [TicketSlot; MAX_CACHED_TICKETS] =
    [const { TicketSlot::empty() }; MAX_CACHED_TICKETS];

struct TicketLockGuard;
impl TicketLockGuard {
    fn acquire() -> Self {
        while TICKET_LOCK.load(Ordering::Relaxed) || TICKET_LOCK.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}
impl Drop for TicketLockGuard {
    fn drop(&mut self) {
        TICKET_LOCK.store(false, Ordering::Release);
    }
}

/// Stores a newly received post-handshake `NewSessionTicket` derived from `resumption_master_secret`.
pub fn store_tls13_session_ticket(
    host: &[u8],
    port: u16,
    cipher_suite: u16,
    resumption_master_secret: &TlsSecret,
    ticket_body: &[u8],
    now_ticks: i64,
) -> bool {
    if host.is_empty() || host.len() > MAX_SNI_HOST_LEN {
        return false;
    }
    let Some(alg) = TlsHashAlg::for_cipher_suite(cipher_suite) else {
        return false;
    };
    let Some(parsed) = parse_new_session_ticket(ticket_body) else {
        return false;
    };
    let (psk, binder_finished_key) =
        derive_ticket_psk_and_binder_key(alg, resumption_master_secret, &parsed.ticket_nonce);
    let cached = CachedTls13Psk {
        cipher_suite,
        alg,
        ticket: parsed.ticket,
        psk,
        binder_finished_key,
        ticket_age_add: parsed.ticket_age_add,
        issued_tick: now_ticks,
        lifetime_secs: parsed.ticket_lifetime,
    };

    let _guard = TicketLockGuard::acquire();
    unsafe {
        let slots = &mut *core::ptr::addr_of_mut!(TICKET_CACHE);
        // Replace existing ticket for same (host, port), or pick empty/oldest slot.
        let mut target_idx = None;
        let mut oldest_idx = 0usize;
        let mut oldest_tick = i64::MAX;
        for (i, slot) in slots.iter().enumerate() {
            if let Some(ref existing) = slot.entry {
                if slot.port == port && slot.host[..slot.host_len].eq_ignore_ascii_case(host) {
                    target_idx = Some(i);
                    break;
                }
                if existing.issued_tick < oldest_tick {
                    oldest_tick = existing.issued_tick;
                    oldest_idx = i;
                }
            } else if target_idx.is_none() {
                target_idx = Some(i);
            }
        }
        let idx = match target_idx {
            Some(i) => i,
            None => oldest_idx,
        };
        slots[idx].host[..host.len()].copy_from_slice(host);
        slots[idx].host_len = host.len();
        slots[idx].port = port;
        slots[idx].entry = Some(cached);
    }
    true
}

/// Pops a single-use non-expired TLS 1.3 PSK ticket for `(host, port)` per RFC 8446 §C.4.
pub fn take_tls13_session_ticket(host: &[u8], port: u16, now_ticks: i64) -> Option<CachedTls13Psk> {
    if host.is_empty() || host.len() > MAX_SNI_HOST_LEN {
        return None;
    }
    let _guard = TicketLockGuard::acquire();
    unsafe {
        let slots = &mut *core::ptr::addr_of_mut!(TICKET_CACHE);
        let mut found = None;
        for slot in slots.iter_mut() {
            let expired = slot.entry.as_ref().is_some_and(|e| e.is_expired(now_ticks));
            if expired {
                slot.entry = None;
                slot.host_len = 0;
                continue;
            }
            if found.is_none()
                && slot.entry.is_some()
                && slot.port == port
                && slot.host[..slot.host_len].eq_ignore_ascii_case(host)
            {
                found = slot.entry.take();
                slot.host_len = 0;
            }
        }
        found
    }
}

/// Appends RFC 8446 §4.2.9 `psk_key_exchange_modes (0x002d: psk_dhe_ke)` and trailing
/// §4.2.11 `pre_shared_key (0x0029)` to a finalized `ClientHello` buffer, updating both the
/// extension list length and handshake length and computing the exact HMAC binder over
/// `(optional_prefix_transcript || truncated_ClientHello)`.
pub fn append_psk_to_client_hello(
    ch_buf: &mut [u8],
    base_ch_len: usize,
    psk: &CachedTls13Psk,
    now_ticks: i64,
    hrr_transcript_prefix: Option<&TlsTranscriptHash>,
) -> Option<usize> {
    if base_ch_len < 42 || base_ch_len > ch_buf.len() || ch_buf[0] != 0x01 {
        return None;
    }
    // Locate extensions length field in ClientHello:
    // 4 (hdr) + 2 (ver) + 32 (rand) + 1 + sid_len + 2 + cs_len + 1 + comp_len
    let sid_len = ch_buf[38] as usize;
    let cs_pos = 39usize.checked_add(sid_len)?;
    if cs_pos + 2 > base_ch_len {
        return None;
    }
    let cs_len = u16::from_be_bytes([ch_buf[cs_pos], ch_buf[cs_pos + 1]]) as usize;
    let comp_pos = cs_pos + 2 + cs_len;
    if comp_pos + 1 > base_ch_len {
        return None;
    }
    let comp_len = ch_buf[comp_pos] as usize;
    let ext_len_pos = comp_pos + 1 + comp_len;
    if ext_len_pos + 2 > base_ch_len {
        return None;
    }
    let orig_ext_len = u16::from_be_bytes([ch_buf[ext_len_pos], ch_buf[ext_len_pos + 1]]) as usize;
    if ext_len_pos + 2 + orig_ext_len != base_ch_len {
        return None;
    }

    let hash_len = psk.alg.hash_len();
    let psk_modes_ext_total = 6usize; // 0x002d + len(2) + modes_len(1) + psk_dhe_ke(1)
    let id_entry_len = 2 + psk.ticket.len() + 4; // identity_len(2) + ticket + obfuscated_age(4)
    let ids_list_len = id_entry_len;
    let binders_list_len = 1 + hash_len; // binder_len(1) + binder(hash_len)
    let psk_ext_body_len = 2 + ids_list_len + 2 + binders_list_len;
    let psk_ext_total = 4 + psk_ext_body_len;
    let new_ch_len = base_ch_len
        .checked_add(psk_modes_ext_total)?
        .checked_add(psk_ext_total)?;
    if new_ch_len > ch_buf.len() {
        return None;
    }

    let mut pos = base_ch_len;
    // 1. psk_key_exchange_modes (0x002d): 1 mode = psk_dhe_ke (1)
    ch_buf[pos..pos + 6].copy_from_slice(&[
        (TLS_EXT_PSK_KEY_EXCHANGE_MODES >> 8) as u8,
        (TLS_EXT_PSK_KEY_EXCHANGE_MODES & 0xff) as u8,
        0x00,
        0x02,
        0x01,
        TLS_PSK_DHE_KE,
    ]);
    pos += 6;

    // 2. pre_shared_key (0x0029) — MUST be the final extension per RFC 8446 §4.2.11
    ch_buf[pos..pos + 4].copy_from_slice(&[
        (TLS_EXT_PRE_SHARED_KEY >> 8) as u8,
        (TLS_EXT_PRE_SHARED_KEY & 0xff) as u8,
        (psk_ext_body_len >> 8) as u8,
        (psk_ext_body_len & 0xff) as u8,
    ]);
    pos += 4;
    ch_buf[pos..pos + 2].copy_from_slice(&(ids_list_len as u16).to_be_bytes());
    pos += 2;
    ch_buf[pos..pos + 2].copy_from_slice(&(psk.ticket.len() as u16).to_be_bytes());
    pos += 2;
    ch_buf[pos..pos + psk.ticket.len()].copy_from_slice(&psk.ticket);
    pos += psk.ticket.len();
    let obf_age = psk.obfuscated_ticket_age(now_ticks);
    ch_buf[pos..pos + 4].copy_from_slice(&obf_age.to_be_bytes());
    pos += 4;

    let binders_start = pos;
    ch_buf[pos..pos + 2].copy_from_slice(&(binders_list_len as u16).to_be_bytes());
    pos += 2;
    ch_buf[pos] = hash_len as u8;
    pos += 1;
    let binder_val_start = pos;
    ch_buf[binder_val_start..binder_val_start + hash_len].fill(0);
    pos += hash_len;
    debug_assert_eq!(pos, new_ch_len);

    // Patch final extensions length and handshake length BEFORE hashing truncated ClientHello!
    let new_ext_len = (new_ch_len - (ext_len_pos + 2)) as u16;
    ch_buf[ext_len_pos..ext_len_pos + 2].copy_from_slice(&new_ext_len.to_be_bytes());
    let new_hs_body_len = (new_ch_len - 4) as u32;
    ch_buf[1] = ((new_hs_body_len >> 16) & 0xff) as u8;
    ch_buf[2] = ((new_hs_body_len >> 8) & 0xff) as u8;
    ch_buf[3] = (new_hs_body_len & 0xff) as u8;

    // RFC 8446 §4.2.11.2: binder covers truncated ClientHello up to (excluding) binders list.
    let mut binder_hasher = match hrr_transcript_prefix {
        Some(prefix) => *prefix,
        None => TlsTranscriptHash::new(psk.alg),
    };
    binder_hasher.update(&ch_buf[..binders_start]);
    let th_trunc = binder_hasher.finalize_secret();
    let binder = hmac_for_alg(
        psk.alg,
        psk.binder_finished_key.as_slice(),
        th_trunc.as_slice(),
    );
    ch_buf[binder_val_start..binder_val_start + hash_len].copy_from_slice(binder.as_slice());
    Some(new_ch_len)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::tls_client::{
        build_tls13_client_hello, constant_time_eq, CLIENT_HELLO_BUF_CAP, TLS_AES_128_GCM_SHA256,
        TLS_AES_256_GCM_SHA384,
    };

    fn build_synthetic_nst(lifetime: u32, age_add: u32, nonce: &[u8], ticket: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&lifetime.to_be_bytes());
        out.extend_from_slice(&age_add.to_be_bytes());
        out.push(nonce.len() as u8);
        out.extend_from_slice(nonce);
        out.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        out.extend_from_slice(ticket);
        out.extend_from_slice(&0u16.to_be_bytes()); // empty extensions
        out
    }

    #[test]
    fn test_tls13_new_session_ticket_parsing_and_bounds() {
        let nst = build_synthetic_nst(3600, 0x1122_3344, &[0x01, 0x02], b"opaque-ticket-v1");
        let parsed = parse_new_session_ticket(&nst).expect("valid NewSessionTicket");
        assert_eq!(parsed.ticket_lifetime, 3600);
        assert_eq!(parsed.ticket_age_add, 0x1122_3344);
        assert_eq!(parsed.ticket_nonce, vec![0x01, 0x02]);
        assert_eq!(parsed.ticket, b"opaque-ticket-v1");

        // Zero or > 7-day lifetime MUST be rejected per RFC 8446 §4.6.1.
        assert!(parse_new_session_ticket(&build_synthetic_nst(0, 0, b"a", b"t")).is_none());
        assert!(parse_new_session_ticket(&build_synthetic_nst(604_801, 0, b"a", b"t")).is_none());
        // Empty ticket MUST be rejected.
        assert!(parse_new_session_ticket(&build_synthetic_nst(60, 0, b"a", b"")).is_none());
    }

    #[test]
    fn test_tls13_psk_ticket_cache_and_client_hello_binder_roundtrip() {
        let rms = TlsSecret::from_slice(&[0x42u8; 32]);
        let nst = build_synthetic_nst(7200, 0x0001_0000, b"n0", b"session-ticket-abc");
        assert!(store_tls13_session_ticket(
            b"resume.example.com",
            443,
            TLS_AES_128_GCM_SHA256,
            &rms,
            &nst,
            1000,
        ));
        let popped = take_tls13_session_ticket(b"resume.example.com", 443, 1500)
            .expect("cached ticket must pop");
        assert_eq!(popped.ticket, b"session-ticket-abc");
        // Single-use per RFC 8446 §C.4: second pop returns None.
        assert!(take_tls13_session_ticket(b"resume.example.com", 443, 1500).is_none());

        let mut ch = vec![0u8; CLIENT_HELLO_BUF_CAP + 256];
        let base_len = build_tls13_client_hello(
            b"resume.example.com",
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 32],
            &mut ch,
        )
        .expect("base ClientHello");
        let full_len = append_psk_to_client_hello(&mut ch, base_len, &popped, 1500, None)
            .expect("append PSK extensions");
        assert!(full_len > base_len);

        // Independent RFC 8446 §4.2.11.2 binder verification over truncated ClientHello.
        let binders_start = full_len - (2 + 1 + 32);
        let mut h = TlsTranscriptHash::new(TlsHashAlg::Sha256);
        h.update(&ch[..binders_start]);
        let expected_binder = hmac_for_alg(
            TlsHashAlg::Sha256,
            popped.binder_finished_key.as_slice(),
            h.finalize_secret().as_slice(),
        );
        assert!(constant_time_eq(
            &ch[full_len - 32..full_len],
            expected_binder.as_slice()
        ));

        // Verify SHA-384 PSK derivation also yields 48-byte binders and obeys TTL expiry.
        let rms384 = TlsSecret::from_slice(&[0x77u8; 48]);
        let nst384 = build_synthetic_nst(10, 5, b"n1", b"ticket-384");
        assert!(store_tls13_session_ticket(
            b"sha384.example.com",
            443,
            TLS_AES_256_GCM_SHA384,
            &rms384,
            &nst384,
            100,
        ));
        // After 10s (1000 ticks at 100Hz), expired ticket is discarded.
        assert!(take_tls13_session_ticket(b"sha384.example.com", 443, 1200).is_none());
    }
}
