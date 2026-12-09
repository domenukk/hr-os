//! High-level TLS 1.3 client connection, handshake flight state-machine integration,
//! fail-closed AEAD record framing (`close_notify` & HTTP framing verification), and
//! encrypted HTTP/1.1 request execution.

use alloc::{vec, vec::Vec};

use super::*;

/// Maximum HTTP request header buffer before segmented TLS record framing.
const TLS_HTTP_HDR_BUF_CAP: usize = 8192;
/// Handshake message reassembly buffer across decrypted `0x17` records.
const TLS_HS_REASSEMBLY_CAP: usize = 24576;
/// Socket receive window for encrypted TLS records (`>= 5 + MAX_TLS13_CIPHERTEXT_LEN`).
const TLS_RX_WINDOW_CAP: usize = 32768;

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") special `ServerHello.random`.
pub const TLS13_HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
/// Maximum post-handshake `KeyUpdate (0x18)` messages tolerated per TLS 1.3 connection.
pub const MAX_TLS13_KEY_UPDATES: u8 = 8;
/// Maximum middlebox-compatibility `ChangeCipherSpec (0x14)` records tolerated per handshake.
pub const MAX_TLS13_CCS_RECORDS: u8 = 2;

/// Fail-closed TLS 1.3 application-data record stream errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsAppDataError {
    RecordTooLarge,
    UnexpectedOuterRecord,
    ShortCiphertext,
    BadRecordMac,
    SequenceOverflow,
    MissingInnerContentType,
    UnexpectedInnerContentType,
    InvalidPostHandshakeMessage,
    TooManyKeyUpdates,
    KeyUpdateWriteFailed,
    ResponseTooLarge,
    FatalAlert(u8),
    TruncatedRecord,
    TruncatedHttpBody,
}

#[inline]
pub(super) fn append_checked(buf: &mut [u8], pos: &mut usize, src: &[u8]) -> bool {
    let Some(end) = pos.checked_add(src.len()) else {
        return false;
    };
    if end > buf.len() {
        return false;
    }
    buf[*pos..end].copy_from_slice(src);
    *pos = end;
    true
}

#[inline]
fn has_complete_first_tls_record(buf: &[u8]) -> Option<usize> {
    if buf.len() < 5 {
        return None;
    }
    let r_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if r_len > MAX_TLS13_CIPHERTEXT_LEN {
        return Some(usize::MAX);
    }
    let total = 5 + r_len;
    (buf.len() >= total).then_some(total)
}

/// Parameterized TLS 1.3 HTTP/1.1 request descriptor.
pub struct TlsHttpRequestSpec<'a> {
    pub dest_ip: [u8; 4],
    pub port: u16,
    pub method: &'a [u8],
    pub host: &'a [u8],
    pub path: &'a [u8],
    pub extra_headers: &'a [u8],
    pub body: &'a [u8],
    pub preserve_response_headers: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHelloParsed {
    pub negotiated_suite: u16,
    pub server_key: Tls13KeySharePub,
    pub selected_psk_identity: Option<u16>,
    pub sh_len: usize,
    pub sh_rec_len: usize,
}

#[cfg(test)]
pub(crate) fn parse_server_hello_extensions(ext_slice: &[u8]) -> Option<[u8; 32]> {
    match parse_server_hello_extensions_any(ext_slice)?.0 {
        Tls13KeySharePub::X25519(k) => Some(k),
        Tls13KeySharePub::Secp256r1(_) => None,
    }
}

/// Parses and validates an RFC 8446 §4.1.3 TLS 1.3 `ServerHello` record (rejecting HRR).
pub(crate) fn parse_server_hello_record(
    s_buf: &[u8],
    s_total: usize,
    expected_session_id: Option<&[u8; 32]>,
) -> Option<ServerHelloParsed> {
    match parse_server_hello_or_hrr(s_buf, s_total, expected_session_id)? {
        ServerHelloOutcome::ServerHello(sh) => Some(sh),
        ServerHelloOutcome::HelloRetryRequest(_) => {
            crate::serial_log(b"[TLS] Rejected unexpected HelloRetryRequest\r\n");
            None
        }
    }
}

unsafe fn fill_socket_window_until(
    fd: i32,
    s_buf: &mut [u8],
    s_total: &mut usize,
    min_needed: usize,
) -> bool {
    let mut tries = 0usize;
    while *s_total < min_needed && tries < 60 {
        let n = kernel_tcp_recv(fd, s_buf.as_mut_ptr().add(*s_total), s_buf.len() - *s_total);
        if n > 0 {
            *s_total += n as usize;
            tries = 0;
        } else if n == 0 {
            break;
        } else {
            tries += 1;
            crate::time::usleep(5_000);
        }
    }
    *s_total >= min_needed
}

struct HandshakeRxWindow<'a> {
    s_buf: &'a mut [u8],
    s_total: &'a mut usize,
    hs_off: &'a mut usize,
}

unsafe fn receive_encrypted_server_flight(
    fd: i32,
    host: &[u8],
    server_hs_keys: &TrafficKeys,
    win: &mut HandshakeRxWindow<'_>,
    hs_state: &mut Tls13ServerHandshakeState,
    dec_buf: &mut [u8],
) -> bool {
    let mut server_hs_seq = 0u64;
    let mut ccs_count = 0u8;
    let mut hs_reasm = vec![0u8; TLS_HS_REASSEMBLY_CAP];
    let mut hs_reasm_len = 0usize;

    while !hs_state.saw_server_finished {
        if *win.hs_off + 5 > *win.s_total {
            if *win.hs_off > 0 {
                win.s_buf.copy_within(*win.hs_off..*win.s_total, 0);
                *win.s_total -= *win.hs_off;
                *win.hs_off = 0;
            }
            if !fill_socket_window_until(fd, win.s_buf, win.s_total, 5) {
                break;
            }
        }
        let r_type = win.s_buf[*win.hs_off];
        let r_len =
            u16::from_be_bytes([win.s_buf[*win.hs_off + 3], win.s_buf[*win.hs_off + 4]]) as usize;
        if r_len > MAX_TLS13_CIPHERTEXT_LEN {
            crate::serial_log(b"[TLS-HS] Record exceeds 16640-byte RFC 8446 limit\r\n");
            return false;
        }
        if *win.hs_off + 5 + r_len > win.s_buf.len() && *win.hs_off > 0 {
            win.s_buf.copy_within(*win.hs_off..*win.s_total, 0);
            *win.s_total -= *win.hs_off;
            *win.hs_off = 0;
        }
        if !fill_socket_window_until(fd, win.s_buf, win.s_total, *win.hs_off + 5 + r_len) {
            break;
        }
        if r_type == 0x14 {
            // RFC 8446 §5: middlebox CCS MUST be single byte 0x01 and bounded to <= MAX_TLS13_CCS_RECORDS.
            ccs_count = ccs_count.saturating_add(1);
            if r_len != 1 || win.s_buf[*win.hs_off + 5] != 0x01 || ccs_count > MAX_TLS13_CCS_RECORDS
            {
                crate::serial_log(b"[TLS-HS] Rejected invalid or excessive ChangeCipherSpec\r\n");
                return false;
            }
            *win.hs_off += 5 + r_len;
            continue;
        }
        if r_type != 0x17 || r_len <= 16 {
            crate::serial_log(b"[TLS-HS] Unexpected handshake record type or short AEAD tag\r\n");
            return false;
        }
        let ct_len = r_len - 16;
        let ct_start = *win.hs_off + 5;
        let rec_aad = [
            r_type,
            win.s_buf[*win.hs_off + 1],
            win.s_buf[*win.hs_off + 2],
            win.s_buf[*win.hs_off + 3],
            win.s_buf[*win.hs_off + 4],
        ];
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&win.s_buf[ct_start + ct_len..ct_start + ct_len + 16]);
        if !server_hs_keys.decrypt_record(
            server_hs_seq,
            &rec_aad,
            &win.s_buf[ct_start..ct_start + ct_len],
            &tag,
            &mut dec_buf[..ct_len],
        ) {
            crate::serial_log(b"[TLS-HS] Handshake AEAD decryption failed\r\n");
            return false;
        }
        let Some(next_hs_seq) = server_hs_seq.checked_add(1) else {
            return false;
        };
        server_hs_seq = next_hs_seq;
        let mut data_end = ct_len;
        while data_end > 0 && dec_buf[data_end - 1] == 0 {
            data_end -= 1;
        }
        if data_end == 0 || dec_buf[data_end - 1] != 0x16 {
            crate::serial_log(b"[TLS-HS] Expected inner Handshake content type 0x16\r\n");
            return false;
        }
        if let Err(err_code) = hs_state.feed_decrypted_handshake_chunk(
            &mut hs_reasm,
            &mut hs_reasm_len,
            &dec_buf[..data_end - 1],
            host,
            None,
        ) {
            crate::net::set_last_net_fetch_err(crate::net::NetFetchErrorKind::TlsCertRejected);
            let mut num_buf = [0u8; 10];
            crate::serial_write(
                b"[TLS-HS] Server X.509 / CertificateVerify / Finished rejected code=-",
            );
            crate::serial_write(crate::format_u32(err_code.unsigned_abs(), &mut num_buf));
            crate::serial_write(b"\r\n");
            return false;
        }
        *win.hs_off += 5 + r_len;
    }
    if hs_state.resumed_psk {
        hs_state.saw_encrypted_extensions && hs_state.saw_server_finished
    } else {
        hs_state.saw_encrypted_extensions
            && hs_state.saw_certificate
            && hs_state.saw_cert_verify
            && hs_state.saw_server_finished
    }
}

/// Mutable TLS 1.3 server application-traffic key state with precomputed AES round keys,
/// bounded RFC 8446 §4.6.3 `KeyUpdate` (`<= MAX_TLS13_KEY_UPDATES`), optional PSK ticket
/// capture (`resumption_master_secret`), and `Drop` zeroization.
pub struct Tls13ServerAppState {
    pub cipher_suite: u16,
    pub server_ats: Option<TlsSecret>,
    pub resumption_master_secret: Option<TlsSecret>,
    ticket_host: Vec<u8>,
    ticket_port: u16,
    pub key32: [u8; 32],
    pub iv: [u8; 12],
    traffic_keys: TrafficKeys,
    pub seq: u64,
    pub key_update_count: u8,
    pub peer_requested_key_update: bool,
}

impl Drop for Tls13ServerAppState {
    fn drop(&mut self) {
        self.server_ats = None;
        self.resumption_master_secret = None;
        zeroize_bytes(&mut self.key32);
        zeroize_bytes(&mut self.iv);
    }
}

impl Tls13ServerAppState {
    pub fn from_traffic_secret(cipher_suite: u16, server_ats: [u8; 32]) -> Self {
        Self::from_traffic_secret_slice(cipher_suite, &server_ats)
    }

    pub fn from_traffic_secret_slice(cipher_suite: u16, server_ats: &[u8]) -> Self {
        let traffic_keys = TrafficKeys::from_traffic_secret_slice(cipher_suite, server_ats);
        let key32 = *traffic_keys.key_bytes();
        let iv = *traffic_keys.iv_bytes();
        Self {
            cipher_suite,
            server_ats: Some(TlsSecret::from_slice(server_ats)),
            resumption_master_secret: None,
            ticket_host: Vec::new(),
            ticket_port: 0,
            key32,
            iv,
            traffic_keys,
            seq: 0,
            key_update_count: 0,
            peer_requested_key_update: false,
        }
    }

    pub fn set_resumption_context(&mut self, host: &[u8], port: u16, rms: TlsSecret) {
        self.ticket_host.clear();
        self.ticket_host.extend_from_slice(host);
        self.ticket_port = port;
        self.resumption_master_secret = Some(rms);
    }

    pub fn from_static_cipher(cipher: Tls13TrafficCipher<'_>, seq: u64) -> Self {
        let traffic_keys = TrafficKeys::new(cipher.cipher_suite, *cipher.key32, *cipher.iv);
        Self {
            cipher_suite: cipher.cipher_suite,
            server_ats: None,
            resumption_master_secret: None,
            ticket_host: Vec::new(),
            ticket_port: 0,
            key32: *cipher.key32,
            iv: *cipher.iv,
            traffic_keys,
            seq,
            key_update_count: 0,
            peer_requested_key_update: false,
        }
    }

    fn handle_post_handshake_record(&mut self, payload: &[u8]) -> Result<(), TlsAppDataError> {
        let mut pos = 0usize;
        while pos < payload.len() {
            if pos + 4 > payload.len() {
                return Err(TlsAppDataError::InvalidPostHandshakeMessage);
            }
            let msg_type = payload[pos];
            let msg_len = read_u24_be(&payload[pos + 1..pos + 4]);
            let end = (pos + 4)
                .checked_add(msg_len)
                .ok_or(TlsAppDataError::InvalidPostHandshakeMessage)?;
            if end > payload.len() {
                return Err(TlsAppDataError::InvalidPostHandshakeMessage);
            }
            match msg_type {
                0x04 => {
                    if let Some(ref rms) = self.resumption_master_secret {
                        if !self.ticket_host.is_empty() {
                            let now = unsafe { crate::net::hr_get_ticks() };
                            if !store_tls13_session_ticket(
                                &self.ticket_host,
                                self.ticket_port,
                                self.cipher_suite,
                                rms,
                                &payload[pos + 4..end],
                                now,
                            ) && crate::is_serial_verbose()
                            {
                                crate::serial_log(
                                    b"[TLS-HS] Ignored malformed or uncacheable NewSessionTicket\r\n",
                                );
                            }
                        }
                    }
                }
                0x18 => {
                    // RFC 8446 §4.6.3 / §5.1: KeyUpdate has 1-byte body in {0, 1}, ends record,
                    // and is strictly bounded to prevent infinite key-ratchet DoS.
                    if msg_len != 1 || end != payload.len() || payload[pos + 4] > 1 {
                        return Err(TlsAppDataError::InvalidPostHandshakeMessage);
                    }
                    if self.key_update_count >= MAX_TLS13_KEY_UPDATES {
                        return Err(TlsAppDataError::TooManyKeyUpdates);
                    }
                    let cur_ats = self
                        .server_ats
                        .as_ref()
                        .ok_or(TlsAppDataError::InvalidPostHandshakeMessage)?;
                    let alg = TlsHashAlg::for_cipher_suite(self.cipher_suite)
                        .ok_or(TlsAppDataError::InvalidPostHandshakeMessage)?;
                    let next_ats = derive_next_tls13_app_traffic_secret_alg(alg, cur_ats);
                    let next_keys = TrafficKeys::from_traffic_secret_slice(
                        self.cipher_suite,
                        next_ats.as_slice(),
                    );
                    self.key32 = *next_keys.key_bytes();
                    self.iv = *next_keys.iv_bytes();
                    self.traffic_keys = next_keys;
                    self.server_ats = Some(next_ats);
                    self.seq = 0;
                    self.key_update_count += 1;
                    if payload[pos + 4] == 1 {
                        self.peer_requested_key_update = true;
                    }
                }
                _ => return Err(TlsAppDataError::InvalidPostHandshakeMessage),
            }
            pos = end;
        }
        Ok(())
    }
}

/// Decrypts buffered TLS 1.3 `0x17` records while honoring post-handshake `KeyUpdate (0x18)`.
pub fn decrypt_buffered_tls13_appdata_with_state(
    app_state: &mut Tls13ServerAppState,
    rx_buf: &[u8],
    dec_buf: &mut [u8],
    out_slice: &mut [u8],
    total_plain: &mut usize,
) -> Result<(usize, bool), TlsAppDataError> {
    if dec_buf.len() < MAX_TLS13_CIPHERTEXT_LEN {
        return Err(TlsAppDataError::RecordTooLarge);
    }
    let mut offset = 0usize;
    let mut saw_close_notify = false;

    while offset + 5 <= rx_buf.len() {
        let r_type = rx_buf[offset];
        let r_len = u16::from_be_bytes([rx_buf[offset + 3], rx_buf[offset + 4]]) as usize;
        if r_len > MAX_TLS13_CIPHERTEXT_LEN {
            return Err(TlsAppDataError::RecordTooLarge);
        }
        if offset + 5 + r_len > rx_buf.len() {
            break;
        }
        if r_type != 0x17 {
            return Err(TlsAppDataError::UnexpectedOuterRecord);
        }
        if r_len <= 16 {
            return Err(TlsAppDataError::ShortCiphertext);
        }
        let next_seq = app_state
            .seq
            .checked_add(1)
            .ok_or(TlsAppDataError::SequenceOverflow)?;
        let rec_aad = [
            r_type,
            rx_buf[offset + 1],
            rx_buf[offset + 2],
            rx_buf[offset + 3],
            rx_buf[offset + 4],
        ];
        let ct_start = offset + 5;
        let ct_len = r_len - 16;
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&rx_buf[ct_start + ct_len..ct_start + ct_len + 16]);
        if !app_state.traffic_keys.decrypt_record(
            app_state.seq,
            &rec_aad,
            &rx_buf[ct_start..ct_start + ct_len],
            &tag,
            &mut dec_buf[..ct_len],
        ) {
            return Err(TlsAppDataError::BadRecordMac);
        }
        app_state.seq = next_seq;

        let mut data_end = ct_len;
        while data_end > 0 && dec_buf[data_end - 1] == 0 {
            data_end -= 1;
        }
        if data_end == 0 {
            return Err(TlsAppDataError::MissingInnerContentType);
        }
        let actual_type = dec_buf[data_end - 1];
        let payload_len = data_end - 1;
        match actual_type {
            0x17 => {
                if payload_len > 0 {
                    let rem_cap = out_slice.len().saturating_sub(*total_plain);
                    if payload_len > rem_cap {
                        zeroize_bytes(&mut dec_buf[..ct_len]);
                        return Err(TlsAppDataError::ResponseTooLarge);
                    }
                    out_slice[*total_plain..*total_plain + payload_len]
                        .copy_from_slice(&dec_buf[..payload_len]);
                    *total_plain += payload_len;
                }
            }
            0x15 => {
                if payload_len >= 2 && dec_buf[1] == 0 {
                    saw_close_notify = true;
                    zeroize_bytes(&mut dec_buf[..ct_len]);
                    offset += 5 + r_len;
                    break;
                }
                let code = if payload_len >= 2 { dec_buf[1] } else { 0xff };
                zeroize_bytes(&mut dec_buf[..ct_len]);
                return Err(TlsAppDataError::FatalAlert(code));
            }
            0x16 => app_state.handle_post_handshake_record(&dec_buf[..payload_len])?,
            _ => {
                zeroize_bytes(&mut dec_buf[..ct_len]);
                return Err(TlsAppDataError::UnexpectedInnerContentType);
            }
        }
        zeroize_bytes(&mut dec_buf[..ct_len]);
        offset += 5 + r_len;
        if app_state.peer_requested_key_update {
            break;
        }
    }
    Ok((offset, saw_close_notify))
}

/// Processes buffered encrypted TLS 1.3 application-data records in `rx_buf[..rx_len]`,
/// failing closed on AEAD tag mismatches, unauthenticated outer `0x15` alerts, fatal inner
/// alerts, or malformed record headers.
pub fn decrypt_buffered_tls13_appdata_records(
    cipher: Tls13TrafficCipher<'_>,
    rx_buf: &[u8],
    server_seq: &mut u64,
    dec_buf: &mut [u8],
    out_slice: &mut [u8],
    total_plain: &mut usize,
) -> Result<(usize, bool), TlsAppDataError> {
    let mut state = Tls13ServerAppState::from_static_cipher(cipher, *server_seq);
    let res = decrypt_buffered_tls13_appdata_with_state(
        &mut state,
        rx_buf,
        dec_buf,
        out_slice,
        total_plain,
    );
    *server_seq = state.seq;
    res
}

/// Decrypts a complete in-memory TLS 1.3 application-data record stream and validates
/// `close_notify` / HTTP body framing completeness (failing closed on truncation or bad MAC).
pub fn decrypt_complete_tls13_http_stream(
    cipher: Tls13TrafficCipher<'_>,
    method: &[u8],
    wire_records: &[u8],
    out_slice: &mut [u8],
) -> Result<usize, TlsAppDataError> {
    let mut dec_buf = vec![0u8; MAX_TLS13_CIPHERTEXT_LEN];
    let mut server_seq = 0u64;
    let mut total_plain = 0usize;
    let (consumed, saw_close_notify) = decrypt_buffered_tls13_appdata_records(
        cipher,
        wire_records,
        &mut server_seq,
        &mut dec_buf,
        out_slice,
        &mut total_plain,
    )?;
    if !saw_close_notify && consumed < wire_records.len() {
        return Err(TlsAppDataError::TruncatedRecord);
    }
    if !validate_http_response_eof_framing(method, &out_slice[..total_plain], saw_close_notify) {
        return Err(TlsAppDataError::TruncatedHttpBody);
    }
    Ok(total_plain)
}

struct Tls13AppDataTarget<'a> {
    fd: i32,
    host: &'a [u8],
    port: u16,
    method: &'a [u8],
}

unsafe fn receive_tls13_appdata_stream(
    target: Tls13AppDataTarget<'_>,
    sess: &mut EstablishedTls13Session,
    initial_tail: &[u8],
    dec_buf: &mut [u8],
    out_buf: *mut u8,
    out_buf_max: usize,
) -> Result<usize, TlsAppDataError> {
    let Tls13AppDataTarget {
        fd,
        host,
        port,
        method,
    } = target;
    let mut rx_buf = vec![0u8; TLS_RX_WINDOW_CAP];
    let mut rx_len = initial_tail.len().min(rx_buf.len());
    if rx_len > 0 {
        rx_buf[..rx_len].copy_from_slice(&initial_tail[..rx_len]);
    }
    let out_slice = core::slice::from_raw_parts_mut(out_buf, out_buf_max);
    let mut app_state = Tls13ServerAppState::from_traffic_secret_slice(
        sess.negotiated_suite,
        sess.server_ats.as_slice(),
    );
    if let Some(rms) = sess.resumption_master_secret.take() {
        app_state.set_resumption_context(host, port, rms);
    }
    let mut total_plain = 0usize;
    let mut idle_attempts = 0usize;
    let mut saw_close_notify = false;

    loop {
        let (consumed, got_close) = decrypt_buffered_tls13_appdata_with_state(
            &mut app_state,
            &rx_buf[..rx_len],
            dec_buf,
            out_slice,
            &mut total_plain,
        )?;
        if consumed > 0 {
            let rem = rx_len - consumed;
            if rem > 0 {
                rx_buf.copy_within(consumed..rx_len, 0);
            }
            rx_len = rem;
        }
        if app_state.peer_requested_key_update {
            app_state.peer_requested_key_update = false;
            let ku_msg: [u8; 5] = [0x18, 0x00, 0x00, 0x01, 0x00];
            if !send_tls13_inner_record_stream(
                fd,
                &sess.client_app_keys,
                &mut sess.client_app_seq,
                0x16,
                &ku_msg,
            ) {
                return Err(TlsAppDataError::KeyUpdateWriteFailed);
            }
            let alg = TlsHashAlg::for_cipher_suite(sess.negotiated_suite)
                .ok_or(TlsAppDataError::KeyUpdateWriteFailed)?;
            let next_cats = derive_next_tls13_app_traffic_secret_alg(alg, &sess.client_ats);
            sess.client_app_keys =
                TrafficKeys::from_traffic_secret_slice(sess.negotiated_suite, next_cats.as_slice());
            sess.client_ats = next_cats;
            sess.client_app_seq = 0;
            if rx_len > 0 {
                continue;
            }
        }
        if got_close {
            saw_close_notify = true;
            break;
        }
        if total_plain >= out_buf_max
            && validate_http_response_eof_framing(method, &out_slice[..total_plain], false)
        {
            break;
        }
        let n = kernel_tcp_recv(fd, rx_buf.as_mut_ptr().add(rx_len), rx_buf.len() - rx_len);
        if n > 0 {
            rx_len += n as usize;
            idle_attempts = 0;
        } else if n == 0 {
            if rx_len == 0 || idle_attempts >= 4 {
                break;
            }
            idle_attempts += 1;
        } else {
            idle_attempts += 1;
            if idle_attempts >= 60 {
                break;
            }
            if rx_len == 0
                && idle_attempts >= 20
                && validate_http_response_eof_framing(method, &out_slice[..total_plain], false)
            {
                break;
            }
            crate::time::usleep(10_000);
        }
    }

    if !saw_close_notify && rx_len > 0 {
        return Err(TlsAppDataError::TruncatedRecord);
    }
    if !validate_http_response_eof_framing(method, &out_slice[..total_plain], saw_close_notify) {
        return if total_plain >= out_buf_max {
            Err(TlsAppDataError::ResponseTooLarge)
        } else {
            Err(TlsAppDataError::TruncatedHttpBody)
        };
    }
    Ok(total_plain)
}

struct EstablishedTls13Session {
    negotiated_suite: u16,
    client_ats: TlsSecret,
    client_app_keys: TrafficKeys,
    client_app_seq: u64,
    server_ats: TlsSecret,
    resumption_master_secret: Option<TlsSecret>,
    hs_off: usize,
    s_total: usize,
}

unsafe fn read_first_tls_record_into(fd: i32, s_buf: &mut [u8]) -> Option<usize> {
    let mut s_total = 0usize;
    let mut attempts = 0usize;
    while attempts < 100 {
        if let Some(first_rec_end) = has_complete_first_tls_record(&s_buf[..s_total]) {
            if first_rec_end == usize::MAX {
                return None;
            }
            return Some(s_total);
        }
        let n = kernel_tcp_recv(fd, s_buf.as_mut_ptr().add(s_total), s_buf.len() - s_total);
        if n > 0 {
            s_total += n as usize;
            attempts = 0;
        } else {
            attempts += 1;
            crate::time::usleep(5_000);
        }
    }
    None
}

const TLS_HANDSHAKE_RECORD_HEADER_LEN: usize = 5;
const TLS_HANDSHAKE_STACK_BUF_CAP: usize = 512;

unsafe fn send_tls_handshake_record(fd: i32, msg: &[u8]) -> bool {
    if msg.len() > u16::MAX as usize {
        return false;
    }
    let total = TLS_HANDSHAKE_RECORD_HEADER_LEN + msg.len();
    let rec_hdr = [
        0x16,
        0x03,
        0x01,
        (msg.len() >> 8) as u8,
        (msg.len() & 0xff) as u8,
    ];
    if total <= TLS_HANDSHAKE_STACK_BUF_CAP {
        let mut stack_buf = [0u8; TLS_HANDSHAKE_STACK_BUF_CAP];
        stack_buf[..TLS_HANDSHAKE_RECORD_HEADER_LEN].copy_from_slice(&rec_hdr);
        stack_buf[TLS_HANDSHAKE_RECORD_HEADER_LEN..total].copy_from_slice(msg);
        return kernel_tcp_send(fd, stack_buf.as_ptr(), total) == total as isize;
    }
    let mut heap_buf = Vec::with_capacity(total);
    heap_buf.extend_from_slice(&rec_hdr);
    heap_buf.extend_from_slice(msg);
    kernel_tcp_send(fd, heap_buf.as_ptr(), total) == total as isize
}

unsafe fn generate_ecdhe_keypair_for_group(
    group: u16,
) -> Option<(ZeroizeBuf<32>, Tls13KeySharePub)> {
    let mut priv_key = ZeroizeBuf::<32>::zeroed();
    let ticks = crate::net::hr_get_ticks() as u64;
    crate::file_io::mix_csprng_entropy(&ticks.to_le_bytes());
    crate::file_io::fill_prng_bytes(priv_key.0.as_mut_ptr(), 32);
    match group {
        TLS_GROUP_X25519 => {
            priv_key.0 = clamp_x25519_scalar(priv_key.0);
            let mut pub_k = [0u8; 32];
            if !x25519_base(&mut pub_k, &priv_key.0) {
                return None;
            }
            Some((priv_key, Tls13KeySharePub::X25519(pub_k)))
        }
        TLS_GROUP_SECP256R1 => {
            priv_key.0 = p256_clamp_private_scalar(&priv_key.0);
            let pub_k = p256_ecdh_public_key(&priv_key.0)?;
            Some((priv_key, Tls13KeySharePub::Secp256r1(pub_k)))
        }
        _ => None,
    }
}

unsafe fn send_client_hello_and_negotiate(
    fd: i32,
    host: &[u8],
    offered_psk: Option<&CachedTls13Psk>,
    now_ticks: i64,
    s_buf: &mut [u8],
) -> Option<(
    ZeroizeBuf<32>,
    TlsTranscriptHash,
    ServerHelloParsed,
    usize,
    bool,
)> {
    let (mut client_random, mut session_id) = ([0u8; 32], [0u8; 32]);
    crate::file_io::fill_prng_bytes(client_random.as_mut_ptr(), 32);
    crate::file_io::fill_prng_bytes(session_id.as_mut_ptr(), 32);

    let (mut active_priv, active_pub) = generate_ecdhe_keypair_for_group(TLS_GROUP_X25519)?;
    let ch_alloc = CLIENT_HELLO_BUF_CAP + 2560;
    let mut ch1_buf = vec![0u8; ch_alloc];
    let base_ch1_len = build_tls13_client_hello_ext(
        host,
        &client_random,
        &session_id,
        &active_pub,
        None,
        &mut ch1_buf,
    )?;
    let (ch1_len, ch1_psk_emitted) = offered_psk
        .and_then(|psk| {
            append_psk_to_client_hello(&mut ch1_buf, base_ch1_len, psk, now_ticks, None)
        })
        .map_or((base_ch1_len, false), |len| (len, true));
    if !send_tls_handshake_record(fd, &ch1_buf[..ch1_len]) {
        return None;
    }

    let s_total = read_first_tls_record_into(fd, s_buf)?;
    match parse_server_hello_or_hrr(s_buf, s_total, Some(&session_id))? {
        ServerHelloOutcome::ServerHello(sh) => {
            let alg = TlsHashAlg::for_cipher_suite(sh.negotiated_suite)?;
            let mut transcript = TlsTranscriptHash::new(alg);
            transcript.update(&ch1_buf[..ch1_len]);
            transcript.update(&s_buf[5..5 + sh.sh_len]);
            Some((active_priv, transcript, sh, s_total, ch1_psk_emitted))
        }
        ServerHelloOutcome::HelloRetryRequest(hrr) => {
            let alg = TlsHashAlg::for_cipher_suite(hrr.negotiated_suite)?;
            let mut transcript = compute_hrr_synthetic_transcript(
                alg,
                &ch1_buf[..ch1_len],
                &s_buf[5..5 + hrr.hrr_len],
            );
            let retry_pub = if hrr.selected_group == active_pub.group_id() {
                active_pub
            } else {
                let (new_priv, new_pub) = generate_ecdhe_keypair_for_group(hrr.selected_group)?;
                active_priv = new_priv;
                new_pub
            };
            let mut ch2_buf = vec![0u8; ch_alloc];
            let base_ch2_len = build_tls13_client_hello_ext(
                host,
                &client_random,
                &session_id,
                &retry_pub,
                hrr.cookie.as_deref(),
                &mut ch2_buf,
            )?;
            let (ch2_len, ch2_psk_emitted) = offered_psk
                .filter(|p| p.cipher_suite == hrr.negotiated_suite)
                .and_then(|psk| {
                    append_psk_to_client_hello(
                        &mut ch2_buf,
                        base_ch2_len,
                        psk,
                        now_ticks,
                        Some(&transcript),
                    )
                })
                .map_or((base_ch2_len, false), |len| (len, true));
            if !send_tls_handshake_record(fd, &ch2_buf[..ch2_len]) {
                return None;
            }
            transcript.update(&ch2_buf[..ch2_len]);

            let mut s2_total = 0usize;
            let tail_start = 5 + hrr.hrr_rec_len;
            if tail_start < s_total {
                s_buf.copy_within(tail_start..s_total, 0);
                s2_total = s_total - tail_start;
            }
            for _ in 0..=MAX_TLS13_CCS_RECORDS {
                if s2_total < 5 || has_complete_first_tls_record(&s_buf[..s2_total]).is_none() {
                    if !fill_socket_window_until(fd, s_buf, &mut s2_total, 5) {
                        return None;
                    }
                    let rlen = u16::from_be_bytes([s_buf[3], s_buf[4]]) as usize;
                    if rlen > MAX_TLS13_CIPHERTEXT_LEN
                        || !fill_socket_window_until(fd, s_buf, &mut s2_total, 5 + rlen)
                    {
                        return None;
                    }
                }
                if s_buf[0] == 0x14
                    && u16::from_be_bytes([s_buf[3], s_buf[4]]) == 1
                    && s_buf[5] == 0x01
                {
                    s_buf.copy_within(6..s2_total, 0);
                    s2_total -= 6;
                    continue;
                }
                break;
            }
            let sh2 = parse_server_hello_record(s_buf, s2_total, Some(&session_id))?;
            if sh2.negotiated_suite != hrr.negotiated_suite
                || sh2.server_key.group_id() != hrr.selected_group
            {
                return None;
            }
            transcript.update(&s_buf[5..5 + sh2.sh_len]);
            Some((active_priv, transcript, sh2, s2_total, ch2_psk_emitted))
        }
    }
}

unsafe fn send_client_finished_record(
    fd: i32,
    alg: TlsHashAlg,
    client_hts: &TlsSecret,
    client_hs_keys: &TrafficKeys,
    th_server_finished: &TlsSecret,
    transcript_after_sf: &mut TlsTranscriptHash,
) -> bool {
    let hlen = alg.hash_len();
    let mut fin_key = TlsSecret::zeroed(hlen);
    hkdf_expand_label_alg(
        alg,
        client_hts.as_slice(),
        b"finished",
        &[],
        fin_key.as_mut_slice(),
    );
    let fin_vd = hmac_for_alg(alg, fin_key.as_slice(), th_server_finished.as_slice());
    let mut fin_msg = [0u8; 4 + SHA384_DIGEST_LEN + 1];
    let plain_len = 4 + hlen + 1;
    fin_msg[0] = 0x14;
    fin_msg[3] = hlen as u8;
    fin_msg[4..4 + hlen].copy_from_slice(fin_vd.as_slice());
    transcript_after_sf.update(&fin_msg[..4 + hlen]);
    fin_msg[4 + hlen] = 0x16;
    let rec_len = (plain_len + 16) as u16;
    let fin_aad: [u8; 5] = [
        0x17,
        0x03,
        0x03,
        (rec_len >> 8) as u8,
        (rec_len & 0xff) as u8,
    ];
    let mut full_fin = [0u8; 5 + 4 + SHA384_DIGEST_LEN + 1 + 16];
    full_fin[..5].copy_from_slice(&fin_aad);
    let fin_tag = client_hs_keys.encrypt_record(
        0,
        &fin_aad,
        &fin_msg[..plain_len],
        &mut full_fin[5..5 + plain_len],
    );
    full_fin[5 + plain_len..5 + plain_len + 16].copy_from_slice(&fin_tag);
    zeroize_bytes(&mut fin_msg[..plain_len]);
    let wire_len = 5 + (rec_len as usize);
    kernel_tcp_send(fd, full_fin.as_ptr(), wire_len) == wire_len as isize
}

unsafe fn establish_tls13_session(
    fd: i32,
    host: &[u8],
    port: u16,
    s_buf: &mut [u8],
    dec_buf: &mut [u8],
) -> Option<EstablishedTls13Session> {
    let now_ticks = crate::net::hr_get_ticks();
    let offered_psk = take_tls13_session_ticket(host, port, now_ticks);
    let (client_priv, transcript_hasher, sh, mut s_total, psk_emitted) =
        send_client_hello_and_negotiate(fd, host, offered_psk.as_ref(), now_ticks, s_buf)?;
    let alg = TlsHashAlg::for_cipher_suite(sh.negotiated_suite)?;
    let hlen = alg.hash_len();
    let resumed_psk = match (sh.selected_psk_identity, offered_psk.as_ref()) {
        (Some(0), Some(psk)) if psk_emitted && psk.cipher_suite == sh.negotiated_suite => true,
        (Some(_), _) => return None, // Server selected unknown or unoffered PSK identity!
        (None, _) => false,
    };

    let mut shared_secret = ZeroizeBuf::<32>::zeroed();
    match &sh.server_key {
        Tls13KeySharePub::X25519(server_pub) => {
            if !x25519_scalarmult(&mut shared_secret.0, &client_priv.0, server_pub) {
                crate::serial_log(b"[TLS] Rejected all-zero low-order X25519 shared secret\r\n");
                return None;
            }
        }
        Tls13KeySharePub::Secp256r1(server_sec1) => {
            let Some(p256_ss) = p256_ecdh_shared_secret(&client_priv.0, server_sec1) else {
                crate::serial_log(b"[TLS] Rejected invalid secp256r1 server key share\r\n");
                return None;
            };
            shared_secret.0 = p256_ss;
        }
    }
    drop(client_priv);

    let zero_ikm = [0u8; SHA384_DIGEST_LEN];
    let psk_ikm: &[u8] = if resumed_psk {
        offered_psk.as_ref()?.psk.as_slice()
    } else {
        &zero_ikm[..hlen]
    };
    let early_secret = hkdf_extract_alg(alg, &[], psk_ikm);
    drop(offered_psk);
    let mut derived_secret = TlsSecret::zeroed(hlen);
    hkdf_expand_label_alg(
        alg,
        early_secret.as_slice(),
        b"derived",
        alg.empty_digest().as_slice(),
        derived_secret.as_mut_slice(),
    );
    let handshake_secret = hkdf_extract_alg(alg, derived_secret.as_slice(), &shared_secret.0);
    drop(shared_secret);

    let mut client_hts = TlsSecret::zeroed(hlen);
    let mut server_hts = TlsSecret::zeroed(hlen);
    let th_sh = transcript_hasher.finalize_secret();
    hkdf_expand_label_alg(
        alg,
        handshake_secret.as_slice(),
        b"c hs traffic",
        th_sh.as_slice(),
        client_hts.as_mut_slice(),
    );
    hkdf_expand_label_alg(
        alg,
        handshake_secret.as_slice(),
        b"s hs traffic",
        th_sh.as_slice(),
        server_hts.as_mut_slice(),
    );
    let client_hs_keys =
        TrafficKeys::from_traffic_secret_slice(sh.negotiated_suite, client_hts.as_slice());
    let server_hs_keys =
        TrafficKeys::from_traffic_secret_slice(sh.negotiated_suite, server_hts.as_slice());

    let mut hs_off = 5 + sh.sh_rec_len;
    let mut hs_state = Tls13ServerHandshakeState::with_transcript_and_time(
        transcript_hasher,
        Some(server_hts.as_slice()),
        None,
    );
    hs_state.resumed_psk = resumed_psk;
    let mut hs_win = HandshakeRxWindow {
        s_buf,
        s_total: &mut s_total,
        hs_off: &mut hs_off,
    };
    if !receive_encrypted_server_flight(
        fd,
        host,
        &server_hs_keys,
        &mut hs_win,
        &mut hs_state,
        dec_buf,
    ) {
        return None;
    }

    let th_server_finished = hs_state.transcript_hasher.finalize_secret();
    if !send_client_finished_record(
        fd,
        alg,
        &client_hts,
        &client_hs_keys,
        &th_server_finished,
        &mut hs_state.transcript_hasher,
    ) {
        return None;
    }

    let (client_ats, server_ats, master_secret) =
        derive_tls13_app_and_master_secrets(alg, &handshake_secret, &th_server_finished);
    let th_client_finished = hs_state.transcript_hasher.finalize_secret();
    let rms = derive_resumption_master_secret(alg, &master_secret, &th_client_finished);
    let client_app_keys =
        TrafficKeys::from_traffic_secret_slice(sh.negotiated_suite, client_ats.as_slice());

    Some(EstablishedTls13Session {
        negotiated_suite: sh.negotiated_suite,
        client_ats,
        client_app_keys,
        client_app_seq: 0,
        server_ats,
        resumption_master_secret: Some(rms),
        hs_off,
        s_total,
    })
}

unsafe fn send_http_request_over_tls(
    fd: i32,
    sess: &mut EstablishedTls13Session,
    spec: &TlsHttpRequestSpec<'_>,
    eff_path: &[u8],
    meta: Option<&crate::net::HttpResponseMeta>,
) -> bool {
    let mut req_buf = vec![0u8; TLS_HTTP_HDR_BUF_CAP];
    let Some(rlen) = build_tls_http_request_headers_partitioned(spec, eff_path, meta, &mut req_buf)
    else {
        return false;
    };
    let hdr_ok = send_tls13_appdata_stream(
        fd,
        &sess.client_app_keys,
        &mut sess.client_app_seq,
        &req_buf[..rlen],
    );
    zeroize_bytes(&mut req_buf[..rlen]);
    if !hdr_ok {
        return false;
    }
    spec.body.is_empty()
        || send_tls13_appdata_stream(
            fd,
            &sess.client_app_keys,
            &mut sess.client_app_seq,
            spec.body,
        )
}

/// Executes an HTTP/1.1 request over a verified TLS 1.3 session, failing closed on X.509 /
/// handshake rejection, AEAD tag failure, unexpected alert, or mid-body truncation.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
pub unsafe fn tls_http_request(
    spec: &TlsHttpRequestSpec<'_>,
    out_buf: *mut u8,
    out_buf_max: usize,
    meta_out: Option<&mut crate::net::HttpResponseMeta>,
) -> usize {
    if out_buf.is_null()
        || out_buf_max == 0
        || spec.host.is_empty()
        || spec.host.len() > MAX_SNI_HOST_LEN
    {
        return 0;
    }
    let fd = kernel_socket_alloc(2);
    if fd < 0 {
        crate::serial_log(b"[TLS] socket alloc failed\r\n");
        return 0;
    }
    if kernel_tcp_connect(fd, spec.dest_ip, spec.port) < 0 {
        crate::serial_log(b"[TLS] TCP connection failed\r\n");
        close_kernel_socket(fd);
        return 0;
    }

    // Heap-allocate 32 KiB RX + 16.6 KiB decrypt buffers so stack footprint stays < 4 KiB.
    let mut s_buf = vec![0u8; TLS_RX_WINDOW_CAP];
    let mut dec_buf = vec![0u8; MAX_TLS13_CIPHERTEXT_LEN];
    let Some(mut sess) =
        establish_tls13_session(fd, spec.host, spec.port, &mut s_buf, &mut dec_buf)
    else {
        close_kernel_socket(fd);
        return 0;
    };
    let eff_path = if spec.path.is_empty() {
        &b"/"[..]
    } else {
        spec.path
    };
    if !send_http_request_over_tls(fd, &mut sess, spec, eff_path, meta_out.as_deref()) {
        close_kernel_socket(fd);
        return 0;
    }

    let eff_method = if spec.method.is_empty() {
        &b"GET"[..]
    } else {
        spec.method
    };
    let (hs_off, s_total) = (sess.hs_off, sess.s_total);
    let rx_res = receive_tls13_appdata_stream(
        Tls13AppDataTarget {
            fd,
            host: spec.host,
            port: spec.port,
            method: eff_method,
        },
        &mut sess,
        &s_buf[hs_off..s_total],
        &mut dec_buf,
        out_buf,
        out_buf_max,
    );
    close_kernel_socket(fd);

    let Ok(total_plain) = rx_res else {
        *out_buf = 0;
        crate::serial_log(b"[TLS] Application data AEAD authentication or truncation failure\r\n");
        return 0;
    };
    crate::net::finalize_raw_http_response(
        out_buf,
        total_plain,
        out_buf_max,
        spec.host,
        eff_path,
        true,
        spec.preserve_response_headers,
        meta_out,
    )
}
