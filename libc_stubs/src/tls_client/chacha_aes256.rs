use super::*;

pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;
/// Maximum RFC 8446 §5.2 `TLSCiphertext` fragment length (`2^14 + 256 = 16640` bytes).
pub const MAX_TLS13_CIPHERTEXT_LEN: usize = 16640;

const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];
const POLY1305_CLAMP_MASK: u128 = 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
const POLY1305_LIMB_MASK: u64 = 0x03ff_ffff;

// ============================================================================
// 1. RFC 8439 ChaCha20 & Poly1305 AEAD (0x1303)
// ============================================================================

#[inline]
pub fn chacha20_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = CHACHA20_CONSTANTS[0];
    state[1] = CHACHA20_CONSTANTS[1];
    state[2] = CHACHA20_CONSTANTS[2];
    state[3] = CHACHA20_CONSTANTS[3];

    for i in 0..8 {
        let off = i * 4;
        state[4 + i] = u32::from_le_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        let off = i * 4;
        state[13 + i] =
            u32::from_le_bytes([nonce[off], nonce[off + 1], nonce[off + 2], nonce[off + 3]]);
    }

    let mut working = state;
    for _ in 0..10 {
        // Column rounds
        chacha20_quarter_round(&mut working, 0, 4, 8, 12);
        chacha20_quarter_round(&mut working, 1, 5, 9, 13);
        chacha20_quarter_round(&mut working, 2, 6, 10, 14);
        chacha20_quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        chacha20_quarter_round(&mut working, 0, 5, 10, 15);
        chacha20_quarter_round(&mut working, 1, 6, 11, 12);
        chacha20_quarter_round(&mut working, 2, 7, 8, 13);
        chacha20_quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut offset = 0usize;
    let mut blk = 0u32;
    while offset < data.len() {
        let stream = chacha20_block(key, initial_counter.wrapping_add(blk), nonce);
        let chunk_len = (data.len() - offset).min(64);
        for i in 0..chunk_len {
            data[offset + i] ^= stream[i];
        }
        offset += chunk_len;
        blk = blk.wrapping_add(1);
    }
}

struct Poly1305 {
    r: [u64; 5],
    s_mul5: [u64; 4],
    h: [u64; 5],
    pad_s: u128,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&key[0..16]);
        let r_clamped = u128::from_le_bytes(r_bytes) & POLY1305_CLAMP_MASK;

        let r0 = (r_clamped & (POLY1305_LIMB_MASK as u128)) as u64;
        let r1 = ((r_clamped >> 26) & (POLY1305_LIMB_MASK as u128)) as u64;
        let r2 = ((r_clamped >> 52) & (POLY1305_LIMB_MASK as u128)) as u64;
        let r3 = ((r_clamped >> 78) & (POLY1305_LIMB_MASK as u128)) as u64;
        let r4 = ((r_clamped >> 104) & (POLY1305_LIMB_MASK as u128)) as u64;

        let mut s_bytes = [0u8; 16];
        s_bytes.copy_from_slice(&key[16..32]);
        let pad_s = u128::from_le_bytes(s_bytes);

        Self {
            r: [r0, r1, r2, r3, r4],
            s_mul5: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            h: [0; 5],
            pad_s,
        }
    }

    fn process_chunk(&mut self, chunk: &[u8]) {
        let mut buf = [0u8; 16];
        let hibit = if chunk.len() == 16 {
            buf.copy_from_slice(chunk);
            1u64 << 24
        } else {
            buf[..chunk.len()].copy_from_slice(chunk);
            buf[chunk.len()] = 1;
            0u64
        };
        let c = u128::from_le_bytes(buf);

        let mut h0 = self.h[0] + ((c & (POLY1305_LIMB_MASK as u128)) as u64);
        let mut h1 = self.h[1] + (((c >> 26) & (POLY1305_LIMB_MASK as u128)) as u64);
        let mut h2 = self.h[2] + (((c >> 52) & (POLY1305_LIMB_MASK as u128)) as u64);
        let mut h3 = self.h[3] + (((c >> 78) & (POLY1305_LIMB_MASK as u128)) as u64);
        let mut h4 = self.h[4] + (((c >> 104) as u64) | hibit);

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s_mul5;

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let mut d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let mut d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let mut d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let mut d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut carry = (d0 >> 26) as u64;
        h0 = (d0 as u64) & POLY1305_LIMB_MASK;
        d1 += carry as u128;
        carry = (d1 >> 26) as u64;
        h1 = (d1 as u64) & POLY1305_LIMB_MASK;
        d2 += carry as u128;
        carry = (d2 >> 26) as u64;
        h2 = (d2 as u64) & POLY1305_LIMB_MASK;
        d3 += carry as u128;
        carry = (d3 >> 26) as u64;
        h3 = (d3 as u64) & POLY1305_LIMB_MASK;
        d4 += carry as u128;
        carry = (d4 >> 26) as u64;
        h4 = (d4 as u64) & POLY1305_LIMB_MASK;
        h0 += carry * 5;
        carry = h0 >> 26;
        h0 &= POLY1305_LIMB_MASK;
        h1 += carry;

        self.h = [h0, h1, h2, h3, h4];
    }

    fn update_padded_16(&mut self, data: &[u8]) {
        let mut pos = 0usize;
        while pos + 16 <= data.len() {
            self.process_chunk(&data[pos..pos + 16]);
            pos += 16;
        }
        if pos < data.len() {
            let mut blk = [0u8; 16];
            let rem = data.len() - pos;
            blk[..rem].copy_from_slice(&data[pos..]);
            self.process_chunk(&blk);
        }
    }

    fn finalize(self) -> [u8; 16] {
        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;

        let mut carry = h1 >> 26;
        h1 &= POLY1305_LIMB_MASK;
        h2 += carry;
        carry = h2 >> 26;
        h2 &= POLY1305_LIMB_MASK;
        h3 += carry;
        carry = h3 >> 26;
        h3 &= POLY1305_LIMB_MASK;
        h4 += carry;
        carry = h4 >> 26;
        h4 &= POLY1305_LIMB_MASK;
        h0 += carry * 5;
        carry = h0 >> 26;
        h0 &= POLY1305_LIMB_MASK;
        h1 += carry;

        let mut g0 = h0.wrapping_add(5);
        carry = g0 >> 26;
        g0 &= POLY1305_LIMB_MASK;
        let mut g1 = h1.wrapping_add(carry);
        carry = g1 >> 26;
        g1 &= POLY1305_LIMB_MASK;
        let mut g2 = h2.wrapping_add(carry);
        carry = g2 >> 26;
        g2 &= POLY1305_LIMB_MASK;
        let mut g3 = h3.wrapping_add(carry);
        carry = g3 >> 26;
        g3 &= POLY1305_LIMB_MASK;
        let g4 = h4.wrapping_add(carry).wrapping_sub(1 << 26);

        let mask = (g4 >> 63).wrapping_sub(1);
        h0 = (h0 & !mask) | (g0 & mask);
        h1 = (h1 & !mask) | (g1 & mask);
        h2 = (h2 & !mask) | (g2 & mask);
        h3 = (h3 & !mask) | (g3 & mask);
        h4 = (h4 & !mask) | (g4 & mask);

        let acc: u128 = (h0 as u128)
            | ((h1 as u128) << 26)
            | ((h2 as u128) << 52)
            | ((h3 as u128) << 78)
            | ((h4 as u128) << 104);
        acc.wrapping_add(self.pad_s).to_le_bytes()
    }
}

pub fn poly1305_mac(msg: &[u8], key: &[u8; 32]) -> [u8; 16] {
    let mut state = Poly1305::new(key);
    let mut pos = 0usize;
    while pos < msg.len() {
        let chunk_len = (msg.len() - pos).min(16);
        state.process_chunk(&msg[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    state.finalize()
}

fn compute_chacha20_poly1305_aead_tag(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac = Poly1305::new(otk);
    mac.update_padded_16(aad);
    mac.update_padded_16(ciphertext);
    let mut lengths = [0u8; 16];
    lengths[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac.process_chunk(&lengths);
    mac.finalize()
}

pub fn chacha20_poly1305_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext_and_out: &mut [u8],
) -> [u8; 16] {
    let mut blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[0..32]);

    chacha20_xor(key, 1, nonce, plaintext_and_out);
    let tag = compute_chacha20_poly1305_aead_tag(&otk, aad, plaintext_and_out);
    zeroize_bytes(&mut otk);
    zeroize_bytes(&mut blk0);
    tag
}

pub fn chacha20_poly1305_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_and_out: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    let mut blk0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&blk0[0..32]);

    let expected = compute_chacha20_poly1305_aead_tag(&otk, aad, ciphertext_and_out);
    zeroize_bytes(&mut otk);
    zeroize_bytes(&mut blk0);
    if !constant_time_eq(&expected, tag) {
        return false;
    }

    chacha20_xor(key, 1, nonce, ciphertext_and_out);
    true
}

// ============================================================================
// 2. FIPS-197 14-Round AES-256 & AES-256-GCM (0x1302)
// ============================================================================

pub struct Aes256 {
    round_keys: [[u32; 4]; 15],
}

impl Aes256 {
    pub fn new(key: &[u8; 32]) -> Self {
        let mut words = [[0u8; 4]; 60];
        for i in 0..8 {
            words[i].copy_from_slice(&key[i * 4..i * 4 + 4]);
        }

        for i in 8..60 {
            let mut temp = words[i - 1];
            if i % 8 == 0 {
                let rot = [temp[1], temp[2], temp[3], temp[0]];
                temp[0] = SBOX[rot[0] as usize] ^ RCON[(i / 8) - 1];
                temp[1] = SBOX[rot[1] as usize];
                temp[2] = SBOX[rot[2] as usize];
                temp[3] = SBOX[rot[3] as usize];
            } else if i % 8 == 4 {
                temp[0] = SBOX[temp[0] as usize];
                temp[1] = SBOX[temp[1] as usize];
                temp[2] = SBOX[temp[2] as usize];
                temp[3] = SBOX[temp[3] as usize];
            }
            for j in 0..4 {
                words[i][j] = words[i - 8][j] ^ temp[j];
            }
        }

        let mut round_keys = [[0u32; 4]; 15];
        for r in 0..15 {
            for w in 0..4 {
                round_keys[r][w] = u32::from_be_bytes(words[r * 4 + w]);
            }
        }
        for w in &mut words {
            zeroize_bytes(w);
        }
        Self { round_keys }
    }

    #[inline]
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut state = aes_bytes_to_state(block);
        let rk0 = &self.round_keys[0];
        state[0] ^= rk0[0];
        state[1] ^= rk0[1];
        state[2] ^= rk0[2];
        state[3] ^= rk0[3];

        for round_key in &self.round_keys[1..14] {
            state = aes_round_t(state, round_key);
        }
        state = aes_final_round_t(state, &self.round_keys[14]);
        aes_state_to_bytes(state, block);
    }
}

impl Drop for Aes256 {
    fn drop(&mut self) {
        for rk in &mut self.round_keys {
            zeroize_u32_words(rk);
        }
    }
}

#[inline]
fn aes256_gcm_ctr_xor(aes: &Aes256, j0: &[u8; 16], data: &mut [u8]) {
    let mut j_cur = *j0;
    let mut ctr = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
    let mut offset = 0usize;
    while offset < data.len() {
        ctr = ctr.wrapping_add(1);
        j_cur[12..16].copy_from_slice(&ctr.to_be_bytes());
        let mut keystream = j_cur;
        aes.encrypt_block(&mut keystream);
        let to_xor = (data.len() - offset).min(16);
        for i in 0..to_xor {
            data[offset + i] ^= keystream[i];
        }
        offset += to_xor;
    }
}

/// Precomputed AES-256-GCM key schedule + 4-bit Shoup GHASH table with `Drop` zeroization.
pub struct Aes256Gcm {
    aes: Aes256,
    ghash: GhashTable,
}

impl Aes256Gcm {
    pub fn new(key: &[u8; 32]) -> Self {
        let aes = Aes256::new(key);
        let mut h = [0u8; 16];
        aes.encrypt_block(&mut h);
        let ghash = GhashTable::new(&h);
        zeroize_bytes(&mut h);
        Self { aes, ghash }
    }

    pub fn encrypt_in_place(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        aes256_gcm_ctr_xor(&self.aes, &j0, data);
        let s = compute_ghash(&self.ghash, aad, data);
        let mut tag_mask = j0;
        self.aes.encrypt_block(&mut tag_mask);
        let mut tag = [0u8; 16];
        for i in 0..16 {
            tag[i] = s[i] ^ tag_mask[i];
        }
        zeroize_bytes(&mut tag_mask);
        tag
    }

    pub fn decrypt_in_place(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> bool {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        let s = compute_ghash(&self.ghash, aad, data);
        let mut tag_mask = j0;
        self.aes.encrypt_block(&mut tag_mask);
        let mut expected_tag = [0u8; 16];
        for i in 0..16 {
            expected_tag[i] = s[i] ^ tag_mask[i];
        }
        zeroize_bytes(&mut tag_mask);
        let ok = constant_time_eq(&expected_tag, tag);
        zeroize_bytes(&mut expected_tag);
        if !ok {
            return false;
        }
        aes256_gcm_ctr_xor(&self.aes, &j0, data);
        true
    }
}

pub fn aes256_gcm_encrypt(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    Aes256Gcm::new(key).encrypt_in_place(iv, aad, data)
}

pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    Aes256Gcm::new(key).decrypt_in_place(iv, aad, data, tag)
}

// ============================================================================
// 3. RFC 1950/1951/1952 HTTP Response Decompression (`miniz_oxide`) & CRC-32
// ============================================================================

/// Fast slicing-by-8 IEEE 802.3 CRC-32 (shared with `zlib_stubs`).
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    crate::zlib_stubs::crc32_ieee_fast(data)
}

/// Negotiated HTTP `Content-Encoding` mode.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HttpContentEncoding {
    Identity,
    Gzip,
    Deflate,
}

/// Detects HTTP `Content-Encoding` (`gzip` or `deflate`) from response headers.
pub fn detect_http_content_encoding(headers: &[u8]) -> HttpContentEncoding {
    let mut line_start = 0usize;
    for i in 0..=headers.len() {
        if i == headers.len() || headers[i] == b'\n' {
            let mut line_end = i;
            if line_end > line_start && headers[line_end - 1] == b'\r' {
                line_end -= 1;
            }
            let mut line = &headers[line_start..line_end];
            while !line.is_empty() && (line[0] == b' ' || line[0] == b'\t') {
                line = &line[1..];
            }
            if line.len() >= 17 && line[..17].eq_ignore_ascii_case(b"content-encoding:") {
                let val = &line[17..];
                if crate::net::find_case_insensitive(val, b"gzip").is_some()
                    || crate::net::find_case_insensitive(val, b"x-gzip").is_some()
                {
                    return HttpContentEncoding::Gzip;
                }
                if crate::net::find_case_insensitive(val, b"deflate").is_some() {
                    return HttpContentEncoding::Deflate;
                }
            }
            line_start = i + 1;
        }
    }
    HttpContentEncoding::Identity
}

pub fn is_gzip_or_deflate_encoding(headers: &[u8]) -> bool {
    detect_http_content_encoding(headers) != HttpContentEncoding::Identity
}

fn inflate_miniz_oneshot(input: &[u8], parse_zlib_hdr: bool, out: &mut [u8]) -> Option<usize> {
    use miniz_oxide::inflate::{
        core::{decompress, inflate_flags, DecompressorOxide},
        TINFLStatus,
    };
    let mut flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    if parse_zlib_hdr {
        flags |=
            inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER | inflate_flags::TINFL_FLAG_COMPUTE_ADLER32;
    }
    let mut decomp = alloc::boxed::Box::new(DecompressorOxide::new());
    let (status, _in_consumed, out_produced) = decompress(&mut decomp, input, out, 0, flags);
    (status == TINFLStatus::Done).then_some(out_produced)
}

fn decompress_gzip_member(raw: &[u8], out: &mut [u8]) -> Option<usize> {
    const FLG_FHCRC: u8 = 0x02;
    const FLG_FEXTRA: u8 = 0x04;
    const FLG_FNAME: u8 = 0x08;
    const FLG_FCOMMENT: u8 = 0x10;
    const FLG_RESERVED: u8 = 0xE0;

    if raw.len() < 18 || raw[0] != 0x1f || raw[1] != 0x8b || raw[2] != 0x08 {
        return None;
    }
    let flg = raw[3];
    if (flg & FLG_RESERVED) != 0 {
        return None;
    }
    let mut hdr_pos = 10usize;
    let trailer_start = raw.len() - 8;

    if (flg & FLG_FEXTRA) != 0 {
        if hdr_pos + 2 > trailer_start {
            return None;
        }
        let xlen = u16::from_le_bytes([raw[hdr_pos], raw[hdr_pos + 1]]) as usize;
        hdr_pos = hdr_pos.checked_add(2)?.checked_add(xlen)?;
        if hdr_pos > trailer_start {
            return None;
        }
    }
    if (flg & FLG_FNAME) != 0 {
        let nul = raw[hdr_pos..trailer_start].iter().position(|&b| b == 0)?;
        hdr_pos += nul + 1;
    }
    if (flg & FLG_FCOMMENT) != 0 {
        let nul = raw[hdr_pos..trailer_start].iter().position(|&b| b == 0)?;
        hdr_pos += nul + 1;
    }
    if (flg & FLG_FHCRC) != 0 {
        if hdr_pos + 2 > trailer_start {
            return None;
        }
        let expected_crc16 = u16::from_le_bytes([raw[hdr_pos], raw[hdr_pos + 1]]);
        let actual_crc16 = (crc32_ieee(&raw[..hdr_pos]) & 0xFFFF) as u16;
        if expected_crc16 != actual_crc16 {
            return None;
        }
        hdr_pos += 2;
    }
    if hdr_pos > trailer_start {
        return None;
    }

    let decompressed_len = inflate_miniz_oneshot(&raw[hdr_pos..trailer_start], false, out)?;
    let expected_crc = u32::from_le_bytes([
        raw[trailer_start],
        raw[trailer_start + 1],
        raw[trailer_start + 2],
        raw[trailer_start + 3],
    ]);
    let expected_isize = u32::from_le_bytes([
        raw[trailer_start + 4],
        raw[trailer_start + 5],
        raw[trailer_start + 6],
        raw[trailer_start + 7],
    ]);
    if expected_isize != (decompressed_len as u32)
        || expected_crc != crc32_ieee(&out[..decompressed_len])
    {
        return None;
    }
    Some(decompressed_len)
}

#[inline]
fn has_valid_zlib_cmf_flg(raw: &[u8]) -> bool {
    raw.len() >= 6
        && (raw[0] & 0x0F) == 8
        && ((raw[0] >> 4) <= 7)
        && (raw[1] & 0x20) == 0
        && u16::from_be_bytes([raw[0], raw[1]]).is_multiple_of(31)
}

/// Decompresses an HTTP `gzip` or `deflate` body via `miniz_oxide` (supporting all RFC 1951
/// block types including dynamic-Huffman `BTYPE=10`, plus RFC 1952 `FHCRC`/`CRC32`/`ISIZE` and
/// RFC 1950 `Adler-32` verification).
pub fn decompress_http_body_with_encoding(
    raw: &[u8],
    encoding: HttpContentEncoding,
    out: &mut [u8],
) -> Option<usize> {
    if raw.is_empty() {
        return None;
    }
    match encoding {
        HttpContentEncoding::Identity => {
            if raw.len() > out.len() {
                return None;
            }
            out[..raw.len()].copy_from_slice(raw);
            Some(raw.len())
        }
        HttpContentEncoding::Gzip => decompress_gzip_member(raw, out),
        HttpContentEncoding::Deflate => {
            if has_valid_zlib_cmf_flg(raw) {
                if let Some(n) = inflate_miniz_oneshot(raw, true, out) {
                    return Some(n);
                }
            }
            inflate_miniz_oneshot(raw, false, out)
        }
    }
}

/// Auto-detecting HTTP `gzip` / RFC 1950 `zlib` / raw RFC 1951 `deflate` decompressor backed by
/// `miniz_oxide` (handles stored `BTYPE=00`, fixed `BTYPE=01`, and dynamic `BTYPE=10` blocks).
pub fn decompress_http_encoded_body(raw: &[u8], out: &mut [u8]) -> Option<usize> {
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with(&[0x1f, 0x8b, 0x08]) {
        return decompress_gzip_member(raw, out);
    }
    if has_valid_zlib_cmf_flg(raw) {
        if let Some(n) = inflate_miniz_oneshot(raw, true, out) {
            return Some(n);
        }
    }
    inflate_miniz_oneshot(raw, false, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfc8439_chacha20_and_poly1305_aead() {
        // 1. RFC 8439 Section 2.4.2 ChaCha20 encryption test vector
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = *pt;
        chacha20_xor(&key, 1, &nonce, &mut buf);

        let expected_ct: [u8; 114] = [
            0x6e, 0x2e, 0x35, 0x9a, 0x25, 0x68, 0xf9, 0x80, 0x41, 0xba, 0x07, 0x28, 0xdd, 0x0d,
            0x69, 0x81, 0xe9, 0x7e, 0x7a, 0xec, 0x1d, 0x43, 0x60, 0xc2, 0x0a, 0x27, 0xaf, 0xcc,
            0xfd, 0x9f, 0xae, 0x0b, 0xf9, 0x1b, 0x65, 0xc5, 0x52, 0x47, 0x33, 0xab, 0x8f, 0x59,
            0x3d, 0xab, 0xcd, 0x62, 0xb3, 0x57, 0x16, 0x39, 0xd6, 0x24, 0xe6, 0x51, 0x52, 0xab,
            0x8f, 0x53, 0x0c, 0x35, 0x9f, 0x08, 0x61, 0xd8, 0x07, 0xca, 0x0d, 0xbf, 0x50, 0x0d,
            0x6a, 0x61, 0x56, 0xa3, 0x8e, 0x08, 0x8a, 0x22, 0xb6, 0x5e, 0x52, 0xbc, 0x51, 0x4d,
            0x16, 0xcc, 0xf8, 0x06, 0x81, 0x8c, 0xe9, 0x1a, 0xb7, 0x79, 0x37, 0x36, 0x5a, 0xf9,
            0x0b, 0xbf, 0x74, 0xa3, 0x5b, 0xe6, 0xb4, 0x0b, 0x8e, 0xed, 0xf2, 0x78, 0x5e, 0x42,
            0x87, 0x4d,
        ];
        assert_eq!(buf, expected_ct);

        // Round-trip decrypt
        chacha20_xor(&key, 1, &nonce, &mut buf);
        assert_eq!(&buf, pt);

        // 2. RFC 8439 Section 2.5.2 Poly1305 test vector
        let poly_key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let poly_tag = poly1305_mac(b"Cryptographic Forum Research Group", &poly_key);
        assert_eq!(
            poly_tag,
            [
                0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
                0x27, 0xa9
            ]
        );

        // 3. RFC 8439 Section 2.8.2 ChaCha20-Poly1305 AEAD test vector
        let mut aead_key = [0u8; 32];
        for (i, b) in aead_key.iter_mut().enumerate() {
            *b = 0x80 + (i as u8);
        }
        let aead_nonce = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let mut aead_buf = *pt;
        let tag = chacha20_poly1305_encrypt(&aead_key, &aead_nonce, &aad, &mut aead_buf);
        let expected_aead_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];
        assert_eq!(tag, expected_aead_tag);
        assert_eq!(
            &aead_buf[..8],
            &[0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb]
        );

        // Tampered tag must be rejected
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x01;
        assert!(!chacha20_poly1305_decrypt(
            &aead_key,
            &aead_nonce,
            &aad,
            &mut aead_buf,
            &bad_tag
        ));

        // Authentic tag must decrypt back to plaintext
        assert!(chacha20_poly1305_decrypt(
            &aead_key,
            &aead_nonce,
            &aad,
            &mut aead_buf,
            &tag
        ));
        assert_eq!(&aead_buf, pt);
    }

    #[test]
    fn test_fips197_aes256_and_aes256_gcm() {
        // NIST FIPS-197 Appendix C.3 AES-256 test vector
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let aes = Aes256::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(
            block,
            [
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
                0x60, 0x89
            ]
        );

        // AES-256-GCM round-trip and tampered tag rejection
        let iv = [
            0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88,
        ];
        let aad = [0x17, 0x03, 0x03, 0x00, 0x25];
        let orig = b"TLS 1.3 AES-256-GCM 0x1302 payload";
        let mut payload = *orig;
        let tag = aes256_gcm_encrypt(&key, &iv, &aad, &mut payload);
        assert_ne!(&payload, orig);

        let mut bad_tag = tag;
        bad_tag[0] ^= 0x80;
        assert!(!aes256_gcm_decrypt(&key, &iv, &aad, &mut payload, &bad_tag));

        assert!(aes256_gcm_decrypt(&key, &iv, &aad, &mut payload, &tag));
        assert_eq!(&payload, orig);
    }

    #[test]
    fn test_rfc1951_deflate_and_rfc1952_gzip_decompression() {
        assert!(is_gzip_or_deflate_encoding(
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n"
        ));
        assert!(is_gzip_or_deflate_encoding(
            b"HTTP/1.1 200 OK\r\ncontent-encoding: br, Deflate\r\n\r\n"
        ));
        assert!(!is_gzip_or_deflate_encoding(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
        ));

        // 1. Fixed-Huffman + LZ77 back-reference ("abcabcabcabc")
        let deflate_fixed_lz77: [u8; 6] = [0x4b, 0x4c, 0x4a, 0x86, 0x23, 0x00];
        let mut out = [0u8; 64];
        let n = decompress_http_encoded_body(&deflate_fixed_lz77, &mut out).unwrap();
        assert_eq!(&out[..n], b"abcabcabcabc");

        // 2. RFC 1952 GZIP wrapping fixed-Huffman + LZ77 stream
        let expected_crc = crc32_ieee(b"abcabcabcabc").to_le_bytes();
        let mut gzip_pkt = [0u8; 24];
        gzip_pkt[0..10].copy_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
        gzip_pkt[10..16].copy_from_slice(&deflate_fixed_lz77);
        gzip_pkt[16..20].copy_from_slice(&expected_crc);
        gzip_pkt[20..24].copy_from_slice(&12u32.to_le_bytes());

        let mut gz_out = [0u8; 64];
        let gz_n = decompress_http_encoded_body(&gzip_pkt, &mut gz_out).unwrap();
        assert_eq!(&gz_out[..gz_n], b"abcabcabcabc");

        // Corrupt ISIZE must fail
        gzip_pkt[20] ^= 0x01;
        assert!(decompress_http_encoded_body(&gzip_pkt, &mut gz_out).is_none());
    }
}
