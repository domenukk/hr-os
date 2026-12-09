//! Bare-metal `#![no_std]` FIPS 180-4 SHA-384 and SHA-512 message digests for
//! X.509 certificate chain verification (`sha384WithRSAEncryption`, `sha512WithRSAEncryption`).

const SHA512_BLOCK_LEN: usize = 128;
pub const SHA384_DIGEST_LEN: usize = 48;
pub const SHA512_DIGEST_LEN: usize = 64;

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const H512_INIT: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const H384_INIT: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

#[derive(Clone, Copy)]
struct Sha512Core {
    state: [u64; 8],
    total_bytes: u128,
    buffer: [u8; SHA512_BLOCK_LEN],
    buf_len: usize,
}

impl Sha512Core {
    const fn with_iv(iv: [u64; 8]) -> Self {
        Self {
            state: iv,
            total_bytes: 0,
            buffer: [0u8; SHA512_BLOCK_LEN],
            buf_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; SHA512_BLOCK_LEN]) {
        let mut w = [0u64; 80];
        for (i, slot) in w.iter_mut().take(16).enumerate() {
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&block[i * 8..(i + 1) * 8]);
            *slot = u64::from_be_bytes(bytes);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K512[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (st, add) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *st = st.wrapping_add(add);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let need = SHA512_BLOCK_LEN - self.buf_len;
            if data.len() < need {
                self.buffer[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buffer[self.buf_len..SHA512_BLOCK_LEN].copy_from_slice(&data[..need]);
            let blk = self.buffer;
            self.compress(&blk);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= SHA512_BLOCK_LEN {
            let mut blk = [0u8; SHA512_BLOCK_LEN];
            blk.copy_from_slice(&data[..SHA512_BLOCK_LEN]);
            self.compress(&blk);
            data = &data[SHA512_BLOCK_LEN..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize_words(mut self) -> [u64; 8] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buffer[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > SHA512_BLOCK_LEN - 16 {
            self.buffer[self.buf_len..SHA512_BLOCK_LEN].fill(0);
            let blk = self.buffer;
            self.compress(&blk);
            self.buf_len = 0;
        }
        self.buffer[self.buf_len..SHA512_BLOCK_LEN - 16].fill(0);
        self.buffer[SHA512_BLOCK_LEN - 16..SHA512_BLOCK_LEN]
            .copy_from_slice(&bit_len.to_be_bytes());
        let blk = self.buffer;
        self.compress(&blk);
        self.state
    }
}

/// FIPS 180-4 SHA-384 hasher (`48`-byte digest).
#[derive(Clone, Copy)]
pub struct Sha384(Sha512Core);

impl Default for Sha384 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha384 {
    pub const fn new() -> Self {
        Self(Sha512Core::with_iv(H384_INIT))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; SHA384_DIGEST_LEN] {
        let words = self.0.finalize_words();
        let mut out = [0u8; SHA384_DIGEST_LEN];
        for (i, w) in words.iter().take(6).enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; SHA384_DIGEST_LEN] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}

/// FIPS 180-4 SHA-512 hasher (`64`-byte digest).
#[derive(Clone, Copy)]
pub struct Sha512(Sha512Core);

impl Default for Sha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha512 {
    pub const fn new() -> Self {
        Self(Sha512Core::with_iv(H512_INIT))
    }

    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finalize(self) -> [u8; SHA512_DIGEST_LEN] {
        let words = self.0.finalize_words();
        let mut out = [0u8; SHA512_DIGEST_LEN];
        for (i, w) in words.iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; SHA512_DIGEST_LEN] {
        let mut h = Self::new();
        h.update(data);
        h.finalize()
    }
}
