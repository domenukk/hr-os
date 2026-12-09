//! Pure Rust TLS 1.3 Client for HR-OS libc_stubs.
//!
//! Implements:
//! - SHA-256 (FIPS 180-4)
//! - HMAC-SHA256 (RFC 2104)
//! - HKDF-SHA256 (RFC 5869 / RFC 8446)
//! - X25519 Curve25519 scalar multiplication (RFC 7748)
//! - AES-128-GCM authenticated encryption/decryption (NIST SP 800-38D)
//! - TLS 1.3 handshake (RFC 8446): ClientHello, ServerHello, EncryptedExtensions,
//!   Finished, and Application Data record layer streaming.

use crate::net::{
    close_kernel_socket, kernel_socket_alloc, kernel_tcp_connect, kernel_tcp_recv, kernel_tcp_send,
};

// ============================================================================
// 1. SHA-256 Implementation
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sha256 {
    state: [u32; 8],
    count: u64,
    buffer: [u8; 64],
}

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub const fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            count: 0,
            buffer: [0u8; 64],
        }
    }

    fn transform(&mut self, data: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = ((data[i * 4] as u32) << 24)
                | ((data[i * 4 + 1] as u32) << 16)
                | ((data[i * 4 + 2] as u32) << 8)
                | (data[i * 4 + 3] as u32);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = self.state[0];
        let mut b = self.state[1];
        let mut c = self.state[2];
        let mut d = self.state[3];
        let mut e = self.state[4];
        let mut f = self.state[5];
        let mut g = self.state[6];
        let mut h = self.state[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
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

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }

    pub fn update(&mut self, mut input: &[u8]) {
        let buffer_idx = (self.count & 63) as usize;
        self.count = self.count.wrapping_add(input.len() as u64);

        if buffer_idx > 0 {
            let needed = 64 - buffer_idx;
            if input.len() >= needed {
                self.buffer[buffer_idx..64].copy_from_slice(&input[..needed]);
                let buf = self.buffer;
                self.transform(&buf);
                input = &input[needed..];
            } else {
                self.buffer[buffer_idx..buffer_idx + input.len()].copy_from_slice(input);
                return;
            }
        }

        while input.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&input[..64]);
            self.transform(&block);
            input = &input[64..];
        }

        if !input.is_empty() {
            self.buffer[..input.len()].copy_from_slice(input);
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let total_bits = self.count * 8;
        let buffer_idx = (self.count & 63) as usize;
        self.buffer[buffer_idx] = 0x80;
        if buffer_idx + 1 > 56 {
            for b in &mut self.buffer[buffer_idx + 1..64] {
                *b = 0;
            }
            let buf = self.buffer;
            self.transform(&buf);
            for b in &mut self.buffer[..56] {
                *b = 0;
            }
        } else {
            for b in &mut self.buffer[buffer_idx + 1..56] {
                *b = 0;
            }
        }
        for i in 0..8 {
            self.buffer[56 + i] = ((total_bits >> (56 - i * 8)) & 0xFF) as u8;
        }
        let buf = self.buffer;
        self.transform(&buf);

        let mut out = [0u8; 32];
        for i in 0..8 {
            out[i * 4] = ((self.state[i] >> 24) & 0xFF) as u8;
            out[i * 4 + 1] = ((self.state[i] >> 16) & 0xFF) as u8;
            out[i * 4 + 2] = ((self.state[i] >> 8) & 0xFF) as u8;
            out[i * 4 + 3] = (self.state[i] & 0xFF) as u8;
        }
        out
    }

    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut hasher = Self::new();
        hasher.update(data);
        hasher.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// 2. HMAC-SHA256 & Constant-Time Equality
// ============================================================================

/// Compares two byte slices in constant time without early exit on byte mismatch.
#[inline(never)]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= core::hint::black_box(a[i] ^ b[i]);
    }
    core::hint::black_box(diff) == 0
}

fn hmac_sha256_slices(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed_key = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed_key);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = key_block[i] ^ 0x36;
        opad[i] = key_block[i] ^ 0x5c;
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    for part in parts {
        inner.update(part);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_slices(key, &[data])
}

// ============================================================================
// 3. HKDF-SHA256 (RFC 5869 & RFC 8446)
// ============================================================================

/// Maximum RFC 5869 HKDF-SHA256 output length (`255 * HashLen = 8160` bytes).
pub const MAX_HKDF_SHA256_OUT_LEN: usize = 255 * 32;
/// Maximum RFC 8446 §7.1 TLS 1.3 HKDF label length (`255 - len("tls13 ") = 249` bytes).
pub const MAX_TLS13_HKDF_LABEL_LEN: usize = 255 - 6;
/// Maximum RFC 8446 §7.1 TLS 1.3 HKDF context length (`255` bytes).
pub const MAX_TLS13_HKDF_CONTEXT_LEN: usize = 255;

pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let zero_salt = [0u8; 32];
    let actual_salt = if salt.is_empty() {
        &zero_salt[..]
    } else {
        salt
    };
    hmac_sha256(actual_salt, ikm)
}

/// Fallible RFC 5869 `HKDF-Expand` returning `None` (never panicking) if `out.len() > 255 * 32`.
pub fn try_hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Option<()> {
    if out.len() > MAX_HKDF_SHA256_OUT_LEN {
        return None;
    }
    let mut t = [0u8; 32];
    let mut t_len = 0usize;
    let mut counter = 1u8;
    let mut generated = 0usize;

    while generated < out.len() {
        let ctr_slice = [counter];
        t = hmac_sha256_slices(prk, &[&t[..t_len], info, &ctr_slice]);
        t_len = 32;
        let to_copy = (out.len() - generated).min(32);
        out[generated..generated + to_copy].copy_from_slice(&t[..to_copy]);
        generated += to_copy;
        if generated < out.len() {
            counter = counter.checked_add(1)?;
        }
    }
    Some(())
}

pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    if try_hkdf_expand(prk, info, out).is_none() {
        out.fill(0);
    }
}

/// Fallible RFC 8446 §7.1 `HKDF-Expand-Label` returning `None` (never panicking) when `label`
/// exceeds 249 bytes, `context` exceeds 255 bytes, or `out` exceeds `255 * 32` bytes.
pub fn try_hkdf_expand_label(
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Option<()> {
    if label.len() > MAX_TLS13_HKDF_LABEL_LEN
        || context.len() > MAX_TLS13_HKDF_CONTEXT_LEN
        || out.len() > MAX_HKDF_SHA256_OUT_LEN
    {
        return None;
    }
    // Max size: 2 (length) + 1 + 6 + 249 (label) + 1 + 255 (context) = 514 bytes.
    let mut hkdf_label = [0u8; 516];
    let out_len = out.len() as u16;
    hkdf_label[0] = (out_len >> 8) as u8;
    hkdf_label[1] = (out_len & 0xFF) as u8;

    let full_label_len = 6 + label.len();
    hkdf_label[2] = full_label_len as u8;
    hkdf_label[3..9].copy_from_slice(b"tls13 ");
    hkdf_label[9..9 + label.len()].copy_from_slice(label);

    let ctx_pos = 9 + label.len();
    hkdf_label[ctx_pos] = context.len() as u8;
    if !context.is_empty() {
        hkdf_label[ctx_pos + 1..ctx_pos + 1 + context.len()].copy_from_slice(context);
    }
    let total_info_len = ctx_pos + 1 + context.len();
    try_hkdf_expand(secret, &hkdf_label[..total_info_len], out)
}

pub fn hkdf_expand_label(secret: &[u8; 32], label: &[u8], context: &[u8], out: &mut [u8]) {
    if try_hkdf_expand_label(secret, label, context, out).is_none() {
        out.fill(0);
    }
}

/// Overwrites sensitive cryptographic key/secret bytes using volatile stores and a compiler fence
/// so LLVM dead-store elimination can never elide secret scrubbing on drop.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for slot in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(slot, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Stack-resident secret byte array that unconditionally zeroizes on drop (including early `?`).
pub(crate) struct ZeroizeBuf<const N: usize>(pub(crate) [u8; N]);

impl<const N: usize> ZeroizeBuf<N> {
    #[inline]
    pub(crate) const fn zeroed() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Drop for ZeroizeBuf<N> {
    #[inline]
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

// ============================================================================
// 4. X25519 Curve25519 Implementation (RFC 7748, branchless reduction)
// ============================================================================

#[inline]
fn ct_select_u256(a: &U256, b: &U256, choice: u64) -> U256 {
    let mask = core::hint::black_box(choice & 1).wrapping_neg();
    U256([
        a.0[0] ^ (mask & (a.0[0] ^ b.0[0])),
        a.0[1] ^ (mask & (a.0[1] ^ b.0[1])),
        a.0[2] ^ (mask & (a.0[2] ^ b.0[2])),
        a.0[3] ^ (mask & (a.0[3] ^ b.0[3])),
    ])
}

/// Branchless constant-time reduction of `val in [0, 2*P)` to canonical `[0, P)`.
#[inline]
fn ct_reduce_mod_p(val: U256) -> U256 {
    let (d0, b0) = val.0[0].overflowing_sub(U256::P.0[0]);
    let (d1, b1) = sub_borrow(val.0[1], U256::P.0[1], b0);
    let (d2, b2) = sub_borrow(val.0[2], U256::P.0[2], b1);
    let (d3, b3) = sub_borrow(val.0[3], U256::P.0[3], b2);
    // `b3 == false` iff `val >= P` -> select `diff`; `b3 == true` -> keep `val`.
    ct_select_u256(&val, &U256([d0, d1, d2, d3]), u64::from(!b3))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        for i in (0..4).rev() {
            if self.0[i] != other.0[i] {
                return self.0[i].cmp(&other.0[i]);
            }
        }
        core::cmp::Ordering::Equal
    }
}

impl U256 {
    pub const ZERO: U256 = U256([0, 0, 0, 0]);
    pub const ONE: U256 = U256([1, 0, 0, 0]);
    pub const P: U256 = U256([
        0xFFFFFFFFFFFFFFED,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
        0x7FFFFFFFFFFFFFFF,
    ]);

    pub fn from_bytes(b: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut arr = [0u8; 8];
            arr.copy_from_slice(&b[i * 8..(i + 1) * 8]);
            limbs[i] = u64::from_le_bytes(arr);
        }
        limbs[3] &= 0x7FFFFFFFFFFFFFFF;
        ct_reduce_mod_p(Self(limbs))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        let val = ct_reduce_mod_p(*self);
        let mut b = [0u8; 32];
        for i in 0..4 {
            b[i * 8..(i + 1) * 8].copy_from_slice(&val.0[i].to_le_bytes());
        }
        b
    }

    pub fn add(&self, rhs: &Self) -> Self {
        let (s0, c0) = self.0[0].overflowing_add(rhs.0[0]);
        let (s1, c1) = carrying_add(self.0[1], rhs.0[1], c0);
        let (s2, c2) = carrying_add(self.0[2], rhs.0[2], c1);
        let (s3, c3) = carrying_add(self.0[3], rhs.0[3], c2);
        reduce_5_limbs(s0, s1, s2, s3, u64::from(c3))
    }

    pub fn sub(&self, rhs: &Self) -> Self {
        let (d0, b0) = self.0[0].overflowing_sub(rhs.0[0]);
        let (d1, b1) = sub_borrow(self.0[1], rhs.0[1], b0);
        let (d2, b2) = sub_borrow(self.0[2], rhs.0[2], b1);
        let (d3, b3) = sub_borrow(self.0[3], rhs.0[3], b2);
        let mask = core::hint::black_box(u64::from(b3)).wrapping_neg();
        let (r0, c0) = d0.overflowing_add(Self::P.0[0] & mask);
        let (r1, c1) = carrying_add(d1, Self::P.0[1] & mask, c0);
        let (r2, c2) = carrying_add(d2, Self::P.0[2] & mask, c1);
        let (r3, _) = carrying_add(d3, Self::P.0[3] & mask, c2);
        U256([r0, r1, r2, r3])
    }

    pub fn mul(&self, rhs: &Self) -> Self {
        let mut prod = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let m = (self.0[i] as u128) * (rhs.0[j] as u128) + (prod[i + j] as u128) + carry;
                prod[i + j] = m as u64;
                carry = m >> 64;
            }
            prod[i + 4] = carry as u64;
        }

        reduce_limbs_8(&prod)
    }

    pub fn sq(&self) -> Self {
        self.mul(self)
    }

    pub fn inv(&self) -> Self {
        let mut a = *self;
        let mut res = U256::ONE;
        let p_sub_2 = U256([
            0xFFFFFFFFFFFFFFEB,
            0xFFFFFFFFFFFFFFFF,
            0xFFFFFFFFFFFFFFFF,
            0x7FFFFFFFFFFFFFFF,
        ]);

        for i in 0..255 {
            let bit = (p_sub_2.0[i / 64] >> (i % 64)) & 1;
            let prod = res.mul(&a);
            res = ct_select_u256(&res, &prod, bit);
            a = a.sq();
        }
        res
    }
}

#[inline]
fn carrying_add(a: u64, b: u64, carry: bool) -> (u64, bool) {
    let (s1, c1) = a.overflowing_add(b);
    let (s2, c2) = s1.overflowing_add(u64::from(carry));
    (s2, c1 | c2)
}

#[inline]
fn sub_borrow(a: u64, b: u64, borrow: bool) -> (u64, bool) {
    let (d1, b1) = a.overflowing_sub(b);
    let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
    (d2, b1 | b2)
}

fn reduce_limbs_8(prod: &[u64; 8]) -> U256 {
    let low = [prod[0], prod[1], prod[2], prod[3] & 0x7FFFFFFFFFFFFFFF];

    let high = [
        (prod[3] >> 63) | (prod[4] << 1),
        (prod[4] >> 63) | (prod[5] << 1),
        (prod[5] >> 63) | (prod[6] << 1),
        (prod[6] >> 63) | (prod[7] << 1),
        prod[7] >> 63,
    ];

    let mut folded = [0u64; 5];
    let mut c19 = 0u128;
    for i in 0..5 {
        let m = (high[i] as u128) * 19 + c19;
        folded[i] = m as u64;
        c19 = m >> 64;
    }

    let (s0, c0) = low[0].overflowing_add(folded[0]);
    let (s1, c1) = carrying_add(low[1], folded[1], c0);
    let (s2, c2) = carrying_add(low[2], folded[2], c1);
    let (s3, c3) = carrying_add(low[3], folded[3], c2);
    let s4 = folded[4] + (if c3 { 1 } else { 0 });

    reduce_5_limbs(s0, s1, s2, s3, s4)
}

fn reduce_5_limbs(s0: u64, s1: u64, s2: u64, s3: u64, s4: u64) -> U256 {
    let low = [s0, s1, s2, s3 & 0x7FFFFFFFFFFFFFFF];
    let high = (s3 >> 63) | (s4 << 1);
    let fold = (high as u128) * 19;

    let (r0, c0) = low[0].overflowing_add(fold as u64);
    let (r1, c1) = carrying_add(low[1], (fold >> 64) as u64, c0);
    let (r2, c2) = carrying_add(low[2], 0, c1);
    let r3 = low[3].wrapping_add(u64::from(c2));

    // Branchless second-pass carry fold (`high2` in `{0, 1}` -> `fold2` in `{0, 19}`).
    let high2 = r3 >> 63;
    let r3_masked = r3 & 0x7FFFFFFFFFFFFFFF;
    let fold2 = high2 * 19;
    let (f0, fc0) = r0.overflowing_add(fold2);
    let (f1, fc1) = carrying_add(r1, 0, fc0);
    let (f2, fc2) = carrying_add(r2, 0, fc1);
    let f3 = r3_masked.wrapping_add(u64::from(fc2));

    ct_reduce_mod_p(U256([f0, f1, f2, f3]))
}

#[inline(never)]
pub const fn clamp_x25519_scalar(mut scalar: [u8; 32]) -> [u8; 32] {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    scalar
}

/// Branchless constant-time conditional swap of `U256` Montgomery ladder coordinates (`swap` in `{0, 1}`).
#[inline(never)]
fn x25519_cswap(swap: u64, a: &mut U256, b: &mut U256) {
    let mask = core::hint::black_box(swap & 1).wrapping_neg();
    for i in 0..4 {
        let diff = mask & (a.0[i] ^ b.0[i]);
        a.0[i] ^= diff;
        b.0[i] ^= diff;
    }
}

/// Computes X25519 `out = scalar * point` (RFC 7748 §5) using a branchless constant-time
/// `cswap` ladder and returns `false` if the shared secret is all-zero (RFC 7748 §6.1 / RFC 8446 §7.4.2).
pub fn x25519_scalarmult(out: &mut [u8; 32], scalar: &[u8; 32], point: &[u8; 32]) -> bool {
    let clamped = ZeroizeBuf(clamp_x25519_scalar(*scalar));

    let x1 = U256::from_bytes(point);
    let mut x2 = U256::ONE;
    let mut z2 = U256::ZERO;
    let mut x3 = x1;
    let mut z3 = U256::ONE;
    let mut swap = 0u64;

    for t in (0..255).rev() {
        let k_t = ((clamped.0[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= k_t;
        x25519_cswap(swap, &mut x2, &mut x3);
        x25519_cswap(swap, &mut z2, &mut z3);
        swap = k_t;

        let a = x2.add(&z2);
        let aa = a.sq();
        let b = x2.sub(&z2);
        let bb = b.sq();
        let e = aa.sub(&bb);
        let c = x3.add(&z3);
        let d = x3.sub(&z3);
        let da = d.mul(&a);
        let cb = c.mul(&b);

        let da_cb_add = da.add(&cb);
        x3 = da_cb_add.sq();
        let da_cb_sub = da.sub(&cb);
        let sub_sq = da_cb_sub.sq();
        z3 = x1.mul(&sub_sq);

        x2 = aa.mul(&bb);
        let a24 = U256([121665, 0, 0, 0]);
        let a24_e = a24.mul(&e);
        let aa_a24_e = aa.add(&a24_e);
        z2 = e.mul(&aa_a24_e);
    }

    x25519_cswap(swap, &mut x2, &mut x3);
    x25519_cswap(swap, &mut z2, &mut z3);

    let res = x2.mul(&z2.inv());
    *out = res.to_bytes();
    !constant_time_eq(out, &[0u8; 32])
}

pub fn x25519_base(out: &mut [u8; 32], scalar: &[u8; 32]) -> bool {
    let mut base_point = [0u8; 32];
    base_point[0] = 9;
    x25519_scalarmult(out, scalar, &base_point)
}

// ============================================================================
// 5. AES-128 & GCM Implementation (NIST SP 800-38D)
// ============================================================================

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline(always)]
const fn aes_xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7).wrapping_neg()) & 0x1b)
}

const fn build_aes_te0() -> [u32; 256] {
    let mut out = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let s = SBOX[i];
        let s2 = aes_xtime(s);
        let s3 = s2 ^ s;
        out[i] = u32::from_be_bytes([s2, s, s, s3]);
        i += 1;
    }
    out
}

const AES_TE0: [u32; 256] = build_aes_te0();

#[inline(never)]
pub(crate) fn zeroize_u32_words(words: &mut [u32]) {
    for slot in words.iter_mut() {
        unsafe {
            core::ptr::write_volatile(slot, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[inline(always)]
pub(crate) fn aes_bytes_to_state(block: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_be_bytes([block[0], block[1], block[2], block[3]]),
        u32::from_be_bytes([block[4], block[5], block[6], block[7]]),
        u32::from_be_bytes([block[8], block[9], block[10], block[11]]),
        u32::from_be_bytes([block[12], block[13], block[14], block[15]]),
    ]
}

#[inline(always)]
pub(crate) fn aes_state_to_bytes(state: [u32; 4], out: &mut [u8; 16]) {
    out[0..4].copy_from_slice(&state[0].to_be_bytes());
    out[4..8].copy_from_slice(&state[1].to_be_bytes());
    out[8..12].copy_from_slice(&state[2].to_be_bytes());
    out[12..16].copy_from_slice(&state[3].to_be_bytes());
}

#[inline(always)]
pub(crate) fn aes_round_t(s: [u32; 4], rk: &[u32; 4]) -> [u32; 4] {
    let mut out = [0u32; 4];
    let mut c = 0usize;
    while c < 4 {
        let t0 = AES_TE0[((s[c] >> 24) & 0xff) as usize];
        let t1 = AES_TE0[((s[(c + 1) & 3] >> 16) & 0xff) as usize].rotate_right(8);
        let t2 = AES_TE0[((s[(c + 2) & 3] >> 8) & 0xff) as usize].rotate_right(16);
        let t3 = AES_TE0[(s[(c + 3) & 3] & 0xff) as usize].rotate_right(24);
        out[c] = t0 ^ t1 ^ t2 ^ t3 ^ rk[c];
        c += 1;
    }
    out
}

#[inline(always)]
pub(crate) fn aes_final_round_t(s: [u32; 4], rk: &[u32; 4]) -> [u32; 4] {
    let mut out = [0u32; 4];
    let mut c = 0usize;
    while c < 4 {
        let b0 = SBOX[((s[c] >> 24) & 0xff) as usize];
        let b1 = SBOX[((s[(c + 1) & 3] >> 16) & 0xff) as usize];
        let b2 = SBOX[((s[(c + 2) & 3] >> 8) & 0xff) as usize];
        let b3 = SBOX[(s[(c + 3) & 3] & 0xff) as usize];
        out[c] = u32::from_be_bytes([b0, b1, b2, b3]) ^ rk[c];
        c += 1;
    }
    out
}

pub struct Aes128 {
    round_keys: [[u32; 4]; 11],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut rk = [0u8; 176];
        rk[..16].copy_from_slice(key);
        for i in 4..44 {
            let mut temp = [
                rk[(i - 1) * 4],
                rk[(i - 1) * 4 + 1],
                rk[(i - 1) * 4 + 2],
                rk[(i - 1) * 4 + 3],
            ];
            if i % 4 == 0 {
                let rot = [temp[1], temp[2], temp[3], temp[0]];
                temp[0] = SBOX[rot[0] as usize] ^ RCON[(i / 4) - 1];
                temp[1] = SBOX[rot[1] as usize];
                temp[2] = SBOX[rot[2] as usize];
                temp[3] = SBOX[rot[3] as usize];
            }
            for j in 0..4 {
                rk[i * 4 + j] = rk[(i - 4) * 4 + j] ^ temp[j];
            }
        }
        let mut round_keys = [[0u32; 4]; 11];
        for r in 0..11 {
            let off = r * 16;
            for c in 0..4 {
                let b = off + c * 4;
                round_keys[r][c] = u32::from_be_bytes([rk[b], rk[b + 1], rk[b + 2], rk[b + 3]]);
            }
        }
        zeroize_bytes(&mut rk);
        Self { round_keys }
    }

    #[inline]
    pub fn encrypt_block(&self, block: &[u8; 16], out: &mut [u8; 16]) {
        let mut state = aes_bytes_to_state(block);
        let rk0 = &self.round_keys[0];
        state[0] ^= rk0[0];
        state[1] ^= rk0[1];
        state[2] ^= rk0[2];
        state[3] ^= rk0[3];

        for round in 1..10 {
            state = aes_round_t(state, &self.round_keys[round]);
        }
        state = aes_final_round_t(state, &self.round_keys[10]);
        aes_state_to_bytes(state, out);
    }
}

impl Drop for Aes128 {
    fn drop(&mut self) {
        for rk in &mut self.round_keys {
            zeroize_u32_words(rk);
        }
    }
}

#[inline(always)]
pub fn aes128_mix_columns(state: &mut [u8; 16]) {
    for col in 0..4 {
        let idx = col * 4;
        let a0 = state[idx];
        let a1 = state[idx + 1];
        let a2 = state[idx + 2];
        let a3 = state[idx + 3];
        let t = a0 ^ a1 ^ a2 ^ a3;
        state[idx] = a0 ^ t ^ aes_xtime(a0 ^ a1);
        state[idx + 1] = a1 ^ t ^ aes_xtime(a1 ^ a2);
        state[idx + 2] = a2 ^ t ^ aes_xtime(a2 ^ a3);
        state[idx + 3] = a3 ^ t ^ aes_xtime(a3 ^ a0);
    }
}

const GHASH_R_POLY: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

const fn build_ghash_reduce_4bit() -> [u16; 16] {
    let mut table = [0u16; 16];
    let mut i = 0usize;
    while i < 16 {
        let mut acc = 0u16;
        if (i & 1) != 0 {
            acc ^= 0xe100 >> 3;
        }
        if (i & 2) != 0 {
            acc ^= 0xe100 >> 2;
        }
        if (i & 4) != 0 {
            acc ^= 0xe100 >> 1;
        }
        if (i & 8) != 0 {
            acc ^= 0xe100;
        }
        table[i] = acc;
        i += 1;
    }
    table
}

const GHASH_REDUCE_4BIT: [u16; 16] = build_ghash_reduce_4bit();

/// Precomputed 4-bit Shoup GHASH multiplication table (`256 B` per key, zeroized on drop).
pub(crate) struct GhashTable {
    table: [u128; 16],
}

impl GhashTable {
    #[inline]
    pub(crate) fn new(h_bytes: &[u8; 16]) -> Self {
        let mut table = [0u128; 16];
        let h = u128::from_be_bytes(*h_bytes);
        let mul_x = |v: u128| -> u128 {
            let lsb = (v & 1).wrapping_neg();
            (v >> 1) ^ (GHASH_R_POLY & lsb)
        };
        table[8] = h;
        table[4] = mul_x(table[8]);
        table[2] = mul_x(table[4]);
        table[1] = mul_x(table[2]);
        table[3] = table[2] ^ table[1];
        for i in 1..4usize {
            table[4 + i] = table[4] ^ table[i];
        }
        for i in 1..8usize {
            table[8 + i] = table[8] ^ table[i];
        }
        Self { table }
    }

    #[inline]
    pub(crate) fn mul_u128(&self, x: u128) -> u128 {
        let mut lo = x as u64;
        let mut hi = (x >> 64) as u64;
        let mut z = self.table[(lo & 0x0f) as usize];
        lo >>= 4;
        for _ in 0..15 {
            let red = (z & 0x0f) as usize;
            z = (z >> 4)
                ^ ((GHASH_REDUCE_4BIT[red] as u128) << 112)
                ^ self.table[(lo & 0x0f) as usize];
            lo >>= 4;
        }
        for _ in 0..16 {
            let red = (z & 0x0f) as usize;
            z = (z >> 4)
                ^ ((GHASH_REDUCE_4BIT[red] as u128) << 112)
                ^ self.table[(hi & 0x0f) as usize];
            hi >>= 4;
        }
        z
    }
}

impl Drop for GhashTable {
    fn drop(&mut self) {
        for slot in self.table.iter_mut() {
            unsafe {
                core::ptr::write_volatile(slot, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// GHASH GF(2^128) multiplication via 4-bit Shoup table (local table zeroized on drop).
#[inline]
pub fn ghash_mul_block(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let tbl = GhashTable::new(y);
    tbl.mul_u128(u128::from_be_bytes(*x)).to_be_bytes()
}

pub(crate) fn compute_ghash(ghash: &GhashTable, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut s: u128 = 0;
    for slice in [aad, ciphertext] {
        let mut pos = 0usize;
        while pos + 16 <= slice.len() {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&slice[pos..pos + 16]);
            s = ghash.mul_u128(s ^ u128::from_be_bytes(blk));
            pos += 16;
        }
        if pos < slice.len() {
            let mut blk = [0u8; 16];
            let rem = slice.len() - pos;
            blk[..rem].copy_from_slice(&slice[pos..]);
            s = ghash.mul_u128(s ^ u128::from_be_bytes(blk));
        }
    }
    let aad_bits = (aad.len() as u64) * 8;
    let ct_bits = (ciphertext.len() as u64) * 8;
    let len_val = ((aad_bits as u128) << 64) | (ct_bits as u128);
    ghash.mul_u128(s ^ len_val).to_be_bytes()
}

pub struct AesGcm128 {
    aes: Aes128,
    ghash: GhashTable,
}

impl AesGcm128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let aes = Aes128::new(key);
        let mut h = [0u8; 16];
        aes.encrypt_block(&[0u8; 16], &mut h);
        let ghash = GhashTable::new(&h);
        zeroize_bytes(&mut h);
        Self { aes, ghash }
    }

    pub fn encrypt(
        &self,
        iv: &[u8; 12],
        seq: u64,
        aad: &[u8],
        plaintext: &[u8],
        ciphertext: &mut [u8],
    ) -> [u8; 16] {
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(iv);
        for i in 0..8 {
            nonce[4 + i] ^= ((seq >> (56 - i * 8)) & 0xFF) as u8;
        }

        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(&nonce);
        j0[15] = 1;

        let mut j_cur = j0;
        let mut ctr: u32 = 1;
        let mut keystream = [0u8; 16];
        let mut offset = 0usize;
        while offset < plaintext.len() {
            ctr = ctr.wrapping_add(1);
            j_cur[12..16].copy_from_slice(&ctr.to_be_bytes());
            self.aes.encrypt_block(&j_cur, &mut keystream);
            let to_copy = (plaintext.len() - offset).min(16);
            for i in 0..to_copy {
                ciphertext[offset + i] = plaintext[offset + i] ^ keystream[i];
            }
            offset += to_copy;
        }

        let s = compute_ghash(&self.ghash, aad, &ciphertext[..plaintext.len()]);
        let mut tag_mask = [0u8; 16];
        self.aes.encrypt_block(&j0, &mut tag_mask);
        let mut tag = [0u8; 16];
        for i in 0..16 {
            tag[i] = s[i] ^ tag_mask[i];
        }
        zeroize_bytes(&mut tag_mask);
        tag
    }

    pub fn decrypt(
        &self,
        iv: &[u8; 12],
        seq: u64,
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; 16],
        plaintext: &mut [u8],
    ) -> bool {
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(iv);
        for i in 0..8 {
            nonce[4 + i] ^= ((seq >> (56 - i * 8)) & 0xFF) as u8;
        }

        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(&nonce);
        j0[15] = 1;

        let s = compute_ghash(&self.ghash, aad, ciphertext);
        let mut tag_mask = [0u8; 16];
        self.aes.encrypt_block(&j0, &mut tag_mask);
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

        let mut j_cur = j0;
        let mut ctr: u32 = 1;
        let mut keystream = [0u8; 16];
        let mut offset = 0usize;
        while offset < ciphertext.len() {
            ctr = ctr.wrapping_add(1);
            j_cur[12..16].copy_from_slice(&ctr.to_be_bytes());
            self.aes.encrypt_block(&j_cur, &mut keystream);
            let to_copy = (ciphertext.len() - offset).min(16);
            for i in 0..to_copy {
                plaintext[offset + i] = ciphertext[offset + i] ^ keystream[i];
            }
            offset += to_copy;
        }
        true
    }
}

mod sha512;
pub use sha512::*;

mod chacha_aes256;
pub use chacha_aes256::*;

mod p256_webpki;
pub use p256_webpki::*;

mod p384_webpki;
pub use p384_webpki::*;

mod rsa_pss;
pub use rsa_pss::*;

mod x509_asn1;

mod x509_crypto;
#[cfg(test)]
pub(crate) use x509_asn1::{parse_x509_extensions, san_satisfies_name_constraints};
pub use x509_crypto::*;

mod tls_record;
pub use tls_record::*;

mod tls_key_schedule;
pub use tls_key_schedule::*;

mod tls_psk;
pub use tls_psk::*;

mod tls_http_framing;
pub use tls_http_framing::*;

mod tls_client_conn;
pub use tls_client_conn::*;

#[cfg(test)]
mod tls_r5_tests;
#[cfg(test)]
mod x509_tests;
