//! Hardware TRNG/counter entropy (`hr_hw_entropy_u64`) and RFC 8439 20-round ChaCha20 CSPRNG.

#[cfg(any(
    target_arch = "x86_64",
    all(target_os = "none", target_arch = "aarch64")
))]
use core::arch::asm;
#[cfg(any(
    target_arch = "x86_64",
    all(target_os = "none", target_arch = "aarch64")
))]
use core::sync::atomic::AtomicU8;
use core::sync::atomic::{AtomicU64, Ordering};

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(1);
static ENTROPY_POOL_MIX: AtomicU64 = AtomicU64::new(0x243F_6A88_85A3_08D3);
#[cfg(target_arch = "x86_64")]
static X86_RNG_CAPS: AtomicU8 = AtomicU8::new(0);
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
static AA64_RNG_CAPS: AtomicU8 = AtomicU8::new(0);

#[cfg(target_arch = "x86_64")]
const RNG_CAP_PROBED: u8 = 1 << 0;
#[cfg(target_arch = "x86_64")]
const RNG_CAP_RDRAND: u8 = 1 << 1;
#[cfg(target_arch = "x86_64")]
const RNG_CAP_RDSEED: u8 = 1 << 2;

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const AA64_RNG_PROBED: u8 = 1 << 0;
#[cfg(all(target_os = "none", target_arch = "aarch64"))]
const AA64_RNG_RNDR: u8 = 1 << 1;

// ─── Hardware Entropy & RFC 8439 ChaCha20 Mixing ────────────────────────────

#[inline]
const fn splitmix64_step(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn chacha20_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

pub(crate) fn chacha20_block(key: &[u32; 8], counter: u32, nonce: &[u32; 3]) -> [u8; 64] {
    const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646E, 0x7962_2D32, 0x6B20_6574];
    let init: [u32; 16] = [
        SIGMA[0], SIGMA[1], SIGMA[2], SIGMA[3], key[0], key[1], key[2], key[3], key[4], key[5],
        key[6], key[7], counter, nonce[0], nonce[1], nonce[2],
    ];
    let mut working = init;
    for _ in 0..10 {
        chacha20_quarter_round(&mut working, 0, 4, 8, 12);
        chacha20_quarter_round(&mut working, 1, 5, 9, 13);
        chacha20_quarter_round(&mut working, 2, 6, 10, 14);
        chacha20_quarter_round(&mut working, 3, 7, 11, 15);
        chacha20_quarter_round(&mut working, 0, 5, 10, 15);
        chacha20_quarter_round(&mut working, 1, 6, 11, 12);
        chacha20_quarter_round(&mut working, 2, 7, 8, 13);
        chacha20_quarter_round(&mut working, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&word);
        unsafe {
            core::ptr::write_volatile(&raw mut working[i], 0);
        }
    }
    out
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn x86_rng_caps() -> u8 {
    let cached = X86_RNG_CAPS.load(Ordering::Acquire);
    if (cached & RNG_CAP_PROBED) != 0 {
        return cached;
    }
    let mut flags = RNG_CAP_PROBED;
    let max_leaf = core::arch::x86_64::__cpuid(0).eax;
    if max_leaf >= 1 && (core::arch::x86_64::__cpuid(1).ecx & (1 << 30)) != 0 {
        flags |= RNG_CAP_RDRAND;
    }
    if max_leaf >= 7 && (core::arch::x86_64::__cpuid_count(7, 0).ebx & (1 << 18)) != 0 {
        flags |= RNG_CAP_RDSEED;
    }
    X86_RNG_CAPS.store(flags, Ordering::Release);
    flags
}

#[cfg(target_arch = "x86_64")]
unsafe fn sample_arch_entropy(seq: u64) -> (u64, u64, u64) {
    let caps = x86_rng_caps();
    let mut hw_seed: u64 = 0;
    let mut hw_rand: u64 = 0;

    if (caps & RNG_CAP_RDSEED) != 0 {
        for _ in 0..4 {
            let val: u64;
            let ok: u8;
            asm!(
                "rdseed {v}",
                "setc {c}",
                v = out(reg) val,
                c = out(reg_byte) ok,
                options(nomem, nostack)
            );
            if ok != 0 {
                hw_seed = val;
                break;
            }
            asm!("pause", options(nomem, nostack, preserves_flags));
        }
    }
    if (caps & RNG_CAP_RDRAND) != 0 {
        for _ in 0..4 {
            let val: u64;
            let ok: u8;
            asm!(
                "rdrand {v}",
                "setc {c}",
                v = out(reg) val,
                c = out(reg_byte) ok,
                options(nomem, nostack)
            );
            if ok != 0 {
                hw_rand = val;
                break;
            }
            asm!("pause", options(nomem, nostack, preserves_flags));
        }
    }

    let (lo0, hi0): (u32, u32);
    asm!("rdtsc", out("eax") lo0, out("edx") hi0, options(nomem, nostack));
    let tsc0 = ((hi0 as u64) << 32) | (lo0 as u64);
    for _ in 0..((tsc0 ^ seq) & 3) + 1 {
        asm!("pause", options(nomem, nostack, preserves_flags));
    }
    let (lo1, hi1): (u32, u32);
    asm!("rdtsc", out("eax") lo1, out("edx") hi1, options(nomem, nostack));
    let tsc1 = ((hi1 as u64) << 32) | (lo1 as u64);
    let jitter = tsc0.rotate_left(17) ^ tsc1 ^ tsc1.wrapping_sub(tsc0).rotate_left(41);
    (hw_seed, hw_rand, jitter)
}

#[cfg(all(target_os = "none", target_arch = "aarch64"))]
unsafe fn sample_arch_entropy(seq: u64) -> (u64, u64, u64) {
    let mut caps = AA64_RNG_CAPS.load(Ordering::Acquire);
    if (caps & AA64_RNG_PROBED) == 0 {
        let isar0: u64;
        asm!(
            "mrs {}, id_aa64isar0_el1",
            out(reg) isar0,
            options(nomem, nostack, preserves_flags)
        );
        caps = AA64_RNG_PROBED;
        if ((isar0 >> 60) & 0xF) >= 1 {
            caps |= AA64_RNG_RNDR;
        }
        AA64_RNG_CAPS.store(caps, Ordering::Release);
    }

    let mut hw_rndr: u64 = 0;
    if (caps & AA64_RNG_RNDR) != 0 {
        for _ in 0..4 {
            let val: u64;
            let nzcv: u64;
            asm!(
                "mrs {v}, s3_3_c2_c4_0",
                "mrs {f}, nzcv",
                v = out(reg) val,
                f = out(reg) nzcv,
                options(nomem, nostack)
            );
            // RNDR clears PSTATE.Z (bit 30) on success and sets NZCV = 0b0100 on failure.
            if (nzcv & (1 << 30)) == 0 {
                hw_rndr = val;
                break;
            }
            asm!("yield", options(nomem, nostack, preserves_flags));
        }
    }

    let (cnt0, freq): (u64, u64);
    asm!("mrs {}, cntvct_el0", out(reg) cnt0, options(nomem, nostack, preserves_flags));
    asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack, preserves_flags));
    for _ in 0..((cnt0 ^ seq) & 3) + 1 {
        asm!("yield", options(nomem, nostack, preserves_flags));
    }
    asm!("isb", options(nomem, nostack));
    let cnt1: u64;
    asm!("mrs {}, cntvct_el0", out(reg) cnt1, options(nomem, nostack, preserves_flags));
    let jitter = cnt0.rotate_left(19) ^ cnt1 ^ cnt1.wrapping_sub(cnt0).rotate_left(37);
    (hw_rndr, freq.rotate_left(11) ^ cnt1, jitter)
}

#[cfg(all(
    not(target_arch = "x86_64"),
    not(all(target_os = "none", target_arch = "aarch64"))
))]
unsafe fn sample_arch_entropy(seq: u64) -> (u64, u64, u64) {
    let stack_addr = (&raw const seq) as usize as u64;
    (stack_addr, seq.rotate_left(23), stack_addr ^ seq)
}

/// Samples hardware entropy (`RDSEED`/`RDRAND`+`RDTSC` on `x86_64`, `RNDR`+`CNTVCT_EL0` on
/// `aarch64`), folds it into an atomic pool + monotonic counter via SplitMix64 and a ChaCha20
/// quarter-round permutation, and returns a non-zero 64-bit random word.
#[no_mangle]
pub extern "C" fn hr_hw_entropy_u64() -> i64 {
    let seq = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stack_jitter = (&raw const seq) as usize as u64;
    let (hw_a, hw_b, timer_jitter) = unsafe { sample_arch_entropy(seq) };

    let mixed_in = splitmix64_step(hw_a ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        ^ splitmix64_step(hw_b ^ timer_jitter)
        ^ stack_jitter.rotate_left(13);
    let prev_pool =
        ENTROPY_POOL_MIX.fetch_xor(mixed_in.rotate_left(7).wrapping_add(1), Ordering::AcqRel);

    let w0 = splitmix64_step(prev_pool ^ mixed_in);
    let w1 = splitmix64_step(hw_a.wrapping_add(timer_jitter) ^ seq.rotate_left(29));
    let mut state: [u32; 16] = [
        0x6170_7865,
        0x3320_646E,
        0x7962_2D32,
        0x6B20_6574,
        w0 as u32,
        (w0 >> 32) as u32,
        w1 as u32,
        (w1 >> 32) as u32,
        hw_a as u32,
        (hw_a >> 32) as u32,
        hw_b as u32,
        (hw_b >> 32) as u32,
        seq as u32,
        (seq >> 32) as u32,
        timer_jitter as u32,
        (timer_jitter >> 32) as u32,
    ];
    chacha20_quarter_round(&mut state, 0, 4, 8, 12);
    chacha20_quarter_round(&mut state, 1, 5, 9, 13);
    chacha20_quarter_round(&mut state, 2, 6, 10, 14);
    chacha20_quarter_round(&mut state, 3, 7, 11, 15);
    chacha20_quarter_round(&mut state, 0, 5, 10, 15);
    chacha20_quarter_round(&mut state, 1, 6, 11, 12);

    let lo = state[0].wrapping_add(state[8]) ^ state[12];
    let hi = state[1].wrapping_add(state[9]) ^ state[13];
    let out = splitmix64_step(((hi as u64) << 32) | (lo as u64));
    let non_zero = if out == 0 {
        splitmix64_step(seq ^ 0xA5A5_5A5A_C3C3_3C3C).max(1)
    } else {
        out
    };
    non_zero as i64
}

/// Fills `dst` with cryptographic 20-round ChaCha20 output seeded from fresh `hr_hw_entropy_u64`
/// words, zeroizing key material before returning.
pub(crate) fn fill_csprng_bytes(dst: &mut [u8]) {
    if dst.is_empty() {
        return;
    }
    let s0 = hr_hw_entropy_u64() as u64;
    let s1 = hr_hw_entropy_u64() as u64;
    let s2 = hr_hw_entropy_u64() as u64;
    let s3 = hr_hw_entropy_u64() as u64;
    let n0 = hr_hw_entropy_u64() as u64;
    let n1 = hr_hw_entropy_u64() as u64;

    let mut key: [u32; 8] = [
        s0 as u32,
        (s0 >> 32) as u32,
        s1 as u32,
        (s1 >> 32) as u32,
        s2 as u32,
        (s2 >> 32) as u32,
        s3 as u32,
        (s3 >> 32) as u32,
    ];
    let mut nonce: [u32; 3] = [n0 as u32, (n0 >> 32) as u32, n1 as u32];
    let mut counter: u32 = (n1 >> 32) as u32;
    let mut offset = 0usize;

    while offset < dst.len() {
        let mut block = chacha20_block(&key, counter, &nonce);
        counter = counter.wrapping_add(1);
        let take = (dst.len() - offset).min(block.len());
        dst[offset..offset + take].copy_from_slice(&block[..take]);
        for byte in &mut block {
            unsafe {
                core::ptr::write_volatile(byte, 0);
            }
        }
        offset += take;
    }

    for word in &mut key {
        unsafe {
            core::ptr::write_volatile(word, 0);
        }
    }
    for word in &mut nonce {
        unsafe {
            core::ptr::write_volatile(word, 0);
        }
    }
}
