//! Hardware-seeded SHA-256 CSPRNG (`_rdtsc` + `RDRAND` on `x86_64`, `CNTVCT_EL0` + `RNDR` on
//! `aarch64`, spinlock-serialized `CSPRNG_STATE`, `getrandom`, `/dev/urandom`) and POSIX `stat` stubs.

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use super::*;

pub(crate) const CSPRNG_BLOCK_LEN: usize = 32;
pub(crate) const INITIAL_CSPRNG_STATE: [u8; CSPRNG_BLOCK_LEN] = [
    0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85, 0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f, 0xf5, 0x3a,
    0x51, 0x0e, 0x52, 0x7f, 0x9b, 0x05, 0x68, 0x8c, 0x1f, 0x83, 0xd9, 0xab, 0x5b, 0xe0, 0xcd, 0x19,
];
static CSPRNG_LOCK: AtomicBool = AtomicBool::new(false);
static CSPRNG_REENTRY_SEQ: AtomicU64 = AtomicU64::new(1);
/// Lock-free 256-bit deferred entropy pool capturing any same-CPU trap-reentrant `mix_csprng_entropy`
/// calls so not a single bit of entropy is ever lost; normal thread contention spins for `CSPRNG_LOCK`.
static CSPRNG_DEFERRED_POOL: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static CSPRNG_DEFERRED_PENDING: AtomicBool = AtomicBool::new(false);
pub(crate) static mut CSPRNG_STATE: [u8; CSPRNG_BLOCK_LEN] = INITIAL_CSPRNG_STATE;
pub(crate) static mut CSPRNG_RESEED_COUNTER: u64 = 0;
pub(crate) static CSPRNG_INITIALIZED: AtomicBool = AtomicBool::new(false);

const CSPRNG_OUT_DOMAIN: &[u8; 16] = b"HROS-CSPRNG-OUT1";
const CSPRNG_KEY_DOMAIN: &[u8; 16] = b"HROS-CSPRNG-KEY1";
const CSPRNG_SEED_DOMAIN: &[u8; 16] = b"HROS-CSPRNG-SEED";
const CSPRNG_BOOT_SEED_LABEL: &[u8] = b"HROS-BOOT-AUTO-SEED";
const AT_EMPTY_PATH: i32 = 0x1000;

static VFILES_LOCK: AtomicBool = AtomicBool::new(false);
static VFILES_LOCK_OWNER: AtomicUsize = AtomicUsize::new(0);
static VFILES_LOCK_DEPTH: AtomicUsize = AtomicUsize::new(0);

#[inline]
fn current_vfiles_owner_id() -> usize {
    #[cfg(test)]
    {
        // Stable per-host-thread identity via Rust TLS pointer so nested calls re-enter cleanly.
        std::thread_local! {
            static HOST_TID_ANCHOR: u8 = const { 0 };
        }
        HOST_TID_ANCHOR.with(|p| (p as *const u8 as usize) | 1)
    }
    #[cfg(not(test))]
    unsafe {
        crate::pthread::CURRENT_SLOT.wrapping_add(1)
    }
}

/// Re-entrant, IRQ-masked (in Ring 0) spinlock guard serializing `VFILES`, `VFILE_ACTIVE_MASK`,
/// `VFILE_REFCOUNT`, `FD_DUP_MAP`, and `PERSISTENT_VFS`.
pub(crate) struct VfilesLockGuard {
    saved_irq_flags: u64,
    is_outermost: bool,
}

impl VfilesLockGuard {
    #[inline]
    pub(crate) fn acquire() -> Self {
        let me = current_vfiles_owner_id();
        if VFILES_LOCK.load(Ordering::Acquire) && VFILES_LOCK_OWNER.load(Ordering::Acquire) == me {
            VFILES_LOCK_DEPTH.fetch_add(1, Ordering::Relaxed);
            return Self {
                saved_irq_flags: 0,
                is_outermost: false,
            };
        }
        loop {
            if !VFILES_LOCK.load(Ordering::Relaxed) {
                let flags = save_and_mask_local_irqs();
                if !VFILES_LOCK.swap(true, Ordering::Acquire) {
                    VFILES_LOCK_OWNER.store(me, Ordering::Release);
                    VFILES_LOCK_DEPTH.store(1, Ordering::Release);
                    return Self {
                        saved_irq_flags: flags,
                        is_outermost: true,
                    };
                }
                restore_local_irqs(flags);
            }
            core::hint::spin_loop();
        }
    }
}

impl Drop for VfilesLockGuard {
    #[inline]
    fn drop(&mut self) {
        if !self.is_outermost {
            VFILES_LOCK_DEPTH.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        VFILES_LOCK_DEPTH.store(0, Ordering::Release);
        VFILES_LOCK_OWNER.store(0, Ordering::Release);
        VFILES_LOCK.store(false, Ordering::Release);
        restore_local_irqs(self.saved_irq_flags);
    }
}

#[inline(always)]
fn save_and_mask_local_irqs() -> u64 {
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    unsafe {
        let flags: u64;
        core::arch::asm!("pushfq; pop {}; cli", out(reg) flags, options(nomem));
        return flags;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    unsafe {
        let daif: u64;
        core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
        core::arch::asm!("msr daifset, #2", options(nomem, nostack));
        return daif;
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    )))]
    {
        0
    }
}

#[inline(always)]
fn restore_local_irqs(saved: u64) {
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    if (saved & (1 << 9)) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack));
        }
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    if (saved & (1 << 7)) == 0 {
        unsafe {
            core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
        }
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    )))]
    core::hint::black_box(saved);
}

/// IRQ-masked lock over `CSPRNG_STATE`. Normal threads/CPUs always acquire deterministically
/// (never skipping `CSPRNG_STATE` mixing on lock contention); only a synchronous signal handler
/// interrupting the lock holder returns `None` to avoid single-CPU self-deadlock.
struct CsprngLockGuard {
    saved_irq_flags: u64,
}

impl CsprngLockGuard {
    #[inline]
    fn acquire() -> Option<Self> {
        if crate::signal::is_in_signal_dispatch() {
            let flags = save_and_mask_local_irqs();
            if !CSPRNG_LOCK.swap(true, Ordering::Acquire) {
                return Some(Self {
                    saved_irq_flags: flags,
                });
            }
            restore_local_irqs(flags);
            return None;
        }
        loop {
            if !CSPRNG_LOCK.load(Ordering::Relaxed) {
                let flags = save_and_mask_local_irqs();
                if !CSPRNG_LOCK.swap(true, Ordering::Acquire) {
                    return Some(Self {
                        saved_irq_flags: flags,
                    });
                }
                restore_local_irqs(flags);
            }
            core::hint::spin_loop();
        }
    }
}

impl Drop for CsprngLockGuard {
    #[inline]
    fn drop(&mut self) {
        CSPRNG_LOCK.store(false, Ordering::Release);
        restore_local_irqs(self.saved_irq_flags);
    }
}

#[inline(never)]
pub(crate) fn csprng_sha256_block(
    state: &[u8; CSPRNG_BLOCK_LEN],
    block_counter: u64,
) -> ([u8; CSPRNG_BLOCK_LEN], [u8; CSPRNG_BLOCK_LEN]) {
    let mut out_hasher = crate::tls_client::Sha256::new();
    out_hasher.update(CSPRNG_OUT_DOMAIN);
    out_hasher.update(state);
    out_hasher.update(&block_counter.to_le_bytes());
    let out_block = out_hasher.finalize();

    let mut key_hasher = crate::tls_client::Sha256::new();
    key_hasher.update(CSPRNG_KEY_DOMAIN);
    key_hasher.update(state);
    key_hasher.update(&out_block);
    key_hasher.update(&block_counter.to_le_bytes());
    let next_state = key_hasher.finalize();
    (out_block, next_state)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "rdrand")]
unsafe fn sample_rdrand_256(out: &mut [u8; CSPRNG_BLOCK_LEN]) {
    for (idx, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let mut val = 0u64;
        let mut ok = false;
        for _ in 0..10 {
            if core::arch::x86_64::_rdrand64_step(&mut val) == 1 {
                ok = true;
                break;
            }
        }
        if !ok {
            let tsc_a = core::arch::x86_64::_rdtsc();
            let tsc_b = core::arch::x86_64::_rdtsc().wrapping_add((idx as u64) * 0x9E37_79B9);
            val = tsc_a.rotate_left(17) ^ 0x9E37_79B9_7F4A_7C15u64.wrapping_mul(tsc_b | 1);
        }
        chunk.copy_from_slice(&val.to_le_bytes());
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn sample_aarch64_hw_entropy_256(out: &mut [u8; CSPRNG_BLOCK_LEN]) {
    let stack_probe = 0u64;
    let stack_jitter = (&raw const stack_probe) as usize as u64;
    let cntvct_0: u64;
    let cntfrq: u64;
    let pc_jitter: u64;
    core::arch::asm!(
        "mrs {cnt}, cntvct_el0",
        "mrs {frq}, cntfrq_el0",
        "adr {pc}, .",
        cnt = out(reg) cntvct_0,
        frq = out(reg) cntfrq,
        pc = out(reg) pc_jitter,
        options(nomem, nostack, preserves_flags),
    );
    // Probe FEAT_RNG (`ID_AA64ISAR0_EL1.RNDR[63:60] >= 1`) strictly when running at EL1 (`CurrentEL == 1<<2`),
    // and never touch `PMCCNTR_EL0` (which traps with #UD when PMUSERENR_EL0/PMCR_EL0 are unconfigured).
    #[cfg(all(target_os = "none", not(feature = "servo_user")))]
    let has_feat_rng: bool = {
        let cur_el: u64;
        core::arch::asm!(
            "mrs {}, CurrentEL",
            out(reg) cur_el,
            options(nomem, nostack, preserves_flags),
        );
        if ((cur_el >> 2) & 0x3) == 1 {
            let isar0: u64;
            core::arch::asm!(
                "mrs {}, id_aa64isar0_el1",
                out(reg) isar0,
                options(nomem, nostack, preserves_flags),
            );
            ((isar0 >> 60) & 0xF) >= 1
        } else {
            false
        }
    };
    #[cfg(any(not(target_os = "none"), feature = "servo_user"))]
    let has_feat_rng: bool = false;

    for (idx, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        let cntvct_now: u64;
        core::arch::asm!(
            "mrs {}, cntvct_el0",
            out(reg) cntvct_now,
            options(nomem, nostack, preserves_flags),
        );
        let mut hw_word = 0u64;
        if has_feat_rng {
            for _ in 0..10 {
                let cand: u64;
                let ok: u64;
                core::arch::asm!(
                    "mrs {val}, s3_3_c2_c4_0",
                    "cset {ok}, ne",
                    val = out(reg) cand,
                    ok = out(reg) ok,
                    options(nomem, nostack),
                );
                if ok != 0 {
                    hw_word = cand;
                    break;
                }
            }
        }
        let mixed = hw_word
            ^ cntvct_0.rotate_left((idx as u32) * 13 + 7)
            ^ cntvct_now.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ pc_jitter.rotate_right((idx as u32) * 11 + 3)
            ^ cntfrq.wrapping_add(stack_jitter.rotate_left((idx as u32) * 17 + 5));
        chunk.copy_from_slice(&mixed.to_le_bytes());
    }
}

unsafe fn sample_lockless_fallback_block(blk: u64) -> [u8; CSPRNG_BLOCK_LEN] {
    let seq = CSPRNG_REENTRY_SEQ.fetch_add(1, Ordering::Relaxed);
    let stack_addr = (&raw const seq) as usize as u64;
    let mut h = crate::tls_client::Sha256::new();
    h.update(CSPRNG_OUT_DOMAIN);
    h.update(&seq.to_le_bytes());
    h.update(&blk.to_le_bytes());
    h.update(&stack_addr.to_le_bytes());
    #[cfg(target_arch = "x86_64")]
    {
        h.update(&core::arch::x86_64::_rdtsc().to_le_bytes());
        if (core::arch::x86_64::__cpuid(1).ecx & (1 << 30)) != 0 {
            let mut hw = [0u8; CSPRNG_BLOCK_LEN];
            sample_rdrand_256(&mut hw);
            h.update(&hw);
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut hw = [0u8; CSPRNG_BLOCK_LEN];
        sample_aarch64_hw_entropy_256(&mut hw);
        h.update(&hw);
    }
    h.finalize()
}

#[inline]
unsafe fn fold_deferred_entropy_locked(hasher: &mut crate::tls_client::Sha256) {
    if CSPRNG_DEFERRED_PENDING.swap(false, Ordering::AcqRel) {
        for word in &CSPRNG_DEFERRED_POOL {
            let v = word.swap(0, Ordering::AcqRel);
            hasher.update(&v.to_le_bytes());
        }
    }
}

unsafe fn mix_csprng_entropy_locked(extra: &[u8]) {
    CSPRNG_RESEED_COUNTER = CSPRNG_RESEED_COUNTER.wrapping_add(1);
    let stack_anchor = CSPRNG_RESEED_COUNTER;
    let stack_addr = (&raw const stack_anchor) as usize as u64;
    let mut hasher = crate::tls_client::Sha256::new();
    hasher.update(CSPRNG_SEED_DOMAIN);
    hasher.update(crate::static_ref(&raw const CSPRNG_STATE).as_slice());
    hasher.update(&CSPRNG_RESEED_COUNTER.to_le_bytes());
    hasher.update(&stack_addr.to_le_bytes());
    fold_deferred_entropy_locked(&mut hasher);
    #[cfg(target_arch = "x86_64")]
    {
        let tsc = core::arch::x86_64::_rdtsc();
        hasher.update(&tsc.to_le_bytes());
        let cp1 = core::arch::x86_64::__cpuid(1);
        if (cp1.ecx & (1 << 30)) != 0 {
            let mut hw_rand = [0u8; CSPRNG_BLOCK_LEN];
            sample_rdrand_256(&mut hw_rand);
            hasher.update(&hw_rand);
            crate::tls_client::zeroize_bytes(&mut hw_rand);
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut hw_rand = [0u8; CSPRNG_BLOCK_LEN];
        sample_aarch64_hw_entropy_256(&mut hw_rand);
        hasher.update(&hw_rand);
        crate::tls_client::zeroize_bytes(&mut hw_rand);
    }
    #[cfg(all(target_os = "none", not(feature = "servo_user"), not(test)))]
    {
        extern "C" {
            fn hr_hw_entropy_u64() -> i64;
        }
        hasher.update(&(hr_hw_entropy_u64() as u64).to_le_bytes());
    }
    hasher.update(extra);
    CSPRNG_STATE = hasher.finalize();
    CSPRNG_INITIALIZED.store(true, Ordering::Release);
}

#[inline(never)]
pub(crate) unsafe fn mix_csprng_entropy(extra: &[u8]) {
    if let Some(_lock) = CsprngLockGuard::acquire() {
        mix_csprng_entropy_locked(extra);
    } else {
        // Same-CPU synchronous trap re-entry: accumulate SHA-256 digest atomically so
        // the interrupted/next locked call folds every byte into `CSPRNG_STATE`.
        let seq = CSPRNG_REENTRY_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut h = crate::tls_client::Sha256::new();
        h.update(CSPRNG_SEED_DOMAIN);
        h.update(&seq.to_le_bytes());
        h.update(extra);
        let digest = h.finalize();
        for (slot, chunk) in CSPRNG_DEFERRED_POOL
            .iter()
            .zip(digest.as_chunks::<8>().0.iter())
        {
            slot.fetch_xor(u64::from_le_bytes(*chunk), Ordering::AcqRel);
        }
        CSPRNG_DEFERRED_PENDING.store(true, Ordering::Release);
    }
}

#[inline]
pub(crate) unsafe fn fill_prng_bytes(buf: *mut u8, count: usize) {
    if buf.is_null() || count == 0 {
        return;
    }
    let Some(_lock) = CsprngLockGuard::acquire() else {
        let mut offset = 0usize;
        let mut blk = 0u64;
        while offset < count {
            let mut digest = sample_lockless_fallback_block(blk);
            let chunk = (count - offset).min(CSPRNG_BLOCK_LEN);
            {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                core::ptr::copy_nonoverlapping(digest.as_ptr(), buf.add(offset), chunk);
            }
            crate::tls_client::zeroize_bytes(&mut digest);
            offset += chunk;
            blk = blk.wrapping_add(1);
        }
        return;
    };
    if CSPRNG_DEFERRED_PENDING.load(Ordering::Acquire) {
        mix_csprng_entropy_locked(b"HROS-DEFERRED-FOLD");
    } else if !CSPRNG_INITIALIZED.load(Ordering::Acquire) && CSPRNG_STATE == INITIAL_CSPRNG_STATE {
        mix_csprng_entropy_locked(CSPRNG_BOOT_SEED_LABEL);
    } else {
        CSPRNG_INITIALIZED.store(true, Ordering::Release);
    }
    let mut offset = 0usize;
    let mut blk = 0u64;
    while offset < count {
        let (mut digest, next_state) =
            csprng_sha256_block(crate::static_ref(&raw const CSPRNG_STATE), blk);
        CSPRNG_STATE = next_state;
        let chunk = (count - offset).min(CSPRNG_BLOCK_LEN);
        {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            core::ptr::copy_nonoverlapping(digest.as_ptr(), buf.add(offset), chunk);
        }
        crate::tls_client::zeroize_bytes(&mut digest);
        offset += chunk;
        blk = blk.wrapping_add(1);
    }
}

/// Fills `buf[0..buflen]` with spinlock-serialized SHA-256 CSPRNG output.
///
/// # Safety
/// `buf` must point to `buflen` writable bytes when `buflen > 0` (`access_ok_write`-checked).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getrandom(buf: *mut u8, buflen: usize, _flags: u32) -> isize {
    *crate::__errno_location() = 0;
    if buflen == 0 {
        return 0;
    }
    if !crate::process::access_ok_write(buf as u64, buflen as u64) {
        return set_errno_ret(EFAULT) as isize;
    }
    fill_prng_bytes(buf, buflen);
    buflen as isize
}

pub(super) unsafe fn check_if_random(pathname: *const u8) -> bool {
    if pathname.is_null() {
        return false;
    }
    let mut len = 0usize;
    while *pathname.add(len) != 0 && len < 256 {
        len += 1;
    }
    let path = core::slice::from_raw_parts(pathname, len);
    path == b"/dev/urandom"
        || path == b"/dev/random"
        || path == b"dev/urandom"
        || path == b"dev/random"
}

const S_IFDIR_DEFAULT_MODE: u32 = 0o040755;
const S_IFREG_DEFAULT_MODE: u32 = 0o100644;
const DEFAULT_STAT_BLKSIZE: i32 = 4096;

/// Architecture-exact Linux `struct stat` size: 128 bytes on `aarch64` (`asm-generic/stat.h`),
/// 144 bytes on `x86_64` (`asm/stat.h`).
#[cfg(target_arch = "aarch64")]
const STAT_STRUCT_SIZE: usize = 128;
#[cfg(not(target_arch = "aarch64"))]
const STAT_STRUCT_SIZE: usize = 144;

#[cfg(target_arch = "aarch64")]
const STAT_OFF_MODE: usize = 16;
#[cfg(target_arch = "aarch64")]
const STAT_OFF_NLINK: usize = 20;
#[cfg(not(target_arch = "aarch64"))]
const STAT_OFF_NLINK: usize = 16;
#[cfg(not(target_arch = "aarch64"))]
const STAT_OFF_MODE: usize = 24;

const STAT_OFF_SIZE: usize = 48;
const STAT_OFF_BLKSIZE: usize = 56;
const STAT_OFF_BLOCKS: usize = 64;

unsafe fn fill_stat_buf(buf: *mut u8, mode: u32, len: usize) {
    if buf.is_null() {
        return;
    }
    let mut tmp = [0u8; STAT_STRUCT_SIZE];
    let p = tmp.as_mut_ptr();
    let blocks = len.div_ceil(512) as i64;
    #[cfg(target_arch = "aarch64")]
    {
        core::ptr::write_unaligned(p.add(STAT_OFF_MODE) as *mut u32, mode);
        core::ptr::write_unaligned(p.add(STAT_OFF_NLINK) as *mut u32, 1);
        core::ptr::write_unaligned(p.add(STAT_OFF_SIZE) as *mut i64, len as i64);
        core::ptr::write_unaligned(p.add(STAT_OFF_BLKSIZE) as *mut i32, DEFAULT_STAT_BLKSIZE);
        core::ptr::write_unaligned(p.add(STAT_OFF_BLOCKS) as *mut i64, blocks);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        core::ptr::write_unaligned(p.add(STAT_OFF_NLINK) as *mut u64, 1);
        core::ptr::write_unaligned(p.add(STAT_OFF_MODE) as *mut u32, mode);
        core::ptr::write_unaligned(p.add(STAT_OFF_SIZE) as *mut i64, len as i64);
        core::ptr::write_unaligned(
            p.add(STAT_OFF_BLKSIZE) as *mut i64,
            i64::from(DEFAULT_STAT_BLKSIZE),
        );
        core::ptr::write_unaligned(p.add(STAT_OFF_BLOCKS) as *mut i64, blocks);
    }
    let _smap = crate::process::SmapUserAccessGuard::enter();
    core::ptr::copy_nonoverlapping(p, buf, tmp.len());
}

unsafe fn fill_dummy_stat(buf: *mut u8) {
    fill_stat_buf(buf, S_IFDIR_DEFAULT_MODE, 0);
}

unsafe fn fill_vfile_stat(buf: *mut u8, len: usize) {
    fill_stat_buf(buf, S_IFREG_DEFAULT_MODE, len);
}

/// Returns `true` when `fd` (after `dup`/`dup2` resolution) denotes an open non-socket file,
/// `/dev/urandom` (`999`), active pipe/eventfd waker (`116..=199`), or active `epoll` instance.
pub(crate) unsafe fn is_open_file_or_pipe_fd(raw_fd: i32) -> bool {
    if raw_fd < 0 {
        return false;
    }
    let _vlock = VfilesLockGuard::acquire();
    let fd = resolve_fd(raw_fd);
    if (0..=2).contains(&fd) || fd == URANDOM_FD {
        return true;
    }
    if is_vfile_fd(fd) {
        return VFILES[vfile_idx(fd)].active;
    }
    if waker_is_active(fd) || epoll_is_active(fd) {
        return true;
    }
    false
}

/// # Safety
/// `buf`, when non-null, must point to `STAT_STRUCT_SIZE` writable bytes (`struct stat`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fstat(fd: i32, buf: *mut u8) -> i32 {
    if fd < 0 {
        return set_errno_ret(EBADF);
    }
    if !buf.is_null() && !crate::process::access_ok_write(buf as u64, STAT_STRUCT_SIZE as u64) {
        return set_errno_ret(EFAULT);
    }
    let _vlock = VfilesLockGuard::acquire();
    let fd = resolve_fd(fd);
    if is_vfile_fd(fd) {
        let idx = vfile_idx(fd);
        if VFILES[idx].active {
            fill_vfile_stat(buf, VFILES[idx].len);
            return 0;
        }
        return set_errno_ret(EBADF);
    }
    if (0..=2).contains(&fd)
        || fd == URANDOM_FD
        || waker_is_active(fd)
        || epoll_is_active(fd)
        || crate::net::is_open_socket_fd(fd)
    {
        fill_dummy_stat(buf);
        return 0;
    }
    set_errno_ret(EBADF)
}

/// # Safety
/// `buf`, when non-null, must point to `STAT_STRUCT_SIZE` writable bytes (`struct stat64`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fstat64(fd: i32, buf: *mut u8) -> i32 {
    fstat(fd, buf)
}

/// # Safety
/// `pathname`, if non-null, must be a NUL-terminated path; `buf`, if non-null, must span `STAT_STRUCT_SIZE` writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fstatat64(
    dirfd: i32,
    pathname: *const u8,
    buf: *mut u8,
    flags: i32,
) -> i32 {
    if !buf.is_null() && !crate::process::access_ok_write(buf as u64, STAT_STRUCT_SIZE as u64) {
        return set_errno_ret(EFAULT);
    }
    if pathname.is_null() {
        return fstat(dirfd, buf);
    }
    if (flags & AT_EMPTY_PATH) != 0 {
        if crate::process::access_ok_string(pathname, 256).is_none() {
            return set_errno_ret(EFAULT);
        }
        let first = {
            let _smap = crate::process::SmapUserAccessGuard::enter();
            *pathname
        };
        if first == 0 {
            return fstat(dirfd, buf);
        }
    }
    stat(pathname, buf)
}

/// # Safety
/// `pathname`, if non-null, must be a NUL-terminated path; `buf`, if non-null, must span `STAT_STRUCT_SIZE` writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn stat(pathname: *const u8, buf: *mut u8) -> i32 {
    if pathname.is_null() {
        return set_errno_ret(EFAULT);
    }
    if !buf.is_null() && !crate::process::access_ok_write(buf as u64, STAT_STRUCT_SIZE as u64) {
        return set_errno_ret(EFAULT);
    }
    let mut kpath = [0u8; MAX_VFS_PATH_LEN + 1];
    let path_len = match crate::process::copy_user_cstr(pathname, &mut kpath, MAX_OPEN_PATH_SCAN) {
        Ok(n) => n,
        Err(e) => return set_errno_ret(e),
    };
    if path_len == 0 {
        return set_errno_ret(ENOENT);
    }
    let cstr_ptr = kpath.as_ptr();
    let path = &kpath[..path_len];
    if check_if_random(cstr_ptr) {
        fill_vfile_stat(buf, 0);
        return 0;
    }
    if let Some(virt) = lookup_virtual_proc_sys_dev(path) {
        fill_vfile_stat(buf, virt.len());
        return 0;
    }
    if let Some(font) = lookup_embedded_font(path) {
        fill_vfile_stat(buf, font.len());
        return 0;
    }
    let _vlock = VfilesLockGuard::acquire();
    if let Some(norm) = normalize_vfs_path_vec(cstr_ptr) {
        let norm_slice = norm.as_slice();
        if let Some(vidx) = vfs_lookup_node(norm_slice) {
            if PERSISTENT_VFS[vidx].is_dir {
                fill_dummy_stat(buf);
            } else {
                fill_vfile_stat(buf, PERSISTENT_VFS[vidx].len);
            }
            return 0;
        }
        if is_valid_vfs_dir(norm_slice) {
            fill_dummy_stat(buf);
            return 0;
        }
        if let Some(virt) = lookup_virtual_proc_sys_dev(norm_slice) {
            fill_vfile_stat(buf, virt.len());
            return 0;
        }
        for vf in crate::static_ref(&raw const VFILES).iter() {
            if vf.active && vf.path_slice() == norm_slice {
                fill_vfile_stat(buf, vf.len);
                return 0;
            }
        }
    }
    if path.starts_with(b"/proc/") || path.starts_with(b"/sys/") || path.starts_with(b"/dev/") {
        return set_errno_ret(ENOENT);
    }
    #[cfg(all(not(test), feature = "servo_user"))]
    if let Some(ent) = super::el0_exfat_bridge::el0_stat_cstr(cstr_ptr) {
        if ent.is_dir() {
            fill_dummy_stat(buf);
        } else {
            fill_vfile_stat(buf, ent.size as usize);
        }
        return 0;
    }
    #[cfg(not(all(not(test), feature = "servo_user")))]
    {
        ensure_exfat_mounted();
        let relpath = get_exfat_relpath(cstr_ptr);
        if exfat_find_file(relpath) == 0 {
            let sz = exfat_get_found_size().max(0) as usize;
            fill_vfile_stat(buf, sz);
            return 0;
        }
    }
    set_errno_ret(ENOENT)
}

/// # Safety
/// Same safety requirements as `stat`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn stat64(pathname: *const u8, buf: *mut u8) -> i32 {
    stat(pathname, buf)
}

/// # Safety
/// Same safety requirements as `stat`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn lstat64(pathname: *const u8, buf: *mut u8) -> i32 {
    stat(pathname, buf)
}

/// # Safety
/// `_pathname` is not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn chown(_pathname: *const u8, _owner: u32, _group: u32) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Safe C-ABI stub returning `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fchown(_fd: i32, _owner: u32, _group: u32) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// `_path` is not dereferenced; returns `-1` (`ENOSYS`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn chroot(_path: *const u8) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Truncates or zero-extends VFile `fd` when valid.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn ftruncate(fd: i32, length: i64) -> i32 {
    if fd < 0 {
        return set_errno_ret(EBADF);
    }
    if length < 0 {
        return set_errno_ret(EINVAL);
    }
    let _vlock = VfilesLockGuard::acquire();
    let fd = resolve_fd(fd);
    let target_len = length as usize;
    if target_len > MAX_VFILE_BYTES {
        return set_errno_ret(crate::errno_impl::EFBIG);
    }
    if is_vfile_fd(fd) {
        let idx = vfile_idx(fd);
        if VFILES[idx].active {
            if target_len > VFILES[idx].len {
                if !vfile_ensure_capacity(&mut VFILES[idx], target_len) {
                    return set_errno_ret(ENOMEM);
                }
                core::ptr::write_bytes(
                    VFILES[idx].data.add(VFILES[idx].len),
                    0,
                    target_len - VFILES[idx].len,
                );
            }
            VFILES[idx].len = target_len;
            VFILES[idx].dirty = true;
            return 0;
        }
    }
    set_errno_ret(EBADF)
}

/// # Safety
/// 64-bit `ftruncate64` alias forwarding to `ftruncate`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn ftruncate64(fd: i32, length: i64) -> i32 {
    ftruncate(fd, length)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn symlink(_target: *const u8, _linkpath: *const u8) -> i32 {
    0
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn readlink(_pathname: *const u8, _buf: *mut u8, _bufsiz: usize) -> isize {
    *crate::__errno_location() = ENOENT;
    -1
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __readlink_chk(
    pathname: *const u8,
    buf: *mut u8,
    bufsiz: usize,
    _buflen: usize,
) -> isize {
    readlink(pathname, buf, bufsiz)
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __read_chk(fd: i32, buf: *mut u8, count: usize, buflen: usize) -> isize {
    if buflen != usize::MAX && count > buflen {
        return set_errno_ret(crate::errno_impl::ERANGE) as isize;
    }
    read(fd, buf, count)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn linkat(
    _olddirfd: i32,
    _oldpath: *const u8,
    _newdirfd: i32,
    _newpath: *const u8,
    _flags: i32,
) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fchmodat(
    _dirfd: i32,
    _pathname: *const u8,
    _mode: u32,
    _flags: i32,
) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn chmod(_pathname: *const u8, _mode: u32) -> i32 {
    set_errno_ret(ENOSYS)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn fchmod(_fd: i32, _mode: u32) -> i32 {
    set_errno_ret(ENOSYS)
}
