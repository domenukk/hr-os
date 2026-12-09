//! Extended Linux `futex(2)` implementation supporting `FUTEX_WAIT`, `FUTEX_WAKE`,
//! `FUTEX_REQUEUE`, `FUTEX_CMP_REQUEUE`, `FUTEX_WAKE_OP`, `FUTEX_WAIT_BITSET`, and
//! `FUTEX_WAKE_BITSET` with bounded monotonic/realtime timeouts, 4-byte alignment checks,
//! and AAPCS64 initial pthread context-frame construction.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use super::{
    clear_slot_wait, prepare_slot_wait, schedule, set_slot_state, BLOCKED_MASK, CURRENT_SLOT,
    MAX_THREADS, TCB, THREAD_STATE_BLOCKED, THREAD_STATE_READY, WCHAN_TABLE,
};
use crate::errno_impl::{set_errno_ret, EAGAIN, EFAULT, EINVAL, ENOSYS, ETIMEDOUT};

pub const FUTEX_WAIT: u32 = 0;
pub const FUTEX_WAKE: u32 = 1;
pub const FUTEX_REQUEUE: u32 = 3;
pub const FUTEX_CMP_REQUEUE: u32 = 4;
pub const FUTEX_WAKE_OP: u32 = 5;
pub const FUTEX_WAIT_BITSET: u32 = 9;
pub const FUTEX_WAKE_BITSET: u32 = 10;
pub const FUTEX_PRIVATE_FLAG: u32 = 0x80;
pub const FUTEX_CLOCK_REALTIME: u32 = 0x100;
pub const FUTEX_BITSET_MATCH_ANY: u32 = u32::MAX;

const FUTEX_OP_SET: u32 = 0;
const FUTEX_OP_ADD: u32 = 1;
const FUTEX_OP_OR: u32 = 2;
const FUTEX_OP_ANDN: u32 = 3;
const FUTEX_OP_XOR: u32 = 4;
const FUTEX_OP_OPARG_SHIFT: u32 = 8;

const FUTEX_OP_CMP_EQ: u32 = 0;
const FUTEX_OP_CMP_NE: u32 = 1;
const FUTEX_OP_CMP_LT: u32 = 2;
const FUTEX_OP_CMP_LE: u32 = 3;
const FUTEX_OP_CMP_GT: u32 = 4;
const FUTEX_OP_CMP_GE: u32 = 5;

const NANOS_PER_SEC: u128 = 1_000_000_000;
/// Maximum spin slices when a single-threaded cooperative test invokes `FUTEX_WAIT` with timeout.
const MAX_TIMED_WAIT_SPINS: u32 = 2_000_000;

/// Number of `u64` words in the AAPCS64 `context_switch` frame (`x19..x30` + `d8..d15` = 160 B).
#[cfg(any(target_arch = "aarch64", test))]
pub const AARCH64_CTX_FRAME_WORDS: usize = 20;

/// Distinct `WCHAN_SPACE` marker for shared (`!FUTEX_PRIVATE_FLAG`) futexes; non-futex kernel
/// channels keep `0`.
const FUTEX_SHARED_SPACE_KEY: u64 = u64::MAX;
/// Address-space key for `FUTEX_PRIVATE_FLAG` inside the shared Ring-0 kernel/Servo pthread pool
/// (and standalone `servo_user` process). Decoupled from `hr_get_current_pid()` because HR-Lang
/// microkernel helpers (such as IDE `blk_read_sector` -> `irq_wait` -> `scheduler_schedule`)
/// rotate the bookkeeping PID without leaving the shared kernel/Servo address space.
const FUTEX_KERNEL_SPACE_KEY: u64 = 1;
/// High-bit tag isolating Ring-3 private futexes from [`FUTEX_KERNEL_SPACE_KEY`] and `0`.
const FUTEX_RING3_SPACE_TAG: u64 = 1u64 << 32;

static WCHAN_BITSET: [AtomicU32; MAX_THREADS] =
    [const { AtomicU32::new(FUTEX_BITSET_MATCH_ANY) }; MAX_THREADS];
static WCHAN_SPACE: [AtomicU64; MAX_THREADS] = [const { AtomicU64::new(0) }; MAX_THREADS];

#[inline]
const fn futex_space_key_for(op: u32, ring3_active: bool, pid: i32) -> u64 {
    if (op & FUTEX_PRIVATE_FLAG) == 0 {
        FUTEX_SHARED_SPACE_KEY
    } else if ring3_active {
        let clamped_pid = if pid > 1 { pid as u64 } else { 1 };
        FUTEX_RING3_SPACE_TAG | clamped_pid
    } else {
        FUTEX_KERNEL_SPACE_KEY
    }
}

#[inline]
unsafe fn futex_space_key(op: u32) -> u64 {
    let ring3_active = crate::process::is_ring3_context_active();
    let pid = if ring3_active {
        crate::process::current_process_pid()
    } else {
        1
    };
    futex_space_key_for(op, ring3_active, pid)
}

/// Writes a 16-byte-aligned 160-byte AAPCS64 initial `context_switch` stack frame below
/// `stack_top_aligned`, placing `start_fn` in `x19`, `arg_val` in `x20`, `0` in `x29` (FP),
/// `entry_shim` in `x30` (LR), and zeroing `x21..x28` and `d8..d15`.
///
/// # Safety
/// `[stack_top_aligned.sub(AARCH64_CTX_FRAME_WORDS), stack_top_aligned)` must be writable and 16B-aligned.
#[cfg(any(target_arch = "aarch64", test))]
#[inline]
pub(crate) unsafe fn init_aarch64_context_frame(
    stack_top_aligned: *mut u64,
    entry_shim: u64,
    start_fn: u64,
    arg_val: u64,
) -> u64 {
    let frame_base = stack_top_aligned.sub(AARCH64_CTX_FRAME_WORDS);
    for idx in 0..AARCH64_CTX_FRAME_WORDS {
        *frame_base.add(idx) = 0;
    }
    *frame_base.add(0) = start_fn; // x19: entry fn
    *frame_base.add(1) = arg_val; // x20: entry arg
    *frame_base.add(10) = 0; // x29: frame pointer
    *frame_base.add(11) = entry_shim; // x30: link register -> thread_entry_shim
    frame_base as u64
}

#[inline]
pub(crate) unsafe fn read_clock_nanos(clock_id: i32) -> u128 {
    let mut ts = crate::time::Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if crate::time::clock_gettime(clock_id, &mut ts) != 0 {
        return 0;
    }
    let secs = ts.tv_sec.max(0) as u128;
    let nsec = ts.tv_nsec.clamp(0, 999_999_999) as u128;
    secs.saturating_mul(NANOS_PER_SEC).saturating_add(nsec)
}

#[inline]
pub(crate) fn timespec_to_nanos_checked(ts: &crate::time::Timespec) -> Result<u128, i32> {
    if !(0..1_000_000_000).contains(&ts.tv_nsec) {
        return Err(EINVAL);
    }
    if ts.tv_sec < 0 {
        return Ok(0);
    }
    Ok((ts.tv_sec as u128)
        .saturating_mul(NANOS_PER_SEC)
        .saturating_add(ts.tv_nsec as u128))
}

#[inline]
fn sign_extend_12(raw: u32) -> i32 {
    ((raw << 20) as i32) >> 20
}

unsafe fn apply_futex_wake_op_atomic(target: &AtomicU32, encoded: u32) -> Result<(u32, bool), i32> {
    let raw_op = (encoded >> 28) & 0xF;
    let cmp = (encoded >> 24) & 0xF;
    let raw_oparg = sign_extend_12((encoded >> 12) & 0xFFF);
    let cmparg = sign_extend_12(encoded & 0xFFF);

    let oparg: u32 = if (raw_op & FUTEX_OP_OPARG_SHIFT) != 0 {
        if !(0..32).contains(&raw_oparg) {
            return Err(EINVAL);
        }
        1u32 << (raw_oparg as u32)
    } else {
        raw_oparg as u32
    };
    let op = raw_op & !FUTEX_OP_OPARG_SHIFT;
    if op > FUTEX_OP_XOR || cmp > FUTEX_OP_CMP_GE {
        return Err(ENOSYS);
    }

    let mut old = target.load(Ordering::Acquire);
    loop {
        let next = match op {
            FUTEX_OP_SET => oparg,
            FUTEX_OP_ADD => old.wrapping_add(oparg),
            FUTEX_OP_OR => old | oparg,
            FUTEX_OP_ANDN => old & !oparg,
            FUTEX_OP_XOR => old ^ oparg,
            _ => return Err(ENOSYS),
        };
        match target.compare_exchange_weak(old, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => old = actual,
        }
    }
    let old_i32 = old as i32;
    let matched = match cmp {
        FUTEX_OP_CMP_EQ => old_i32 == cmparg,
        FUTEX_OP_CMP_NE => old_i32 != cmparg,
        FUTEX_OP_CMP_LT => old_i32 < cmparg,
        FUTEX_OP_CMP_LE => old_i32 <= cmparg,
        FUTEX_OP_CMP_GT => old_i32 > cmparg,
        FUTEX_OP_CMP_GE => old_i32 >= cmparg,
        _ => false,
    };
    Ok((old, matched))
}

unsafe fn wake_futex_bitset(uaddr: u64, space: u64, max_wake: usize, bitset: u32) -> usize {
    if uaddr == 0 || max_wake == 0 || bitset == 0 {
        return 0;
    }
    let mut mask = BLOCKED_MASK.load(Ordering::SeqCst);
    let mut woken = 0usize;
    while mask != 0 && woken < max_wake {
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if i < MAX_THREADS
            && TCB[i].state.load(Ordering::Acquire) == THREAD_STATE_BLOCKED
            && WCHAN_TABLE.0[i].load(Ordering::Acquire) == uaddr
            && WCHAN_SPACE[i].load(Ordering::Acquire) == space
            && (WCHAN_BITSET[i].load(Ordering::Acquire) & bitset) != 0
        {
            match WCHAN_TABLE.0[i].compare_exchange(uaddr, 0, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_claimed) => {
                    WCHAN_BITSET[i].store(FUTEX_BITSET_MATCH_ANY, Ordering::Release);
                    WCHAN_SPACE[i].store(0, Ordering::Release);
                    set_slot_state(i, THREAD_STATE_READY);
                    woken += 1;
                }
                Err(_raced) => continue,
            }
        }
    }
    woken
}

unsafe fn requeue_futex_waiters(uaddr: u64, uaddr2: u64, space: u64, max_requeue: usize) -> usize {
    if max_requeue == 0 || uaddr == uaddr2 {
        return 0;
    }
    let mut mask = BLOCKED_MASK.load(Ordering::SeqCst);
    let mut moved = 0usize;
    while mask != 0 && moved < max_requeue {
        let i = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        if i < MAX_THREADS
            && TCB[i].state.load(Ordering::Acquire) == THREAD_STATE_BLOCKED
            && WCHAN_SPACE[i].load(Ordering::Acquire) == space
            && WCHAN_TABLE.0[i].load(Ordering::Acquire) == uaddr
        {
            match WCHAN_TABLE.0[i].compare_exchange(
                uaddr,
                uaddr2,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_prev) => {
                    WCHAN_BITSET[i].store(FUTEX_BITSET_MATCH_ANY, Ordering::Release);
                    moved += 1;
                }
                Err(_raced) => continue,
            }
        }
    }
    moved
}

#[inline]
unsafe fn read_futex_word(uaddr: u64, ord: Ordering) -> u32 {
    let _smap = crate::process::SmapUserAccessGuard::enter();
    (&*(uaddr as *const AtomicU32)).load(ord)
}

#[inline]
unsafe fn clear_futex_slot_wait(slot: usize) {
    WCHAN_BITSET[slot].store(FUTEX_BITSET_MATCH_ANY, Ordering::Release);
    WCHAN_SPACE[slot].store(0, Ordering::Release);
    clear_slot_wait(slot);
}

/// Full Linux `futex(uaddr, op, val, timeout_or_val2, uaddr2, val3)` implementation returning
/// `>= 0` on success or `-1` with thread-local `errno` set on error (`EAGAIN`, `ETIMEDOUT`, `EINVAL`, `EFAULT`).
///
/// # Safety
/// Validates all caller pointers (`uaddr`, `timeout`, `uaddr2`) with `access_ok_*` and 4-byte alignment.
pub unsafe fn futex_syscall(
    uaddr: u64,
    op: u32,
    val: u32,
    timeout_or_val2: u64,
    uaddr2: u64,
    val3: u32,
) -> i64 {
    if (uaddr & 3) != 0 {
        return set_errno_ret(EINVAL) as i64;
    }
    if uaddr == 0 || !crate::process::access_ok_read(uaddr, 4) {
        return set_errno_ret(EFAULT) as i64;
    }
    let cmd = op & !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);
    let space = futex_space_key(op);
    let clock_id = if (op & FUTEX_CLOCK_REALTIME) != 0 {
        0
    } else {
        1
    };

    match cmd {
        FUTEX_WAIT | FUTEX_WAIT_BITSET => {
            let bitset = if cmd == FUTEX_WAIT_BITSET {
                if val3 == 0 {
                    return set_errno_ret(EINVAL) as i64;
                }
                val3
            } else {
                FUTEX_BITSET_MATCH_ANY
            };
            let deadline = if timeout_or_val2 != 0 {
                let ts_sz = core::mem::size_of::<crate::time::Timespec>() as u64;
                if !crate::process::access_ok_read(timeout_or_val2, ts_sz) {
                    return set_errno_ret(EFAULT) as i64;
                }
                let raw_ts = {
                    let _smap = crate::process::SmapUserAccessGuard::enter();
                    core::ptr::read_unaligned(timeout_or_val2 as *const crate::time::Timespec)
                };
                let ns = match timespec_to_nanos_checked(&raw_ts) {
                    Ok(v) => v,
                    Err(e) => return set_errno_ret(e) as i64,
                };
                if cmd == FUTEX_WAIT {
                    if raw_ts.tv_sec < 0 {
                        return set_errno_ret(EINVAL) as i64;
                    }
                    Some(read_clock_nanos(1).saturating_add(ns))
                } else {
                    Some(ns)
                }
            } else {
                None
            };
            let measure_clock = if cmd == FUTEX_WAIT { 1 } else { clock_id };
            if read_futex_word(uaddr, Ordering::Acquire) != val {
                return set_errno_ret(EAGAIN) as i64;
            }
            if let Some(dl) = deadline {
                if read_clock_nanos(measure_clock) >= dl {
                    return set_errno_ret(ETIMEDOUT) as i64;
                }
            }
            let slot = CURRENT_SLOT.min(MAX_THREADS - 1);
            if let Some(dl) = deadline {
                let mut spins = 0u32;
                loop {
                    WCHAN_BITSET[slot].store(bitset, Ordering::Release);
                    WCHAN_SPACE[slot].store(space, Ordering::Release);
                    prepare_slot_wait(slot, uaddr);
                    if read_futex_word(uaddr, Ordering::SeqCst) != val {
                        clear_futex_slot_wait(slot);
                        return 0;
                    }
                    if read_clock_nanos(measure_clock) >= dl || spins >= MAX_TIMED_WAIT_SPINS {
                        clear_futex_slot_wait(slot);
                        return set_errno_ret(ETIMEDOUT) as i64;
                    }
                    schedule();
                    let was_woken = WCHAN_TABLE.0[slot].load(Ordering::Acquire) == 0;
                    clear_futex_slot_wait(slot);
                    if was_woken || read_futex_word(uaddr, Ordering::Acquire) != val {
                        return 0;
                    }
                    spins += 1;
                }
            }
            WCHAN_BITSET[slot].store(bitset, Ordering::Release);
            WCHAN_SPACE[slot].store(space, Ordering::Release);
            prepare_slot_wait(slot, uaddr);
            if read_futex_word(uaddr, Ordering::SeqCst) == val {
                schedule();
            }
            clear_futex_slot_wait(slot);
            0
        }
        FUTEX_WAKE | FUTEX_WAKE_BITSET => {
            let bitset = if cmd == FUTEX_WAKE_BITSET {
                if val3 == 0 {
                    return set_errno_ret(EINVAL) as i64;
                }
                val3
            } else {
                FUTEX_BITSET_MATCH_ANY
            };
            let woken = wake_futex_bitset(uaddr, space, val as usize, bitset);
            if woken > 0 {
                schedule();
            }
            woken as i64
        }
        FUTEX_REQUEUE | FUTEX_CMP_REQUEUE => {
            let max_requeue = timeout_or_val2 as u32 as usize;
            if max_requeue > 0 {
                if (uaddr2 & 3) != 0 {
                    return set_errno_ret(EINVAL) as i64;
                }
                if uaddr2 == 0 || !crate::process::access_ok_read(uaddr2, 4) {
                    return set_errno_ret(EFAULT) as i64;
                }
            }
            if cmd == FUTEX_CMP_REQUEUE && read_futex_word(uaddr, Ordering::SeqCst) != val3 {
                return set_errno_ret(EAGAIN) as i64;
            }
            let woken = wake_futex_bitset(uaddr, space, val as usize, FUTEX_BITSET_MATCH_ANY);
            let moved = requeue_futex_waiters(uaddr, uaddr2, space, max_requeue);
            if woken > 0 {
                schedule();
            }
            (woken + moved) as i64
        }
        FUTEX_WAKE_OP => {
            if (uaddr2 & 3) != 0 {
                return set_errno_ret(EINVAL) as i64;
            }
            if uaddr2 == 0 || !crate::process::access_ok_write(uaddr2, 4) {
                return set_errno_ret(EFAULT) as i64;
            }
            let (_old, cond_ok) = {
                let _smap = crate::process::SmapUserAccessGuard::enter();
                let target2 = &*(uaddr2 as *const AtomicU32);
                match apply_futex_wake_op_atomic(target2, val3) {
                    Ok(v) => v,
                    Err(e) => return set_errno_ret(e) as i64,
                }
            };
            let mut total = wake_futex_bitset(uaddr, space, val as usize, FUTEX_BITSET_MATCH_ANY);
            if cond_ok {
                total += wake_futex_bitset(
                    uaddr2,
                    space,
                    (timeout_or_val2 as u32) as usize,
                    FUTEX_BITSET_MATCH_ANY,
                );
            }
            if total > 0 {
                schedule();
            }
            total as i64
        }
        _ => set_errno_ret(ENOSYS) as i64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring0_private_futex_ignores_microkernel_pid_rotation() {
        let wait_op = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;
        let wake_op = FUTEX_WAKE | FUTEX_PRIVATE_FLAG;
        let k1 = futex_space_key_for(wait_op, false, 1);
        assert_eq!(k1, FUTEX_KERNEL_SPACE_KEY);
        assert_ne!(k1, 0);
        assert_ne!(k1, FUTEX_SHARED_SPACE_KEY);
        for rotated_pid in [0, 2, 5, 7, 42] {
            assert_eq!(futex_space_key_for(wake_op, false, rotated_pid), k1);
        }
    }

    #[test]
    fn ring3_private_futex_isolates_pids_and_kernel_space() {
        let op = FUTEX_WAIT | FUTEX_PRIVATE_FLAG;
        let r3_p1 = futex_space_key_for(op, true, 1);
        let r3_p2 = futex_space_key_for(op, true, 2);
        let r3_p3 = futex_space_key_for(op, true, 3);
        assert_ne!(r3_p1, FUTEX_KERNEL_SPACE_KEY);
        assert_ne!(r3_p1, 0);
        assert_ne!(r3_p1, FUTEX_SHARED_SPACE_KEY);
        assert_ne!(r3_p1, r3_p2);
        assert_ne!(r3_p2, r3_p3);
        assert_eq!(futex_space_key_for(op, true, 0), r3_p1);
        assert_eq!(futex_space_key_for(op, true, -4), r3_p1);
    }

    #[test]
    fn shared_futex_matches_across_rings_and_pids() {
        assert_eq!(
            futex_space_key_for(FUTEX_WAIT, false, 1),
            FUTEX_SHARED_SPACE_KEY
        );
        assert_eq!(
            futex_space_key_for(FUTEX_WAKE, false, 7),
            FUTEX_SHARED_SPACE_KEY
        );
        assert_eq!(
            futex_space_key_for(FUTEX_WAIT, true, 2),
            FUTEX_SHARED_SPACE_KEY
        );
        assert_eq!(
            futex_space_key_for(FUTEX_WAKE, true, 9),
            FUTEX_SHARED_SPACE_KEY
        );
    }

    #[test]
    fn concurrent_wake_futex_bitset_claims_each_waiter_strictly_once() {
        const TEST_UADDR: u64 = 0x1000_2040;
        const TEST_BITSET: u32 = 0x5;
        const SINGLE_WAITER_SLOT: usize = 11;
        const SECOND_WAITER_SLOT: usize = 12;
        const SINGLE_WAITER_ITERS: usize = 400;
        const DUAL_WAITER_ITERS: usize = 400;
        const CONTENDING_WAKERS: usize = 4;

        let _guard = crate::test_mocks::lock_test();
        unsafe {
            for slot in [SINGLE_WAITER_SLOT, SECOND_WAITER_SLOT] {
                clear_futex_slot_wait(slot);
                set_slot_state(slot, super::super::THREAD_STATE_EMPTY);
            }

            // 1. Four concurrent wakers with max_wake=1 racing for 1 waiter must sum to strictly 1.
            for iter in 0..SINGLE_WAITER_ITERS {
                WCHAN_BITSET[SINGLE_WAITER_SLOT].store(TEST_BITSET, Ordering::Release);
                WCHAN_SPACE[SINGLE_WAITER_SLOT].store(FUTEX_KERNEL_SPACE_KEY, Ordering::Release);
                prepare_slot_wait(SINGLE_WAITER_SLOT, TEST_UADDR);

                let barrier = std::sync::Barrier::new(CONTENDING_WAKERS);
                let total_woken = core::sync::atomic::AtomicUsize::new(0);
                std::thread::scope(|scope| {
                    for _ in 0..CONTENDING_WAKERS {
                        let b = &barrier;
                        let sum = &total_woken;
                        scope.spawn(move || {
                            b.wait();
                            let w = wake_futex_bitset(
                                TEST_UADDR,
                                FUTEX_KERNEL_SPACE_KEY,
                                1,
                                TEST_BITSET,
                            );
                            sum.fetch_add(w, Ordering::AcqRel);
                        });
                    }
                });

                assert_eq!(
                    total_woken.load(Ordering::Acquire),
                    1,
                    "single waiter was woken != 1 times on iter {iter}"
                );
                assert_eq!(
                    TCB[SINGLE_WAITER_SLOT].state.load(Ordering::Acquire),
                    THREAD_STATE_READY
                );
                assert_eq!(WCHAN_TABLE.0[SINGLE_WAITER_SLOT].load(Ordering::Acquire), 0);
                set_slot_state(SINGLE_WAITER_SLOT, super::super::THREAD_STATE_EMPTY);
            }

            // 2. Two concurrent wakers (max_wake=1 each) racing on 2 waiters must wake BOTH cleanly.
            for iter in 0..DUAL_WAITER_ITERS {
                for slot in [SINGLE_WAITER_SLOT, SECOND_WAITER_SLOT] {
                    WCHAN_BITSET[slot].store(TEST_BITSET, Ordering::Release);
                    WCHAN_SPACE[slot].store(FUTEX_KERNEL_SPACE_KEY, Ordering::Release);
                    prepare_slot_wait(slot, TEST_UADDR);
                }

                let barrier = std::sync::Barrier::new(2);
                let total_woken = core::sync::atomic::AtomicUsize::new(0);
                std::thread::scope(|scope| {
                    for _ in 0..2 {
                        let b = &barrier;
                        let sum = &total_woken;
                        scope.spawn(move || {
                            b.wait();
                            let w = wake_futex_bitset(
                                TEST_UADDR,
                                FUTEX_KERNEL_SPACE_KEY,
                                1,
                                TEST_BITSET,
                            );
                            sum.fetch_add(w, Ordering::AcqRel);
                        });
                    }
                });

                assert_eq!(
                    total_woken.load(Ordering::Acquire),
                    2,
                    "two max_wake=1 wakers must wake both waiters on iter {iter}"
                );
                for slot in [SINGLE_WAITER_SLOT, SECOND_WAITER_SLOT] {
                    assert_eq!(TCB[slot].state.load(Ordering::Acquire), THREAD_STATE_READY);
                    assert_eq!(WCHAN_TABLE.0[slot].load(Ordering::Acquire), 0);
                    set_slot_state(slot, super::super::THREAD_STATE_EMPTY);
                }
            }
        }
    }
}
