//! POSIX condition variables (`pthread_cond_*`), `pthread_once`, `pthread_barrier_*`,
//! and unnamed semaphores (`sem_*`) with race-free wait-channel coordination.

use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use super::*;

pub const PTHREAD_BARRIER_SERIAL_THREAD: i32 = -1;

const COND_ATTR_CLOCK_MAGIC: u16 = 0x434B;

#[repr(C, align(8))]
pub struct PthreadCond {
    pub seq: AtomicU32,
    pub clock_id: AtomicI32,
    pub padding: [u8; 40], // 48 bytes total (matches glibc/musl pthread_cond_t)
}

#[repr(C, align(8))]
pub struct PthreadBarrier {
    pub threshold: AtomicU32,
    pub arrived: AtomicU32,
    pub generation: AtomicU32,
    pub padding: [u8; 20], // 32 bytes total (matches glibc x86_64 pthread_barrier_t)
}

#[repr(C, align(8))]
pub struct PosixSem {
    pub value: AtomicU32,
    pub padding: [u8; 28], // 32 bytes total (matches glibc x86_64 sem_t)
}

const _: () = {
    assert!(core::mem::size_of::<PthreadCond>() == 48);
    assert!(core::mem::size_of::<PthreadBarrier>() == 32);
    assert!(core::mem::size_of::<PosixSem>() == 32);
};

/// # Safety
/// `cond`, when non-null, must point to an 8-byte-aligned 48-byte `PthreadCond`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_cond_init(cond: *mut u8, attr: *const u8) -> i32 {
    if !cond.is_null() {
        let c = cond as *const PthreadCond;
        (*c).seq.store(0, Ordering::Release);
        let clk = if !attr.is_null() {
            let raw = core::ptr::read_unaligned(attr as *const u32);
            if (raw >> 16) as u16 == COND_ATTR_CLOCK_MAGIC {
                (raw & 0xFFFF) as i32
            } else {
                0
            }
        } else {
            0
        };
        (*c).clock_id.store(clk, Ordering::Release);
    }
    0
}

/// # Safety
/// `_cond` may be null or a valid `PthreadCond` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_cond_destroy(_cond: *mut u8) -> i32 {
    0
}

/// Increments the condition sequence counter and wakes one waiter on `cond`.
///
/// # Safety
/// `cond`, when non-null, must point to an 8-byte-aligned 48-byte `PthreadCond`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_cond_signal(cond: *mut u8) -> i32 {
    if cond.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let c = cond as *const PthreadCond;
    (*c).seq.fetch_add(1, Ordering::SeqCst);
    wake_channel_one(cond as u64);
    0
}

/// Increments the condition sequence counter and wakes all waiters on `cond`.
///
/// # Safety
/// `cond`, when non-null, must point to an 8-byte-aligned 48-byte `PthreadCond`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_cond_broadcast(cond: *mut u8) -> i32 {
    if cond.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let c = cond as *const PthreadCond;
    (*c).seq.fetch_add(1, Ordering::SeqCst);
    wake_channel_all(cond as u64);
    0
}

/// Atomically arms `cond` wait state before unlocking `mutex` and checks sequence progress.
///
/// # Safety
/// `cond` and `mutex`, when non-null, must point to valid `PthreadCond` and `PthreadMutex` instances.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_cond_wait(cond: *mut u8, mutex: *mut u8) -> i32 {
    if cond.is_null() || mutex.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let c = cond as *const PthreadCond;
    let start_seq = (*c).seq.load(Ordering::Acquire);
    let slot = CURRENT_SLOT;
    prepare_slot_wait(slot, cond as u64);
    let unlock_rc = pthread_mutex_unlock(mutex);
    debug_assert_eq!(unlock_rc, 0);
    if (*c).seq.load(Ordering::SeqCst) == start_seq {
        schedule();
    }
    clear_slot_wait(slot);
    let lock_rc = pthread_mutex_lock(mutex);
    debug_assert_eq!(lock_rc, 0);
    0
}

/// Waits on `cond` until signaled or until absolute deadline `abstime` expires (`ETIMEDOUT`),
/// always re-acquiring `mutex` before returning.
///
/// # Safety
/// `cond`, `mutex`, and `abstime` (when non-null) must point to valid `PthreadCond`, `PthreadMutex`, and `Timespec`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_cond_timedwait(
    cond: *mut u8,
    mutex: *mut u8,
    abstime: *const u8,
) -> i32 {
    if cond.is_null() || mutex.is_null() {
        return crate::errno_impl::EINVAL;
    }
    if abstime.is_null() {
        return pthread_cond_wait(cond, mutex);
    }
    let ts_sz = core::mem::size_of::<crate::time::Timespec>() as u64;
    if !crate::process::access_ok_read(abstime as u64, ts_sz) {
        return crate::errno_impl::EINVAL;
    }
    let abs_ts = core::ptr::read_unaligned(abstime as *const crate::time::Timespec);
    let Ok(deadline_ns) = super::pthread_futex::timespec_to_nanos_checked(&abs_ts) else {
        return crate::errno_impl::EINVAL;
    };
    let c = cond as *const PthreadCond;
    let clk = match (*c).clock_id.load(Ordering::Acquire) {
        1 | 4 => 1,
        _ => 0,
    };
    let start_seq = (*c).seq.load(Ordering::Acquire);
    let unlock_rc = pthread_mutex_unlock(mutex);
    debug_assert_eq!(unlock_rc, 0);

    let slot = CURRENT_SLOT.min(MAX_THREADS - 1);
    let mut rc = 0;
    let mut spins = 0u32;
    const MAX_COND_TIMED_SPINS: u32 = 2_000_000;
    loop {
        if (*c).seq.load(Ordering::Acquire) != start_seq {
            break;
        }
        if abs_ts.tv_sec < 0
            || super::pthread_futex::read_clock_nanos(clk) >= deadline_ns
            || spins >= MAX_COND_TIMED_SPINS
        {
            rc = crate::errno_impl::ETIMEDOUT;
            break;
        }
        prepare_slot_wait(slot, cond as u64);
        if (*c).seq.load(Ordering::SeqCst) == start_seq
            && super::pthread_futex::read_clock_nanos(clk) < deadline_ns
        {
            schedule();
        }
        clear_slot_wait(slot);
        spins += 1;
    }
    let lock_rc = pthread_mutex_lock(mutex);
    debug_assert_eq!(lock_rc, 0);
    if (*c).seq.load(Ordering::Acquire) != start_seq {
        0
    } else {
        rc
    }
}

/// # Safety
/// `attr`, when non-null, must point to a 4-byte writable `pthread_condattr_t`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_condattr_init(attr: *mut u8) -> i32 {
    if !attr.is_null() {
        core::ptr::write_unaligned(attr as *mut u32, (COND_ATTR_CLOCK_MAGIC as u32) << 16);
    }
    0
}

/// # Safety
/// `_attr` may be null or a `pthread_condattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_condattr_destroy(_attr: *mut u8) -> i32 {
    0
}

/// # Safety
/// `attr`, when non-null, must point to a 4-byte writable `pthread_condattr_t`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_condattr_setclock(attr: *mut u8, clock_id: i32) -> i32 {
    if attr.is_null() || (clock_id != 0 && clock_id != 1 && clock_id != 4) {
        return crate::errno_impl::EINVAL;
    }
    let encoded = ((COND_ATTR_CLOCK_MAGIC as u32) << 16) | ((clock_id as u32) & 0xFFFF);
    core::ptr::write_unaligned(attr as *mut u32, encoded);
    0
}

/// Executes `init_routine` exactly once across concurrent callers with wait-channel wakeup.
///
/// # Safety
/// `once_control`, when non-null, must point to a 4-byte-aligned `i32` initialized to `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_once(
    once_control: *mut i32,
    init_routine: unsafe extern "C" fn(),
) -> i32 {
    if once_control.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let ctrl = &*(once_control as *const AtomicI32);
    loop {
        match ctrl.load(Ordering::Acquire) {
            2 => return 0,
            1 => {
                let slot = CURRENT_SLOT;
                prepare_slot_wait(slot, once_control as u64);
                if ctrl.load(Ordering::SeqCst) == 1 {
                    schedule();
                }
                clear_slot_wait(slot);
            }
            0 => match ctrl.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_prev) => {
                    init_routine();
                    ctrl.store(2, Ordering::SeqCst);
                    wake_channel_all(once_control as u64);
                    return 0;
                }
                Err(_raced) => core::hint::spin_loop(),
            },
            _ => return 0,
        }
    }
}

/// Initializes a 32-byte `pthread_barrier_t` for `count >= 1` participants.
///
/// # Safety
/// `barrier`, when non-null, must point to an 8-byte-aligned 32-byte `PthreadBarrier`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_barrier_init(
    barrier: *mut u8,
    _attr: *const u8,
    count: u32,
) -> i32 {
    if barrier.is_null() || count == 0 {
        return crate::errno_impl::EINVAL;
    }
    let b = barrier as *const PthreadBarrier;
    (*b).threshold.store(count, Ordering::Relaxed);
    (*b).arrived.store(0, Ordering::Relaxed);
    (*b).generation.store(0, Ordering::Release);
    0
}

/// # Safety
/// `barrier` must be null or a valid uncontended `PthreadBarrier`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_barrier_destroy(barrier: *mut u8) -> i32 {
    if barrier.is_null() {
        return crate::errno_impl::EINVAL;
    }
    0
}

/// Waits at `barrier` until `threshold` threads arrive, returning `PTHREAD_BARRIER_SERIAL_THREAD` to one participant.
///
/// # Safety
/// `barrier`, when non-null, must point to an initialized `PthreadBarrier`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_barrier_wait(barrier: *mut u8) -> i32 {
    if barrier.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let b = barrier as *const PthreadBarrier;
    let thresh = (*b).threshold.load(Ordering::Acquire);
    if thresh <= 1 {
        return PTHREAD_BARRIER_SERIAL_THREAD;
    }
    let gen = (*b).generation.load(Ordering::Acquire);
    let idx = (*b).arrived.fetch_add(1, Ordering::AcqRel) + 1;
    if idx == thresh {
        (*b).arrived.store(0, Ordering::Release);
        (*b).generation.fetch_add(1, Ordering::SeqCst);
        wake_channel_all(barrier as u64);
        return PTHREAD_BARRIER_SERIAL_THREAD;
    }
    while (*b).generation.load(Ordering::Acquire) == gen {
        let slot = CURRENT_SLOT;
        prepare_slot_wait(slot, barrier as u64);
        if (*b).generation.load(Ordering::SeqCst) == gen {
            schedule();
        }
        clear_slot_wait(slot);
    }
    0
}

/// Initializes an unnamed POSIX semaphore (`sem_t`) to `value`.
///
/// # Safety
/// `sem`, when non-null, must point to an 8-byte-aligned 32-byte `PosixSem`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sem_init(sem: *mut u8, _pshared: i32, value: u32) -> i32 {
    if sem.is_null() {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL);
    }
    let s = sem as *const PosixSem;
    (*s).value.store(value, Ordering::Release);
    0
}

/// # Safety
/// `sem` must be null or a valid `PosixSem`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sem_destroy(sem: *mut u8) -> i32 {
    if sem.is_null() {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL);
    }
    0
}

/// Decrements `sem`, blocking without lost wakeups while the count is `0`.
///
/// # Safety
/// `sem`, when non-null, must point to an initialized `PosixSem`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sem_wait(sem: *mut u8) -> i32 {
    if sem.is_null() {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL);
    }
    let s = sem as *const PosixSem;
    let mut cur = (*s).value.load(Ordering::Acquire);
    loop {
        if cur > 0 {
            match (*s)
                .value
                .compare_exchange(cur, cur - 1, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_prev) => return 0,
                Err(observed) => cur = observed,
            }
        } else {
            let slot = CURRENT_SLOT;
            prepare_slot_wait(slot, sem as u64);
            cur = (*s).value.load(Ordering::SeqCst);
            if cur > 0 {
                clear_slot_wait(slot);
                continue;
            }
            schedule();
            clear_slot_wait(slot);
            cur = (*s).value.load(Ordering::Acquire);
        }
    }
}

/// Non-blocking `sem_trywait`, returning `-1` (`EAGAIN`) when count is `0`.
///
/// # Safety
/// `sem`, when non-null, must point to an initialized `PosixSem`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sem_trywait(sem: *mut u8) -> i32 {
    if sem.is_null() {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL);
    }
    let s = sem as *const PosixSem;
    let cur = (*s).value.load(Ordering::Acquire);
    if cur > 0 {
        match (*s)
            .value
            .compare_exchange(cur, cur - 1, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_prev) => return 0,
            Err(_contended) => return crate::errno_impl::set_errno_ret(crate::errno_impl::EAGAIN),
        }
    }
    crate::errno_impl::set_errno_ret(crate::errno_impl::EAGAIN)
}

/// Increments `sem` and wakes one blocked waiter.
///
/// # Safety
/// `sem`, when non-null, must point to an initialized `PosixSem`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sem_post(sem: *mut u8) -> i32 {
    if sem.is_null() {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL);
    }
    let s = sem as *const PosixSem;
    let cur = (*s).value.load(Ordering::Acquire);
    if cur == i32::MAX as u32 {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EOVERFLOW);
    }
    (*s).value.fetch_add(1, Ordering::SeqCst);
    wake_channel_one(sem as u64);
    0
}

/// Queries the current semaphore count into `*sval`.
///
/// # Safety
/// `sem` and `sval`, when non-null, must point to a valid `PosixSem` and writable `i32`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sem_getvalue(sem: *mut u8, sval: *mut i32) -> i32 {
    if sem.is_null() || sval.is_null() {
        return crate::errno_impl::set_errno_ret(crate::errno_impl::EINVAL);
    }
    let s = sem as *const PosixSem;
    *sval = (*s).value.load(Ordering::Acquire) as i32;
    0
}

// ==========================================================================
// Thread attributes & stack bounds queries
// ==========================================================================

/// # Safety
/// `attr`, when non-null, must point to `PTHREAD_ATTR_SIZE` (`56`) writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_attr_init(attr: *mut u8) -> i32 {
    if !attr.is_null() {
        core::ptr::write_bytes(attr, 0, PTHREAD_ATTR_SIZE);
    }
    crate::serial_debug_log(b"[pthread_attr_init]\r\n");
    0
}

/// # Safety
/// `_attr` may be null or a `pthread_attr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_attr_destroy(_attr: *mut u8) -> i32 {
    0
}

/// # Safety
/// `_attr` may be null or a `pthread_attr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_attr_setstacksize(_attr: *mut u8, stacksize: usize) -> i32 {
    if crate::is_serial_verbose() {
        crate::serial_write(b"[pthread_attr_setstacksize] size=");
        let mut buf = [0u8; 10];
        let s = crate::format_u32(stacksize as u32, &mut buf);
        crate::serial_write(s);
        crate::serial_write(b"\r\n");
    }
    0
}

/// # Safety
/// Safe C-ABI query returning minimum thread stack size (`65536`).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __pthread_get_minstack(_attr: *const u8) -> usize {
    65536
}

/// # Safety
/// `stacksize`, when non-null, must point to a writable `usize`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_attr_getstacksize(_attr: *const u8, stacksize: *mut usize) -> i32 {
    if !stacksize.is_null() {
        *stacksize = THREAD_STACK_SIZE - STACK_GUARD_SIZE;
    }
    0
}

#[inline]
unsafe fn worker_usable_stack(slot: usize) -> (*mut u8, usize) {
    (
        THREAD_STACKS[slot].0.as_mut_ptr().add(STACK_GUARD_SIZE),
        THREAD_STACK_SIZE - STACK_GUARD_SIZE,
    )
}

#[inline]
const fn main_usable_stack() -> (*mut u8, usize) {
    (
        (MAIN_STACK_BASE + STACK_GUARD_SIZE) as *mut u8,
        MAIN_STACK_SIZE - STACK_GUARD_SIZE,
    )
}

unsafe fn resolve_target_thread_stack(
    thread_val: u64,
    explicit_target: bool,
) -> Option<(*mut u8, usize)> {
    if thread_val != 0 {
        for (slot, tcb) in crate::static_ref(&raw const TCB)
            .iter()
            .enumerate()
            .take(MAX_THREADS)
            .skip(1)
        {
            let matches_fs = tcb.fs_base != 0 && tcb.fs_base == thread_val;
            let matches_tid = tcb.tid != 0 && tcb.tid as u64 == thread_val;
            if matches_fs || matches_tid {
                return Some(worker_usable_stack(slot));
            }
        }
        let matches_main_fs = TCB[0].fs_base != 0 && TCB[0].fs_base == thread_val;
        if matches_main_fs || thread_val == 1 {
            return Some(main_usable_stack());
        }
        let cand_val = thread_val as usize;
        let cand_slot = if (1..MAX_THREADS).contains(&cand_val) {
            Some(cand_val)
        } else if (MAX_THREADS + 1..2 * MAX_THREADS).contains(&cand_val) {
            Some(cand_val - MAX_THREADS)
        } else {
            None
        };
        if let Some(slot) = cand_slot {
            return Some(worker_usable_stack(slot));
        }
    } else if explicit_target {
        return Some(main_usable_stack());
    }
    None
}

/// Queries `(stackaddr, stacksize)` above the 4 KiB `PROT_NONE` guard page for `attr`'s target thread.
///
/// # Safety
/// `attr`, if non-null, must span 16 readable bytes; `stackaddr` and `stacksize`, if non-null, must be writable.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_attr_getstack(
    attr: *const u8,
    stackaddr: *mut *mut u8,
    stacksize: *mut usize,
) -> i32 {
    let (thread_val, explicit_target) = if !attr.is_null() {
        let tv = core::ptr::read_unaligned(attr as *const u64);
        let magic = core::ptr::read_unaligned(attr.add(8) as *const u64);
        (tv, magic == ATTR_HAS_TARGET_MAGIC)
    } else {
        (0, false)
    };

    let mut found_stack = resolve_target_thread_stack(thread_val, explicit_target);

    let rsp = crate::get_sp();
    if found_stack.is_none() {
        let stacks_base = THREAD_STACKS[0].0.as_ptr() as usize;
        let stacks_end = stacks_base + MAX_THREADS * THREAD_STACK_SIZE;
        if rsp >= stacks_base + THREAD_STACK_SIZE && rsp < stacks_end {
            let slot = (rsp - stacks_base) / THREAD_STACK_SIZE;
            found_stack = Some(worker_usable_stack(slot));
        } else if (MAIN_STACK_BASE..MAIN_STACK_TOP).contains(&rsp) {
            found_stack = Some(main_usable_stack());
        }
    }

    let (addr, size) = found_stack.unwrap_or_else(|| {
        let half = THREAD_STACK_SIZE / 2;
        let base = ((rsp.saturating_sub(half) & !4095usize) + STACK_GUARD_SIZE) as *mut u8;
        (base, THREAD_STACK_SIZE - STACK_GUARD_SIZE)
    });

    if !stackaddr.is_null() {
        *stackaddr = addr;
    }
    if !stacksize.is_null() {
        *stacksize = size;
    }
    0
}

/// # Safety
/// `guardsize`, when non-null, must point to a writable `usize`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_attr_getguardsize(_attr: *const u8, guardsize: *mut usize) -> i32 {
    if !guardsize.is_null() {
        *guardsize = STACK_GUARD_SIZE;
    }
    0
}

/// # Safety
/// `attr`, when non-null, must point to `PTHREAD_ATTR_SIZE` (`56`) writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_getattr_np(thread: PthreadT, attr: *mut u8) -> i32 {
    if !attr.is_null() {
        core::ptr::write_bytes(attr, 0, PTHREAD_ATTR_SIZE);
        core::ptr::write_unaligned(attr as *mut u64, thread as u64);
        core::ptr::write_unaligned(attr.add(8) as *mut u64, ATTR_HAS_TARGET_MAGIC);
    }
    0
}
