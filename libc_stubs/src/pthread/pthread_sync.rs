//! Aliasing-free atomic `PthreadMutex`, `PthreadRwlock`, and per-thread TLS key shims.

use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use super::*;

const MUTEX_UNLOCKED: u32 = 0;
const MUTEX_LOCKED_UNCONTENDED: u32 = 1;
const MUTEX_LOCKED_CONTENDED: u32 = 2;

#[repr(C, align(8))]
pub struct PthreadMutex {
    pub lock_state: AtomicU32, // 0 = unlocked, 1 = locked-uncontended, 2 = locked-contended
    pub count: AtomicU32,      // recursion count
    pub owner_slot: AtomicU32, // slot of owning thread (or u32::MAX)
    pub kind: AtomicI32,       // PTHREAD_MUTEX_NORMAL (0), RECURSIVE (1), ERRORCHECK (2)
    pub padding: [u8; 24],     // 40 bytes total (matches glibc/musl pthread_mutex_t)
}

#[repr(C, align(8))]
pub struct PthreadRwlock {
    pub state: AtomicI32,      // 0 = unlocked, >0 = reader count, -1 = writer locked
    pub owner_slot: AtomicU32, // slot of writer (or u32::MAX)
    pub padding: [u8; 48],     // 56 bytes total (matches glibc/musl pthread_rwlock_t)
}

const _: () = {
    assert!(core::mem::size_of::<PthreadMutex>() == 40);
    assert!(core::mem::align_of::<PthreadMutex>() == 8);
    assert!(core::mem::size_of::<PthreadRwlock>() == 56);
    assert!(core::mem::align_of::<PthreadRwlock>() == 8);
};

/// Initializes a 40-byte `pthread_mutex_t` through atomic field stores without `&mut` aliasing.
///
/// # Safety
/// `mutex`, when non-null, must point to an 8-byte-aligned 40-byte `PthreadMutex`; `attr` may be null.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutex_init(mutex: *mut u8, attr: *const u8) -> i32 {
    if mutex.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let m = mutex as *const PthreadMutex;
    let kind = if !attr.is_null() {
        core::ptr::read_unaligned(attr as *const i32)
    } else {
        0
    };
    (*m).count.store(0, Ordering::Relaxed);
    (*m).owner_slot.store(u32::MAX, Ordering::Relaxed);
    (*m).kind.store(kind, Ordering::Relaxed);
    (*m).lock_state.store(0, Ordering::Release);
    0
}

/// Resets a 40-byte `pthread_mutex_t` to the unlocked state.
///
/// # Safety
/// `mutex`, when non-null, must point to an 8-byte-aligned 40-byte `PthreadMutex` not held by other threads.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutex_destroy(mutex: *mut u8) -> i32 {
    if mutex.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let m = mutex as *const PthreadMutex;
    (*m).count.store(0, Ordering::Relaxed);
    (*m).owner_slot.store(u32::MAX, Ordering::Relaxed);
    (*m).lock_state.store(0, Ordering::Release);
    0
}

/// Acquires `mutex` using a 3-state futex protocol (`0=unlocked, 1=locked-uncontended,
/// 2=locked-contended`), arming `prepare_slot_wait` before marking state `2` so concurrent
/// `unlock` + `wake_channel_one` handoffs are never lost.
///
/// # Safety
/// `mutex`, when non-null, must point to an 8-byte-aligned 40-byte `PthreadMutex`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutex_lock(mutex: *mut u8) -> i32 {
    if mutex.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let m = mutex as *const PthreadMutex;
    let cur_slot = CURRENT_SLOT as u32;

    if (*m).lock_state.load(Ordering::Acquire) != MUTEX_UNLOCKED
        && (*m).owner_slot.load(Ordering::Acquire) == cur_slot
    {
        let kind = (*m).kind.load(Ordering::Relaxed);
        if kind == 1 {
            let prev = (*m).count.load(Ordering::Relaxed);
            (*m).count.store(prev.saturating_add(1), Ordering::Release);
            return 0;
        } else if kind == 2 {
            return crate::errno_impl::EDEADLK;
        }
    }

    // Fast path: uncontended 0 -> 1 acquisition.
    match (*m).lock_state.compare_exchange(
        MUTEX_UNLOCKED,
        MUTEX_LOCKED_UNCONTENDED,
        Ordering::Acquire,
        Ordering::Relaxed,
    ) {
        Ok(_prev) => {}
        Err(_observed) => {
            // Contended slow path: register on wait channel BEFORE swapping to `2` so
            // any concurrent unlock's `swap(0, AcqRel)` either sees `2` after our
            // `prepare_slot_wait` or runs before our swap (letting us observe `0` and acquire).
            loop {
                let slot = CURRENT_SLOT;
                prepare_slot_wait(slot, mutex as u64);
                let prev = (*m)
                    .lock_state
                    .swap(MUTEX_LOCKED_CONTENDED, Ordering::AcqRel);
                if prev == MUTEX_UNLOCKED {
                    clear_slot_wait(slot);
                    break;
                }
                schedule();
                clear_slot_wait(slot);
            }
        }
    }

    (*m).owner_slot.store(cur_slot, Ordering::Release);
    (*m).count.store(1, Ordering::Release);
    0
}

/// Releases `mutex`, skipping `wake_channel_one` on the uncontended `1 -> 0` fast path and
/// waking one blocked waiter whenever previous state was `2` (`MUTEX_LOCKED_CONTENDED`).
///
/// # Safety
/// `mutex`, when non-null, must point to an 8-byte-aligned 40-byte `PthreadMutex`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutex_unlock(mutex: *mut u8) -> i32 {
    if mutex.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let m = mutex as *const PthreadMutex;
    let cur_slot = CURRENT_SLOT as u32;

    if (*m).lock_state.load(Ordering::Acquire) == MUTEX_UNLOCKED {
        return 0;
    }
    let owner = (*m).owner_slot.load(Ordering::Acquire);
    if owner == cur_slot || owner == u32::MAX {
        let cnt = (*m).count.load(Ordering::Acquire);
        if cnt > 1 {
            (*m).count.store(cnt - 1, Ordering::Release);
            return 0;
        }
        (*m).count.store(0, Ordering::Release);
        (*m).owner_slot.store(u32::MAX, Ordering::Release);
        let prev = (*m).lock_state.swap(MUTEX_UNLOCKED, Ordering::AcqRel);
        if prev == MUTEX_LOCKED_CONTENDED {
            wake_channel_one(mutex as u64);
        }
    }
    0
}

/// Attempts to acquire `mutex` without blocking, returning `EBUSY` on contention.
///
/// # Safety
/// `mutex`, when non-null, must point to an 8-byte-aligned 40-byte `PthreadMutex`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutex_trylock(mutex: *mut u8) -> i32 {
    if mutex.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let m = mutex as *const PthreadMutex;
    let cur_slot = CURRENT_SLOT as u32;

    if (*m).lock_state.load(Ordering::Acquire) != MUTEX_UNLOCKED {
        if (*m).owner_slot.load(Ordering::Acquire) == cur_slot
            && (*m).kind.load(Ordering::Relaxed) == 1
        {
            let prev = (*m).count.load(Ordering::Relaxed);
            (*m).count.store(prev.saturating_add(1), Ordering::Release);
            return 0;
        }
        return crate::errno_impl::EBUSY;
    }

    match (*m).lock_state.compare_exchange(
        MUTEX_UNLOCKED,
        MUTEX_LOCKED_UNCONTENDED,
        Ordering::Acquire,
        Ordering::Relaxed,
    ) {
        Ok(_prev) => {
            (*m).owner_slot.store(cur_slot, Ordering::Release);
            (*m).count.store(1, Ordering::Release);
            0
        }
        Err(_contended) => crate::errno_impl::EBUSY,
    }
}

/// # Safety
/// `attr`, when non-null, must point to at least 4 writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutexattr_init(attr: *mut u8) -> i32 {
    if !attr.is_null() {
        core::ptr::write_unaligned(attr as *mut i32, 0);
    }
    0
}

/// # Safety
/// `_attr` may be null or a `pthread_mutexattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutexattr_destroy(_attr: *mut u8) -> i32 {
    0
}

/// # Safety
/// `attr`, when non-null, must point to at least 4 writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutexattr_settype(attr: *mut u8, r#type: i32) -> i32 {
    if !attr.is_null() {
        core::ptr::write_unaligned(attr as *mut i32, r#type);
    }
    0
}

/// # Safety
/// `_attr` may be null or a `pthread_mutexattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutexattr_setrobust(_attr: *mut u8, _robust: i32) -> i32 {
    0
}

/// # Safety
/// `_attr` may be null or a `pthread_mutexattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutexattr_setpshared(_attr: *mut u8, _pshared: i32) -> i32 {
    0
}

/// # Safety
/// `_attr` may be null or a `pthread_mutexattr_t` pointer.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_mutexattr_setprotocol(_attr: *mut u8, _protocol: i32) -> i32 {
    0
}

/// Initializes a 56-byte `pthread_rwlock_t` through atomic stores without `&mut` aliasing.
///
/// # Safety
/// `rwlock`, when non-null, must point to an 8-byte-aligned 56-byte `PthreadRwlock`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_rwlock_init(rwlock: *mut u8, _attr: *const u8) -> i32 {
    if rwlock.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let rw = rwlock as *const PthreadRwlock;
    (*rw).owner_slot.store(u32::MAX, Ordering::Relaxed);
    (*rw).state.store(0, Ordering::Release);
    0
}

/// Resets a 56-byte `pthread_rwlock_t` to the unlocked state.
///
/// # Safety
/// `rwlock`, when non-null, must point to an 8-byte-aligned 56-byte `PthreadRwlock`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_rwlock_destroy(rwlock: *mut u8) -> i32 {
    if rwlock.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let rw = rwlock as *const PthreadRwlock;
    (*rw).owner_slot.store(u32::MAX, Ordering::Relaxed);
    (*rw).state.store(0, Ordering::Release);
    0
}

/// Acquires shared read ownership on `rwlock` with race-free wait-channel registration.
///
/// # Safety
/// `rwlock`, when non-null, must point to an 8-byte-aligned 56-byte `PthreadRwlock`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_rwlock_rdlock(rwlock: *mut u8) -> i32 {
    if rwlock.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let rw = rwlock as *const PthreadRwlock;
    let mut s = (*rw).state.load(Ordering::Acquire);
    loop {
        if s >= 0 {
            let Some(next_readers) = s.checked_add(1) else {
                return crate::errno_impl::EAGAIN;
            };
            match (*rw).state.compare_exchange(
                s,
                next_readers,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_prev) => return 0,
                Err(observed) => s = observed,
            }
        } else {
            let slot = CURRENT_SLOT;
            prepare_slot_wait(slot, rwlock as u64);
            s = (*rw).state.load(Ordering::SeqCst);
            if s >= 0 {
                clear_slot_wait(slot);
                continue;
            }
            schedule();
            clear_slot_wait(slot);
            s = (*rw).state.load(Ordering::Acquire);
        }
    }
}

/// Acquires exclusive write ownership on `rwlock` with race-free wait-channel registration.
///
/// # Safety
/// `rwlock`, when non-null, must point to an 8-byte-aligned 56-byte `PthreadRwlock`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_rwlock_wrlock(rwlock: *mut u8) -> i32 {
    if rwlock.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let rw = rwlock as *const PthreadRwlock;
    let cur_slot = CURRENT_SLOT as u32;
    loop {
        match (*rw)
            .state
            .compare_exchange(0, -1, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_prev) => break,
            Err(observed) => {
                if observed == 0 {
                    continue;
                }
                let slot = CURRENT_SLOT;
                prepare_slot_wait(slot, rwlock as u64);
                if (*rw).state.load(Ordering::SeqCst) == 0 {
                    clear_slot_wait(slot);
                    continue;
                }
                schedule();
                clear_slot_wait(slot);
            }
        }
    }
    (*rw).owner_slot.store(cur_slot, Ordering::Release);
    0
}

/// Releases shared read or exclusive write ownership on `rwlock`.
///
/// # Safety
/// `rwlock`, when non-null, must point to an 8-byte-aligned 56-byte `PthreadRwlock`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_rwlock_unlock(rwlock: *mut u8) -> i32 {
    if rwlock.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let rw = rwlock as *const PthreadRwlock;
    let s = (*rw).state.load(Ordering::Acquire);
    if s == -1 {
        (*rw).owner_slot.store(u32::MAX, Ordering::Release);
        (*rw).state.store(0, Ordering::SeqCst);
        wake_channel_all(rwlock as u64);
    } else if s > 0 {
        let prev = (*rw).state.fetch_sub(1, Ordering::SeqCst);
        if prev == 1 {
            wake_channel_all(rwlock as u64);
        }
    }
    0
}

/// Attempts non-blocking read acquisition on `rwlock`.
///
/// # Safety
/// `rwlock`, when non-null, must point to an 8-byte-aligned 56-byte `PthreadRwlock`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_rwlock_tryrdlock(rwlock: *mut u8) -> i32 {
    if rwlock.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let rw = rwlock as *const PthreadRwlock;
    let s = (*rw).state.load(Ordering::Acquire);
    if let Some(next_readers) = (s >= 0).then(|| s.checked_add(1)).flatten() {
        match (*rw)
            .state
            .compare_exchange(s, next_readers, Ordering::Acquire, Ordering::Relaxed)
        {
            Ok(_prev) => return 0,
            Err(_contended) => return crate::errno_impl::EBUSY,
        }
    }
    crate::errno_impl::EBUSY
}

/// Attempts non-blocking write acquisition on `rwlock`.
///
/// # Safety
/// `rwlock`, when non-null, must point to an 8-byte-aligned 56-byte `PthreadRwlock`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_rwlock_trywrlock(rwlock: *mut u8) -> i32 {
    if rwlock.is_null() {
        return crate::errno_impl::EINVAL;
    }
    let rw = rwlock as *const PthreadRwlock;
    match (*rw)
        .state
        .compare_exchange(0, -1, Ordering::Acquire, Ordering::Relaxed)
    {
        Ok(_prev) => {
            (*rw)
                .owner_slot
                .store(CURRENT_SLOT as u32, Ordering::Release);
            0
        }
        Err(_contended) => crate::errno_impl::EBUSY,
    }
}

pub(crate) const MAX_TLS_KEYS: usize = 256;

#[derive(Copy, Clone)]
pub(crate) struct TlsEntry {
    destructor: Option<unsafe extern "C" fn(*mut u8)>,
    in_use: bool,
}

const EMPTY_TLS_ENTRY: TlsEntry = TlsEntry {
    destructor: None,
    in_use: false,
};

pub(crate) static mut TLS_TABLE: [TlsEntry; MAX_TLS_KEYS] = [EMPTY_TLS_ENTRY; MAX_TLS_KEYS];
pub(crate) static mut MAX_USED_TLS_KEY: usize = 1;

/// Allocates a POSIX thread-specific data key (`>= 1`).
///
/// # Safety
/// `key`, when non-null, must point to a writable `u32`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_key_create(
    key: *mut u32,
    destructor: Option<unsafe extern "C" fn(*mut u8)>,
) -> i32 {
    if key.is_null() {
        return crate::errno_impl::EINVAL;
    }
    for (i, entry) in crate::static_mut(&raw mut TLS_TABLE)
        .iter_mut()
        .enumerate()
        .skip(1)
    {
        if !entry.in_use {
            entry.in_use = true;
            entry.destructor = destructor;
            let _dtor = entry.destructor;
            if i + 1 > MAX_USED_TLS_KEY {
                MAX_USED_TLS_KEY = i + 1;
            }
            for tcb in crate::static_mut(&raw mut TCB).iter_mut() {
                if i < 256 {
                    tcb.tls_values[i] = core::ptr::null_mut();
                }
            }
            *key = i as u32;
            return 0;
        }
    }
    EAGAIN
}

/// Releases a thread-specific data key previously allocated by `pthread_key_create`.
///
/// # Safety
/// Modifies `TLS_TABLE` and per-TCB `tls_values`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_key_delete(key: u32) -> i32 {
    let idx = key as usize;
    if idx == 0 || idx >= MAX_TLS_KEYS || !TLS_TABLE[idx].in_use {
        return crate::errno_impl::EINVAL;
    }
    TLS_TABLE[idx].in_use = false;
    TLS_TABLE[idx].destructor = None;
    for tcb in crate::static_mut(&raw mut TCB).iter_mut() {
        if idx < 256 {
            tcb.tls_values[idx] = core::ptr::null_mut();
        }
    }
    0
}

/// Reads the calling thread's value for `key`.
///
/// # Safety
/// Reads `TCB[CURRENT_SLOT].tls_values[key]` when `key` is active.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_getspecific(key: u32) -> *mut u8 {
    let idx = key as usize;
    if idx >= MAX_TLS_KEYS || !TLS_TABLE[idx].in_use {
        return core::ptr::null_mut();
    }
    let slot = CURRENT_SLOT;
    if slot < MAX_THREADS && idx < 256 {
        TCB[slot].tls_values[idx]
    } else {
        core::ptr::null_mut()
    }
}

/// Stores `value` for `key` on the calling thread.
///
/// # Safety
/// Updates `TCB[CURRENT_SLOT].tls_values[key]` when `key` is active.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_setspecific(key: u32, value: *const u8) -> i32 {
    let idx = key as usize;
    if idx >= MAX_TLS_KEYS || !TLS_TABLE[idx].in_use {
        return crate::errno_impl::EINVAL;
    }
    let slot = CURRENT_SLOT;
    if slot < MAX_THREADS && idx < 256 {
        TCB[slot].tls_values[idx] = value as *mut u8;
    }
    0
}

/// # Safety
/// Safe C-ABI `pthread_sigmask` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_sigmask(_how: i32, _set: *const u8, _oldset: *mut u8) -> i32 {
    0
}

/// # Safety
/// `mask`, when non-null and `cpusetsize > 0`, must be writable for `cpusetsize` bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sched_getaffinity(_pid: i32, cpusetsize: usize, mask: *mut u8) -> i32 {
    if !mask.is_null() && cpusetsize > 0 {
        core::ptr::write_bytes(mask, 0, cpusetsize);
        *mask = 1;
    }
    0
}

/// # Safety
/// `mask`, when non-null and `cpusetsize > 0`, must be writable for `cpusetsize` bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_getaffinity_np(
    _thread: PthreadT,
    cpusetsize: usize,
    mask: *mut u8,
) -> i32 {
    sched_getaffinity(0, cpusetsize, mask)
}

/// # Safety
/// `_mask` is not dereferenced; returns `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sched_setaffinity(_pid: i32, _cpusetsize: usize, _mask: *const u8) -> i32 {
    0
}

/// Resolves a General Dynamic ELF TLS address (`tls_index { module_id, offset }`) for both
/// `x86_64` (Variant II) and `aarch64` (Variant I).
///
/// # Safety
/// `ti`, when non-null, must point to a readable `[usize; 2]` `tls_index` pair.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __tls_get_addr(ti: *const [usize; 2]) -> *mut u8 {
    let offset = if !ti.is_null() { (*ti)[1] } else { 0 };
    super::pthread_tls::resolve_tls_get_addr(CURRENT_SLOT, offset)
}

/// # Safety
/// `name`, when non-null, must point to a NUL-terminated C string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_setname_np(_thread: PthreadT, name: *const u8) -> i32 {
    if !name.is_null() && crate::is_serial_verbose() {
        crate::serial_write(b"[pthread] setname: ");
        crate::serial_write_cstr(name);
        crate::serial_write(b"\r\n");
    }
    0
}

/// # Safety
/// `name`, when non-null, must be writable for `len` bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn pthread_getname_np(_thread: u64, name: *mut u8, len: usize) -> i32 {
    if !name.is_null() && len >= 5 {
        *name = b'm';
        *name.add(1) = b'a';
        *name.add(2) = b'i';
        *name.add(3) = b'n';
        *name.add(4) = 0;
    } else if !name.is_null() && len > 0 {
        *name = 0;
    }
    0
}

/// Yields execution to the next runnable cooperative pthread.
///
/// # Safety
/// Must be called from a valid pthread context.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sched_yield() -> i32 {
    schedule();
    0
}
