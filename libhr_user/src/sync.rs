//! Userspace synchronization primitives (mutexes).

use crate::syscall::{syscall0, syscall1, SYS_MUTEX_CREATE, SYS_MUTEX_LOCK, SYS_MUTEX_UNLOCK};

/// Create a new kernel-backed mutex.
///
/// Returns the mutex ID (positive) on success, or a negative error code.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_MUTEX_CREATE` is valid.
#[no_mangle]
pub unsafe extern "C" fn hr_user_mutex_create() -> i64 {
    syscall0(SYS_MUTEX_CREATE)
}

/// Lock a mutex, blocking until acquired.
///
/// Returns 0 on success, or a negative error code.
///
/// # Safety
/// `mutex_id` must identify a valid kernel mutex created via [`hr_user_mutex_create`].
#[no_mangle]
pub unsafe extern "C" fn hr_user_mutex_lock(mutex_id: i64) -> i64 {
    syscall1(SYS_MUTEX_LOCK, mutex_id)
}

/// Unlock a mutex.
///
/// Returns 0 on success, or a negative error code.
///
/// # Safety
/// The calling thread must currently hold `mutex_id`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_mutex_unlock(mutex_id: i64) -> i64 {
    syscall1(SYS_MUTEX_UNLOCK, mutex_id)
}
