//! Thread-Local Storage (TLS) and architecture control via SYS_ARCH_PRCTL (158).

use crate::syscall::syscall2;
pub use crate::syscall::{
    ARCH_GET_FS, ARCH_GET_GS, ARCH_GET_GS_ALT, ARCH_SET_FS, ARCH_SET_GS, SYS_ARCH_PRCTL,
};

/// Perform an `arch_prctl` operation.
///
/// # Safety
/// Caller must ensure `addr` is a valid pointer when required by `code`.
pub unsafe fn arch_prctl(code: i64, addr: u64) -> Result<i64, i64> {
    let res = syscall2(SYS_ARCH_PRCTL, code, addr as i64);
    if res < 0 {
        Err(res)
    } else {
        Ok(res)
    }
}

/// Set the `%fs` segment base address for Thread-Local Storage (TLS Variant II).
///
/// # Safety
/// Caller must ensure `base` points to a valid thread control block / TLS area.
pub unsafe fn set_fs_base(base: u64) -> Result<(), i64> {
    arch_prctl(ARCH_SET_FS, base).map(|_| ())
}

/// Get the current `%fs` segment base address.
///
/// # Safety
/// Memory at stack or heap must be writable to receive the 8-byte pointer.
pub unsafe fn get_fs_base() -> Result<u64, i64> {
    let mut fs: u64 = 0;
    arch_prctl(ARCH_GET_FS, (&raw mut fs) as u64).map(|_| fs)
}

/// Set the `%gs` segment base address.
///
/// # Safety
/// Caller must ensure `base` points to valid memory.
pub unsafe fn set_gs_base(base: u64) -> Result<(), i64> {
    arch_prctl(ARCH_SET_GS, base).map(|_| ())
}

/// Get the current `%gs` segment base address.
///
/// # Safety
/// Memory at stack or heap must be writable to receive the 8-byte pointer.
pub unsafe fn get_gs_base() -> Result<u64, i64> {
    let mut gs: u64 = 0;
    arch_prctl(ARCH_GET_GS, (&raw mut gs) as u64).map(|_| gs)
}

/// Raw C-ABI wrapper for `arch_prctl`.
///
/// # Safety
/// `addr` must satisfy the pointer/address contract of the requested `arch_prctl` `code`.
#[no_mangle]
pub unsafe extern "C" fn hr_user_arch_prctl(code: i64, addr: i64) -> i64 {
    syscall2(SYS_ARCH_PRCTL, code, addr)
}

/// Raw C-ABI wrapper to set `%fs` base address.
///
/// # Safety
/// `addr` must point to a valid TLS / thread control block region for the calling thread.
#[no_mangle]
pub unsafe extern "C" fn hr_user_set_fs_base(addr: i64) -> i64 {
    syscall2(SYS_ARCH_PRCTL, ARCH_SET_FS, addr)
}

/// Raw C-ABI wrapper to get `%fs` base address.
///
/// # Safety
/// `out_ptr` must be null or point to a writable, aligned `u64` memory location.
#[no_mangle]
pub unsafe extern "C" fn hr_user_get_fs_base(out_ptr: *mut u64) -> i64 {
    if out_ptr.is_null() {
        return -14; // EFAULT
    }
    syscall2(SYS_ARCH_PRCTL, ARCH_GET_FS, out_ptr as i64)
}
