//! Extra POSIX stubs that don't fit neatly into the other modules.

use crate::errno_impl::*;

// ==========================================================================
// lldiv
// ==========================================================================

/// C-compatible lldiv_t return type.
#[repr(C)]
pub struct lldiv_t {
    pub quot: i64,
    pub rem: i64,
}

/// lldiv — return quotient and remainder for long long division.
/// Returns {0, 0} if denom is 0 to avoid a divide-by-zero fault.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn lldiv(numer: i64, denom: i64) -> lldiv_t {
    if denom == 0 {
        return lldiv_t { quot: 0, rem: 0 };
    }
    lldiv_t {
        quot: numer / denom,
        rem: numer % denom,
    }
}

// ==========================================================================
// capset (Linux capability)
// ==========================================================================

/// capset — not supported on bare-metal.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn capset(_hdrp: *mut u8, _datap: *const u8) -> i32 {
    set_errno_ret(ENOSYS)
}
