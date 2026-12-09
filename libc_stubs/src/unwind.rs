//! Unwind stubs for `panic=abort` environment.
//! These are referenced by C++ code in Servo (via ring/aws-lc-rs).

/// _Unwind_Resume: resume unwinding after a catch block.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "__wrap__Unwind_Resume")]
pub unsafe extern "C" fn c_abi_wrap_unwind_resume(_exception_object: *mut u8) -> ! {
    // Capture caller's return address for debugging
    let ret_addr: usize;
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!(
        "mov {}, [rsp]",
        out(reg) ret_addr,
        options(nomem, nostack)
    );
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!(
        "mov {}, lr",
        out(reg) ret_addr,
        options(nomem, nostack)
    );
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        ret_addr = 0;
    }
    crate::serial_write(b"[libc_stubs] _Unwind_Resume: cannot unwind in bare-metal\r\n");
    crate::serial_write(b"[libc_stubs]  caller=0x");
    crate::memory::print_hex_serial(ret_addr as u64);
    crate::serial_write(b"\r\n");
    // Try exception recovery (longjmp) if set up by the thread
    let slot = crate::pthread::CURRENT_SLOT;
    if slot < 64 && crate::cpp_stubs::EXCEPTION_RECOVERY_SET[slot] {
        crate::serial_log(b" -- recovering via longjmp");
        crate::cpp_stubs::EXCEPTION_RECOVERY_SET[slot] = false;
        crate::pthread::thread_longjmp(crate::cpp_stubs::EXCEPTION_RECOVERY[slot].as_ptr(), 1);
    }
    crate::serial_log(b" -- killing thread");
    crate::pthread::hr_kill_current_thread();
}

/// _Unwind_GetIP: get the instruction pointer from an unwind context.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_GetIP")]
pub unsafe extern "C" fn c_abi_unwind_get_ip(_context: *mut u8) -> usize {
    0
}

/// _Unwind_GetLanguageSpecificData: get LSDA from unwind context.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_GetLanguageSpecificData")]
pub unsafe extern "C" fn c_abi_unwind_get_language_specific_data(_context: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// _Unwind_GetRegionStart: get the start of the current region.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_GetRegionStart")]
pub unsafe extern "C" fn c_abi_unwind_get_region_start(_context: *mut u8) -> usize {
    0
}

/// _Unwind_SetGR: set a general register in the unwind context.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_SetGR")]
pub unsafe extern "C" fn c_abi_unwind_set_gr(_context: *mut u8, _index: i32, _value: usize) {
    // No-op
}

/// _Unwind_SetIP: set the instruction pointer in the unwind context.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_SetIP")]
pub unsafe extern "C" fn c_abi_unwind_set_ip(_context: *mut u8, _value: usize) {
    // No-op
}

// ==========================================================================
// 128-bit integer math (compiler-rt builtins — zero u128 `/` or `%` recursion!)
// ==========================================================================

/// Pure shift-subtract unsigned 128-bit division/remainder returning `(quotient, remainder)`.
/// Never emits recursive `__udivti3` / `__umodti3` calls on `x86_64` or `aarch64`.
#[inline]
fn udivmod_u128(n: u128, d: u128) -> (u128, u128) {
    if d == 0 {
        return (0, 0);
    }
    if n < d {
        return (0, n);
    }
    if (n | d) <= (u64::MAX as u128) {
        let n64 = n as u64;
        let d64 = d as u64;
        return ((n64 / d64) as u128, (n64 % d64) as u128);
    }
    let shift = d.leading_zeros().saturating_sub(n.leading_zeros());
    let mut divisor = d << shift;
    let mut rem = n;
    let mut quot = 0u128;
    let mut bit = 1u128 << shift;
    loop {
        if rem >= divisor {
            rem -= divisor;
            quot |= bit;
        }
        bit >>= 1;
        if bit == 0 {
            break;
        }
        divisor >>= 1;
    }
    (quot, rem)
}

/// __divti3: signed 128-bit division (overflow-safe on `(i128::MIN, -1)`).
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __divti3(a: i128, b: i128) -> i128 {
    if b == 0 {
        crate::serial_log(b"__divti3: division by zero");
        return 0;
    }
    if a == i128::MIN && b == -1 {
        return i128::MIN;
    }
    let neg = (a < 0) ^ (b < 0);
    let (q, _) = udivmod_u128(a.unsigned_abs(), b.unsigned_abs());
    if neg {
        (q as i128).wrapping_neg()
    } else {
        q as i128
    }
}

/// __modti3: signed 128-bit modulo (overflow-safe on `(i128::MIN, -1)`).
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __modti3(a: i128, b: i128) -> i128 {
    if b == 0 {
        crate::serial_log(b"__modti3: division by zero");
        return 0;
    }
    if a == i128::MIN && b == -1 {
        return 0;
    }
    let (_, r) = udivmod_u128(a.unsigned_abs(), b.unsigned_abs());
    if a < 0 {
        (r as i128).wrapping_neg()
    } else {
        r as i128
    }
}

/// __udivti3: unsigned 128-bit division.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __udivti3(a: u128, b: u128) -> u128 {
    if b == 0 {
        crate::serial_log(b"__udivti3: division by zero");
        return 0;
    }
    udivmod_u128(a, b).0
}

/// __umodti3: unsigned 128-bit modulo.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __umodti3(a: u128, b: u128) -> u128 {
    if b == 0 {
        crate::serial_log(b"__umodti3: division by zero");
        return 0;
    }
    udivmod_u128(a, b).1
}

/// __popcountdi2: 64-bit population count.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __popcountdi2(a: u64) -> i32 {
    a.count_ones() as i32
}

/// __popcountsi2: 32-bit population count.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __popcountsi2(a: u32) -> i32 {
    a.count_ones() as i32
}

/// __popcountti2: 128-bit population count.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __popcountti2(a: u128) -> i32 {
    a.count_ones() as i32
}

/// __clzdi2: 64-bit count leading zeros.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __clzdi2(a: u64) -> i32 {
    a.leading_zeros() as i32
}

/// __clzsi2: 32-bit count leading zeros.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __clzsi2(a: u32) -> i32 {
    a.leading_zeros() as i32
}

/// __ctzdi2: 64-bit count trailing zeros.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __ctzdi2(a: u64) -> i32 {
    a.trailing_zeros() as i32
}

/// __ctzsi2: 32-bit count trailing zeros.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __ctzsi2(a: u32) -> i32 {
    a.trailing_zeros() as i32
}

// ==========================================================================
// Additional unwind stubs needed by Servo/libgcc_eh
// ==========================================================================

/// _Unwind_Backtrace: walk stack frames.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "_Unwind_Backtrace")]
pub unsafe extern "C" fn c_abi_unwind_backtrace(
    _trace_fn: *const u8,
    _trace_argument: *mut u8,
) -> i32 {
    5 // _URC_END_OF_STACK
}

/// _Unwind_DeleteException: free an exception object.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_DeleteException")]
pub unsafe extern "C" fn c_abi_unwind_delete_exception(_exception_object: *mut u8) {
    // No-op
}

/// _Unwind_GetDataRelBase: get base for data-relative addressing.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_GetDataRelBase")]
pub unsafe extern "C" fn c_abi_unwind_get_data_rel_base(_context: *mut u8) -> usize {
    0
}

/// _Unwind_GetIPInfo: get IP with additional info.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_GetIPInfo")]
pub unsafe extern "C" fn c_abi_unwind_get_ip_info(
    _context: *mut u8,
    ip_before_insn: *mut i32,
) -> usize {
    if !ip_before_insn.is_null() {
        *ip_before_insn = 0;
    }
    0
}

/// _Unwind_GetTextRelBase: get base for text-relative addressing.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_GetTextRelBase")]
pub unsafe extern "C" fn c_abi_unwind_get_text_rel_base(_context: *mut u8) -> usize {
    0
}

/// _Unwind_RaiseException: start unwinding.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "__wrap__Unwind_RaiseException")]
pub unsafe extern "C" fn c_abi_wrap_unwind_raise_exception(_exception_object: *mut u8) -> i32 {
    crate::serial_log(b"_Unwind_RaiseException: cannot unwind");
    // Try exception recovery (longjmp) if set up by the thread
    let slot = crate::pthread::CURRENT_SLOT;
    if slot < 64 && crate::cpp_stubs::EXCEPTION_RECOVERY_SET[slot] {
        crate::serial_log(b" -- recovering via longjmp");
        crate::cpp_stubs::EXCEPTION_RECOVERY_SET[slot] = false;
        crate::pthread::thread_longjmp(crate::cpp_stubs::EXCEPTION_RECOVERY[slot].as_ptr(), 1);
    }
    crate::serial_log(b" -- killing thread");
    crate::pthread::hr_kill_current_thread();
}

// ==========================================================================
// 128-bit float addition (compiler-rt)
// ==========================================================================

/// __addtf3: 128-bit (quad-precision) float addition.
/// Stubbed to return 0 — quad-precision is not used in practice.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __addtf3(_a: u128, _b: u128) -> u128 {
    0
}

#[cfg(test)]
mod udivti3_tests {
    use super::{__divti3, __modti3, __udivti3, __umodti3, udivmod_u128};

    #[test]
    fn udivmod_u128_large_and_edge_cases() {
        let big: u128 = (1u128 << 100) + 123_456_789_012_345_678_901u128;
        let div: u128 = 62_500_000u128; // QEMU virt CNTFRQ_EL0 (62.5 MHz)
        let (q, r) = udivmod_u128(big, div);
        assert_eq!(q.checked_mul(div).and_then(|v| v.checked_add(r)), Some(big));
        assert!(r < div);
        unsafe {
            assert_eq!(__udivti3(big, div), q);
            assert_eq!(__umodti3(big, div), r);
            assert_eq!(__udivti3(u128::MAX, 1), u128::MAX);
            assert_eq!(__udivti3(u128::MAX, u128::MAX), 1);
            assert_eq!(__umodti3(u128::MAX, u128::MAX), 0);
            assert_eq!(__divti3(-(big as i128), div as i128), -(q as i128));
            assert_eq!(__modti3(-(big as i128), div as i128), -(r as i128));
            assert_eq!(__divti3(i128::MIN, -1), i128::MIN);
            assert_eq!(__modti3(i128::MIN, -1), 0);
        }
    }
}
