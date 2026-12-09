//! C++ operator new/delete, ABI/RTTI, and misc C++ runtime stubs.
//!
//! These provide all the C++ language-level symbols that Servo's static library
//! references from libstdc++/libc++abi. In bare-metal, we forward allocations
//! to the bump allocator and stub out RTTI / exception throwing with halts.

// ==========================================================================
// operator new / delete
// ==========================================================================

/// `operator new(unsigned long)` — mangled `_Znwm`
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Znwm")]
pub unsafe extern "C" fn c_abi_znwm(size: usize) -> *mut u8 {
    let ptr = crate::memory::bump_alloc(size, 16);
    if ptr.is_null() {
        crate::serial_log(b"operator new: out of memory -- halting");
        crate::cpu_halt();
    }
    ptr
}

/// `operator new[](unsigned long)` — mangled `_Znam`
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Znam")]
pub unsafe extern "C" fn c_abi_znam(size: usize) -> *mut u8 {
    c_abi_znwm(size)
}

/// `operator new(unsigned long, std::nothrow_t const&)` — mangled `_ZnwmRKSt9nothrow_t`
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "_ZnwmRKSt9nothrow_t")]
pub unsafe extern "C" fn c_abi_znwm_rk_st9nothrow_t(size: usize, _nothrow: *const u8) -> *mut u8 {
    crate::memory::bump_alloc(size, 16)
}

/// `operator delete(void*)` — mangled `_ZdlPv`
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_ZdlPv")]
pub unsafe extern "C" fn c_abi_zdl_pv(ptr: *mut u8) {
    crate::memory::freelist_free(ptr);
}

/// `operator delete[](void*)` — mangled `_ZdaPv`
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_ZdaPv")]
pub unsafe extern "C" fn c_abi_zda_pv(ptr: *mut u8) {
    crate::memory::freelist_free(ptr);
}

/// `operator delete(void*, unsigned long)` — mangled `_ZdlPvm`
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_ZdlPvm")]
pub unsafe extern "C" fn c_abi_zdl_pvm(ptr: *mut u8, _size: usize) {
    crate::memory::freelist_free(ptr);
}

// ==========================================================================
// C++ ABI: pure virtual, bad_typeid, dynamic_cast, terminate
// ==========================================================================

/// `__cxa_pure_virtual` — called when a pure virtual function is invoked.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_pure_virtual() -> ! {
    crate::serial_log(b"__cxa_pure_virtual called -- halting");
    crate::cpu_halt();
}

/// `__cxa_bad_typeid` — called for bad typeid.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_bad_typeid() -> ! {
    crate::serial_log(b"__cxa_bad_typeid called -- halting");
    crate::cpu_halt();
}

/// `__dynamic_cast` — runtime dynamic_cast. No RTTI in bare-metal, return null.
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __dynamic_cast(
    _src_ptr: *const u8,
    _src_type: *const u8,
    _dst_type: *const u8,
    _src2dst_offset: isize,
) -> *const u8 {
    core::ptr::null()
}

/// `std::terminate()` — mangled `_ZSt9terminatev`
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "_ZSt9terminatev")]
pub unsafe extern "C" fn c_abi_z_st9terminatev() -> ! {
    crate::serial_log(b"std::terminate() called -- halting");
    crate::cpu_halt();
}

// ==========================================================================
// std::bad_alloc and std::runtime_error stubs
// ==========================================================================

/// `std::bad_alloc::what() const` — mangled `_ZNKSt9bad_alloc4whatEv`
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "_ZNKSt9bad_alloc4whatEv")]
pub unsafe extern "C" fn c_abi_znk_st9bad_alloc4what_ev(_this: *const u8) -> *const u8 {
    c"std::bad_alloc".as_ptr().cast::<u8>()
}

/// `std::runtime_error::runtime_error(char const*)` — mangled `_ZNSt13runtime_errorC1EPKc`
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "_ZNSt13runtime_errorC1EPKc")]
pub unsafe extern "C" fn c_abi_zn_st13runtime_error_c1_ep_kc(_this: *mut u8, _msg: *const u8) {
    // No-op: we don't actually construct anything.
}

static RUNTIME_ERROR_WHAT: &[u8] = b"runtime_error\0";

/// `std::runtime_error::what() const` — mangled `_ZNKSt13runtime_error4whatEv`
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "_ZNKSt13runtime_error4whatEv")]
pub unsafe extern "C" fn c_abi_znk_st13runtime_error4what_ev(_this: *const u8) -> *const u8 {
    RUNTIME_ERROR_WHAT.as_ptr()
}

// ==========================================================================
// RTTI vtables — static arrays of null pointers
// ==========================================================================

/// Helper: a Sync wrapper for a static array of null pointers.
#[repr(C)]
pub struct SyncVtable([*const u8; 8]);
unsafe impl Sync for SyncVtable {}

/// `vtable for __cxxabiv1::__class_type_info`
#[export_name = "_ZTVN10__cxxabiv117__class_type_infoE"]
pub static VTABLE_CLASS_TYPE_INFO: SyncVtable = SyncVtable([core::ptr::null(); 8]);

/// `vtable for __cxxabiv1::__si_class_type_info`
#[export_name = "_ZTVN10__cxxabiv120__si_class_type_infoE"]
pub static VTABLE_SI_CLASS_TYPE_INFO: SyncVtable = SyncVtable([core::ptr::null(); 8]);

/// `vtable for __cxxabiv1::__vmi_class_type_info`
#[export_name = "_ZTVN10__cxxabiv121__vmi_class_type_infoE"]
pub static VTABLE_VMI_CLASS_TYPE_INFO: SyncVtable = SyncVtable([core::ptr::null(); 8]);

/// `vtable for std::bad_alloc`
#[export_name = "_ZTVSt9bad_alloc"]
pub static VTABLE_BAD_ALLOC: SyncVtable = SyncVtable([core::ptr::null(); 8]);

// ==========================================================================
// std::__throw_* functions — all halt the system
// ==========================================================================

/// `std::__throw_bad_alloc()`
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "_ZSt17__throw_bad_allocv")]
pub unsafe extern "C" fn c_abi_z_st17_throw_bad_allocv() -> ! {
    crate::serial_log(b"std::__throw_bad_alloc() -- halting");
    crate::cpu_halt();
}

/// `std::__throw_bad_array_new_length()`
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "_ZSt28__throw_bad_array_new_lengthv")]
pub unsafe extern "C" fn c_abi_z_st28_throw_bad_array_new_lengthv() -> ! {
    crate::serial_log(b"std::__throw_bad_array_new_length() -- halting");
    crate::cpu_halt();
}

/// `__cxa_throw_bad_array_new_length` — C++ ABI: throw on bad array new length.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_throw_bad_array_new_length() -> ! {
    crate::serial_log(b"__cxa_throw_bad_array_new_length -- halting");
    crate::cpu_halt();
}

/// `std::__cxx11::basic_string<char>::_S_copy(char*, char const*, unsigned long)`
/// This is an internal libstdc++ helper that just copies bytes.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[export_name = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_S_copyEPcPKcm"]
pub unsafe extern "C" fn cpp_string_s_copy(dst: *mut u8, src: *const u8, n: usize) {
    if n > 0 && !dst.is_null() && !src.is_null() {
        core::ptr::copy_nonoverlapping(src, dst, n);
    }
}

/// `std::__throw_bad_cast()`
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[export_name = "_ZSt16__throw_bad_castv"]
pub unsafe extern "C" fn cpp_throw_bad_cast() -> ! {
    crate::serial_log(b"std::__throw_bad_cast() -- halting");
    crate::cpu_halt();
}

/// `std::__throw_bad_function_call()`
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "_ZSt25__throw_bad_function_callv")]
pub unsafe extern "C" fn c_abi_z_st25_throw_bad_function_callv() -> ! {
    crate::serial_log(b"std::__throw_bad_function_call() -- halting");
    crate::cpu_halt();
}

/// `std::__throw_length_error(char const*)`
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "_ZSt20__throw_length_errorPKc")]
pub unsafe extern "C" fn c_abi_z_st20_throw_length_error_p_kc(msg: *const u8) -> ! {
    crate::serial_write(b"[libc_stubs] std::__throw_length_error: ");
    if !msg.is_null() {
        crate::serial_write_cstr(msg);
    }
    crate::serial_write(b"\r\n");
    crate::cpu_halt();
}

/// `std::__throw_logic_error(char const*)`
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "_ZSt19__throw_logic_errorPKc")]
pub unsafe extern "C" fn c_abi_z_st19_throw_logic_error_p_kc(msg: *const u8) -> ! {
    crate::serial_write(b"[libc_stubs] std::__throw_logic_error: ");
    if !msg.is_null() {
        crate::serial_write_cstr(msg);
    }
    crate::serial_write(b"\r\n");
    crate::cpu_halt();
}

/// `std::__throw_out_of_range(char const*)`
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZSt20__throw_out_of_rangePKc"]
pub unsafe extern "C" fn cpp_throw_out_of_range(msg: *const u8) -> ! {
    crate::serial_write(b"[libc_stubs] std::__throw_out_of_range: ");
    if !msg.is_null() {
        crate::serial_write_cstr(msg);
    }
    crate::serial_write(b"\r\n");
    crate::cpu_halt();
}

/// `std::__throw_out_of_range_fmt(char const*, ...)`
///
/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[export_name = "_ZSt24__throw_out_of_range_fmtPKcz"]
pub unsafe extern "C" fn cpp_throw_out_of_range_fmt(fmt: *const u8, _args: ...) -> ! {
    crate::serial_write(b"[libc_stubs] std::__throw_out_of_range_fmt: ");
    if !fmt.is_null() {
        crate::serial_write_cstr(fmt);
    }
    crate::serial_write(b"\r\n");
    crate::cpu_halt();
}

// ==========================================================================
// Exception recovery via setjmp/longjmp
// ==========================================================================

/// Per-thread AAPCS64/SysV exception recovery frames (`22 * 8 = 176` bytes covers `x19..x30`,
/// `sp`, and `d8..d15` on `aarch64` as well as `rbx, rsp, rbp, r12..r15, rip` on `x86_64`).
pub static mut EXCEPTION_RECOVERY: [[u64; 22]; crate::pthread::MAX_THREADS] =
    [[0; 22]; crate::pthread::MAX_THREADS];
pub static mut EXCEPTION_RECOVERY_SET: [bool; crate::pthread::MAX_THREADS] =
    [false; crate::pthread::MAX_THREADS];

/// Called before entering code that might throw.
/// Returns 0 on initial call, non-zero when recovered from exception.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_set_exception_recovery() -> u64 {
    let slot = crate::pthread::CURRENT_SLOT;
    EXCEPTION_RECOVERY_SET[slot] = true;
    crate::pthread::thread_setjmp(EXCEPTION_RECOVERY[slot].as_mut_ptr())
}

/// Clear the recovery point after safe passage.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_clear_exception_recovery() {
    let slot = crate::pthread::CURRENT_SLOT;
    EXCEPTION_RECOVERY_SET[slot] = false;
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_throw(
    _thrown_exception: *mut u8,
    _tinfo: *mut u8,
    _dest: *mut u8,
) -> ! {
    crate::serial_log(b"__cxa_throw called -- attempting exception recovery");
    let slot = crate::pthread::CURRENT_SLOT;
    if slot < crate::pthread::MAX_THREADS && EXCEPTION_RECOVERY_SET[slot] {
        EXCEPTION_RECOVERY_SET[slot] = false;
        crate::pthread::thread_longjmp(EXCEPTION_RECOVERY[slot].as_ptr(), 1);
    }
    crate::serial_log(b"__cxa_throw: no recovery handler -- killing thread");
    crate::pthread::hr_kill_current_thread();
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __cxa_rethrow() -> ! {
    __cxa_throw(
        core::ptr::null_mut(),
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
}

// ==========================================================================
// __once_proxy / __once_call / __once_callable — threading no-ops
// ==========================================================================

/// `__once_proxy` — used by std::call_once internals.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __once_proxy() {
    #[cfg(target_arch = "x86_64")]
    {
        let tpoff = once_call_tls_offset();
        let fn_ptr: usize;
        core::arch::asm!(
            "mov {}, fs:[{}]",
            out(reg) fn_ptr,
            in(reg) tpoff,
            options(nostack, readonly)
        );
        crate::serial_write(b"[__once_proxy] tpoff=");
        crate::memory::print_hex_serial(tpoff as u64);
        crate::serial_write(b" fn=");
        crate::memory::print_hex_serial(fn_ptr as u64);
        if fn_ptr != 0 {
            let f: unsafe extern "C" fn() = core::mem::transmute(fn_ptr);
            crate::serial_write(b" CALLING\r\n");
            f();
        } else {
            crate::serial_write(b" NULL!\r\n");
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn once_call_tls_offset() -> usize {
    let offset: usize;
    core::arch::asm!(
        "lea {}, [_ZSt11__once_call@TPOFF]",
        out(reg) offset,
        options(pure, nomem, nostack)
    );
    offset
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".section .tbss,\"awT\",@nobits",
    ".global _ZSt11__once_call",
    ".type   _ZSt11__once_call, @object",
    ".size   _ZSt11__once_call, 8",
    "_ZSt11__once_call:",
    ".zero 8",
    ".global _ZSt15__once_callable",
    ".type   _ZSt15__once_callable, @object",
    ".size   _ZSt15__once_callable, 8",
    "_ZSt15__once_callable:",
    ".zero 8",
);

// ==========================================================================
// Additional unwind stubs
// ==========================================================================

/// `_Unwind_FindEnclosingFunction` — return null (no debug info in bare-metal).
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_FindEnclosingFunction")]
pub unsafe extern "C" fn c_abi_unwind_find_enclosing_function(_pc: *mut u8) -> *mut u8 {
    core::ptr::null_mut()
}

/// `_Unwind_GetCFA` — return 0 (no unwind info).
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "_Unwind_GetCFA")]
pub unsafe extern "C" fn c_abi_unwind_get_cfa(_context: *mut u8) -> usize {
    0
}

// ==========================================================================
// stdio overflow/underflow stubs
// ==========================================================================

/// `__overflow` — called when a FILE* buffer overflows. Returns EOF.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __overflow(_fp: *mut u8, _c: i32) -> i32 {
    -1 // EOF
}

/// `__uflow` — called when a FILE* buffer underflows. Returns EOF.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __uflow(_fp: *mut u8) -> i32 {
    -1 // EOF
}

// ==========================================================================
// Fortified vprintf
// ==========================================================================

/// `__vprintf_chk` — forward format string to serial, return 0.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __vprintf_chk(
    _flag: i32,
    format: *const u8,
    _ap: *mut u8, // va_list
) -> i32 {
    if !format.is_null() {
        crate::serial_write_cstr(format);
    }
    0
}

// ==========================================================================
// Signal stub
// ==========================================================================

/// `__sysv_signal` — return SIG_DFL (0). No signal handling in bare-metal.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __sysv_signal(_sig: i32, _handler: usize) -> usize {
    0 // SIG_DFL
}

static mut UPTIME_INITIALIZED: bool = false;

/// `mozilla::InitializeUptime()` stub — prevents multiple assertion failure.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "_ZN7mozilla16InitializeUptimeEv")]
pub unsafe extern "C" fn c_abi_zn7mozilla16_initialize_uptime_ev() {
    if UPTIME_INITIALIZED {
        return;
    }
    UPTIME_INITIALIZED = true;
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "__wrap__ZN7mozilla16InitializeUptimeEv")]
pub unsafe extern "C" fn c_abi_wrap_zn7mozilla16_initialize_uptime_ev() {
    if UPTIME_INITIALIZED {
        return;
    }
    UPTIME_INITIALIZED = true;
}
