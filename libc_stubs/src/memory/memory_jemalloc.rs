//! Linker `--wrap=*` forwarders, `__rust_alloc*` overrides, and `_rjem_*` jemalloc
//! shims routing all allocations to `libc_stubs::memory`'s segregated freelist + arena.

use super::*;
use crate::errno_impl::{EINVAL, ENOMEM};

/// # Safety
/// Allocates `size` bytes from the bare-metal heap; returns null on exhaustion/overflow.
#[no_mangle]
pub unsafe extern "C" fn hr_bump_malloc(size: usize) -> *mut u8 {
    bump_alloc(size, MIN_ALIGN)
}

/// # Safety
/// `align` must be a power of two (clamped to `>= 16`).
#[no_mangle]
pub unsafe extern "C" fn hr_bump_aligned_alloc(size: usize, align: usize) -> *mut u8 {
    bump_alloc(size, align.max(MIN_ALIGN))
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn hr_bump_free(ptr: *mut u8) {
    if !ptr.is_null() {
        freelist_free(ptr);
    }
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn hr_bump_realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    let eff = new_size.max(1);
    if ptr.is_null() {
        return bump_alloc(eff, MIN_ALIGN);
    }
    let old_size = get_block_size(ptr, eff);
    bump_realloc_impl(ptr, old_size, MIN_ALIGN, eff)
}

/// # Safety
/// `ptr` must be null or a live allocation; `align` must be a power of two.
#[no_mangle]
pub unsafe extern "C" fn hr_bump_aligned_realloc(
    ptr: *mut u8,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    let eff = new_size.max(1);
    if ptr.is_null() {
        return bump_alloc(eff, align.max(MIN_ALIGN));
    }
    let old_size = get_block_size(ptr, eff);
    bump_realloc_impl(ptr, old_size, align.max(MIN_ALIGN), eff)
}

/// # Safety
/// Standard C `malloc(size)`; sets `errno = ENOMEM` and returns null on overflow or exhaustion.
pub unsafe extern "C" fn malloc(size: usize) -> *mut u8 {
    let ptr = bump_alloc(size, MIN_ALIGN);
    if ptr.is_null() {
        crate::serial_log(b"[bump] malloc FAIL");
        *crate::__errno_location() = ENOMEM;
    }
    ptr
}

/// # Safety
/// Standard C ABI `void *malloc(size_t size)`.
#[export_name = "malloc"]
pub unsafe extern "C" fn c_abi_malloc(size: usize) -> *mut core::ffi::c_void {
    malloc(size).cast::<core::ffi::c_void>()
}

/// # Safety
/// `ptr` must be null or a pointer previously returned by `malloc`/`calloc`/`realloc`/`memalign`.
pub unsafe extern "C" fn free(ptr: *mut u8) {
    if !ptr.is_null() {
        freelist_free(ptr);
    }
}

/// # Safety
/// Standard C ABI `void free(void *ptr)`.
#[export_name = "free"]
pub unsafe extern "C" fn c_abi_free(ptr: *mut core::ffi::c_void) {
    free(ptr.cast::<u8>());
}

/// # Safety
/// Standard C `calloc(nmemb, size)` with checked multiplication overflow guard.
pub unsafe extern "C" fn calloc(nmemb: usize, size: usize) -> *mut u8 {
    let Some(total) = nmemb.checked_mul(size) else {
        *crate::__errno_location() = ENOMEM;
        return core::ptr::null_mut();
    };
    let ptr = bump_alloc_zeroed(total, MIN_ALIGN);
    if ptr.is_null() {
        *crate::__errno_location() = ENOMEM;
    }
    ptr
}

/// # Safety
/// Standard C ABI `void *calloc(size_t nmemb, size_t size)`.
#[export_name = "calloc"]
pub unsafe extern "C" fn c_abi_calloc(nmemb: usize, size: usize) -> *mut core::ffi::c_void {
    calloc(nmemb, size).cast::<core::ffi::c_void>()
}

/// # Safety
/// `ptr` must be null or a pointer previously returned by `malloc`/`calloc`/`realloc`.
pub unsafe extern "C" fn realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return malloc(new_size);
    }
    let old_size = get_block_size(ptr, new_size);
    let new_ptr = bump_realloc_impl(ptr, old_size, MIN_ALIGN, new_size);
    if new_ptr.is_null() && new_size > 0 {
        *crate::__errno_location() = ENOMEM;
    }
    new_ptr
}

/// # Safety
/// Standard C ABI `void *realloc(void *ptr, size_t new_size)`.
#[export_name = "realloc"]
pub unsafe extern "C" fn c_abi_realloc(
    ptr: *mut core::ffi::c_void,
    new_size: usize,
) -> *mut core::ffi::c_void {
    realloc(ptr.cast::<u8>(), new_size).cast::<core::ffi::c_void>()
}

/// # Safety
/// `memptr` must point to a writable `*mut u8` when non-null.
#[no_mangle]
pub unsafe extern "C" fn posix_memalign(
    memptr: *mut *mut u8,
    alignment: usize,
    size: usize,
) -> i32 {
    if memptr.is_null() {
        return EINVAL;
    }
    if alignment == 0
        || !alignment.is_power_of_two()
        || !alignment.is_multiple_of(core::mem::size_of::<*mut u8>())
    {
        return EINVAL;
    }
    let align = alignment.max(MIN_ALIGN);
    let ptr = bump_alloc(size, align);
    if ptr.is_null() {
        return ENOMEM;
    }
    *memptr = ptr;
    0
}

/// # Safety
/// Standard POSIX/glibc `memalign(alignment, size)` with power-of-two & overflow checks.
#[no_mangle]
pub unsafe extern "C" fn memalign(alignment: usize, size: usize) -> *mut u8 {
    if alignment == 0 || !alignment.is_power_of_two() {
        *crate::__errno_location() = EINVAL;
        return core::ptr::null_mut();
    }
    let mut ptr: *mut u8 = core::ptr::null_mut();
    let ret = posix_memalign(
        &mut ptr,
        alignment.max(core::mem::size_of::<*mut u8>()),
        size,
    );
    if ret != 0 {
        *crate::__errno_location() = ret;
        return core::ptr::null_mut();
    }
    ptr
}

/// # Safety
/// Standard C11 `aligned_alloc(alignment, size)` with power-of-two & overflow checks.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn aligned_alloc(alignment: usize, size: usize) -> *mut u8 {
    memalign(alignment, size)
}

/// # Safety
/// `--wrap=malloc` forwarder; returns null on overflow or arena exhaustion.
#[no_mangle]
pub unsafe extern "C" fn __wrap_malloc(size: usize) -> *mut u8 {
    bump_alloc(size, MIN_ALIGN)
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn __wrap_free(ptr: *mut u8) {
    if !ptr.is_null() {
        freelist_free(ptr);
    }
}

/// # Safety
/// `--wrap=calloc` forwarder with checked multiplication overflow guard.
#[no_mangle]
pub unsafe extern "C" fn __wrap_calloc(nmemb: usize, size: usize) -> *mut u8 {
    let Some(total) = nmemb.checked_mul(size) else {
        *crate::__errno_location() = ENOMEM;
        return core::ptr::null_mut();
    };
    bump_alloc_zeroed(total, MIN_ALIGN)
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn __wrap_realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return bump_alloc(new_size, MIN_ALIGN);
    }
    let old_size = get_block_size(ptr, new_size);
    bump_realloc_impl(ptr, old_size, MIN_ALIGN, new_size)
}

/// # Safety
/// `alignment` must be a non-zero power of two.
#[no_mangle]
pub unsafe extern "C" fn __wrap_memalign(alignment: usize, size: usize) -> *mut u8 {
    if alignment == 0 || !alignment.is_power_of_two() {
        *crate::__errno_location() = EINVAL;
        return core::ptr::null_mut();
    }
    let align = alignment
        .max(core::mem::size_of::<*mut u8>())
        .max(MIN_ALIGN);
    bump_alloc(size, align)
}

/// # Safety
/// `memptr`, when non-null, must point to a writable `*mut u8`.
#[no_mangle]
pub unsafe extern "C" fn __wrap_posix_memalign(
    memptr: *mut *mut u8,
    alignment: usize,
    size: usize,
) -> i32 {
    if memptr.is_null() {
        return EINVAL;
    }
    if alignment == 0
        || !alignment.is_power_of_two()
        || !alignment.is_multiple_of(core::mem::size_of::<*mut u8>())
    {
        return EINVAL;
    }
    let align = alignment.max(MIN_ALIGN);
    let ptr = bump_alloc(size, align);
    if ptr.is_null() {
        return ENOMEM;
    }
    *memptr = ptr;
    0
}

/// # Safety
/// Rust global allocator symbol; `align` must be a power of two.
#[no_mangle]
pub unsafe extern "C" fn __rust_alloc(size: usize, align: usize) -> *mut u8 {
    bump_alloc(size, align.max(MIN_ALIGN))
}

/// # Safety
/// `--wrap=__rust_alloc` forwarder; `align` must be a power of two.
#[no_mangle]
pub unsafe extern "C" fn __wrap___rust_alloc(size: usize, align: usize) -> *mut u8 {
    bump_alloc(size, align.max(MIN_ALIGN))
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn __rust_dealloc(ptr: *mut u8, _size: usize, _align: usize) {
    if !ptr.is_null() {
        freelist_free(ptr);
    }
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn __wrap___rust_dealloc(ptr: *mut u8, _size: usize, _align: usize) {
    if !ptr.is_null() {
        freelist_free(ptr);
    }
}

/// Reallocates a Rust allocation from `(ptr, old_size, align)` to `new_size`.
///
/// # Safety
/// `ptr` must be null or a live allocation with alignment `align`.
#[inline(always)]
pub unsafe fn rust_realloc_impl(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    bump_realloc_impl(ptr, old_size, align.max(MIN_ALIGN), new_size)
}

/// # Safety
/// `ptr` must be null or a live allocation with alignment `align`.
#[no_mangle]
pub unsafe extern "C" fn __rust_realloc(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    rust_realloc_impl(ptr, old_size, align, new_size)
}

/// # Safety
/// `ptr` must be null or a live allocation with alignment `align`.
#[no_mangle]
pub unsafe extern "C" fn __wrap___rust_realloc(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    rust_realloc_impl(ptr, old_size, align, new_size)
}

/// # Safety
/// `ptr` must be null or a live allocation with alignment `align`.
#[no_mangle]
pub unsafe extern "C" fn __wrap__RNvCsdhXEOyz6BCi_7___rustc14___rust_realloc(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    rust_realloc_impl(ptr, old_size, align, new_size)
}

/// # Safety
/// `ptr` must be null or a live allocation with alignment `align`.
#[no_mangle]
pub unsafe extern "C" fn __wrap__RNvCsfLfy6EI15iL_7___rustc14___rust_realloc(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    rust_realloc_impl(ptr, old_size, align, new_size)
}

/// # Safety
/// `ptr` must be null or a live allocation with alignment `align`.
#[no_mangle]
pub unsafe extern "C" fn __wrap__RNvCskileTrvGqWM_7___rustc14___rust_realloc(
    ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    rust_realloc_impl(ptr, old_size, align, new_size)
}

/// # Safety
/// `align` must be a power of two.
#[no_mangle]
pub unsafe extern "C" fn __rust_alloc_zeroed(size: usize, align: usize) -> *mut u8 {
    bump_alloc_zeroed(size, align)
}

/// # Safety
/// `align` must be a power of two.
#[no_mangle]
pub unsafe extern "C" fn __wrap___rust_alloc_zeroed(size: usize, align: usize) -> *mut u8 {
    bump_alloc_zeroed(size, align)
}

/// # Safety
/// Logs OOM diagnostics to serial and halts the CPU without returning.
#[no_mangle]
pub unsafe extern "C" fn __rust_alloc_error_handler(size: usize, align: usize) -> ! {
    crate::serial_write(b"[libc_stubs] [FATAL] rust_alloc_error_handler triggered! size=");
    print_hex_serial(size as u64);
    crate::serial_write(b" align=");
    print_hex_serial(align as u64);
    crate::serial_write(b" bump=");
    print_hex_serial(MMAP_BUMP as u64);
    crate::serial_write(b"\r\n");
    #[cfg(all(not(test), target_arch = "x86_64"))]
    {
        let rsp: usize;
        core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack, preserves_flags));
        let sp = rsp as *const u64;
        for i in 0..16usize {
            let val = *sp.add(i);
            if (0x0010_0000..0x0600_0000).contains(&val) {
                crate::serial_write(b"  [oom-stk] ");
                print_hex_serial(val);
                crate::serial_write(b"\r\n");
            }
        }
    }
    crate::cpu_halt();
}

/// # Safety
/// jemalloc `malloc` shim.
#[no_mangle]
pub unsafe extern "C" fn _rjem_malloc(size: usize) -> *mut u8 {
    bump_alloc(size, MIN_ALIGN)
}

/// # Safety
/// jemalloc `calloc` shim.
#[no_mangle]
pub unsafe extern "C" fn _rjem_calloc(num: usize, size: usize) -> *mut u8 {
    __wrap_calloc(num, size)
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn _rjem_realloc(ptr: *mut u8, size: usize) -> *mut u8 {
    __wrap_realloc(ptr, size)
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn _rjem_free(ptr: *mut u8) {
    freelist_free(ptr);
}

/// # Safety
/// `memptr`, when non-null, must point to a writable `*mut u8`.
#[no_mangle]
pub unsafe extern "C" fn _rjem_posix_memalign(
    memptr: *mut *mut u8,
    alignment: usize,
    size: usize,
) -> i32 {
    __wrap_posix_memalign(memptr, alignment, size)
}

/// # Safety
/// `alignment` must be a non-zero power of two.
#[no_mangle]
pub unsafe extern "C" fn _rjem_aligned_alloc(alignment: usize, size: usize) -> *mut u8 {
    __wrap_memalign(alignment, size)
}

/// # Safety
/// `alignment` must be a non-zero power of two.
#[no_mangle]
pub unsafe extern "C" fn _rjem_memalign(alignment: usize, size: usize) -> *mut u8 {
    __wrap_memalign(alignment, size)
}

/// # Safety
/// jemalloc page-aligned `valloc` shim.
#[no_mangle]
pub unsafe extern "C" fn _rjem_valloc(size: usize) -> *mut u8 {
    bump_alloc(size, 4096)
}

/// # Safety
/// jemalloc `mallocx` shim.
#[no_mangle]
pub unsafe extern "C" fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8 {
    let shift = flags & 0x3f;
    let align = if shift > 0 && (shift as u32) < usize::BITS {
        1usize << shift
    } else {
        MIN_ALIGN
    };
    if (flags & 0x40) != 0 {
        bump_alloc_zeroed(size, align)
    } else {
        bump_alloc(size, align)
    }
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn _rjem_rallocx(ptr: *mut u8, size: usize, flags: i32) -> *mut u8 {
    let shift = flags & 0x3f;
    let align = if shift > 0 && (shift as u32) < usize::BITS {
        1usize << shift
    } else {
        MIN_ALIGN
    };
    bump_realloc_impl(ptr, 0, align, size.max(1))
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn _rjem_xallocx(
    ptr: *mut u8,
    size: usize,
    _extra: usize,
    _flags: i32,
) -> usize {
    get_block_size(ptr, size)
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn _rjem_sallocx(ptr: *mut u8, _flags: i32) -> usize {
    get_block_size(ptr, MIN_PAYLOAD)
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn _rjem_dallocx(ptr: *mut u8, _flags: i32) {
    freelist_free(ptr);
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn _rjem_sdallocx(ptr: *mut u8, _size: usize, _flags: i32) {
    freelist_free(ptr);
}

/// # Safety
/// Computes rounded allocation size or `0` on overflow.
#[no_mangle]
pub unsafe extern "C" fn _rjem_nallocx(size: usize, _flags: i32) -> usize {
    let Some(rounded) = round_up_payload_size(size) else {
        return 0;
    };
    rounded
}

/// # Safety
/// `ptr` must be null or a pointer previously allocated by this module.
#[no_mangle]
pub unsafe extern "C" fn _rjem_malloc_usable_size(ptr: *mut u8) -> usize {
    get_block_size(ptr, MIN_PAYLOAD)
}

/// # Safety
/// Safe no-op jemalloc `mallctl` stub returning `0`.
#[no_mangle]
pub unsafe extern "C" fn _rjem_mallctl(
    _name: *const i8,
    _oldp: *mut u8,
    _oldlenp: *mut usize,
    _newp: *mut u8,
    _newlen: usize,
) -> i32 {
    0
}

/// # Safety
/// Safe no-op jemalloc `mallctlnametomib` stub returning `0`.
#[no_mangle]
pub unsafe extern "C" fn _rjem_mallctlnametomib(
    _name: *const i8,
    _mibp: *mut usize,
    _miblenp: *mut usize,
) -> i32 {
    0
}

/// # Safety
/// Safe no-op jemalloc `mallctlbymib` stub returning `0`.
#[no_mangle]
pub unsafe extern "C" fn _rjem_mallctlbymib(
    _mib: *const usize,
    _miblen: usize,
    _oldp: *mut u8,
    _oldlenp: *mut usize,
    _newp: *mut u8,
    _newlen: usize,
) -> i32 {
    0
}
