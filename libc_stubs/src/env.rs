//! Environment variable stubs operating strictly on raw C byte slices (never assuming UTF-8).
//!
//! Backed by a dynamic heap table with pointer-stable NUL-terminated `Box<[u8]>` values so
//! pointers returned by `getenv()` remain valid across table growth, `setenv()`, `unsetenv()`,
//! and `clearenv()` (matching glibc/musl `getenv` pointer lifetime semantics).

use alloc::{boxed::Box, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::errno_impl::{set_errno_ret, EINVAL, ENOMEM};

const MAX_ENV_SCAN: usize = 65_536;

struct EnvEntry {
    key: Vec<u8>,
    /// NUL-terminated heap-allocated value slice; address stays stable across `ENV_TABLE` growth.
    val: Box<[u8]>,
}

static ENV_LOCK: AtomicBool = AtomicBool::new(false);
static mut ENV_TABLE: Vec<EnvEntry> = Vec::new();
/// Retired value buffers kept alive so cached `getenv()` pointers never dangle on overwrite/unset.
static mut RETIRED_ENV_VALS: Vec<Box<[u8]>> = Vec::new();
static mut ENV_CLEARED: bool = false;

struct EnvLockGuard;

impl EnvLockGuard {
    #[inline]
    fn acquire() -> Self {
        while ENV_LOCK.load(Ordering::Relaxed) || ENV_LOCK.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for EnvLockGuard {
    #[inline]
    fn drop(&mut self) {
        ENV_LOCK.store(false, Ordering::Release);
    }
}

fn try_alloc_nul_boxed(src: &[u8]) -> Option<Box<[u8]>> {
    let mut v = Vec::new();
    let total = src.len().checked_add(1)?;
    if let Err(_oom) = v.try_reserve_exact(total) {
        return None;
    }
    v.extend_from_slice(src);
    v.push(0);
    Some(v.into_boxed_slice())
}

fn try_clone_vec(src: &[u8]) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    if let Err(_oom) = v.try_reserve_exact(src.len()) {
        return None;
    }
    v.extend_from_slice(src);
    Some(v)
}

unsafe fn retire_env_val_locked(old: Box<[u8]>) {
    let retired = crate::static_mut(&raw mut RETIRED_ENV_VALS);
    match retired.try_reserve(1) {
        Ok(()) => retired.push(old),
        Err(_oom) => {
            // Under extreme OOM, intentionally leak the retired value rather than introducing UAF.
            core::mem::forget(old);
        }
    }
}

unsafe fn cstr_to_bytes<'a>(ptr: *const u8) -> Option<&'a [u8]> {
    if ptr.is_null() || !crate::process::access_ok_cstr(ptr, MAX_ENV_SCAN) {
        return None;
    }
    let mut len = 0usize;
    while len < MAX_ENV_SCAN && *ptr.add(len) != 0 {
        len += 1;
    }
    if len >= MAX_ENV_SCAN {
        return None;
    }
    Some(core::slice::from_raw_parts(ptr, len))
}

/// Underlying C-ABI `getenv` implementation resolved both directly and via `dlsym(RTLD_NEXT, ...)`.
///
/// Compares raw NUL-terminated byte slices directly so arbitrary non-UTF-8 sequences are safe.
///
/// # Safety
/// Any non-null pointer argument must reference a valid, NUL-terminated C byte string.
pub unsafe extern "C" fn hros_real_getenv(name: *const u8) -> *const u8 {
    let Some(key) = cstr_to_bytes(name) else {
        return core::ptr::null();
    };
    if key.is_empty() || key.contains(&b'=') {
        return core::ptr::null();
    }
    let _guard = EnvLockGuard::acquire();
    for entry in crate::static_ref(&raw const ENV_TABLE).iter() {
        if entry.key.as_slice() == key {
            return entry.val.as_ptr();
        }
    }
    if ENV_CLEARED {
        return core::ptr::null();
    }
    if key == b"RAYON_NUM_THREADS" {
        return c"1".as_ptr().cast::<u8>();
    }
    if key == b"RUST_MIN_STACK" {
        return c"8388608".as_ptr().cast::<u8>();
    }
    core::ptr::null()
}

/// Underlying C-ABI `setenv` implementation operating on raw byte strings.
///
/// # Safety
/// `name` and `value` must be valid NUL-terminated C byte strings.
pub unsafe extern "C" fn hros_real_setenv(
    name: *const u8,
    value: *const u8,
    overwrite: i32,
) -> i32 {
    let (Some(key), Some(val)) = (cstr_to_bytes(name), cstr_to_bytes(value)) else {
        return set_errno_ret(EINVAL);
    };
    if key.is_empty() || key.contains(&b'=') {
        return set_errno_ret(EINVAL);
    }
    let _guard = EnvLockGuard::acquire();
    let table = crate::static_mut(&raw mut ENV_TABLE);
    for entry in table.iter_mut() {
        if entry.key.as_slice() == key {
            if overwrite != 0 {
                let existing = &entry.val[..entry.val.len().saturating_sub(1)];
                if existing != val {
                    let Some(new_val) = try_alloc_nul_boxed(val) else {
                        return set_errno_ret(ENOMEM);
                    };
                    let old_val = core::mem::replace(&mut entry.val, new_val);
                    retire_env_val_locked(old_val);
                }
            }
            return 0;
        }
    }
    if overwrite == 0 && !ENV_CLEARED && (key == b"RAYON_NUM_THREADS" || key == b"RUST_MIN_STACK") {
        return 0;
    }
    let (Some(key_vec), Some(val_box)) = (try_clone_vec(key), try_alloc_nul_boxed(val)) else {
        return set_errno_ret(ENOMEM);
    };
    if let Err(_oom) = table.try_reserve(1) {
        return set_errno_ret(ENOMEM);
    }
    table.push(EnvEntry {
        key: key_vec,
        val: val_box,
    });
    0
}

/// Underlying C-ABI `unsetenv` implementation operating on raw byte strings.
///
/// # Safety
/// `name` must be a valid NUL-terminated C byte string.
pub unsafe extern "C" fn hros_real_unsetenv(name: *const u8) -> i32 {
    let Some(key) = cstr_to_bytes(name) else {
        return set_errno_ret(EINVAL);
    };
    if key.is_empty() || key.contains(&b'=') {
        return set_errno_ret(EINVAL);
    }
    let _guard = EnvLockGuard::acquire();
    let table = crate::static_mut(&raw mut ENV_TABLE);
    if let Some(pos) = table.iter().position(|e| e.key.as_slice() == key) {
        let removed = table.swap_remove(pos);
        retire_env_val_locked(removed.val);
    }
    0
}

/// Underlying C-ABI `putenv` implementation parsing raw `KEY=VALUE` byte strings.
///
/// # Safety
/// `string` must be a valid NUL-terminated C byte string containing `=`.
pub unsafe extern "C" fn hros_real_putenv(string: *mut u8) -> i32 {
    let Some(raw) = cstr_to_bytes(string) else {
        return set_errno_ret(EINVAL);
    };
    let Some(eq_pos) = raw.iter().position(|&b| b == b'=') else {
        return set_errno_ret(EINVAL);
    };
    let key = &raw[..eq_pos];
    if key.is_empty() {
        return set_errno_ret(EINVAL);
    }
    let Some(key_c) = try_alloc_nul_boxed(key) else {
        return set_errno_ret(ENOMEM);
    };
    hros_real_setenv(key_c.as_ptr(), string.add(eq_pos + 1), 1)
}

/// Underlying C-ABI `clearenv` implementation resolved via `dlsym(RTLD_NEXT, "clearenv")`.
///
/// # Safety
/// Clears `ENV_TABLE` under `ENV_LOCK`.
pub unsafe extern "C" fn hros_real_clearenv() -> i32 {
    let _guard = EnvLockGuard::acquire();
    let drained = core::mem::take(crate::static_mut(&raw mut ENV_TABLE));
    for entry in drained {
        retire_env_val_locked(entry.val);
    }
    ENV_CLEARED = true;
    0
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getenv(name: *const u8) -> *const u8 {
    hros_real_getenv(name)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn secure_getenv(name: *const u8) -> *const u8 {
    hros_real_getenv(name)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setenv(name: *const u8, value: *const u8, overwrite: i32) -> i32 {
    hros_real_setenv(name, value, overwrite)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn unsetenv(name: *const u8) -> i32 {
    hros_real_unsetenv(name)
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn setlocale(_category: i32, _locale: *const u8) -> *const u8 {
    // Return "C" locale
    c"C".as_ptr().cast::<u8>()
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn getauxval(_type: u64) -> u64 {
    0 // No auxiliary vector
}

/// Internal glibc-compatible alias referenced by `libgcc.a` (`lse-init.o`) on AArch64.
///
/// # Safety
/// Caller must uphold bare-metal C-ABI invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn __getauxval(aux_type: u64) -> u64 {
    getauxval(aux_type)
}

const UTSNAME_FIELD_LEN: usize = 65;
const UTSNAME_TOTAL_BYTES: usize = UTSNAME_FIELD_LEN * 6;
const UTS_SYSNAME: &[u8] = b"Linux";
const UTS_NODENAME: &[u8] = b"hros";
const UTS_RELEASE: &[u8] = b"6.6.0-hros";
const UTS_VERSION: &[u8] = b"#1 SMP PREEMPT";
#[cfg(target_arch = "aarch64")]
const UTS_MACHINE: &[u8] = b"aarch64";
#[cfg(not(target_arch = "aarch64"))]
const UTS_MACHINE: &[u8] = b"x86_64";
const UTS_DOMAIN: &[u8] = b"(none)";

/// Populates a Linux `struct utsname` (6 × 65-byte NUL-terminated fields) for callers such as
/// SpiderMonkey's `js::jit::CanFlushExecutionContextForAllThreads()` (`FlushICache.cpp`).
///
/// # Safety
/// `buf` must be null or point to at least `390` writable bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn uname(buf: *mut u8) -> i32 {
    if buf.is_null() {
        *crate::errno_impl::__errno_location() = crate::errno_impl::EFAULT;
        return -1;
    }
    let _smap = crate::process::SmapUserAccessGuard::enter();
    core::ptr::write_bytes(buf, 0, UTSNAME_TOTAL_BYTES);
    let fields = [
        UTS_SYSNAME,
        UTS_NODENAME,
        UTS_RELEASE,
        UTS_VERSION,
        UTS_MACHINE,
        UTS_DOMAIN,
    ];
    for (idx, val) in fields.iter().enumerate() {
        let copy_len = val.len().min(UTSNAME_FIELD_LEN - 1);
        core::ptr::copy_nonoverlapping(val.as_ptr(), buf.add(idx * UTSNAME_FIELD_LEN), copy_len);
    }
    0
}

#[cfg(test)]
mod dynamic_env_tests {
    use super::*;

    #[test]
    fn test_dynamic_env_unbounded_slots_long_values_and_pointer_stability() {
        unsafe {
            let mut long_val = alloc::vec![b'X'; 300];
            long_val.push(0);
            assert_eq!(
                hros_real_setenv(c"HROS_DYN_STABLE_KEY".as_ptr().cast(), long_val.as_ptr(), 1),
                0
            );
            let p_orig = hros_real_getenv(c"HROS_DYN_STABLE_KEY".as_ptr().cast());
            assert!(!p_orig.is_null());

            // Grow table far beyond the old 32-slot static array limit.
            for i in 0..48u32 {
                let mut key = alloc::vec::Vec::from(*b"HROS_DYN_SLOT_KEY_");
                let mut num = [0u8; 10];
                key.extend_from_slice(crate::format_u32(i, &mut num));
                key.push(0);
                assert_eq!(hros_real_setenv(key.as_ptr(), long_val.as_ptr(), 1), 0);
            }
            // Overwrite and unset the original key; p_orig MUST remain readable and intact!
            assert_eq!(
                hros_real_setenv(
                    c"HROS_DYN_STABLE_KEY".as_ptr().cast(),
                    c"replaced_val".as_ptr().cast(),
                    1
                ),
                0
            );
            let p_new = hros_real_getenv(c"HROS_DYN_STABLE_KEY".as_ptr().cast());
            assert_ne!(p_orig, p_new);
            assert_eq!(core::slice::from_raw_parts(p_orig, 300), &long_val[..300]);
            assert_eq!(*p_orig.add(300), 0);
            assert_eq!(
                hros_real_unsetenv(c"HROS_DYN_STABLE_KEY".as_ptr().cast()),
                0
            );
            assert!(hros_real_getenv(c"HROS_DYN_STABLE_KEY".as_ptr().cast()).is_null());
            assert_eq!(core::slice::from_raw_parts(p_orig, 300), &long_val[..300]);
            for i in 0..48u32 {
                let mut key = alloc::vec::Vec::from(*b"HROS_DYN_SLOT_KEY_");
                let mut num = [0u8; 10];
                key.extend_from_slice(crate::format_u32(i, &mut num));
                key.push(0);
                assert_eq!(hros_real_unsetenv(key.as_ptr()), 0);
            }
        }
    }
}
