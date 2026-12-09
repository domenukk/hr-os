//! Bare-metal C and Rust `GlobalAlloc` wrappers with accurate `ALLOC_USED_BYTES` accounting
//! across `hr_malloc`, `hr_free`, `hr_realloc`, and `GlobalAlloc::{alloc, dealloc, realloc}`.

use core::{
    alloc::{GlobalAlloc, Layout},
    ffi::c_void,
    sync::atomic::{AtomicUsize, Ordering},
};

pub(crate) static ALLOC_USED_BYTES: AtomicUsize = AtomicUsize::new(0);

const C_ALLOC_ALIGN: usize = 16;
const C_ALLOC_HEADER_BYTES: usize = 16;
const C_ALLOC_MAGIC: usize = 0x4852_414C_4C4F_4331usize;
const C_ALLOC_FREED_MAGIC: usize = 0x4852_4652_4545_4431usize;
const C_ALLOC_REALLOC_MAGIC: usize = 0x4852_5245_414C_4C31usize;
const TOTAL_HEAP_CAP_BYTES: i64 = 512 * 1024 * 1024;

#[repr(C, align(16))]
struct CAllocHeader {
    magic: AtomicUsize,
    user_size: AtomicUsize,
}

const _: () = {
    assert!(core::mem::size_of::<CAllocHeader>() == C_ALLOC_HEADER_BYTES);
    assert!(core::mem::align_of::<CAllocHeader>() == C_ALLOC_ALIGN);
};

extern "C" {
    fn hr_bump_aligned_alloc(size: usize, align: usize) -> *mut u8;
    fn hr_bump_free(ptr: *mut u8);
    fn hr_bump_aligned_realloc(ptr: *mut u8, align: usize, new_size: usize) -> *mut u8;
}

#[inline]
fn saturating_add_used_bytes(amount: usize) {
    let mut cur = ALLOC_USED_BYTES.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_add(amount);
        match ALLOC_USED_BYTES.compare_exchange_weak(
            cur,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn saturating_sub_used_bytes(amount: usize) {
    let mut cur = ALLOC_USED_BYTES.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(amount);
        match ALLOC_USED_BYTES.compare_exchange_weak(
            cur,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

/// Buddy/heap allocator activation hook.
///
/// # Safety
/// Safe to invoke from kernel mode.
#[no_mangle]
pub unsafe extern "C" fn hr_alloc_activate_pages() {}

/// C `malloc` wrapper delegating to [`hr_malloc`].
///
/// # Safety
/// Caller must release returned non-null pointers via `free` / `hr_free`.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn malloc(size: usize) -> *mut c_void {
    hr_malloc(size).cast::<c_void>()
}

/// Allocates `size` 16-byte-aligned bytes with overflow checking and exact `ALLOC_USED_BYTES`
/// tracking. Returns null on overflow or heap exhaustion.
///
/// # Safety
/// Caller must release non-null pointers via [`hr_free`] or resize via [`hr_realloc`].
#[no_mangle]
pub unsafe extern "C" fn hr_malloc(size: usize) -> *mut u8 {
    let eff_payload = size.max(1);
    let Some(total) = eff_payload.checked_add(C_ALLOC_HEADER_BYTES) else {
        return core::ptr::null_mut();
    };
    if total > isize::MAX as usize {
        return core::ptr::null_mut();
    }
    let raw = hr_bump_aligned_alloc(total, C_ALLOC_ALIGN);
    if raw.is_null() {
        return core::ptr::null_mut();
    }
    let hdr = raw.cast::<CAllocHeader>();
    core::ptr::write(
        hdr,
        CAllocHeader {
            magic: AtomicUsize::new(C_ALLOC_MAGIC),
            user_size: AtomicUsize::new(size),
        },
    );
    saturating_add_used_bytes(size);
    raw.add(C_ALLOC_HEADER_BYTES)
}

/// C `free` wrapper delegating to [`hr_free`].
///
/// # Safety
/// `ptr` must be null or returned by `malloc`/`realloc`/`hr_malloc`/`hr_realloc`.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn free(ptr: *mut c_void) {
    hr_free(ptr.cast::<u8>());
}

/// Releases `ptr` previously allocated by [`hr_malloc`]/[`hr_realloc`], decrementing
/// `ALLOC_USED_BYTES` by the exact tracked size and clearing the header magic against double-free.
///
/// # Safety
/// `ptr` must be null or a live allocation returned by [`hr_malloc`] or [`hr_realloc`].
#[no_mangle]
pub unsafe extern "C" fn hr_free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    if (ptr as usize) >= C_ALLOC_HEADER_BYTES && ((ptr as usize) & (C_ALLOC_ALIGN - 1)) == 0 {
        let raw = ptr.sub(C_ALLOC_HEADER_BYTES);
        let hdr = &*raw.cast::<CAllocHeader>();
        match hdr.magic.compare_exchange(
            C_ALLOC_MAGIC,
            C_ALLOC_FREED_MAGIC,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_prev) => {
                let old_size = hdr.user_size.swap(0, Ordering::AcqRel);
                saturating_sub_used_bytes(old_size);
                hr_bump_free(raw);
                return;
            }
            Err(actual) => {
                if actual == C_ALLOC_FREED_MAGIC || actual == C_ALLOC_REALLOC_MAGIC {
                    return;
                }
            }
        }
    }
    hr_bump_free(ptr);
}

/// C `realloc` wrapper delegating to [`hr_realloc`].
///
/// # Safety
/// `ptr` must be null or a live allocation returned by `malloc`/`realloc`.
#[cfg_attr(target_os = "none", no_mangle)]
pub unsafe extern "C" fn realloc(ptr: *mut c_void, new_size: usize) -> *mut c_void {
    hr_realloc(ptr.cast::<u8>(), new_size).cast::<c_void>()
}

/// Resizes `ptr` to `new_size` with overflow checking and exact `ALLOC_USED_BYTES` delta tracking.
///
/// # Safety
/// `ptr` must be null or a live allocation returned by [`hr_malloc`] or [`hr_realloc`].
#[no_mangle]
pub unsafe extern "C" fn hr_realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return hr_malloc(new_size);
    }
    if new_size == 0 {
        hr_free(ptr);
        return core::ptr::null_mut();
    }
    let Some(new_total) = new_size.checked_add(C_ALLOC_HEADER_BYTES) else {
        return core::ptr::null_mut();
    };
    if new_total > isize::MAX as usize {
        return core::ptr::null_mut();
    }

    if (ptr as usize) >= C_ALLOC_HEADER_BYTES && ((ptr as usize) & (C_ALLOC_ALIGN - 1)) == 0 {
        let raw = ptr.sub(C_ALLOC_HEADER_BYTES);
        let hdr = &*raw.cast::<CAllocHeader>();
        match hdr.magic.compare_exchange(
            C_ALLOC_MAGIC,
            C_ALLOC_REALLOC_MAGIC,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_prev) => {
                let old_size = hdr.user_size.load(Ordering::Acquire);
                let new_raw = hr_bump_aligned_realloc(raw, C_ALLOC_ALIGN, new_total);
                if new_raw.is_null() {
                    hdr.magic.store(C_ALLOC_MAGIC, Ordering::Release);
                    return core::ptr::null_mut();
                }
                let new_hdr = new_raw.cast::<CAllocHeader>();
                core::ptr::write(
                    new_hdr,
                    CAllocHeader {
                        magic: AtomicUsize::new(C_ALLOC_MAGIC),
                        user_size: AtomicUsize::new(new_size),
                    },
                );
                if new_size >= old_size {
                    saturating_add_used_bytes(new_size - old_size);
                } else {
                    saturating_sub_used_bytes(old_size - new_size);
                }
                return new_raw.add(C_ALLOC_HEADER_BYTES);
            }
            Err(actual) => {
                if actual == C_ALLOC_FREED_MAGIC || actual == C_ALLOC_REALLOC_MAGIC {
                    return core::ptr::null_mut();
                }
            }
        }
    }
    hr_bump_aligned_realloc(ptr, C_ALLOC_ALIGN, new_size)
}

/// Resets tracked heap usage counters.
///
/// # Safety
/// Must only be invoked during teardown when all allocations are quiescent.
#[no_mangle]
pub unsafe extern "C" fn hr_alloc_cleanup() {
    ALLOC_USED_BYTES.store(0, Ordering::Relaxed);
}

/// Returns total currently live allocated bytes across `hr_malloc`/`hr_realloc` and `GlobalAlloc`.
///
/// # Safety
/// Safe to invoke from kernel mode.
#[no_mangle]
pub unsafe extern "C" fn hr_alloc_used() -> i64 {
    ALLOC_USED_BYTES
        .load(Ordering::Relaxed)
        .min(i64::MAX as usize) as i64
}

/// Returns configured total kernel heap budget in bytes.
///
/// # Safety
/// Safe to invoke from kernel mode.
#[no_mangle]
pub unsafe extern "C" fn hr_alloc_total() -> i64 {
    TOTAL_HEAP_CAP_BYTES
}

// ─── Rust GlobalAlloc Implementation ─────────────────────────────────────────

pub struct HrAllocator;

unsafe impl GlobalAlloc for HrAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > isize::MAX as usize {
            return core::ptr::null_mut();
        }
        let ptr = hr_bump_aligned_alloc(layout.size(), layout.align());
        if !ptr.is_null() {
            saturating_add_used_bytes(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !ptr.is_null() {
            saturating_sub_used_bytes(layout.size());
        }
        hr_bump_free(ptr);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size > isize::MAX as usize {
            return core::ptr::null_mut();
        }
        let new_ptr = hr_bump_aligned_realloc(ptr, layout.align(), new_size);
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                saturating_add_used_bytes(new_size - layout.size());
            } else {
                saturating_sub_used_bytes(layout.size() - new_size);
            }
        }
        new_ptr
    }
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
pub(crate) static ALLOC_ACCOUNTING_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hr_alloc_used_tracks_global_alloc_and_c_malloc_realloc_free() {
        let _guard = ALLOC_ACCOUNTING_TEST_LOCK
            .lock()
            .expect("alloc accounting test lock");
        unsafe {
            let base_used = hr_alloc_used();
            let layout = Layout::from_size_align(256, 16).unwrap();
            let ptr = HrAllocator.alloc(layout);
            assert!(!ptr.is_null());
            assert_eq!(hr_alloc_used(), base_used + 256);
            HrAllocator.dealloc(ptr, layout);
            assert_eq!(hr_alloc_used(), base_used);

            let c_ptr = hr_malloc(128);
            assert!(!c_ptr.is_null());
            assert_eq!(c_ptr as usize & 0xF, 0);
            core::ptr::write_bytes(c_ptr, 0x5A, 128);
            assert_eq!(hr_alloc_used(), base_used + 128);

            let grown = hr_realloc(c_ptr, 320);
            assert!(!grown.is_null());
            assert_eq!(*grown, 0x5A);
            assert_eq!(*grown.add(127), 0x5A);
            assert_eq!(hr_alloc_used(), base_used + 320);

            let shrunk = hr_realloc(grown, 64);
            assert!(!shrunk.is_null());
            assert_eq!(hr_alloc_used(), base_used + 64);

            hr_free(shrunk);
            assert_eq!(hr_alloc_used(), base_used);
            assert!(hr_malloc(usize::MAX).is_null());
        }
    }

    #[test]
    fn test_hr_free_atomic_magic_prevents_concurrent_double_free() {
        const CONCURRENT_THREADS: usize = 4;
        const ITERS: usize = 128;
        const PAYLOAD_BYTES: usize = 96;

        let _guard = ALLOC_ACCOUNTING_TEST_LOCK
            .lock()
            .expect("alloc accounting test lock");
        unsafe {
            // Keep a sentinel allocation alive so any double-subtraction is visibly detected.
            let sentinel = hr_malloc(512);
            assert!(!sentinel.is_null());
            let base_used = hr_alloc_used();

            for iter in 0..ITERS {
                let target = hr_malloc(PAYLOAD_BYTES);
                assert!(!target.is_null());
                assert_eq!(hr_alloc_used(), base_used + PAYLOAD_BYTES as i64);

                let target_addr = target as usize;
                let barrier = std::sync::Barrier::new(CONCURRENT_THREADS);
                std::thread::scope(|scope| {
                    for _ in 0..CONCURRENT_THREADS {
                        let b = &barrier;
                        scope.spawn(move || {
                            b.wait();
                            hr_free(target_addr as *mut u8);
                        });
                    }
                });

                assert_eq!(
                    hr_alloc_used(),
                    base_used,
                    "concurrent hr_free must subtract PAYLOAD_BYTES strictly once on iter {iter}"
                );
                assert!(
                    hr_realloc(target, 128).is_null(),
                    "hr_realloc on freed pointer must fail closed"
                );
            }

            hr_free(sentinel);
        }
    }
}
