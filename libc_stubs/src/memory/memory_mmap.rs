//! POSIX `mmap`/`munmap`/`mprotect`/`sbrk`/`mallinfo` and C utility (`qsort`/`bsearch`)
//! implementations backed by `MMAP_ARENA` (low heap) and the 512 GiB `PML4[1]` 47-bit canonical
//! Virtual Reservation Arena (`VMA_RESERVE_BASE .. VMA_RESERVE_END`) for SpiderMonkey JIT & Wasm.

use super::{
    bump_alloc_internal_opts, is_alloc_magic,
    live_low_mmaps::{
        clear_live_low_mmap_locked, find_live_low_mmap_by_base_locked, find_live_low_mmap_locked,
        get_live_low_mmap_locked, record_live_low_mmap_locked, update_live_low_mmap_locked,
    },
    lock_bump, unlock_bump,
    vma_backend::{
        active_pml4, register_low4g_arena_once, vma_backend_commit_pages,
        vma_backend_madvise_dontneed, vma_backend_protect_pages, vma_backend_reserve,
        vma_backend_unmap_pages,
    },
    HEADER_SIZE, MIN_PAYLOAD, MMAP_ARENA, MMAP_BUMP, TOP_PREV_FREE,
};
use crate::errno_impl::{EINVAL, ENOMEM, ENOSYS};

pub const MAP_FAILED: *mut u8 = !0usize as *mut u8;
pub const PROT_NONE: i32 = 0x0;
pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const PROT_EXEC: i32 = 0x4;

pub const MAP_SHARED: i32 = 0x01;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANONYMOUS: i32 = 0x20;
pub const MAP_NORESERVE: i32 = 0x4000;

/// 47-bit canonical `PML4[1]` virtual reservation arena (`512 GiB .. 1024 GiB`) on `x86_64`.
#[cfg(not(target_arch = "aarch64"))]
pub const VMA_RESERVE_BASE: usize = 0x0000_0080_0000_0000;
#[cfg(all(not(target_arch = "aarch64"), not(feature = "servo_user")))]
pub const VMA_RESERVE_END: usize = 0x0000_0100_0000_0000;
#[cfg(all(not(target_arch = "aarch64"), feature = "servo_user"))]
pub const VMA_RESERVE_END: usize = 0x0000_00F8_0000_0000;

/// 39-bit canonical (`T0SZ = 25`, `< 0x0000_0080_0000_0000`) virtual reservation arena on `aarch64`
/// (`64 GiB .. 224 GiB` in `servo_user`, `64 GiB .. 256 GiB` in Ring-0), disjoint from `L1[0..4]`
/// (`0..4 GiB`), `HIGH_ARENA_BASE` (`0x38_0000_0000`), and `RING3_BLOB` (`0x40_0000_0000`).
#[cfg(target_arch = "aarch64")]
pub const VMA_RESERVE_BASE: usize = 0x0000_0010_0000_0000;
#[cfg(all(target_arch = "aarch64", not(feature = "servo_user")))]
pub const VMA_RESERVE_END: usize = 0x0000_0040_0000_0000;
#[cfg(all(target_arch = "aarch64", feature = "servo_user"))]
pub const VMA_RESERVE_END: usize = 0x0000_0038_0000_0000;

const PAGE_SIZE: usize = 4096;
const VMA_SMALL_ALIGN: usize = 64 * 1024;
const VMA_HUGE_ALIGN: usize = 2 * 1024 * 1024;
const VMA_LARGE_THRESHOLD: usize = 64 * 1024 * 1024;
const MAX_VMA_FREE_SPANS: usize = 512;
const ALL_VALID_PROT: i32 = PROT_READ | PROT_WRITE | PROT_EXEC;
#[cfg(not(target_arch = "aarch64"))]
const VMA_ASLR_SLOT_MASK: usize = (1 << 17) - 1;
#[cfg(target_arch = "aarch64")]
const VMA_ASLR_SLOT_MASK: usize = (1 << 15) - 1;

// Dedicated Ring-0 kernel JIT/Wasm code buffers (SSoT: `boot/src/kernel/constants.hr`).
#[cfg(not(target_arch = "aarch64"))]
const KERNEL_LOW_RAM_BASE: usize = 0;
#[cfg(target_arch = "aarch64")]
const KERNEL_LOW_RAM_BASE: usize = 0x4000_0000;
const KERNEL_JIT_CODE_BASE: usize = KERNEL_LOW_RAM_BASE + 0x0168_A000;
const KERNEL_JIT_CODE_END: usize = KERNEL_JIT_CODE_BASE + 0x0001_0000;
const KERNEL_WASM_CODE_BASE: usize = KERNEL_LOW_RAM_BASE + 0x00E5_0000;
const KERNEL_WASM_CODE_END: usize = KERNEL_WASM_CODE_BASE + 0x0040_0000;

#[inline]
const fn is_in_ring0_kernel_jit_window(addr_u: usize, len: usize) -> bool {
    if cfg!(feature = "servo_user") {
        return false;
    }
    let Some(end_u) = addr_u.checked_add(len) else {
        return false;
    };
    (addr_u >= KERNEL_JIT_CODE_BASE && end_u <= KERNEL_JIT_CODE_END)
        || (addr_u >= KERNEL_WASM_CODE_BASE && end_u <= KERNEL_WASM_CODE_END)
}

#[inline]
const fn is_valid_wx_prot(prot: i32) -> bool {
    (prot & !ALL_VALID_PROT) == 0 && (prot & (PROT_WRITE | PROT_EXEC)) != (PROT_WRITE | PROT_EXEC)
}

#[inline]
pub const fn is_vma_reserve_addr(addr: usize) -> bool {
    addr >= VMA_RESERVE_BASE && addr < VMA_RESERVE_END
}

/// Computes a 2 MiB-aligned 17-bit (`0..131,072` × `2 MiB` = `0..256 GiB`) ASLR base
/// inside `[0x0000_0080_0000_0000 .. 0x0000_00C0_0000_0000)` (`FloorLog2 == 39`).
#[inline]
pub(crate) const fn compute_vma_aslr_base(seed_u64: u64) -> usize {
    let slot = (seed_u64 as usize) & VMA_ASLR_SLOT_MASK;
    VMA_RESERVE_BASE + slot * VMA_HUGE_ALIGN
}

#[derive(Clone, Copy)]
struct VmaSpan {
    start: usize,
    end: usize,
}

static mut VMA_INITIALIZED: bool = false;
static mut VMA_ACTIVE_BASE: usize = VMA_RESERVE_BASE;
static mut VMA_FREE_COUNT: usize = 0;
static mut VMA_FREE_SPANS: [VmaSpan; MAX_VMA_FREE_SPANS] =
    [VmaSpan { start: 0, end: 0 }; MAX_VMA_FREE_SPANS];

unsafe fn ensure_vma_init_locked() {
    if !VMA_INITIALIZED {
        let mut seed_bytes = [0u8; 8];
        crate::file_io::fill_prng_bytes(seed_bytes.as_mut_ptr(), seed_bytes.len());
        let base = compute_vma_aslr_base(u64::from_le_bytes(seed_bytes));
        VMA_ACTIVE_BASE = base;
        VMA_FREE_SPANS[0] = VmaSpan {
            start: base,
            end: VMA_RESERVE_END,
        };
        VMA_FREE_COUNT = 1;
        VMA_INITIALIZED = true;
    }
}

/// Returns the active 2 MiB-aligned `PML4[1]` ASLR base in `[0x0000_0080_0000_0000, 0x0000_00C0_0000_0000)`.
///
/// # Safety
/// Serializes initialization under `BUMP_LOCK`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_get_vma_aslr_base() -> u64 {
    lock_bump();
    ensure_vma_init_locked();
    let base = VMA_ACTIVE_BASE as u64;
    unlock_bump();
    base
}

unsafe fn vma_remove_span_locked(idx: usize) {
    for j in idx..(VMA_FREE_COUNT - 1) {
        VMA_FREE_SPANS[j] = VMA_FREE_SPANS[j + 1];
    }
    VMA_FREE_COUNT -= 1;
}

unsafe fn vma_insert_span_locked(idx: usize, span: VmaSpan) {
    for j in (idx + 1..=VMA_FREE_COUNT).rev() {
        VMA_FREE_SPANS[j] = VMA_FREE_SPANS[j - 1];
    }
    VMA_FREE_SPANS[idx] = span;
    VMA_FREE_COUNT += 1;
}

unsafe fn vma_alloc_locked(aligned_len: usize, align: usize) -> Option<usize> {
    ensure_vma_init_locked();
    for i in 0..VMA_FREE_COUNT {
        let span = VMA_FREE_SPANS[i];
        let Some(cand_start) = span.start.checked_add(align - 1).map(|v| v & !(align - 1)) else {
            continue;
        };
        let Some(cand_end) = cand_start.checked_add(aligned_len) else {
            continue;
        };
        if cand_end > span.end {
            continue;
        }
        match (cand_start > span.start, cand_end < span.end) {
            (false, false) => vma_remove_span_locked(i),
            (false, true) => VMA_FREE_SPANS[i].start = cand_end,
            (true, false) => VMA_FREE_SPANS[i].end = cand_start,
            (true, true) => {
                if VMA_FREE_COUNT >= MAX_VMA_FREE_SPANS {
                    continue;
                }
                VMA_FREE_SPANS[i].end = cand_start;
                vma_insert_span_locked(
                    i + 1,
                    VmaSpan {
                        start: cand_end,
                        end: span.end,
                    },
                );
            }
        }
        return Some(cand_start);
    }
    None
}

unsafe fn vma_carve_would_overflow_locked(carve_start: usize, carve_end: usize) -> bool {
    ensure_vma_init_locked();
    for span in crate::static_ref(&raw const VMA_FREE_SPANS)
        .iter()
        .take(VMA_FREE_COUNT)
    {
        if span.start < carve_start && carve_end < span.end {
            return VMA_FREE_COUNT >= MAX_VMA_FREE_SPANS;
        }
    }
    false
}

unsafe fn vma_carve_locked(carve_start: usize, carve_end: usize) {
    ensure_vma_init_locked();
    if carve_start >= carve_end {
        return;
    }
    let mut i = 0usize;
    while i < VMA_FREE_COUNT {
        let span = VMA_FREE_SPANS[i];
        if span.end <= carve_start {
            i += 1;
            continue;
        }
        if span.start >= carve_end {
            break;
        }
        match (span.start < carve_start, span.end > carve_end) {
            (false, false) => vma_remove_span_locked(i),
            (false, true) => {
                VMA_FREE_SPANS[i].start = carve_end;
                i += 1;
            }
            (true, false) => {
                VMA_FREE_SPANS[i].end = carve_start;
                i += 1;
            }
            (true, true) => {
                if VMA_FREE_COUNT < MAX_VMA_FREE_SPANS {
                    VMA_FREE_SPANS[i].end = carve_start;
                    vma_insert_span_locked(
                        i + 1,
                        VmaSpan {
                            start: carve_end,
                            end: span.end,
                        },
                    );
                }
                break;
            }
        }
    }
}

unsafe fn vma_free_locked(addr: usize, aligned_len: usize) {
    ensure_vma_init_locked();
    let free_start = addr.max(VMA_ACTIVE_BASE);
    let free_end = addr.saturating_add(aligned_len).min(VMA_RESERVE_END);
    if free_start >= free_end {
        return;
    }

    let mut lo = 0usize;
    while lo < VMA_FREE_COUNT && VMA_FREE_SPANS[lo].end < free_start {
        lo += 1;
    }
    let mut hi = lo;
    while hi < VMA_FREE_COUNT && VMA_FREE_SPANS[hi].start <= free_end {
        hi += 1;
    }

    if lo == hi {
        if VMA_FREE_COUNT < MAX_VMA_FREE_SPANS {
            vma_insert_span_locked(
                lo,
                VmaSpan {
                    start: free_start,
                    end: free_end,
                },
            );
        }
    } else {
        VMA_FREE_SPANS[lo] = VmaSpan {
            start: free_start.min(VMA_FREE_SPANS[lo].start),
            end: free_end.max(VMA_FREE_SPANS[hi - 1].end),
        };
        let removed = hi - lo - 1;
        if removed > 0 {
            for j in (lo + 1)..(VMA_FREE_COUNT - removed) {
                VMA_FREE_SPANS[j] = VMA_FREE_SPANS[j + removed];
            }
            VMA_FREE_COUNT -= removed;
        }
    }
}

unsafe fn vma_range_is_mapped_locked(start: usize, end: usize) -> bool {
    if !VMA_INITIALIZED || start < VMA_ACTIVE_BASE || end > VMA_RESERVE_END || start >= end {
        return false;
    }
    for span in crate::static_ref(&raw const VMA_FREE_SPANS)
        .iter()
        .take(VMA_FREE_COUNT)
    {
        if span.start >= end {
            break;
        }
        if span.end > start {
            return false;
        }
    }
    true
}

#[cfg(test)]
pub(crate) unsafe fn vma_free_span_stats() -> (usize, usize) {
    lock_bump();
    ensure_vma_init_locked();
    let mut total = 0usize;
    for span in crate::static_ref(&raw const VMA_FREE_SPANS)
        .iter()
        .take(VMA_FREE_COUNT)
    {
        total += span.end - span.start;
    }
    let count = VMA_FREE_COUNT;
    unlock_bump();
    (count, total)
}

#[cfg(test)]
pub(crate) unsafe fn reset_vma_for_test() {
    if VMA_INITIALIZED {
        let mut cursor = VMA_ACTIVE_BASE;
        for &span in crate::static_ref(&raw const VMA_FREE_SPANS)
            .iter()
            .take(VMA_FREE_COUNT)
        {
            if cursor < span.start {
                assert_eq!(
                    vma_backend_unmap_pages(0, cursor as u64, span.start - cursor),
                    0
                );
            }
            cursor = span.end;
        }
        if cursor < VMA_RESERVE_END {
            assert_eq!(
                vma_backend_unmap_pages(0, cursor as u64, VMA_RESERVE_END - cursor),
                0
            );
        }
    }
    VMA_ACTIVE_BASE = VMA_RESERVE_BASE;
    VMA_FREE_SPANS[0] = VmaSpan {
        start: VMA_RESERVE_BASE,
        end: VMA_RESERVE_END,
    };
    VMA_FREE_COUNT = 1;
    VMA_INITIALIZED = true;
    super::live_low_mmaps::reset_live_low_mmaps_for_test();
}

#[cfg(test)]
pub(crate) unsafe fn reinit_vma_with_aslr_for_test() -> usize {
    reset_vma_for_test();
    VMA_INITIALIZED = false;
    ensure_vma_init_locked();
    VMA_ACTIVE_BASE
}

// ─── Bare-Metal vs Host-Test Page-Table Backends ────────────────────────────

#[inline]
unsafe fn is_in_caller_low_arena(addr_u: usize, len: usize) -> bool {
    let Some(end_u) = addr_u.checked_add(len) else {
        return false;
    };
    let arena_start = (&raw const MMAP_ARENA as *const u8) as usize;
    let arena_end = arena_start.saturating_add(super::CONFIGURED_MMAP_ARENA_SIZE);
    if addr_u >= arena_start && end_u <= arena_end {
        register_low4g_arena_once(arena_start, arena_end);
        return true;
    }
    #[cfg(not(test))]
    {
        let hi_start = super::HIGH_ARENA_BASE;
        let hi_end = hi_start + super::high_arena_committed_limit();
        if addr_u >= hi_start && end_u <= hi_end {
            return true;
        }
    }
    false
}

unsafe fn is_static_ro_vfile_span(addr_u: usize, len: usize) -> bool {
    if (addr_u & (PAGE_SIZE - 1)) != 0 {
        return false;
    }
    let Some(end_u) = addr_u.checked_add(len) else {
        return false;
    };
    let _vf_lock = crate::file_io::VfilesLockGuard::acquire();
    for vf in crate::static_ref(&raw const crate::file_io::VFILES) {
        if vf.active && !vf.owned && !vf.data.is_null() && vf.len > 0 {
            let vf_start = vf.data as usize;
            let vf_end = vf_start.saturating_add(vf.len);
            let vf_aligned_end = vf_end.saturating_add(PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            if addr_u >= vf_start && end_u <= vf_aligned_end {
                return true;
            }
        }
    }
    false
}

// ─── jemalloc Sanitizer Stub & Arena Page Allocator ─────────────────────────

/// No-op jemalloc sanitizer pointer check stub.
///
/// # Safety
/// Safe C-ABI stub with no side effects.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn _rjem_je_san_check_stashed_ptrs() {}

#[inline]
unsafe fn fail_errno(errno: i32) -> i32 {
    *crate::__errno_location() = errno;
    -1
}

#[inline]
unsafe fn fail_map_errno(errno: i32) -> *mut u8 {
    *crate::__errno_location() = errno;
    MAP_FAILED
}

/// Allocate page-aligned memory backed by the segregated freelist and `MMAP_ARENA` so `munmap` regions are reused.
///
/// # Safety
/// `align` must be a power of two (clamped to `>= PAGE_SIZE`); returns null with `errno` set on overflow/OOM.
pub unsafe fn mmap_alloc_pages(length: usize, align: usize) -> *mut u8 {
    let actual_align = align.max(PAGE_SIZE);
    if length == 0 || !actual_align.is_power_of_two() {
        *crate::__errno_location() = EINVAL;
        return core::ptr::null_mut();
    }
    let Some(padded_size) = length.checked_add(PAGE_SIZE - 1) else {
        *crate::__errno_location() = ENOMEM;
        return core::ptr::null_mut();
    };
    let actual_size = padded_size & !(PAGE_SIZE - 1);
    lock_bump();
    // Fresh `mmap` pages MUST always be zero-initialized so recycled arena slabs never leak data.
    let ptr = bump_alloc_internal_opts(actual_size, actual_align, true);
    if !ptr.is_null() {
        let tracked_sz = super::get_block_size(ptr, actual_size);
        if !record_live_low_mmap_locked(ptr as usize, tracked_sz) {
            super::freelist_free_internal(ptr);
            unlock_bump();
            *crate::__errno_location() = ENOMEM;
            crate::serial_write(b"[mmap] LIVE_LOW_MMAPS table exhausted!\r\n");
            return core::ptr::null_mut();
        }
    }
    unlock_bump();
    if ptr.is_null() {
        *crate::__errno_location() = ENOMEM;
        crate::serial_write(b"[mmap] OUT OF MEMORY in MMAP_ARENA!\r\n");
    }
    ptr
}

unsafe fn mmap_fixed(addr: *mut u8, aligned_len: usize, prot: i32, _flags: i32) -> *mut u8 {
    let addr_u = addr as usize;
    if addr.is_null() || addr == MAP_FAILED || (addr_u & (PAGE_SIZE - 1)) != 0 {
        return fail_map_errno(EINVAL);
    }

    // Hold `BUMP_LOCK` continuously across VMA bounds check, overflow check, page commit, and span carve.
    lock_bump();
    ensure_vma_init_locked();
    let end_u = match addr_u.checked_add(aligned_len) {
        Some(end) if addr_u >= VMA_ACTIVE_BASE && end <= VMA_RESERVE_END => end,
        _ => {
            unlock_bump();
            return fail_map_errno(EINVAL);
        }
    };
    if vma_carve_would_overflow_locked(addr_u, end_u) {
        unlock_bump();
        return fail_map_errno(ENOMEM);
    }
    let pml4 = active_pml4();
    if vma_backend_commit_pages(pml4, addr_u as u64, aligned_len, prot, true) != 0 {
        unlock_bump();
        return fail_map_errno(ENOMEM);
    }
    vma_carve_locked(addr_u, end_u);
    unlock_bump();
    addr
}

unsafe fn mmap_vma_reservation(length: usize, aligned_len: usize, prot: i32) -> *mut u8 {
    let vma_align = if length >= VMA_HUGE_ALIGN {
        VMA_HUGE_ALIGN
    } else {
        VMA_SMALL_ALIGN
    };

    lock_bump();
    let maybe_vma = vma_alloc_locked(aligned_len, vma_align);
    unlock_bump();

    let Some(vma_addr) = maybe_vma else {
        return fail_map_errno(ENOMEM);
    };

    if !vma_backend_reserve(vma_addr, aligned_len) {
        lock_bump();
        vma_free_locked(vma_addr, aligned_len);
        unlock_bump();
        return fail_map_errno(ENOMEM);
    }

    if prot != PROT_NONE {
        let pml4 = active_pml4();
        if vma_backend_commit_pages(pml4, vma_addr as u64, aligned_len, prot, true) != 0 {
            if vma_backend_unmap_pages(pml4, vma_addr as u64, aligned_len) == 0 {
                lock_bump();
                vma_free_locked(vma_addr, aligned_len);
                unlock_bump();
            } else {
                crate::serial_log(b"[mmap] WARN: failed to unmap uncommitted VMA span");
            }
            return fail_map_errno(ENOMEM);
        }
    }
    vma_addr as *mut u8
}

/// Maps anonymous or VFile-backed virtual memory enforcing strict W^X and `MAP_FIXED` VMA bounds.
///
/// # Safety
/// `addr` must be null, a hint, or a page-aligned `MAP_FIXED` address inside `[vma_base, VMA_RESERVE_END)`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mmap(
    addr: *mut u8,
    length: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: i64,
) -> *mut u8 {
    if length == 0 || !is_valid_wx_prot(prot) {
        return fail_map_errno(EINVAL);
    }
    let Some(padded_len) = length.checked_add(PAGE_SIZE - 1) else {
        return fail_map_errno(ENOMEM);
    };
    let aligned_len = padded_len & !(PAGE_SIZE - 1);

    if (flags & MAP_FIXED) != 0 {
        return mmap_fixed(addr, aligned_len, prot, flags);
    }

    let is_anon = fd < 0 || (flags & MAP_ANONYMOUS) != 0;
    if is_anon
        && (prot == PROT_NONE
            || length >= VMA_LARGE_THRESHOLD
            || (flags & MAP_NORESERVE) != 0
            || (addr as usize) >= VMA_RESERVE_BASE
            || cfg!(feature = "servo_user")
            || crate::process::is_ring3_context_active())
    {
        return mmap_vma_reservation(length, aligned_len, prot);
    }

    if !is_anon && (offset < 0 || ((offset as u64) & ((PAGE_SIZE as u64) - 1)) != 0) {
        return fail_map_errno(EINVAL);
    }

    if !is_anon && crate::file_io::is_vfile_fd(fd) {
        let _vf_lock = crate::file_io::VfilesLockGuard::acquire();
        let idx = crate::file_io::vfile_idx(fd);
        let vf = &crate::file_io::VFILES[idx];
        if vf.active
            && !vf.owned
            && !vf.data.is_null()
            && (prot & (PROT_WRITE | PROT_EXEC)) == 0
            && offset >= 0
            && (offset as usize).saturating_add(length) <= vf.len
        {
            let cand = vf.data.add(offset as usize);
            // Zero-copy static VFile fast-path ONLY when `cand` is strictly 4 KiB page-aligned;
            // unaligned `.rodata` slices copy into a page-aligned `mmap_alloc_pages` mapping below.
            if ((cand as usize) & (PAGE_SIZE - 1)) == 0 {
                return cand;
            }
        }
    }

    let use_ring3_vma = cfg!(feature = "servo_user") || crate::process::is_ring3_context_active();
    let ptr = if use_ring3_vma {
        let initial_prot = if !is_anon {
            PROT_READ | PROT_WRITE
        } else {
            prot
        };
        let mapped = mmap_vma_reservation(length, aligned_len, initial_prot);
        if mapped == MAP_FAILED {
            return MAP_FAILED;
        }
        mapped
    } else {
        let align = if length >= 1024 * 1024 {
            VMA_HUGE_ALIGN
        } else {
            PAGE_SIZE
        };
        let mapped = mmap_alloc_pages(length, align);
        if mapped.is_null() {
            *crate::__errno_location() = ENOMEM;
            return MAP_FAILED;
        }
        mapped
    };

    if !is_anon && crate::file_io::is_vfile_fd(fd) {
        let _vf_lock = crate::file_io::VfilesLockGuard::acquire();
        let idx = crate::file_io::vfile_idx(fd);
        let vf = &crate::file_io::VFILES[idx];
        if vf.active && !vf.data.is_null() {
            let off = if offset > 0 {
                (offset as usize).min(vf.len)
            } else {
                0
            };
            let avail = vf.len.saturating_sub(off);
            let copy_len = length.min(avail);
            if copy_len > 0 {
                core::ptr::copy_nonoverlapping(vf.data.add(off), ptr, copy_len);
            }
        }
    }

    if prot != (PROT_READ | PROT_WRITE) {
        let pml4 = active_pml4();
        if pml4 != 0 && vma_backend_protect_pages(pml4, ptr as usize as u64, aligned_len, prot) != 0
        {
            munmap(ptr, aligned_len);
            *crate::__errno_location() = ENOMEM;
            return MAP_FAILED;
        }
    }
    ptr
}

/// 64-bit `mmap64` alias forwarding to `mmap`.
///
/// # Safety
/// Same safety requirements as `mmap`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mmap64(
    addr: *mut u8,
    length: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: i64,
) -> *mut u8 {
    mmap(addr, length, prot, flags, fd, offset)
}

/// Unmaps a full, leading-prefix, or trailing-tail span inside a tracked bump/freelist arena
/// (`MMAP_ARENA` or `HIGH_ARENA`) without ever freeing a still-live suffix or prefix.
unsafe fn munmap_tracked_arena_block_locked<F>(
    addr: *mut u8,
    actual_size: usize,
    arena_base: usize,
    arena_bump_end: usize,
    is_primary_arena: bool,
    mut free_block: F,
) -> Result<(), i32>
where
    F: FnMut(*mut u8),
{
    let ptr_addr = addr as usize;
    let Some(end_addr) = ptr_addr.checked_add(actual_size) else {
        return Err(EINVAL);
    };
    if ptr_addr < arena_base.saturating_add(HEADER_SIZE) || end_addr > arena_bump_end {
        return Ok(());
    }
    let live_idx = find_live_low_mmap_locked(ptr_addr, end_addr);
    let starts_at_block = match live_idx {
        Some(idx) => get_live_low_mmap_locked(idx).base == ptr_addr,
        None => is_alloc_magic((*(addr.sub(HEADER_SIZE) as *const super::AllocHeader)).magic),
    };
    if starts_at_block {
        let hdr = addr.sub(HEADER_SIZE) as *mut super::AllocHeader;
        if is_alloc_magic((*hdr).magic) {
            let block_size = (*hdr).size;
            let restore_len = actual_size.min(block_size) & !(PAGE_SIZE - 1);
            let pml4 = active_pml4();
            if pml4 != 0
                && restore_len > 0
                && vma_backend_protect_pages(
                    pml4,
                    ptr_addr as u64,
                    restore_len,
                    PROT_READ | PROT_WRITE,
                ) != 0
            {
                return Err(ENOMEM);
            }
            if actual_size >= block_size || block_size - actual_size < HEADER_SIZE + MIN_PAYLOAD {
                if let Some(idx) = live_idx.or_else(|| find_live_low_mmap_by_base_locked(ptr_addr))
                {
                    clear_live_low_mmap_locked(idx);
                }
                free_block(addr);
            } else if actual_size >= HEADER_SIZE + MIN_PAYLOAD {
                let keep_hdr = addr.add(actual_size - HEADER_SIZE) as *mut super::AllocHeader;
                (*keep_hdr).magic = super::ALLOC_MAGIC;
                (*keep_hdr).size = block_size - actual_size;
                (*hdr).size = actual_size - HEADER_SIZE;
                if let Some(idx) = live_idx {
                    update_live_low_mmap_locked(
                        idx,
                        ptr_addr + actual_size,
                        block_size - actual_size,
                    );
                }
                free_block(addr);
            }
        }
    } else if let Some(idx) = live_idx {
        // Tail unmap of a live arena allocation (e.g. jemalloc extent alignment trim).
        let live = get_live_low_mmap_locked(idx);
        let blk_start = live.base;
        let blk_size = live.size;
        let blk_end = blk_start.saturating_add(blk_size);
        let blk_hdr = (blk_start - HEADER_SIZE) as *mut super::AllocHeader;
        if is_alloc_magic((*blk_hdr).magic) && (*blk_hdr).size == blk_size && end_addr == blk_end {
            let pml4 = active_pml4();
            if pml4 != 0
                && vma_backend_protect_pages(
                    pml4,
                    ptr_addr as u64,
                    actual_size,
                    PROT_READ | PROT_WRITE,
                ) != 0
            {
                return Err(ENOMEM);
            }
            let prefix_size = ptr_addr - blk_start;
            if is_primary_arena && blk_end == arena_bump_end && prefix_size >= MIN_PAYLOAD {
                (*blk_hdr).size = prefix_size;
                MMAP_BUMP = ptr_addr - arena_base;
                TOP_PREV_FREE = false;
                update_live_low_mmap_locked(idx, blk_start, prefix_size);
            } else if prefix_size >= MIN_PAYLOAD && actual_size >= HEADER_SIZE + MIN_PAYLOAD {
                (*blk_hdr).size = prefix_size;
                let tail_hdr = addr as *mut super::AllocHeader;
                (*tail_hdr).magic = super::ALLOC_MAGIC;
                (*tail_hdr).size = actual_size - HEADER_SIZE;
                update_live_low_mmap_locked(idx, blk_start, prefix_size);
                free_block(addr.add(HEADER_SIZE));
            }
        }
    }
    Ok(())
}

/// Unmaps a previously mapped VMA span or `MMAP_ARENA` region.
///
/// # Safety
/// `addr` must be null or a mapped region returned by `mmap` of at least `length` bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn munmap(addr: *mut u8, length: usize) -> i32 {
    if addr.is_null() || length == 0 {
        return 0;
    }
    let ptr_addr = addr as usize;
    let Some(padded_len) = length.checked_add(PAGE_SIZE - 1) else {
        return fail_errno(EINVAL);
    };
    let actual_size = padded_len & !(PAGE_SIZE - 1);

    if is_vma_reserve_addr(ptr_addr) {
        let valid_end = (ptr_addr & (PAGE_SIZE - 1)) == 0
            && ptr_addr
                .checked_add(actual_size)
                .is_some_and(|end| end <= VMA_RESERVE_END);
        if !valid_end {
            return fail_errno(EINVAL);
        }
        let pml4 = active_pml4();
        lock_bump();
        if vma_backend_unmap_pages(pml4, ptr_addr as u64, actual_size) != 0 {
            unlock_bump();
            return fail_errno(EINVAL);
        }
        vma_free_locked(ptr_addr, actual_size);
        unlock_bump();
        return 0;
    }

    if is_static_ro_vfile_span(ptr_addr, length) {
        return 0;
    }
    let Some(end_addr) = ptr_addr.checked_add(actual_size) else {
        return fail_errno(EINVAL);
    };
    if (ptr_addr & (PAGE_SIZE - 1)) != 0 || !is_in_caller_low_arena(ptr_addr, actual_size) {
        return fail_errno(EINVAL);
    }

    lock_bump();
    let base_addr = (&raw mut MMAP_ARENA as *mut u8) as usize;
    let bump_end = base_addr.saturating_add(MMAP_BUMP);

    let unmap_res = if ptr_addr >= base_addr.saturating_add(HEADER_SIZE) && end_addr <= bump_end {
        munmap_tracked_arena_block_locked(addr, actual_size, base_addr, bump_end, true, |p| {
            super::freelist_free_internal(p);
        })
    } else {
        #[cfg(not(test))]
        {
            let hi_base = super::HIGH_ARENA_BASE;
            let hi_bump_end = hi_base.saturating_add(super::high_arena::high_arena_bump());
            if ptr_addr >= hi_base.saturating_add(HEADER_SIZE) && end_addr <= hi_bump_end {
                munmap_tracked_arena_block_locked(
                    addr,
                    actual_size,
                    hi_base,
                    hi_bump_end,
                    false,
                    |p| super::freelist_free_internal(p),
                )
            } else {
                Ok(())
            }
        }
        #[cfg(test)]
        {
            Ok(())
        }
    };
    unlock_bump();
    match unmap_res {
        Ok(()) => 0,
        Err(errno) => fail_errno(errno),
    }
}

/// Updates W^X page permissions (`PROT_NONE`, `PROT_READ`, `PROT_READ|PROT_WRITE`, `PROT_READ|PROT_EXEC`).
///
/// # Safety
/// `addr` must be 4 KiB-aligned and point to a mapped region spanning `len` bytes.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mprotect(addr: *mut u8, len: usize, prot: i32) -> i32 {
    let addr_u = addr as usize;
    if (addr_u & (PAGE_SIZE - 1)) != 0 || !is_valid_wx_prot(prot) {
        return fail_errno(EINVAL);
    }
    if len == 0 {
        return 0;
    }
    if addr.is_null() {
        return fail_errno(EINVAL);
    }
    let Some(aligned_len) = len.checked_add(PAGE_SIZE - 1).map(|n| n & !(PAGE_SIZE - 1)) else {
        return fail_errno(ENOMEM);
    };
    let Some(end_u) = addr_u.checked_add(aligned_len) else {
        return fail_errno(ENOMEM);
    };
    let pml4 = active_pml4();

    if is_vma_reserve_addr(addr_u) {
        lock_bump();
        if !vma_range_is_mapped_locked(addr_u, end_u) {
            unlock_bump();
            return fail_errno(ENOMEM);
        }
        let rc = vma_backend_commit_pages(pml4, addr_u as u64, aligned_len, prot, false);
        unlock_bump();
        return if rc == 0 { 0 } else { fail_errno(ENOMEM) };
    }

    let in_ring3 = crate::process::is_ring3_context_active();
    let ring3_user_span =
        in_ring3 && crate::process::access_ok_read(addr_u as u64, aligned_len as u64);
    let ring0_jit_span = !in_ring3 && is_in_ring0_kernel_jit_window(addr_u, aligned_len);
    if !ring3_user_span && !ring0_jit_span && !is_in_caller_low_arena(addr_u, aligned_len) {
        return fail_errno(ENOMEM);
    }
    if pml4 != 0 && vma_backend_protect_pages(pml4, addr_u as u64, aligned_len, prot) != 0 {
        return fail_errno(ENOMEM);
    }
    0
}

/// Unsupported `mremap` stub returning `MAP_FAILED` (`ENOSYS`).
///
/// # Safety
/// No pointers are dereferenced.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mremap(
    _old_addr: *mut u8,
    _old_size: usize,
    _new_size: usize,
    _flags: i32,
) -> *mut u8 {
    fail_map_errno(ENOSYS)
}

/// Advises kernel virtual memory management (`MADV_DONTNEED` zeroes/releases committed pages).
///
/// # Safety
/// `addr`, when `advice == MADV_DONTNEED` and `length > 0`, must be a 4 KiB-aligned mapped address.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn madvise(addr: *mut u8, length: usize, advice: i32) -> i32 {
    const MADV_DONTNEED: i32 = 4;
    if advice != MADV_DONTNEED || length == 0 {
        return 0;
    }
    let addr_u = addr as usize;
    let Some(aligned_len) = length
        .checked_add(PAGE_SIZE - 1)
        .map(|n| n & !(PAGE_SIZE - 1))
    else {
        return fail_errno(EINVAL);
    };
    let Some(end_u) = addr_u.checked_add(aligned_len) else {
        return fail_errno(EINVAL);
    };
    if addr.is_null() || (addr_u & (PAGE_SIZE - 1)) != 0 {
        return fail_errno(EINVAL);
    }
    if is_vma_reserve_addr(addr_u) {
        lock_bump();
        if !vma_range_is_mapped_locked(addr_u, end_u) {
            unlock_bump();
            return fail_errno(ENOMEM);
        }
        let pml4 = active_pml4();
        let rc = if pml4 != 0 {
            vma_backend_madvise_dontneed(pml4, addr_u as u64, aligned_len)
        } else {
            0
        };
        unlock_bump();
        return if rc == 0 { 0 } else { fail_errno(EINVAL) };
    }
    if !is_in_caller_low_arena(addr_u, aligned_len) {
        return fail_errno(EINVAL);
    }
    let pml4 = active_pml4();
    if pml4 != 0 && vma_backend_madvise_dontneed(pml4, addr_u as u64, aligned_len) != 0 {
        return fail_errno(EINVAL);
    }
    0
}

/// # Safety
/// No-op bare-metal `mlock` stub (pages are resident in physical RAM).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mlock(_addr: *const u8, _len: usize) -> i32 {
    0
}

/// # Safety
/// No-op bare-metal `munlock` stub.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn munlock(_addr: *const u8, _len: usize) -> i32 {
    0
}

/// # Safety
/// No-op bare-metal `msync` stub.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn msync(_addr: *mut u8, _length: usize, _flags: i32) -> i32 {
    0
}

/// # Safety
/// Advances or queries the `MMAP_ARENA` break pointer under `BUMP_LOCK`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn sbrk(increment: isize) -> *mut u8 {
    lock_bump();
    let res = if increment <= 0 {
        let base = &raw mut MMAP_ARENA as *mut u8;
        base.add(MMAP_BUMP)
    } else {
        let ptr = bump_alloc_internal_opts(increment as usize, 16, true);
        if ptr.is_null() {
            *crate::__errno_location() = ENOMEM;
            MAP_FAILED
        } else {
            ptr
        }
    };
    unlock_bump();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mprotect_rejects_unmapped_and_freed_vma_spans_with_enomem() {
        let _guard = crate::test_mocks::lock_test();
        let _arena_guard = unsafe { super::super::lock_and_reset_arena_for_test() };
        unsafe {
            *crate::__errno_location() = 0;
            assert_eq!(
                mprotect(
                    VMA_RESERVE_BASE as *mut u8,
                    PAGE_SIZE,
                    PROT_READ | PROT_WRITE
                ),
                -1
            );
            assert_eq!(*crate::__errno_location(), ENOMEM);

            let span_len = 4 * VMA_SMALL_ALIGN;
            let base = mmap(
                core::ptr::null_mut(),
                span_len,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(base, MAP_FAILED);
            assert_eq!(mprotect(base, span_len, PROT_READ | PROT_WRITE), 0);
            assert_eq!(munmap(base.add(VMA_SMALL_ALIGN), VMA_SMALL_ALIGN), 0);

            for (ptr, len) in [(base, span_len), (base.add(VMA_SMALL_ALIGN), PAGE_SIZE)] {
                *crate::__errno_location() = 0;
                assert_eq!(mprotect(ptr, len, PROT_READ), -1);
                assert_eq!(*crate::__errno_location(), ENOMEM);
            }
            assert_eq!(mprotect(base, VMA_SMALL_ALIGN, PROT_READ), 0);
            assert_eq!(
                mprotect(
                    base.add(2 * VMA_SMALL_ALIGN),
                    2 * VMA_SMALL_ALIGN,
                    PROT_READ
                ),
                0
            );
            assert_eq!(munmap(base, VMA_SMALL_ALIGN), 0);
            assert_eq!(
                munmap(base.add(2 * VMA_SMALL_ALIGN), 2 * VMA_SMALL_ALIGN),
                0
            );

            *crate::__errno_location() = 0;
            assert_eq!(mprotect(base, PAGE_SIZE, PROT_READ | PROT_WRITE), -1);
            assert_eq!(*crate::__errno_location(), ENOMEM);
        }
    }

    #[test]
    fn high_arena_partial_munmap_and_live_low_mmap_table_reclamation() {
        unsafe fn unmap_hi(
            hi: &mut super::super::high_arena::HighArenaState,
            base: usize,
            ptr: *mut u8,
            len: usize,
        ) {
            let end = base + hi.bump();
            assert_eq!(
                munmap_tracked_arena_block_locked(ptr, len, base, end, false, |p| hi.free(p)),
                Ok(())
            );
        }

        let _guard = crate::test_mocks::lock_test();
        let _arena_guard = unsafe { super::super::lock_and_reset_arena_for_test() };
        const BACKING_CAP: usize = 512 * 1024;
        let layout = std::alloc::Layout::from_size_align(BACKING_CAP, PAGE_SIZE)
            .expect("valid high arena test layout");
        unsafe {
            let raw = std::alloc::alloc_zeroed(layout);
            assert!(!raw.is_null());
            let base = raw as usize;
            let mut hi = super::super::high_arena::HighArenaState::new(base, BACKING_CAP);

            let blk = hi.alloc(16 * PAGE_SIZE, PAGE_SIZE, true, |_nb| true);
            assert!(!blk.is_null());
            assert!(record_live_low_mmap_locked(blk as usize, 16 * PAGE_SIZE));
            let kept_mid = blk.add(4 * PAGE_SIZE);
            core::ptr::write_bytes(kept_mid, 0xA7, 8 * PAGE_SIZE);

            // Prefix unmap [0..4P) preserves kept suffix and recycles prefix cleanly.
            unmap_hi(&mut hi, base, blk, 4 * PAGE_SIZE);
            let recycled = hi.alloc(2 * PAGE_SIZE, PAGE_SIZE, true, |_nb| true);
            assert_eq!(recycled, blk);
            for off in [0usize, PAGE_SIZE, 8 * PAGE_SIZE - 1] {
                assert_eq!(*kept_mid.add(off), 0xA7);
            }
            hi.free(recycled);

            // Tail unmap [12P..16P) + final unmap [4P..12P) rewinds high arena bump to 0.
            unmap_hi(&mut hi, base, blk.add(12 * PAGE_SIZE), 4 * PAGE_SIZE);
            assert_eq!(*kept_mid, 0xA7);
            unmap_hi(&mut hi, base, kept_mid, 8 * PAGE_SIZE);
            assert_eq!(hi.bump(), 0);
            std::alloc::dealloc(raw, layout);

            // Stale LIVE_LOW_MMAPS slots are reclaimed; genuinely full table fails closed (ENOMEM).
            let stale_base = ((&raw const MMAP_ARENA as *const u8) as usize)
                + super::super::MMAP_ARENA_SIZE
                - PAGE_SIZE;
            super::super::live_low_mmaps::fill_live_low_mmaps_for_test(stale_base, PAGE_SIZE);
            let p1 = mmap_alloc_pages(PAGE_SIZE, PAGE_SIZE);
            assert!(!p1.is_null());
            let p1_sz = super::super::get_block_size(p1, PAGE_SIZE);
            super::super::live_low_mmaps::fill_live_low_mmaps_for_test(p1 as usize, p1_sz);
            *crate::__errno_location() = 0;
            assert!(mmap_alloc_pages(PAGE_SIZE, PAGE_SIZE).is_null());
            assert_eq!(*crate::__errno_location(), ENOMEM);
            reset_vma_for_test();
            super::super::freelist_free(p1);
        }
    }

    #[test]
    fn ring0_kernel_jit_windows_enforce_strict_bounds_and_overflow_checks() {
        assert!(is_in_ring0_kernel_jit_window(
            KERNEL_JIT_CODE_BASE,
            PAGE_SIZE
        ));
        assert!(is_in_ring0_kernel_jit_window(
            KERNEL_JIT_CODE_BASE,
            KERNEL_JIT_CODE_END - KERNEL_JIT_CODE_BASE
        ));
        assert!(!is_in_ring0_kernel_jit_window(
            KERNEL_JIT_CODE_BASE - PAGE_SIZE,
            PAGE_SIZE
        ));
        assert!(!is_in_ring0_kernel_jit_window(
            KERNEL_JIT_CODE_BASE,
            KERNEL_JIT_CODE_END - KERNEL_JIT_CODE_BASE + PAGE_SIZE
        ));
        assert!(is_in_ring0_kernel_jit_window(
            KERNEL_WASM_CODE_BASE,
            KERNEL_WASM_CODE_END - KERNEL_WASM_CODE_BASE
        ));
        assert!(!is_in_ring0_kernel_jit_window(
            KERNEL_WASM_CODE_END - PAGE_SIZE,
            2 * PAGE_SIZE
        ));
        assert!(!is_in_ring0_kernel_jit_window(
            KERNEL_JIT_CODE_BASE,
            usize::MAX
        ));
    }
}
