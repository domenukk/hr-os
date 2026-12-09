//! Bare-metal heap and virtual memory allocator.
//!
//! Routes all C (`malloc`/`free`/`realloc`/`calloc`/`posix_memalign`), Rust
//! (`__rust_alloc*` / `__rg_*`), and jemalloc (`_rjem_*`) symbols through a
//! `BUMP_LOCK`-protected segregated freelist backed by `MMAP_ARENA` (`1,400 MiB`)
//! and `HIGH_ARENA_BASE` (`720 MiB`), plus a `512 GiB` `PML4[1]` demand-backed
//! W^X virtual reservation arena (`memory_mmap`) for SpiderMonkey JIT and Wasm.
//! Must not call `alloc::alloc` internally to avoid recursive global-allocator entry.

#[cfg(test)]
use crate::errno_impl::EINVAL;

mod high_arena;
mod live_low_mmaps;
mod memory_jemalloc;
mod memory_mmap;
mod memory_sort;
mod vma_backend;
#[cfg(not(test))]
use high_arena::high_arena_committed_limit;
pub use memory_jemalloc::*;
pub use memory_mmap::*;
pub use memory_sort::*;

/// Minimum allocation alignment.
pub(super) const MIN_ALIGN: usize = 16;
/// Allocation header size storing block magic & size.
pub(super) const HEADER_SIZE: usize = 16;

pub(super) const ALLOC_MAGIC: usize = 0x5441_4c4c_4f43_4852; // "HRALLOCT" (prev in-use)
pub(super) const ALLOC_PREV_FREE_MAGIC: usize = 0x5041_4c4c_4f43_4852; // "HRALLOCP" (prev free)
pub(super) const FREE_MAGIC: usize = 0x4545_5246_4f43_4852; // "HRFREEOC"

#[inline(always)]
pub(super) fn is_alloc_magic(magic: usize) -> bool {
    magic == ALLOC_MAGIC || magic == ALLOC_PREV_FREE_MAGIC
}

#[repr(C, align(16))]
pub(super) struct AllocHeader {
    pub(super) magic: usize,
    pub(super) size: usize,
}

/// Safe helper to read block payload size from the preceding header.
pub(crate) unsafe fn get_block_size(ptr: *mut u8, fallback_size: usize) -> usize {
    if ptr.is_null() {
        return 0;
    }
    let ptr_addr = ptr as usize;
    if (ptr_addr & (MIN_ALIGN - 1)) != 0 {
        return fallback_size;
    }
    let base = &raw mut MMAP_ARENA as *mut u8;
    let base_addr = base as usize;
    if ptr_addr >= base_addr + HEADER_SIZE && ptr_addr < base_addr + MMAP_ARENA_SIZE {
        let hdr = ptr.sub(HEADER_SIZE) as *const AllocHeader;
        if is_alloc_magic((*hdr).magic) && (*hdr).size <= MMAP_ARENA_SIZE {
            return (*hdr).size;
        }
    }
    #[cfg(not(test))]
    if (HIGH_ARENA_BASE + HEADER_SIZE..HIGH_ARENA_BASE + high_arena::high_arena_bump())
        .contains(&ptr_addr)
    {
        let hdr = ptr.sub(HEADER_SIZE) as *const AllocHeader;
        if is_alloc_magic((*hdr).magic) && (*hdr).size <= HIGH_ARENA_SIZE {
            return (*hdr).size;
        }
    }
    fallback_size
}

// ==========================================================================
// External allocator API for HrAllocator (GlobalAlloc) and C/jemalloc shims
// Protected by re-entrant `BUMP_LOCK` across `MMAP_ARENA` (1,400 MiB) and
// `HIGH_ARENA_BASE` (720 MiB), with large/PROT_NONE spans in `PML4[1]` (512 GiB).
// ==========================================================================

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
static BUMP_LOCK: AtomicBool = AtomicBool::new(false);
static BUMP_LOCK_HOLDER: AtomicUsize = AtomicUsize::new(usize::MAX);
static BUMP_LOCK_DEPTH: AtomicUsize = AtomicUsize::new(0);
static BUMP_LOCK_SAVED_IRQ: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
fn bump_mask_local_irqs() -> u64 {
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    unsafe {
        let flags: u64;
        core::arch::asm!("pushfq; pop {}; cli", out(reg) flags, options(nomem));
        return flags;
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    unsafe {
        let daif: u64;
        core::arch::asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
        core::arch::asm!("msr daifset, #2", options(nomem, nostack));
        return daif;
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    )))]
    {
        0
    }
}

#[inline(always)]
fn bump_restore_local_irqs(saved: u64) {
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    if (saved & (1 << 9)) != 0 {
        unsafe {
            core::arch::asm!("sti", options(nomem, nostack));
        }
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    if (saved & (1 << 7)) == 0 {
        unsafe {
            core::arch::asm!("msr daifclr, #2", options(nomem, nostack));
        }
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    )))]
    core::hint::black_box(saved);
}

#[inline(always)]
unsafe fn current_bump_owner_id() -> usize {
    #[cfg(not(test))]
    {
        crate::pthread::CURRENT_SLOT
    }
    #[cfg(all(test, target_arch = "x86_64"))]
    {
        let tp: usize;
        core::arch::asm!("mov {}, fs:[0]", out(reg) tp, options(nostack, preserves_flags, readonly));
        tp
    }
    #[cfg(all(test, not(target_arch = "x86_64")))]
    {
        extern "C" {
            fn pthread_self() -> usize;
        }
        pthread_self()
    }
}

#[inline(always)]
fn bump_irqs_were_enabled(saved: u64) -> bool {
    #[cfg(all(
        target_arch = "x86_64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    {
        (saved & (1 << 9)) != 0
    }
    #[cfg(all(
        target_arch = "aarch64",
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    ))]
    {
        (saved & (1 << 7)) == 0
    }
    #[cfg(not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_os = "none",
        not(feature = "servo_user"),
        not(test)
    )))]
    {
        core::hint::black_box(saved);
        true
    }
}

pub(super) unsafe fn lock_bump() {
    let mut saved_irq = bump_mask_local_irqs();
    let mut cur = current_bump_owner_id();
    if BUMP_LOCK.load(Ordering::Acquire) && BUMP_LOCK_HOLDER.load(Ordering::Acquire) == cur {
        BUMP_LOCK_DEPTH.fetch_add(1, Ordering::AcqRel);
        // Outer acquisition on this CPU/thread already owns saved IRQ state and masked IRQs.
        return;
    }
    let mut spins: usize = 0;
    while BUMP_LOCK.swap(true, Ordering::Acquire) {
        bump_restore_local_irqs(saved_irq);
        spins = spins.wrapping_add(1);
        if spins == 100_000 {
            crate::serial_write(b"[BUMP_LOCK WAIT]\r\n");
        }
        core::hint::spin_loop();
        // Never cooperatively yield while IRQs were already masked by a caller's IRQ spinlock.
        if bump_irqs_were_enabled(saved_irq) {
            crate::pthread::schedule();
        }
        saved_irq = bump_mask_local_irqs();
        cur = current_bump_owner_id();
    }
    BUMP_LOCK_SAVED_IRQ.store(saved_irq, Ordering::Relaxed);
    BUMP_LOCK_HOLDER.store(cur, Ordering::Release);
    BUMP_LOCK_DEPTH.store(1, Ordering::Release);
}

pub(super) unsafe fn unlock_bump() {
    let prev = BUMP_LOCK_DEPTH.load(Ordering::Acquire);
    if prev > 1 {
        BUMP_LOCK_DEPTH.store(prev - 1, Ordering::Release);
        return;
    }
    let saved_irq = BUMP_LOCK_SAVED_IRQ.load(Ordering::Relaxed);
    BUMP_LOCK_HOLDER.store(usize::MAX, Ordering::Release);
    BUMP_LOCK_DEPTH.store(0, Ordering::Release);
    BUMP_LOCK.store(false, Ordering::Release);
    bump_restore_local_irqs(saved_irq);
}

/// Allocates `size` uninitialized bytes aligned to `align` from the bare-metal heap arena.
///
/// # Safety
/// `align` must be a non-zero power of two (clamped to `>= 16`).
pub unsafe fn bump_alloc(size: usize, align: usize) -> *mut u8 {
    lock_bump();
    let res = bump_alloc_internal_opts(size, align, false);
    unlock_bump();
    res
}

/// Allocates `size` zero-initialized bytes aligned to `align` from the bare-metal heap arena.
///
/// # Safety
/// `align` must be a non-zero power of two (clamped to `>= 16`).
pub unsafe fn bump_alloc_zeroed(size: usize, align: usize) -> *mut u8 {
    lock_bump();
    let res = bump_alloc_internal_opts(size, align.max(MIN_ALIGN), true);
    unlock_bump();
    res
}

/// Global C-visible entry point for `bump_alloc`, used by the assembly trampoline.
///
/// # Safety
/// `align` must be a non-zero power of two.
#[no_mangle]
pub unsafe extern "C" fn bump_alloc_global(size: usize, align: usize) -> *mut u8 {
    bump_alloc(size, align)
}

#[inline]
pub(super) fn round_up_payload_size(size: usize) -> Option<usize> {
    size.max(MIN_PAYLOAD)
        .checked_add(MIN_ALIGN - 1)
        .map(|n| n & !(MIN_ALIGN - 1))
}

pub(super) unsafe fn bump_realloc_impl(
    ptr: *mut u8,
    old_size_hint: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    lock_bump();
    let res = bump_realloc_impl_internal(ptr, old_size_hint, align, new_size);
    unlock_bump();
    res
}

unsafe fn try_expand_arena_block_in_place(
    ptr: *mut u8,
    _copy_size: usize,
    actual_new_size: usize,
) -> bool {
    let base = &raw mut MMAP_ARENA as *mut u8;
    let base_addr = base as usize;
    let ptr_addr = ptr as usize;
    if (ptr_addr & (MIN_ALIGN - 1)) != 0 {
        return false;
    }
    if ptr_addr < base_addr + HEADER_SIZE || ptr_addr >= base_addr + MMAP_ARENA_SIZE {
        #[cfg(not(test))]
        {
            return high_arena::high_arena_try_expand_in_place(ptr, _copy_size, actual_new_size);
        }
        #[cfg(test)]
        {
            return false;
        }
    }
    let arena_limit = base_addr + MMAP_BUMP;
    if ptr_addr >= arena_limit {
        return false;
    }
    let hdr = ptr.sub(HEADER_SIZE) as *mut AllocHeader;
    if !is_alloc_magic((*hdr).magic) {
        return false;
    }
    let blk_size = (*hdr).size;
    if !(MIN_PAYLOAD..=MMAP_ARENA_SIZE).contains(&blk_size) {
        return false;
    }
    let Some(next_node_addr) = ptr_addr.checked_add(blk_size).filter(|&n| n <= arena_limit) else {
        return false;
    };
    if blk_size >= actual_new_size {
        return true;
    }
    let next_node = next_node_addr as *mut FreeBlockNode;
    if is_valid_bounded_free_node(next_node, base_addr, arena_limit, MMAP_ARENA_SIZE) {
        if let Some(combined_capacity) = blk_size
            .checked_add(HEADER_SIZE)
            .and_then(|v| v.checked_add((*next_node).size))
        {
            if combined_capacity >= actual_new_size {
                unlink_free_node(next_node);
                let rem_bytes = combined_capacity.saturating_sub(actual_new_size);
                if rem_bytes >= HEADER_SIZE + MIN_PAYLOAD {
                    let rem_node = (ptr.add(actual_new_size)) as *mut FreeBlockNode;
                    (*rem_node).size = rem_bytes - HEADER_SIZE;
                    insert_free_node(rem_node);
                    (*hdr).size = actual_new_size;
                } else {
                    (*hdr).size = combined_capacity;
                    set_next_block_prev_free(ptr_addr + combined_capacity, false);
                }
                return true;
            }
        }
    }
    if next_node_addr == arena_limit {
        let needed_extra = actual_new_size - blk_size;
        if MMAP_BUMP
            .checked_add(needed_extra)
            .is_some_and(|nb| nb <= MMAP_ARENA_SIZE)
        {
            MMAP_BUMP += needed_extra;
            TOP_PREV_FREE = false;
            if MMAP_BUMP > MMAP_DIRTY_WATERMARK {
                MMAP_DIRTY_WATERMARK = MMAP_BUMP;
            }
            (*hdr).size = actual_new_size;
            return true;
        }
    }
    false
}

unsafe fn bump_realloc_impl_internal(
    ptr: *mut u8,
    old_size_hint: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    if new_size == 0 {
        if !ptr.is_null() {
            freelist_free_internal(ptr);
        }
        return core::ptr::null_mut();
    }
    let actual_align = align.max(MIN_ALIGN);
    if !actual_align.is_power_of_two() {
        return core::ptr::null_mut();
    }
    let Some(actual_new_size) = round_up_payload_size(new_size) else {
        return core::ptr::null_mut();
    };
    if ptr.is_null() {
        return bump_alloc_internal(new_size, actual_align);
    }
    let fallback_size = if old_size_hint > 0 {
        old_size_hint
    } else {
        new_size
    };
    let copy_size = get_block_size(ptr, fallback_size);
    let is_aligned = (ptr as usize) & (actual_align - 1) == 0;
    if is_aligned && actual_new_size <= copy_size {
        return ptr;
    }
    if is_aligned && try_expand_arena_block_in_place(ptr, copy_size, actual_new_size) {
        return ptr;
    }
    let new_ptr = bump_alloc_internal(new_size, actual_align);
    if !new_ptr.is_null() {
        core::ptr::copy_nonoverlapping(ptr, new_ptr, copy_size.min(new_size));
        freelist_free_internal(ptr);
    }
    new_ptr
}

/// Static `.bss` heap arena (`16 MiB` under `slim_arena` for standalone microkernel & AArch64;
/// `64 MiB` under `servo_user` with demand-committed VMA overflow; `1,400 MiB` on Ring-0 Servo).
#[cfg(feature = "slim_arena")]
pub(super) const MMAP_ARENA_SIZE: usize = 16 * 1024 * 1024;
#[cfg(all(not(feature = "slim_arena"), feature = "servo_user"))]
pub(super) const MMAP_ARENA_SIZE: usize = 64 * 1024 * 1024;
#[cfg(all(not(feature = "slim_arena"), not(feature = "servo_user")))]
pub(super) const MMAP_ARENA_SIZE: usize = 1400 * 1024 * 1024;
/// Configured static `.bss` heap capacity in bytes for the active feature profile.
pub const CONFIGURED_MMAP_ARENA_SIZE: usize = MMAP_ARENA_SIZE;
/// Secondary heap overflow arena (`0x9000_0000 .. 0xBD00_0000` in Ring-0; demand-committed VMA
/// overflow above `VMA_RESERVE_END` in Ring-3/EL0t `servo_user`).
#[cfg(not(feature = "servo_user"))]
pub const HIGH_ARENA_BASE: usize = 0x9000_0000;
#[cfg(all(feature = "servo_user", not(target_arch = "aarch64")))]
pub const HIGH_ARENA_BASE: usize = 0x0000_00F8_0000_0000;
#[cfg(all(feature = "servo_user", target_arch = "aarch64"))]
pub const HIGH_ARENA_BASE: usize = 0x0000_0038_0000_0000;

#[cfg(not(feature = "servo_user"))]
pub const HIGH_ARENA_SIZE: usize = 0x2D00_0000;
#[cfg(all(feature = "servo_user", not(target_arch = "aarch64")))]
pub const HIGH_ARENA_SIZE: usize = 0x2000_0000;
#[cfg(all(feature = "servo_user", target_arch = "aarch64"))]
pub const HIGH_ARENA_SIZE: usize = 0x3000_0000;

#[repr(C, align(4096))]
pub(super) struct MmapArena {
    data: [u8; MMAP_ARENA_SIZE],
}

// SAFETY: All accesses to `MMAP_ARENA`, `MMAP_BUMP`, `FREE_BINS`, and VMA spans
// are serialized under re-entrant `BUMP_LOCK` (`lock_bump` / `unlock_bump`).
pub(super) static mut MMAP_ARENA: MmapArena = MmapArena {
    data: [0; MMAP_ARENA_SIZE],
};
pub(super) static mut MMAP_BUMP: usize = 0; // Current offset into the arena
pub(super) static mut TOP_PREV_FREE: bool = false; // Whether block ending at MMAP_BUMP is free
static mut MMAP_DIRTY_WATERMARK: usize = 0; // Highest arena offset ever handed out
static mut BUMP_CALL_COUNT: usize = 0;

/// Returns `(used_bytes, total_bytes, alloc_call_count)` for the static bare-metal arena.
///
/// # Safety
/// Reads static arena counters; best called while quiescent or under `BUMP_LOCK`.
pub unsafe fn get_arena_stats() -> (usize, usize, usize) {
    #[cfg(not(test))]
    {
        let high_used = high_arena::high_arena_bump();
        let high_cap = high_arena::high_arena_committed_limit().max(HIGH_ARENA_SIZE);
        (
            MMAP_BUMP.saturating_add(high_used),
            MMAP_ARENA_SIZE.saturating_add(high_cap),
            BUMP_CALL_COUNT,
        )
    }
    #[cfg(test)]
    {
        (MMAP_BUMP, MMAP_ARENA_SIZE, BUMP_CALL_COUNT)
    }
}

/// Emits arena base and bump offset to UART when `SERIAL_VERBOSE_LOG` is enabled.
///
/// # Safety
/// Reads `MMAP_ARENA` address and `MMAP_BUMP`.
pub unsafe fn debug_log_arena() {
    if !crate::is_serial_verbose() {
        return;
    }
    let base = &raw mut MMAP_ARENA as *mut u8;
    crate::serial_write(b"[arena] base=");
    print_hex_serial(base as u64);
    crate::serial_write(b" bump=");
    print_hex_serial(MMAP_BUMP as u64);
    crate::serial_write(b"\r\n");
}

/// # Safety
/// C-ABI wrapper around `debug_log_arena`.
#[no_mangle]
pub unsafe extern "C" fn hr_debug_log_arena() {
    debug_log_arena();
}

/// Minimum payload size: 32 bytes ensures FreeBlockNode (32 bytes) and footer (8 bytes) fit without overlap.
pub(super) const MIN_PAYLOAD: usize = 32;

#[repr(C, align(16))]
pub(super) struct FreeBlockNode {
    pub(super) magic: usize,
    pub(super) size: usize,
    pub(super) next: *mut FreeBlockNode,
    pub(super) prev: *mut FreeBlockNode,
}

pub(super) const NUM_BINS: usize = 26;
const MIN_BIN_SHIFT: usize = 6; // 64 bytes (1 << 6)
/// Maximum nodes probed inside `target_bin` before advancing to a larger bin (`O(1)` head pop)
/// or bump allocation when arena bump capacity remains.
const MAX_EXACT_BIN_PROBE: usize = 8;

static mut FREE_BINS: [*mut FreeBlockNode; NUM_BINS] = [core::ptr::null_mut(); NUM_BINS];
static mut BIN_MASK: u32 = 0;

#[inline(always)]
pub(super) fn get_bin_index(size: usize) -> usize {
    if size <= 48 {
        0
    } else if size <= 64 {
        1
    } else {
        let shift = (usize::BITS - 1 - (size - 1).leading_zeros()) as usize;
        let idx = shift - MIN_BIN_SHIFT + 2;
        if idx >= NUM_BINS {
            NUM_BINS - 1
        } else {
            idx
        }
    }
}

#[inline]
unsafe fn set_next_block_prev_free(next_hdr_addr: usize, prev_is_free: bool) {
    let base_addr = (&raw mut MMAP_ARENA as *mut u8) as usize;
    let limit_addr = base_addr + MMAP_BUMP;
    if next_hdr_addr == limit_addr {
        TOP_PREV_FREE = prev_is_free;
    } else if next_hdr_addr >= base_addr && next_hdr_addr + HEADER_SIZE <= limit_addr {
        let next_hdr = next_hdr_addr as *mut AllocHeader;
        if is_alloc_magic((*next_hdr).magic) {
            (*next_hdr).magic = if prev_is_free {
                ALLOC_PREV_FREE_MAGIC
            } else {
                ALLOC_MAGIC
            };
        }
    }
}

/// Link a free block into the appropriate segregated bin and write its boundary-tag footer.
pub(super) unsafe fn insert_free_node(node: *mut FreeBlockNode) {
    if node.is_null() {
        return;
    }
    let size = (*node).size;
    let bin_idx = get_bin_index(size);
    let head = FREE_BINS[bin_idx];
    (*node).magic = FREE_MAGIC;
    (*node).next = head;
    (*node).prev = core::ptr::null_mut();
    if !head.is_null() {
        (*head).prev = node;
    }
    FREE_BINS[bin_idx] = node;
    BIN_MASK |= 1 << bin_idx;

    // Write footer tag at the end of the payload for O(1) left-coalescing
    let footer_ptr =
        (node as *mut u8).add(HEADER_SIZE + size - core::mem::size_of::<usize>()) as *mut usize;
    core::ptr::write_unaligned(footer_ptr, size);
    set_next_block_prev_free((node as usize) + HEADER_SIZE + size, true);
}

/// Unlink a free block from its segregated bin in O(1).
unsafe fn unlink_free_node(node: *mut FreeBlockNode) {
    if node.is_null() {
        return;
    }
    let base_addr = (&raw mut MMAP_ARENA as *mut u8) as usize;
    let limit_addr = base_addr + MMAP_BUMP;
    let size = (*node).size;
    let bin_idx = get_bin_index(size);
    let prev = (*node).prev;
    let next = (*node).next;
    let prev_valid = !prev.is_null()
        && (prev as usize) >= base_addr
        && (prev as usize) + HEADER_SIZE <= limit_addr
        && (*prev).magic == FREE_MAGIC;
    let next_valid = !next.is_null()
        && (next as usize) >= base_addr
        && (next as usize) + HEADER_SIZE <= limit_addr
        && (*next).magic == FREE_MAGIC;
    if prev_valid {
        (*prev).next = if next_valid {
            next
        } else {
            core::ptr::null_mut()
        };
    } else if FREE_BINS[bin_idx] == node {
        FREE_BINS[bin_idx] = if next_valid {
            next
        } else {
            core::ptr::null_mut()
        };
        if FREE_BINS[bin_idx].is_null() {
            BIN_MASK &= !(1 << bin_idx);
        }
    }
    if next_valid {
        (*next).prev = if prev_valid {
            prev
        } else {
            core::ptr::null_mut()
        };
    }
    (*node).magic = 0;
    (*node).next = core::ptr::null_mut();
    (*node).prev = core::ptr::null_mut();
    if (MIN_PAYLOAD..=MMAP_ARENA_SIZE).contains(&size) {
        if (node as usize) + HEADER_SIZE + size == limit_addr {
            TOP_PREV_FREE = false;
        }
        let footer_ptr =
            (node as *mut u8).add(HEADER_SIZE + size - core::mem::size_of::<usize>()) as *mut usize;
        if (footer_ptr as usize) + core::mem::size_of::<usize>() <= limit_addr {
            core::ptr::write_unaligned(footer_ptr, 0);
        }
    }
}

unsafe fn try_alloc_from_free_bins(
    actual_size: usize,
    actual_align: usize,
    zeroed: bool,
) -> *mut u8 {
    let target_bin = get_bin_index(actual_size);
    let arena_base_addr = (&raw mut MMAP_ARENA as *mut u8) as usize;
    let arena_limit_addr = arena_base_addr + MMAP_BUMP;
    let has_bump_headroom = MMAP_BUMP
        .checked_add(actual_size)
        .and_then(|v| v.checked_add(HEADER_SIZE))
        .is_some_and(|end| end <= MMAP_ARENA_SIZE);
    let mut candidate_mask = BIN_MASK & (!0u32 << target_bin);

    while candidate_mask != 0 {
        let bin_idx = candidate_mask.trailing_zeros() as usize;
        candidate_mask &= candidate_mask - 1;

        let mut curr = FREE_BINS[bin_idx];
        let mut tortoise = curr;
        let mut power = 1usize;
        let mut lam = 0usize;
        let mut probed = 0usize;
        while !curr.is_null() {
            if !is_valid_bounded_free_node(curr, arena_base_addr, arena_limit_addr, MMAP_ARENA_SIZE)
            {
                FREE_BINS[bin_idx] = core::ptr::null_mut();
                BIN_MASK &= !(1 << bin_idx);
                break;
            }
            let payload_ptr = (curr as *mut u8).add(HEADER_SIZE);
            let ptr_addr = payload_ptr as usize;
            let Some(padded_ptr) = ptr_addr.checked_add(actual_align - 1) else {
                break;
            };
            let mut aligned_addr = padded_ptr & !(actual_align - 1);
            let mut padding = aligned_addr - ptr_addr;
            while padding > 0 && padding < HEADER_SIZE + MIN_PAYLOAD {
                let Some(next_aligned) = aligned_addr.checked_add(actual_align) else {
                    break;
                };
                aligned_addr = next_aligned;
                padding = aligned_addr - ptr_addr;
            }

            if padding == 0 && (*curr).size >= actual_size {
                unlink_free_node(curr);
                let block_size = (*curr).size;
                let rem_bytes = block_size.saturating_sub(actual_size);
                let hdr = payload_ptr.sub(HEADER_SIZE) as *mut AllocHeader;
                (*hdr).magic = ALLOC_MAGIC;
                if rem_bytes >= HEADER_SIZE + MIN_PAYLOAD {
                    let rem_node = payload_ptr.add(actual_size) as *mut FreeBlockNode;
                    (*rem_node).size = rem_bytes - HEADER_SIZE;
                    insert_free_node(rem_node);
                    (*hdr).size = actual_size;
                    if zeroed {
                        core::ptr::write_bytes(payload_ptr, 0, actual_size);
                    }
                } else {
                    (*hdr).size = block_size;
                    set_next_block_prev_free(ptr_addr + block_size, false);
                    if zeroed {
                        core::ptr::write_bytes(payload_ptr, 0, block_size);
                    }
                }
                return payload_ptr;
            } else if padding >= HEADER_SIZE + MIN_PAYLOAD
                && (*curr).size >= actual_size.saturating_add(padding)
            {
                unlink_free_node(curr);
                let orig_size = (*curr).size;
                (*curr).size = padding - HEADER_SIZE;
                let ret_ptr = aligned_addr as *mut u8;
                let after_pad_size = orig_size - padding;
                let rem_bytes = after_pad_size.saturating_sub(actual_size);
                let hdr = ret_ptr.sub(HEADER_SIZE) as *mut AllocHeader;
                (*hdr).magic = ALLOC_PREV_FREE_MAGIC;
                if rem_bytes >= HEADER_SIZE + MIN_PAYLOAD {
                    let rem_node = ret_ptr.add(actual_size) as *mut FreeBlockNode;
                    (*rem_node).size = rem_bytes - HEADER_SIZE;
                    insert_free_node(rem_node);
                    (*hdr).size = actual_size;
                    insert_free_node(curr);
                    if zeroed {
                        core::ptr::write_bytes(ret_ptr, 0, actual_size);
                    }
                } else {
                    (*hdr).size = after_pad_size;
                    insert_free_node(curr);
                    set_next_block_prev_free((ret_ptr as usize) + after_pad_size, false);
                    if zeroed {
                        core::ptr::write_bytes(ret_ptr, 0, after_pad_size);
                    }
                }
                return ret_ptr;
            }
            let next = (*curr).next;
            if next == tortoise {
                FREE_BINS[bin_idx] = core::ptr::null_mut();
                BIN_MASK &= !(1 << bin_idx);
                break;
            }
            probed += 1;
            if bin_idx == target_bin
                && probed >= MAX_EXACT_BIN_PROBE
                && (candidate_mask != 0 || has_bump_headroom)
            {
                break;
            }
            curr = next;
            lam += 1;
            if lam == power {
                tortoise = curr;
                power = power.saturating_mul(2);
                lam = 0;
            }
        }
    }
    core::ptr::null_mut()
}

#[inline]
pub(crate) unsafe fn is_valid_bounded_free_node(
    node: *const FreeBlockNode,
    arena_start: usize,
    arena_limit: usize,
    max_arena_size: usize,
) -> bool {
    if node.is_null() || ((node as usize) & (MIN_ALIGN - 1)) != 0 {
        return false;
    }
    let addr = node as usize;
    let Some(min_end) = addr.checked_add(HEADER_SIZE + MIN_PAYLOAD) else {
        return false;
    };
    if addr < arena_start || min_end > arena_limit || (*node).magic != FREE_MAGIC {
        return false;
    }
    let sz = (*node).size;
    if !(MIN_PAYLOAD..=max_arena_size).contains(&sz) {
        return false;
    }
    addr.checked_add(HEADER_SIZE)
        .and_then(|v| v.checked_add(sz))
        .is_some_and(|full_end| full_end <= arena_limit)
}

#[inline]
pub(super) unsafe fn bump_alloc_internal(size: usize, align: usize) -> *mut u8 {
    bump_alloc_internal_opts(size, align, false)
}

/// Bump-allocate raw pages from the static arena, searching segregated freelist first.
/// Zeroes returned payload strictly when `zeroed == true` (skipping redundant `.bss` zero-fill).
pub(super) unsafe fn bump_alloc_internal_opts(size: usize, align: usize, zeroed: bool) -> *mut u8 {
    BUMP_CALL_COUNT += 1;

    let actual_align = align.max(MIN_ALIGN);
    if !actual_align.is_power_of_two() {
        return core::ptr::null_mut();
    }
    let Some(actual_size) = round_up_payload_size(size) else {
        return core::ptr::null_mut();
    };

    let recycled = try_alloc_from_free_bins(actual_size, actual_align, zeroed);
    if !recycled.is_null() {
        return recycled;
    }

    let base = &raw mut MMAP_ARENA as *mut u8;
    let base_addr = base as usize;
    let old_bump = MMAP_BUMP;
    let Some(padded_payload_addr) = base_addr
        .checked_add(old_bump)
        .and_then(|v| v.checked_add(HEADER_SIZE))
        .and_then(|v| v.checked_add(actual_align - 1))
    else {
        return core::ptr::null_mut();
    };
    let mut aligned_payload_addr = padded_payload_addr & !(actual_align - 1);
    while aligned_payload_addr - HEADER_SIZE > base_addr + old_bump
        && (aligned_payload_addr - HEADER_SIZE) - (base_addr + old_bump) < HEADER_SIZE + MIN_PAYLOAD
    {
        let Some(next_aligned) = aligned_payload_addr.checked_add(actual_align) else {
            return core::ptr::null_mut();
        };
        aligned_payload_addr = next_aligned;
    }
    let payload_offset = aligned_payload_addr - base_addr;
    let hdr_offset = payload_offset - HEADER_SIZE;
    let Some(new_bump) = payload_offset
        .checked_add(actual_size)
        .filter(|&nb| nb <= MMAP_ARENA_SIZE)
    else {
        #[cfg(not(test))]
        {
            return high_arena::try_high_arena_fallback(actual_size, actual_align, zeroed);
        }
        #[cfg(test)]
        {
            return core::ptr::null_mut();
        }
    };

    let prev_top_was_free = TOP_PREV_FREE;
    let prev_watermark = MMAP_DIRTY_WATERMARK;
    MMAP_BUMP = new_bump;
    TOP_PREV_FREE = false;
    if new_bump > MMAP_DIRTY_WATERMARK {
        MMAP_DIRTY_WATERMARK = new_bump;
    }
    let ptr = base.add(payload_offset);
    let hdr = base.add(hdr_offset) as *mut AllocHeader;
    (*hdr).magic = if hdr_offset == old_bump && prev_top_was_free {
        ALLOC_PREV_FREE_MAGIC
    } else {
        ALLOC_MAGIC
    };
    (*hdr).size = actual_size;
    if hdr_offset > old_bump {
        let gap_size = hdr_offset - old_bump;
        if gap_size >= HEADER_SIZE + MIN_PAYLOAD {
            let pad_hdr = base.add(old_bump) as *mut AllocHeader;
            (*pad_hdr).magic = if prev_top_was_free {
                ALLOC_PREV_FREE_MAGIC
            } else {
                ALLOC_MAGIC
            };
            (*pad_hdr).size = gap_size - HEADER_SIZE;
            freelist_free_internal(base.add(old_bump + HEADER_SIZE));
        }
    }
    if zeroed && payload_offset < prev_watermark {
        let dirty_bytes = (prev_watermark - payload_offset).min(actual_size);
        core::ptr::write_bytes(ptr, 0, dirty_bytes);
    }
    ptr
}

/// Free a block and perform O(1) bidirectional coalescing with adjacent physical blocks.
pub(super) unsafe fn freelist_free_internal(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }

    let base = &raw mut MMAP_ARENA as *mut u8;
    let base_addr = base as usize;
    let ptr_addr = ptr as usize;
    if (ptr_addr & (MIN_ALIGN - 1)) != 0 {
        return;
    }

    let arena_limit = base_addr + MMAP_BUMP;
    if ptr_addr >= base_addr + HEADER_SIZE && ptr_addr < base_addr + MMAP_ARENA_SIZE {
        if ptr_addr >= arena_limit {
            return;
        }
        let mut node = ptr.sub(HEADER_SIZE) as *mut FreeBlockNode;
        let orig_magic = (*node).magic;
        if is_alloc_magic(orig_magic) {
            let mut payload_size = (*node).size;
            let mut node_addr = node as usize;
            if (MIN_PAYLOAD..=MMAP_ARENA_SIZE).contains(&payload_size)
                && node_addr
                    .checked_add(HEADER_SIZE)
                    .and_then(|v| v.checked_add(payload_size))
                    .is_some_and(|end| end <= arena_limit)
            {
                // Clear magic before left-coalescing so double-freeing `ptr` cannot pass
                // `is_alloc_magic` and link an interior overlapping block into the freelist.
                (*node).magic = 0;

                // 1. Only inspect prev_footer_ptr when ALLOC_PREV_FREE_MAGIC proves left neighbor
                //    is a free block (never touching in-use PROT_NONE / PROT_READ mmap pages).
                if orig_magic == ALLOC_PREV_FREE_MAGIC
                    && node_addr >= base_addr + HEADER_SIZE + MIN_PAYLOAD
                {
                    let prev_footer_ptr =
                        (node_addr - core::mem::size_of::<usize>()) as *const usize;
                    let prev_size = core::ptr::read_unaligned(prev_footer_ptr);
                    if prev_size >= MIN_PAYLOAD
                        && (prev_size & 15) == 0
                        && prev_size <= (node_addr - base_addr - HEADER_SIZE)
                    {
                        let prev_node = (node_addr - prev_size - HEADER_SIZE) as *mut FreeBlockNode;
                        if is_valid_bounded_free_node(
                            prev_node,
                            base_addr,
                            arena_limit,
                            MMAP_ARENA_SIZE,
                        ) && (*prev_node).size == prev_size
                        {
                            unlink_free_node(prev_node);
                            node = prev_node;
                            node_addr = node as usize;
                            payload_size += HEADER_SIZE + prev_size;
                            (*node).size = payload_size;
                        }
                    }
                }

                // 2. Check right neighbor (next physical block)
                let next_node_addr = node_addr + HEADER_SIZE + payload_size;
                let next_node = next_node_addr as *mut FreeBlockNode;
                if is_valid_bounded_free_node(next_node, base_addr, arena_limit, MMAP_ARENA_SIZE) {
                    let next_size = (*next_node).size;
                    unlink_free_node(next_node);
                    payload_size += HEADER_SIZE + next_size;
                    (*node).size = payload_size;
                }

                if node_addr + HEADER_SIZE + payload_size == arena_limit {
                    (*node).magic = 0;
                    (*node).size = 0;
                    MMAP_BUMP = node_addr - base_addr;
                    TOP_PREV_FREE = false;
                } else {
                    insert_free_node(node);
                }
            }
        }
    } else {
        #[cfg(not(test))]
        high_arena::high_arena_free(ptr);
    }
}

/// Active block freelist deallocation with automatic coalescing of adjacent free blocks.
///
/// # Safety
/// `ptr` must be null or a pointer previously allocated from `MMAP_ARENA` / `HIGH_ARENA_BASE`.
pub unsafe fn freelist_free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    lock_bump();
    freelist_free_internal(ptr);
    unlock_bump();
}

/// Writes a hexadecimal `0x...` representation of `val` to the debug UART.
///
/// # Safety
/// Safe to invoke when serial port I/O is available.
pub unsafe fn print_hex_serial(val: u64) {
    crate::serial_write(b"0x");
    if val == 0 {
        crate::serial_putchar(b'0');
        return;
    }
    let mut started = false;
    for shift in (0..16).rev() {
        let digit = ((val >> (shift * 4)) & 0xf) as u8;
        if digit != 0 || started || shift == 0 {
            started = true;
            let ch = if digit < 10 {
                b'0' + digit
            } else {
                b'a' + digit - 10
            };
            crate::serial_putchar(ch);
        }
    }
}

#[cfg(test)]
pub(crate) struct ArenaTestLockGuard;

#[cfg(test)]
impl Drop for ArenaTestLockGuard {
    fn drop(&mut self) {
        unsafe { unlock_bump() };
    }
}

#[cfg(test)]
pub(crate) unsafe fn lock_and_reset_arena_for_test() -> ArenaTestLockGuard {
    lock_bump();
    reset_arena_for_test();
    ArenaTestLockGuard
}

#[cfg(test)]
pub(crate) unsafe fn reset_arena_for_test() {
    memory_mmap::reset_vma_for_test();
    FREE_BINS = [core::ptr::null_mut(); NUM_BINS];
    BIN_MASK = 0;
    TOP_PREV_FREE = false;
    let base = &raw mut MMAP_ARENA as *mut u8;
    let aligned = (MMAP_BUMP + 4095) & !4095;
    if aligned + 4096 <= MMAP_ARENA_SIZE {
        core::ptr::write_bytes(base.add(aligned), 0, 64);
        MMAP_BUMP = aligned + 64;
    } else {
        core::ptr::write_bytes(base, 0, 64);
        MMAP_BUMP = 64;
    }
}

#[cfg(test)]
mod memory_tests;
