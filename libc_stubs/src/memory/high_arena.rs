//! Secondary overflow heap arena (`HIGH_ARENA`) with O(1) bidirectional boundary-tag coalescing,
//! aligned-block splitting, bump gap recovery, and in-place `realloc` expansion.
//!
//! Eliminates long-running idle fragmentation OOMs (e.g., repeated ~3 MiB framebuffer/tile
//! allocations during hours of steady clock repaints on `EL0t` `servo_user`).

#[cfg(not(test))]
use core::sync::atomic::{AtomicUsize, Ordering};

use super::{
    get_bin_index, is_alloc_magic, is_valid_bounded_free_node, AllocHeader, FreeBlockNode,
    ALLOC_MAGIC, ALLOC_PREV_FREE_MAGIC, FREE_MAGIC, HEADER_SIZE, MIN_ALIGN, MIN_PAYLOAD, NUM_BINS,
};
#[cfg(not(test))]
use super::{HIGH_ARENA_BASE, HIGH_ARENA_SIZE};

const FOOTER_SIZE: usize = core::mem::size_of::<usize>();

/// Self-contained segregated freelist state over a contiguous virtual region `[base, base + max_size)`.
pub(super) struct HighArenaState {
    base: usize,
    max_size: usize,
    bump: usize,
    top_prev_free: bool,
    bins: [*mut FreeBlockNode; NUM_BINS],
    bin_mask: u32,
}

impl HighArenaState {
    pub(super) const fn new(base: usize, max_size: usize) -> Self {
        Self {
            base,
            max_size,
            bump: 0,
            top_prev_free: false,
            bins: [core::ptr::null_mut(); NUM_BINS],
            bin_mask: 0,
        }
    }

    #[inline]
    pub(super) fn bump(&self) -> usize {
        self.bump
    }

    #[inline]
    unsafe fn set_next_prev_free(&mut self, next_hdr_addr: usize, prev_is_free: bool) {
        let limit = self.base + self.bump;
        if next_hdr_addr == limit {
            self.top_prev_free = prev_is_free;
        } else if next_hdr_addr >= self.base && next_hdr_addr + HEADER_SIZE <= limit {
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

    unsafe fn unlink_free(&mut self, node: *mut FreeBlockNode, bin_idx: usize) {
        let limit = self.base + self.bump;
        let sz = (*node).size;
        let prev = (*node).prev;
        let next = (*node).next;
        let prev_ok = is_valid_bounded_free_node(prev, self.base, limit, self.max_size);
        let next_ok = is_valid_bounded_free_node(next, self.base, limit, self.max_size);
        let safe_next = if next_ok { next } else { core::ptr::null_mut() };
        let safe_prev = if prev_ok { prev } else { core::ptr::null_mut() };
        if prev_ok {
            (*prev).next = safe_next;
        } else if self.bins[bin_idx] == node {
            self.bins[bin_idx] = safe_next;
            if safe_next.is_null() {
                self.bin_mask &= !(1 << bin_idx);
            }
        }
        if next_ok {
            (*next).prev = safe_prev;
        }
        (*node).magic = 0;
        (*node).next = core::ptr::null_mut();
        (*node).prev = core::ptr::null_mut();
        if (MIN_PAYLOAD..=self.max_size).contains(&sz) {
            let end_addr = (node as usize) + HEADER_SIZE + sz;
            if end_addr == limit {
                self.top_prev_free = false;
            }
            let footer_ptr = (end_addr - FOOTER_SIZE) as *mut usize;
            if end_addr <= limit {
                core::ptr::write_unaligned(footer_ptr, 0);
            }
        }
    }

    unsafe fn insert_free(&mut self, node: *mut FreeBlockNode, sz: usize) {
        let limit = self.base + self.bump;
        (*node).magic = FREE_MAGIC;
        (*node).size = sz;
        let bin = get_bin_index(sz);
        let head = self.bins[bin];
        let head_ok = is_valid_bounded_free_node(head, self.base, limit, self.max_size);
        (*node).next = if head_ok { head } else { core::ptr::null_mut() };
        (*node).prev = core::ptr::null_mut();
        if head_ok {
            (*head).prev = node;
        }
        self.bins[bin] = node;
        self.bin_mask |= 1 << bin;

        let end_addr = (node as usize) + HEADER_SIZE + sz;
        let footer_ptr = (end_addr - FOOTER_SIZE) as *mut usize;
        core::ptr::write_unaligned(footer_ptr, sz);
        self.set_next_prev_free(end_addr, true);
    }

    unsafe fn alloc_from_bins(
        &mut self,
        actual_size: usize,
        actual_align: usize,
        zeroed: bool,
    ) -> *mut u8 {
        let target_bin = get_bin_index(actual_size);
        let limit = self.base + self.bump;
        let mut candidate_mask = self.bin_mask & (!0u32 << target_bin);
        while candidate_mask != 0 {
            let bin_idx = candidate_mask.trailing_zeros() as usize;
            candidate_mask &= candidate_mask - 1;
            let mut curr = self.bins[bin_idx];
            let mut tortoise = curr;
            let mut power = 1usize;
            let mut lam = 0usize;
            while !curr.is_null() {
                if !is_valid_bounded_free_node(curr, self.base, limit, self.max_size) {
                    self.bins[bin_idx] = core::ptr::null_mut();
                    self.bin_mask &= !(1 << bin_idx);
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
                let block_size = (*curr).size;
                if padding == 0 && block_size >= actual_size {
                    self.unlink_free(curr, bin_idx);
                    let rem = block_size.saturating_sub(actual_size);
                    let hdr = curr as *mut AllocHeader;
                    (*hdr).magic = ALLOC_MAGIC;
                    if rem >= HEADER_SIZE + MIN_PAYLOAD {
                        (*hdr).size = actual_size;
                        let rem_node = payload_ptr.add(actual_size) as *mut FreeBlockNode;
                        self.insert_free(rem_node, rem - HEADER_SIZE);
                        if zeroed {
                            core::ptr::write_bytes(payload_ptr, 0, actual_size);
                        }
                    } else {
                        (*hdr).size = block_size;
                        self.set_next_prev_free(ptr_addr + block_size, false);
                        if zeroed {
                            core::ptr::write_bytes(payload_ptr, 0, block_size);
                        }
                    }
                    return payload_ptr;
                } else if padding >= HEADER_SIZE + MIN_PAYLOAD
                    && block_size >= actual_size.saturating_add(padding)
                {
                    self.unlink_free(curr, bin_idx);
                    let ret_ptr = aligned_addr as *mut u8;
                    let after_pad = block_size - padding;
                    let rem = after_pad.saturating_sub(actual_size);
                    let hdr = ret_ptr.sub(HEADER_SIZE) as *mut AllocHeader;
                    (*hdr).magic = ALLOC_PREV_FREE_MAGIC;
                    if rem >= HEADER_SIZE + MIN_PAYLOAD {
                        (*hdr).size = actual_size;
                        let rem_node = ret_ptr.add(actual_size) as *mut FreeBlockNode;
                        self.insert_free(rem_node, rem - HEADER_SIZE);
                    } else {
                        (*hdr).size = after_pad;
                        self.set_next_prev_free(aligned_addr + after_pad, false);
                    }
                    self.insert_free(curr, padding - HEADER_SIZE);
                    if zeroed {
                        core::ptr::write_bytes(ret_ptr, 0, (*hdr).size);
                    }
                    return ret_ptr;
                }
                let next = (*curr).next;
                if next == tortoise {
                    self.bins[bin_idx] = core::ptr::null_mut();
                    self.bin_mask &= !(1 << bin_idx);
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

    pub(super) unsafe fn alloc(
        &mut self,
        actual_size: usize,
        actual_align: usize,
        zeroed: bool,
        mut ensure_committed: impl FnMut(usize) -> bool,
    ) -> *mut u8 {
        if actual_size > self.max_size {
            return core::ptr::null_mut();
        }
        let recycled = self.alloc_from_bins(actual_size, actual_align, zeroed);
        if !recycled.is_null() {
            return recycled;
        }
        let old_bump = self.bump;
        let Some(padded) = self
            .base
            .checked_add(old_bump)
            .and_then(|v| v.checked_add(HEADER_SIZE))
            .and_then(|v| v.checked_add(actual_align - 1))
        else {
            return core::ptr::null_mut();
        };
        let mut aligned = padded & !(actual_align - 1);
        while aligned - HEADER_SIZE > self.base + old_bump
            && (aligned - HEADER_SIZE) - (self.base + old_bump) < HEADER_SIZE + MIN_PAYLOAD
        {
            let Some(next_aligned) = aligned.checked_add(actual_align) else {
                return core::ptr::null_mut();
            };
            aligned = next_aligned;
        }
        let payload_off = aligned - self.base;
        let hdr_off = payload_off - HEADER_SIZE;
        let Some(new_bump) = payload_off
            .checked_add(actual_size)
            .filter(|&nb| nb <= self.max_size)
        else {
            return core::ptr::null_mut();
        };
        if !ensure_committed(new_bump) {
            return core::ptr::null_mut();
        }
        let prev_top_free = self.top_prev_free;
        self.bump = new_bump;
        self.top_prev_free = false;
        let base_ptr = self.base as *mut u8;
        let ptr = base_ptr.add(payload_off);
        let hdr = base_ptr.add(hdr_off) as *mut AllocHeader;
        (*hdr).magic = if hdr_off == old_bump && prev_top_free {
            ALLOC_PREV_FREE_MAGIC
        } else {
            ALLOC_MAGIC
        };
        (*hdr).size = actual_size;
        if hdr_off > old_bump {
            let gap = hdr_off - old_bump;
            if gap >= HEADER_SIZE + MIN_PAYLOAD {
                let pad_hdr = base_ptr.add(old_bump) as *mut AllocHeader;
                (*pad_hdr).magic = if prev_top_free {
                    ALLOC_PREV_FREE_MAGIC
                } else {
                    ALLOC_MAGIC
                };
                (*pad_hdr).size = gap - HEADER_SIZE;
                self.free(base_ptr.add(old_bump + HEADER_SIZE));
            }
        }
        if zeroed {
            core::ptr::write_bytes(ptr, 0, actual_size);
        }
        ptr
    }

    pub(super) unsafe fn free(&mut self, ptr: *mut u8) {
        let ptr_addr = ptr as usize;
        let limit = self.base + self.bump;
        if (ptr_addr & (MIN_ALIGN - 1)) != 0
            || ptr_addr < self.base + HEADER_SIZE
            || ptr_addr >= limit
        {
            return;
        }
        let mut node = ptr.sub(HEADER_SIZE) as *mut FreeBlockNode;
        let orig_magic = (*node).magic;
        if !is_alloc_magic(orig_magic) {
            return;
        }
        let mut sz = (*node).size;
        if !(MIN_PAYLOAD..=self.max_size).contains(&sz)
            || (node as usize)
                .checked_add(HEADER_SIZE)
                .and_then(|v| v.checked_add(sz))
                .is_none_or(|e| e > limit)
        {
            return;
        }
        // Clear magic immediately so a double-free of `ptr` after left-coalescing cannot pass
        // `is_alloc_magic` and link an interior overlapping block into the freelist.
        (*node).magic = 0;
        let mut node_addr = node as usize;

        // 1. O(1) left-coalesce when ALLOC_PREV_FREE_MAGIC certifies the left neighbor is free.
        if orig_magic == ALLOC_PREV_FREE_MAGIC && node_addr >= self.base + HEADER_SIZE + MIN_PAYLOAD
        {
            let prev_footer = (node_addr - FOOTER_SIZE) as *const usize;
            let prev_sz = core::ptr::read_unaligned(prev_footer);
            if prev_sz >= MIN_PAYLOAD
                && (prev_sz & (MIN_ALIGN - 1)) == 0
                && prev_sz <= node_addr - self.base - HEADER_SIZE
            {
                let prev_node = (node_addr - prev_sz - HEADER_SIZE) as *mut FreeBlockNode;
                if is_valid_bounded_free_node(prev_node, self.base, limit, self.max_size)
                    && (*prev_node).size == prev_sz
                {
                    self.unlink_free(prev_node, get_bin_index(prev_sz));
                    node = prev_node;
                    node_addr = node as usize;
                    sz += HEADER_SIZE + prev_sz;
                }
            }
        }

        // 2. O(1) right-coalesce with adjacent physical free block.
        let right_addr = node_addr + HEADER_SIZE + sz;
        let right_node = right_addr as *mut FreeBlockNode;
        if is_valid_bounded_free_node(right_node, self.base, limit, self.max_size) {
            let next_sz = (*right_node).size;
            self.unlink_free(right_node, get_bin_index(next_sz));
            sz += HEADER_SIZE + next_sz;
        }

        // 3. Rewind bump watermark when the merged block touches the top of the arena.
        if node_addr + HEADER_SIZE + sz == limit {
            (*node).magic = 0;
            (*node).size = 0;
            self.bump = node_addr - self.base;
            self.top_prev_free = false;
        } else {
            self.insert_free(node, sz);
        }
    }

    pub(super) unsafe fn try_expand_in_place(
        &mut self,
        ptr: *mut u8,
        _copy_size: usize,
        actual_new_size: usize,
        mut ensure_committed: impl FnMut(usize) -> bool,
    ) -> bool {
        let ptr_addr = ptr as usize;
        let limit = self.base + self.bump;
        if (ptr_addr & (MIN_ALIGN - 1)) != 0
            || ptr_addr < self.base + HEADER_SIZE
            || ptr_addr >= limit
        {
            return false;
        }
        let hdr = ptr.sub(HEADER_SIZE) as *mut AllocHeader;
        if !is_alloc_magic((*hdr).magic) {
            return false;
        }
        let blk_size = (*hdr).size;
        if !(MIN_PAYLOAD..=self.max_size).contains(&blk_size) {
            return false;
        }
        let Some(right_addr) = ptr_addr.checked_add(blk_size).filter(|&r| r <= limit) else {
            return false;
        };
        if blk_size >= actual_new_size {
            return true;
        }
        let right_node = right_addr as *mut FreeBlockNode;
        if is_valid_bounded_free_node(right_node, self.base, limit, self.max_size) {
            let next_sz = (*right_node).size;
            if let Some(combined) = blk_size
                .checked_add(HEADER_SIZE)
                .and_then(|v| v.checked_add(next_sz))
            {
                if combined >= actual_new_size {
                    self.unlink_free(right_node, get_bin_index(next_sz));
                    let rem = combined.saturating_sub(actual_new_size);
                    if rem >= HEADER_SIZE + MIN_PAYLOAD {
                        (*hdr).size = actual_new_size;
                        let rem_node = ptr.add(actual_new_size) as *mut FreeBlockNode;
                        self.insert_free(rem_node, rem - HEADER_SIZE);
                    } else {
                        (*hdr).size = combined;
                        self.set_next_prev_free(ptr_addr + combined, false);
                    }
                    return true;
                }
            }
        }
        if right_addr == limit {
            let extra = actual_new_size - blk_size;
            if let Some(new_bump) = self
                .bump
                .checked_add(extra)
                .filter(|&nb| nb <= self.max_size)
            {
                if ensure_committed(new_bump) {
                    self.bump = new_bump;
                    self.top_prev_free = false;
                    (*hdr).size = actual_new_size;
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(all(not(test), feature = "servo_user"))]
const HIGH_COMMIT_GRANULE: usize = 4 * 1024 * 1024;
#[cfg(all(not(test), feature = "servo_user"))]
static HIGH_COMMITTED: AtomicUsize = AtomicUsize::new(0);
#[cfg(not(test))]
static HIGH_ARENA_BUMP_SHADOW: AtomicUsize = AtomicUsize::new(0);

#[cfg(not(test))]
static mut GLOBAL_HIGH_ARENA: HighArenaState =
    HighArenaState::new(HIGH_ARENA_BASE, HIGH_ARENA_SIZE);

#[cfg(not(test))]
#[inline]
unsafe fn commit_global_high_arena(new_bump: usize) -> bool {
    #[cfg(feature = "servo_user")]
    {
        let committed = HIGH_COMMITTED.load(Ordering::Acquire);
        if new_bump > committed {
            let Some(target) = new_bump
                .checked_add(HIGH_COMMIT_GRANULE - 1)
                .map(|v| (v & !(HIGH_COMMIT_GRANULE - 1)).min(HIGH_ARENA_SIZE))
            else {
                return false;
            };
            let commit_va = (HIGH_ARENA_BASE + committed) as u64;
            let commit_len = target - committed;
            let pml4 = super::vma_backend::active_pml4();
            let prot = super::memory_mmap::PROT_READ | super::memory_mmap::PROT_WRITE;
            if super::vma_backend::vma_backend_commit_pages(pml4, commit_va, commit_len, prot, true)
                != 0
            {
                return false;
            }
            HIGH_COMMITTED.store(target, Ordering::Release);
        }
        true
    }
    #[cfg(not(feature = "servo_user"))]
    {
        new_bump <= HIGH_ARENA_SIZE
    }
}

#[cfg(not(test))]
#[inline]
pub(super) unsafe fn high_arena_committed_limit() -> usize {
    #[cfg(feature = "servo_user")]
    {
        HIGH_COMMITTED.load(Ordering::Acquire)
    }
    #[cfg(not(feature = "servo_user"))]
    {
        HIGH_ARENA_SIZE
    }
}

#[cfg(not(test))]
#[inline]
pub(super) unsafe fn high_arena_bump() -> usize {
    HIGH_ARENA_BUMP_SHADOW.load(Ordering::Acquire)
}

#[cfg(not(test))]
pub(super) unsafe fn try_high_arena_fallback(
    actual_size: usize,
    actual_align: usize,
    zeroed: bool,
) -> *mut u8 {
    let state = crate::static_mut(&raw mut GLOBAL_HIGH_ARENA);
    let ptr = state.alloc(actual_size, actual_align, zeroed, |nb| {
        commit_global_high_arena(nb)
    });
    HIGH_ARENA_BUMP_SHADOW.store(state.bump(), Ordering::Release);
    ptr
}

#[cfg(not(test))]
pub(super) unsafe fn high_arena_free(ptr: *mut u8) {
    let state = crate::static_mut(&raw mut GLOBAL_HIGH_ARENA);
    state.free(ptr);
    HIGH_ARENA_BUMP_SHADOW.store(state.bump(), Ordering::Release);
}

#[cfg(not(test))]
pub(super) unsafe fn high_arena_try_expand_in_place(
    ptr: *mut u8,
    copy_size: usize,
    actual_new_size: usize,
) -> bool {
    let state = crate::static_mut(&raw mut GLOBAL_HIGH_ARENA);
    let expanded = state.try_expand_in_place(ptr, copy_size, actual_new_size, |nb| {
        commit_global_high_arena(nb)
    });
    HIGH_ARENA_BUMP_SHADOW.store(state.bump(), Ordering::Release);
    expanded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_high_arena_bidirectional_coalescing_prevents_idle_fragmentation_oom() {
        let cap = 8 * 1024 * 1024usize;
        let layout = std::alloc::Layout::from_size_align(cap, 4096).expect("valid layout");
        // SAFETY: Test-scoped aligned backing buffer freed at end of test.
        let raw = unsafe { std::alloc::alloc_zeroed(layout) };
        assert!(!raw.is_null());

        let mut arena = HighArenaState::new(raw as usize, cap);
        unsafe {
            // Forward-order free (A then B then C behind a live fence): previously failed without left-coalescing!
            let fence = arena.alloc(64, 16, false, |_| true);
            assert!(!fence.is_null());
            let a = arena.alloc(512 * 1024, 16, false, |_| true);
            let b = arena.alloc(512 * 1024, 16, false, |_| true);
            let c = arena.alloc(512 * 1024, 16, false, |_| true);
            let tail_fence = arena.alloc(64, 16, false, |_| true);
            assert!(!a.is_null() && !b.is_null() && !c.is_null() && !tail_fence.is_null());
            let watermark_after_initial = arena.bump();

            // Free strictly left-to-right (A, then B, then C) — requires O(1) left-coalescing!
            arena.free(a);
            arena.free(b);
            arena.free(c);

            // A 1.5 MiB allocation MUST reuse the exact coalesced span without raising `bump`.
            let merged = arena.alloc(1536 * 1024, 16, true, |_| true);
            assert_eq!(merged, a);
            assert_eq!(arena.bump(), watermark_after_initial);
            arena.free(merged);

            // Simulate 4,000 idle clock-repaint cycles of alternating split + large 3 MiB frames.
            for cycle in 0..4_000usize {
                let small1 = arena.alloc(128 * 1024, 64, false, |_| true);
                let small2 = arena.alloc(192 * 1024, 4096, false, |_| true);
                let frame = arena.alloc(0x2e_0000, 16, false, |_| true);
                assert!(
                    !small1.is_null() && !small2.is_null() && !frame.is_null(),
                    "HIGH_ARENA fragmented/OOMed at cycle {cycle} (bump={})",
                    arena.bump()
                );
                // Free in alternating orders (left-to-right on even, inside-out on odd).
                if cycle % 2 == 0 {
                    arena.free(small1);
                    arena.free(small2);
                    arena.free(frame);
                } else {
                    arena.free(small2);
                    arena.free(small1);
                    arena.free(frame);
                }
            }
            arena.free(tail_fence);
            arena.free(fence);
            assert_eq!(
                arena.bump(),
                0,
                "All freed blocks must coalesce and rewind HIGH_ARENA bump to 0"
            );

            // Verify in-place expansion absorbs free right neighbor even with stale copy_size hint.
            let x = arena.alloc(1024, 16, false, |_| true);
            let y = arena.alloc(4096, 16, false, |_| true);
            let z = arena.alloc(64, 16, false, |_| true);
            arena.free(y);
            assert!(arena.try_expand_in_place(x, 512, 3072, |_| true));
            // Unaligned pointers must be ignored safely without UB.
            arena.free(x.add(1));
            assert!(!arena.try_expand_in_place(x.add(3), 64, 128, |_| true));
            arena.free(x);
            arena.free(z);
            assert_eq!(arena.bump(), 0);

            // Left-coalesce double-free (A, B, C; free(A); free(B); free(B)) must not corrupt freelist.
            let a = arena.alloc(2048, 16, false, |_| true);
            let b = arena.alloc(2048, 16, false, |_| true);
            let c = arena.alloc(128, 16, false, |_| true);
            arena.free(a);
            arena.free(b);
            arena.free(b);
            let re1 = arena.alloc(2048, 16, false, |_| true);
            let re2 = arena.alloc(2048, 16, false, |_| true);
            assert_eq!(re1, a);
            assert_ne!(re2, re1);
            assert!((re2 as usize) >= (re1 as usize) + 2048 + HEADER_SIZE);
            arena.free(re1);
            arena.free(re2);
            arena.free(c);
            assert_eq!(arena.bump(), 0);

            // 4 KiB alignment bump-gap recovery reuses the padding before the aligned block.
            let s1 = arena.alloc(64, 16, false, |_| true);
            let aligned = arena.alloc(4096, 4096, false, |_| true);
            assert_eq!((aligned as usize) & 4095, 0);
            let bump_with_aligned = arena.bump();
            let gap_fill = arena.alloc(512, 16, false, |_| true);
            assert!(
                (gap_fill as usize) > (s1 as usize) && (gap_fill as usize) < (aligned as usize)
            );
            assert_eq!(arena.bump(), bump_with_aligned);
            arena.free(gap_fill);
            arena.free(aligned);
            arena.free(s1);
            assert_eq!(arena.bump(), 0);

            // ensure_committed failure leaves bump watermark rolled back.
            let before_fail = arena.bump();
            let denied = arena.alloc(8192, 16, false, |_| false);
            assert!(denied.is_null());
            assert_eq!(arena.bump(), before_fail);

            std::alloc::dealloc(raw, layout);
        }
    }
}
