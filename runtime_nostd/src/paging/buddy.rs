//! Strict `O(1)` Physical Frame Buddy Allocator (`0x7000_0000 .. 0x9000_0000`).
//!
//! Zeroes every allocated block before returning, validates alignment/bounds/free-list links,
//! and rejects out-of-range, shared-refcount, active-executable, and duplicate frees cleanly.

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::{alias_wx::frame_has_exec_mapping, irq_spin_lock, irq_spin_unlock, is_frame_shared};

pub const BUDDY_MAX_ORDER: usize = 10;
pub const BUDDY_PHYS_BASE: u64 = 0x7000_0000;
pub const BUDDY_PHYS_END: u64 = 0x9000_0000;
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const BUDDY_TOTAL_FRAMES: usize =
    ((BUDDY_PHYS_END - BUDDY_PHYS_BASE) / PAGE_SIZE) as usize;
#[cfg(target_arch = "aarch64")]
pub(crate) const BUDDY_TOTAL_FRAMES: usize = 229_376;
const PAGE_SIZE: u64 = 4096;
#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
const MAX_BLOCK_ALIGN: usize = 4096 << BUDDY_MAX_ORDER;

#[cfg(not(target_arch = "aarch64"))]
const BITMAP_WORDS: usize = 4096;
#[cfg(not(target_arch = "aarch64"))]
const ORDER_WORD_OFFSETS: [usize; BUDDY_MAX_ORDER + 1] = [
    0, 2048, 3072, 3584, 3840, 3968, 4032, 4064, 4080, 4088, 4092,
];

#[cfg(target_arch = "aarch64")]
const BITMAP_WORDS: usize = 8_192;
#[cfg(target_arch = "aarch64")]
const ORDER_WORD_OFFSETS: [usize; BUDDY_MAX_ORDER + 1] = [
    0, 4096, 6144, 7168, 7680, 7936, 8064, 8128, 8160, 8176, 8184,
];

#[repr(C)]
#[derive(Clone, Copy)]
struct FreeBlockNode {
    prev: u64,
    next: u64,
}

static BUDDY_LOCK: AtomicBool = AtomicBool::new(false);
static BUDDY_INITIALIZED: AtomicBool = AtomicBool::new(false);
static BUDDY_USED_FRAMES: AtomicUsize = AtomicUsize::new(0);

static mut BUDDY_BASE_ADDR: u64 = BUDDY_PHYS_BASE;
static mut BUDDY_NEXT_PAGE: u64 = BUDDY_PHYS_BASE;
static mut BUDDY_MAX_ADDR: u64 = BUDDY_PHYS_END;
static mut BUDDY_FREE_LISTS: [u64; BUDDY_MAX_ORDER + 1] = [0; BUDDY_MAX_ORDER + 1];
static mut BUDDY_FREE_BITMAP: [u64; BITMAP_WORDS] = [0; BITMAP_WORDS];

#[cfg(test)]
pub(crate) static TEST_BUDDY_FREE_SEQ: AtomicUsize = AtomicUsize::new(0);
#[cfg(test)]
pub(crate) static TEST_LAST_FREE_IPI_SNAPSHOT: AtomicUsize = AtomicUsize::new(0);

#[inline]
pub fn hr_buddy_used_frames() -> usize {
    BUDDY_USED_FRAMES.load(Ordering::Acquire)
}

#[inline]
pub(crate) unsafe fn buddy_base_addr() -> u64 {
    core::ptr::read_volatile(&raw const BUDDY_BASE_ADDR)
}

#[inline]
pub(crate) unsafe fn is_buddy_managed_addr(phys: u64) -> bool {
    let base = core::ptr::read_volatile(&raw const BUDDY_BASE_ADDR);
    let max = core::ptr::read_volatile(&raw const BUDDY_MAX_ADDR);
    phys >= base && phys < max
}

#[inline]
unsafe fn is_valid_free_node_ptr(ptr: u64) -> bool {
    let base = core::ptr::read_volatile(&raw const BUDDY_BASE_ADDR);
    let next = core::ptr::read_volatile(&raw const BUDDY_NEXT_PAGE);
    ptr >= base && ptr < next && (ptr & (PAGE_SIZE - 1)) == 0
}

#[inline]
unsafe fn bitmap_coords(order: usize, addr: u64) -> (usize, u64) {
    let frame_idx = ((addr - BUDDY_BASE_ADDR) >> 12) as usize;
    let block_idx = frame_idx >> order;
    let word_idx = ORDER_WORD_OFFSETS[order] + (block_idx >> 6);
    let bit_mask = 1u64 << (block_idx & 63);
    (word_idx, bit_mask)
}

#[inline]
unsafe fn bitmap_test_locked(order: usize, addr: u64) -> bool {
    let (word_idx, bit_mask) = bitmap_coords(order, addr);
    (BUDDY_FREE_BITMAP[word_idx] & bit_mask) != 0
}

#[inline]
unsafe fn bitmap_set_locked(order: usize, addr: u64) {
    let (word_idx, bit_mask) = bitmap_coords(order, addr);
    BUDDY_FREE_BITMAP[word_idx] |= bit_mask;
}

#[inline]
unsafe fn bitmap_clear_locked(order: usize, addr: u64) {
    let (word_idx, bit_mask) = bitmap_coords(order, addr);
    BUDDY_FREE_BITMAP[word_idx] &= !bit_mask;
}

#[inline]
unsafe fn push_free_block_locked(order: usize, addr: u64) {
    bitmap_set_locked(order, addr);
    let head = BUDDY_FREE_LISTS[order];
    core::ptr::write_volatile(
        addr as *mut FreeBlockNode,
        FreeBlockNode {
            prev: 0,
            next: head,
        },
    );
    if head != 0 && is_valid_free_node_ptr(head) {
        let head_node = head as *mut FreeBlockNode;
        core::ptr::write_volatile(&raw mut (*head_node).prev, addr);
    }
    BUDDY_FREE_LISTS[order] = addr;
}

#[inline]
unsafe fn pop_free_head_locked(order: usize) -> u64 {
    let head = BUDDY_FREE_LISTS[order];
    if !is_valid_free_node_ptr(head) {
        BUDDY_FREE_LISTS[order] = 0;
        return 0;
    }
    let node = core::ptr::read_volatile(head as *const FreeBlockNode);
    let next = if is_valid_free_node_ptr(node.next) {
        let next_node = node.next as *mut FreeBlockNode;
        core::ptr::write_volatile(&raw mut (*next_node).prev, 0);
        node.next
    } else {
        0
    };
    BUDDY_FREE_LISTS[order] = next;
    bitmap_clear_locked(order, head);
    core::ptr::write_volatile(
        head as *mut FreeBlockNode,
        FreeBlockNode { prev: 0, next: 0 },
    );
    head
}

#[inline]
unsafe fn unlink_free_block_locked(order: usize, addr: u64) {
    bitmap_clear_locked(order, addr);
    let node = core::ptr::read_volatile(addr as *const FreeBlockNode);
    let safe_next = if is_valid_free_node_ptr(node.next) {
        node.next
    } else {
        0
    };
    if node.prev != 0 && is_valid_free_node_ptr(node.prev) {
        let prev_node = node.prev as *mut FreeBlockNode;
        core::ptr::write_volatile(&raw mut (*prev_node).next, safe_next);
    } else {
        BUDDY_FREE_LISTS[order] = safe_next;
    }
    if safe_next != 0 {
        let next_node = safe_next as *mut FreeBlockNode;
        let safe_prev = if is_valid_free_node_ptr(node.prev) {
            node.prev
        } else {
            0
        };
        core::ptr::write_volatile(&raw mut (*next_node).prev, safe_prev);
    }
    core::ptr::write_volatile(
        addr as *mut FreeBlockNode,
        FreeBlockNode { prev: 0, next: 0 },
    );
}

#[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
unsafe fn host_map_buddy_test_pool(size: usize) -> u64 {
    const SYS_MMAP: usize = 9;
    const PROT_RW: usize = 0x3;
    const FLAGS_FIXED_NOREPLACE: usize = 0x2 | 0x20 | 0x4000 | 0x10_0000;
    const FLAGS_ANY: usize = 0x2 | 0x20 | 0x4000;

    let mut ret: isize;
    asm!(
        "syscall",
        inlateout("rax") SYS_MMAP => ret,
        in("rdi") BUDDY_PHYS_BASE as usize,
        in("rsi") size,
        in("rdx") PROT_RW,
        in("r10") FLAGS_FIXED_NOREPLACE,
        in("r8") -1isize,
        in("r9") 0usize,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    if ret > 0 && (ret as usize & (MAX_BLOCK_ALIGN - 1)) == 0 {
        return ret as u64;
    }

    let padded = size + MAX_BLOCK_ALIGN;
    asm!(
        "syscall",
        inlateout("rax") SYS_MMAP => ret,
        in("rdi") 0usize,
        in("rsi") padded,
        in("rdx") PROT_RW,
        in("r10") FLAGS_ANY,
        in("r8") -1isize,
        in("r9") 0usize,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack)
    );
    assert!(ret > 0, "host_map_buddy_test_pool SYS_mmap failed");
    ((ret as usize + MAX_BLOCK_ALIGN - 1) & !(MAX_BLOCK_ALIGN - 1)) as u64
}

unsafe fn ensure_buddy_init_locked() {
    if BUDDY_INITIALIZED.load(Ordering::Relaxed) {
        return;
    }
    #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
    {
        let span = (BUDDY_PHYS_END - BUDDY_PHYS_BASE) as usize;
        let base = host_map_buddy_test_pool(span);
        BUDDY_BASE_ADDR = base;
        BUDDY_NEXT_PAGE = base;
        BUDDY_MAX_ADDR = base + span as u64;
    }
    #[cfg(not(all(test, target_os = "linux", target_arch = "x86_64")))]
    {
        #[cfg(target_arch = "aarch64")]
        let (base, end) = if crate::virtio_vsock::is_avf_platform() {
            (
                crate::virtio_vsock::AVF_BUDDY_BASE,
                crate::virtio_vsock::AVF_BUDDY_END,
            )
        } else {
            (BUDDY_PHYS_BASE, BUDDY_PHYS_END)
        };
        #[cfg(not(target_arch = "aarch64"))]
        let (base, end) = (BUDDY_PHYS_BASE, BUDDY_PHYS_END);
        BUDDY_BASE_ADDR = base;
        BUDDY_NEXT_PAGE = base;
        BUDDY_MAX_ADDR = end;
    }
    let free_lists = &raw mut BUDDY_FREE_LISTS;
    let free_bitmap = &raw mut BUDDY_FREE_BITMAP;
    (*free_lists).fill(0);
    (*free_bitmap).fill(0);
    BUDDY_USED_FRAMES.store(0, Ordering::Release);
    BUDDY_INITIALIZED.store(true, Ordering::Release);
}

#[cfg(test)]
pub(crate) unsafe fn reset_buddy_for_test_with_cap(max_frames: Option<usize>) {
    let lock_flags = irq_spin_lock(&BUDDY_LOCK);
    ensure_buddy_init_locked();
    let free_lists = &raw mut BUDDY_FREE_LISTS;
    let free_bitmap = &raw mut BUDDY_FREE_BITMAP;
    (*free_lists).fill(0);
    (*free_bitmap).fill(0);
    BUDDY_NEXT_PAGE = BUDDY_BASE_ADDR;
    let default_span = BUDDY_PHYS_END - BUDDY_PHYS_BASE;
    let capped_span = match max_frames {
        Some(frames) => ((frames as u64).saturating_mul(PAGE_SIZE)).min(default_span),
        None => default_span,
    };
    BUDDY_MAX_ADDR = BUDDY_BASE_ADDR + capped_span;
    BUDDY_USED_FRAMES.store(0, Ordering::Release);
    irq_spin_unlock(&BUDDY_LOCK, lock_flags);
    super::alias_wx::reset_wx_counts_for_test();
    super::clear_registered_user_pml4s_for_test();
}

#[inline]
unsafe fn finish_zeroed_alloc(addr: u64, order: usize, lock_flags: u64) -> i64 {
    BUDDY_USED_FRAMES.fetch_add(1usize << order, Ordering::Release);
    irq_spin_unlock(&BUDDY_LOCK, lock_flags);
    let byte_len = (PAGE_SIZE as usize) << order;
    core::ptr::write_bytes(addr as *mut u8, 0, byte_len);
    addr as i64
}

/// Allocates a zero-filled `2^order` contiguous 4 KiB physical frame block (`order <= 10`).
/// Returns `0` on invalid `order` or physical pool exhaustion.
///
/// # Safety
/// Caller must execute in supervisor mode with the buddy direct-map range mapped writable.
#[no_mangle]
pub unsafe extern "C" fn hr_buddy_alloc(_meta_base: i64, order: i64) -> i64 {
    if order < 0 {
        return 0;
    }
    let order = order as usize;
    if order > BUDDY_MAX_ORDER {
        return 0;
    }

    let lock_flags = irq_spin_lock(&BUDDY_LOCK);
    ensure_buddy_init_locked();

    if BUDDY_FREE_LISTS[order] != 0 {
        let block = pop_free_head_locked(order);
        if block != 0 {
            return finish_zeroed_alloc(block, order, lock_flags);
        }
    }

    let mut split_order = order + 1;
    while split_order <= BUDDY_MAX_ORDER {
        if BUDDY_FREE_LISTS[split_order] != 0 {
            let block = pop_free_head_locked(split_order);
            if block != 0 {
                let mut current_order = split_order;
                while current_order > order {
                    current_order -= 1;
                    let buddy_addr = block + (PAGE_SIZE << current_order);
                    push_free_block_locked(current_order, buddy_addr);
                }
                return finish_zeroed_alloc(block, order, lock_flags);
            }
        }
        split_order += 1;
    }

    let size = PAGE_SIZE << (order as u64);
    let rel_cur = BUDDY_NEXT_PAGE - BUDDY_BASE_ADDR;
    let Some(rel_aligned) = rel_cur.checked_add(size - 1).map(|v| v & !(size - 1)) else {
        irq_spin_unlock(&BUDDY_LOCK, lock_flags);
        return 0;
    };
    let Some(aligned_addr) = BUDDY_BASE_ADDR.checked_add(rel_aligned) else {
        irq_spin_unlock(&BUDDY_LOCK, lock_flags);
        return 0;
    };
    let Some(block_end) = aligned_addr.checked_add(size) else {
        irq_spin_unlock(&BUDDY_LOCK, lock_flags);
        return 0;
    };
    if block_end > BUDDY_MAX_ADDR {
        irq_spin_unlock(&BUDDY_LOCK, lock_flags);
        return 0;
    }
    while BUDDY_NEXT_PAGE < aligned_addr {
        push_free_block_locked(0, BUDDY_NEXT_PAGE);
        BUDDY_NEXT_PAGE += PAGE_SIZE;
    }
    BUDDY_NEXT_PAGE = block_end;
    finish_zeroed_alloc(aligned_addr, order, lock_flags)
}

unsafe fn is_range_already_free_locked(addr: u64, order: usize) -> bool {
    let rel = addr - BUDDY_BASE_ADDR;
    let mut anc_order = order;
    while anc_order <= BUDDY_MAX_ORDER {
        let anc_size = PAGE_SIZE << anc_order;
        let anc_addr = BUDDY_BASE_ADDR + (rel & !(anc_size - 1));
        if bitmap_test_locked(anc_order, anc_addr) {
            return true;
        }
        anc_order += 1;
    }
    let mut sub_order = 0usize;
    while sub_order < order {
        let count = 1usize << (order - sub_order);
        let step = PAGE_SIZE << sub_order;
        let mut i = 0usize;
        while i < count {
            if bitmap_test_locked(sub_order, addr + (i as u64) * step) {
                return true;
            }
            i += 1;
        }
        sub_order += 1;
    }
    false
}

unsafe fn any_subframe_shared_or_exec(addr: u64, order: usize) -> bool {
    let pages = 1usize << order;
    for i in 0..pages {
        let p = addr + (i as u64) * PAGE_SIZE;
        if is_frame_shared(p) || frame_has_exec_mapping(p) {
            return true;
        }
    }
    false
}

/// Returns a previously allocated `2^order` frame block to the buddy allocator, silently
/// rejecting OOB, unaligned, shared, executable, and duplicate frees.
///
/// # Safety
/// `addr` must be unused across all page tables and TLBs (shootdown completed prior to call).
#[no_mangle]
pub unsafe extern "C" fn hr_buddy_free(_meta_base: i64, addr: i64, order: i64) {
    if order < 0 || addr <= 0 {
        return;
    }
    let order = order as usize;
    if order > BUDDY_MAX_ORDER {
        return;
    }
    let block_size = PAGE_SIZE << order;
    let curr_u64 = addr as u64;
    if (curr_u64 & (PAGE_SIZE - 1)) != 0 {
        return;
    }

    let lock_flags = irq_spin_lock(&BUDDY_LOCK);
    ensure_buddy_init_locked();
    if curr_u64 < BUDDY_BASE_ADDR
        || curr_u64
            .checked_add(block_size)
            .is_none_or(|end| end > BUDDY_NEXT_PAGE || end > BUDDY_MAX_ADDR)
        || ((curr_u64 - BUDDY_BASE_ADDR) & (block_size - 1)) != 0
        || BUDDY_USED_FRAMES.load(Ordering::Relaxed) < (1usize << order)
        || is_range_already_free_locked(curr_u64, order)
        || any_subframe_shared_or_exec(curr_u64, order)
    {
        irq_spin_unlock(&BUDDY_LOCK, lock_flags);
        return;
    }

    #[cfg(test)]
    {
        TEST_BUDDY_FREE_SEQ.fetch_add(1, Ordering::Relaxed);
        TEST_LAST_FREE_IPI_SNAPSHOT.store(
            super::TEST_IPI_SHOOTDOWN_COUNT.load(Ordering::Acquire),
            Ordering::Release,
        );
    }

    let mut curr_addr = curr_u64;
    let mut curr_order = order;

    while curr_order < BUDDY_MAX_ORDER {
        let cur_block_size = PAGE_SIZE << curr_order;
        let offset_from_base = curr_addr - BUDDY_BASE_ADDR;
        let buddy_addr = BUDDY_BASE_ADDR + (offset_from_base ^ cur_block_size);
        if buddy_addr + cur_block_size > BUDDY_NEXT_PAGE
            || buddy_addr + cur_block_size > BUDDY_MAX_ADDR
            || !bitmap_test_locked(curr_order, buddy_addr)
        {
            break;
        }
        unlink_free_block_locked(curr_order, buddy_addr);
        if buddy_addr < curr_addr {
            curr_addr = buddy_addr;
        }
        curr_order += 1;
    }

    push_free_block_locked(curr_order, curr_addr);
    BUDDY_USED_FRAMES.fetch_sub(1usize << order, Ordering::Release);
    irq_spin_unlock(&BUDDY_LOCK, lock_flags);
}

/// Idempotently initializes the buddy frame allocator without clobbering live frames.
///
/// # Safety
/// Safe to invoke from kernel mode.
#[no_mangle]
pub unsafe extern "C" fn hr_buddy_init(_meta_base: i64) {
    let lock_flags = irq_spin_lock(&BUDDY_LOCK);
    ensure_buddy_init_locked();
    irq_spin_unlock(&BUDDY_LOCK, lock_flags);
}
