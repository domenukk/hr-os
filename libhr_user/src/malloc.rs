//! Userspace heap allocator using `sys_brk` with a sorted, coalescing free-list.
//!
//! Supports arbitrary power-of-two alignments (`memalign` / `GlobalAlloc`), checked
//! arithmetic against overflow, and magic-tag + sorted-list double-free cycle guards.

use core::sync::atomic::{AtomicBool, Ordering};

#[cfg(not(test))]
use crate::syscall::{syscall1, SYS_BRK};

/// Size of the allocation header in bytes (16 bytes for `max_align_t` alignment).
const HEADER_SIZE: i64 = 16;
/// Minimum alignment for all allocations (`max_align_t = 16`).
const ALIGNMENT: i64 = 16;
/// Minimum usable block size (`FreeNode` = 16 bytes).
const MIN_BLOCK_SIZE: i64 = 16;
/// Minimum growth when extending via `brk` (4 KiB).
const MIN_GROW: i64 = 4096;

/// Header magic for a standard live allocation (`ptr - 16`).
const ALLOC_MAGIC: u64 = 0x4852_5553_414C_4C43;
/// Header magic for an over-aligned sub-header (`aligned_ptr - 16`, storing byte offset to raw ptr).
const ALIGNED_SUBHDR_MAGIC: u64 = 0x4852_5553_414C_474E;
/// Header magic for a block currently residing on `FREE_LIST`.
const FREE_MAGIC: u64 = 0x4852_5553_4652_4545;

#[repr(C)]
#[derive(Clone, Copy)]
struct BlockHeader {
    size: i64,
    magic: u64,
}

/// A node in the intrusive free list, stored inside free blocks at `header + 16`.
#[repr(C)]
struct FreeNode {
    size: i64,
    next: *mut FreeNode,
}

static mut HEAP_TOP: i64 = 0;
static mut HEAP_END: i64 = 0;
static mut FREE_LIST: *mut FreeNode = core::ptr::null_mut();
static MALLOC_LOCK: AtomicBool = AtomicBool::new(false);

const _: () = {
    assert!(core::mem::size_of::<BlockHeader>() == 16);
    assert!(core::mem::size_of::<FreeNode>() == 16);
};

unsafe fn lock_malloc() {
    while MALLOC_LOCK.load(Ordering::Relaxed) || MALLOC_LOCK.swap(true, Ordering::Acquire) {
        core::hint::spin_loop();
    }
}

unsafe fn unlock_malloc() {
    MALLOC_LOCK.store(false, Ordering::Release);
}

/// Checked alignment up to `ALIGNMENT` (16). Returns `None` on signed overflow or negative input.
#[inline(always)]
const fn checked_align_up_16(val: i64) -> Option<i64> {
    if val < 0 {
        return None;
    }
    match val.checked_add(ALIGNMENT - 1) {
        Some(sum) => Some(sum & !(ALIGNMENT - 1)),
        None => None,
    }
}

#[cfg(test)]
#[inline(always)]
const fn align_up(val: i64) -> i64 {
    match checked_align_up_16(val) {
        Some(v) => v,
        None => -1,
    }
}

/// Raw `brk` syscall wrapper: set or query the program break.
///
/// # Safety
/// Setting a non-zero program break modifies the process heap mapping; `addr` must not corrupt live allocations.
#[no_mangle]
pub unsafe extern "C" fn hr_user_brk(addr: i64) -> i64 {
    #[cfg(test)]
    {
        tests::mock_test_brk(addr)
    }
    #[cfg(not(test))]
    {
        syscall1(SYS_BRK, addr)
    }
}

unsafe fn ensure_init() -> bool {
    if HEAP_TOP == 0 {
        let cur = hr_user_brk(0);
        if cur <= 0 {
            return false;
        }
        let Some(aligned_top) = checked_align_up_16(cur) else {
            return false;
        };
        HEAP_TOP = aligned_top;
        HEAP_END = cur;
    }
    true
}

unsafe fn grow_heap(needed: i64) -> bool {
    if needed <= 0 {
        return false;
    }
    let Some(required_end) = HEAP_TOP.checked_add(needed) else {
        return false;
    };
    let deficit = required_end.saturating_sub(HEAP_END);
    let grow = if deficit > MIN_GROW {
        deficit
    } else {
        MIN_GROW
    };
    let Some(req_brk) = HEAP_END.checked_add(grow) else {
        return false;
    };
    let new_end = hr_user_brk(req_brk);
    if new_end < 0 {
        return false;
    }
    HEAP_END = new_end;
    true
}

#[inline]
unsafe fn write_block_header(user_ptr: *mut u8, size: i64, magic: u64) {
    let hdr = user_ptr.sub(HEADER_SIZE as usize) as *mut BlockHeader;
    core::ptr::write(hdr, BlockHeader { size, magic });
}

#[inline]
unsafe fn read_block_header(user_ptr: *const u8) -> BlockHeader {
    let hdr = user_ptr.sub(HEADER_SIZE as usize) as *const BlockHeader;
    core::ptr::read(hdr)
}

/// Inserts `node` into `FREE_LIST` sorted by ascending address, rejecting duplicates or overlaps.
unsafe fn insert_into_free_list(node: *mut FreeNode) {
    if node.is_null() {
        return;
    }
    let node_addr = node as usize;
    let head = FREE_LIST;
    if head == node {
        return;
    }
    if head.is_null() || node_addr < (head as usize) {
        (*node).next = head;
        FREE_LIST = node;
        return;
    }

    let mut curr = head;
    while !(*curr).next.is_null() && ((*curr).next as usize) < node_addr {
        if curr == node {
            return;
        }
        curr = (*curr).next;
    }
    if curr == node || (*curr).next == node {
        return;
    }
    let curr_span = ((*curr).size.max(0) as usize).saturating_add(HEADER_SIZE as usize);
    if (curr as usize).saturating_add(curr_span) > node_addr {
        return;
    }
    (*node).next = (*curr).next;
    (*curr).next = node;
}

/// Coalesces adjacent free blocks in `FREE_LIST`. Must be called with `MALLOC_LOCK` held.
unsafe fn coalesce_free_list() {
    let mut curr = FREE_LIST;
    while !curr.is_null() && !(*curr).next.is_null() {
        let next = (*curr).next;
        if next == curr {
            (*curr).next = core::ptr::null_mut();
            break;
        }
        let curr_addr = curr as i64;
        let next_addr = next as i64;
        let Some(adj_addr) = curr_addr
            .checked_add((*curr).size)
            .and_then(|v| v.checked_add(HEADER_SIZE))
        else {
            curr = next;
            continue;
        };
        if adj_addr == next_addr {
            if let Some(merged_size) = (*curr)
                .size
                .checked_add(HEADER_SIZE)
                .and_then(|v| v.checked_add((*next).size))
            {
                (*curr).size = merged_size;
                write_block_header(curr as *mut u8, merged_size, FREE_MAGIC);
                (*curr).next = (*next).next;
                continue;
            }
        }
        curr = next;
    }
}

unsafe fn alloc_from_free_list(size: i64) -> *mut u8 {
    let mut prev: *mut *mut FreeNode = &raw mut FREE_LIST;
    let mut current: *mut FreeNode = FREE_LIST;

    while !current.is_null() {
        let block_size = (*current).size;
        if block_size >= size {
            *prev = (*current).next;
            let user_ptr = current as *mut u8;
            let remainder = block_size - size;
            if remainder >= MIN_BLOCK_SIZE + HEADER_SIZE {
                write_block_header(user_ptr, size, ALLOC_MAGIC);
                let split_size = remainder - HEADER_SIZE;
                let split_user = user_ptr.add((size + HEADER_SIZE) as usize);
                write_block_header(split_user, split_size, FREE_MAGIC);
                let split_node = split_user as *mut FreeNode;
                (*split_node).size = split_size;
                (*split_node).next = core::ptr::null_mut();
                insert_into_free_list(split_node);
                return user_ptr;
            }
            write_block_header(user_ptr, block_size, ALLOC_MAGIC);
            return user_ptr;
        }
        prev = &raw mut (*current).next;
        current = (*current).next;
    }
    core::ptr::null_mut()
}

unsafe fn hr_user_malloc_internal(size: i64) -> *mut u8 {
    if size <= 0 {
        return core::ptr::null_mut();
    }
    let min_clamped = if size < MIN_BLOCK_SIZE {
        MIN_BLOCK_SIZE
    } else {
        size
    };
    let Some(aligned) = checked_align_up_16(min_clamped) else {
        return core::ptr::null_mut();
    };

    let from_free = alloc_from_free_list(aligned);
    if !from_free.is_null() {
        return from_free;
    }

    if !ensure_init() {
        return core::ptr::null_mut();
    }
    let Some(total) = aligned.checked_add(HEADER_SIZE) else {
        return core::ptr::null_mut();
    };
    let Some(needed_top) = HEAP_TOP.checked_add(total) else {
        return core::ptr::null_mut();
    };
    if needed_top > HEAP_END && (!grow_heap(total) || needed_top > HEAP_END) {
        return core::ptr::null_mut();
    }

    let user_ptr = (HEAP_TOP + HEADER_SIZE) as *mut u8;
    write_block_header(user_ptr, aligned, ALLOC_MAGIC);
    HEAP_TOP = needed_top;
    user_ptr
}

unsafe fn hr_user_memalign_internal(size: i64, align: i64) -> *mut u8 {
    if size <= 0 || align <= 0 || (align as u64 & ((align as u64) - 1)) != 0 {
        return core::ptr::null_mut();
    }
    if align <= ALIGNMENT {
        return hr_user_malloc_internal(size);
    }
    let min_clamped = if size < MIN_BLOCK_SIZE {
        MIN_BLOCK_SIZE
    } else {
        size
    };
    let Some(aligned_size) = checked_align_up_16(min_clamped) else {
        return core::ptr::null_mut();
    };
    let Some(padded_size) = aligned_size.checked_add(align) else {
        return core::ptr::null_mut();
    };
    let raw_ptr = hr_user_malloc_internal(padded_size);
    if raw_ptr.is_null() {
        return core::ptr::null_mut();
    }

    let align_usize = align as usize;
    let raw_addr = raw_ptr as usize;
    if (raw_addr & (align_usize - 1)) == 0 {
        return raw_ptr;
    }
    let Some(sum_addr) = raw_addr.checked_add(align_usize - 1) else {
        free_locked(raw_ptr);
        return core::ptr::null_mut();
    };
    let aligned_addr = sum_addr & !(align_usize - 1);
    let offset = (aligned_addr - raw_addr) as i64;
    let aligned_ptr = aligned_addr as *mut u8;
    write_block_header(aligned_ptr, offset, ALIGNED_SUBHDR_MAGIC);
    aligned_ptr
}

/// Resolves a user pointer (standard or over-aligned) to `(raw_base_user_ptr, usable_bytes_from_ptr)`.
unsafe fn resolve_live_allocation(ptr: *mut u8) -> Option<(*mut u8, i64)> {
    if ptr.is_null() || ((ptr as usize) & (ALIGNMENT as usize - 1)) != 0 {
        return None;
    }
    let hdr = read_block_header(ptr);
    if hdr.magic == ALIGNED_SUBHDR_MAGIC {
        let offset = hdr.size;
        if offset < HEADER_SIZE || (offset & (ALIGNMENT - 1)) != 0 {
            return None;
        }
        let base_ptr = ptr.sub(offset as usize);
        let base_hdr = read_block_header(base_ptr);
        if base_hdr.magic != ALLOC_MAGIC || base_hdr.size < offset + MIN_BLOCK_SIZE {
            return None;
        }
        Some((base_ptr, base_hdr.size - offset))
    } else if hdr.magic == ALLOC_MAGIC && hdr.size >= MIN_BLOCK_SIZE {
        Some((ptr, hdr.size))
    } else {
        None
    }
}

unsafe fn free_locked(ptr: *mut u8) {
    let Some((base_ptr, _usable)) = resolve_live_allocation(ptr) else {
        return;
    };
    if base_ptr != ptr {
        write_block_header(ptr, 0, FREE_MAGIC);
    }
    let raw_size = read_block_header(base_ptr).size;
    write_block_header(base_ptr, raw_size, FREE_MAGIC);
    let node = base_ptr as *mut FreeNode;
    (*node).size = raw_size;
    (*node).next = core::ptr::null_mut();
    insert_into_free_list(node);
    coalesce_free_list();
}

/// Allocate `size` bytes from the heap with 16-byte alignment.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_BRK` manages the process heap.
#[no_mangle]
pub unsafe extern "C" fn hr_user_malloc(size: i64) -> *mut u8 {
    hr_user_memalign(size, ALIGNMENT)
}

/// Allocate `size` bytes from the heap aligned to power-of-two `align`.
///
/// # Safety
/// Must be called in an HR-OS userspace context where `SYS_BRK` manages the process heap.
#[no_mangle]
pub unsafe extern "C" fn hr_user_memalign(size: i64, align: i64) -> *mut u8 {
    if size <= 0 || align <= 0 || (align as u64 & ((align as u64) - 1)) != 0 {
        return core::ptr::null_mut();
    }
    lock_malloc();
    let result = hr_user_memalign_internal(size, align);
    unlock_malloc();
    result
}

/// Free a previously allocated block, rejecting null, invalid, or already-freed pointers.
///
/// # Safety
/// `ptr` must be null or a live pointer previously returned by [`hr_user_malloc`], [`hr_user_memalign`], or [`hr_user_realloc`].
#[no_mangle]
pub unsafe extern "C" fn hr_user_free(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    lock_malloc();
    free_locked(ptr);
    unlock_malloc();
}

/// Reallocate a block while honoring `align` (`Layout::align()`).
///
/// # Safety
/// `ptr` must be null or a live pointer returned by this allocator; `align` must be a power of two.
pub unsafe fn hr_user_realloc_aligned(ptr: *mut u8, new_size: usize, align: usize) -> *mut u8 {
    if new_size == 0 {
        hr_user_free(ptr);
        return core::ptr::null_mut();
    }
    if align == 0 || !align.is_power_of_two() {
        return core::ptr::null_mut();
    }
    let Ok(new_size_i64) = i64::try_from(new_size) else {
        return core::ptr::null_mut();
    };
    let Ok(align_i64) = i64::try_from(align) else {
        return core::ptr::null_mut();
    };
    if ptr.is_null() {
        return hr_user_memalign(new_size_i64, align_i64);
    }

    lock_malloc();
    let Some((_base_ptr, old_usable)) = resolve_live_allocation(ptr) else {
        unlock_malloc();
        return core::ptr::null_mut();
    };
    if ((ptr as usize) & (align - 1)) == 0 && new_size_i64 <= old_usable {
        unlock_malloc();
        return ptr;
    }
    let new_ptr = hr_user_memalign_internal(new_size_i64, align_i64);
    if new_ptr.is_null() {
        unlock_malloc();
        return core::ptr::null_mut();
    }
    let copy_len = (old_usable as usize).min(new_size);
    core::ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
    free_locked(ptr);
    unlock_malloc();
    new_ptr
}

/// Reallocate a previously allocated block to `new_size` bytes (`max_align_t = 16`).
///
/// # Safety
/// `ptr` must be null or a live pointer previously returned by [`hr_user_malloc`] or [`hr_user_realloc`].
#[no_mangle]
pub unsafe extern "C" fn hr_user_realloc(ptr: *mut u8, new_size: i64) -> *mut u8 {
    if ptr.is_null() {
        return hr_user_malloc(new_size);
    }
    if new_size <= 0 {
        hr_user_free(ptr);
        return core::ptr::null_mut();
    }
    hr_user_realloc_aligned(ptr, new_size as usize, ALIGNMENT as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ARENA_BYTES: usize = 128 * 1024;
    #[repr(align(4096))]
    struct AlignedTestArena([u8; TEST_ARENA_BYTES]);
    static mut TEST_ARENA: AlignedTestArena = AlignedTestArena([0u8; TEST_ARENA_BYTES]);
    static mut TEST_BRK_CUR: usize = 0;
    static TEST_SERIAL: AtomicBool = AtomicBool::new(false);

    struct TestHeapGuard;
    impl TestHeapGuard {
        fn acquire() -> Self {
            while TEST_SERIAL.load(Ordering::Relaxed) || TEST_SERIAL.swap(true, Ordering::Acquire) {
                core::hint::spin_loop();
            }
            unsafe {
                let base = (&raw mut TEST_ARENA.0) as *mut u8 as usize;
                core::ptr::write_bytes(base as *mut u8, 0, TEST_ARENA_BYTES);
                TEST_BRK_CUR = base + 32;
                HEAP_TOP = 0;
                HEAP_END = 0;
                FREE_LIST = core::ptr::null_mut();
            }
            Self
        }
    }

    impl Drop for TestHeapGuard {
        fn drop(&mut self) {
            unsafe {
                HEAP_TOP = 0;
                HEAP_END = 0;
                FREE_LIST = core::ptr::null_mut();
            }
            TEST_SERIAL.store(false, Ordering::Release);
        }
    }

    pub(super) unsafe fn mock_test_brk(addr: i64) -> i64 {
        let base = (&raw const TEST_ARENA.0) as *const u8 as usize;
        let limit = base + TEST_ARENA_BYTES;
        if addr == 0 {
            return TEST_BRK_CUR as i64;
        }
        let req = addr as usize;
        if req < base || req > limit {
            return -1;
        }
        TEST_BRK_CUR = req;
        TEST_BRK_CUR as i64
    }

    #[test]
    fn test_align_up_constants() {
        assert_eq!(align_up(0), 0);
        assert_eq!(align_up(1), 16);
        assert_eq!(align_up(7), 16);
        assert_eq!(align_up(8), 16);
        assert_eq!(align_up(9), 16);
        assert_eq!(align_up(15), 16);
        assert_eq!(align_up(16), 16);
        assert_eq!(align_up(17), 32);
        assert_eq!(align_up(100), 112);
        assert_eq!(checked_align_up_16(i64::MAX), None);
        assert_eq!(checked_align_up_16(-1), None);
    }

    #[test]
    fn test_coalesce_free_list_adjacent_blocks() {
        let _guard = TestHeapGuard::acquire();
        unsafe {
            let mut memory_pool = [0u8; 512];
            let pool_base = memory_pool.as_mut_ptr() as usize;
            let aligned_base = ((pool_base + 15) & !15) as *mut u8;

            FREE_LIST = core::ptr::null_mut();

            let n1 = aligned_base.add(HEADER_SIZE as usize) as *mut FreeNode;
            write_block_header(n1 as *mut u8, 32, FREE_MAGIC);
            assert_eq!((n1 as usize) % 16, 0);
            (*n1).size = 32;
            (*n1).next = core::ptr::null_mut();

            let block2_addr = aligned_base.add((HEADER_SIZE + 32) as usize);
            let n2 = block2_addr.add(HEADER_SIZE as usize) as *mut FreeNode;
            write_block_header(n2 as *mut u8, 64, FREE_MAGIC);
            assert_eq!((n2 as usize) % 16, 0);
            (*n2).size = 64;
            (*n2).next = core::ptr::null_mut();

            insert_into_free_list(n1);
            insert_into_free_list(n2);
            assert_eq!((*n1).next, n2);

            coalesce_free_list();

            assert_eq!((*n1).size, 112);
            assert!((*n1).next.is_null());
            assert_eq!(read_block_header(n1 as *const u8).size, 112);

            let user1 = alloc_from_free_list(32);
            assert_eq!(user1, n1 as *mut u8);
            assert_eq!((user1 as usize) % 16, 0);
            assert!(!FREE_LIST.is_null());
            assert_eq!((FREE_LIST as usize) % 16, 0);
            assert_eq!((*FREE_LIST).size, 112 - 32 - HEADER_SIZE);

            FREE_LIST = core::ptr::null_mut();
        }
    }

    #[test]
    fn test_global_alloc_overaligned_64_and_4096_preserves_alignment_and_realloc() {
        use core::alloc::{GlobalAlloc, Layout};

        use crate::allocator::HrAllocator;

        let _guard = TestHeapGuard::acquire();
        unsafe {
            let unalign_spacer = HrAllocator.alloc(Layout::from_size_align(24, 16).unwrap());
            assert!(!unalign_spacer.is_null());

            let l64 = Layout::from_size_align(80, 64).unwrap();
            let p64 = HrAllocator.alloc(l64);
            assert!(!p64.is_null());
            assert_eq!((p64 as usize) % 64, 0, "align=64 allocation misaligned");
            core::ptr::write_bytes(p64, 0x5A, 80);

            let l4096 = Layout::from_size_align(128, 4096).unwrap();
            let p4096 = HrAllocator.alloc(l4096);
            assert!(!p4096.is_null());
            assert_eq!(
                (p4096 as usize) % 4096,
                0,
                "align=4096 allocation misaligned"
            );
            for i in 0..128usize {
                *p4096.add(i) = (i as u8) ^ 0xA5;
            }

            let p4096_grown = HrAllocator.realloc(p4096, l4096, 512);
            assert!(!p4096_grown.is_null());
            assert_eq!(
                (p4096_grown as usize) % 4096,
                0,
                "realloc must preserve align=4096"
            );
            for i in 0..128usize {
                assert_eq!(*p4096_grown.add(i), (i as u8) ^ 0xA5);
            }

            HrAllocator.dealloc(p4096_grown, Layout::from_size_align(512, 4096).unwrap());
            HrAllocator.dealloc(p64, l64);
            HrAllocator.dealloc(unalign_spacer, Layout::from_size_align(24, 16).unwrap());
        }
    }

    #[test]
    fn test_malloc_and_global_alloc_overflow_returns_null() {
        use core::alloc::{GlobalAlloc, Layout};

        use crate::allocator::HrAllocator;

        let _guard = TestHeapGuard::acquire();
        unsafe {
            assert!(hr_user_malloc(i64::MAX).is_null());
            assert!(hr_user_malloc(i64::MAX - 8).is_null());
            assert!(hr_user_memalign(i64::MAX - 32, 4096).is_null());
            let huge_layout = Layout::from_size_align(isize::MAX as usize - 15, 16).unwrap();
            assert!(HrAllocator.alloc(huge_layout).is_null());

            let small = Layout::from_size_align(32, 16).unwrap();
            let p = HrAllocator.alloc(small);
            assert!(!p.is_null());
            assert!(HrAllocator.realloc(p, small, usize::MAX).is_null());
            assert!(HrAllocator.realloc(p, small, isize::MAX as usize).is_null());
            HrAllocator.dealloc(p, small);
        }
    }

    #[test]
    fn test_insert_into_free_list_and_free_reject_double_free_cycle() {
        let _guard = TestHeapGuard::acquire();
        unsafe {
            let mut raw = [0u8; 128];
            let aligned = (((raw.as_mut_ptr() as usize) + 15) & !15) as *mut u8;
            let node = aligned.add(HEADER_SIZE as usize) as *mut FreeNode;
            write_block_header(node as *mut u8, 32, FREE_MAGIC);
            (*node).size = 32;
            (*node).next = core::ptr::null_mut();

            insert_into_free_list(node);
            insert_into_free_list(node);
            assert!((*node).next.is_null());
            coalesce_free_list();
            FREE_LIST = core::ptr::null_mut();

            let p1 = hr_user_malloc(48);
            let p2 = hr_user_memalign(64, 256);
            assert!(!p1.is_null() && !p2.is_null());
            hr_user_free(p1);
            hr_user_free(p1);
            hr_user_free(p2);
            hr_user_free(p2);

            let p3 = hr_user_malloc(48);
            assert!(!p3.is_null());
            hr_user_free(p3);
        }
    }
}
