//! Live arena statistics (`mallinfo`), guaranteed `O(N log N)` in-place heapsort (`qsort`),
//! and binary search (`bsearch`) for C runtime consumers.

use crate::errno_impl::EFAULT;

/// `mallinfo` struct matching glibc ABI layout.
#[repr(C)]
pub struct MallinfoStruct {
    pub arena: i32,
    pub ordblks: i32,
    pub smblks: i32,
    pub hblks: i32,
    pub hblkhd: i32,
    pub usmblks: i32,
    pub fsmblks: i32,
    pub uordblks: i32,
    pub fordblks: i32,
    pub keepcost: i32,
}

/// # Safety
/// Queries arena usage statistics.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn mallinfo() -> MallinfoStruct {
    let (used, total, _) = super::get_arena_stats();
    let free_bytes = total.saturating_sub(used);
    MallinfoStruct {
        arena: (total.min(i32::MAX as usize)) as i32,
        ordblks: 1,
        smblks: 0,
        hblks: 0,
        hblkhd: 0,
        usmblks: 0,
        fsmblks: 0,
        uordblks: (used.min(i32::MAX as usize)) as i32,
        fordblks: (free_bytes.min(i32::MAX as usize)) as i32,
        keepcost: (free_bytes.min(i32::MAX as usize)) as i32,
    }
}

type CmpFn = unsafe extern "C" fn(*const u8, *const u8) -> i32;

#[inline]
unsafe fn swap_elems(a: *mut u8, b: *mut u8, size: usize, word_aligned: bool) {
    if a == b {
        return;
    }
    if word_aligned {
        let words = size >> 3;
        let wa = a as *mut u64;
        let wb = b as *mut u64;
        for k in 0..words {
            core::ptr::swap(wa.add(k), wb.add(k));
        }
    } else {
        let mut off = 0usize;
        while off + 8 <= size {
            let ta = core::ptr::read_unaligned(a.add(off) as *const u64);
            let tb = core::ptr::read_unaligned(b.add(off) as *const u64);
            core::ptr::write_unaligned(a.add(off) as *mut u64, tb);
            core::ptr::write_unaligned(b.add(off) as *mut u64, ta);
            off += 8;
        }
        while off < size {
            core::ptr::swap(a.add(off), b.add(off));
            off += 1;
        }
    }
}

#[inline]
unsafe fn heapsort_sift_down(
    base: *mut u8,
    mut root: usize,
    end: usize,
    size: usize,
    compar: CmpFn,
    word_aligned: bool,
) {
    while let Some(left) = root.checked_mul(2).and_then(|v| v.checked_add(1)) {
        if left >= end {
            break;
        }
        let mut largest = root;
        if compar(base.add(largest * size), base.add(left * size)) < 0 {
            largest = left;
        }
        let right = left + 1;
        if right < end && compar(base.add(largest * size), base.add(right * size)) < 0 {
            largest = right;
        }
        if largest == root {
            break;
        }
        swap_elems(
            base.add(root * size),
            base.add(largest * size),
            size,
            word_aligned,
        );
        root = largest;
    }
}

/// Sorts `nmemb` elements of `size` bytes in-place in guaranteed `O(N log N)` time and `O(1)`
/// stack using binary heapsort with `u64`-word swaps when 8-byte aligned.
///
/// # Safety
/// When `nmemb > 1 && size > 0`, `base` must point to `nmemb * size` mutable bytes and `compar` must be valid.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn qsort(base: *mut u8, nmemb: usize, size: usize, compar: CmpFn) {
    let Some(total_bytes) = nmemb.checked_mul(size) else {
        return;
    };
    if base.is_null() || nmemb <= 1 || size == 0 {
        return;
    }
    if !crate::process::access_ok_write(base as u64, total_bytes as u64) {
        *crate::__errno_location() = EFAULT;
        return;
    }
    let word_aligned = ((base as usize) | size) & 7 == 0;
    let mut start = nmemb / 2;
    while start > 0 {
        start -= 1;
        heapsort_sift_down(base, start, nmemb, size, compar, word_aligned);
    }
    let mut end = nmemb;
    while end > 1 {
        end -= 1;
        swap_elems(base, base.add(end * size), size, word_aligned);
        heapsort_sift_down(base, 0, end, size, compar, word_aligned);
    }
}

/// Binary search over a sorted `nmemb`-element array of `size`-byte elements.
///
/// # Safety
/// `key` and `base` (`nmemb * size` sorted bytes) must be valid for reads by `compar`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn bsearch(
    key: *const u8,
    base: *const u8,
    nmemb: usize,
    size: usize,
    compar: CmpFn,
) -> *const u8 {
    if key.is_null()
        || base.is_null()
        || nmemb == 0
        || size == 0
        || nmemb.checked_mul(size).is_none()
    {
        return core::ptr::null();
    }
    let mut lo: usize = 0;
    let mut hi: usize = nmemb;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let elem = base.add(mid * size);
        let cmp = compar(key, elem);
        if cmp == 0 {
            return elem;
        } else if cmp < 0 {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    core::ptr::null()
}
