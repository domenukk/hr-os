use core::alloc::{GlobalAlloc, Layout};

use crate::malloc::{hr_user_free, hr_user_memalign, hr_user_realloc_aligned};

pub struct HrAllocator;

unsafe impl GlobalAlloc for HrAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let raw_size = layout.size().max(1);
        let Ok(size) = i64::try_from(raw_size) else {
            return core::ptr::null_mut();
        };
        let Ok(align) = i64::try_from(layout.align()) else {
            return core::ptr::null_mut();
        };
        hr_user_memalign(size, align)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        hr_user_free(ptr);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        hr_user_realloc_aligned(ptr, new_size, layout.align())
    }
}

#[cfg(not(target_os = "linux"))]
#[global_allocator]
static ALLOCATOR: HrAllocator = HrAllocator;
