//! High-water-tracked registry of active arena-backed `mmap()` regions under `BUMP_LOCK`.
//!
//! Bounds `mmap`/`munmap` scans to `0..LIVE_LOW_MMAPS_HIGH_WATER` instead of unconditionally
//! sweeping all 4,096 slots, while preserving stale-slot reclamation and `ENOMEM` exhaustion checks.

use super::{is_alloc_magic, AllocHeader, HEADER_SIZE, MMAP_ARENA, MMAP_BUMP};

#[derive(Clone, Copy)]
pub(super) struct LiveLowMmap {
    pub(super) base: usize,
    pub(super) size: usize,
}

const EMPTY_LIVE_LOW_MMAP: LiveLowMmap = LiveLowMmap { base: 0, size: 0 };
pub(super) const MAX_LIVE_LOW_MMAPS: usize = 4096;

static mut LIVE_LOW_MMAPS: [LiveLowMmap; MAX_LIVE_LOW_MMAPS] =
    [EMPTY_LIVE_LOW_MMAP; MAX_LIVE_LOW_MMAPS];
static mut LIVE_LOW_MMAPS_HIGH_WATER: usize = 0;

#[inline]
unsafe fn shrink_high_water_locked(slots: &[LiveLowMmap; MAX_LIVE_LOW_MMAPS]) {
    while LIVE_LOW_MMAPS_HIGH_WATER > 0 && slots[LIVE_LOW_MMAPS_HIGH_WATER - 1].size == 0 {
        LIVE_LOW_MMAPS_HIGH_WATER -= 1;
    }
}

unsafe fn is_slot_stale_locked(slot: LiveLowMmap) -> bool {
    if slot.size == 0 || slot.base < HEADER_SIZE {
        return true;
    }
    let Some(slot_end) = slot.base.checked_add(slot.size) else {
        return true;
    };
    let low_base = (&raw const MMAP_ARENA as *const u8) as usize;
    let low_bump_end = low_base.saturating_add(MMAP_BUMP);
    let in_low = slot.base >= low_base.saturating_add(HEADER_SIZE) && slot_end <= low_bump_end;
    #[cfg(not(test))]
    let in_high = {
        let hi_base = super::HIGH_ARENA_BASE;
        let hi_bump_end = hi_base.saturating_add(super::high_arena::high_arena_bump());
        slot.base >= hi_base.saturating_add(HEADER_SIZE) && slot_end <= hi_bump_end
    };
    #[cfg(test)]
    let in_high = false;
    if !in_low && !in_high {
        return true;
    }
    let hdr = (slot.base - HEADER_SIZE) as *const AllocHeader;
    !is_alloc_magic((*hdr).magic) || (*hdr).size != slot.size
}

pub(super) unsafe fn record_live_low_mmap_locked(base: usize, size: usize) -> bool {
    let new_end = base.saturating_add(size);
    let slots = crate::static_mut(&raw mut LIVE_LOW_MMAPS);
    let hw = LIVE_LOW_MMAPS_HIGH_WATER;
    let mut free_idx: Option<usize> = None;
    for (idx, slot) in slots[..hw].iter_mut().enumerate() {
        if slot.size != 0 && slot.base < new_end && base < slot.base.saturating_add(slot.size) {
            *slot = EMPTY_LIVE_LOW_MMAP;
        }
        if slot.size == 0 && free_idx.is_none() {
            free_idx = Some(idx);
        }
    }
    if free_idx.is_none() && hw < MAX_LIVE_LOW_MMAPS {
        free_idx = Some(hw);
    }
    if free_idx.is_none() {
        for (idx, slot) in slots[..hw].iter_mut().enumerate() {
            if is_slot_stale_locked(*slot) {
                *slot = EMPTY_LIVE_LOW_MMAP;
                free_idx.get_or_insert(idx);
            }
        }
    }
    if let Some(idx) = free_idx {
        slots[idx] = LiveLowMmap { base, size };
        if idx + 1 > LIVE_LOW_MMAPS_HIGH_WATER {
            LIVE_LOW_MMAPS_HIGH_WATER = idx + 1;
        } else {
            shrink_high_water_locked(slots);
        }
        return true;
    }
    shrink_high_water_locked(slots);
    false
}

pub(super) unsafe fn find_live_low_mmap_locked(start: usize, end: usize) -> Option<usize> {
    let hw = LIVE_LOW_MMAPS_HIGH_WATER;
    crate::static_ref(&raw const LIVE_LOW_MMAPS)[..hw]
        .iter()
        .position(|slot| {
            slot.size != 0 && start >= slot.base && end <= slot.base.saturating_add(slot.size)
        })
}

pub(super) unsafe fn find_live_low_mmap_by_base_locked(base: usize) -> Option<usize> {
    let hw = LIVE_LOW_MMAPS_HIGH_WATER;
    crate::static_ref(&raw const LIVE_LOW_MMAPS)[..hw]
        .iter()
        .position(|slot| slot.size != 0 && slot.base == base)
}

#[inline]
pub(super) unsafe fn get_live_low_mmap_locked(idx: usize) -> LiveLowMmap {
    LIVE_LOW_MMAPS[idx]
}

#[inline]
pub(super) unsafe fn update_live_low_mmap_locked(idx: usize, base: usize, size: usize) {
    LIVE_LOW_MMAPS[idx] = LiveLowMmap { base, size };
    if size != 0 && idx + 1 > LIVE_LOW_MMAPS_HIGH_WATER {
        LIVE_LOW_MMAPS_HIGH_WATER = idx + 1;
    }
}

#[inline]
pub(super) unsafe fn clear_live_low_mmap_locked(idx: usize) {
    let slots = crate::static_mut(&raw mut LIVE_LOW_MMAPS);
    slots[idx] = EMPTY_LIVE_LOW_MMAP;
    if idx + 1 >= LIVE_LOW_MMAPS_HIGH_WATER {
        shrink_high_water_locked(slots);
    }
}

#[cfg(test)]
pub(super) unsafe fn reset_live_low_mmaps_for_test() {
    for slot in crate::static_mut(&raw mut LIVE_LOW_MMAPS) {
        *slot = EMPTY_LIVE_LOW_MMAP;
    }
    LIVE_LOW_MMAPS_HIGH_WATER = 0;
}

#[cfg(test)]
pub(super) unsafe fn fill_live_low_mmaps_for_test(base: usize, size: usize) {
    for slot in crate::static_mut(&raw mut LIVE_LOW_MMAPS) {
        *slot = LiveLowMmap { base, size };
    }
    LIVE_LOW_MMAPS_HIGH_WATER = MAX_LIVE_LOW_MMAPS;
}

#[cfg(test)]
pub(super) unsafe fn live_low_mmaps_high_water_for_test() -> usize {
    LIVE_LOW_MMAPS_HIGH_WATER
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_live_low_mmaps_high_water_grows_reuses_and_shrinks() {
        let _guard = crate::test_mocks::lock_test();
        let _arena = unsafe { super::super::lock_and_reset_arena_for_test() };
        unsafe {
            assert_eq!(live_low_mmaps_high_water_for_test(), 0);
            assert!(record_live_low_mmap_locked(0x10_0000, 4096));
            assert!(record_live_low_mmap_locked(0x20_0000, 4096));
            assert_eq!(live_low_mmaps_high_water_for_test(), 2);
            assert_eq!(find_live_low_mmap_by_base_locked(0x20_0000), Some(1));

            clear_live_low_mmap_locked(1);
            assert_eq!(live_low_mmaps_high_water_for_test(), 1);
            clear_live_low_mmap_locked(0);
            assert_eq!(live_low_mmaps_high_water_for_test(), 0);
            assert_eq!(find_live_low_mmap_locked(0x10_0000, 0x10_1000), None);
        }
    }
}
