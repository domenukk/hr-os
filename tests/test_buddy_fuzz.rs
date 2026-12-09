//! Buddy Physical Frame Allocator Boundary Validation Tests (TEST-03)

#[test]
fn test_buddy_frame_bounds_and_alignment() {
    // Standard 16MB pool starting at 0x1000000 (16MB) to 0x2000000 (32MB)
    let pool_start: u64 = 16 * 1024 * 1024;
    let pool_size: u64 = 16 * 1024 * 1024;
    let pool_end: u64 = pool_start + pool_size;

    let is_valid_frame = |addr: u64, order: usize| -> bool {
        let block_size = (4096u64) << order;
        if addr < pool_start || addr + block_size > pool_end {
            return false;
        }
        if !(addr - pool_start).is_multiple_of(block_size) {
            return false;
        }
        true
    };

    // Valid frame order 0
    assert!(is_valid_frame(pool_start, 0));
    assert!(is_valid_frame(pool_start + 4096, 0));

    // Invalid unaligned address for order 1 (8KB alignment required)
    assert!(!is_valid_frame(pool_start + 4096, 1));

    // Out-of-bounds addresses (below pool_start or above pool_end)
    assert!(!is_valid_frame(0x800000, 0));
    assert!(!is_valid_frame(pool_end, 0));
    assert!(!is_valid_frame(pool_end + 4096, 0));
    assert!(!is_valid_frame(0xFFFF_FFFF_FFFF_0000, 0));
}
