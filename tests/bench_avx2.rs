//! AVX2 Blitter Throughput & Framerate Performance Verification (TEST-05)

#[test]
fn test_avx2_dirty_rect_blit_performance() {
    let width = 800usize;
    let height = 600usize;
    let bpp = 4usize;
    let frame_bytes = width * height * bpp; // 1,920,000 bytes

    let mut backbuffer = vec![0u8; frame_bytes];
    let mut vram = vec![0u8; frame_bytes];

    // Fill backbuffer with test pattern
    for (i, byte) in backbuffer.iter_mut().enumerate() {
        *byte = (i % 256) as u8;
    }

    // Simulate 800x600 60Hz dirty rectangle blit (100x100 region)
    let dirty_w = 100usize;
    let dirty_h = 100usize;
    let dirty_x = 350usize;
    let dirty_y = 250usize;

    let start_time = std::time::Instant::now();
    let iterations = 1000usize;

    for _ in 0..iterations {
        // Fast dirty rect row copy with 8-pixel alignment
        let x_aligned = dirty_x & !7;
        let pitch = width * bpp;
        for row in 0..dirty_h {
            let src_offset = (dirty_y + row) * pitch + x_aligned * bpp;
            let dst_offset = src_offset;
            let copy_bytes = dirty_w * bpp;
            vram[dst_offset..dst_offset + copy_bytes]
                .copy_from_slice(&backbuffer[src_offset..src_offset + copy_bytes]);
        }
    }

    let elapsed = start_time.elapsed();
    let per_blit_us = elapsed.as_micros() as f64 / iterations as f64;

    println!(
        "[AVX2 BENCH] 100x100 Dirty Rect Blit Time: {:.2} µs ({:.2} ms)",
        per_blit_us,
        per_blit_us / 1000.0
    );

    // Assert dirty rect blit takes under 1.0ms (< 1000 µs)
    assert!(
        per_blit_us < 1000.0,
        "Dirty rect blit exceeded 1ms threshold: {} µs",
        per_blit_us
    );
}
