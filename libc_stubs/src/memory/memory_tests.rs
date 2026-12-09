//! Unit and regression tests for the bare-metal segregated freelist and mmap allocator.

use super::*;

#[test]
fn test_freelist_active_block_coalescing_10k_cycles_zero_memory_leak() {
    let _guard = crate::test_mocks::lock_test();
    unsafe {
        lock_bump();
        reset_arena_for_test();
        let mut ptrs = [core::ptr::null_mut::<u8>(); 100];

        for p in &mut ptrs {
            *p = bump_alloc_internal(64, 16);
            if p.is_null() {
                unlock_bump();
                panic!("Allocation failed during warmup");
            }
        }

        let baseline_ptr = ptrs[0];

        for &p in &ptrs {
            freelist_free_internal(p);
        }

        for cycle in 0..10_000 {
            for (i, p) in ptrs.iter_mut().enumerate() {
                *p = bump_alloc_internal(64, 16);
                if p.is_null() {
                    unlock_bump();
                    panic!("Allocation failed at cycle {}, block {}", cycle, i);
                }
            }

            if ptrs[0] != baseline_ptr {
                let got = ptrs[0];
                unlock_bump();
                assert_eq!(
                    got, baseline_ptr,
                    "Freelist allocation address shifted at cycle {}, indicating un-coalesced memory leak!",
                    cycle
                );
            }

            for &p in &ptrs {
                freelist_free_internal(p);
            }
        }
        unlock_bump();
    }
}

#[test]
fn test_freelist_adjacent_block_coalescing_merge() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let p1 = bump_alloc(64, 16);
        let p2 = bump_alloc(64, 16);
        let p3 = bump_alloc(64, 16);

        assert!(!p1.is_null() && !p2.is_null() && !p3.is_null());

        freelist_free(p3);
        freelist_free(p2);
        freelist_free(p1);

        let big_p = bump_alloc(192, 16);
        assert_eq!(
            big_p, p1,
            "Freelist failed to coalesce adjacent freed blocks for larger allocation!"
        );

        freelist_free(big_p);
    }
}

#[test]
fn test_aligned_alloc_padding_recovery_into_freelist() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let p_aligned = bump_alloc(128, 4096);
        assert!(!p_aligned.is_null());
        assert_eq!(
            p_aligned as usize % 4096,
            0,
            "Pointer must be 4096-byte aligned"
        );

        let p_small = bump_alloc(64, 16);
        assert!(!p_small.is_null());

        freelist_free(p_aligned);
        freelist_free(p_small);
    }
}

#[test]
fn test_rust_realloc_expansion() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let p1 = bump_alloc(16, 8);
        assert!(!p1.is_null());
        *p1 = 42;
        let p2 = __rust_realloc(p1, 16, 8, 32);
        assert!(!p2.is_null());
        assert_eq!(*p2, 42);
        freelist_free(p2);
    }
}

#[test]
fn test_realloc_absorb_free_neighbor_then_free_right_neighbor_no_stale_coalesce() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        // Allocate 3 contiguous blocks P, N, R (each 32 bytes payload + 16 bytes header)
        let p = bump_alloc(32, 16);
        let n = bump_alloc(32, 16);
        let r = bump_alloc(32, 16);
        let guard_top = bump_alloc(32, 16);
        assert!(!p.is_null() && !n.is_null() && !r.is_null() && !guard_top.is_null());

        // Free middle block N so it has FREE_MAGIC and a 32-byte footer right before R
        freelist_free(n);

        // Expand P from 32 to 64 bytes; Case 1 absorbs N completely (combined_capacity = 80, rem_bytes = 16 < 48)
        let p_expanded = __rust_realloc(p, 32, 16, 64);
        assert_eq!(p_expanded, p, "P must expand in-place by absorbing N");

        // Write pattern across all 64 bytes of P (including where N used to be)
        core::ptr::write_bytes(p_expanded, 0x5A, 64);

        // Now free R; R must NOT coalesce backward into the absorbed N inside P!
        freelist_free(r);

        // Allocate a new 32-byte block; it must not overlap P's 80-byte payload
        let next_alloc = bump_alloc(32, 16);
        assert!(!next_alloc.is_null());
        assert!(
            (next_alloc as usize) >= (p_expanded as usize) + 80
                || (next_alloc as usize) + 32 <= (p_expanded as usize),
            "New allocation overlapped in-place expanded block P!"
        );
        for i in 0..64 {
            assert_eq!(
                *p_expanded.add(i),
                0x5A,
                "Expanded block P payload corrupted at byte {}",
                i
            );
        }

        assert_eq!(_rjem_sallocx(p_expanded, 0), 80);
        assert_eq!(_rjem_malloc_usable_size(p_expanded), 80);

        freelist_free(next_alloc);
        freelist_free(p_expanded);
        freelist_free(guard_top);
    }
}

#[test]
fn test_mmap_munmap_and_high_alignment_padding_reuse_zero_bump_growth() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let pool = bump_alloc(4 * 1024 * 1024, 4096);
        assert!(!pool.is_null());
        freelist_free(pool);
        let bump_before = MMAP_BUMP;

        for _ in 0..50 {
            let m1 = mmap_alloc_pages(65536, 4096);
            let s1 = bump_alloc(48, 16);
            let m2 = mmap_alloc_pages(131072, 4096);
            assert!(!m1.is_null() && !s1.is_null() && !m2.is_null());
            assert_eq!(m1 as usize % 4096, 0);
            assert_eq!(m2 as usize % 4096, 0);
            assert_eq!(munmap(m2, 131072), 0);
            freelist_free(s1);
            assert_eq!(munmap(m1, 65536), 0);
        }

        assert_eq!(
            core::ptr::read(&raw const MMAP_BUMP), bump_before,
            "mmap/munmap and aligned freelist splitting must reuse the pool with 0 bytes of MMAP_BUMP growth"
        );

        let raw = mmap_alloc_pages(131072, 4096);
        assert!(!raw.is_null());
        let kept = raw.add(32768);
        core::ptr::write_bytes(kept, 0xA5, 65536);
        assert_eq!(munmap(raw, 32768), 0);
        let other = bump_alloc(16384, 16);
        assert!(!other.is_null());
        for off in [0usize, 4096, 32768, 65535] {
            assert_eq!(
                *kept.add(off),
                0xA5,
                "Partial leading munmap must not clobber kept suffix"
            );
        }
        freelist_free(other);
        assert_eq!(munmap(kept, 98304), 0);
    }
}

#[test]
fn test_calloc_and_rust_alloc_zeroed_fresh_bss_and_recycled_freelist() {
    let _guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        // 1. Fresh .bss allocation via calloc returns zeroed memory without double-zeroing
        let c1 = calloc(64, 16);
        assert!(!c1.is_null());
        for i in 0..(64 * 16) {
            assert_eq!(*c1.add(i), 0);
            *c1.add(i) = 0xDE;
        }
        free(c1);

        // 2. Recycled dirty freelist block via calloc / __rust_alloc_zeroed is still 100% zeroed
        let c2 = calloc(64, 16);
        assert_eq!(c2, c1, "freelist must recycle freed 1024-byte block");
        for i in 0..(64 * 16) {
            assert_eq!(*c2.add(i), 0);
            *c2.add(i) = 0xAD;
        }
        free(c2);

        let z1 = __rust_alloc_zeroed(1024, 16);
        assert_eq!(z1, c1);
        for i in 0..1024 {
            assert_eq!(*z1.add(i), 0);
        }
        __rust_dealloc(z1, 1024, 16);
    }
}

#[test]
fn test_high_arena_bounds_disjoint_from_buddy_pool_and_bsp_stack() {
    assert_eq!(HIGH_ARENA_BASE, 0x9000_0000);
    assert_eq!(HIGH_ARENA_SIZE, 0x2D00_0000);
    const { assert!(HIGH_ARENA_BASE >= 0x9000_0000) };
    const { assert!(HIGH_ARENA_BASE + HIGH_ARENA_SIZE <= 0xBD00_0000) };
}

#[test]
fn test_spidermonkey_executable_memory_and_6gib_wasm_vma_lifecycle() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let full_vma_bytes = VMA_RESERVE_END - VMA_RESERVE_BASE;
        assert_eq!(vma_free_span_stats(), (1, full_vma_bytes));

        // 1. SpiderMonkey ProcessExecutableMemory::init(): 2,044 MiB PROT_NONE with random hint.
        let random_hint = 0x0000_1357_9BDF_0000usize as *mut u8;
        let jit_len = 0x7FC0_0000usize;
        let jit_base = mmap(
            random_hint,
            jit_len,
            PROT_NONE,
            MAP_NORESERVE | MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(jit_base, MAP_FAILED);
        let jit_addr = jit_base as usize;
        assert!(jit_addr >= VMA_RESERVE_BASE && jit_addr + jit_len <= VMA_RESERVE_END);
        assert!(
            jit_addr + jit_len <= (1usize << 47),
            "JIT reservation must reside within 47-bit canonical user space"
        );
        assert_eq!(jit_addr % (2 * 1024 * 1024), 0);

        // 2. Commit 64 KiB JIT code chunk via MAP_FIXED | MAP_PRIVATE | MAP_ANON (RW).
        let chunk_len = 64 * 1024usize;
        let chunk = jit_base.add(2 * 1024 * 1024);
        let committed = mmap(
            chunk,
            chunk_len,
            PROT_READ | PROT_WRITE,
            MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_eq!(committed, chunk);
        for i in [0usize, 4095, 32768, chunk_len - 1] {
            assert_eq!(*chunk.add(i), 0);
        }

        // 3. Emit x86_64 `mov eax, 0x51D31337; ret`, toggle RW -> RX, and execute!
        let code_v1: [u8; 6] = [0xB8, 0x37, 0x13, 0xD3, 0x51, 0xC3];
        core::ptr::copy_nonoverlapping(code_v1.as_ptr(), chunk, code_v1.len());
        assert_eq!(mprotect(chunk, chunk_len, PROT_READ | PROT_EXEC), 0);
        let jit_fn: extern "C" fn() -> u32 = core::mem::transmute(chunk);
        assert_eq!(jit_fn(), 0x51D3_1337);

        // 4. ReprotectRegion RX -> RW -> patch immediate -> RX -> execute!
        assert_eq!(mprotect(chunk, chunk_len, PROT_READ | PROT_WRITE), 0);
        let code_v2: [u8; 6] = [0xB8, 0xBE, 0xBA, 0xFE, 0xCA, 0xC3];
        core::ptr::copy_nonoverlapping(code_v2.as_ptr(), chunk, code_v2.len());
        assert_eq!(mprotect(chunk, chunk_len, PROT_READ | PROT_EXEC), 0);
        assert_eq!(jit_fn(), 0xCAFE_BABE);

        // 5. Decommit via MAP_FIXED PROT_NONE, then recommit RW and verify fresh zero-fill.
        assert_eq!(
            mmap(
                chunk,
                chunk_len,
                PROT_NONE,
                MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0
            ),
            chunk
        );
        assert_eq!(
            mmap(
                chunk,
                chunk_len,
                PROT_READ | PROT_WRITE,
                MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0
            ),
            chunk
        );
        for i in 0..code_v2.len() {
            assert_eq!(
                *chunk.add(i),
                0,
                "Recommitted JIT page must be freshly zeroed"
            );
        }

        // 6. SpiderMonkey Wasm 6 GiB + 64 KiB guard reservation + mprotect(RW) linear growth.
        let wasm_reserve_len = 0x1_8001_0000usize;
        let wasm_base = mmap(
            core::ptr::null_mut(),
            wasm_reserve_len,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(wasm_base, MAP_FAILED);
        let wasm_addr = wasm_base as usize;
        assert!(
            wasm_addr >= jit_addr + jit_len || wasm_addr + wasm_reserve_len <= jit_addr,
            "Wasm 6 GiB reservation must not overlap live JIT reservation"
        );
        assert!(wasm_addr + wasm_reserve_len <= (1usize << 47));

        assert_eq!(mprotect(wasm_base, 65536, PROT_READ | PROT_WRITE), 0);
        core::ptr::write_volatile(wasm_base as *mut u64, 0xDEAD_BEEF_CAFE_F00D);
        assert_eq!(
            mprotect(wasm_base.add(65536), 65536, PROT_READ | PROT_WRITE),
            0
        );
        assert_eq!(
            core::ptr::read_volatile(wasm_base as *const u64),
            0xDEAD_BEEF_CAFE_F00D
        );
        core::ptr::write_volatile(wasm_base.add(65536) as *mut u64, 0x0102_0304_0506_0708);
        assert_eq!(
            core::ptr::read_volatile(wasm_base.add(65536) as *const u64),
            0x0102_0304_0506_0708
        );

        // 7. Reclaim both reservations and verify repeated 6 GiB Wasm cycles never leak VMA space.
        assert_eq!(munmap(wasm_base, wasm_reserve_len), 0);
        assert_eq!(munmap(jit_base, jit_len), 0);
        assert_eq!(vma_free_span_stats(), (1, full_vma_bytes));

        for _ in 0..20 {
            let w = mmap(
                core::ptr::null_mut(),
                wasm_reserve_len,
                PROT_NONE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_eq!(w as usize, VMA_RESERVE_BASE);
            assert_eq!(munmap(w, wasm_reserve_len), 0);
        }
        assert_eq!(vma_free_span_stats(), (1, full_vma_bytes));
    }
}

#[test]
fn test_mmap_fixed_and_mprotect_alignment_and_partial_vma_trim_guards() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let full_vma_bytes = VMA_RESERVE_END - VMA_RESERVE_BASE;

        // 1. MAP_FIXED rejects null, MAP_FAILED, and non-4096-aligned addresses with EINVAL.
        *crate::__errno_location() = 0;
        assert_eq!(
            mmap(
                core::ptr::null_mut(),
                4096,
                PROT_READ | PROT_WRITE,
                MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0
            ),
            MAP_FAILED
        );
        assert_eq!(*crate::__errno_location(), EINVAL);

        *crate::__errno_location() = 0;
        assert_eq!(
            mmap(
                MAP_FAILED,
                4096,
                PROT_READ | PROT_WRITE,
                MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0
            ),
            MAP_FAILED
        );
        assert_eq!(*crate::__errno_location(), EINVAL);

        *crate::__errno_location() = 0;
        assert_eq!(
            mmap(
                (VMA_RESERVE_BASE + 123) as *mut u8,
                4096,
                PROT_READ | PROT_WRITE,
                MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0
            ),
            MAP_FAILED
        );
        assert_eq!(*crate::__errno_location(), EINVAL);

        // 2. mprotect rejects non-4096-aligned addr with EINVAL (-1) and returns 0 on len == 0.
        *crate::__errno_location() = 0;
        assert_eq!(
            mprotect((VMA_RESERVE_BASE + 1) as *mut u8, 4096, PROT_READ),
            -1
        );
        assert_eq!(*crate::__errno_location(), EINVAL);
        assert_eq!(mprotect(VMA_RESERVE_BASE as *mut u8, 0, PROT_READ), 0);

        // 3. MapAlignedPagesSlow-style partial prefix + suffix + middle munmap coalesces cleanly.
        let total = 8 * 1024 * 1024usize;
        let p = mmap(
            core::ptr::null_mut(),
            total,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, MAP_FAILED);
        assert_eq!(munmap(p, 2 * 1024 * 1024), 0);
        assert_eq!(munmap(p.add(6 * 1024 * 1024), 2 * 1024 * 1024), 0);
        assert_eq!(munmap(p.add(2 * 1024 * 1024), 4 * 1024 * 1024), 0);
        assert_eq!(vma_free_span_stats(), (1, full_vma_bytes));
    }
}

#[test]
fn test_spidermonkey_find_address_limit_high_hint_routes_to_vma_reserve() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let full_vma_bytes = VMA_RESERVE_END - VMA_RESERVE_BASE;

        // SpiderMonkey js::gc::FindAddressLimit() probes highBit = 46..39 without MAP_FIXED.
        for high_bit in [46usize, 39usize] {
            let desired = (1usize << high_bit) as *mut u8;
            let p = mmap(
                desired,
                4096,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(p, MAP_FAILED);
            let p_addr = p as usize;
            assert!(
                (VMA_RESERVE_BASE..VMA_RESERVE_END).contains(&p_addr),
                "High-address mmap hint {desired:p} must route to VMA_RESERVE, got {p:p}"
            );
            // FloorLog2(p_addr) == 39 -> SystemAddressBits() == 40 (>= 38 for Wasm HugeMemory, < 43).
            let floor_log2 = (usize::BITS - 1 - p_addr.leading_zeros()) as usize;
            assert_eq!(floor_log2, 39);
            assert_eq!(core::ptr::read_volatile(p as *const u64), 0);
            core::ptr::write_volatile(p as *mut u64, 0x40B1_7500_CAFE_F00D);
            assert_eq!(
                core::ptr::read_volatile(p as *const u64),
                0x40B1_7500_CAFE_F00D
            );
            assert_eq!(munmap(p, 4096), 0);
        }

        // Unhinted 1 MiB SpiderMonkey GC chunks (desired == NULL) must remain in MMAP_ARENA.
        let gc_chunk = mmap(
            core::ptr::null_mut(),
            1024 * 1024,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(gc_chunk, MAP_FAILED);
        assert!(!(VMA_RESERVE_BASE..VMA_RESERVE_END).contains(&(gc_chunk as usize)));
        assert_eq!(munmap(gc_chunk, 1024 * 1024), 0);
        assert_eq!(vma_free_span_stats(), (1, full_vma_bytes));
    }
}

#[test]
fn test_madvise_dontneed_vma_and_arena_zero_fill_prot_none_and_overflow_guards() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        const MADV_DONTNEED: i32 = 4;
        let full_vma_bytes = VMA_RESERVE_END - VMA_RESERVE_BASE;

        let vma = mmap(
            core::ptr::null_mut(),
            65536,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(vma, MAP_FAILED);

        // 1. Overflow, unaligned, null, and VMA-end boundary guards must reject cleanly (-1).
        *crate::__errno_location() = 0;
        assert_eq!(madvise(vma, usize::MAX, MADV_DONTNEED), -1);
        assert_eq!(*crate::__errno_location(), crate::errno_impl::EINVAL);
        assert_eq!(madvise(vma, usize::MAX - 4096, MADV_DONTNEED), -1);
        assert_eq!(madvise(vma.add(1), 4096, MADV_DONTNEED), -1);
        assert_eq!(madvise(core::ptr::null_mut(), 4096, MADV_DONTNEED), -1);
        assert_eq!(
            madvise((VMA_RESERVE_END - 4096) as *mut u8, 8192, MADV_DONTNEED),
            -1
        );

        // 2. VMA_RESERVE: RW + PROT_READ committed pages zero-fill; trailing PROT_NONE pages do not fault.
        assert_eq!(mprotect(vma, 8192, PROT_READ | PROT_WRITE), 0);
        core::ptr::write_bytes(vma, 0xAB, 8192);
        assert_eq!(mprotect(vma.add(4096), 4096, PROT_READ), 0);
        assert_eq!(madvise(vma, 65536, MADV_DONTNEED), 0);
        assert_eq!(core::ptr::read_volatile(vma), 0);
        assert_eq!(core::ptr::read_volatile(vma.add(4096)), 0);
        assert_eq!(munmap(vma, 65536), 0);
        assert_eq!(vma_free_span_stats(), (1, full_vma_bytes));

        // 3. MMAP_ARENA: RW page zero-fills while adjacent PROT_READ & PROT_NONE pages never fault!
        let arena_p = mmap(
            core::ptr::null_mut(),
            12288,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(arena_p, MAP_FAILED);
        assert!(!(VMA_RESERVE_BASE..VMA_RESERVE_END).contains(&(arena_p as usize)));
        core::ptr::write_bytes(arena_p, 0xCD, 12288);
        assert_eq!(mprotect(arena_p.add(4096), 4096, PROT_READ), 0);
        assert_eq!(mprotect(arena_p.add(8192), 4096, PROT_NONE), 0);
        assert_eq!(madvise(arena_p, 12288, MADV_DONTNEED), 0);
        assert_eq!(core::ptr::read_volatile(arena_p), 0);
        assert_eq!(munmap(arena_p, 12288), 0);
    }
}

#[test]
fn test_freelist_free_adjacent_to_prot_none_mmap_page_zero_crash() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let m = mmap(
            core::ptr::null_mut(),
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(m, MAP_FAILED);
        assert!(!(VMA_RESERVE_BASE..VMA_RESERVE_END).contains(&(m as usize)));

        // Allocate 4096-byte heap blocks (> leading alignment pad) right after m in MMAP_ARENA.
        let q = malloc(4096);
        let r = malloc(4096);
        assert!(!q.is_null() && !r.is_null());
        assert_eq!(q as usize, (m as usize) + 4096 + HEADER_SIZE);

        // Plant a plausible fake footer size at the end of m, then mark m PROT_NONE.
        core::ptr::write_unaligned((m.add(4096 - 8)) as *mut usize, 4096usize);
        assert_eq!(mprotect(m, 4096, PROT_NONE), 0);

        // Freeing q while its left neighbor m is PROT_NONE must NOT read m + 4088 or SIGSEGV!
        free(q);
        let q_reused = malloc(4096);
        assert_eq!(q_reused, q);
        free(r);
        free(q_reused);

        // Unmapping m restores RW and coalesces cleanly with the freed right neighbors.
        assert_eq!(munmap(m, 4096), 0);
    }
}

#[test]
fn test_zero_sized_malloc_calloc_posix_memalign_and_moz_realloc_return_non_null_freeable_blocks() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        let p_m0 = malloc(0);
        let p_wm0 = __wrap_malloc(0);
        let p_c0a = calloc(0, 8);
        let p_c0b = calloc(8, 0);
        let p_wc0 = __wrap_calloc(0, 1);
        let p_bm0 = hr_bump_malloc(0);
        let p_ba0 = hr_bump_aligned_alloc(0, 64);
        let p_rz0 = __rust_alloc_zeroed(0, 16);

        let mut p_pm0: *mut u8 = core::ptr::null_mut();
        let mut p_wpm0: *mut u8 = core::ptr::null_mut();
        assert_eq!(posix_memalign(&mut p_pm0, 32, 0), 0);
        assert_eq!(__wrap_posix_memalign(&mut p_wpm0, 64, 0), 0);

        let ptrs = [
            p_m0, p_wm0, p_c0a, p_c0b, p_wc0, p_bm0, p_ba0, p_rz0, p_pm0, p_wpm0,
        ];
        for (i, &p) in ptrs.iter().enumerate() {
            assert!(!p.is_null(), "zero-sized allocation #{i} returned null");
            assert_eq!(p as usize % MIN_ALIGN, 0);
            for (j, &prev_p) in ptrs.iter().enumerate().take(i) {
                assert_ne!(
                    p, prev_p,
                    "live zero-sized blocks #{i} and #{j} must be distinct"
                );
            }
        }
        assert_eq!(p_ba0 as usize % 64, 0);
        assert_eq!(p_pm0 as usize % 32, 0);
        assert_eq!(p_wpm0 as usize % 64, 0);

        // mozjemalloc / SpiderMonkey `moz_arena_realloc(arena, p, 0)` (`hr_bump_realloc`)
        // clamps size 0 -> 1 and returns a valid non-null block.
        let p_shrunk = hr_bump_realloc(p_bm0, 0);
        assert!(!p_shrunk.is_null());
        let p_grown = __wrap_realloc(p_wm0, 64);
        assert!(!p_grown.is_null());

        free(p_m0);
        __wrap_free(p_grown);
        free(p_c0a);
        free(p_c0b);
        __wrap_free(p_wc0);
        hr_bump_free(p_shrunk);
        hr_bump_free(p_ba0);
        __rust_dealloc(p_rz0, 0, 16);
        free(p_pm0);
        __wrap_free(p_wpm0);
    }
}

#[test]
fn test_gate_r_mmap_and_mprotect_reject_wx_and_invalid_prot_flags() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        for bad_prot in [
            PROT_WRITE | PROT_EXEC,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            0x80,
            -1,
        ] {
            *crate::__errno_location() = 0;
            assert_eq!(
                mmap(
                    core::ptr::null_mut(),
                    4096,
                    bad_prot,
                    MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0,
                ),
                MAP_FAILED,
                "mmap must reject prot={bad_prot:#x} with MAP_FAILED"
            );
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EINVAL);
        }

        let p = mmap(
            core::ptr::null_mut(),
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(p, MAP_FAILED);
        for bad_prot in [
            PROT_WRITE | PROT_EXEC,
            PROT_READ | PROT_WRITE | PROT_EXEC,
            0x40,
        ] {
            *crate::__errno_location() = 0;
            assert_eq!(mprotect(p, 4096, bad_prot), -1);
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EINVAL);
        }
        assert_eq!(munmap(p, 4096), 0);

        // Zero-copy read-only VFILE (.ttf) must allow PROT_READ and copy-on-PROT_EXEC (never returning raw .rodata for PROT_EXEC)
        let ttf_fd = crate::file_io::open(c"/usr/share/fonts/DejaVuSans.ttf".as_ptr().cast(), 0);
        assert!(ttf_fd >= 0);
        let ro_ptr = mmap(
            core::ptr::null_mut(),
            4096,
            PROT_READ,
            MAP_PRIVATE,
            ttf_fd,
            0,
        );
        let rx_ptr = mmap(
            core::ptr::null_mut(),
            4096,
            PROT_READ | PROT_EXEC,
            MAP_PRIVATE,
            ttf_fd,
            0,
        );
        assert_ne!(ro_ptr, MAP_FAILED);
        assert_ne!(rx_ptr, MAP_FAILED);
        assert_ne!(
            rx_ptr, ro_ptr,
            "PROT_EXEC on non-owned VFILE must not alias .rodata directly"
        );
        assert_eq!(munmap(rx_ptr, 4096), 0);
        assert_eq!(crate::file_io::close(ttf_fd), 0);
    }
}

#[test]
fn test_gate_r_free_bin_over_500_blocks_no_leak_on_unmatched_scan() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        const COUNT: usize = 520;
        let mut targets = [core::ptr::null_mut::<u8>(); COUNT];
        let mut fences = [core::ptr::null_mut::<u8>(); COUNT];
        for i in 0..COUNT {
            targets[i] = bump_alloc(64, 16);
            fences[i] = bump_alloc(32, 16);
            assert!(!targets[i].is_null() && !fences[i].is_null());
        }
        for &p in &targets {
            freelist_free(p);
        }

        // Trigger a 4096-aligned 64-byte request that walks > 500 unaligned 64-byte blocks in bin 1.
        let aligned_4k = bump_alloc(64, 4096);
        assert!(!aligned_4k.is_null());
        let bump_after_scan = MMAP_BUMP;

        // Every single one of the 520 freed 64-byte blocks must still be intact in FREE_BINS[1]!
        let mut recycled = [core::ptr::null_mut::<u8>(); COUNT];
        for slot in &mut recycled {
            *slot = bump_alloc(64, 16);
            assert!(!slot.is_null());
        }
        assert_eq!(
            core::ptr::read(&raw const MMAP_BUMP), bump_after_scan,
            "Scanning > 500 blocks in a free bin must never wipe FREE_BINS[bin_idx] or leak free blocks"
        );

        freelist_free(aligned_4k);
        for &p in &recycled {
            freelist_free(p);
        }
        for &f in &fences {
            freelist_free(f);
        }
    }
}

#[test]
fn test_gate_r_vma_17bit_aslr_slide_alignment_and_bounds() {
    const TWO_MIB: usize = 2 * 1024 * 1024;
    #[cfg(not(target_arch = "aarch64"))]
    const ASLR_UPPER_EXCL: usize = 0x0000_00C0_0000_0000;
    #[cfg(not(target_arch = "aarch64"))]
    const ASLR_MAX_SLOT: u64 = 0x1_FFFF;
    #[cfg(not(target_arch = "aarch64"))]
    const EXPECTED_FLOOR_LOG2: usize = 39;
    #[cfg(not(target_arch = "aarch64"))]
    const MIN_HEADROOM_BYTES: usize = 256 * 1024 * 1024 * 1024;
    #[cfg(target_arch = "aarch64")]
    const ASLR_UPPER_EXCL: usize = 0x0000_0020_0000_0000;
    #[cfg(target_arch = "aarch64")]
    const ASLR_MAX_SLOT: u64 = 0x7FFF;
    #[cfg(target_arch = "aarch64")]
    const EXPECTED_FLOOR_LOG2: usize = 36;
    #[cfg(target_arch = "aarch64")]
    const MIN_HEADROOM_BYTES: usize = 128 * 1024 * 1024 * 1024;

    let b0 = compute_vma_aslr_base(0);
    let b1 = compute_vma_aslr_base(1);
    let b_mid = compute_vma_aslr_base(0x1235);
    let b_max = compute_vma_aslr_base(ASLR_MAX_SLOT);
    assert_eq!(b0, VMA_RESERVE_BASE);
    assert_eq!(b1, VMA_RESERVE_BASE + TWO_MIB);
    assert_ne!(b_mid, b0);
    assert_eq!(b_max, ASLR_UPPER_EXCL - TWO_MIB);

    for seed in [
        0u64,
        1,
        7,
        0x1_2345,
        ASLR_MAX_SLOT,
        0xDEAD_BEEF_CAFE_BABE,
        u64::MAX,
    ] {
        let addr = compute_vma_aslr_base(seed);
        assert_eq!(addr % TWO_MIB, 0);
        assert!((VMA_RESERVE_BASE..ASLR_UPPER_EXCL).contains(&addr));
        let floor_log2 = (usize::BITS - 1 - addr.leading_zeros()) as usize;
        assert_eq!(floor_log2, EXPECTED_FLOOR_LOG2);
        assert!(VMA_RESERVE_END - addr >= MIN_HEADROOM_BYTES);
    }

    let _guard = crate::test_mocks::lock_test();
    unsafe {
        let _arena_guard = lock_and_reset_arena_for_test();
        let live_base = reinit_vma_with_aslr_for_test();
        assert_eq!(live_base % TWO_MIB, 0);
        assert!((VMA_RESERVE_BASE..ASLR_UPPER_EXCL).contains(&live_base));
        let p = mmap(
            core::ptr::null_mut(),
            65536,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_eq!(p as usize, live_base);
        assert_eq!(munmap(p, 65536), 0);
        reset_vma_for_test();
    }
}

#[test]
fn test_r6_allocator_overflow_guards_and_map_fixed_vma_bounds() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        for huge in [
            usize::MAX,
            usize::MAX - 7,
            usize::MAX - 14,
            usize::MAX - 4094,
        ] {
            let huge = core::hint::black_box(huge);
            *crate::__errno_location() = 0;
            let m_ptr = core::hint::black_box(malloc(huge));
            assert!(
                m_ptr.is_null(),
                "malloc({huge:#x}) must return NULL instead of wrapping"
            );
            assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOMEM);

            let mut pm_out: *mut u8 = core::ptr::dangling_mut();
            assert_eq!(
                posix_memalign(&mut pm_out, 64, huge),
                crate::errno_impl::ENOMEM
            );
            assert!(core::hint::black_box(memalign(64, huge)).is_null());
            assert!(core::hint::black_box(aligned_alloc(64, huge)).is_null());
            assert!(core::hint::black_box(mmap_alloc_pages(huge, 4096)).is_null());
        }

        let seed_blk = core::hint::black_box(malloc(32));
        assert!(!seed_blk.is_null());
        *seed_blk = 0x5A;
        *crate::__errno_location() = 0;
        let re_ptr = core::hint::black_box(realloc(seed_blk, core::hint::black_box(usize::MAX)));
        assert!(
            re_ptr.is_null(),
            "realloc(seed_blk, usize::MAX) must fail with NULL and keep original block intact"
        );
        assert_eq!(*crate::__errno_location(), crate::errno_impl::ENOMEM);
        assert_eq!(*seed_blk, 0x5A);
        free(seed_blk);

        // MAP_FIXED outside [vma_base, VMA_RESERVE_END) must fail with MAP_FAILED + EINVAL.
        let arena_page = mmap(
            core::ptr::null_mut(),
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(arena_page, MAP_FAILED);
        *arena_page = 0x77;
        for forbidden_addr in [
            0x0010_0000usize as *mut u8,
            arena_page,
            VMA_RESERVE_END as *mut u8,
        ] {
            *crate::__errno_location() = 0;
            assert_eq!(
                mmap(
                    forbidden_addr,
                    4096,
                    PROT_NONE,
                    MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
                    -1,
                    0,
                ),
                MAP_FAILED,
                "MAP_FIXED outside VMA arena ({forbidden_addr:p}) must fail"
            );
            assert_eq!(*crate::__errno_location(), crate::errno_impl::EINVAL);
        }
        assert_eq!(*arena_page, 0x77);
        assert_eq!(munmap(arena_page, 4096), 0);
    }
}

#[test]
fn test_mmap_fixed_carves_vma_free_spans_and_munmap_frees_slack_blocks() {
    let _guard = crate::test_mocks::lock_test();
    let _arena_guard = unsafe { lock_and_reset_arena_for_test() };
    unsafe {
        reset_vma_for_test();
        let fixed_target = VMA_RESERVE_BASE as *mut u8;
        let mapped = mmap(
            fixed_target,
            65_536,
            PROT_READ | PROT_WRITE,
            MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_eq!(mapped, fixed_target);
        *mapped = 0xAB;

        // Subsequent non-fixed VMA reservation must NEVER hand out [fixed_target, fixed_target + 65536)!
        let next_vma = mmap(
            core::ptr::null_mut(),
            65_536,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            -1,
            0,
        );
        assert_ne!(next_vma, MAP_FAILED);
        assert_ne!(
            next_vma, fixed_target,
            "mmap_fixed must carve [target, target + aligned_len) out of VMA_FREE_SPANS"
        );
        assert!((next_vma as usize) >= (fixed_target as usize) + 65_536);
        assert_eq!(*mapped, 0xAB);
        assert_eq!(munmap(next_vma, 65_536), 0);
        assert_eq!(munmap(mapped, 65_536), 0);
        reset_vma_for_test();

        // Block with 16 or 32 bytes of unsplit freelist slack (< 48 bytes) must be freed by munmap!
        let oversized = bump_alloc(4096 + 32, 4096);
        let fence = bump_alloc(8192, 16);
        assert!(!oversized.is_null() && !fence.is_null());
        freelist_free(oversized);

        // Requesting 4096 bytes recycles the 4128-byte block without splitting (rem = 32 < 48).
        let recycled_page = mmap(
            core::ptr::null_mut(),
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_eq!(recycled_page, oversized);
        let bump_before_munmap = MMAP_BUMP;
        assert_eq!(munmap(recycled_page, 4096), 0);

        // Re-allocating 4096 bytes must reuse the freed block without advancing MMAP_BUMP!
        let reused_again = mmap(
            core::ptr::null_mut(),
            4096,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_eq!(reused_again, recycled_page);
        assert_eq!(core::ptr::read(&raw const MMAP_BUMP), bump_before_munmap);
        assert_eq!(munmap(reused_again, 4096), 0);
        freelist_free(fence);
    }
}
