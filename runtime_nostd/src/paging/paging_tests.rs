//! Unit tests for 2 MiB hugepage splitting, exact `PROT_*` W^X PTE encodings, lazy buddy
//! frame initialization, and `PML4[1]` demand-backed virtual arena commit/decommit/unmap.

use core::sync::atomic::Ordering;

use super::*;

struct PagingTestGuard;

impl PagingTestGuard {
    fn acquire() -> Self {
        while PAGING_TEST_LOCK.load(Ordering::Relaxed)
            || PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for PagingTestGuard {
    fn drop(&mut self) {
        PAGING_TEST_LOCK.store(false, Ordering::Release);
    }
}

/// Constructs an un-aliased synthetic boot page-table hierarchy matching `boot/boot.s`:
/// `PML4[0] -> PDPT[0] -> PD0[0..511]` (2 MiB `PTE_HUGE` identity entries) and `PML4[1..511] = 0`.
unsafe fn alloc_mock_boot_pml4() -> i64 {
    let pml4 = hr_buddy_alloc(0, 0) as u64;
    let pdpt = hr_buddy_alloc(0, 0) as u64;
    let pd0 = hr_buddy_alloc(0, 0) as u64;
    assert!(pml4 != 0 && pdpt != 0 && pd0 != 0);

    core::ptr::write_bytes(pml4 as *mut u8, 0, 4096);
    core::ptr::write_bytes(pdpt as *mut u8, 0, 4096);
    core::ptr::write_bytes(pd0 as *mut u8, 0, 4096);

    core::ptr::write_volatile(pml4 as *mut u64, (pdpt & PHYS_ADDR_MASK) | 0x3);
    core::ptr::write_volatile(pdpt as *mut u64, (pd0 & PHYS_ADDR_MASK) | 0x3);

    for i in 0..512usize {
        let pde = ((i as u64) << 21) | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE;
        core::ptr::write_volatile((pd0 as *mut u64).add(i), pde);
    }

    hr_switch_cr3(pml4 as i64);
    pml4 as i64
}

#[test]
fn test_per_slot_smp_proc_jmp_bufs_isolation() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        ACTIVE_PROC_SLOT_BY_CPU[1].store(1, Ordering::Release);
        ACTIVE_PROC_SLOT_BY_CPU[2].store(2, Ordering::Release);
        let r1 = hr_thread_launch_slot(1, 0x401000, 0x7FF000, 11);
        let r2 = hr_thread_launch_slot(2, 0x402000, 0x7FE000, 22);
        core::hint::black_box((r1, r2));
        hr_thread_return_slot(1, 42);
        hr_thread_return_slot(2, 99);

        assert_eq!(PROC_JMP_BUFS[1][0], 0x401000);
        assert_eq!(PROC_JMP_BUFS[1][1], 0x7FF000);
        assert_eq!(PROC_JMP_BUFS[1][2], 11);
        assert_eq!(PROC_JMP_BUFS[2][0], 0x402000);
        assert_eq!(PROC_JMP_BUFS[2][1], 0x7FE000);
        assert_eq!(PROC_JMP_BUFS[2][2], 22);
        assert_eq!(ACTIVE_PROC_SLOT_BY_CPU[1].load(Ordering::Acquire), 1);
        assert_eq!(ACTIVE_PROC_SLOT_BY_CPU[2].load(Ordering::Acquire), 2);
        assert_eq!(PROC_SLOT_EXIT_CODES[1].load(Ordering::Acquire), 42);
        assert_eq!(PROC_SLOT_EXIT_CODES[2].load(Ordering::Acquire), 99);
    }
}

#[test]
fn test_lazy_buddy_self_init_and_idempotent_hr_buddy_init() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let f1 = hr_buddy_alloc(0, 0);
        assert!(f1 != 0);
        assert_eq!(hr_buddy_used_frames(), 1);

        // Subsequent hr_buddy_init must NOT reset BUDDY_NEXT_PAGE or clobber f1.
        hr_buddy_init(0);
        let f2 = hr_buddy_alloc(0, 0);
        assert!(f2 != 0 && f2 != f1);
        assert_eq!(hr_buddy_used_frames(), 2);

        hr_buddy_free(0, f2, 0);
        hr_buddy_free(0, f1, 0);
        assert_eq!(hr_buddy_used_frames(), 0);
    }
}

#[test]
fn test_2mib_hugepage_split_preserves_511_neighbors_and_inherited_flags() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_mock_boot_pml4();

        // Customize PDE[5] (virtual 0x00A0_0000 .. 0x00C0_0000) with USER | PWT | PCD | NX | HUGE.
        let pdpt = (core::ptr::read_volatile(pml4 as *const u64) & PHYS_ADDR_MASK) as *const u64;
        let pd0 = (core::ptr::read_volatile(pdpt) & PHYS_ADDR_MASK) as *mut u64;
        let custom_huge_flags =
            PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_PWT | PTE_PCD | PTE_HUGE | PTE_NX;
        core::ptr::write_volatile(pd0.add(5), (5u64 << 21) | custom_huge_flags);

        let invlpg_before = TEST_INVLPG_COUNT.load(Ordering::Relaxed);
        let target_va = (5u64 << 21) + (17 * 4096);
        assert_eq!(hr_protect_pages(pml4, target_va, 4096, PROT_READ), 0);
        assert!(TEST_INVLPG_COUNT.load(Ordering::Relaxed) >= invlpg_before + 2);

        // PDE[5] must no longer have PTE_HUGE, and must carry PRESENT | WRITABLE | USER.
        let split_pde = core::ptr::read_volatile(pd0.add(5));
        assert_eq!(
            split_pde & PTE_HUGE,
            0,
            "PDE must be split from 2 MiB hugepage"
        );
        assert_eq!(
            split_pde & (PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX),
            PTE_PRESENT | PTE_WRITABLE | PTE_USER
        );

        let expected_neighbor_flags =
            PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_PWT | PTE_PCD | PTE_NX;
        for idx in 0..512usize {
            let va = (5u64 << 21) + (idx as u64) * 4096;
            let pte = hr_page_get_pte(pml4, va);
            assert_eq!(pte & PHYS_ADDR_MASK, va);
            if idx == 17 {
                // Target page is PROT_READ: PRESENT | NX, !WRITABLE, preserving USER | PWT | PCD.
                assert_eq!(pte & PTE_WRITABLE, 0);
                assert_eq!(
                    pte & (PTE_PRESENT | PTE_USER | PTE_PWT | PTE_PCD | PTE_NX),
                    PTE_PRESENT | PTE_USER | PTE_PWT | PTE_PCD | PTE_NX
                );
            } else {
                assert_eq!(
                    pte & !PHYS_ADDR_MASK,
                    expected_neighbor_flags,
                    "Neighbor 4 KiB PTE {idx} lost inherited flags or physical address"
                );
            }
        }

        // Verify hr_guard_page_set, hr_page_map, and hr_page_unmap also split untouched 2 MiB PDEs.
        let guard_va = (6u64 << 21) + (3 * 4096);
        hr_guard_page_set(pml4, guard_va as i64);
        let guard_pte = hr_page_get_pte(pml4, guard_va);
        assert_eq!(
            guard_pte & PTE_PRESENT,
            0,
            "Guard page must clear PTE_PRESENT for Ring 0"
        );
        assert_ne!(guard_pte & PTE_SW_GUARD, 0);
        assert_eq!(guard_pte & PHYS_ADDR_MASK, guard_va);
        assert_eq!(
            hr_page_get_pte(pml4, 6u64 << 21) & (PTE_PRESENT | PTE_WRITABLE),
            PTE_PRESENT | PTE_WRITABLE
        );

        let custom_phys = hr_buddy_alloc(0, 0);
        let map_va = (7u64 << 21) + (9 * 4096);
        assert_eq!(
            hr_page_map(pml4, map_va as i64, custom_phys, PTE_WRITABLE as i64, 0),
            0
        );
        assert_eq!(
            hr_page_get_pte(pml4, map_va) & PHYS_ADDR_MASK,
            custom_phys as u64
        );

        let unmap_va = (8u64 << 21) + (4 * 4096);
        hr_page_unmap(pml4, unmap_va);
        assert_eq!(hr_page_get_pte(pml4, unmap_va), 0);
        assert_eq!(
            hr_page_get_pte(pml4, 8u64 << 21) & PHYS_ADDR_MASK,
            8u64 << 21
        );
    }
}

#[test]
fn test_exact_prot_pte_bitmasks_and_pml4_0_prot_none_roundtrip() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_mock_boot_pml4();
        let va = 0x0140_2000u64;

        // 1. PROT_READ (0x1): PRESENT | NX, !WRITABLE
        assert_eq!(hr_protect_pages(pml4, va, 4096, PROT_READ), 0);
        let pte_ro = hr_page_get_pte(pml4, va);
        assert_eq!(pte_ro & PHYS_ADDR_MASK, va);
        assert_eq!(pte_ro & !PHYS_ADDR_MASK, PTE_PRESENT | PTE_NX);

        // 2. PROT_READ | PROT_WRITE (0x3): PRESENT | WRITABLE | NX
        assert_eq!(hr_protect_pages(pml4, va, 4096, PROT_READ | PROT_WRITE), 0);
        let pte_rw = hr_page_get_pte(pml4, va);
        assert_eq!(pte_rw & PHYS_ADDR_MASK, va);
        assert_eq!(
            pte_rw & !PHYS_ADDR_MASK,
            PTE_PRESENT | PTE_WRITABLE | PTE_NX
        );

        // 3. PROT_READ | PROT_EXEC (0x5): PRESENT only (no WRITABLE, no NX — strict W^X)
        assert_eq!(hr_protect_pages(pml4, va, 4096, PROT_READ | PROT_EXEC), 0);
        let pte_rx = hr_page_get_pte(pml4, va);
        assert_eq!(pte_rx & PHYS_ADDR_MASK, va);
        assert_eq!(pte_rx & !PHYS_ADDR_MASK, PTE_PRESENT);

        // 4. Strict W^X: PROT_READ | PROT_WRITE | PROT_EXEC (0x7) and PROT_WRITE | PROT_EXEC (0x6)
        //    must be rejected with -1 while leaving the existing R-X PTE intact!
        assert!(validate_wx_prot(PROT_READ | PROT_WRITE | PROT_EXEC).is_err());
        assert!(validate_wx_prot(PROT_WRITE | PROT_EXEC).is_err());
        assert!(validate_wx_prot(0x80).is_err());
        assert!(validate_wx_prot(-1).is_err());
        assert_eq!(validate_wx_prot(PROT_NONE), Ok(0));
        assert_eq!(
            hr_protect_pages(pml4, va, 4096, PROT_READ | PROT_WRITE | PROT_EXEC),
            -1
        );
        assert_eq!(hr_protect_pages(pml4, va, 4096, PROT_WRITE | PROT_EXEC), -1);
        assert_eq!(hr_protect_pages(pml4, va, 4096, 0x80), -1);
        assert_eq!(
            hr_vma_commit_pages(
                pml4,
                VMA_PML4_BASE,
                4096,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                false
            ),
            -1
        );
        assert_eq!(
            hr_vma_commit_pages(pml4, VMA_PML4_BASE, 4096, PROT_WRITE | PROT_EXEC, false),
            -1
        );
        let pte_still_rx = hr_page_get_pte(pml4, va);
        assert_eq!(pte_still_rx, pte_rx);
        assert_eq!(hr_set_page_wx(pml4, va, 4096, false), 0);
        assert_eq!(hr_set_page_wx(pml4, va, 4096, true), 0);
        assert_eq!(hr_set_page_wx(pml4, va + 1, 4096, true), -1);

        // 5. PROT_NONE (0x0) on PML4[0]: clears PRESENT, preserves phys + PTE_PROT_NONE,
        //    and subsequent PROT_READ | PROT_WRITE restores PRESENT on the exact same frame!
        assert_eq!(hr_protect_pages(pml4, va, 4096, PROT_NONE), 0);
        let pte_none = hr_page_get_pte(pml4, va);
        assert_eq!(pte_none & PTE_PRESENT, 0);
        assert_ne!(pte_none & PTE_PROT_NONE, 0);
        assert_eq!(pte_none & PHYS_ADDR_MASK, va);

        assert_eq!(hr_protect_pages(pml4, va, 4096, PROT_READ | PROT_WRITE), 0);
        let pte_restored = hr_page_get_pte(pml4, va);
        assert_eq!(pte_restored & PHYS_ADDR_MASK, va);
        assert_eq!(
            pte_restored & !PHYS_ADDR_MASK,
            PTE_PRESENT | PTE_WRITABLE | PTE_NX
        );
    }
}

#[test]
fn test_pml4_1_spidermonkey_jit_and_6gib_wasm_demand_commit_wx_decommit_and_oom() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_mock_boot_pml4();
        let baseline_frames = hr_buddy_used_frames();

        let jit_base = VMA_PML4_BASE;
        let jit_reserve_len = 0x7FC0_0000usize;
        let wasm_base = VMA_PML4_BASE + 0x0000_0001_0000_0000;
        let wasm_reserve_len = 0x1_8001_0000usize;

        assert_eq!(
            hr_vma_commit_pages(pml4, jit_base, jit_reserve_len, PROT_NONE, false),
            0
        );
        assert_eq!(
            hr_vma_commit_pages(pml4, wasm_base, wasm_reserve_len, PROT_NONE, false),
            0
        );
        assert_eq!(hr_buddy_used_frames(), baseline_frames);
        assert_eq!(core::ptr::read_volatile((pml4 as *const u64).add(1)), 0);

        let chunk_len = 64 * 1024usize;
        let rw = PROT_READ | PROT_WRITE;
        let rx = PROT_READ | PROT_EXEC;
        assert_eq!(hr_vma_commit_pages(pml4, jit_base, chunk_len, rw, true), 0);
        assert_eq!(hr_buddy_used_frames(), baseline_frames + 3 + 16);

        let pte0_rw = hr_page_get_pte(pml4, jit_base);
        let phys0 = pte0_rw & PHYS_ADDR_MASK;
        assert!(is_buddy_managed_addr(phys0));
        assert_eq!(
            pte0_rw & !PHYS_ADDR_MASK,
            PTE_PRESENT | PTE_WRITABLE | PTE_NX | PTE_SW_COMMITTED
        );
        assert_eq!(*(phys0 as *const u8), 0);
        assert_eq!(*(phys0 as *const u8).add(4095), 0);

        let code: [u8; 6] = [0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3];
        core::ptr::copy_nonoverlapping(code.as_ptr(), phys0 as *mut u8, code.len());

        assert_eq!(hr_vma_commit_pages(pml4, jit_base, chunk_len, rx, false), 0);
        let pte0_rx = hr_page_get_pte(pml4, jit_base);
        assert_eq!(pte0_rx & PHYS_ADDR_MASK, phys0);
        assert_eq!(pte0_rx & !PHYS_ADDR_MASK, PTE_PRESENT | PTE_SW_COMMITTED);
        assert_eq!(
            core::slice::from_raw_parts(phys0 as *const u8, code.len()),
            &code
        );

        assert_eq!(hr_vma_commit_pages(pml4, jit_base, chunk_len, rw, false), 0);
        assert_eq!(
            core::slice::from_raw_parts(phys0 as *const u8, code.len()),
            &code
        );

        assert_eq!(hr_vma_commit_pages(pml4, jit_base, chunk_len, rx, true), 0);
        assert_eq!(
            core::slice::from_raw_parts(phys0 as *const u8, code.len()),
            &[0u8; 6]
        );

        assert_eq!(
            hr_vma_commit_pages(pml4, jit_base, chunk_len, PROT_NONE, false),
            0
        );
        assert_eq!(hr_page_get_pte(pml4, jit_base), 0);
        assert_eq!(hr_buddy_used_frames(), baseline_frames + 3);

        assert_eq!(
            hr_vma_commit_pages(pml4, wasm_base, chunk_len, rw, false),
            0
        );
        let frames_with_wasm = hr_buddy_used_frames();
        assert!(frames_with_wasm >= baseline_frames + 3 + 16);
        assert_eq!(hr_vma_unmap_pages(pml4, wasm_base, wasm_reserve_len), 0);
        assert_eq!(hr_page_get_pte(pml4, wasm_base), 0);
        assert_eq!(hr_buddy_used_frames(), frames_with_wasm - 16);

        reset_buddy_for_test_with_cap(Some(8));
        let tiny_pml4 = alloc_mock_boot_pml4();
        assert_eq!(
            hr_vma_commit_pages(tiny_pml4, jit_base, 64 * 1024, rw, true),
            -1
        );
        assert_eq!(hr_page_get_pte(tiny_pml4, jit_base), 0);
        assert_eq!(hr_page_get_pte(tiny_pml4, jit_base + 4096), 0);
        assert_eq!(hr_buddy_used_frames(), 6);
        assert_eq!(hr_vma_commit_pages(tiny_pml4, jit_base, 8192, rw, true), 0);
        assert_eq!(hr_buddy_used_frames(), 8);
        reset_buddy_for_test_with_cap(None);
    }
}

#[test]
fn test_vma_commit_mid_range_oom_preserves_preexisting_backed_pages() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        // 8 frames: 3 boot tables + 3 PML4[1] tables + 2 data frames.
        reset_buddy_for_test_with_cap(Some(8));
        let tiny_pml4 = alloc_mock_boot_pml4();
        let jit_base = VMA_PML4_BASE;

        // Pre-commit page 0 with RW, write sentinel 0xA5, and transition to RX.
        assert_eq!(
            hr_vma_commit_pages(tiny_pml4, jit_base, 4096, PROT_READ | PROT_WRITE, true),
            0
        );
        let orig_phys0 = hr_page_get_pte(tiny_pml4, jit_base) & PHYS_ADDR_MASK;
        core::ptr::write_bytes(orig_phys0 as *mut u8, 0xA5, 64);
        assert_eq!(
            hr_vma_commit_pages(tiny_pml4, jit_base, 4096, PROT_READ | PROT_EXEC, false),
            0
        );
        assert_eq!(hr_buddy_used_frames(), 7);

        // Attempt 3-page (12 KiB) commit with zero_existing=true: page 0 is pre-existing,
        // page 1 takes frame #8, page 2 hits OOM. Page 1 must roll back; page 0 must stay RX & 0xA5!
        assert_eq!(
            hr_vma_commit_pages(tiny_pml4, jit_base, 3 * 4096, PROT_READ | PROT_WRITE, true),
            -1
        );
        let pte0_after = hr_page_get_pte(tiny_pml4, jit_base);
        assert_eq!(pte0_after & PHYS_ADDR_MASK, orig_phys0);
        assert_eq!(pte0_after & !PHYS_ADDR_MASK, PTE_PRESENT | PTE_SW_COMMITTED);
        for i in 0..64usize {
            assert_eq!(*(orig_phys0 as *const u8).add(i), 0xA5);
        }
        assert_eq!(hr_page_get_pte(tiny_pml4, jit_base + 4096), 0);
        assert_eq!(hr_buddy_used_frames(), 7);

        reset_buddy_for_test_with_cap(None);
    }
}

#[test]
fn test_hr_madvise_dontneed_pages_vma_and_low4g_prot_safety_and_overflow() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_mock_boot_pml4();

        // 1. Overflow / unaligned / out-of-range guards return -1 immediately without wrapping.
        assert_eq!(hr_madvise_dontneed_pages(pml4, VMA_PML4_BASE + 1, 4096), -1);
        assert_eq!(
            hr_madvise_dontneed_pages(pml4, VMA_PML4_BASE, usize::MAX),
            -1
        );
        assert_eq!(
            hr_madvise_dontneed_pages(pml4, VMA_PML4_BASE, usize::MAX - 4096),
            -1
        );
        assert_eq!(
            hr_madvise_dontneed_pages(pml4, VMA_PML4_END - 4096, 8192),
            -1
        );
        assert_eq!(hr_madvise_dontneed_pages(pml4, VMA_PML4_BASE, 0), 0);

        // 2. PML4[1]: uncommitted PROT_NONE + committed RW + committed RX pages.
        let vma_va = VMA_PML4_BASE + 0x20_0000;
        assert_eq!(hr_madvise_dontneed_pages(pml4, vma_va, 65536), 0);
        assert_eq!(
            hr_vma_commit_pages(pml4, vma_va, 8192, PROT_READ | PROT_WRITE, true),
            0
        );
        let vma_phys0 = hr_page_get_pte(pml4, vma_va) & PHYS_ADDR_MASK;
        let vma_phys1 = hr_page_get_pte(pml4, vma_va + 4096) & PHYS_ADDR_MASK;
        core::ptr::write_bytes(vma_phys0 as *mut u8, 0xCC, 4096);
        core::ptr::write_bytes(vma_phys1 as *mut u8, 0xDD, 4096);
        assert_eq!(
            hr_vma_commit_pages(pml4, vma_va + 4096, 4096, PROT_READ | PROT_EXEC, false),
            0
        );
        assert_eq!(hr_madvise_dontneed_pages(pml4, vma_va, 16384), 0);
        assert_eq!(*(vma_phys0 as *const u8), 0);
        // Executable VMA page MUST NOT be written through a physical alias on MADV_DONTNEED.
        assert_eq!(*(vma_phys1 as *const u8), 0xDD);
        assert_eq!(
            hr_page_get_pte(pml4, vma_va + 4096) & !PHYS_ADDR_MASK,
            PTE_PRESENT | PTE_SW_COMMITTED
        );

        // 3. PML4[0]: RW page is zeroed; PROT_READ, PROT_EXEC, and PROT_NONE pages are skipped safely!
        let low_va = 0x0200_0000u64;
        let f_rw = hr_buddy_alloc(0, 0);
        let f_ro = hr_buddy_alloc(0, 0);
        let f_none = hr_buddy_alloc(0, 0);
        assert!(f_rw != 0 && f_ro != 0 && f_none != 0);
        assert_eq!(
            hr_page_map(pml4, low_va as i64, f_rw, PTE_WRITABLE as i64, 0),
            0
        );
        assert_eq!(
            hr_page_map(pml4, (low_va + 4096) as i64, f_ro, PTE_WRITABLE as i64, 0),
            0
        );
        assert_eq!(
            hr_page_map(pml4, (low_va + 8192) as i64, f_none, PTE_WRITABLE as i64, 0),
            0
        );
        core::ptr::write_bytes(f_rw as *mut u8, 0x11, 4096);
        core::ptr::write_bytes(f_ro as *mut u8, 0x22, 4096);
        core::ptr::write_bytes(f_none as *mut u8, 0x33, 4096);
        assert_eq!(hr_protect_pages(pml4, low_va + 4096, 4096, PROT_READ), 0);
        assert_eq!(hr_protect_pages(pml4, low_va + 8192, 4096, PROT_NONE), 0);

        assert_eq!(hr_madvise_dontneed_pages(pml4, low_va, 3 * 4096), 0);
        assert_eq!(
            *(f_rw as *const u8),
            0,
            "Writable PML4[0] page must be zeroed"
        );
        assert_eq!(
            *(f_ro as *const u8),
            0x22,
            "Read-only PML4[0] page must be skipped to prevent CR0.WP #PF"
        );
        assert_eq!(
            *(f_none as *const u8),
            0x33,
            "PROT_NONE PML4[0] page must be skipped to prevent !PTE_PRESENT #PF"
        );
    }
}

#[test]
fn test_hr_pml4_create_deep_copy_isolation_and_destroy_no_leak() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let kernel_pml4 = alloc_mock_boot_pml4();

        // Map a PML4[1] kernel JIT page and split pd0[0] in kernel_pml4 before cloning.
        assert_eq!(
            hr_vma_commit_pages(
                kernel_pml4,
                VMA_PML4_BASE,
                4096,
                PROT_READ | PROT_WRITE,
                true
            ),
            0
        );
        assert_eq!(
            hr_protect_pages(kernel_pml4, 0x0010_0000, 4096, PROT_READ | PROT_EXEC),
            0
        );
        let baseline_frames = hr_buddy_used_frames();

        let pool_frame = hr_buddy_alloc(0, 1);
        assert_ne!(pool_frame, 0);
        let user_pml4 = hr_pml4_create(pool_frame, 1);
        assert_ne!(user_pml4, 0);

        // user_pml4[0] must be populated via deep-copied PDPT/PD0, while user_pml4[1..512] == 0.
        assert_ne!(
            core::ptr::read_volatile(user_pml4 as *const u64) & PTE_PRESENT,
            0
        );
        for idx in 1..512usize {
            assert_eq!(
                core::ptr::read_volatile((user_pml4 as *const u64).add(idx)),
                0,
                "user_pml4[{idx}] must be unmapped in Ring 3"
            );
        }

        // Cloned entries in user_pml4[0] (including user_pml4[0] itself) must have PTE_USER cleared.
        assert_eq!(
            core::ptr::read_volatile(user_pml4 as *const u64) & PTE_USER,
            0
        );
        assert_eq!(hr_page_get_pte(user_pml4, 0x0040_0000) & PTE_USER, 0);
        assert_eq!(hr_page_get_pte(user_pml4, 0x0010_0000) & PTE_USER, 0);

        // Mapping PTE_USER pages in user_pml4 must NEVER leak PTE_USER into kernel_pml4!
        let u_code = hr_buddy_alloc(0, 0);
        let u_low = hr_buddy_alloc(0, 0);
        assert!(u_code != 0 && u_low != 0);
        assert_eq!(
            hr_page_map(user_pml4, 0x0040_0000, u_code, PTE_USER as i64, 0),
            0
        );
        assert_eq!(
            hr_page_map(
                user_pml4,
                0x0001_0000,
                u_low,
                (PTE_USER | PTE_WRITABLE) as i64,
                0
            ),
            0
        );
        assert_ne!(hr_page_get_pte(user_pml4, 0x0040_0000) & PTE_USER, 0);
        assert_ne!(hr_page_get_pte(user_pml4, 0x0001_0000) & PTE_USER, 0);
        assert_eq!(
            hr_page_get_pte(kernel_pml4, 0x0040_0000) & PTE_USER,
            0,
            "PTE_USER leaked from user_pml4 into kernel_pml4 PDE[2]!"
        );
        assert_eq!(
            hr_page_get_pte(kernel_pml4, 0x0001_0000) & PTE_USER,
            0,
            "PTE_USER leaked from user_pml4 into kernel_pml4 PD0[0] PT!"
        );

        hr_pml4_destroy(user_pml4, 0);
        hr_buddy_free(0, pool_frame, 1);
        assert_eq!(
            hr_buddy_used_frames(),
            baseline_frames,
            "hr_pml4_destroy must free all cloned tables and user frames without leaking"
        );
        assert_eq!(
            hr_page_get_pte(kernel_pml4, 0x0010_0000) & !PHYS_ADDR_MASK,
            PTE_PRESENT
        );
    }
}

#[test]
fn test_boot_wx_lockdown_null_unmap_interior_2mib_pdes_and_zero_rwx() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_mock_boot_pml4();
        let pdpt = (core::ptr::read_volatile(pml4 as *const u64) & PHYS_ADDR_MASK) as *mut u64;
        for pdp_idx in 1..4usize {
            let pd = hr_buddy_alloc(0, 0) as u64;
            assert_ne!(pd, 0);
            core::ptr::write_bytes(pd as *mut u8, 0, 4096);
            for i in 0..512usize {
                let phys = ((pdp_idx as u64) << 30) + ((i as u64) << 21);
                let pde = phys | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NX;
                core::ptr::write_volatile((pd as *mut u64).add(i), pde);
            }
            core::ptr::write_volatile(pdpt.add(pdp_idx), (pd & PHYS_ADDR_MASK) | 0x3);
        }

        // Before lockdown, all 512 2 MiB PDEs in pd0 are RWX; host weak symbols safely no-op.
        assert_eq!(hr_count_rwx_pages(pml4), 512);
        assert_eq!(hr_enforce_boot_wx(pml4), 0);

        let layout = BootSectionLayout {
            boot_text_start: 0x0010_0000,
            boot_text_end: 0x0010_1000,
            boot_data_start: 0x0010_1000,
            boot_data_end: 0x0011_8000,
            text_start: 0x01A0_0000,
            text_end: 0x05C7_A000,
            rodata_start: 0x05C7_A000,
            rodata_end: 0x070A_F000,
            data_start: 0x070A_F000,
        };
        let guards = [0x0800_0000u64, 0x0800_5000, 0x0800_A000, 0x4500_0000];
        let frames_before = hr_buddy_used_frames();
        assert_eq!(enforce_boot_wx_with_layout(pml4, &layout, &guards), 0);
        let pt_frames_allocated = hr_buddy_used_frames() - frames_before;
        assert!(
            pt_frames_allocated <= 8,
            "Interior 2 MiB PDEs must not be split (used {pt_frames_allocated} PT frames)"
        );
        assert_eq!(hr_count_rwx_pages(pml4), 0);

        // NULL page unmapped; SMP trampoline (0x8000) & ACPI RSDP (0xE0000) RW-; .boot_text R-X
        assert_eq!(hr_page_get_pte(pml4, 0x0000_0000), 0);
        assert_eq!(
            hr_page_get_pte(pml4, 0x0000_8000) & !PHYS_ADDR_MASK,
            PTE_PRESENT | PTE_WRITABLE | PTE_NX
        );
        assert_eq!(
            hr_page_get_pte(pml4, 0x000E_0000) & !PHYS_ADDR_MASK,
            PTE_PRESENT | PTE_WRITABLE | PTE_NX
        );
        assert_eq!(
            hr_page_get_pte(pml4, 0x0010_0000) & !PHYS_ADDR_MASK,
            PTE_PRESENT
        );
        assert_eq!(
            hr_page_get_pte(pml4, 0x0010_1000) & !PHYS_ADDR_MASK,
            PTE_PRESENT | PTE_WRITABLE | PTE_NX
        );

        // .text interior 2 MiB PDE kept PTE_HUGE (0x81); boundary page 0x05C7_9000 R-X; 0x05C7_A000 R--
        let text_huge_pde = hr_page_get_pte(pml4, 0x01C0_0000);
        assert_eq!(text_huge_pde & !PDE_HUGE_PHYS_MASK, PTE_PRESENT | PTE_HUGE);
        assert_eq!(
            hr_page_get_pte(pml4, 0x05C7_9000) & !PHYS_ADDR_MASK,
            PTE_PRESENT
        );
        assert_eq!(
            hr_page_get_pte(pml4, 0x05C7_A000) & !PHYS_ADDR_MASK,
            PTE_PRESENT | PTE_NX
        );

        // .rodata interior 2 MiB PDE kept PTE_HUGE | PTE_NX; .data interior 2 MiB PDE RW- | PTE_HUGE
        let rodata_huge_pde = hr_page_get_pte(pml4, 0x0600_0000);
        assert_eq!(
            rodata_huge_pde & !PDE_HUGE_PHYS_MASK,
            PTE_PRESENT | PTE_HUGE | PTE_NX
        );
        let data_huge_pde = hr_page_get_pte(pml4, 0x1000_0000);
        assert_eq!(
            data_huge_pde & !PDE_HUGE_PHYS_MASK,
            PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NX
        );

        // All 4 GuardedStack .guard pages (both < 1 GiB and > 1 GiB) are PROT_NONE (!PTE_PRESENT)
        for &g in &guards {
            let g_pte = hr_page_get_pte(pml4, g);
            assert_eq!(g_pte & PTE_PRESENT, 0);
            assert_ne!(g_pte & PTE_SW_GUARD, 0);
            let above_pte = hr_page_get_pte(pml4, g + 4096);
            assert_eq!(
                above_pte & !PHYS_ADDR_MASK,
                PTE_PRESENT | PTE_WRITABLE | PTE_NX
            );
        }
    }
}

#[test]
fn test_o1_buddy_free_4096_fragmented_frames_coalesces_to_order_10() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        const COUNT: usize = 4096;
        reset_buddy_for_test_with_cap(Some(COUNT));
        let mut frames = [0i64; COUNT];
        for slot in &mut frames {
            *slot = hr_buddy_alloc(0, 0);
            assert_ne!(*slot, 0);
        }
        assert_eq!(hr_buddy_used_frames(), COUNT);
        assert_eq!(hr_buddy_alloc(0, 0), 0);

        // Free odd indices first, then even indices (maximum checkerboard fragmentation).
        for idx in (1..COUNT).step_by(2) {
            hr_buddy_free(0, frames[idx], 0);
        }
        assert_eq!(hr_buddy_used_frames(), COUNT / 2);
        for idx in (0..COUNT).step_by(2) {
            hr_buddy_free(0, frames[idx], 0);
        }
        assert_eq!(hr_buddy_used_frames(), 0);

        // All 4,096 frames must have coalesced cleanly into four order-10 (4 MiB) blocks!
        let mut order10_blocks = [0i64; 4];
        for blk in &mut order10_blocks {
            *blk = hr_buddy_alloc(0, 10);
            assert_ne!(*blk, 0);
        }
        assert_eq!(hr_buddy_used_frames(), COUNT);
        for &blk in &order10_blocks {
            hr_buddy_free(0, blk, 10);
        }
        assert_eq!(hr_buddy_used_frames(), 0);
        reset_buddy_for_test_with_cap(None);
    }
}

#[test]
fn test_hr_check_user_range_permissions_spans_and_overflow() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let kernel_pml4 = alloc_mock_boot_pml4();
        let pool_frame = hr_buddy_alloc(0, 1);
        let user_pml4 = hr_pml4_create(pool_frame, 1);
        assert_ne!(user_pml4, 0);

        let (f_ro, f_rw, f_guard) = (
            hr_buddy_alloc(0, 0),
            hr_buddy_alloc(0, 0),
            hr_buddy_alloc(0, 0),
        );
        assert!(f_ro != 0 && f_rw != 0 && f_guard != 0);
        let base_va = 0x0040_0000u64;
        let user_rw = (PTE_USER | PTE_WRITABLE) as i64;
        assert_eq!(
            hr_page_map(user_pml4, base_va as i64, f_ro, PTE_USER as i64, 0),
            0
        );
        assert_eq!(
            hr_page_map(user_pml4, (base_va + 4096) as i64, f_rw, user_rw, 0),
            0
        );
        assert_eq!(
            hr_page_map(user_pml4, (base_va + 8192) as i64, f_guard, user_rw, 0),
            0
        );
        hr_guard_page_set(user_pml4, (base_va + 8192) as i64);

        assert!(hr_check_user_range(user_pml4, base_va, 8192, false, true));
        assert!(hr_check_user_range(
            user_pml4,
            base_va + 4096,
            4096,
            true,
            true
        ));
        assert!(!hr_check_user_range(user_pml4, base_va, 4096, true, true));
        assert!(!hr_check_user_range(user_pml4, base_va, 8192, true, true));
        assert!(!hr_check_user_range(
            user_pml4,
            base_va + 8192,
            4096,
            false,
            true
        ));
        assert!(!hr_check_user_range(
            user_pml4,
            base_va + 4096,
            8192,
            false,
            true
        ));
        assert!(!hr_check_user_range(
            user_pml4,
            VMA_PML4_BASE,
            4096,
            false,
            false
        ));
        assert!(!hr_check_user_range(
            user_pml4,
            0x01A0_0000,
            8192,
            false,
            true
        ));
        assert!(hr_check_user_range(
            user_pml4,
            0x01A0_0000,
            8192,
            false,
            false
        ));
        assert!(!hr_check_user_range(user_pml4, 0, 0, false, false));
        assert!(!hr_check_user_range(user_pml4, 0, 16, false, false));
        assert!(!hr_check_user_range(user_pml4, u64::MAX, 1, false, false));
        assert!(!hr_check_user_range(
            user_pml4,
            u64::MAX - 4095,
            8192,
            false,
            false
        ));
        assert!(!hr_check_user_range(
            user_pml4,
            base_va,
            usize::MAX,
            false,
            true
        ));

        hr_pml4_destroy(user_pml4, 0);
        hr_buddy_free(0, pool_frame, 1);
        assert_ne!(kernel_pml4, 0);
    }
}

#[test]
fn test_non_canonical_48bit_vaddr_rejected_across_check_protect_and_madvise() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let kernel_pml4 = alloc_mock_boot_pml4();
        let pool_frame = hr_buddy_alloc(0, 1);
        let user_pml4 = hr_pml4_create(pool_frame, 1);
        assert_ne!(user_pml4, 0);

        let user_frame = hr_buddy_alloc(0, 0);
        assert_ne!(user_frame, 0);
        assert_eq!(
            hr_page_map(
                user_pml4,
                0x0040_0000,
                user_frame,
                (PTE_USER | PTE_WRITABLE) as i64,
                0,
            ),
            0
        );

        let non_canonical_alias = 0x0001_0000_0040_0000u64;
        let hole_start = CANONICAL_LOWER_HALF_LIMIT;
        assert!(is_canonical_lower_range(0x0040_0000, hole_start));
        assert!(!is_canonical_lower_range(hole_start, hole_start));
        assert!(!is_canonical_lower_range(
            non_canonical_alias,
            non_canonical_alias + 64
        ));
        let orig_k_pte = hr_page_get_pte(kernel_pml4, 0x0040_0000);
        let invlpg_before = TEST_INVLPG_COUNT.load(Ordering::Relaxed);

        assert!(!hr_check_user_range(
            user_pml4,
            non_canonical_alias,
            64,
            false,
            true
        ));
        assert!(!hr_check_user_range(
            user_pml4,
            non_canonical_alias,
            0,
            false,
            false
        ));
        assert!(!hr_check_user_range(
            user_pml4, hole_start, 4096, false, false
        ));
        assert!(!hr_check_user_range(
            user_pml4,
            hole_start - 4,
            8,
            false,
            false
        ));

        assert_eq!(
            hr_protect_pages(kernel_pml4, non_canonical_alias, 4096, PROT_READ),
            -1
        );
        assert_eq!(
            hr_protect_pages(kernel_pml4, hole_start - 4096, 8192, PROT_READ),
            -1
        );
        assert_eq!(
            hr_madvise_dontneed_pages(kernel_pml4, non_canonical_alias, 4096),
            -1
        );
        assert_eq!(hr_page_get_pte(kernel_pml4, 0x0040_0000), orig_k_pte);
        assert_eq!(TEST_INVLPG_COUNT.load(Ordering::Relaxed), invlpg_before);

        hr_pml4_destroy(user_pml4, 0);
        hr_buddy_free(0, pool_frame, 1);
    }
}

#[test]
fn test_hr_pml4_create_deep_copies_pd0_to_pd3_isolation_and_oom_rollback() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let kernel_pml4 = alloc_mock_boot_pml4();
        let k_pdpt =
            (core::ptr::read_volatile(kernel_pml4 as *const u64) & PHYS_ADDR_MASK) as *mut u64;
        for pdp_idx in 1..4usize {
            let pd = hr_buddy_alloc(0, 0) as u64;
            assert_ne!(pd, 0);
            core::ptr::write_bytes(pd as *mut u8, 0, 4096);
            for i in 0..512usize {
                let phys = ((pdp_idx as u64) << 30) + ((i as u64) << 21);
                let pde = phys | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NX;
                core::ptr::write_volatile((pd as *mut u64).add(i), pde);
            }
            core::ptr::write_volatile(k_pdpt.add(pdp_idx), (pd & PHYS_ADDR_MASK) | 0x3);
        }
        assert_eq!(
            hr_protect_pages(kernel_pml4, 0x4100_0000, 4096, PROT_READ),
            0
        );

        let baseline_frames = hr_buddy_used_frames();
        let orig_k_pd1 = hr_page_get_pte(kernel_pml4, 0x5000_0000);
        let orig_k_pd2 = hr_page_get_pte(kernel_pml4, 0x9000_0000);
        let orig_k_split = hr_page_get_pte(kernel_pml4, 0x4100_0000);

        let pool_frame = hr_buddy_alloc(0, 1);
        let user_pml4 = hr_pml4_create(pool_frame, 0);
        assert_ne!(user_pml4, 0);

        let u_pd1 = hr_buddy_alloc(0, 0);
        let u_pd2 = hr_buddy_alloc(0, 0);
        assert!(u_pd1 != 0 && u_pd2 != 0);
        let user_rw = (PTE_USER | PTE_WRITABLE) as i64;
        assert_eq!(hr_page_map(user_pml4, 0x5000_0000, u_pd1, user_rw, 0), 0);
        assert_eq!(hr_page_map(user_pml4, 0x9000_0000, u_pd2, user_rw, 0), 0);

        assert_ne!(hr_page_get_pte(user_pml4, 0x5000_0000) & PTE_USER, 0);
        assert_ne!(hr_page_get_pte(user_pml4, 0x9000_0000) & PTE_USER, 0);
        assert_eq!(hr_page_get_pte(kernel_pml4, 0x5000_0000), orig_k_pd1);
        assert_eq!(hr_page_get_pte(kernel_pml4, 0x9000_0000), orig_k_pd2);
        assert_eq!(hr_page_get_pte(kernel_pml4, 0x4100_0000), orig_k_split);
        assert_eq!(core::ptr::read_volatile(k_pdpt.add(1)) & PTE_USER, 0);
        assert_eq!(core::ptr::read_volatile(k_pdpt.add(2)) & PTE_USER, 0);

        hr_pml4_destroy(user_pml4, 0);
        hr_buddy_free(0, pool_frame, 1);
        assert_eq!(hr_buddy_used_frames(), baseline_frames);
        assert_eq!(hr_page_get_pte(kernel_pml4, 0x5000_0000), orig_k_pd1);
        assert_eq!(hr_page_get_pte(kernel_pml4, 0x9000_0000), orig_k_pd2);

        // Mid-clone OOM must roll back partially cloned PDs/PTs with 0 leaked frames.
        reset_buddy_for_test_with_cap(Some(10));
        let oom_k_pml4 = alloc_mock_boot_pml4();
        let oom_k_pdpt =
            (core::ptr::read_volatile(oom_k_pml4 as *const u64) & PHYS_ADDR_MASK) as *mut u64;
        for pdp_idx in 1..4usize {
            let pd = hr_buddy_alloc(0, 0) as u64;
            assert_ne!(pd, 0);
            core::ptr::write_bytes(pd as *mut u8, 0, 4096);
            core::ptr::write_volatile(oom_k_pdpt.add(pdp_idx), (pd & PHYS_ADDR_MASK) | 0x3);
        }
        let oom_pool = hr_buddy_alloc(0, 0);
        let pre_oom_used = hr_buddy_used_frames();
        assert_eq!(hr_pml4_create(oom_pool, 0), 0);
        assert_eq!(hr_buddy_used_frames(), pre_oom_used);
        reset_buddy_for_test_with_cap(None);
    }
}

#[test]
fn test_hr_buddy_free_rejects_unallocated_above_next_page_and_double_free() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(Some(64));
        let f0 = hr_buddy_alloc(0, 0);
        let f1 = hr_buddy_alloc(0, 0);
        assert!(f0 != 0 && f1 == f0 + 4096);
        assert_eq!(hr_buddy_used_frames(), 2);

        // Unallocated frames >= BUDDY_NEXT_PAGE and blocks straddling BUDDY_NEXT_PAGE are rejected.
        hr_buddy_free(0, f1 + 4096, 0);
        hr_buddy_free(0, f0 + 32 * 4096, 0);
        hr_buddy_free(0, f1, 1);
        assert_eq!(hr_buddy_used_frames(), 2);

        let f2 = hr_buddy_alloc(0, 0);
        assert_eq!(f2, f1 + 4096);
        assert_eq!(hr_buddy_used_frames(), 3);

        // Exact double-free at order 0 is rejected.
        hr_buddy_free(0, f0, 0);
        assert_eq!(hr_buddy_used_frames(), 2);
        hr_buddy_free(0, f0, 0);
        assert_eq!(hr_buddy_used_frames(), 2);

        // Coalesce f0 + f1 into order 1, then verify sub-block and order-1 double-frees are rejected.
        hr_buddy_free(0, f1, 0);
        assert_eq!(hr_buddy_used_frames(), 1);
        hr_buddy_free(0, f0, 0);
        hr_buddy_free(0, f1, 0);
        hr_buddy_free(0, f0, 1);
        assert_eq!(hr_buddy_used_frames(), 1);

        hr_buddy_free(0, f2, 0);
        assert_eq!(hr_buddy_used_frames(), 0);

        let r0 = hr_buddy_alloc(0, 1);
        let r2 = hr_buddy_alloc(0, 0);
        assert_eq!(r0, f0);
        assert_eq!(r2, f2);
        hr_buddy_free(0, r0, 1);
        hr_buddy_free(0, r2, 0);
        assert_eq!(hr_buddy_used_frames(), 0);
        reset_buddy_for_test_with_cap(None);
    }
}

#[test]
fn test_cow_shared_frame_refcount_survives_first_pml4_destroy() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let kernel_pml4 = alloc_mock_boot_pml4();
        assert_ne!(kernel_pml4, 0);

        let pool_frame = hr_buddy_alloc(0, 1);
        assert_ne!(pool_frame, 0);
        let user_pml4_a = hr_pml4_create(pool_frame, 0);
        let user_pml4_b = hr_pml4_create(pool_frame, 1);
        assert!(user_pml4_a != 0 && user_pml4_b != 0);

        let shared_phys = hr_buddy_alloc(0, 0);
        assert_ne!(shared_phys, 0);
        core::ptr::write_bytes(shared_phys as *mut u8, 0x5C, 4096);
        frame_refcount_set(shared_phys as u64, 2);

        let cow_va = 0x0040_8000i64;
        let cow_flags = PTE_USER as i64;
        assert_eq!(
            hr_page_map(user_pml4_a, cow_va, shared_phys, cow_flags, 0),
            0
        );
        assert_eq!(
            hr_page_map(user_pml4_b, cow_va, shared_phys, cow_flags, 0),
            0
        );

        hr_pml4_destroy(user_pml4_a, 0);
        assert_eq!(
            frame_refcount_get(shared_phys as u64),
            1,
            "First hr_pml4_destroy must decrement CoW refcount from 2 to 1 without freeing"
        );
        let probe_alloc = hr_buddy_alloc(0, 0);
        assert_ne!(
            probe_alloc, shared_phys,
            "CoW-shared frame was prematurely freed into buddy allocator while still mapped!"
        );
        hr_buddy_free(0, probe_alloc, 0);
        assert_eq!(*(shared_phys as *const u8), 0x5C);

        hr_pml4_destroy(user_pml4_b, 0);
        assert_eq!(
            frame_refcount_get(shared_phys as u64),
            0,
            "Second hr_pml4_destroy must clear refcount to 0 and free the frame"
        );
        hr_buddy_free(0, pool_frame, 1);
    }
}

#[test]
fn test_broadcast_tlb_flush_fires_ipi_shootdown_only_when_online_aps_gt_1() {
    let _serial = PagingTestGuard::acquire();
    unsafe {
        MOCK_ONLINE_CPUS.store(1, Ordering::Release);
        let before = TEST_IPI_SHOOTDOWN_COUNT.load(Ordering::Relaxed);
        hr_broadcast_tlb_flush();
        assert_eq!(
            TEST_IPI_SHOOTDOWN_COUNT.load(Ordering::Relaxed),
            before,
            "Single-CPU mode (online_aps <= 1) must not broadcast LAPIC shootdown IPI"
        );

        MOCK_ONLINE_CPUS.store(4, Ordering::Release);
        hr_broadcast_tlb_flush();
        assert_eq!(
            TEST_IPI_SHOOTDOWN_COUNT.load(Ordering::Relaxed),
            before + 1,
            "SMP mode (online_aps > 1) must invoke hr_ap_ipi_shootdown"
        );
        MOCK_ONLINE_CPUS.store(1, Ordering::Release);
    }
}
