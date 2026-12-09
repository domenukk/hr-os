//! Regression tests for physical-alias `W^X` (`PML4[1]` <-> `PML4[0]` buddy pool), low-4 GiB
//! `MADV_DONTNEED` arena bounds, CoW VMA decommit, SMP shootdowns, Ring-3 `PTE_USER` VMAs,
//! `RING0_RECOVERY_STACK` guard inclusion, unarmed `jmp_buf` rejection, AVX2 feature gating,
//! and BMP header overflow protection.

use core::sync::atomic::Ordering;

use super::*;

struct AliasTestGuard;

impl AliasTestGuard {
    fn acquire() -> Self {
        while PAGING_TEST_LOCK.load(Ordering::Relaxed)
            || PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for AliasTestGuard {
    fn drop(&mut self) {
        hr_register_low4g_mmap_arena(0, 0);
        MOCK_ONLINE_CPUS.store(1, Ordering::Release);
        PAGING_TEST_LOCK.store(false, Ordering::Release);
    }
}

/// Builds a synthetic 4 GiB identity-mapped `PML4[0]` (`PDPT[0..3]` -> `PD[0..3]` with 2 MiB
/// `RW | NX | HUGE` entries covering `0x0 .. 0x1_0000_0000`, including the buddy pool
/// `0x7000_0000 .. 0x9000_0000`) and empty `PML4[1..512]`.
unsafe fn alloc_full_4g_identity_pml4() -> i64 {
    let pml4 = hr_buddy_alloc(0, 0) as u64;
    let pdpt = hr_buddy_alloc(0, 0) as u64;
    assert!(pml4 != 0 && pdpt != 0);
    core::ptr::write_bytes(pml4 as *mut u8, 0, 4096);
    core::ptr::write_bytes(pdpt as *mut u8, 0, 4096);
    core::ptr::write_volatile(pml4 as *mut u64, (pdpt & PHYS_ADDR_MASK) | 0x3);

    for pdp_idx in 0..4usize {
        let pd = hr_buddy_alloc(0, 0) as u64;
        assert!(pd != 0);
        core::ptr::write_bytes(pd as *mut u8, 0, 4096);
        core::ptr::write_volatile((pdpt as *mut u64).add(pdp_idx), (pd & PHYS_ADDR_MASK) | 0x3);
        for pd_idx in 0..512usize {
            let phys = ((pdp_idx as u64) << 30) | ((pd_idx as u64) << 21);
            let pde = phys | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NX;
            core::ptr::write_volatile((pd as *mut u64).add(pd_idx), pde);
        }
    }
    hr_switch_cr3(pml4 as i64);
    pml4 as i64
}

#[test]
fn test_physical_alias_wx_splits_identity_pde_and_hr_count_rwx_detects_violation() {
    let _serial = AliasTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_full_4g_identity_pml4();
        assert_eq!(hr_count_rwx_pages(pml4), 0);

        let buddy_frame: u64 = BUDDY_PHYS_BASE + 0x0020_3000; // inside 0x7000_0000..0x9000_0000
        let jit_va: u64 = VMA_PML4_BASE + 0x0040_0000;

        // Mapping buddy_frame RW in PML4[1] leaves PML4[0] RW|NX (0 violations).
        assert_eq!(
            hr_page_map(
                pml4,
                jit_va as i64,
                buddy_frame as i64,
                (PTE_WRITABLE | PTE_NX) as i64,
                0
            ),
            0
        );
        assert_eq!(hr_count_rwx_pages(pml4), 0);
        assert_ne!(hr_page_get_pte(pml4, buddy_frame) & PTE_WRITABLE, 0);

        // Transitioning jit_va RW -> RX splits PML4[0]'s 2 MiB PDE and clears PTE_WRITABLE!
        let epoch_before = hr_get_vma_mutation_epoch();
        assert_eq!(
            hr_protect_pages(pml4, jit_va, 4096, PROT_READ | PROT_EXEC),
            0
        );
        assert!(hr_get_vma_mutation_epoch() > epoch_before);
        let id_pte_rx = hr_page_get_pte(pml4, buddy_frame);
        assert_eq!(id_pte_rx & PTE_HUGE, 0, "2 MiB PDE must split to 4 KiB PTE");
        assert_eq!(id_pte_rx & PTE_WRITABLE, 0, "Identity alias must be RO");
        assert_ne!(id_pte_rx & PTE_NX, 0, "Identity alias must remain NX");
        // Neighboring buddy frame in the same 2 MiB range stays RW|NX!
        let neighbor_pte = hr_page_get_pte(pml4, buddy_frame + 4096);
        assert_eq!(
            neighbor_pte & (PTE_PRESENT | PTE_WRITABLE | PTE_NX),
            PTE_PRESENT | PTE_WRITABLE | PTE_NX
        );
        assert_eq!(hr_count_rwx_pages(pml4), 0);

        // Hostile attempt to re-enable PTE_WRITABLE on PML4[0] direct-map alias (or any other PML4!)
        // while jit_va is executable MUST be DENIED by hr_page_map & hr_protect_pages!
        assert_eq!(
            hr_page_map(
                pml4,
                buddy_frame as i64,
                buddy_frame as i64,
                (PTE_WRITABLE | PTE_NX) as i64,
                0
            ),
            Status::InvalidParam as i64
        );
        assert_eq!(
            hr_protect_pages(pml4, buddy_frame, 4096, PROT_READ | PROT_WRITE),
            -1
        );
        assert_eq!(
            hr_page_map(
                pml4,
                0x0000_0040_0050_0000, // PML4[8] writable alias attempt!
                buddy_frame as i64,
                (PTE_USER | PTE_WRITABLE | PTE_NX) as i64,
                0
            ),
            Status::InvalidParam as i64
        );
        assert_eq!(hr_count_rwx_pages(pml4), 0);

        // Simulate a corrupted raw hardware PTE re-enabling PTE_WRITABLE on the PML4[0] alias:
        // hr_count_rwx_pages MUST flag the cross-PML4 physical-alias W^X violation!
        let corrupt_slot = lookup_or_split_4k_pte_locked(pml4 as *const u64, buddy_frame).unwrap();
        let saved_ro_pte = core::ptr::read_volatile(corrupt_slot);
        core::ptr::write_volatile(corrupt_slot, saved_ro_pte | PTE_WRITABLE);
        assert_eq!(
            hr_count_rwx_pages(pml4),
            1,
            "Writable PML4[0] alias of RX buddy frame must count as RWX violation"
        );
        core::ptr::write_volatile(corrupt_slot, saved_ro_pte);
        assert_eq!(hr_count_rwx_pages(pml4), 0);

        // Also verify non-PML4[1] (PML4[8]) dual-RX alias keeps PML4[0] RO until LAST RX unmaps!
        let buddy_frame2: u64 = BUDDY_PHYS_BASE + 0x1200_1000; // 0x8200_1000 in PDPT[2]
        let jit_va2: u64 = 0x0000_0040_0000_0000; // PML4[8]!
        let jit_va2_dup: u64 = 0x0000_0180_0000_0000; // PML4[3]!
        assert_eq!(
            hr_page_map(
                pml4,
                jit_va2 as i64,
                buddy_frame2 as i64,
                PTE_USER as i64,
                0
            ),
            0
        );
        assert_eq!(
            hr_page_map(
                pml4,
                jit_va2_dup as i64,
                buddy_frame2 as i64,
                PTE_USER as i64,
                0
            ),
            0
        );
        assert_eq!(hr_page_get_pte(pml4, buddy_frame2) & PTE_WRITABLE, 0);
        assert_eq!(hr_count_rwx_pages(pml4), 0);

        // Transitioning jit_va RX -> RW restores buddy_frame's identity RW|NX cleanly.
        assert_eq!(
            hr_protect_pages(pml4, jit_va, 4096, PROT_READ | PROT_WRITE),
            0
        );
        assert_ne!(hr_page_get_pte(pml4, buddy_frame) & PTE_WRITABLE, 0);
        assert_eq!(hr_count_rwx_pages(pml4), 0);

        // Unmapping ONLY first RX alias leaves exec_count == 1 -> direct map MUST STAY RO!
        hr_page_unmap(pml4, jit_va2);
        assert_eq!(hr_page_get_pte(pml4, jit_va2), 0);
        assert_eq!(
            hr_page_get_pte(pml4, buddy_frame2) & PTE_WRITABLE,
            0,
            "Direct-map alias must remain RO while second RX alias in PML4[3] is live"
        );
        assert_eq!(
            hr_page_map(
                pml4,
                buddy_frame2 as i64,
                buddy_frame2 as i64,
                (PTE_WRITABLE | PTE_NX) as i64,
                0
            ),
            Status::InvalidParam as i64
        );

        // Unmapping final RX alias drops exec_count 1 -> 0 and restores RW|NX on direct map!
        hr_page_unmap(pml4, jit_va2_dup);
        let id_pte2_restored = hr_page_get_pte(pml4, buddy_frame2);
        assert_eq!(
            id_pte2_restored & (PTE_PRESENT | PTE_WRITABLE | PTE_NX),
            PTE_PRESENT | PTE_WRITABLE | PTE_NX
        );
        assert_eq!(hr_count_rwx_pages(pml4), 0);
    }
}

#[test]
fn test_low4g_madvise_rejects_kernel_buddy_mmio_and_honors_registered_arena() {
    let _serial = AliasTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_full_4g_identity_pml4();

        // Boot text / microkernel tables (< 0x01A0_0000), buddy pool, boot stack, LAPIC MMIO rejected!
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0x0010_0000, 4096), -1);
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0x0080_0000, 4096), -1);
        assert_eq!(hr_madvise_dontneed_pages(pml4, BUDDY_PHYS_BASE, 4096), -1);
        assert_eq!(
            hr_madvise_dontneed_pages(pml4, BUDDY_PHYS_END - 4096, 4096),
            -1
        );
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0x6FFF_F000, 8192), -1);
        assert_eq!(
            hr_madvise_dontneed_pages(pml4, HIGH_HEAP_ARENA_END, 4096),
            -1
        );
        assert_eq!(
            hr_madvise_dontneed_pages(pml4, 0xBF00_0000 - 4096, 4096),
            -1
        );
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0xFEE0_0000, 4096), -1);
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0x2000_0000, usize::MAX), -1);

        // Register strict MMAP_ARENA [0x2000_0000, 0x6000_0000): kernel .data below it is rejected!
        hr_register_low4g_mmap_arena(0x2000_0000, 0x6000_0000);
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0x1000_0000, 4096), -1);
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0x6000_0000, 4096), -1);
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0x5FFF_F000, 8192), -1);

        // Map a real backing frame inside registered arena and verify it zeroes cleanly.
        let backing = hr_buddy_alloc(0, 0);
        assert!(backing != 0);
        core::ptr::write_bytes(backing as *mut u8, 0xAB, 4096);
        assert_eq!(
            hr_page_map(
                pml4,
                0x2000_0000,
                backing,
                (PTE_WRITABLE | PTE_NX) as i64,
                0
            ),
            0
        );
        assert_eq!(hr_madvise_dontneed_pages(pml4, 0x2000_0000, 4096), 0);
        assert_eq!(*(backing as *const u8), 0);

        // Map a real backing frame inside HIGH_HEAP_ARENA and verify it zeroes cleanly.
        let hi_backing = hr_buddy_alloc(0, 0);
        assert!(hi_backing != 0);
        core::ptr::write_bytes(hi_backing as *mut u8, 0x5E, 4096);
        assert_eq!(
            hr_page_map(
                pml4,
                HIGH_HEAP_ARENA_BASE as i64,
                hi_backing,
                (PTE_WRITABLE | PTE_NX) as i64,
                0
            ),
            0
        );
        assert_eq!(
            hr_madvise_dontneed_pages(pml4, HIGH_HEAP_ARENA_BASE, 4096),
            0
        );
        assert_eq!(*(hi_backing as *const u8), 0);
    }
}

#[test]
fn test_vma_cow_decommit_smp_shootdown_ring3_user_and_recovery_guard() {
    let _serial = AliasTestGuard::acquire();
    unsafe {
        // 1. All static guarded kernel/IST/NMI/MC/Ring-3 stacks have distinct 4K-aligned guards.
        let guards = crate::gdt::kernel_stack_guard_pages();
        assert_eq!(guards.len(), crate::gdt::NUM_KERNEL_GUARDED_STACKS);
        for i in 0..guards.len() {
            assert_ne!(guards[i], 0);
            assert_eq!(guards[i] & 0xFFF, 0);
            for j in (i + 1)..guards.len() {
                assert_ne!(guards[i], guards[j]);
            }
        }

        // 2. Ring-3 PTE_USER propagation across PML4[1] -> PDPT -> PD -> PT.
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_full_4g_identity_pml4();
        let user_va = VMA_PML4_BASE + 0x0100_0000;
        assert_eq!(
            hr_vma_commit_pages_ext(pml4, user_va, 4096, PROT_READ | PROT_WRITE, true, true),
            0
        );
        assert!(hr_check_user_range(pml4, user_va, 4096, true, true));

        // 3. CoW shared frame (refcount = 2) is NOT returned to buddy on first VMA unmap,
        //    and SMP TLB shootdown fires when MOCK_ONLINE_CPUS > 1.
        let shared_phys = hr_page_get_pte(pml4, user_va) & PHYS_ADDR_MASK;
        frame_refcount_set(shared_phys, 2);
        let used_before = hr_buddy_used_frames();
        MOCK_ONLINE_CPUS.store(2, Ordering::Release);
        let ipi_before = TEST_IPI_SHOOTDOWN_COUNT.load(Ordering::Relaxed);
        assert_eq!(hr_vma_unmap_pages(pml4, user_va, 4096), 0);
        assert!(TEST_IPI_SHOOTDOWN_COUNT.load(Ordering::Relaxed) > ipi_before);
        assert_eq!(frame_refcount_get(shared_phys), 1);
        assert_eq!(
            hr_buddy_used_frames(),
            used_before,
            "Shared CoW frame must survive"
        );
        // Final owner drop releases frame cleanly.
        assert!(release_frame_ref_should_free(shared_phys));
        hr_buddy_free(0, shared_phys as i64, 0);
        assert_eq!(hr_buddy_used_frames(), used_before - 1);

        // 4. Unarmed / zero-RIP PROC_JMP_BUFS slot is safely rejected.
        PROC_JMP_ARMED[7].store(false, Ordering::Release);
        PROC_JMP_BUFS[7] = [0; 8];
        assert!(!consume_armed_proc_jmp_slot(7));
        PROC_JMP_ARMED[7].store(true, Ordering::Release);
        PROC_JMP_BUFS[7][6] = 0x7FFF_0000;
        PROC_JMP_BUFS[7][7] = 0; // zero RIP
        assert!(!consume_armed_proc_jmp_slot(7));
    }
}

#[test]
fn test_avx2_cpuid_xgetbv_guard_and_bmp_overflow_checks() {
    // Missing OSXSAVE, missing YMM XCR0 bit, missing AVX, or low max leaf -> false.
    assert!(!crate::fb_damage::avx2_feature_bits_usable(
        6,
        3 << 27,
        0x6,
        1 << 5
    ));
    assert!(!crate::fb_damage::avx2_feature_bits_usable(
        7,
        1 << 28,
        0x6,
        1 << 5
    ));
    assert!(!crate::fb_damage::avx2_feature_bits_usable(
        7,
        3 << 27,
        0x2,
        1 << 5
    ));
    assert!(!crate::fb_damage::avx2_feature_bits_usable(
        7,
        3 << 27,
        0x6,
        0
    ));
    assert!(crate::fb_damage::avx2_feature_bits_usable(
        7,
        3 << 27,
        0x7,
        1 << 5
    ));

    // Scalar fallback detects dirty pixels and updates shadow buffer cleanly.
    let src = [1u32, 2, 99, 4, 5, 77, 7, 8, 9];
    let mut shadow = [1u32, 2, 3, 4, 5, 6, 7, 8, 9];
    assert!(crate::fb_damage::diff_and_update_scanline_scalar(
        &src,
        &mut shadow
    ));
    assert_eq!(shadow, src);

    // BMP decoder rejects oversized (>8192), i32::MIN height, invalid bpp, and truncated buffers.
    let mut bad_bmp = [0u8; 64];
    bad_bmp[0] = b'B';
    bad_bmp[1] = b'M';
    bad_bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
    bad_bmp[18..22].copy_from_slice(&16384i32.to_le_bytes());
    bad_bmp[22..26].copy_from_slice(&16384i32.to_le_bytes());
    bad_bmp[28..30].copy_from_slice(&24u16.to_le_bytes());
    let (mut ow, mut oh) = (0u32, 0u32);
    let mut out_rgba: *mut u32 = core::ptr::null_mut();
    assert_ne!(
        unsafe {
            crate::c_runtime::hr_image_decode_bmp(
                bad_bmp.as_ptr(),
                64,
                &mut ow,
                &mut oh,
                &mut out_rgba,
            )
        },
        0
    );

    bad_bmp[18..22].copy_from_slice(&4i32.to_le_bytes());
    bad_bmp[22..26].copy_from_slice(&i32::MIN.to_le_bytes());
    assert_ne!(
        unsafe {
            crate::c_runtime::hr_image_decode_bmp(
                bad_bmp.as_ptr(),
                64,
                &mut ow,
                &mut oh,
                &mut out_rgba,
            )
        },
        0
    );

    // 4x4 24bpp requires 54 + 4*12 = 102 bytes; 64-byte truncated buffer rejected.
    bad_bmp[22..26].copy_from_slice(&4i32.to_le_bytes());
    assert_ne!(
        unsafe {
            crate::c_runtime::hr_image_decode_bmp(
                bad_bmp.as_ptr(),
                64,
                &mut ow,
                &mut oh,
                &mut out_rgba,
            )
        },
        0
    );
    assert!(out_rgba.is_null());
}

#[test]
fn test_shared_frame_wx_blocks_writable_alias_and_in_place_write_or_zero() {
    let _g = AliasTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let pml4 = alloc_full_4g_identity_pml4();
        let rx_va = VMA_PML4_BASE + 0x0200_0000;

        assert_eq!(
            hr_vma_commit_pages_ext(pml4, rx_va, 4096, PROT_READ | PROT_WRITE, true, false),
            0
        );
        let phys = hr_page_get_pte(pml4, rx_va) & PHYS_ADDR_MASK;
        core::ptr::write_bytes(phys as *mut u8, 0xA5, 4096);

        // Transition RW -> RX strips PML4[0] buddy alias write permission.
        assert_eq!(
            hr_protect_pages(pml4, rx_va, 4096, PROT_READ | PROT_EXEC),
            0
        );
        assert!(!alias_wx::is_low4g_buddy_alias_writable_locked(
            pml4 as *const u64,
            phys
        ));

        // Mark physical frame as shared (refcount = 2) and verify all writable/alias/zero transitions fail closed.
        frame_refcount_set(phys, 2);
        assert_eq!(
            hr_protect_pages(pml4, rx_va, 4096, PROT_READ | PROT_WRITE),
            -1
        );
        assert_eq!(hr_protect_pages(pml4, rx_va, 4096, PROT_READ), -1);
        assert_eq!(
            hr_vma_commit_pages_ext(pml4, rx_va, 4096, PROT_READ | PROT_WRITE, false, false),
            -1
        );
        assert_eq!(
            hr_vma_commit_pages_ext(pml4, rx_va, 4096, PROT_READ | PROT_EXEC, true, false),
            -1
        );
        assert!(
            alias_wx::set_low4g_buddy_alias_writable_locked(pml4 as *mut u64, phys, true).is_err()
        );

        // Frame remains strictly R-X, non-writable in PML4[0], and un-zeroed.
        let pte_after = hr_page_get_pte(pml4, rx_va);
        assert_ne!(pte_after & PTE_PRESENT, 0);
        assert_eq!(pte_after & PTE_WRITABLE, 0);
        assert_eq!(pte_after & PTE_NX, 0);
        assert!(!alias_wx::is_low4g_buddy_alias_writable_locked(
            pml4 as *const u64,
            phys
        ));
        assert_eq!(core::ptr::read_volatile(phys as *const u8), 0xA5);

        // Once unshared (refcount = 1), RX -> RW succeeds and restores the low-4 GiB buddy alias.
        frame_refcount_set(phys, 1);
        assert_eq!(
            hr_protect_pages(pml4, rx_va, 4096, PROT_READ | PROT_WRITE),
            0
        );
        assert!(alias_wx::is_low4g_buddy_alias_writable_locked(
            pml4 as *const u64,
            phys
        ));
        assert_eq!(hr_count_rwx_pages(pml4), 0);

        // Also verify 64-bit damage rectangle clamping prevents i32 truncation/overflow.
        let _fb_guard = crate::framebuffer::lock_fb_test();
        crate::fb_damage::hr_fb_damage_reset();
        crate::fb_damage::hr_fb_damage_add(1i64 << 32, 0, 64, 64);
        crate::fb_damage::hr_fb_damage_add(i64::MAX - 4, 10, 100, 20);
        assert_eq!(crate::fb_damage::snapshot_damage_rect_for_test(0), None);
        crate::fb_damage::hr_fb_damage_add(-10, -5, 30, 25);
        assert_eq!(
            crate::fb_damage::snapshot_damage_rect_for_test(0),
            Some(crate::fb_damage::DamageRect {
                x: 0,
                y: 0,
                width: 20,
                height: 20,
            })
        );
    }
}

#[test]
fn test_protect_null_guard_denial_copy_user_shootdown_order_refcnt_blob_and_aa64() {
    let _g = AliasTestGuard::acquire();
    unsafe {
        reset_buddy_for_test_with_cap(None);
        let k_pml4 = alloc_full_4g_identity_pml4();
        hr_paging_init(k_pml4);

        // 1. SEC-B6: hr_protect_pages rejects page 0x0, unmapped pages, and PTE_SW_GUARD pages!
        hr_page_unmap(k_pml4, 0x0);
        hr_page_unmap(k_pml4, 0x0030_0000);
        hr_guard_page_set(k_pml4, 0x0030_4000);
        assert_eq!(
            hr_protect_pages(k_pml4, 0x0, 4096, PROT_READ | PROT_WRITE),
            -1
        );
        assert_eq!(hr_protect_pages(k_pml4, 0x0, 4096, PROT_NONE), -1);
        assert_eq!(
            hr_page_map(k_pml4, 0x0, 0x2000, PTE_WRITABLE as i64, 0),
            Status::InvalidParam as i64
        );
        assert_eq!(
            hr_protect_pages(k_pml4, 0x0030_0000, 4096, PROT_READ | PROT_WRITE),
            -1,
            "Unmapped zero PTE must NEVER synthesize an identity mapping"
        );
        assert_eq!(
            hr_protect_pages(k_pml4, 0x0030_4000, 4096, PROT_READ | PROT_WRITE),
            -1,
            "PTE_SW_GUARD stack guard page must NEVER be remapped via hr_protect_pages"
        );

        // 2. SEC-B7: SMP VMA decommit executes IPI shootdown BEFORE calling hr_buddy_free!
        let vma_va = VMA_PML4_BASE + 0x0500_0000;
        assert_eq!(
            hr_vma_commit_pages(k_pml4, vma_va, 8192, PROT_READ | PROT_WRITE, true),
            0
        );
        MOCK_ONLINE_CPUS.store(4, Ordering::Release);
        let ipi_before = TEST_IPI_SHOOTDOWN_COUNT.load(Ordering::Acquire);
        let frees_before = TEST_BUDDY_FREE_SEQ.load(Ordering::Acquire);
        assert_eq!(hr_vma_unmap_pages(k_pml4, vma_va, 8192), 0);
        assert!(TEST_BUDDY_FREE_SEQ.load(Ordering::Acquire) >= frees_before + 2);
        assert!(
            TEST_LAST_FREE_IPI_SNAPSHOT.load(Ordering::Acquire) > ipi_before,
            "hr_buddy_free ran before hr_ap_ipi_shootdown!"
        );
        MOCK_ONLINE_CPUS.store(1, Ordering::Release);

        // 3. hr_frame_ref_inc / hr_frame_ref_dec + buddy zero-on-alloc + proc_slot OOB rejection.
        let dirty_frame = hr_buddy_alloc(0, 0);
        core::ptr::write_bytes(dirty_frame as *mut u8, 0xFE, 4096);
        assert_eq!(hr_frame_ref_inc(dirty_frame), 1);
        assert_eq!(hr_frame_ref_inc(dirty_frame), 2);
        assert_eq!(hr_frame_ref_dec(dirty_frame), 1);
        assert_eq!(hr_frame_ref_dec(dirty_frame), 0);
        assert_eq!(hr_frame_ref_dec(dirty_frame), 0);
        assert_eq!(hr_frame_ref_inc(0), -1);
        assert_eq!(hr_frame_ref_inc(0x1000), -1);
        assert_eq!(hr_frame_ref_inc(BUDDY_PHYS_BASE as i64 + 7), -1);
        hr_buddy_free(0, dirty_frame, 0);
        let realloc_frame = hr_buddy_alloc(0, 0);
        assert_eq!(core::ptr::read_volatile(realloc_frame as *const u64), 0);
        hr_buddy_free(0, realloc_frame, 0);

        assert_eq!(hr_thread_launch_slot(-1, 0x401000, 0x7FF000, 0), -22);
        assert_eq!(hr_thread_launch_slot(64, 0x401000, 0x7FF000, 0), -22);
        assert_eq!(
            hr_pml4_create(
                dirty_frame,
                libhr_common::kernel_layout::MAX_USER_PML4 as i64
            ),
            0
        );
        assert_eq!(hr_pml4_create(dirty_frame, -1), 0);

        // 4. hr_copy_from_user / hr_copy_to_user multi-page success & NULL/supervisor/RO/guard denial!
        let pool = hr_buddy_alloc(0, 0);
        let u_pml4 = hr_pml4_create(pool, 0);
        let p0 = hr_buddy_alloc(0, 0);
        let p1 = hr_buddy_alloc(0, 0);
        let p_ro = hr_buddy_alloc(0, 0);
        let u_base: i64 = 0x0000_0040_0080_0000;
        let rw_u = (PTE_USER | PTE_WRITABLE | PTE_NX) as i64;
        assert_eq!(hr_page_map(u_pml4, u_base, p0, rw_u, 0), 0);
        assert_eq!(hr_page_map(u_pml4, u_base + 4096, p1, rw_u, 0), 0);
        assert_eq!(
            hr_page_map(u_pml4, u_base + 8192, p_ro, (PTE_USER | PTE_NX) as i64, 0),
            0
        );
        let local = crate::cpu_local::current_cpu_local_ptr();
        core::ptr::write_volatile(&raw mut (*local).active_user_pml4, u_pml4 as u64);

        let src_cross = [0x3Cu8; 128];
        let mut dst_cross = [0u8; 128];
        // Cross 4 KiB page boundary [u_base + 4032 .. u_base + 4160).
        assert_eq!(
            hr_copy_to_user(u_base + 4032, src_cross.as_ptr() as i64, 128),
            0
        );
        assert_eq!(
            hr_copy_from_user(dst_cross.as_mut_ptr() as i64, u_base + 4032, 128),
            0
        );
        assert_eq!(dst_cross, src_cross);
        // RO page readable via copy_from_user, rejected (-14 EFAULT) via copy_to_user (including partial span!).
        assert_eq!(
            hr_copy_from_user(dst_cross.as_mut_ptr() as i64, u_base + 8192, 16),
            0
        );
        assert_eq!(
            hr_copy_to_user(u_base + 8192, src_cross.as_ptr() as i64, 16),
            -14
        );
        assert_eq!(
            hr_copy_to_user(u_base + 8184, src_cross.as_ptr() as i64, 16),
            -14
        );
        // NULL, supervisor kernel table window, buddy window, unmapped guard, negative len -> -14!
        assert_eq!(
            hr_copy_from_user(dst_cross.as_mut_ptr() as i64, 0x0, 8),
            -14
        );
        assert_eq!(
            hr_copy_from_user(dst_cross.as_mut_ptr() as i64, 0x800, 8),
            -14
        );
        assert_eq!(
            hr_copy_from_user(
                dst_cross.as_mut_ptr() as i64,
                libhr_common::kernel_layout::MEM_PROC_TABLE as i64,
                8
            ),
            -14
        );
        assert_eq!(
            hr_copy_from_user(dst_cross.as_mut_ptr() as i64, BUDDY_PHYS_BASE as i64, 8),
            -14
        );
        assert_eq!(
            hr_copy_from_user(dst_cross.as_mut_ptr() as i64, 0x01A0_0000, 8),
            -14
        );
        assert_eq!(
            hr_copy_from_user(dst_cross.as_mut_ptr() as i64, u_base, -1),
            -14
        );
        assert_eq!(hr_copy_from_user(0, u_base, 8), -14);
        assert_eq!(
            hr_copy_from_user(dst_cross.as_mut_ptr() as i64, u_base + 12_288, 8),
            -14
        );

        core::ptr::write_volatile(&raw mut (*local).active_user_pml4, 0);
        hr_pml4_destroy(u_pml4, 0);
        hr_buddy_free(0, pool, 0);

        // 5. Ring-3 blob staging + cross-PML4 W^X + data copy-out + zero-leak across 8 runs!
        let blob_code = [0xB8u8, 0x06, 0x00, 0x00, 0x00, 0x0F, 0x05];
        let mut blob_data = [0x11u8; 64];
        let (code_pte, guard_pte) =
            stage_and_teardown_ring3_blob_for_test(&blob_code, &mut blob_data).unwrap();
        assert_eq!(
            code_pte & (PTE_PRESENT | PTE_USER | PTE_WRITABLE | PTE_NX),
            PTE_PRESENT | PTE_USER
        );
        assert_eq!(guard_pte & PTE_PRESENT, 0);
        assert_ne!(guard_pte & PTE_SW_GUARD, 0);
        assert_eq!(blob_data[0], 0x7E);
        // Verify direct-map alias in KERNEL_PML4 was restored to RW|NX on teardown!
        let code_phys = code_pte & PHYS_ADDR_MASK;
        if alias_wx::is_low4g_buddy_phys(code_phys) {
            assert_eq!(
                hr_page_get_pte(k_pml4, code_phys) & (PTE_PRESENT | PTE_WRITABLE | PTE_NX),
                PTE_PRESENT | PTE_WRITABLE | PTE_NX
            );
        }
        // After first run's 1-time 2 MiB PDE split in k_pml4, repeated runs must leak 0 frames!
        let steady_frames = hr_buddy_used_frames();
        for _ in 0..8 {
            blob_data[0] = 0x22;
            let (loop_code_pte, loop_data_pte) =
                stage_and_teardown_ring3_blob_for_test(&blob_code, &mut blob_data).unwrap();
            assert_ne!(loop_code_pte, 0);
            assert_ne!(loop_data_pte, 0);
            assert_eq!(blob_data[0], 0x7E);
            assert_eq!(
                hr_buddy_used_frames(),
                steady_frames,
                "Zero leaked buddy frames"
            );
        }

        // 6. ARMv8-A Stage-1 descriptor encoding enforces AF, ISH, AP, PXN (SMEP), UXN, and W^X!
        let aa_urx = hr_encode_aarch64_l3_pte(0x7000_1000, PTE_USER);
        let aa_urw = hr_encode_aarch64_l3_pte(0x7000_2000, PTE_USER | PTE_WRITABLE | PTE_NX);
        let aa_krx = hr_encode_aarch64_l3_pte(0x4220_0000, 0);
        assert!(!is_aarch64_desc_rwx(aa_urx));
        assert!(!is_aarch64_desc_rwx(aa_urw));
        assert!(!is_aarch64_desc_rwx(aa_krx));
        assert!(is_aarch64_l3_user_accessible(aa_urx, false));
        assert!(!is_aarch64_l3_user_accessible(aa_urx, true));
        assert!(is_aarch64_l3_user_accessible(aa_urw, true));
        assert!(!is_aarch64_l3_user_accessible(aa_krx, false));
        assert_ne!(aa_urx & alias_wx::AA64_PXN, 0, "EL0 RX must set PXN=1");
        assert_eq!(aa_urx & alias_wx::AA64_UXN, 0, "EL0 RX must clear UXN=0");
        assert_ne!(aa_urw & (alias_wx::AA64_PXN | alias_wx::AA64_UXN), 0);
    }
}
