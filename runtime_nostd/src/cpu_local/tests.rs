use super::*;

unsafe extern "C" fn mock_ukernel_dispatch(
    num: i64,
    a1: i64,
    a2: i64,
    a3: i64,
    a4: i64,
    a5: i64,
) -> i64 {
    num.wrapping_mul(1000) + a1 + a2 + a3 + a4 + a5
}

unsafe extern "C" fn mock_posix_dispatch(
    num: i64,
    a1: usize,
    _a2: usize,
    _a3: usize,
    _a4: usize,
    _a5: usize,
    a6: usize,
) -> i64 {
    num + (a1 as i64) + (a6 as i64)
}

#[test]
fn test_hw_entropy_non_zero_unique_and_chacha20_rfc8439_vector() {
    // RFC 8439 Section 2.3.2 test vector for 20-round ChaCha20 block function.
    let key: [u32; 8] = [
        0x0302_0100,
        0x0706_0504,
        0x0B0A_0908,
        0x0F0E_0D0C,
        0x1312_1110,
        0x1716_1514,
        0x1B1A_1918,
        0x1F1E_1D1C,
    ];
    let nonce: [u32; 3] = [0x0900_0000, 0x4A00_0000, 0x0000_0000];
    let block = chacha20_block(&key, 1, &nonce);
    assert_eq!(
        u32::from_le_bytes([block[0], block[1], block[2], block[3]]),
        0xE4E7_F110
    );
    assert_eq!(
        u32::from_le_bytes([block[60], block[61], block[62], block[63]]),
        0x4E3C_50A2
    );

    let mut samples = [0i64; 16];
    for slot in &mut samples {
        *slot = hr_hw_entropy_u64();
        assert_ne!(*slot, 0, "hr_hw_entropy_u64 must never return 0");
    }
    for i in 0..samples.len() {
        for j in (i + 1)..samples.len() {
            assert_ne!(samples[i], samples[j], "duplicate entropy sample");
        }
    }

    let mut buf = [0u8; 96];
    fill_csprng_bytes(&mut buf);
    assert!(buf.iter().any(|&b| b != 0));
}

#[test]
fn test_cpu_local_abi_mode_pid_user_fs_base_and_syscall_routing() {
    while crate::paging::PAGING_TEST_LOCK.load(Ordering::Relaxed)
        || crate::paging::PAGING_TEST_LOCK.swap(true, Ordering::Acquire)
    {
        core::hint::spin_loop();
    }
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            crate::paging::PAGING_TEST_LOCK.store(false, Ordering::Release);
        }
    }
    let _guard = Guard;

    hr_hw_fence();
    hr_smap_stac();
    hr_smap_clac();

    hr_set_current_pid(37);
    assert_eq!(hr_get_current_pid(), 37);
    hr_set_current_pid(0);

    assert_eq!(hr_set_user_fs_base(0x0000_0040_0020_0000), 0);
    assert_eq!(hr_get_user_fs_base(), 0x0000_0040_0020_0000);
    // Non-canonical and upper-half kernel addresses must be rejected without mutating user_fs_base.
    assert_eq!(
        hr_set_user_fs_base(CANONICAL_LOWER_HALF_LIMIT as i64),
        -EINVAL
    );
    assert_eq!(
        hr_set_user_fs_base(0xFFFF_8000_0010_0000u64 as i64),
        -EINVAL
    );
    assert_eq!(hr_get_user_fs_base(), 0x0000_0040_0020_0000);
    assert_eq!(hr_set_user_fs_base(0), 0);

    TEST_POSIX_SYSCALL_FN.store(mock_posix_dispatch as *const () as usize, Ordering::Release);
    TEST_SYSCALL_DISPATCH_FN.store(
        mock_ukernel_dispatch as *const () as usize,
        Ordering::Release,
    );

    hr_set_ring3_abi_mode(ABI_POSIX_COMPAT);
    assert_eq!(hr_get_ring3_abi_mode(), ABI_POSIX_COMPAT);
    // Invalid mode values are ignored.
    hr_set_ring3_abi_mode(99);
    assert_eq!(hr_get_ring3_abi_mode(), ABI_POSIX_COMPAT);
    assert_eq!(
        unsafe { hr_syscall_entry_dispatch(10, 2, 0, 0, 0, 0, 5) },
        17
    );

    hr_set_ring3_abi_mode(ABI_HROS_MICROKERNEL);
    assert_eq!(hr_get_ring3_abi_mode(), ABI_HROS_MICROKERNEL);
    assert_eq!(
        unsafe { hr_syscall_entry_dispatch(8, 1, 2, 3, 4, 5, 99) },
        8015
    );
    assert_eq!(
        unsafe { hr_syscall_entry_dispatch(SYS_EXIT, 0x1_0000_002A, 0, 0, 0, 0, 0) },
        0x2A
    );

    hr_set_ring3_abi_mode(ABI_POSIX_COMPAT);
    TEST_POSIX_SYSCALL_FN.store(0, Ordering::Release);
    TEST_SYSCALL_DISPATCH_FN.store(0, Ordering::Release);
}

#[test]
fn test_aarch64_pan_cpu_sec_smap_requires_feat_pan_and_span_clear() {
    let sa_and_sa0: u64 = (1 << 3) | (1 << 4);
    // Without FEAT_PAN (ID_AA64MMFR1_EL1[23:20] == 0), SA|SA0 or SPAN==0 must NOT claim SMAP.
    assert!(!aarch64_id_has_feat_pan(0));
    assert!(!aarch64_pan_smap_enforced(true, 0, 0));
    assert!(!aarch64_pan_smap_enforced(true, 0, sa_and_sa0));
    // With FEAT_PAN supported (field = 1..=3) and SPAN == 0 and MMU on -> SMAP reported.
    let feat_pan_v1: u64 = 1 << ID_AA64MMFR1_PAN_SHIFT;
    let feat_pan_v3: u64 = 3 << ID_AA64MMFR1_PAN_SHIFT;
    assert!(aarch64_id_has_feat_pan(feat_pan_v1));
    assert!(aarch64_pan_smap_enforced(true, feat_pan_v1, sa_and_sa0));
    assert!(aarch64_pan_smap_enforced(true, feat_pan_v3, 0));
    // If SCTLR_EL1.SPAN == 1 or MMU off, PAN does not engage on EL1 entry -> no SMAP.
    assert!(!aarch64_pan_smap_enforced(
        true,
        feat_pan_v1,
        SCTLR_EL1_SPAN_BIT | sa_and_sa0
    ));
    assert!(!aarch64_pan_smap_enforced(false, feat_pan_v1, 0));
}

static TEST_IRQ_HOOK_HITS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn mock_irq_hook(irq: i64) {
    TEST_IRQ_HOOK_HITS.fetch_add((irq + 1) as usize, Ordering::SeqCst);
}

#[test]
fn test_irq_hooks_gated_until_kernel_ready() {
    TEST_IRQ_HOOK_HITS.store(0, Ordering::SeqCst);
    KERNEL_IRQ_HOOKS_READY.store(false, Ordering::Release);
    IRQ_HOOK_FN.store(mock_irq_hook as *const () as usize, Ordering::Release);

    // Before kernel tables / scheduler ready, IRQ dispatch must be skipped cleanly.
    unsafe {
        dispatch_irq_hooks(0, true);
    }
    assert_eq!(TEST_IRQ_HOOK_HITS.load(Ordering::Acquire), 0);

    // Once scheduler/PIT marks IRQ hooks ready, callbacks fire normally.
    mark_kernel_irq_hooks_ready();
    unsafe {
        dispatch_irq_hooks(4, true);
    }
    assert_eq!(TEST_IRQ_HOOK_HITS.load(Ordering::Acquire), 5);

    IRQ_HOOK_FN.store(0, Ordering::Release);
    KERNEL_IRQ_HOOKS_READY.store(false, Ordering::Release);
}
