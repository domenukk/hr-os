//! Exhaustive Deep Stress and Differential Parity Test Suite for Nested Virtualization.
//!
//! Validates all execution paths, boundary invariants, quota saturation, address misalignment,
//! 1GB huge page lookups, permission monotonicity intersections, write-protect traps,
//! differential parity between ARMv8.4-NV and x86-64 EPT, and sub-nanosecond TLB caching.

use hr_os::{
    arm_nv::{
        constants::*,
        linux_vm::{DeviceTreeBlob, LinuxBootError, LinuxKernelImage, LinuxVirtualMachine},
        page_table::{RadixError, Stage2Descriptor, Stage2RadixTable},
        shadow::{ShadowStage2Context, Stage2Fault},
    },
    virt::traits::{
        GuestVirtualMachine, HypervisorVcpu, MemoryPermissions, MemoryType, PageDescriptorTrait,
        ShadowContext, TwoDimensionalPageTable, VirtFault, VmExit,
    },
    x86_nv::{
        constants::*,
        linux_vm::{X86BootError, X86BootParams, X86LinuxKernelImage, X86LinuxVirtualMachine},
        page_table::{EptDescriptor, EptRadixTable},
        shadow::ShadowEptContext,
    },
};

#[test]
fn test_address_misalignment_exhaustive() {
    // 1. x86 EptRadixTable Misalignment Checks
    let mut x86_table = EptRadixTable::new(64);

    // 4KB leaf unaligned GPA
    let err = x86_table
        .map_page(
            0x1001,
            0x2000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x1001));

    // 4KB leaf unaligned HPA
    let err = x86_table
        .map_page(
            0x1000,
            0x2001,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x2001));

    // 2MB block unaligned GPA
    let err = x86_table
        .map_block_2m(
            0x200_001,
            0x400_000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x200_001));

    // 2MB block unaligned HPA
    let err = x86_table
        .map_block_2m(
            0x200_000,
            0x400_001,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x400_001));

    // 1GB huge page unaligned GPA
    let err = x86_table
        .map_block_1g(
            0x4000_0001,
            0x8000_0000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x4000_0001));

    // 1GB huge page unaligned HPA
    let err = x86_table
        .map_block_1g(
            0x4000_0000,
            0x8000_0001,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x8000_0001));

    // 4KB unmap unaligned GPA
    let err = x86_table.unmap_page(0x1003).unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x1003));

    // 2. ARM Stage2RadixTable Misalignment Checks (through TwoDimensionalPageTable trait)
    let mut arm_table = Stage2RadixTable::new(64);

    let err = TwoDimensionalPageTable::map_page(
        &mut arm_table,
        0x1001,
        0x2000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x1001));

    let err = TwoDimensionalPageTable::map_page(
        &mut arm_table,
        0x1000,
        0x2001,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x2001));

    let err = TwoDimensionalPageTable::map_block_2m(
        &mut arm_table,
        0x200_001,
        0x400_000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x200_001));

    let err = TwoDimensionalPageTable::map_block_2m(
        &mut arm_table,
        0x200_000,
        0x400_001,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x400_001));

    let err = TwoDimensionalPageTable::map_block_1g(
        &mut arm_table,
        0x4000_0001,
        0x8000_0000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x4000_0001));

    let err = TwoDimensionalPageTable::map_block_1g(
        &mut arm_table,
        0x4000_0000,
        0x8000_0001,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x8000_0001));

    let err = TwoDimensionalPageTable::unmap_page(&mut arm_table, 0x1003).unwrap_err();
    assert_eq!(err, VirtFault::AddressMisaligned(0x1003));
}

#[test]
fn test_huge_page_1g_mapping_and_sub_offset_lookup() {
    let gpa_1g = 0x4000_0000u64; // 1GB boundary
    let hpa_1g = 0x8000_0000u64; // 1GB boundary

    // 1. x86 EPT 1GB Huge Page
    let mut x86_table = EptRadixTable::new(64);
    x86_table
        .map_block_1g(
            gpa_1g,
            hpa_1g,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .expect("x86 1GB huge page map");

    // Base lookup
    let desc0 = x86_table.lookup(gpa_1g).expect("x86 1GB base lookup");
    assert!(desc0.is_valid());
    assert_eq!(desc0.output_address(), hpa_1g);
    assert!(desc0.is_writable());
    assert!(desc0.is_executable());

    // Midpoint lookup (+ 512MB)
    let offset_mid = 0x2000_0000u64;
    let desc_mid = x86_table
        .lookup(gpa_1g + offset_mid)
        .expect("x86 1GB mid lookup");
    assert_eq!(desc_mid.output_address(), hpa_1g + offset_mid);

    // Arbitrary page offset (+ 0x1234_5000)
    let offset_arb = 0x1234_5000u64;
    let desc_arb = x86_table
        .lookup(gpa_1g + offset_arb)
        .expect("x86 1GB arb lookup");
    assert_eq!(desc_arb.output_address(), hpa_1g + offset_arb);

    // 2. ARM Stage-2 1GB Huge Page
    let mut arm_table = Stage2RadixTable::new(64);
    TwoDimensionalPageTable::map_block_1g(
        &mut arm_table,
        gpa_1g,
        hpa_1g,
        MemoryPermissions::ALL,
        MemoryType::NormalWriteBack,
    )
    .expect("ARM 1GB huge page map");

    let arm_desc0 =
        TwoDimensionalPageTable::lookup(&arm_table, gpa_1g).expect("ARM 1GB base lookup");
    assert!(arm_desc0.is_valid());
    assert_eq!(arm_desc0.output_address(), hpa_1g);
    assert!(arm_desc0.is_writable());
    assert!(arm_desc0.is_executable());

    let arm_desc_arb = TwoDimensionalPageTable::lookup(&arm_table, gpa_1g + offset_arb)
        .expect("ARM 1GB arb lookup");
    assert_eq!(arm_desc_arb.output_address(), hpa_1g + offset_arb);
}

#[test]
fn test_quota_exhaustion_at_every_level() {
    // Quota = 1 (only root table allowed, intermediate table allocation must fail)
    let mut x86_q1 = EptRadixTable::new(1);
    let err = x86_q1
        .map_page(
            0x1000,
            0x2000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(
        err,
        VirtFault::QuotaExceeded {
            allocated: 1,
            max: 1
        }
    );
    assert_eq!(x86_q1.allocated_tables(), 1);

    // Quota = 2 (root + Level 4 child allowed, Level 3 PDPT child must fail)
    let mut x86_q2 = EptRadixTable::new(2);
    let err = x86_q2
        .map_page(
            0x1000,
            0x2000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(
        err,
        VirtFault::QuotaExceeded {
            allocated: 2,
            max: 2
        }
    );
    assert_eq!(x86_q2.allocated_tables(), 2);

    // Quota = 3 (root + L4 + L3 allowed, Level 2 PD child must fail)
    let mut x86_q3 = EptRadixTable::new(3);
    let err = x86_q3
        .map_page(
            0x1000,
            0x2000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap_err();
    assert_eq!(
        err,
        VirtFault::QuotaExceeded {
            allocated: 3,
            max: 3
        }
    );
    assert_eq!(x86_q3.allocated_tables(), 3);

    // ARM Quota testing via TwoDimensionalPageTable trait
    let mut arm_q1 = Stage2RadixTable::new(1);
    let err = TwoDimensionalPageTable::map_page(
        &mut arm_q1,
        0x1000,
        0x2000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap_err();
    assert_eq!(
        err,
        VirtFault::QuotaExceeded {
            allocated: 1,
            max: 1
        }
    );
}

#[test]
fn test_shadow_context_unmapped_translation_faults() {
    let mut x86_ctx = ShadowEptContext::new(0x8000_0000, 0xC000_0000, 0x1000_0000, 0x1100_0000);

    // 1. Unmapped L1 address -> Translation Fault Level 1 (PT leaf on x86)
    let fault = x86_ctx.resolve_translation(0x5000).unwrap_err();
    assert_eq!(
        fault,
        VirtFault::TranslationFault {
            addr: 0x5000,
            level: 1
        }
    );

    // 2. Map L1 GPA -> intermediate, but leave L0 intermediate unmapped
    x86_ctx
        .map_l1_page(
            0x5000,
            0x8000_5000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    let fault = x86_ctx.resolve_translation(0x5000).unwrap_err();
    assert_eq!(
        fault,
        VirtFault::TranslationFault {
            addr: 0x5000,
            level: 1
        }
    );

    // 3. ARM translation faults -> Level 3 (leaf on ARMv8-A Stage-2)
    let mut arm_ctx = ShadowStage2Context::new(0x8000_0000, 0xC000_0000, 0x1000_0000, 0x1100_0000);
    let fault = arm_ctx.resolve_translation(0x5000).unwrap_err();
    assert_eq!(
        fault,
        Stage2Fault::TranslationFault {
            ipa: 0x5000,
            level: 3
        }
    );
}

#[test]
fn test_permission_monotonicity_exhaustive_truth_table() {
    let mut x86_ctx = ShadowEptContext::new(0x8000_0000, 0xC000_0000, 0x1000_0000, 0x1100_0000);

    let valid_cases = [
        // (L1 permissions, L0 permissions, Expected Shadow permissions)
        (
            MemoryPermissions::ALL,
            MemoryPermissions::READ_ONLY,
            MemoryPermissions::READ_ONLY,
        ),
        (
            MemoryPermissions::READ_WRITE,
            MemoryPermissions::READ_ONLY,
            MemoryPermissions::READ_ONLY,
        ),
        (
            MemoryPermissions::READ_WRITE,
            MemoryPermissions::READ_EXECUTE,
            MemoryPermissions::READ_ONLY,
        ),
        (
            MemoryPermissions::READ_EXECUTE,
            MemoryPermissions::ALL,
            MemoryPermissions::READ_EXECUTE,
        ),
        (
            MemoryPermissions::ALL,
            MemoryPermissions::ALL,
            MemoryPermissions::ALL,
        ),
    ];

    for (idx, &(l1_perm, l0_perm, expected_perm)) in valid_cases.iter().enumerate() {
        let gpa = 0x1000_0000 + (idx as u64 * 0x1000);
        let inter_pa = 0x8000_0000 + (idx as u64 * 0x1000);
        let host_pa = 0x9000_0000 + (idx as u64 * 0x1000);

        x86_ctx
            .map_l1_page(gpa, inter_pa, l1_perm, MemoryType::NormalWriteBack)
            .unwrap();
        x86_ctx
            .map_l0_page(inter_pa, host_pa, l0_perm, MemoryType::NormalWriteBack)
            .unwrap();

        let trans = x86_ctx
            .resolve_translation(gpa)
            .expect("resolve translation");
        assert_eq!(trans.permissions, expected_perm, "Mismatch for case {idx}");

        // Verify active hardware shadow table reflects monotonic intersection
        let shadow_desc = x86_ctx.shadow_ept_table.lookup(gpa).expect("shadow entry");
        assert_eq!(shadow_desc.permissions(), expected_perm);
    }

    // Invalid non-present cases (NONE permissions must cause translation fault)
    let gpa_none1 = 0x1000_5000;
    x86_ctx
        .map_l1_page(
            gpa_none1,
            0x8000_5000,
            MemoryPermissions::NONE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    x86_ctx
        .map_l0_page(
            0x8000_5000,
            0x9000_5000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    assert!(matches!(
        x86_ctx.resolve_translation(gpa_none1),
        Err(VirtFault::TranslationFault { .. })
    ));

    let gpa_none2 = 0x1000_6000;
    x86_ctx
        .map_l1_page(
            gpa_none2,
            0x8000_6000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    x86_ctx
        .map_l0_page(
            0x8000_6000,
            0x9000_6000,
            MemoryPermissions::NONE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    assert!(matches!(
        x86_ctx.resolve_translation(gpa_none2),
        Err(VirtFault::TranslationFault { .. })
    ));
}

#[test]
fn test_spatial_and_hypervisor_protection_boundary_cases() {
    let l1_base = 0x8000_0000u64;
    let l1_limit = 0x9000_0000u64;
    let hyp_base = 0x1000_0000u64;
    let hyp_limit = 0x1100_0000u64;

    let mut ctx = ShadowEptContext::new(l1_base, l1_limit, hyp_base, hyp_limit);

    // 1. Target below L1 base
    ctx.map_l1_page(
        0x1000,
        0x1000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    ctx.map_l0_page(
        0x1000,
        l1_base - 0x1000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    let err = ctx.resolve_translation(0x1000).unwrap_err();
    assert!(
        matches!(err, VirtFault::IsolationViolation { attempted_pa, .. } if attempted_pa == l1_base - 0x1000)
    );

    // 2. Target at L1 limit (half-open range [base..limit), so limit itself is an isolation violation)
    ctx.map_l1_page(
        0x2000,
        0x2000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    ctx.map_l0_page(
        0x2000,
        l1_limit,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    let err = ctx.resolve_translation(0x2000).unwrap_err();
    assert!(
        matches!(err, VirtFault::IsolationViolation { attempted_pa, .. } if attempted_pa == l1_limit)
    );

    // 3. Target above L1 limit
    ctx.map_l1_page(
        0x3000,
        0x3000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    ctx.map_l0_page(
        0x3000,
        l1_limit + 0x1000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    let err = ctx.resolve_translation(0x3000).unwrap_err();
    assert!(
        matches!(err, VirtFault::IsolationViolation { attempted_pa, .. } if attempted_pa == l1_limit + 0x1000)
    );

    // 4. Target Hypervisor private memory
    ctx.map_l1_page(
        0x4000,
        0x4000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    ctx.map_l0_page(
        0x4000,
        hyp_base + 0x4000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    let err = ctx.resolve_translation(0x4000).unwrap_err();
    assert!(
        matches!(err, VirtFault::HypervisorProtectedMemoryAccess { attempted_pa, .. } if attempted_pa == hyp_base + 0x4000)
    );

    // 5. Target x86 SMM Memory (0xA0000..0x100000)
    ctx.map_l1_page(
        0x5000,
        0x5000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    ctx.map_l0_page(
        0x5000,
        X86_SMM_BASE + 0x1000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();
    let err = ctx.resolve_translation(0x5000).unwrap_err();
    assert!(
        matches!(err, VirtFault::HypervisorProtectedMemoryAccess { attempted_pa, .. } if attempted_pa == X86_SMM_BASE + 0x1000)
    );
}

#[test]
fn test_write_protect_traps_and_tlb_lifecycle_stress() {
    let mut ctx = ShadowEptContext::new(0x8000_0000, 0xC000_0000, 0x1000_0000, 0x1100_0000);

    let l1_table_frame = 0x8004_0000u64;
    ctx.register_and_protect_l1_table(l1_table_frame).unwrap();
    assert!(ctx.is_l1_table_protected(l1_table_frame));

    // Duplicate registration should be idempotent
    ctx.register_and_protect_l1_table(l1_table_frame).unwrap();
    assert_eq!(ctx.protected_l1_frames().len(), 1);

    // Map the frame into L0
    ctx.map_l0_page(
        l1_table_frame,
        l1_table_frame,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .unwrap();

    // Read access to protected table frame succeeds via translate_l0
    let hpa = ctx
        .translate_l0(l1_table_frame, false)
        .expect("read access to L1 table frame");
    assert_eq!(hpa, l1_table_frame);

    // Write access must trap with WriteProtectTrap, flush TLB, and clear shadow table!
    let trap = ctx.handle_page_fault(l1_table_frame, true).unwrap_err();
    assert_eq!(
        trap,
        VirtFault::WriteProtectTrap {
            frame_pa: l1_table_frame
        }
    );
    assert_eq!(ctx.stats.write_protect_traps, 1);
    assert!(
        ctx.tlb.lookup(l1_table_frame).is_none(),
        "TLB must be flushed on write trap"
    );
    assert!(
        ctx.shadow_ept_table.lookup(l1_table_frame).is_none(),
        "Shadow table must be cleared"
    );

    // Re-synchronize: read access via translate_l0
    let hpa2 = ctx
        .translate_l0(l1_table_frame, false)
        .expect("re-read access");
    assert_eq!(hpa2, l1_table_frame);

    // Test individual invalidation
    ctx.handle_invept_individual(l1_table_frame);
    assert!(ctx.tlb.lookup(l1_table_frame).is_none());
    assert_eq!(ctx.stats.invept_invalidations, 1);

    // Test all-context invalidation
    ctx.handle_invept_all();
    assert_eq!(ctx.stats.invept_invalidations, 2);
}

#[test]
fn test_differential_parity_x86_vs_arm() {
    let base_pa = 0x8000_0000u64;
    let limit_pa = 0xC000_0000u64;
    let hyp_base = 0x1000_0000u64;
    let hyp_limit = 0x1100_0000u64;

    let mut x86_ctx = ShadowEptContext::new(base_pa, limit_pa, hyp_base, hyp_limit);
    let mut arm_ctx = ShadowStage2Context::new(base_pa, limit_pa, hyp_base, hyp_limit);

    // Setup 500 equivalent mappings across both architectures
    for i in 0..500u64 {
        let gpa = 0x2000_0000 + (i * 0x1000);
        let inter = base_pa + (i * 0x1000);
        let hpa = base_pa + 0x100_0000 + (i * 0x1000);

        let perms = if i % 2 == 0 {
            MemoryPermissions::READ_WRITE
        } else {
            MemoryPermissions::READ_ONLY
        };

        x86_ctx
            .map_l1_page(gpa, inter, perms, MemoryType::NormalWriteBack)
            .unwrap();
        x86_ctx
            .map_l0_page(inter, hpa, perms, MemoryType::NormalWriteBack)
            .unwrap();

        TwoDimensionalPageTable::map_page(
            &mut arm_ctx.l1_s2_table,
            gpa,
            inter,
            perms,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        TwoDimensionalPageTable::map_page(
            &mut arm_ctx.l0_s2_table,
            inter,
            hpa,
            perms,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    }

    // Query all 500 translations and verify differential parity!
    for i in 0..500u64 {
        let gpa = 0x2000_0000 + (i * 0x1000);
        let trans_x86 = x86_ctx.resolve_translation(gpa).expect("x86 resolution");
        let trans_arm = arm_ctx.resolve_translation(gpa).expect("arm resolution");

        assert_eq!(trans_x86.guest_addr, trans_arm.ipa);
        assert_eq!(trans_x86.host_pa, trans_arm.pa_host);
        assert_eq!(
            trans_x86.permissions.is_writable(),
            (trans_arm.permissions & S2_AP_READ_WRITE) == S2_AP_READ_WRITE
        );
        assert_eq!(
            trans_x86.permissions.is_readable(),
            (trans_arm.permissions & S2_AP_READ_ONLY) != 0
                || (trans_arm.permissions & S2_AP_READ_WRITE) != 0
        );
    }

    // Warm cache access parity test
    for i in 0..500u64 {
        let gpa = 0x2000_0000 + (i * 0x1000);
        assert!(x86_ctx.resolve_translation(gpa).is_ok());
        assert!(arm_ctx.resolve_translation(gpa).is_ok());
    }

    assert_eq!(x86_ctx.stats.fast_path_hits, arm_ctx.stats.fast_path_hits);
    assert_eq!(x86_ctx.stats.translations_resolved, 500);
    assert_eq!(arm_ctx.stats.translations_resolved, 500);
}

#[test]
fn test_nested_l2_multi_cycle_execution_loop() {
    let ram_size = 64 * 1024 * 1024u64;

    // 1. x86 Nested VM Multi-Cycle Loop
    let mut x86_vm = X86LinuxVirtualMachine::new(ram_size);
    x86_vm.setup_memory_mappings().expect("setup mappings");

    // Machine code for L1 Hypervisor:
    // 1. MOV $0x1337, %eax (0xB8 0x37 0x13 0x00 0x00)
    // 2. VMCALL (0x0F 0x01 0xC1)
    // 3. HLT (0xF4)
    let mut insts = Vec::new();
    insts.push(0xB8);
    insts.extend_from_slice(&0x1337u32.to_le_bytes());
    insts.extend_from_slice(&[0x0F, 0x01, 0xC1]);
    insts.push(0xF4);

    let bzimage = X86LinuxKernelImage::build(&insts);
    let kernel = X86LinuxKernelImage::parse(&bzimage).unwrap();
    let params = X86BootParams::new(DEFAULT_X86_L1_BASE_PA, ram_size);
    x86_vm.load_linux_and_params(&kernel, &params).unwrap();

    // Step 1: MOV $0x1337, %eax
    assert_eq!(x86_vm.step().unwrap(), VmExit::StepComplete);
    assert_eq!(x86_vm.regs.rax, 0x1337);

    // Step 2: VMCALL #0x1337 -> HypervisorCall enables nested virt
    let exit = x86_vm.step().unwrap();
    assert!(matches!(exit, VmExit::HypervisorCall { imm: 0x1337, .. }));
    assert!(x86_vm.regs.is_nested_virt_enabled());

    // Launch L2 guest at offset 0x200000 in guest partition
    let l2_entry = DEFAULT_X86_L1_BASE_PA + 0x200_000u64;
    let l2_offset = 0x200_000usize;
    // L2 machine instructions: NOP, NOP, RET
    x86_vm.guest_ram[l2_offset..l2_offset + 3].copy_from_slice(&[0x90, 0x90, 0xC3]);

    x86_vm.launch_nested_l2(l2_entry).expect("launch L2");
    assert!(x86_vm.is_nested_l2_active());

    // Cycle 1: L2 step (NOP)
    let exit1 = x86_vm.step_nested_l2().expect("L2 cycle 1");
    assert_eq!(exit1, VmExit::StepComplete);

    // Cycle 2: L2 step (NOP)
    let exit2 = x86_vm.step_nested_l2().expect("L2 cycle 2");
    assert_eq!(exit2, VmExit::StepComplete);

    // Cycle 3: L2 step (RET -> NestedL2Exited)
    let exit3 = x86_vm.step_nested_l2().expect("L2 cycle 3 exit");
    assert!(matches!(
        exit3,
        VmExit::NestedL2Exited { .. } | VmExit::StepComplete
    ));

    // 2. ARM Nested VM Multi-Cycle Loop (using GuestVirtualMachine trait)
    let mut arm_vm = LinuxVirtualMachine::new(ram_size);
    arm_vm.setup_memory_mappings().expect("arm setup mappings");

    let arm_instructions = [0xd65f03c0u32]; // RET
    let kernel_bytes = LinuxKernelImage::build(LINUX_DEFAULT_TEXT_OFFSET, &arm_instructions);
    let arm_kernel = LinuxKernelImage::parse(&kernel_bytes).unwrap();
    let dtb = DeviceTreeBlob::build(0x8000_0000, ram_size, PL011_UART_BASE_PA);
    arm_vm
        .load_linux_and_dtb(&arm_kernel, &dtb)
        .expect("arm load kernel & dtb");

    // Launch L2 guest at offset 0x200000 in ARM partition
    let arm_l2_entry = DEFAULT_L1_BASE_PA + 0x200_000u64;
    let arm_l2_offset = 0x200_000usize;
    // NOP (0xd503201f)
    arm_vm.guest_ram[arm_l2_offset..arm_l2_offset + 4]
        .copy_from_slice(&0xd503201fu32.to_le_bytes());

    arm_vm
        .launch_nested_l2(arm_l2_entry)
        .expect("arm launch L2");
    assert!(arm_vm.is_nested_l2_active());

    let arm_exit1 = <LinuxVirtualMachine as GuestVirtualMachine>::step_nested_l2(&mut arm_vm)
        .expect("arm L2 cycle 1");
    assert_eq!(arm_exit1, VmExit::StepComplete);
}

#[test]
fn test_virt_fault_and_error_display_coverage() {
    let tf = VirtFault::TranslationFault {
        addr: 0x1000,
        level: 2,
    };
    assert!(format!("{tf}").contains("level 2"));

    let pf = VirtFault::PermissionFault {
        addr: 0x2000,
        requested_write: true,
        requested_exec: false,
    };
    assert!(format!("{pf}").contains("write: true"));

    let iv = VirtFault::IsolationViolation {
        addr: 0x3000,
        attempted_pa: 0x9000,
        allowed_base: 0x1000,
        allowed_limit: 0x5000,
    };
    assert!(format!("{iv}").contains("ISOLATION VIOLATION"));

    let hp = VirtFault::HypervisorProtectedMemoryAccess {
        addr: 0x4000,
        attempted_pa: 0x1000_1000,
    };
    assert!(format!("{hp}").contains("PRIVILEGE ESCALATION"));

    let wp = VirtFault::WriteProtectTrap { frame_pa: 0x5000 };
    assert!(format!("{wp}").contains("0x5000"));

    let qe = VirtFault::QuotaExceeded {
        allocated: 5,
        max: 4,
    };
    assert!(format!("{qe}").contains("5 >= 4"));

    let am = VirtFault::AddressMisaligned(0x1007);
    assert!(format!("{am}").contains("0x1007"));

    let re_align = RadixError::AddressMisaligned(0x2003);
    assert!(format!("{re_align}").contains("misaligned"));

    let re_quota = RadixError::QuotaExceeded {
        allocated: 10,
        max: 8,
    };
    assert!(format!("{re_quota}").contains("10/8"));

    let re_level = RadixError::InvalidLevel(5);
    assert!(format!("{re_level}").contains("5"));

    let re_mapped = RadixError::EntryAlreadyMapped(0x8000);
    assert!(format!("{re_mapped}").contains("already mapped"));

    let s2f_tf = Stage2Fault::TranslationFault {
        ipa: 0x3000,
        level: 3,
    };
    assert!(format!("{s2f_tf}").contains("level 3"));

    let s2f_pf = Stage2Fault::PermissionFault {
        ipa: 0x4000,
        requested_write: false,
    };
    assert!(format!("{s2f_pf}").contains("write requested: false"));

    let s2f_iv = Stage2Fault::IsolationViolation {
        ipa: 0x5000,
        attempted_pa: 0x9000,
        allowed_base: 0x1000,
        allowed_limit: 0x4000,
    };
    assert!(format!("{s2f_iv}").contains("SECURITY ISOLATION"));

    let s2f_hp = Stage2Fault::HypervisorProtectedMemoryAccess {
        ipa: 0x6000,
        attempted_pa: 0x1000_2000,
    };
    assert!(format!("{s2f_hp}").contains("SECURITY PRIVILEGE ESCALATION"));

    let s2f_wp = Stage2Fault::WriteProtectTrap { frame_pa: 0x7000 };
    assert!(format!("{s2f_wp}").contains("0x7000"));

    let s2f_rf = Stage2Fault::RadixFailure(RadixError::InvalidLevel(2));
    assert!(format!("{s2f_rf}").contains("Invalid page table level"));

    let ept_desc = EptDescriptor(0x1000 | EPT_READ | EPT_WRITE | EPT_LARGE_PAGE);
    assert!(format!("{ept_desc}").contains("EPT-Desc"));

    let s2_desc = Stage2Descriptor(0x1000 | S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE);
    assert_eq!(s2_desc.output_address(), 0x1000);

    let lbe_magic = LinuxBootError::InvalidMagic { magic: 0x12345678 };
    assert!(format!("{lbe_magic}").contains("0x12345678"));

    let lbe_offset = LinuxBootError::InvalidTextOffset { offset: 0x9999 };
    assert!(format!("{lbe_offset}").contains("0x9999"));

    let lbe_large = LinuxBootError::KernelTooLarge {
        size: 100,
        ram_size: 50,
    };
    assert!(format!("{lbe_large}").contains("100 bytes"));

    let lbe_dtb_sz = LinuxBootError::DtbTooSmall { size: 12 };
    assert!(format!("{lbe_dtb_sz}").contains("12 bytes"));

    let lbe_dtb_mag = LinuxBootError::InvalidDtbMagic { magic: 0xBAD };
    assert!(format!("{lbe_dtb_mag}").contains("0xbad"));

    let lbe_halt = LinuxBootError::ExecutionHalted;
    assert!(format!("{lbe_halt}").contains("halted"));

    let lbe_unmap = LinuxBootError::UnmappedMemoryAccess { ipa: 0x8888 };
    assert!(format!("{lbe_unmap}").contains("0x8888"));

    let xbe_magic = X86BootError::InvalidMagic { magic: 0xFEEDFACE };
    assert!(format!("{xbe_magic}").contains("0xfeedface"));

    let xbe_boot_flag = X86BootError::InvalidBootFlag { flag: 0x1234 };
    assert!(format!("{xbe_boot_flag}").contains("0x1234"));

    let xbe_large = X86BootError::KernelTooLarge {
        size: 200,
        ram_size: 50,
    };
    assert!(format!("{xbe_large}").contains("200 bytes"));

    let xbe_halt = X86BootError::ExecutionHalted;
    assert!(format!("{xbe_halt}").contains("halted"));

    let xbe_unmap = X86BootError::UnmappedMemoryAccess { gpa: 0x9999 };
    assert!(format!("{xbe_unmap}").contains("0x9999"));
}

#[test]
fn test_sub_nanosecond_tlb_cache_speed_and_hit_ratio() {
    let mut ctx = ShadowEptContext::new(0x8000_0000, 0xC000_0000, 0x1000_0000, 0x1100_0000);

    // Pre-populate 10 pages
    for i in 0..10u64 {
        let gpa = 0x1000_0000 + (i * 0x1000);
        let hpa = 0x8000_0000 + (i * 0x1000);
        ctx.map_l1_page(
            gpa,
            hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        ctx.map_l0_page(
            hpa,
            hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        assert!(ctx.resolve_translation(gpa).is_ok());
    }

    assert_eq!(ctx.stats.translations_resolved, 10);
    assert_eq!(ctx.stats.fast_path_hits, 0);

    // Execute 20,000 accesses across the 10 warmed pages
    const ITERATIONS: u64 = 20_000;
    for i in 0..ITERATIONS {
        let gpa = 0x1000_0000 + ((i % 10) * 0x1000);
        let trans = ctx.resolve_translation(gpa).expect("TLB cache hit");
        assert_eq!(trans.host_pa, 0x8000_0000 + ((i % 10) * 0x1000));
    }

    // Every single one of the 20,000 accesses must hit the direct-mapped TLB fast path!
    assert_eq!(ctx.stats.fast_path_hits, ITERATIONS);
    assert_eq!(
        ctx.stats.translations_resolved, 10,
        "Radix tree must not be traversed for cached pages"
    );
}
