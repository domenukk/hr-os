//! Comprehensive Integration Tests for Virtualized Linux Boot and ARMv8.4-NV Nested Virtualization.

use hr_os::arm_nv::*;

/// Helper to generate AArch64 machine instructions for string emission to PL011 UART.
fn generate_pl011_print_instructions(msg: &str) -> Vec<u32> {
    let mut insts = Vec::new();
    // MOVZ X1, #(PL011_UART_BASE_PA & 0xFFFF)
    let uart_low = (PL011_UART_BASE_PA & 0xFFFF) as u32;
    insts.push(0xd2800001 | (uart_low << 5));
    // MOVK X1, #((PL011_UART_BASE_PA >> 16) & 0xFFFF), LSL #16
    let uart_high = ((PL011_UART_BASE_PA >> 16) & 0xFFFF) as u32;
    insts.push(0xf2a00001 | (uart_high << 5) | (1 << 21));

    for &b in msg.as_bytes() {
        // MOVZ W0, #b
        insts.push(0xd2800000 | ((b as u32) << 5));
        // STRB W0, [X1] (0x39000020)
        insts.push(0x39000020);
    }

    insts
}

#[test]
fn test_linux_kernel_header_parsing_and_validation() {
    let instructions = [0xd503201fu32, 0xd65f03c0u32]; // NOP, RET
    let kernel_bytes = LinuxKernelImage::build(LINUX_DEFAULT_TEXT_OFFSET, &instructions);

    // Validate parsed image
    let parsed =
        LinuxKernelImage::parse(&kernel_bytes).expect("Valid Linux AArch64 image should parse");
    assert_eq!(parsed.text_offset, LINUX_DEFAULT_TEXT_OFFSET);
    assert_eq!(parsed.payload.len(), 8);
    assert_eq!(parsed.image_size, (LINUX_AARCH64_HEADER_SIZE + 8) as u64);

    // Corrupted magic should fail
    let mut corrupted = kernel_bytes.clone();
    corrupted[56] = 0x00;
    let err = LinuxKernelImage::parse(&corrupted).unwrap_err();
    assert!(matches!(err, LinuxBootError::InvalidMagic { .. }));

    // Truncated header should fail
    let err_trunc = LinuxKernelImage::parse(&kernel_bytes[0..32]).unwrap_err();
    assert!(matches!(err_trunc, LinuxBootError::HeaderTooSmall { .. }));
}

#[test]
fn test_linux_dtb_generation_and_fdt_validation() {
    let dtb = DeviceTreeBlob::build(0x8000_0000, 128 * 1024 * 1024, PL011_UART_BASE_PA);
    assert!(dtb.validate().is_ok());

    let bytes = dtb.as_bytes();
    assert!(bytes.len() >= 40);
    let magic = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    assert_eq!(magic, LINUX_DTB_MAGIC);

    // Corrupted DTB should fail validation
    let bad_dtb = DeviceTreeBlob::build(0, 0, 0);
    let mut bad_bytes = bad_dtb.as_bytes().to_vec();
    bad_bytes[0] = 0xAA;
    let invalid_dtb = DeviceTreeBlob::from_raw(bad_bytes);
    assert!(invalid_dtb.validate().is_err());
}

#[test]
fn test_linux_kernel_boot_with_2m_block_stage2_mappings() {
    let ram_size = 128 * 1024 * 1024; // 128 MB
    let mut vm = LinuxVirtualMachine::new(ram_size);

    // Setup 2MB block Stage-2 mappings
    vm.setup_stage2_mappings()
        .expect("2MB block mappings should succeed");

    // Build minimal kernel with RET instruction
    let instructions = [0xd65f03c0u32]; // RET
    let kernel_bytes = LinuxKernelImage::build(LINUX_DEFAULT_TEXT_OFFSET, &instructions);
    let kernel = LinuxKernelImage::parse(&kernel_bytes).unwrap();
    let dtb = DeviceTreeBlob::build(0x8000_0000, ram_size, PL011_UART_BASE_PA);

    vm.load_linux_and_dtb(&kernel, &dtb)
        .expect("Kernel & DTB load should succeed");

    // Verify ARM64 boot register protocol
    let expected_dtb_pa = (0x8000_0000 + ram_size - (1024 * 1024)) & BLOCK_MASK_2M;
    assert_eq!(vm.regs.get_reg(0), expected_dtb_pa);
    assert_eq!(vm.regs.get_reg(1), 0);
    assert_eq!(vm.regs.get_reg(2), 0);
    assert_eq!(vm.regs.get_reg(3), 0);
    assert_eq!(
        vm.regs.pc,
        0x8000_0000 + LINUX_DEFAULT_TEXT_OFFSET + LINUX_AARCH64_HEADER_SIZE as u64
    );
    assert_eq!(vm.regs.current_el(), ArmExceptionLevel::EL1);

    // Execute the single instruction (RET)
    let exit = vm.step().expect("Step should execute RET");
    assert_eq!(exit, VmExitReason::Halted);
}

#[test]
fn test_linux_kernel_earlycon_pl011_uart_output() {
    let ram_size = 64 * 1024 * 1024;
    let mut vm = LinuxVirtualMachine::new(ram_size);
    vm.setup_stage2_mappings().unwrap();

    let boot_banner = "Linux version 6.6.0-hr-virt (builder@hros-build) #1 SMP PREEMPT\n\
                       Booting Linux on physical CPU 0x0000000000 [0x410fd083]\n\
                       Kernel command line: console=ttyAMA0 earlycon=pl011,0x09000000\n";

    let mut instructions = generate_pl011_print_instructions(boot_banner);
    instructions.push(0xd65f03c0u32); // RET

    let kernel_bytes = LinuxKernelImage::build(LINUX_DEFAULT_TEXT_OFFSET, &instructions);
    let kernel = LinuxKernelImage::parse(&kernel_bytes).unwrap();
    let dtb = DeviceTreeBlob::build(0x8000_0000, ram_size, PL011_UART_BASE_PA);

    vm.load_linux_and_dtb(&kernel, &dtb).unwrap();

    // Step through execution until RET halts
    loop {
        match vm.step().expect("Instruction step should succeed") {
            VmExitReason::Halted => break,
            VmExitReason::MmioUartOutput { .. } | VmExitReason::StepComplete => continue,
            other => panic!("Unexpected exit during earlycon boot: {other:?}"),
        }
    }

    let output = vm.uart_log();
    assert_eq!(output, boot_banner);
    assert!(output.contains("earlycon=pl011,0x09000000"));
}

#[test]
fn test_linux_kvm_nested_virt_initialization() {
    let ram_size = 64 * 1024 * 1024;
    let mut vm = LinuxVirtualMachine::new(ram_size);
    vm.setup_stage2_mappings().unwrap();

    // Machine code: HVC #0x1337 (0xd40266e2), then RET (0xd65f03c0)
    let instructions = [
        0xd402_66e2u32, // HVC #0x1337 (KVM Nested Virt Init)
        0xd65f_03c0u32, // RET
    ];

    let kernel_bytes = LinuxKernelImage::build(LINUX_DEFAULT_TEXT_OFFSET, &instructions);
    let kernel = LinuxKernelImage::parse(&kernel_bytes).unwrap();
    let dtb = DeviceTreeBlob::build(0x8000_0000, ram_size, PL011_UART_BASE_PA);
    vm.load_linux_and_dtb(&kernel, &dtb).unwrap();

    // Step 1: HVC #0x1337
    let exit1 = vm.step().unwrap();
    assert_eq!(
        exit1,
        VmExitReason::HypervisorCall {
            imm: 0x1337,
            x0: 0,
            x1: 0,
        }
    );
    assert!(vm.regs.is_nested_virt_enabled());
    assert_eq!(vm.regs.hcr_el2 & HCR_NV, HCR_NV);
    assert_eq!(vm.regs.hcr_el2 & HCR_NV2, HCR_NV2);

    // Step 2: RET
    let exit2 = vm.step().unwrap();
    assert_eq!(exit2, VmExitReason::Halted);
}

#[test]
fn test_linux_kvm_launch_nested_l2_guest() {
    let ram_size = 64 * 1024 * 1024;
    let mut vm = LinuxVirtualMachine::new(ram_size);
    vm.setup_stage2_mappings().unwrap();

    let l2_entry_ipa = 0x8200_0000u64;
    let l2_msg = "L2-GUEST: Running nested inside Linux KVM!\n";

    // Prepare L2 guest instructions in guest memory at l2_entry_ipa
    let mut l2_instructions = generate_pl011_print_instructions(l2_msg);
    // MOVZ X0, #42 (return code)
    l2_instructions.push(0xd2800540u32);
    // RET (0xd65f03c0)
    l2_instructions.push(0xd65f03c0u32);

    let l2_offset = (l2_entry_ipa - vm.guest_ram_base_ipa) as usize;
    for (i, &inst) in l2_instructions.iter().enumerate() {
        let off = l2_offset + i * 4;
        vm.guest_ram[off..off + 4].copy_from_slice(&inst.to_le_bytes());
    }

    // L1 Linux instructions:
    // 1. MOVZ X0, #(l2_entry_ipa & 0xFFFF) (0x0000)
    // 2. MOVK X0, #((l2_entry_ipa >> 16) & 0xFFFF), LSL #16 (0x8200)
    // 3. HVC #0x2000 (launch L2)
    // 4. RET
    let l1_instructions = [
        0xd2800000u32,  // MOVZ X0, #0
        0xf2b04000u32,  // MOVK X0, #0x8200, LSL #16
        0xd404_0002u32, // HVC #0x2000
        0xd65f_03c0u32, // RET
    ];

    let kernel_bytes = LinuxKernelImage::build(LINUX_DEFAULT_TEXT_OFFSET, &l1_instructions);
    let kernel = LinuxKernelImage::parse(&kernel_bytes).unwrap();
    let dtb = DeviceTreeBlob::build(0x8000_0000, ram_size, PL011_UART_BASE_PA);
    vm.load_linux_and_dtb(&kernel, &dtb).unwrap();

    // Execute L1 setup instructions
    vm.step().unwrap(); // MOVZ
    vm.step().unwrap(); // MOVK
    assert_eq!(vm.regs.get_reg(0), l2_entry_ipa);

    // Execute HVC #0x2000 -> Launches L2
    let launch_exit = vm.step().unwrap();
    assert_eq!(
        launch_exit,
        VmExitReason::NestedL2Launched {
            entry_ipa: l2_entry_ipa
        }
    );
    assert!(vm.is_nested_l2_active);

    // Step through L2 guest execution
    loop {
        match vm.step_nested_l2().expect("L2 step should succeed") {
            VmExitReason::NestedL2Exited { return_code } => {
                assert_eq!(return_code, 42);
                break;
            }
            VmExitReason::MmioUartOutput { .. } | VmExitReason::StepComplete => continue,
            other => panic!("Unexpected L2 exit: {other:?}"),
        }
    }

    assert!(!vm.is_nested_l2_active);
    assert_eq!(vm.regs.get_reg(0), 42);
    assert!(vm
        .uart_log()
        .contains("L2-GUEST: Running nested inside Linux KVM!"));

    // Return to L1 and finish
    let final_exit = vm.step().unwrap();
    assert_eq!(final_exit, VmExitReason::Halted);
}

#[test]
fn test_block_shattering_on_write_protect_trap() {
    let mut s2_ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    // Map 2MB block in L0 Stage-2: GPA 0x8000_0000 -> PA 0x8000_0000
    s2_ctx
        .map_l0_block_2m(
            0x8000_0000,
            0x8000_0000,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .expect("2MB mapping should succeed");

    // Protect 4KB page frame 0x8000_4000 (L1 guest page table frame)
    let protected_frame = 0x8000_4000u64;
    s2_ctx
        .register_and_protect_l1_table(protected_frame)
        .unwrap();
    assert!(s2_ctx.is_l1_table_protected(protected_frame));

    // A write to protected_frame should trigger a synchronous WriteProtectTrap
    let fault = s2_ctx.translate_l0(protected_frame, true).unwrap_err();
    assert_eq!(
        fault,
        Stage2Fault::WriteProtectTrap {
            frame_pa: protected_frame
        }
    );
    assert_eq!(s2_ctx.stats.write_protect_traps, 1);

    // Normal non-protected page in same 2MB block translates successfully
    let other_page = 0x8000_1000u64;
    let pa = s2_ctx.translate_l0(other_page, true).unwrap();
    assert_eq!(pa, other_page);
}

#[test]
fn test_shadow_tlb_fast_path_acceleration() {
    let mut s2_ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let ipa = 0x8000_0000u64;
    let gpa = 0x8000_0000u64;
    let pa = 0x8000_0000u64;

    s2_ctx
        .map_l0_page(gpa, pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    s2_ctx
        .map_l1_page(ipa, gpa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    // First translation: slow path (radix walk + shadow install + TLB fill)
    let t1 = s2_ctx.resolve_translation(ipa).unwrap();
    assert_eq!(t1.pa_host, pa);
    assert_eq!(s2_ctx.stats.translations_resolved, 1);
    assert_eq!(s2_ctx.stats.fast_path_hits, 0);

    // Subsequent translations: fast path hit in ShadowTlb cache
    for _ in 0..10 {
        let t2 = s2_ctx.resolve_translation(ipa).unwrap();
        assert_eq!(t2.pa_host, pa);
    }
    assert_eq!(s2_ctx.stats.fast_path_hits, 10);
}

#[test]
fn test_nested_security_isolation_violation() {
    let mut s2_ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    // Attempt to map GPA targeting L0 Hypervisor private memory (0x4000_0000..0x5000_0000)
    let gpa = 0x8000_0000u64;
    let target_hyp_pa = 0x4000_1000u64;
    s2_ctx
        .map_l0_page(gpa, target_hyp_pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();

    let fault = s2_ctx.translate_l0(gpa, false).unwrap_err();
    assert_eq!(
        fault,
        Stage2Fault::HypervisorProtectedMemoryAccess {
            ipa: gpa,
            attempted_pa: target_hyp_pa
        }
    );

    // Attempt to map GPA targeting memory outside L1 partition (0xD000_0000 >= 0xC000_0000)
    let gpa_out = 0x8000_2000u64;
    let target_out_pa = 0xD000_0000u64;
    s2_ctx
        .map_l0_page(
            gpa_out,
            target_out_pa,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();

    let fault_out = s2_ctx.translate_l0(gpa_out, false).unwrap_err();
    assert_eq!(
        fault_out,
        Stage2Fault::IsolationViolation {
            ipa: gpa_out,
            attempted_pa: target_out_pa,
            allowed_base: DEFAULT_L1_BASE_PA,
            allowed_limit: DEFAULT_L1_LIMIT_PA,
        }
    );
}

#[test]
fn test_formal_itp_audit_of_live_linux_vm() {
    let mut s2_ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );

    let test_ipa = 0x8000_0000u64;
    s2_ctx
        .map_l0_page(test_ipa, test_ipa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    s2_ctx
        .map_l1_page(test_ipa, test_ipa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)
        .unwrap();
    s2_ctx.resolve_translation(test_ipa).unwrap();

    let (report, verdict) =
        verify_and_audit_all(&s2_ctx, &[test_ipa]).expect("Audit should complete");
    assert_eq!(report.passed_theorems, 6);
    assert_eq!(report.total_theorems, 6);
    assert!(verdict.is_isolated);
    assert!(verdict.is_monotonic);
    assert!(verdict.is_write_protected);
    assert!(verdict.violations.is_empty());
}
