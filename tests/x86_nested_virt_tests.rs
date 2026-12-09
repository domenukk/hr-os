//! Comprehensive Integration Tests for x86-64 Linux Boot, EPT, and Nested Virtualization.
//!
//! Verifies:
//! 1. x86 bzImage setup header parsing and `HdrS` magic verification.
//! 2. E820 memory map generation and zero-page `boot_params` validation.
//! 3. x86-64 Linux 64-bit boot protocol with 2MB EPT block mappings.
//! 4. COM1 16550A UART earlyprintk emulation (`0x03F8` / `0x03FD`).
//! 5. EPT violation trapping, fault injection, and page-in handling.
//! 6. KVM nested VMX initialization (`VMCALL #0x1337`).
//! 7. KVM nested L2 guest launch under Shadow EPT (`VMCALL #0x2000`).
//! 8. 2MB EPT block shattering upon write-protection trap on L1 EPT frames.
//! 9. Shadow EPT TLB cache fast-path performance and invalidation.
//! 10. Security spatial isolation and SMM/hypervisor private memory protection.
//! 11. Formal ITP theorem proof audit on live x86-64 Shadow EPT context.
//! 12. Architecture-agnostic polymorphism across ARMv8.4-NV and x86-64.

use std::{boxed::Box, string::String, vec::Vec};

use hr_os::{
    arm_nv::{LinuxVirtualMachine, DEFAULT_L1_BASE_PA as ARM_L1_BASE},
    virt::traits::{
        GuestVirtualMachine, HypervisorVcpu, MemoryPermissions, MemoryType, ShadowContext,
        TwoDimensionalPageTable, VirtFault, VmExit,
    },
    x86_nv::{
        constants::*,
        interop::{audit_x86_shadow_context_against_proofs, verify_and_audit_all_x86},
        linux_vm::{X86BootError, X86BootParams, X86LinuxKernelImage, X86LinuxVirtualMachine},
        page_table::EptRadixTable,
        shadow::ShadowEptContext,
    },
};

/// Helper to generate x86-64 machine instructions for string emission to COM1 UART.
fn generate_com1_print_instructions(msg: &str) -> Vec<u8> {
    let mut insts = Vec::new();
    for &b in msg.as_bytes() {
        // MOV $b, %eax (0xB8 + 4 bytes imm)
        insts.push(0xB8);
        insts.extend_from_slice(&(b as u32).to_le_bytes());
        // OUTB %al, $0x3F8 (0xE6 0xF8)
        insts.push(0xE6);
        insts.push(0xF8);
    }
    // HLT (0xF4)
    insts.push(0xF4);
    insts
}

#[test]
fn test_x86_linux_kernel_header_parsing_and_validation() {
    let instructions = [0x90u8, 0xC3u8]; // NOP, RET
    let bzimage = X86LinuxKernelImage::build(&instructions);

    // Validate parsed image
    let parsed = X86LinuxKernelImage::parse(&bzimage).expect("Valid x86 bzImage should parse");
    assert_eq!(parsed.header_magic, LINUX_X86_HEADER_MAGIC);
    assert_eq!(parsed.boot_flag, LINUX_X86_BOOT_FLAG);
    assert_eq!(parsed.code32_start, 0x100000);
    assert_eq!(parsed.payload, instructions);

    // Corrupted magic should fail
    let mut corrupted = bzimage.clone();
    corrupted[0x202] = 0x00;
    let err = X86LinuxKernelImage::parse(&corrupted).unwrap_err();
    assert!(matches!(err, X86BootError::InvalidMagic { .. }));

    // Corrupted boot flag (0xAA55) should fail
    let mut bad_flag = bzimage.clone();
    bad_flag[0x1FE] = 0x00;
    let err_flag = X86LinuxKernelImage::parse(&bad_flag).unwrap_err();
    assert!(matches!(err_flag, X86BootError::InvalidBootFlag { .. }));

    // Truncated header should fail
    let err_trunc = X86LinuxKernelImage::parse(&bzimage[0..0x100]).unwrap_err();
    assert!(matches!(err_trunc, X86BootError::HeaderTooSmall { .. }));
}

#[test]
fn test_x86_boot_params_and_e820_memory_map() {
    let ram_base = 0x1000_0000u64;
    let ram_size = 128 * 1024 * 1024u64; // 128 MB
    let params = X86BootParams::new(ram_base, ram_size);

    assert!(params.validate().is_ok());
    assert_eq!(params.e820_entries_count(), 3);

    let bytes = params.as_bytes();
    assert_eq!(bytes.len(), 4096);

    // Empty map (count 0) should fail validation
    let empty_params = X86BootParams { raw: [0u8; 4096] };
    assert!(empty_params.validate().is_err());
}

#[test]
fn test_x86_linux_kernel_boot_with_2m_block_ept_mappings() {
    let ram_size = 128 * 1024 * 1024u64; // 128 MB
    let mut vm = X86LinuxVirtualMachine::new(ram_size);

    // Setup 2MB block EPT mappings
    vm.setup_memory_mappings()
        .expect("2MB block EPT mappings should succeed");

    // Build minimal kernel with HLT instruction
    let instructions = [0xF4u8]; // HLT
    let bzimage = X86LinuxKernelImage::build(&instructions);
    let kernel = X86LinuxKernelImage::parse(&bzimage).unwrap();
    let params = X86BootParams::new(DEFAULT_X86_L1_BASE_PA, ram_size);

    vm.load_linux_and_params(&kernel, &params)
        .expect("Kernel & boot_params load should succeed");

    // Verify x86-64 Linux 64-bit boot register protocol
    let expected_params_gpa = DEFAULT_X86_L1_BASE_PA + ram_size - 0x10000;
    assert_eq!(vm.regs.rsi, expected_params_gpa);
    assert_eq!(vm.regs.rip, DEFAULT_X86_L1_BASE_PA);
    assert_eq!(vm.regs.rflags, 0x0002);
    assert_eq!(
        vm.regs.cr0 & (X86_CR0_PE | X86_CR0_PG),
        X86_CR0_PE | X86_CR0_PG
    );
    assert_eq!(vm.regs.cr4 & X86_CR4_PAE, X86_CR4_PAE);
    assert!(!vm.regs.is_nested_virt_enabled());
    assert_eq!(
        vm.regs.msr_efer & (X86_EFER_LME | X86_EFER_LMA),
        X86_EFER_LME | X86_EFER_LMA
    );

    // Step execution: should execute HLT and halt
    let exit = vm.step().expect("Step should execute HLT");
    assert_eq!(exit, VmExit::Halted);
}

#[test]
fn test_x86_linux_kernel_earlyprintk_com1_uart_output() {
    let ram_size = 64 * 1024 * 1024u64;
    let mut vm = X86LinuxVirtualMachine::new(ram_size);
    vm.setup_memory_mappings().unwrap();

    let welcome_msg = "x86_64: Booting Linux with Nested Virtualization & EPT!\n";
    let instructions = generate_com1_print_instructions(welcome_msg);

    let bzimage = X86LinuxKernelImage::build(&instructions);
    let kernel = X86LinuxKernelImage::parse(&bzimage).unwrap();
    let params = X86BootParams::new(DEFAULT_X86_L1_BASE_PA, ram_size);
    vm.load_linux_and_params(&kernel, &params).unwrap();

    // Step through instruction execution until HLT
    let mut output_characters = Vec::new();
    let mut halted = false;

    for _ in 0..1000 {
        match vm.step().expect("Instruction step should succeed") {
            VmExit::SerialConsoleOutput { character } => {
                output_characters.push(character);
            }
            VmExit::StepComplete => {}
            VmExit::Halted => {
                halted = true;
                break;
            }
            other => panic!("Unexpected VM exit: {other:?}"),
        }
    }

    assert!(halted, "vCPU should have halted after printing string");
    let emitted_str = String::from_utf8(output_characters).expect("Serial output should be UTF-8");
    assert_eq!(emitted_str, welcome_msg);
    assert_eq!(vm.console_log(), welcome_msg);
}

#[test]
fn test_x86_com1_lsr_polling_and_dx_io() {
    let ram_size = 64 * 1024 * 1024u64;
    let mut vm = X86LinuxVirtualMachine::new(ram_size);
    vm.setup_memory_mappings().unwrap();

    // Instruction sequence:
    // 1. MOV $0x03FD, %edx (0xBA 0xFD 0x03 0x00 0x00) -> COM1 LSR
    // 2. INB %dx, %al (0xEC) -> Reads LSR (should return 0x20 in RAX)
    // 3. MOV $0x03F8, %edx (0xBA 0xF8 0x03 0x00 0x00) -> COM1 DATA
    // 4. MOV $'K', %eax (0xB8 0x4B 0x00 0x00 0x00)
    // 5. OUT %al, %dx (0xEE) -> Writes 'K' to COM1
    // 6. RET (0xC3)
    let mut insts = Vec::new();
    // MOV $0x03FD, %edx
    insts.push(0xBA);
    insts.extend_from_slice(&0x03FDu32.to_le_bytes());
    // INB %dx, %al
    insts.push(0xEC);
    // MOV $0x03F8, %edx
    insts.push(0xBA);
    insts.extend_from_slice(&0x03F8u32.to_le_bytes());
    // MOV $'K', %eax
    insts.push(0xB8);
    insts.extend_from_slice(&(b'K' as u32).to_le_bytes());
    // OUT %al, %dx
    insts.push(0xEE);
    // RET
    insts.push(0xC3);

    let bzimage = X86LinuxKernelImage::build(&insts);
    let kernel = X86LinuxKernelImage::parse(&bzimage).unwrap();
    let params = X86BootParams::new(DEFAULT_X86_L1_BASE_PA, ram_size);
    vm.load_linux_and_params(&kernel, &params).unwrap();

    // Step 1: MOV $0x03FD, %edx
    assert_eq!(vm.step().unwrap(), VmExit::StepComplete);
    assert_eq!(vm.regs.rdx, 0x03FD);

    // Step 2: INB %dx, %al -> RAX lower byte should receive 0x20 (COM1_LSR_TX_EMPTY)
    assert_eq!(vm.step().unwrap(), VmExit::StepComplete);
    assert_eq!((vm.regs.rax & 0xFF) as u8, COM1_LSR_TX_EMPTY);

    // Step 3: MOV $0x03F8, %edx
    assert_eq!(vm.step().unwrap(), VmExit::StepComplete);
    assert_eq!(vm.regs.rdx, 0x03F8);

    // Step 4: MOV $'K', %eax
    assert_eq!(vm.step().unwrap(), VmExit::StepComplete);
    assert_eq!((vm.regs.rax & 0xFF) as u8, b'K');

    // Step 5: OUT %al, %dx -> SerialConsoleOutput
    assert_eq!(
        vm.step().unwrap(),
        VmExit::SerialConsoleOutput { character: b'K' }
    );

    // Step 6: RET -> Halted
    assert_eq!(vm.step().unwrap(), VmExit::Halted);
    assert_eq!(vm.console_log(), "K");
}

#[test]
fn test_x86_ept_violation_trap_and_page_in() {
    let mut shadow = ShadowEptContext::new(
        DEFAULT_X86_L1_BASE_PA,
        DEFAULT_X86_L1_BASE_PA + 0x1000_0000,
        X86_L0_HYP_PRIVATE_BASE,
        X86_L0_HYP_PRIVATE_LIMIT,
    );

    let test_gpa = DEFAULT_X86_L1_BASE_PA + 0x1000;
    let test_hpa = DEFAULT_X86_L1_BASE_PA + 0x1000;

    // Initially unmapped: handle_page_fault returns TranslationFault
    let fault = shadow.handle_page_fault(test_gpa, false).unwrap_err();
    assert!(matches!(fault, VirtFault::TranslationFault { .. }));

    // Map as Read-Only in L0 and Read-Write in L1
    shadow
        .map_l0_page(
            test_gpa,
            test_hpa,
            MemoryPermissions::READ_ONLY,
            MemoryType::NormalWriteBack,
        )
        .expect("L0 mapping should succeed");
    shadow
        .map_l1_page(
            test_gpa,
            test_gpa,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .expect("L1 mapping should succeed");

    // Read should succeed
    let trans = shadow
        .handle_page_fault(test_gpa, false)
        .expect("Read should succeed");
    assert_eq!(trans.host_pa, test_hpa);
    assert_eq!(trans.permissions, MemoryPermissions::READ_ONLY);

    // Write should trigger PermissionFault
    let perm_err = shadow.handle_page_fault(test_gpa, true).unwrap_err();
    assert!(matches!(
        perm_err,
        VirtFault::PermissionFault {
            requested_write: true,
            ..
        }
    ));

    // Remap as Read-Write and flush
    shadow.flush_tlb();
    shadow
        .map_l0_page(
            test_gpa,
            test_hpa,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .expect("L0 remap should succeed");

    // Write should now succeed
    let write_trans = shadow
        .handle_page_fault(test_gpa, true)
        .expect("Write should succeed after remap");
    assert_eq!(write_trans.permissions, MemoryPermissions::READ_WRITE);
}

#[test]
fn test_x86_kvm_nested_vmx_initialization() {
    let ram_size = 64 * 1024 * 1024u64;
    let mut vm = X86LinuxVirtualMachine::new(ram_size);
    vm.setup_memory_mappings().unwrap();

    assert!(!vm.regs.is_nested_virt_enabled());

    // Machine code:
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
    vm.load_linux_and_params(&kernel, &params).unwrap();

    // Step 1: MOV $0x1337, %eax
    assert_eq!(vm.step().unwrap(), VmExit::StepComplete);
    assert_eq!(vm.regs.rax, 0x1337);

    // Step 2: VMCALL #0x1337 -> HypervisorCall
    let exit = vm.step().unwrap();
    assert_eq!(
        exit,
        VmExit::HypervisorCall {
            imm: 0x1337,
            arg0: 0,
            arg1: vm.regs.rsi,
        }
    );

    // Verify Nested VMX is enabled and RAX return code is 0 (KVM_SUCCESS)
    assert!(vm.regs.is_nested_virt_enabled());
    assert_eq!(vm.regs.rax, 0);

    // Step 3: HLT
    assert_eq!(vm.step().unwrap(), VmExit::Halted);
}

#[test]
fn test_x86_kvm_launch_nested_l2_guest() {
    let ram_size = 64 * 1024 * 1024u64;
    let mut vm = X86LinuxVirtualMachine::new(ram_size);
    vm.setup_memory_mappings().unwrap();

    // Place L2 guest code at offset 0x200000 (2MB above kernel start)
    let l2_entry = DEFAULT_X86_L1_BASE_PA + 0x200000;
    let l2_offset = 0x200000_usize;

    // L2 Guest instructions:
    // 1. MOV $'L', %eax (0xB8 0x4C 0x00 0x00 0x00)
    // 2. OUTB %al, $0x3F8 (0xE6 0xF8)
    // 3. MOV $'2', %eax (0xB8 0x32 0x00 0x00 0x00)
    // 4. OUTB %al, $0x3F8 (0xE6 0xF8)
    // 5. MOV $0x42, %eax (return code 0x42)
    // 6. RET (0xC3) -> Exit L2 back to L1
    let mut l2_code = Vec::new();
    l2_code.push(0xB8);
    l2_code.extend_from_slice(&(b'L' as u32).to_le_bytes());
    l2_code.extend_from_slice(&[0xE6, 0xF8]);
    l2_code.push(0xB8);
    l2_code.extend_from_slice(&(b'2' as u32).to_le_bytes());
    l2_code.extend_from_slice(&[0xE6, 0xF8]);
    l2_code.push(0xB8);
    l2_code.extend_from_slice(&0x42u32.to_le_bytes());
    l2_code.push(0xC3);

    vm.guest_ram[l2_offset..l2_offset + l2_code.len()].copy_from_slice(&l2_code);

    // L1 Kernel instructions:
    // 1. MOV $0x1337, %eax -> enable nested virt
    // 2. VMCALL
    // 3. MOV $0x2000, %eax -> launch L2
    // 4. MOVABS $l2_entry, %rdi
    // 5. VMCALL
    // 6. HLT
    let mut l1_code = Vec::new();
    // MOV $0x1337, %eax
    l1_code.push(0xB8);
    l1_code.extend_from_slice(&0x1337u32.to_le_bytes());
    // VMCALL
    l1_code.extend_from_slice(&[0x0F, 0x01, 0xC1]);
    // MOV $0x2000, %eax
    l1_code.push(0xB8);
    l1_code.extend_from_slice(&0x2000u32.to_le_bytes());
    // MOVABS $l2_entry, %rdi (0x48 0xBF + 8 bytes imm)
    l1_code.extend_from_slice(&[0x48, 0xBF]);
    l1_code.extend_from_slice(&l2_entry.to_le_bytes());
    // VMCALL
    l1_code.extend_from_slice(&[0x0F, 0x01, 0xC1]);
    // HLT
    l1_code.push(0xF4);

    let bzimage = X86LinuxKernelImage::build(&l1_code);
    let kernel = X86LinuxKernelImage::parse(&bzimage).unwrap();
    let params = X86BootParams::new(DEFAULT_X86_L1_BASE_PA, ram_size);
    vm.load_linux_and_params(&kernel, &params).unwrap();

    // Step L1: MOV $0x1337, %eax
    vm.step().unwrap();
    // Step L1: VMCALL #0x1337
    vm.step().unwrap();
    assert!(vm.regs.is_nested_virt_enabled());

    // Step L1: MOV $0x2000, %eax
    vm.step().unwrap();
    // Step L1: MOVABS $l2_entry, %rdi
    vm.step().unwrap();

    // Step L1: VMCALL #0x2000 -> NestedL2Launched
    let exit_launch = vm.step().unwrap();
    assert_eq!(
        exit_launch,
        VmExit::NestedL2Launched {
            entry_addr: l2_entry
        }
    );
    assert!(vm.is_nested_l2_active());

    // Step L2: MOV 'L', %eax
    assert_eq!(vm.step_nested_l2().unwrap(), VmExit::StepComplete);
    // Step L2: OUTB 'L'
    assert_eq!(
        vm.step_nested_l2().unwrap(),
        VmExit::SerialConsoleOutput { character: b'L' }
    );
    // Step L2: MOV '2', %eax
    assert_eq!(vm.step_nested_l2().unwrap(), VmExit::StepComplete);
    // Step L2: OUTB '2'
    assert_eq!(
        vm.step_nested_l2().unwrap(),
        VmExit::SerialConsoleOutput { character: b'2' }
    );
    // Step L2: MOV 0x42, %eax
    assert_eq!(vm.step_nested_l2().unwrap(), VmExit::StepComplete);
    // Step L2: RET -> NestedL2Exited
    assert_eq!(
        vm.step_nested_l2().unwrap(),
        VmExit::NestedL2Exited { return_code: 0x42 }
    );

    assert!(!vm.is_nested_l2_active());
    assert_eq!(vm.regs.rax, 0x42);
    assert_eq!(vm.console_log(), "L2");

    // Step L1: HLT
    assert_eq!(vm.step().unwrap(), VmExit::Halted);
}

#[test]
fn test_x86_ept_2m_block_shattering_on_write_protect_trap() {
    let mut table = EptRadixTable::new(64);
    let block_gpa = 0x1000_0000u64;
    let block_hpa = 0x2000_0000u64;

    // Map 2MB Block
    table
        .map_block_2m(
            block_gpa,
            block_hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .expect("2MB block mapping should succeed");

    assert_eq!(table.allocated_tables(), 3); // PML4 + PDPT + PD

    // Lookup within 2MB block returns large page descriptor
    let desc = table.lookup(block_gpa + 0x4000).unwrap();
    assert!(desc.is_valid());
    assert!(desc.is_large_page());
    assert_eq!(desc.output_address(), block_hpa + 0x4000);

    // Unmap single 4KB page inside 2MB block -> Triggers automatic shattering!
    let unmapped = table
        .unmap_page(block_gpa)
        .expect("Unmap should shatter block");
    assert_eq!(unmapped, Some(block_hpa));

    // After shattering, allocated tables increased (Level 1 PT allocated)
    assert_eq!(table.allocated_tables(), 4);

    // Unmapped page should now be None
    assert!(table.lookup(block_gpa).is_none());

    // Neighboring 4KB page should remain mapped as a 4KB leaf (not large page)
    let neighbor_desc = table.lookup(block_gpa + PAGE_SIZE).unwrap();
    assert!(neighbor_desc.is_valid());
    assert!(!neighbor_desc.is_large_page());
    assert_eq!(neighbor_desc.output_address(), block_hpa + PAGE_SIZE);
}

#[test]
fn test_x86_shadow_ept_tlb_fast_path_acceleration() {
    let mut shadow = ShadowEptContext::new(
        DEFAULT_X86_L1_BASE_PA,
        DEFAULT_X86_L1_BASE_PA + 0x1000_0000,
        X86_L0_HYP_PRIVATE_BASE,
        X86_L0_HYP_PRIVATE_LIMIT,
    );

    let gpa = DEFAULT_X86_L1_BASE_PA + 0x2000;
    let hpa = DEFAULT_X86_L1_BASE_PA + 0x2000;

    shadow
        .map_l0_page(
            gpa,
            hpa,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            gpa,
            gpa,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

    assert_eq!(shadow.stats.fast_path_hits, 0);
    assert_eq!(shadow.stats.translations_resolved, 0);

    // 1st resolution: Cold miss, full two-dimensional walk
    let trans1 = shadow.resolve_translation(gpa).unwrap();
    assert_eq!(trans1.host_pa, hpa);
    assert_eq!(shadow.stats.translations_resolved, 1);
    assert_eq!(shadow.stats.fast_path_hits, 0);

    // 2nd resolution: Fast-path TLB hit!
    let trans2 = shadow.resolve_translation(gpa).unwrap();
    assert_eq!(trans2.host_pa, hpa);
    assert_eq!(shadow.stats.fast_path_hits, 1);

    // Invalidate single address -> subsequent resolution should re-walk or hit Shadow table
    shadow.invalidate_tlb(gpa);
    let trans3 = shadow.resolve_translation(gpa).unwrap();
    assert_eq!(trans3.host_pa, hpa);

    // Flush all -> TLB and Shadow table cleared
    shadow.flush_tlb();
    let trans4 = shadow.resolve_translation(gpa).unwrap();
    assert_eq!(trans4.host_pa, hpa);
    assert_eq!(shadow.stats.translations_resolved, 3);
}

#[test]
fn test_x86_security_isolation_and_smm_protection() {
    let l1_base = 0x1000_0000u64;
    let l1_limit = 0x2000_0000u64;
    let hyp_base = 0x3000_0000u64;
    let hyp_limit = 0x3100_0000u64;

    let mut shadow = ShadowEptContext::new(l1_base, l1_limit, hyp_base, hyp_limit);

    // 1. Attempt access outside guest L1 partition: [L1_BASE..L1_LIMIT)
    let outside_hpa = 0x2500_0000u64;
    shadow
        .map_l0_page(
            l1_base,
            outside_hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            l1_base,
            l1_base,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

    let iso_fault = shadow.resolve_translation(l1_base).unwrap_err();
    assert!(matches!(iso_fault, VirtFault::IsolationViolation { .. }));

    // 2. Attempt access to Hypervisor private memory: [HYP_BASE..HYP_LIMIT)
    let hyp_hpa = hyp_base + 0x1000;
    let gpa_attack = l1_base + 0x1000;
    shadow
        .map_l0_page(
            gpa_attack,
            hyp_hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            gpa_attack,
            gpa_attack,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

    let hyp_fault = shadow.resolve_translation(gpa_attack).unwrap_err();
    assert!(matches!(
        hyp_fault,
        VirtFault::HypervisorProtectedMemoryAccess { .. }
    ));

    // 3. Attempt access to SMM range (0xA0000..0xC0000)
    let smm_hpa = 0xA8000u64;
    let gpa_smm = l1_base + 0x2000;
    shadow
        .map_l0_page(
            gpa_smm,
            smm_hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            gpa_smm,
            gpa_smm,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

    let smm_fault = shadow.resolve_translation(gpa_smm).unwrap_err();
    assert!(matches!(
        smm_fault,
        VirtFault::HypervisorProtectedMemoryAccess { .. }
    ));
}

#[test]
fn test_x86_formal_itp_audit_of_live_context() {
    let mut shadow = ShadowEptContext::new(
        DEFAULT_X86_L1_BASE_PA,
        DEFAULT_X86_L1_BASE_PA + 0x1000_0000,
        X86_L0_HYP_PRIVATE_BASE,
        X86_L0_HYP_PRIVATE_LIMIT,
    );

    let gpa1 = DEFAULT_X86_L1_BASE_PA + 0x1000;
    let gpa2 = DEFAULT_X86_L1_BASE_PA + 0x2000;

    shadow
        .map_l0_page(
            gpa1,
            gpa1,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            gpa1,
            gpa1,
            MemoryPermissions::READ_ONLY,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

    shadow
        .map_l0_page(
            gpa2,
            gpa2,
            MemoryPermissions::READ_ONLY,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    shadow
        .map_l1_page(
            gpa2,
            gpa2,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

    shadow.resolve_translation(gpa1).unwrap();
    shadow.resolve_translation(gpa2).unwrap();

    let l1_table_frame = DEFAULT_X86_L1_BASE_PA + 0x8000;
    shadow
        .register_and_protect_l1_table(l1_table_frame)
        .unwrap();

    // Run full formal verification and live runtime audit
    let (report, verdict) = verify_and_audit_all_x86(&shadow, &[gpa1, gpa2])
        .expect("Full ITP verification and audit should succeed");

    assert_eq!(report.total_theorems, 6);
    assert_eq!(report.passed_theorems, 6);
    assert!(verdict.is_isolated);
    assert!(verdict.is_monotonic);
    assert!(verdict.is_write_protected);
    assert_eq!(verdict.checked_translations, 2);
    assert!(verdict.violations.is_empty());

    // Verify intentional security violation detection:
    // Adversarial manual tampering of the shadow EPT table directly (bypassing resolve_translation)
    // Installing a WRITABLE mapping for gpa1 when L1 is READ_ONLY!
    shadow
        .shadow_ept_table
        .map_page(
            gpa1,
            gpa1,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    let bad_verdict = audit_x86_shadow_context_against_proofs(&shadow, &[gpa1]).unwrap();
    assert!(
        !bad_verdict.is_monotonic,
        "Tampered permission must be flagged by Theorem 3"
    );
    assert!(!bad_verdict.violations.is_empty());
}

#[test]
fn test_virt_architecture_agnostic_polymorphism() {
    // 1. Polymorphic GuestVirtualMachine trait objects
    let mut arm_vm: Box<dyn GuestVirtualMachine> =
        Box::new(LinuxVirtualMachine::new(64 * 1024 * 1024));
    let mut x86_vm: Box<dyn GuestVirtualMachine> =
        Box::new(X86LinuxVirtualMachine::new(64 * 1024 * 1024));

    arm_vm
        .setup_memory_mappings()
        .expect("ARM VM setup should succeed");
    x86_vm
        .setup_memory_mappings()
        .expect("x86 VM setup should succeed");

    assert!(!arm_vm.is_nested_l2_active());
    assert!(!x86_vm.is_nested_l2_active());

    // 2. Polymorphic ShadowContext trait objects
    let mut arm_shadow: Box<dyn ShadowContext> = Box::new(hr_os::arm_nv::ShadowStage2Context::new(
        ARM_L1_BASE,
        ARM_L1_BASE + 0x1000_0000,
        hr_os::arm_nv::L0_HYP_PRIVATE_BASE,
        hr_os::arm_nv::L0_HYP_PRIVATE_LIMIT,
    ));

    let mut x86_shadow: Box<dyn ShadowContext> = Box::new(ShadowEptContext::new(
        DEFAULT_X86_L1_BASE_PA,
        DEFAULT_X86_L1_BASE_PA + 0x1000_0000,
        X86_L0_HYP_PRIVATE_BASE,
        X86_L0_HYP_PRIVATE_LIMIT,
    ));

    let arm_frame = ARM_L1_BASE + 0x4000;
    let x86_frame = DEFAULT_X86_L1_BASE_PA + 0x4000;

    arm_shadow.register_and_protect_l1_table(arm_frame).unwrap();
    x86_shadow.register_and_protect_l1_table(x86_frame).unwrap();

    assert!(arm_shadow.is_l1_table_protected(arm_frame));
    assert!(x86_shadow.is_l1_table_protected(x86_frame));

    arm_shadow.flush_tlb();
    x86_shadow.flush_tlb();
}

#[test]
fn test_x86_nv_hr_file_tokenizes_and_parses() {
    let source = include_str!("../boot/src/kernel/x86_nv.hr");
    let tokens = hr_lang::lexer::tokenize(source).expect("tokenize x86_nv.hr");
    assert!(!tokens.is_empty(), "Tokens must not be empty");
    let ast = hr_lang::parser::parse(tokens).expect("parse x86_nv.hr");
    assert!(!ast.items.is_empty(), "AST items must not be empty");
}

#[test]
fn test_x86_nv_hr_evaluation() {
    use std::{cell::RefCell, collections::HashMap};

    use hr_lang::{
        interpreter::{env::Env, interpret_with_env, value::Value},
        lexer::tokenize,
        parser::parse,
        stdlib::rust_bridge,
    };

    thread_local! {
        static X86_NV_SIM_MEM: RefCell<HashMap<i64, i64>> = RefCell::new(HashMap::new());
    }

    rust_bridge::register("hr_memory_write_u64", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            X86_NV_SIM_MEM.with(|m| m.borrow_mut().insert(*addr, *val));
            Ok(Value::Int(0))
        } else {
            Err("hr_memory_write_u64 expects (int, int)".to_string())
        }
    });

    rust_bridge::register("hr_memory_read_u64", move |args: Vec<Value>| {
        if let Value::Int(addr) = &args[0] {
            let val = X86_NV_SIM_MEM.with(|m| m.borrow().get(addr).map_or(0, |&v| v));
            Ok(Value::Int(val))
        } else {
            Err("hr_memory_read_u64 expects (int)".to_string())
        }
    });

    let constants_src = include_str!("../boot/src/kernel/constants.hr");
    let x86_nv_src = include_str!("../boot/src/kernel/x86_nv.hr");
    let cleaned_x86_nv = x86_nv_src.replace("tax kernel's constants >_<", "");

    let test_harness = format!(
        "{constants_src}\n{cleaned_x86_nv}\n\n        cook test_x86_harness_entry || ~> d-_-b {{uwu}}\n\n            x86_nv_init // >_<\n\n            x86_nv_register_l1_table 1073745920 // >_<\n\n            fr d-_-b prot ~> x86_nv_is_l1_table_protected 1073745920 // >_<\n\n            cooked prot >_<\n\n        {{owo}}\n\n        test_x86_harness_entry // >_<\n"
    );

    let tokens = tokenize(&test_harness).expect("tokenize combined x86_nv");
    let program = parse(tokens).expect("parse combined x86_nv");
    let mut env = Env::new();
    let res = interpret_with_env(&program, &mut env).expect("interpret x86_nv");
    assert!(
        matches!(res, Value::Int(1)),
        "L1 table must be protected and return 1, got {:?}",
        res
    );
}

#[test]
fn test_ept_quota_reclamation_on_block_overwrite() {
    let mut table = EptRadixTable::new(64);
    assert_eq!(table.allocated_tables(), 1); // root table

    // Map a single 4KB page at 0x4000_0000 -> allocates PML4(root), PDPT(+1), PD(+1), PT(+1) = 4 tables
    let gpa = 0x4000_0000u64;
    table
        .map_page(
            gpa,
            gpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    assert_eq!(table.allocated_tables(), 4);

    // Overwrite the same 2MB region with a 2MB Block mapping
    // This should displace the Level 1 PT table and reclaim its quota (allocated_tables drops from 4 to 3)
    table
        .map_block_2m(
            gpa,
            gpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    assert_eq!(
        table.allocated_tables(),
        3,
        "Displaced L1 PT table must be reclaimed on 2MB block overwrite"
    );

    // Re-verify translation resolves to the block mapping
    let desc = table.lookup(gpa).expect("lookup 2MB block");
    assert_eq!(desc.output_address(), gpa);

    // Overwrite the 1GB region with a 1GB Block mapping
    // This should displace the Level 2 PD table and reclaim its quota (allocated_tables drops from 3 to 2)
    table
        .map_block_1g(
            gpa,
            gpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    assert_eq!(
        table.allocated_tables(),
        2,
        "Displaced L2 PD table must be reclaimed on 1GB block overwrite"
    );

    // Clear all resets back to root
    table.clear_all();
    assert_eq!(table.allocated_tables(), 1);
}
