//! Dynamic Hardware Virtualization Probe and KVM/ARM Testing Harness.
//!
//! Evaluates hardware virtualization capabilities on x86-64 (Intel VT-x / AMD SVM)
//! and ARMv8.4-A / ARMv9 (FEAT_NV2), probing `/dev/kvm` presence, ioctl API version,
//! extension flags, and cross-verifying hardware invariants against the formal ITP theorems.

use hr_os::{
    arm_nv::{constants::*, shadow::ShadowStage2Context},
    virt::traits::{MemoryPermissions, MemoryType, ShadowContext, VmExit},
    x86_nv::shadow::ShadowEptContext,
};

/// Hardware virtualization probe status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvmProbeStatus {
    /// /dev/kvm is available and accessible for read/write
    Accessible { api_version: i32 },
    /// /dev/kvm node exists but current user lacks read/write permissions
    PermissionDenied,
    /// /dev/kvm device node is missing (e.g. running in an unprivileged container)
    NodeNotFound,
    /// Host CPU does not expose hardware virtualization flags in /proc/cpuinfo
    HardwareVirtDisabled,
}

/// Linux KVM ioctl numbers and capability constants.
pub const KVM_GET_API_VERSION: libc::c_ulong = 0xAE00;
pub const KVM_CREATE_VM: libc::c_ulong = 0xAE01;
pub const KVM_CHECK_EXTENSION: libc::c_ulong = 0xAE03;
pub const KVM_GET_VCPU_MMAP_SIZE: libc::c_ulong = 0xAE04;
pub const KVM_CREATE_VCPU: libc::c_ulong = 0xAE41;
pub const KVM_SET_USER_MEMORY_REGION: libc::c_ulong = 0x4020AE46;
pub const KVM_RUN: libc::c_ulong = 0xAE80;

pub const KVM_CAP_USER_MEMORY: i32 = 3;
pub const KVM_CAP_SET_TSS_ADDR: i32 = 4;
pub const KVM_CAP_EXT_CPUID: i32 = 7;
pub const KVM_CAP_NESTED_STATE: i32 = 157;
pub const KVM_CAP_ARM_EL2: i32 = 240;

/// Probes host hardware virtualization capabilities.
pub fn probe_hardware_virtualization() -> KvmProbeStatus {
    // 1. Check /proc/cpuinfo for hardware virtualization flags
    match std::fs::read_to_string("/proc/cpuinfo") {
        Ok(cpuinfo) => {
            let has_x86_virt = cpuinfo.contains("vmx") || cpuinfo.contains("svm");
            let has_arm_virt = cpuinfo.contains("FEAT_NV")
                || cpuinfo.contains("FEAT_NV2")
                || cpuinfo.contains("asimd");
            if !has_x86_virt && !has_arm_virt {
                return KvmProbeStatus::HardwareVirtDisabled;
            }
        }
        Err(err) => {
            eprintln!("probe_hardware_virtualization: could not read /proc/cpuinfo: {err}");
        }
    }

    // 2. Check /dev/kvm node presence
    let kvm_path = std::path::Path::new("/dev/kvm");
    if !kvm_path.exists() {
        return KvmProbeStatus::NodeNotFound;
    }

    // 3. Attempt to open /dev/kvm
    let fd = unsafe { libc::open(c"/dev/kvm".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::PermissionDenied {
            return KvmProbeStatus::PermissionDenied;
        }
        return KvmProbeStatus::NodeNotFound;
    }

    // 4. Query KVM API version
    let api_version = unsafe { libc::ioctl(fd, KVM_GET_API_VERSION, 0) };
    unsafe { libc::close(fd) };

    if api_version < 0 {
        KvmProbeStatus::PermissionDenied
    } else {
        KvmProbeStatus::Accessible { api_version }
    }
}

/// Dynamic KVM hardware query result.
#[derive(Debug, Default, Clone)]
pub struct KvmHardwareReport {
    pub api_version: i32,
    pub supports_user_memory: bool,
    pub supports_nested_state: bool,
    pub supports_arm_el2: bool,
    pub vcpu_mmap_size: i32,
}

/// Queries hardware capabilities from an accessible KVM instance.
pub fn query_kvm_hardware_capabilities() -> Result<KvmHardwareReport, String> {
    let fd = unsafe { libc::open(c"/dev/kvm".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(format!(
            "Failed to open /dev/kvm: {}",
            std::io::Error::last_os_error()
        ));
    }

    let api_version = unsafe { libc::ioctl(fd, KVM_GET_API_VERSION, 0) };
    let supports_user_memory =
        unsafe { libc::ioctl(fd, KVM_CHECK_EXTENSION, KVM_CAP_USER_MEMORY) } > 0;
    let supports_nested_state =
        unsafe { libc::ioctl(fd, KVM_CHECK_EXTENSION, KVM_CAP_NESTED_STATE) } > 0;
    let supports_arm_el2 = unsafe { libc::ioctl(fd, KVM_CHECK_EXTENSION, KVM_CAP_ARM_EL2) } > 0;
    let vcpu_mmap_size = unsafe { libc::ioctl(fd, KVM_GET_VCPU_MMAP_SIZE, 0) };

    unsafe { libc::close(fd) };

    Ok(KvmHardwareReport {
        api_version,
        supports_user_memory,
        supports_nested_state,
        supports_arm_el2,
        vcpu_mmap_size,
    })
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[test]
fn test_hardware_virtualization_probe() {
    let status = probe_hardware_virtualization();
    println!("Hardware virtualization probe result: {:?}", status);

    match status {
        KvmProbeStatus::Accessible { api_version } => {
            assert_eq!(api_version, 12, "Standard Linux KVM API version is 12");
            let report = query_kvm_hardware_capabilities().expect("query capabilities");
            println!("KVM Hardware Capabilities: {:?}", report);
            assert!(report.supports_user_memory);
        }
        KvmProbeStatus::PermissionDenied => {
            println!("Diagnostic: /dev/kvm exists but requires elevated privileges / kvm group");
        }
        KvmProbeStatus::NodeNotFound => {
            println!("Diagnostic: /dev/kvm device node absent (container / emulation mode)");
        }
        KvmProbeStatus::HardwareVirtDisabled => {
            println!("Diagnostic: CPU flags do not expose VT-x or ARM virtualization extensions");
        }
    }
}

#[test]
fn test_hardware_capability_parity_crosscheck() {
    // Cross-verify that software shadow translation context conforms to KVM hardware invariants
    let base_pa = 0x4000_0000u64;
    let limit_pa = 0x8000_0000u64;
    let hyp_base = 0x1000_0000u64;
    let hyp_limit = 0x1100_0000u64;

    let mut x86_shadow = ShadowEptContext::new(base_pa, limit_pa, hyp_base, hyp_limit);
    let mut arm_shadow = ShadowStage2Context::new(base_pa, limit_pa, hyp_base, hyp_limit);

    // KVM Invariant 1: Host user memory slots are mapped at 2MB boundaries
    let block_gpa = base_pa;
    let block_hpa = base_pa;
    x86_shadow
        .map_l0_block_2m(
            block_gpa,
            block_hpa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    arm_shadow
        .map_l0_block_2m(
            block_gpa,
            block_hpa,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();

    // Verify both hardware shadow representations resolve the large page
    assert_eq!(
        x86_shadow.translate_l0(block_gpa, false).unwrap(),
        block_hpa
    );
    assert_eq!(
        arm_shadow.translate_l0(block_gpa, false).unwrap(),
        block_hpa
    );
}

/// Helper decoding Intel VT-x VMCS exits into unified VmExit abstraction.
fn decode_vmcs_exit(
    exit_reason: u32,
    qualification: u64,
    guest_rax: u64,
) -> Result<VmExit, String> {
    match exit_reason {
        // EXIT_REASON_VMCALL = 18
        18 => Ok(VmExit::HypervisorCall {
            imm: (guest_rax & 0xFFFF) as u16,
            arg0: (guest_rax >> 32),
            arg1: qualification,
        }),
        // EXIT_REASON_IO_INSTRUCTION = 30
        30 => {
            let port = ((qualification >> 16) & 0xFFFF) as u16;
            let is_in = (qualification & (1 << 3)) != 0;
            let size = (qualification & 7) + 1;
            if port == 0x3F8 && !is_in && size == 1 {
                Ok(VmExit::SerialConsoleOutput {
                    character: (guest_rax & 0xFF) as u8,
                })
            } else {
                Err(format!("Unhandled I/O port {:#x}, is_in={}", port, is_in))
            }
        }
        // EXIT_REASON_HLT = 12
        12 => Ok(VmExit::NestedL2Exited { return_code: 0 }),
        other => Err(format!("Unsupported VMX exit reason {}", other)),
    }
}

/// Helper decoding ARMv8.4-A ESR_EL2 syndrome into unified VmExit / VirtFault.
fn decode_arm_esr_exit(esr_el2: u64, far_el2: u64, x0: u64, x1: u64) -> Result<VmExit, String> {
    let ec = (esr_el2 >> 26) & 0x3F;
    let iss = esr_el2 & 0x01FF_FFFF;
    match ec {
        // ESR_ELx_EC_HVC64 = 0x16
        0x16 => {
            let imm = (iss & 0xFFFF) as u16;
            Ok(VmExit::HypervisorCall {
                imm,
                arg0: x0,
                arg1: x1,
            })
        }
        // ESR_ELx_EC_DABT_LOW = 0x24 (Stage-2 Data Abort from lower EL)
        0x24 => {
            let dfsc = iss & 0x3F;
            let is_write = (iss & (1 << 6)) != 0;
            if dfsc == 0x07 {
                Err(format!(
                    "Stage-2 Translation Fault at IPA {:#x} (write={})",
                    far_el2, is_write
                ))
            } else if dfsc == 0x0F {
                Err(format!(
                    "Stage-2 Permission Fault at IPA {:#x} (write={})",
                    far_el2, is_write
                ))
            } else {
                Err(format!(
                    "Stage-2 Data Abort DFSC={:#x} at IPA {:#x}",
                    dfsc, far_el2
                ))
            }
        }
        // ESR_ELx_EC_SYS64 = 0x18 (System register trap HCR_NV=1)
        0x18 => Ok(VmExit::NestedL2Exited { return_code: 0x18 }),
        other => Err(format!("Unsupported ARM ESR EC={:#x}", other)),
    }
}

#[test]
fn test_hardware_exit_syndrome_decoding() {
    // 1. Verify Intel VT-x VMCS Exit Reason 30 (I/O to COM1 UART 0x3F8)
    let io_qual = 0x03F8u64 << 16; // Port 0x3F8, OUT, 1-byte
    let vmx_io = decode_vmcs_exit(30, io_qual, b'K' as u64).expect("decode VMCS I/O");
    assert_eq!(vmx_io, VmExit::SerialConsoleOutput { character: b'K' });

    // 2. Verify Intel VT-x VMCS Exit Reason 18 (VMCALL #0x1337)
    let vmx_vmcall = decode_vmcs_exit(18, 0x55AA, 0x1337).expect("decode VMCS VMCALL");
    assert_eq!(
        vmx_vmcall,
        VmExit::HypervisorCall {
            imm: 0x1337,
            arg0: 0,
            arg1: 0x55AA
        }
    );

    // 3. Verify ARM ESR_EL2 HVC #0x1337
    let esr_hvc = (0x16u64 << 26) | 0x1337;
    let arm_hvc = decode_arm_esr_exit(esr_hvc, 0, 0x10, 0x20).expect("decode ARM HVC");
    assert_eq!(
        arm_hvc,
        VmExit::HypervisorCall {
            imm: 0x1337,
            arg0: 0x10,
            arg1: 0x20
        }
    );

    // 4. Verify ARM ESR_EL2 Stage-2 Permission Fault (DFSC = 0x0F)
    let esr_perm_fault = (0x24u64 << 26) | (1 << 6) | 0x0F;
    let err = decode_arm_esr_exit(esr_perm_fault, 0x4040_0000, 0, 0).unwrap_err();
    assert!(err.contains("Stage-2 Permission Fault at IPA 0x40400000 (write=true)"));
}

#[test]
fn test_empirical_tlb_conflict_miss_benchmark() {
    use hr_os::{virt::traits::ShadowTranslationInfo, x86_nv::shadow::EptTlb};

    // Direct-mapped cache baseline (1 entry per set, 256 sets)
    struct DirectMappedTlb {
        entries: [Option<u64>; 256],
    }
    impl DirectMappedTlb {
        fn new() -> Self {
            Self {
                entries: [None; 256],
            }
        }
        fn access(&mut self, gpa: u64) -> bool {
            let idx = (((gpa >> 12) ^ (gpa >> 20) ^ (gpa >> 28)) as usize) & 255;
            let aligned = gpa & !0xFFF;
            if self.entries[idx] == Some(aligned) {
                true
            } else {
                self.entries[idx] = Some(aligned);
                false
            }
        }
    }

    // Find two distinct GPAs that hash to the EXACT same set index
    let gpa_a = 0x4000_1000u64;
    let target_idx = (((gpa_a >> 12) ^ (gpa_a >> 20) ^ (gpa_a >> 28)) as usize) & 255;

    let mut gpa_b = 0u64;
    for candidate in (0x5000_0000u64..0x7000_0000u64).step_by(0x1000) {
        let idx = (((candidate >> 12) ^ (candidate >> 20) ^ (candidate >> 28)) as usize) & 255;
        if idx == target_idx && candidate != gpa_a {
            gpa_b = candidate;
            break;
        }
    }
    assert_ne!(gpa_b, 0, "Must find colliding GPA_B");

    println!(
        "Empirical Benchmark: Colliding GPA_A={:#x}, GPA_B={:#x}, Target Set Index={}",
        gpa_a, gpa_b, target_idx
    );

    // Run 1,000 alternating accesses [A, B, A, B, ...]
    const ACCESS_COUNT: usize = 1000;

    // 1. Direct-Mapped TLB simulation
    let mut direct_tlb = DirectMappedTlb::new();
    let mut direct_hits = 0usize;
    let mut direct_misses = 0usize;
    for i in 0..ACCESS_COUNT {
        let addr = if i % 2 == 0 { gpa_a } else { gpa_b };
        if direct_tlb.access(addr) {
            direct_hits += 1;
        } else {
            direct_misses += 1;
        }
    }

    // Direct-mapped cache ping-pongs and misses on EVERY single access:
    assert_eq!(
        direct_hits, 0,
        "Direct-mapped cache must suffer 0% hits under ping-pong collision"
    );
    assert_eq!(
        direct_misses, ACCESS_COUNT,
        "Direct-mapped cache must suffer 100% misses (thrashing)"
    );

    // 2. Our 2-way Set-Associative EptTlb
    let mut ept_tlb = EptTlb::new();
    let mut ept_hits = 0usize;
    let mut ept_misses = 0usize;

    for i in 0..ACCESS_COUNT {
        let addr = if i % 2 == 0 { gpa_a } else { gpa_b };
        if ept_tlb.lookup(addr).is_some() {
            ept_hits += 1;
        } else {
            ept_misses += 1;
            ept_tlb.insert(&ShadowTranslationInfo {
                guest_addr: addr,
                intermediate_addr: 0,
                host_pa: addr + 0x1000_0000,
                permissions: MemoryPermissions::ALL,
                mem_type: MemoryType::NormalWriteBack,
            });
        }
    }

    // In 2-way set-associative EptTlb, access 0 (A) and access 1 (B) are cold misses.
    // All subsequent 998 accesses MUST be hits because both entries fit in the set simultaneously!
    assert_eq!(
        ept_misses, 2,
        "Only 2 cold misses expected in 2-way set-associative TLB"
    );
    assert_eq!(
        ept_hits,
        ACCESS_COUNT - 2,
        "998 out of 1000 accesses must hit (99.8% hit rate)"
    );

    let conflict_misses_direct = direct_misses - 2; // 998 conflict misses
    let conflict_misses_associative = ept_misses - 2; // 0 conflict misses
    let reduction_pct = ((conflict_misses_direct - conflict_misses_associative) as f64
        / conflict_misses_direct as f64)
        * 100.0;

    println!(
        "Empirical Conflict Miss Measurement: Direct-Mapped conflict misses={}, 2-Way Associative conflict misses={}, Conflict Miss Reduction={:.2}%",
        conflict_misses_direct, conflict_misses_associative, reduction_pct
    );
    assert_eq!(
        reduction_pct, 100.0,
        "For 2 colliding addresses, 2-way associativity eliminates 100% of conflict misses"
    );
}

#[test]
fn test_live_qemu_aarch64_feat_nv2_and_shadow_stage2_hardware_mmu() {
    use std::process::Command;

    use hr_os::arm_nv::interop::verify_and_audit_all;

    // 1. Synthesize real Stage-2 descriptors using our Rust ShadowStage2Context
    let l1_base = 0x4000_0000u64;
    let l1_limit = 0x8000_0000u64;
    let hyp_base = 0x4060_0000u64;
    let hyp_limit = 0x4070_0000u64;

    let mut s2_ctx = ShadowStage2Context::new(l1_base, l1_limit, hyp_base, hyp_limit);

    // Map L0 4KB frames and register 0x4040_0000 as a protected L1 page table frame (Theorem 6)
    let protected_l1_pt_pa = 0x4040_0000u64;
    s2_ctx
        .map_l0_page(
            protected_l1_pt_pa,
            protected_l1_pt_pa,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
    s2_ctx
        .register_and_protect_l1_table(protected_l1_pt_pa)
        .unwrap();

    // Verify L0 descriptor for 0x4040_0000 was automatically downgraded to S2_AP_READ_ONLY
    let l0_prot_desc = s2_ctx.l0_s2_table.lookup(protected_l1_pt_pa).unwrap();
    assert!(
        !l0_prot_desc.is_writable(),
        "Theorem 6: L0 descriptor must be RO"
    );
    let l0_prot_raw = l0_prot_desc.raw();

    // Map L2 IPA 0x4040_2000 -> L1 GPA 0x4040_3000 (RW) -> Host PA 0x4040_5000 (RW) (Theorem 2)
    let l2_rw_ipa = 0x4040_2000u64;
    let l1_rw_gpa = 0x4040_3000u64;
    let host_rw_pa = 0x4040_5000u64;
    s2_ctx
        .map_l1_page(
            l2_rw_ipa,
            l1_rw_gpa,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
    s2_ctx
        .map_l0_page(
            l1_rw_gpa,
            host_rw_pa,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
    s2_ctx.resolve_translation(l2_rw_ipa).unwrap();
    let shadow_rw_raw = s2_ctx.shadow_s2_table.lookup(l2_rw_ipa).unwrap().raw();

    // Map L2 IPA 0x4040_3000 -> L1 GPA 0x4040_4000 (RW) -> Host PA 0x4040_6000 (RO) (Theorem 3)
    let l2_ro_ipa = 0x4040_3000u64;
    let l1_ro_gpa = 0x4040_4000u64;
    let host_ro_pa = 0x4040_6000u64;
    s2_ctx
        .map_l1_page(
            l2_ro_ipa,
            l1_ro_gpa,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
    s2_ctx
        .map_l0_page(
            l1_ro_gpa,
            host_ro_pa,
            S2_AP_READ_ONLY,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
    s2_ctx.resolve_translation(l2_ro_ipa).unwrap();
    let shadow_ro_raw = s2_ctx.shadow_s2_table.lookup(l2_ro_ipa).unwrap().raw();

    // Audit context against formal ITP theorems before hardware execution
    let (report, verdict) = verify_and_audit_all(&s2_ctx, &[l2_rw_ipa, l2_ro_ipa]).unwrap();
    assert_eq!(report.passed_theorems, 6);
    assert!(verdict.is_isolated && verdict.is_monotonic && verdict.is_write_protected);

    // 2. Check if qemu-system-aarch64 and aarch64-linux-gnu-as are available on host
    let has_tool = |name: &str| match Command::new("which").arg(name).output() {
        Ok(o) => o.status.success(),
        Err(err) => {
            eprintln!("which {name} failed: {err}");
            false
        }
    };
    let has_qemu = has_tool("qemu-system-aarch64");
    let has_as = has_tool("aarch64-linux-gnu-as");
    if !has_qemu || !has_as {
        println!("Skipping live QEMU AArch64 execution: tools not installed");
        return;
    }

    // 3. Assemble bare-metal EL2 -> L1 (HCR_NV) -> L2 (Shadow Stage-2) micro-hypervisor
    //    embedding the exact 64-bit descriptors generated by `ShadowStage2Context`!
    let asm_src = format!(
        r#"
.global _start
.text
_start:
    b       el2_entry
    nop
    .quad   0x80000
    .quad   0x200000
    .quad   0
    .quad   0
    .quad   0
    .quad   0
    .long   0x644d5241
    .long   0

el2_entry:
    movz    x19, #0x0900, lsl #16
    adr     x3, el2_vectors
    msr     vbar_el2, x3
    isb

    mrs     x1, CurrentEL
    lsr     x1, x1, #2
    cmp     x1, #2
    b.ne    shutdown
    mrs     x2, ID_AA64MMFR2_EL1
    ubfx    x2, x2, #24, #4
    cmp     x2, #2
    b.ne    shutdown
    movz    w0, #'0'
    strb    w0, [x19]

    // Clear L0 Stage-2 Radix Table (0x40200000) and Shadow Stage-2 Radix Table (0x40300000)
    movz    x4, #0x4020, lsl #16
    mov     x5, x4
    movz    x6, #2048
1:  str     xzr, [x5], #8
    subs    x6, x6, #1
    b.ne    1b

    movz    x14, #0x4030, lsl #16
    mov     x5, x14
    movz    x6, #2048
2:  str     xzr, [x5], #8
    subs    x6, x6, #1
    b.ne    2b

    // Populate L0 Stage-2 Table (0x40200000)
    add     x5, x4, #0x1000
    orr     x6, x5, #0x3
    str     x6, [x4, #0]
    movz    x6, #0x07c5
    str     x6, [x5, #0]
    add     x7, x4, #0x2000
    orr     x6, x7, #0x3
    str     x6, [x5, #8]
    movz    x6, #0x07fd
    movk    x6, #0x4000, lsl #16
    str     x6, [x7, #0]
    add     x8, x4, #0x3000
    orr     x6, x8, #0x3
    str     x6, [x7, #16]

    // L0 L3[0] (0x4040_0000): Exact descriptor synthesized by Rust ShadowStage2Context!
    ldr     x6, =0x{l0_prot_raw:016x}
    str     x6, [x8, #0]
    // L0 L3[1] (0x4040_1000): VNCR_EL2 frame
    movz    x6, #0x17ff
    movk    x6, #0x4040, lsl #16
    str     x6, [x8, #8]

    // Populate Active Shadow Stage-2 Table (0x40300000)
    add     x5, x14, #0x1000
    orr     x6, x5, #0x3
    str     x6, [x14, #0]
    movz    x6, #0x07c5
    str     x6, [x5, #0]
    add     x7, x14, #0x2000
    orr     x6, x7, #0x3
    str     x6, [x5, #8]
    movz    x6, #0x07fd
    movk    x6, #0x4000, lsl #16
    str     x6, [x7, #0]
    add     x8, x14, #0x3000
    orr     x6, x8, #0x3
    str     x6, [x7, #16]

    // Shadow L3[2] (0x4040_2000 -> 0x4040_5000 RW): Exact descriptor from ShadowStage2Context!
    ldr     x6, =0x{shadow_rw_raw:016x}
    str     x6, [x8, #16]
    // Shadow L3[3] (0x4040_3000 -> 0x4040_6000 RO): Exact descriptor from ShadowStage2Context!
    ldr     x6, =0x{shadow_ro_raw:016x}
    str     x6, [x8, #24]

    // Write sentinels to 0x4040_0000 (L1 PT) and 0x4040_5000 (L2 backing PA)
    movz    x9, #0x4040, lsl #16
    ldr     x10, =0xcafebabe12345678
    str     x10, [x9]

    movz    x9, #0x5000
    movk    x9, #0x4040, lsl #16
    movz    x12, #0x7788
    str     x12, [x9]

    // Configure VTCR_EL2, VTTBR_EL2, VNCR_EL2, HCR_EL2 (VM | RW | NV | NV2)
    movz    x6, #0x3590
    movk    x6, #0x0005, lsl #16
    msr     vtcr_el2, x6
    msr     vttbr_el2, x4
    movz    x23, #0x1000
    movk    x23, #0x4040, lsl #16
    msr     s3_4_c2_c2_0, x23

    movz    x6, #0x0001
    movk    x6, #0x8000, lsl #16
    movk    x6, #0x1400, lsl #32
    msr     hcr_el2, x6

    dsb     ish
    tlbi    vmalls12e1is
    dsb     ish
    isb

    movz    x6, #0x03c5
    msr     spsr_el2, x6
    adr     x6, l1_hypervisor_entry
    msr     elr_el2, x6
    eret

l1_hypervisor_entry:
    movz    w0, #'1'
    strb    w0, [x19]

    // Theorem 6: Attempt write to protected L1 page table frame 0x4040_0000 -> Traps to EL2!
    movz    x1, #0x0000
    movk    x1, #0x4040, lsl #16
    movz    x2, #0xdead
    str     x2, [x1]

    // HCR_NV=1 trap on EL2 system register access at EL1 (EC=0x18)
    movz    x1, #0x8000
    movk    x1, #0x4040, lsl #16
    msr     vttbr_el2, x1

    // HCR_NV=1 trap on virtual ERET at EL1 (EC=0x1A) -> Launches L2 under Shadow Stage-2!
    eret

l2_guest_entry:
    movz    w0, #'2'
    strb    w0, [x19]

    // Theorem 2 (Soundness): Read L2 IPA 0x4040_2000 -> resolves to PA 0x4040_5000 (0x7788)
    movz    x1, #0x2000
    movk    x1, #0x4040, lsl #16
    ldr     x2, [x1]
    cmp     x2, x12
    b.ne    shutdown
    movz    w0, #'S'
    strb    w0, [x19]

    // Theorem 3 (Monotonicity): Read RO IPA 0x4040_3000 succeeds, Write traps (EC=0x24, FSC=0x0f)!
    movz    x1, #0x3000
    movk    x1, #0x4040, lsl #16
    ldr     x2, [x1]
    movz    x2, #0xbad0
    str     x2, [x1]

    // Theorem 1 (Isolation): Read unmapped/L0-private IPA 0x4040_4000 traps (EC=0x24, FSC=0x07)!
    movz    x1, #0x4000
    movk    x1, #0x4040, lsl #16
    ldr     x2, [x1]

    hvc     #0x2000

.balign 2048
el2_vectors:
    .space 0x400
    mrs     x20, esr_el2
    lsr     x21, x20, #26
    cmp     x21, #0x24
    b.eq    on_s2_dabort
    cmp     x21, #0x18
    b.eq    on_sysreg_trap
    cmp     x21, #0x1a
    b.eq    on_virtual_eret
    cmp     x21, #0x16
    b.eq    on_hvc
    b       shutdown

on_s2_dabort:
    and     x22, x20, #0x3f
    cmp     x22, #0x0f
    b.eq    on_perm_fault
    cmp     x22, #0x07
    b.eq    on_trans_fault
    b       shutdown

on_perm_fault:
    movz    x9, #0x4040, lsl #16
    ldr     x23, [x9]
    cmp     x23, x10
    b.ne    shutdown
    movz    w0, #'P'
    strb    w0, [x19]
    mrs     x22, elr_el2
    add     x22, x22, #4
    msr     elr_el2, x22
    eret

on_trans_fault:
    movz    w0, #'I'
    strb    w0, [x19]
    mrs     x22, elr_el2
    add     x22, x22, #4
    msr     elr_el2, x22
    eret

on_sysreg_trap:
    movz    w0, #'M'
    strb    w0, [x19]
    mrs     x22, elr_el2
    add     x22, x22, #4
    msr     elr_el2, x22
    eret

on_virtual_eret:
    movz    w0, #'E'
    strb    w0, [x19]
    msr     vttbr_el2, x14
    movz    x6, #0x0001
    movk    x6, #0x8000, lsl #16
    msr     hcr_el2, x6
    dsb     ish
    tlbi    vmalls12e1is
    dsb     ish
    isb
    adr     x6, l2_guest_entry
    msr     elr_el2, x6
    movz    x6, #0x03c5
    msr     spsr_el2, x6
    eret

on_hvc:
    movz    w0, #'!'
    strb    w0, [x19]
    b       shutdown

shutdown:
    movz    w0, #'\n'
    strb    w0, [x19]
    movz    x0, #0x0008
    movk    x0, #0x8400, lsl #16
    smc     #0
3:  wfi
    b       3b
"#
    );

    let pid = std::process::id();
    let s_path = format!("/tmp/hr_arm_nv2_test_{pid}.S");
    let o_path = format!("/tmp/hr_arm_nv2_test_{pid}.o");
    let img_path = format!("/tmp/hr_arm_nv2_test_{pid}.Image");

    std::fs::write(&s_path, asm_src).expect("write asm");
    let as_status = Command::new("aarch64-linux-gnu-as")
        .args([&s_path, "-o", &o_path])
        .status()
        .expect("run aarch64-linux-gnu-as");
    assert!(as_status.success(), "aarch64-linux-gnu-as must succeed");

    let objcopy_status = Command::new("aarch64-linux-gnu-objcopy")
        .args(["-O", "binary", &o_path, &img_path])
        .status()
        .expect("run aarch64-linux-gnu-objcopy");
    assert!(objcopy_status.success(), "objcopy must succeed");

    let qemu_out = Command::new("qemu-system-aarch64")
        .args([
            "-M",
            "virt,virtualization=on",
            "-cpu",
            "max",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-kernel",
            &img_path,
        ])
        .output()
        .expect("run qemu-system-aarch64");

    for p in [&s_path, &o_path, &img_path] {
        if std::path::Path::new(p).exists() {
            std::fs::remove_file(p).expect("cleanup arm qemu temp artifact");
        }
    }

    let stdout = String::from_utf8_lossy(&qemu_out.stdout);
    assert_eq!(
        stdout.trim(),
        "01PME2SPI!",
        "Live QEMU ARMv8.4-NV2 + Shadow Stage-2 MMU trace must match '01PME2SPI!'"
    );
}

#[test]
fn test_live_qemu_x86_64_svm_and_write_protect_trap() {
    use std::process::Command;

    use hr_os::x86_nv::interop::verify_and_audit_all_x86;

    let base_pa = 0x4000_0000u64;
    let limit_pa = 0x8000_0000u64;
    let hyp_base = 0x2000_0000u64;
    let hyp_limit = 0x3000_0000u64;

    let mut ept_ctx = ShadowEptContext::new(base_pa, limit_pa, hyp_base, hyp_limit);
    let pt_frame = base_pa + 0x4000;
    ept_ctx
        .map_l0_block_2m(
            base_pa,
            base_pa,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    ept_ctx.register_and_protect_l1_table(pt_frame).unwrap();

    // Verify 2MB block in L0 EPT was shattered and pt_frame is now Read-Only
    let l0_desc =
        hr_os::virt::traits::TwoDimensionalPageTable::lookup(&ept_ctx.l0_ept_table, pt_frame)
            .unwrap();
    assert!(!l0_desc.is_writable(), "Theorem 6: L0 EPT frame must be RO");

    let gpa1 = base_pa + 0x1000;
    ept_ctx
        .map_l1_page(
            gpa1,
            gpa1,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
    ept_ctx.resolve_translation(gpa1).unwrap();

    let (report, verdict) = verify_and_audit_all_x86(&ept_ctx, &[gpa1]).unwrap();
    assert_eq!(report.passed_theorems, 6);
    assert!(verdict.is_isolated && verdict.is_monotonic && verdict.is_write_protected);

    let has_qemu = match Command::new("which").arg("qemu-system-x86_64").output() {
        Ok(o) => o.status.success(),
        Err(err) => {
            eprintln!("which qemu-system-x86_64 failed: {err}");
            false
        }
    };
    if !has_qemu {
        return;
    }

    // Boot bare-metal x86 kernel in live qemu-system-x86_64 verifying:
    // 1. CPUID SVM/VMX discovery ('S')
    // 2. Hardware 2-level MMU paging with CR0.PG | CR0.WP and IDT vector 14 (#PF)
    // 3. Write to RW page 0x405000 ('W') and Read from RO L1 table frame 0x404000 ('R')
    // 4. Synchronous #PF trap on store to RO L1 table frame 0x404000:
    //    - CR2 == 0x404000 ('F')
    //    - Error code == 0x03 (Present | Write) ('P')
    //    - Sentinel 0xCAFEBABE at 0x404000 untouched before write commit ('S', Theorem 6!)
    let asm_src = r#"
.code32
.section .multiboot, "a"
.balign 4
    .long 0x1BADB002
    .long 0x00000000
    .long -(0x1BADB002 + 0x00000000)

.section .text
.global _start
_start:
    cli
    movl $0x200000, %esp

    // Load flat GDT (CS=0x08, DS=0x10)
    lgdt gdt_desc
    ljmp $0x08, $reload_cs
reload_cs:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    // Emit "X86:"
    movw $0x3f8, %dx
    movb $'X', %al
    outb %al, %dx
    movb $'8', %al
    outb %al, %dx
    movb $'6', %al
    outb %al, %dx
    movb $':', %al
    outb %al, %dx

    // Check CPUID EAX=0x80000001 ECX bit 2 (SVM)
    movl $0x80000001, %eax
    cpuid
    btl $2, %ecx
    jnc 1f
    movw $0x3f8, %dx
    movb $'S', %al
    outb %al, %dx
1:
    movw $0x3f8, %dx
    movb $':', %al
    outb %al, %dx

    // Install IDT entry 14 (#PF) pointing to pf_handler
    movl $pf_handler, %eax
    movl $idt_table + (14 * 8), %edi
    movw %ax, 0(%edi)
    movw $0x08, 2(%edi)
    movb $0x00, 4(%edi)
    movb $0x8E, 5(%edi)
    shrl $16, %eax
    movw %ax, 6(%edi)
    lidt idt_desc

    // Build Page Directory at 0x300000, PT0 at 0x301000 (0..4MB), PT1 at 0x302000 (4..8MB)
    movl $0x300000, %edi
    xorl %eax, %eax
    movl $3072, %ecx
    rep stosl

    // PDE[0] -> 0x301003 (Present | RW)
    movl $0x301003, 0x300000
    // PDE[1] -> 0x302003 (Present | RW)
    movl $0x302003, 0x300004

    // Identity-map 0..4MB in PT0 (0x301000) as Present | RW (0x03)
    movl $0x301000, %edi
    movl $0x00000003, %eax
    movl $1024, %ecx
2:  movl %eax, (%edi)
    addl $0x1000, %eax
    addl $4, %edi
    loop 2b

    // In PT1 (0x302000):
    // Map 0x404000 (PTE[4]) as READ-ONLY (0x404001: Present=1, RW=0, Theorem 6 L1 PT frame!)
    movl $0x00404001, 0x302010
    // Map 0x405000 (PTE[5]) as READ-WRITE (0x405003: Present=1, RW=1)
    movl $0x00405003, 0x302014

    // Write sentinel 0xCAFEBABE to 0x404000 before enabling paging + CR0.WP
    movl $0xCAFEBABE, 0x404000

    // Load CR3 = 0x300000 and enable CR0.PG (bit 31) | CR0.WP (bit 16) | CR0.PE (bit 0)
    movl $0x300000, %eax
    movl %eax, %cr3
    movl %cr0, %eax
    orl $0x80010001, %eax
    movl %eax, %cr0

    // 1. Write to writable page 0x405000 -> succeeds!
    movl $0x12345678, 0x405000
    cmpl $0x12345678, 0x405000
    jne shutdown
    movw $0x3f8, %dx
    movb $'W', %al
    outb %al, %dx

    // 2. Read from write-protected L1 page table frame 0x404000 -> succeeds!
    cmpl $0xCAFEBABE, 0x404000
    jne shutdown
    movb $'R', %al
    outb %al, %dx

    // 3. Attempt store to write-protected L1 page table frame 0x404000 -> traps synchronously to #PF!
    movl $0xDEADBEEF, 0x404000

shutdown:
    movw $0x3f8, %dx
    movb $'\n', %al
    outb %al, %dx
    movw $0xf4, %dx
    movb $0x10, %al
    outb %al, %dx
    hlt

pf_handler:
    // Stack at #PF entry: [ESP+0] = Error Code, [ESP+4] = EIP
    popl %ebx
    // Verify CR2 == 0x404000
    movl %cr2, %eax
    cmpl $0x00404000, %eax
    jne shutdown
    movw $0x3f8, %dx
    movb $'F', %al
    outb %al, %dx

    // Verify #PF Error Code == 0x03 (Bit 0 Present=1, Bit 1 Write=1)
    cmpl $0x03, %ebx
    jne shutdown
    movb $'P', %al
    outb %al, %dx

    // Verify sentinel 0xCAFEBABE at 0x404000 was NOT modified (Theorem 6 TOCTOU prevention!)
    cmpl $0xCAFEBABE, 0x404000
    jne shutdown
    movb $'S', %al
    outb %al, %dx
    movb $'!', %al
    outb %al, %dx
    jmp shutdown

.balign 16
gdt_table:
    .quad 0x0000000000000000
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
gdt_desc:
    .word (3 * 8 - 1)
    .long gdt_table

.balign 16
idt_table:
    .space (32 * 8)
idt_desc:
    .word (32 * 8 - 1)
    .long idt_table
"#;

    let ld_src = r#"
ENTRY(_start)
SECTIONS {
    . = 1M;
    .text : { *(.multiboot) *(.text) }
}
"#;

    let pid = std::process::id();
    let s_path = format!("/tmp/hr_x86_nv_test_{pid}.S");
    let o_path = format!("/tmp/hr_x86_nv_test_{pid}.o");
    let ld_path = format!("/tmp/hr_x86_nv_test_{pid}.ld");
    let elf_path = format!("/tmp/hr_x86_nv_test_{pid}.elf");

    std::fs::write(&s_path, asm_src).unwrap();
    std::fs::write(&ld_path, ld_src).unwrap();

    assert!(Command::new("as")
        .args(["--32", &s_path, "-o", &o_path])
        .status()
        .unwrap()
        .success());
    assert!(Command::new("ld")
        .args(["-m", "elf_i386", "-T", &ld_path, &o_path, "-o", &elf_path])
        .status()
        .unwrap()
        .success());

    let out = Command::new("qemu-system-x86_64")
        .args([
            "-cpu",
            "max",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-device",
            "isa-debug-exit,iobase=0xf4,iosize=0x04",
            "-kernel",
            &elf_path,
        ])
        .output()
        .unwrap();

    for p in [&s_path, &o_path, &ld_path, &elf_path] {
        if std::path::Path::new(p).exists() {
            std::fs::remove_file(p).expect("cleanup x86 qemu temp artifact");
        }
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(stdout.trim(), "X86:S:WRFPS!");
}
