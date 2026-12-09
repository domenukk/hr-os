//! x86-64 VMX Architectural Registers and vCPU Context.

use super::constants::*;
use crate::virt::traits::HypervisorVcpu;

/// Secondary Processor-Based VM-Execution Controls bits.
pub const SECONDARY_EXEC_ENABLE_EPT: u32 = 1 << 1;
pub const SECONDARY_EXEC_UNRESTRICTED_GUEST: u32 = 1 << 7;
pub const SECONDARY_EXEC_ENABLE_INVPCID: u32 = 1 << 12;
pub const SECONDARY_EXEC_SHADOW_VMCS: u32 = 1 << 14;

/// x86-64 vCPU Architectural Register and VMCS Execution State.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86VcpuRegisters {
    // ── 64-bit General Purpose Registers ──
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,

    // ── Instruction Pointer & Flags ──
    pub rip: u64,
    pub rflags: u64,

    // ── Control Registers & MSRs ──
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub msr_efer: u64,

    // ── Extended Page Table Pointer (EPTP) ──
    pub eptp: u64,

    // ── VMCS Execution Controls ──
    pub pin_based_vm_exec_ctrl: u32,
    pub cpu_based_vm_exec_ctrl: u32,
    pub secondary_vm_exec_ctrl: u32,

    // ── VM Exit Syndrome Fields ──
    pub exit_reason: u32,
    pub exit_qualification: u64,
    pub guest_linear_address: u64,
    pub guest_physical_address: u64,
}

impl Default for X86VcpuRegisters {
    fn default() -> Self {
        Self::new()
    }
}

impl X86VcpuRegisters {
    /// Initialize x86-64 vCPU to power-on reset defaults.
    pub const fn new() -> Self {
        Self {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            rsp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: LINUX_X86_DEFAULT_ENTRY_64,
            rflags: 0x0002,  // Reserved bit 1 is always 1
            cr0: 0x80050033, // PG, WP, PE
            cr3: 0,
            cr4: 0x000006f0,      // PAE, OSFXSR, OSXMMEXCPT
            msr_efer: 0x00000d00, // LME, LMA, NXE
            eptp: EPTP_MEM_TYPE_WB | EPTP_WALK_LENGTH_4 | EPTP_ENABLE_AD,
            pin_based_vm_exec_ctrl: 0,
            cpu_based_vm_exec_ctrl: 0,
            secondary_vm_exec_ctrl: 0,
            exit_reason: 0,
            exit_qualification: 0,
            guest_linear_address: 0,
            guest_physical_address: 0,
        }
    }

    /// Read general-purpose register by standard x86 register index (0=RAX .. 15=R15).
    #[inline(always)]
    pub fn get_reg(&self, index: usize) -> u64 {
        match index {
            0 => self.rax,
            1 => self.rcx,
            2 => self.rdx,
            3 => self.rbx,
            4 => self.rsp,
            5 => self.rbp,
            6 => self.rsi,
            7 => self.rdi,
            8 => self.r8,
            9 => self.r9,
            10 => self.r10,
            11 => self.r11,
            12 => self.r12,
            13 => self.r13,
            14 => self.r14,
            15 => self.r15,
            _ => 0,
        }
    }

    /// Write general-purpose register by standard x86 register index.
    #[inline(always)]
    pub fn set_reg(&mut self, index: usize, val: u64) {
        match index {
            0 => self.rax = val,
            1 => self.rcx = val,
            2 => self.rdx = val,
            3 => self.rbx = val,
            4 => self.rsp = val,
            5 => self.rbp = val,
            6 => self.rsi = val,
            7 => self.rdi = val,
            8 => self.r8 = val,
            9 => self.r9 = val,
            10 => self.r10 = val,
            11 => self.r11 = val,
            12 => self.r12 = val,
            13 => self.r13 = val,
            14 => self.r14 = val,
            15 => self.r15 = val,
            _ => {}
        }
    }

    /// Inject an EPT Violation into VMCS exit state.
    pub fn inject_ept_violation(
        &mut self,
        fault_gpa: u64,
        is_write: bool,
        is_exec: bool,
        is_present: bool,
    ) {
        self.exit_reason = EXIT_REASON_EPT_VIOLATION;
        self.guest_physical_address = fault_gpa;

        let mut qual = EPT_VIOLATION_GPA_VALID | EPT_VIOLATION_TRANSLATION_WALK;
        if is_write {
            qual |= EPT_VIOLATION_WRITE;
        } else if is_exec {
            qual |= EPT_VIOLATION_EXEC;
        } else {
            qual |= EPT_VIOLATION_READ;
        }

        if is_present {
            qual |= EPT_VIOLATION_READABLE;
            if is_write {
                qual |= EPT_VIOLATION_WRITABLE;
            }
            if is_exec {
                qual |= EPT_VIOLATION_EXECUTABLE;
            }
        }

        self.exit_qualification = qual;
    }

    /// Inject a VMCALL hypercall synchronous exit.
    pub fn inject_vmcall(&mut self, hypercall_id: u64, arg0: u64, arg1: u64) {
        self.exit_reason = EXIT_REASON_VMCALL;
        self.rax = hypercall_id;
        self.rdi = arg0;
        self.rsi = arg1;
    }

    /// Enable x86-64 Nested Virtualization (CR4.VMXE + Secondary Exec Controls).
    pub fn enable_nested_virt(&mut self) {
        self.cr4 |= X86_CR4_VMXE;
        self.secondary_vm_exec_ctrl |= SECONDARY_EXEC_ENABLE_EPT
            | SECONDARY_EXEC_UNRESTRICTED_GUEST
            | SECONDARY_EXEC_SHADOW_VMCS;
    }
}

impl HypervisorVcpu for X86VcpuRegisters {
    fn instruction_pointer(&self) -> u64 {
        self.rip
    }

    fn set_instruction_pointer(&mut self, ip: u64) {
        self.rip = ip;
    }

    fn stack_pointer(&self) -> u64 {
        self.rsp
    }

    fn set_stack_pointer(&mut self, sp: u64) {
        self.rsp = sp;
    }

    fn get_general_reg(&self, index: usize) -> u64 {
        self.get_reg(index)
    }

    fn set_general_reg(&mut self, index: usize, val: u64) {
        self.set_reg(index, val);
    }

    fn is_nested_virt_enabled(&self) -> bool {
        (self.cr4 & X86_CR4_VMXE) != 0
            && (self.secondary_vm_exec_ctrl & SECONDARY_EXEC_ENABLE_EPT) != 0
    }
}
