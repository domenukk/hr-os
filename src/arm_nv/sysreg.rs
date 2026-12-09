//! ARMv8.4-NV Architectural System Registers and vCPU Context.

use super::constants::*;
use crate::virt::traits::HypervisorVcpu;

/// ARMv8 Exception Levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ArmExceptionLevel {
    EL0 = 0,
    EL1 = 1,
    EL2 = 2,
    EL3 = 3,
}

impl ArmExceptionLevel {
    pub const fn from_pstate(pstate: u64) -> Self {
        match (pstate >> 2) & 0b11 {
            0 => Self::EL0,
            1 => Self::EL1,
            2 => Self::EL2,
            _ => Self::EL3,
        }
    }

    pub const fn to_pstate_bits(self) -> u64 {
        match self {
            Self::EL0 => 0b0000,
            Self::EL1 => 0b0101, // EL1 with SP_EL1
            Self::EL2 => 0b1001, // EL2 with SP_EL2
            Self::EL3 => 0b1101, // EL3 with SP_EL3
        }
    }
}

/// AArch64 vCPU Architectural Register State.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VcpuRegisters {
    /// General purpose registers X0..X30
    pub x: [u64; 31],
    /// Program Counter
    pub pc: u64,
    /// Stack pointers for each EL
    pub sp_el0: u64,
    pub sp_el1: u64,
    pub sp_el2: u64,
    /// Process State register
    pub pstate: u64,

    // ── Nested Virtualization System Registers ──
    /// Hypervisor Configuration Register
    pub hcr_el2: u64,
    /// Virtualization Translation Table Base Register
    pub vttbr_el2: u64,
    /// Virtualization Translation Control Register
    pub vtcr_el2: u64,
    /// Exception Syndrome Register (EL2)
    pub esr_el2: u64,
    /// Fault Address Register (EL2)
    pub far_el2: u64,
    /// Hypervisor IPA Fault Address Register
    pub hpfar_el2: u64,

    // ── Guest EL1 System Registers ──
    /// System Control Register (EL1)
    pub sctlr_el1: u64,
    /// Vector Base Address Register (EL1)
    pub vbar_el1: u64,

    // ── Hypervisor EL2 System Registers ──
    /// System Control Register (EL2)
    pub sctlr_el2: u64,
    /// Vector Base Address Register (EL2)
    pub vbar_el2: u64,
}

impl Default for VcpuRegisters {
    fn default() -> Self {
        Self::new()
    }
}

impl VcpuRegisters {
    /// Initialize vCPU registers to power-on reset defaults.
    pub const fn new() -> Self {
        Self {
            x: [0; 31],
            pc: 0,
            sp_el0: 0,
            sp_el1: 0,
            sp_el2: 0,
            pstate: 0x3c5, // EL1h, DAIF masked (boot state)
            hcr_el2: 0,
            vttbr_el2: 0,
            vtcr_el2: VTCR_T0SZ_48BIT | VTCR_SL0_LEVEL0 | VTCR_TG0_4K,
            esr_el2: 0,
            far_el2: 0,
            hpfar_el2: 0,
            sctlr_el1: 0,
            vbar_el1: 0,
            sctlr_el2: 0,
            vbar_el2: 0,
        }
    }

    /// Read general purpose register `X[n]`.
    #[inline(always)]
    pub fn get_reg(&self, n: usize) -> u64 {
        if n < 31 {
            self.x[n]
        } else {
            0 // XZR
        }
    }

    /// Write general purpose register `X[n]`.
    #[inline(always)]
    pub fn set_reg(&mut self, n: usize, val: u64) {
        if n < 31 {
            self.x[n] = val;
        }
    }

    /// Get current exception level from PSTATE.
    pub fn current_el(&self) -> ArmExceptionLevel {
        ArmExceptionLevel::from_pstate(self.pstate)
    }

    /// Transition to a new exception level and update PSTATE.
    pub fn set_el(&mut self, el: ArmExceptionLevel) {
        self.pstate = (self.pstate & !0b1111) | el.to_pstate_bits();
    }

    /// Inject a Stage-2 Data Abort into EL2 hypervisor context.
    ///
    /// Configures `esr_el2`, `far_el2`, and `hpfar_el2` per ARMv8-A architecture:
    /// - `far_el2`: Virtual address causing fault.
    /// - `hpfar_el2`: Intermediate Physical Address >> 8 (bits 39:12 mapped to 31:4).
    /// - `esr_el2`: EC=0x24 (Data Abort from lower EL), ISV, WnR, FSC code.
    pub fn inject_stage2_data_abort(
        &mut self,
        fault_va: u64,
        fault_ipa: u64,
        is_write: bool,
        fsc: u64,
    ) {
        self.far_el2 = fault_va;
        self.hpfar_el2 = (fault_ipa >> 8) & !0xF;

        let mut esr = ESR_EC_DATA_ABORT_LOWER | ESR_ISV | (fsc & 0x3F);
        if is_write {
            esr |= ESR_WNR;
        }
        self.esr_el2 = esr;
    }

    /// Inject a Hypervisor Call (HVC) synchronous trap into EL2.
    pub fn inject_hvc_trap(&mut self, imm: u16) {
        self.esr_el2 = ESR_EC_HVC64 | (imm as u64 & 0xFFFF);
    }

    /// Returns true if ARMv8.4-NV nested virtualization is enabled in HCR_EL2.
    pub const fn is_nested_virt_enabled(&self) -> bool {
        (self.hcr_el2 & HCR_NV) != 0
    }
}

impl HypervisorVcpu for VcpuRegisters {
    fn instruction_pointer(&self) -> u64 {
        self.pc
    }

    fn set_instruction_pointer(&mut self, ip: u64) {
        self.pc = ip;
    }

    fn stack_pointer(&self) -> u64 {
        self.sp_el1
    }

    fn set_stack_pointer(&mut self, sp: u64) {
        self.sp_el1 = sp;
    }

    fn get_general_reg(&self, index: usize) -> u64 {
        self.get_reg(index)
    }

    fn set_general_reg(&mut self, index: usize, val: u64) {
        self.set_reg(index, val);
    }

    fn is_nested_virt_enabled(&self) -> bool {
        self.is_nested_virt_enabled()
    }
}
