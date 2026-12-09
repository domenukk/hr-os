//! AArch64 Linux Virtual Machine and Nested Virtualization Boot Engine.
//!
//! Provides Linux kernel image parsing, Flattened Device Tree (DTB) generation,
//! PL011 UART earlycon console emulation, Stage-2 memory virtualization, and
//! nested L2 virtual machine launch under ARMv8.4-NV.

use alloc::{string::String, vec, vec::Vec};
use core::fmt;

use super::{
    constants::*,
    shadow::{ShadowStage2Context, Stage2Fault},
    sysreg::{ArmExceptionLevel, VcpuRegisters},
};
use crate::virt::traits::{GuestVirtualMachine, VirtFault, VmExit};

/// Errors encountered during Linux VM boot and execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinuxBootError {
    HeaderTooSmall { size: usize },
    InvalidMagic { magic: u32 },
    InvalidTextOffset { offset: u64 },
    KernelTooLarge { size: u64, ram_size: u64 },
    DtbTooSmall { size: usize },
    InvalidDtbMagic { magic: u32 },
    Stage2Fault(Stage2Fault),
    ExecutionHalted,
    UnmappedMemoryAccess { ipa: u64 },
}

impl fmt::Display for LinuxBootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTooSmall { size } => {
                write!(f, "Linux image too small for AArch64 header: {size} bytes")
            }
            Self::InvalidMagic { magic } => {
                write!(
                    f,
                    "Invalid Linux AArch64 magic: {magic:#x} (expected {LINUX_AARCH64_MAGIC:#x})"
                )
            }
            Self::InvalidTextOffset { offset } => {
                write!(f, "Invalid text offset in Linux header: {offset:#x}")
            }
            Self::KernelTooLarge { size, ram_size } => {
                write!(
                    f,
                    "Kernel image ({size} bytes) exceeds guest RAM ({ram_size} bytes)"
                )
            }
            Self::DtbTooSmall { size } => {
                write!(f, "DTB binary too small: {size} bytes")
            }
            Self::InvalidDtbMagic { magic } => {
                write!(
                    f,
                    "Invalid DTB magic: {magic:#x} (expected {LINUX_DTB_MAGIC:#x})"
                )
            }
            Self::Stage2Fault(fault) => write!(f, "Stage-2 translation fault during boot: {fault}"),
            Self::ExecutionHalted => write!(f, "vCPU execution halted"),
            Self::UnmappedMemoryAccess { ipa } => {
                write!(f, "Unmapped memory access at IPA {ipa:#x}")
            }
        }
    }
}

impl From<Stage2Fault> for LinuxBootError {
    fn from(e: Stage2Fault) -> Self {
        Self::Stage2Fault(e)
    }
}

impl From<LinuxBootError> for VirtFault {
    fn from(err: LinuxBootError) -> Self {
        match err {
            LinuxBootError::Stage2Fault(f) => f.into(),
            LinuxBootError::UnmappedMemoryAccess { ipa } => VirtFault::TranslationFault {
                addr: ipa,
                level: 3,
            },
            _ => VirtFault::TranslationFault { addr: 0, level: 0 },
        }
    }
}

/// AArch64 Linux Kernel Image Header and Payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxKernelImage {
    pub code0: u32,
    pub code1: u32,
    pub text_offset: u64,
    pub image_size: u64,
    pub flags: u64,
    pub payload: Vec<u8>,
}

fn read_arm_header_bytes<const N: usize>(
    bytes: &[u8],
    offset: usize,
) -> Result<[u8; N], LinuxBootError> {
    let slice = bytes
        .get(offset..offset + N)
        .ok_or(LinuxBootError::HeaderTooSmall { size: bytes.len() })?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    Ok(arr)
}

impl LinuxKernelImage {
    /// Parse a standard 64-byte Linux AArch64 kernel header and payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, LinuxBootError> {
        if bytes.len() < LINUX_AARCH64_HEADER_SIZE {
            return Err(LinuxBootError::HeaderTooSmall { size: bytes.len() });
        }

        let code0 = u32::from_le_bytes(read_arm_header_bytes(bytes, 0)?);
        let code1 = u32::from_le_bytes(read_arm_header_bytes(bytes, 4)?);
        let text_offset = u64::from_le_bytes(read_arm_header_bytes(bytes, 8)?);
        let image_size = u64::from_le_bytes(read_arm_header_bytes(bytes, 16)?);
        let flags = u64::from_le_bytes(read_arm_header_bytes(bytes, 24)?);
        let magic = u32::from_le_bytes(read_arm_header_bytes(bytes, 56)?);

        if magic != LINUX_AARCH64_MAGIC {
            return Err(LinuxBootError::InvalidMagic { magic });
        }

        Ok(Self {
            code0,
            code1,
            text_offset,
            image_size,
            flags,
            payload: bytes[LINUX_AARCH64_HEADER_SIZE..].to_vec(),
        })
    }

    /// Build a synthesized Linux kernel image with standard AArch64 header and machine code instructions.
    pub fn build(text_offset: u64, instructions: &[u32]) -> Vec<u8> {
        let payload_len = instructions.len() * 4;
        let total_size = (LINUX_AARCH64_HEADER_SIZE + payload_len) as u64;
        let mut bytes = vec![0u8; LINUX_AARCH64_HEADER_SIZE + payload_len];

        // code0: B 0x40 (branch over 64-byte header: (64 / 4) = 16 instructions = 0x14000010)
        let branch_over_header = 0x1400_0010u32;
        bytes[0..4].copy_from_slice(&branch_over_header.to_le_bytes());
        // code1: NOP (0xd503201f)
        let nop = 0xd503_201fu32;
        bytes[4..8].copy_from_slice(&nop.to_le_bytes());
        // text_offset
        bytes[8..16].copy_from_slice(&text_offset.to_le_bytes());
        // image_size
        bytes[16..24].copy_from_slice(&total_size.to_le_bytes());
        // flags: 0 (Little Endian, 4KB page granule)
        bytes[24..32].copy_from_slice(&0u64.to_le_bytes());
        // magic: "ARM\x64" (0x644d5241)
        bytes[56..60].copy_from_slice(&LINUX_AARCH64_MAGIC.to_le_bytes());

        // Copy instructions payload
        for (i, &inst) in instructions.iter().enumerate() {
            let offset = LINUX_AARCH64_HEADER_SIZE + i * 4;
            bytes[offset..offset + 4].copy_from_slice(&inst.to_le_bytes());
        }

        bytes
    }
}

/// Synthesized Flattened Device Tree (DTB/FDT) Binary.
pub struct DeviceTreeBlob {
    raw_data: Vec<u8>,
}

impl DeviceTreeBlob {
    /// Build a valid Flattened Device Tree for an ARM virtual platform with memory and PL011 UART.
    pub fn build(memory_base: u64, memory_size: u64, uart_base: u64) -> Self {
        // FDT header constants
        const FDT_BEGIN_NODE: u32 = 0x0000_0001;
        const FDT_END_NODE: u32 = 0x0000_0002;
        const FDT_PROP: u32 = 0x0000_0003;
        const FDT_END: u32 = 0x0000_0009;

        let mut dt_struct = Vec::new();
        let mut dt_strings = Vec::new();

        let mut add_string = |s: &str| -> u32 {
            let offset = dt_strings.len() as u32;
            dt_strings.extend_from_slice(s.as_bytes());
            dt_strings.push(0);
            offset
        };

        let mut add_prop = |name: &str, data: &[u8], st: &mut Vec<u8>| {
            let name_off = add_string(name);
            st.extend_from_slice(&FDT_PROP.to_be_bytes());
            st.extend_from_slice(&(data.len() as u32).to_be_bytes());
            st.extend_from_slice(&name_off.to_be_bytes());
            st.extend_from_slice(data);
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
        };

        let add_node_begin = |name: &str, st: &mut Vec<u8>| {
            st.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            st.extend_from_slice(name.as_bytes());
            st.push(0);
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
        };

        let add_node_end = |st: &mut Vec<u8>| {
            st.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        };

        // Root Node
        add_node_begin("", &mut dt_struct);
        add_prop("#address-cells", &2u32.to_be_bytes(), &mut dt_struct);
        add_prop("#size-cells", &2u32.to_be_bytes(), &mut dt_struct);
        add_prop("model", b"linux,hr-virt\0", &mut dt_struct);
        add_prop("compatible", b"linux,hr-virt\0", &mut dt_struct);

        // /chosen Node
        add_node_begin("chosen", &mut dt_struct);
        add_prop(
            "bootargs",
            b"console=ttyAMA0 earlycon=pl011,0x09000000\0",
            &mut dt_struct,
        );
        add_prop("stdout-path", b"/pl011@09000000\0", &mut dt_struct);
        add_node_end(&mut dt_struct);

        // /memory Node
        add_node_begin("memory@80000000", &mut dt_struct);
        add_prop("device_type", b"memory\0", &mut dt_struct);
        let mut reg_data = Vec::new();
        reg_data.extend_from_slice(&memory_base.to_be_bytes());
        reg_data.extend_from_slice(&memory_size.to_be_bytes());
        add_prop("reg", &reg_data, &mut dt_struct);
        add_node_end(&mut dt_struct);

        // /pl011 Node
        add_node_begin("pl011@09000000", &mut dt_struct);
        add_prop("compatible", b"arm,pl011\0arm,primecell\0", &mut dt_struct);
        let mut uart_reg = Vec::new();
        uart_reg.extend_from_slice(&uart_base.to_be_bytes());
        uart_reg.extend_from_slice(&PL011_UART_SIZE.to_be_bytes());
        add_prop("reg", &uart_reg, &mut dt_struct);
        add_node_end(&mut dt_struct);

        // End Root Node
        add_node_end(&mut dt_struct);
        dt_struct.extend_from_slice(&FDT_END.to_be_bytes());

        // Assemble Complete FDT binary
        let header_size = 40;
        let mem_rsvmap_size = 16;
        let off_mem_rsvmap = header_size as u32;
        let off_dt_struct = (header_size + mem_rsvmap_size) as u32;
        let off_dt_strings = off_dt_struct + dt_struct.len() as u32;
        let total_size = off_dt_strings + dt_strings.len() as u32;

        let mut fdt = Vec::with_capacity(total_size as usize);
        fdt.extend_from_slice(&LINUX_DTB_MAGIC.to_be_bytes());
        fdt.extend_from_slice(&total_size.to_be_bytes());
        fdt.extend_from_slice(&off_dt_struct.to_be_bytes());
        fdt.extend_from_slice(&off_dt_strings.to_be_bytes());
        fdt.extend_from_slice(&off_mem_rsvmap.to_be_bytes());
        fdt.extend_from_slice(&17u32.to_be_bytes()); // version
        fdt.extend_from_slice(&16u32.to_be_bytes()); // last_comp_version
        fdt.extend_from_slice(&0u32.to_be_bytes()); // boot_cpuid_phys
        fdt.extend_from_slice(&(dt_strings.len() as u32).to_be_bytes());
        fdt.extend_from_slice(&(dt_struct.len() as u32).to_be_bytes());

        // Empty memory reservation map (two 64-bit zeros)
        fdt.extend_from_slice(&[0u8; 16]);
        // Structure block
        fdt.extend_from_slice(&dt_struct);
        // Strings block
        fdt.extend_from_slice(&dt_strings);

        Self { raw_data: fdt }
    }

    pub fn from_raw(raw_data: Vec<u8>) -> Self {
        Self { raw_data }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.raw_data
    }

    pub fn validate(&self) -> Result<(), LinuxBootError> {
        if self.raw_data.len() < 40 {
            return Err(LinuxBootError::DtbTooSmall {
                size: self.raw_data.len(),
            });
        }
        let magic = u32::from_be_bytes([
            self.raw_data[0],
            self.raw_data[1],
            self.raw_data[2],
            self.raw_data[3],
        ]);
        if magic != LINUX_DTB_MAGIC {
            return Err(LinuxBootError::InvalidDtbMagic { magic });
        }
        Ok(())
    }
}

/// VM Exit reason returned during virtualized execution steps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmExitReason {
    StepComplete,
    Halted,
    MmioUartOutput { character: u8 },
    HypervisorCall { imm: u16, x0: u64, x1: u64 },
    NestedL2Launched { entry_ipa: u64 },
    NestedL2Exited { return_code: u64 },
    Stage2Fault(Stage2Fault),
}

impl From<VmExitReason> for VmExit {
    fn from(reason: VmExitReason) -> Self {
        match reason {
            VmExitReason::StepComplete => VmExit::StepComplete,
            VmExitReason::Halted => VmExit::Halted,
            VmExitReason::MmioUartOutput { character } => VmExit::SerialConsoleOutput { character },
            VmExitReason::HypervisorCall { imm, x0, x1 } => VmExit::HypervisorCall {
                imm,
                arg0: x0,
                arg1: x1,
            },
            VmExitReason::NestedL2Launched { entry_ipa } => VmExit::NestedL2Launched {
                entry_addr: entry_ipa,
            },
            VmExitReason::NestedL2Exited { return_code } => VmExit::NestedL2Exited { return_code },
            VmExitReason::Stage2Fault(f) => VmExit::PageFault(f.into()),
        }
    }
}

/// AArch64 Virtual Machine running a virtualized Linux kernel.
pub struct LinuxVirtualMachine {
    pub regs: VcpuRegisters,
    pub s2_ctx: ShadowStage2Context,
    pub guest_ram: Vec<u8>,
    pub guest_ram_base_ipa: u64,
    pub guest_ram_size: u64,
    pub uart_output: Vec<u8>,
    pub nested_l2_regs: Option<VcpuRegisters>,
    pub is_nested_l2_active: bool,
    pub step_count: u64,
}

impl LinuxVirtualMachine {
    /// Initialize a Linux VM with given RAM capacity (minimum 8MB, default base 0x8000_0000).
    pub fn new(guest_ram_size: u64) -> Self {
        let guest_ram_base = DEFAULT_L1_BASE_PA;
        let guest_ram_limit = guest_ram_base + guest_ram_size;

        let s2_ctx = ShadowStage2Context::new(
            guest_ram_base,
            guest_ram_limit,
            L0_HYP_PRIVATE_BASE,
            L0_HYP_PRIVATE_LIMIT,
        );

        Self {
            regs: VcpuRegisters::new(),
            s2_ctx,
            guest_ram: vec![0u8; guest_ram_size as usize],
            guest_ram_base_ipa: guest_ram_base,
            guest_ram_size,
            uart_output: Vec::with_capacity(1024),
            nested_l2_regs: None,
            is_nested_l2_active: false,
            step_count: 0,
        }
    }

    /// Map entire guest RAM into L0 Stage-2 using 2MB blocks for performance.
    pub fn setup_stage2_mappings(&mut self) -> Result<(), Stage2Fault> {
        let num_2m_blocks = self.guest_ram_size / BLOCK_SIZE_2M;
        for i in 0..num_2m_blocks {
            let offset = i * BLOCK_SIZE_2M;
            let gpa = self.guest_ram_base_ipa + offset;
            let pa = gpa; // Direct physical identity mapping
            self.s2_ctx
                .map_l0_block_2m(gpa, pa, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB)?;
        }
        Ok(())
    }

    /// Load Linux kernel image and Device Tree Blob into guest RAM and set boot registers.
    pub fn load_linux_and_dtb(
        &mut self,
        kernel: &LinuxKernelImage,
        dtb: &DeviceTreeBlob,
    ) -> Result<(), LinuxBootError> {
        dtb.validate()?;

        let kernel_total_size = LINUX_AARCH64_HEADER_SIZE as u64 + kernel.payload.len() as u64;
        let kernel_dest_offset = kernel.text_offset;
        let end_off = kernel_dest_offset.checked_add(kernel_total_size).ok_or(
            LinuxBootError::KernelTooLarge {
                size: u64::MAX,
                ram_size: self.guest_ram_size,
            },
        )?;
        if end_off > self.guest_ram_size {
            return Err(LinuxBootError::KernelTooLarge {
                size: end_off,
                ram_size: self.guest_ram_size,
            });
        }

        // 1. Write kernel header and payload to guest RAM
        let header_bytes = LinuxKernelImage::build(kernel.text_offset, &[]);
        let header_slice = &header_bytes[0..LINUX_AARCH64_HEADER_SIZE];
        let k_start = kernel_dest_offset as usize;
        self.guest_ram[k_start..k_start + LINUX_AARCH64_HEADER_SIZE].copy_from_slice(header_slice);
        self.guest_ram[k_start + LINUX_AARCH64_HEADER_SIZE..end_off as usize]
            .copy_from_slice(&kernel.payload);

        // 2. Write DTB near top of RAM (aligned to 2MB)
        let dtb_offset = self.guest_ram_size.saturating_sub(1024 * 1024) & BLOCK_MASK_2M;
        let dtb_bytes = dtb.as_bytes();
        let dtb_start = dtb_offset as usize;
        if dtb_start.saturating_add(dtb_bytes.len()) > self.guest_ram.len() {
            return Err(LinuxBootError::KernelTooLarge {
                size: (dtb_start + dtb_bytes.len()) as u64,
                ram_size: self.guest_ram_size,
            });
        }
        self.guest_ram[dtb_start..dtb_start + dtb_bytes.len()].copy_from_slice(dtb_bytes);

        // 3. Set standard ARM64 Linux boot registers
        // X0: Physical address of Device Tree Blob
        let dtb_pa = self.guest_ram_base_ipa + dtb_offset;
        self.regs.set_reg(0, dtb_pa);
        self.regs.set_reg(1, 0);
        self.regs.set_reg(2, 0);
        self.regs.set_reg(3, 0);

        // PC: Kernel entry point (base + text_offset + 0x40 after branch header)
        self.regs.pc =
            self.guest_ram_base_ipa + kernel.text_offset + LINUX_AARCH64_HEADER_SIZE as u64;
        self.regs.set_el(ArmExceptionLevel::EL1);

        Ok(())
    }

    /// Read a 32-bit instruction from memory at `pc` via Stage-2 translation.
    fn fetch_instruction(&mut self, pc: u64) -> Result<u32, LinuxBootError> {
        let pa = self.s2_ctx.translate_l0(pc, false)?;
        let base_pa = self.s2_ctx.l1_base_pa;
        let delta = pa
            .checked_sub(base_pa)
            .ok_or(LinuxBootError::UnmappedMemoryAccess { ipa: pc })?;
        let ram_offset = usize::try_from(delta)
            .map_err(|_overflow| LinuxBootError::UnmappedMemoryAccess { ipa: pc })?;
        let slice = self
            .guest_ram
            .get(ram_offset..ram_offset.saturating_add(4))
            .ok_or(LinuxBootError::UnmappedMemoryAccess { ipa: pc })?;
        let bytes = [slice[0], slice[1], slice[2], slice[3]];
        Ok(u32::from_le_bytes(bytes))
    }

    /// Execute a single AArch64 instruction step inside the virtualized Linux environment.
    pub fn step(&mut self) -> Result<VmExitReason, LinuxBootError> {
        self.step_count += 1;
        let current_pc = self.regs.pc;
        let inst = self.fetch_instruction(current_pc)?;

        // Decode instruction
        // 1. HVC (Hypervisor Call): 0xd4000002 | ((imm & 0xffff) << 5)
        if (inst & 0xffe0001f) == 0xd4000002 {
            let imm = ((inst >> 5) & 0xffff) as u16;
            self.regs.pc += 4;
            let x0 = self.regs.get_reg(0);
            let x1 = self.regs.get_reg(1);

            // Handle KVM hypercalls
            if imm == 0x1337 {
                // Linux KVM initializes Nested Virtualization
                self.regs.hcr_el2 |= HCR_NESTED_BASE_FLAGS;
                self.regs.set_reg(0, 0); // KVM_SUCCESS
                return Ok(VmExitReason::HypervisorCall { imm, x0: 0, x1 });
            } else if imm == 0x2000 {
                // Linux KVM launches nested L2 guest
                let l2_entry = x0;
                self.launch_nested_l2(l2_entry)?;
                return Ok(VmExitReason::NestedL2Launched {
                    entry_ipa: l2_entry,
                });
            }

            return Ok(VmExitReason::HypervisorCall { imm, x0, x1 });
        }

        // 2. STRB Wt, [Xn] (MMIO write, e.g. PL011 earlycon): 0x39000000
        if (inst & 0xffc00000) == 0x39000000 {
            let rt = (inst & 0x1f) as usize;
            let rn = ((inst >> 5) & 0x1f) as usize;
            let target_addr = self.regs.get_reg(rn);
            let byte_val = (self.regs.get_reg(rt) & 0xff) as u8;

            if (PL011_UART_BASE_PA..PL011_UART_BASE_PA + PL011_UART_SIZE).contains(&target_addr) {
                // PL011 UART Data Register (UARTDR) write
                self.uart_output.push(byte_val);
                self.regs.pc += 4;
                return Ok(VmExitReason::MmioUartOutput {
                    character: byte_val,
                });
            } else {
                // Write to RAM via Stage-2 translated PA
                let pa = self.s2_ctx.translate_l0(target_addr, true)?;
                if let Some(delta) = pa.checked_sub(self.s2_ctx.l1_base_pa) {
                    if delta < self.guest_ram.len() as u64 {
                        self.guest_ram[delta as usize] = byte_val;
                    }
                }
                self.regs.pc += 4;
                return Ok(VmExitReason::StepComplete);
            }
        }

        // 3. MOVZ Xd, #imm: 0xd2800000 | (imm << 5) | xd
        if (inst & 0xff800000) == 0xd2800000 {
            let rd = (inst & 0x1f) as usize;
            let imm = (inst >> 5) & 0xffff;
            self.regs.set_reg(rd, imm as u64);
            self.regs.pc += 4;
            return Ok(VmExitReason::StepComplete);
        }

        // 4. MOVK Xd, #imm, LSL #shift: 0xf2800000
        if (inst & 0xff800000) == 0xf2800000 {
            let rd = (inst & 0x1f) as usize;
            let imm = ((inst >> 5) & 0xffff) as u64;
            let shift = ((inst >> 21) & 0x3) * 16;
            let mask = !(0xffffu64 << shift);
            let current = self.regs.get_reg(rd);
            self.regs.set_reg(rd, (current & mask) | (imm << shift));
            self.regs.pc += 4;
            return Ok(VmExitReason::StepComplete);
        }

        // 5. NOP: 0xd503201f
        if inst == 0xd503201f {
            self.regs.pc += 4;
            return Ok(VmExitReason::StepComplete);
        }

        // 6. RET: 0xd65f03c0
        if inst == 0xd65f03c0 {
            return Ok(VmExitReason::Halted);
        }

        // Advance PC for unspecialized test instruction
        self.regs.pc += 4;
        Ok(VmExitReason::StepComplete)
    }

    /// Launch a nested L2 guest inside Linux using Shadow Stage-2 Translation.
    pub fn launch_nested_l2(&mut self, l2_entry_ipa: u64) -> Result<(), LinuxBootError> {
        let mut l2_regs = VcpuRegisters::new();
        l2_regs.pc = l2_entry_ipa;
        l2_regs.set_el(ArmExceptionLevel::EL1);

        // Virtual Stage 2 mapping in L1 (IPA -> GPA)
        self.s2_ctx.map_l1_page(
            l2_entry_ipa,
            l2_entry_ipa, // GPA = IPA in guest partition
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )?;

        // Shadow Stage 2 translation resolution into active hardware table
        self.s2_ctx.resolve_translation(l2_entry_ipa)?;

        self.nested_l2_regs = Some(l2_regs);
        self.is_nested_l2_active = true;
        Ok(())
    }

    /// Execute a step in the nested L2 guest context.
    pub fn step_nested_l2(&mut self) -> Result<VmExitReason, LinuxBootError> {
        let l2_regs = self
            .nested_l2_regs
            .as_mut()
            .ok_or(LinuxBootError::ExecutionHalted)?;

        let pc = l2_regs.pc;
        // Verify L2 translation through Shadow S2 table and index RAM by translated host PA
        let trans = self.s2_ctx.resolve_translation(pc)?;
        let pa = trans.pa_host | (pc & !PAGE_MASK);

        let delta = pa
            .checked_sub(self.s2_ctx.l1_base_pa)
            .ok_or(LinuxBootError::UnmappedMemoryAccess { ipa: pc })?;
        let ram_offset = usize::try_from(delta)
            .map_err(|_overflow| LinuxBootError::UnmappedMemoryAccess { ipa: pc })?;
        let inst_slice = self
            .guest_ram
            .get(ram_offset..ram_offset.saturating_add(4))
            .ok_or(LinuxBootError::UnmappedMemoryAccess { ipa: pc })?;
        let inst = u32::from_le_bytes([inst_slice[0], inst_slice[1], inst_slice[2], inst_slice[3]]);

        // Nested L2 instruction handling
        if inst == 0xd65f03c0 {
            // RET in L2 -> Exit back to L1 Linux Hypervisor
            self.is_nested_l2_active = false;
            let ret_code = l2_regs.get_reg(0);
            self.regs.set_reg(0, ret_code);
            return Ok(VmExitReason::NestedL2Exited {
                return_code: ret_code,
            });
        }

        // STRB write from L2
        if (inst & 0xffc00000) == 0x39000000 {
            let rt = (inst & 0x1f) as usize;
            let rn = ((inst >> 5) & 0x1f) as usize;
            let target_ipa = l2_regs.get_reg(rn);
            let byte_val = (l2_regs.get_reg(rt) & 0xff) as u8;

            if (PL011_UART_BASE_PA..PL011_UART_BASE_PA + PL011_UART_SIZE).contains(&target_ipa) {
                self.uart_output.push(byte_val);
                l2_regs.pc += 4;
                return Ok(VmExitReason::MmioUartOutput {
                    character: byte_val,
                });
            } else {
                // Write to RAM via Shadow Stage-2 translated PA
                let trans = self.s2_ctx.handle_stage2_data_abort(target_ipa, true)?;
                let pa = trans.pa_host | (target_ipa & !PAGE_MASK);
                if let Some(delta) = pa.checked_sub(self.s2_ctx.l1_base_pa) {
                    if delta < self.guest_ram.len() as u64 {
                        self.guest_ram[delta as usize] = byte_val;
                    }
                }
                l2_regs.pc += 4;
                return Ok(VmExitReason::StepComplete);
            }
        }

        // MOVZ Xd, #imm: 0xd2800000 | (imm << 5) | xd
        if (inst & 0xff800000) == 0xd2800000 {
            let rd = (inst & 0x1f) as usize;
            let imm = (inst >> 5) & 0xffff;
            l2_regs.set_reg(rd, imm as u64);
            l2_regs.pc += 4;
            return Ok(VmExitReason::StepComplete);
        }

        // MOVK Xd, #imm, LSL #shift: 0xf2800000
        if (inst & 0xff800000) == 0xf2800000 {
            let rd = (inst & 0x1f) as usize;
            let imm = ((inst >> 5) & 0xffff) as u64;
            let shift = ((inst >> 21) & 0x3) * 16;
            let mask = !(0xffffu64 << shift);
            let current = l2_regs.get_reg(rd);
            l2_regs.set_reg(rd, (current & mask) | (imm << shift));
            l2_regs.pc += 4;
            return Ok(VmExitReason::StepComplete);
        }

        // NOP: 0xd503201f
        if inst == 0xd503201f {
            l2_regs.pc += 4;
            return Ok(VmExitReason::StepComplete);
        }

        l2_regs.pc += 4;
        Ok(VmExitReason::StepComplete)
    }

    /// Read captured PL011 UART console output as a UTF-8 string.
    pub fn uart_log(&self) -> String {
        String::from_utf8_lossy(&self.uart_output).into_owned()
    }
}

impl GuestVirtualMachine for LinuxVirtualMachine {
    fn setup_memory_mappings(&mut self) -> Result<(), VirtFault> {
        self.setup_stage2_mappings().map_err(VirtFault::from)
    }

    fn step(&mut self) -> Result<VmExit, VirtFault> {
        self.step().map(Into::into).map_err(VirtFault::from)
    }

    fn launch_nested_l2(&mut self, l2_entry: u64) -> Result<(), VirtFault> {
        self.launch_nested_l2(l2_entry).map_err(VirtFault::from)
    }

    fn step_nested_l2(&mut self) -> Result<VmExit, VirtFault> {
        self.step_nested_l2()
            .map(Into::into)
            .map_err(VirtFault::from)
    }

    fn console_log(&self) -> String {
        self.uart_log()
    }

    fn is_nested_l2_active(&self) -> bool {
        self.is_nested_l2_active
    }
}
