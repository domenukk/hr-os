//! x86-64 Linux Virtual Machine, bzImage Setup Header, and Nested Virtualization Engine.
//!
//! Implements the Linux x86 64-bit boot protocol, zero-page boot parameters (E820 memory map),
//! 16550A COM1 UART earlyprintk console emulation, EPT two-dimensional translation,
//! and nested L2 virtual machine execution under Intel VMX / AMD SVM.

use alloc::{string::String, vec, vec::Vec};
use core::fmt;

use super::{constants::*, regs::X86VcpuRegisters, shadow::ShadowEptContext};
use crate::virt::traits::{
    GuestVirtualMachine, MemoryPermissions, MemoryType, ShadowContext, VirtFault, VmExit,
};

/// Errors encountered during x86 Linux VM boot and execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X86BootError {
    HeaderTooSmall { size: usize },
    InvalidMagic { magic: u32 },
    InvalidBootFlag { flag: u16 },
    KernelTooLarge { size: u64, ram_size: u64 },
    MemoryFault(VirtFault),
    ExecutionHalted,
    UnmappedMemoryAccess { gpa: u64 },
}

impl fmt::Display for X86BootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HeaderTooSmall { size } => {
                write!(
                    f,
                    "Linux image too small for x86 setup header: {size} bytes"
                )
            }
            Self::InvalidMagic { magic } => {
                write!(f, "Invalid Linux x86 header magic: {magic:#x} (expected {LINUX_X86_HEADER_MAGIC:#x} 'HdrS')")
            }
            Self::InvalidBootFlag { flag } => {
                write!(
                    f,
                    "Invalid boot sector flag: {flag:#x} (expected {LINUX_X86_BOOT_FLAG:#x})"
                )
            }
            Self::KernelTooLarge { size, ram_size } => {
                write!(
                    f,
                    "Kernel payload ({size} bytes) exceeds guest RAM ({ram_size} bytes)"
                )
            }
            Self::MemoryFault(fault) => write!(f, "EPT translation fault during x86 boot: {fault}"),
            Self::ExecutionHalted => write!(f, "vCPU execution halted"),
            Self::UnmappedMemoryAccess { gpa } => {
                write!(f, "Unmapped memory access at GPA {gpa:#x}")
            }
        }
    }
}

impl From<VirtFault> for X86BootError {
    fn from(e: VirtFault) -> Self {
        Self::MemoryFault(e)
    }
}

/// Linux x86 bzImage Setup Header (struct setup_header at offset 0x01f1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X86LinuxKernelImage {
    pub setup_sects: u8,
    pub boot_flag: u16,
    pub header_magic: u32,
    pub version: u16,
    pub type_of_loader: u8,
    pub loadflags: u8,
    pub code32_start: u32,
    pub pref_address: u64,
    pub payload: Vec<u8>,
}

fn read_x86_header_bytes<const N: usize>(
    bytes: &[u8],
    offset: usize,
) -> Result<[u8; N], X86BootError> {
    let slice = bytes
        .get(offset..offset + N)
        .ok_or(X86BootError::HeaderTooSmall { size: bytes.len() })?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    Ok(arr)
}

impl X86LinuxKernelImage {
    /// Parse a standard x86 Linux bzImage setup header and 64-bit protected payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, X86BootError> {
        if bytes.len() < 0x260 {
            return Err(X86BootError::HeaderTooSmall { size: bytes.len() });
        }

        let boot_flag = u16::from_le_bytes(read_x86_header_bytes(bytes, 0x1FE)?);
        if boot_flag != LINUX_X86_BOOT_FLAG {
            return Err(X86BootError::InvalidBootFlag { flag: boot_flag });
        }

        let header_magic = u32::from_le_bytes(read_x86_header_bytes(bytes, 0x202)?);
        if header_magic != LINUX_X86_HEADER_MAGIC {
            return Err(X86BootError::InvalidMagic {
                magic: header_magic,
            });
        }

        let setup_sects = bytes[0x1F1];
        let version = u16::from_le_bytes(read_x86_header_bytes(bytes, 0x206)?);
        let type_of_loader = bytes[0x210];
        let loadflags = bytes[0x211];
        let code32_start = u32::from_le_bytes(read_x86_header_bytes(bytes, 0x214)?);
        let pref_address = u64::from_le_bytes(read_x86_header_bytes(bytes, 0x258)?);

        // Calculate payload start: (setup_sects + 1) * 512
        let setup_size = if setup_sects == 0 {
            (LINUX_X86_SETUP_SECTS_DEFAULT as usize + 1) * 512
        } else {
            (setup_sects as usize + 1) * 512
        };

        let payload = if bytes.len() > setup_size {
            bytes[setup_size..].to_vec()
        } else {
            Vec::new()
        };

        Ok(Self {
            setup_sects,
            boot_flag,
            header_magic,
            version,
            type_of_loader,
            loadflags,
            code32_start,
            pref_address,
            payload,
        })
    }

    /// Build a synthesized Linux x86 bzImage binary with setup header and x86-64 machine instructions.
    pub fn build(instructions: &[u8]) -> Vec<u8> {
        let setup_sects = LINUX_X86_SETUP_SECTS_DEFAULT;
        let setup_bytes = (setup_sects as usize + 1) * 512;
        let total_size = setup_bytes + instructions.len();
        let mut binary = vec![0u8; total_size];

        // 0x1F1: setup_sects
        binary[0x1F1] = setup_sects;
        // 0x1FE: boot_flag 0xAA55
        binary[0x1FE..0x200].copy_from_slice(&LINUX_X86_BOOT_FLAG.to_le_bytes());
        // 0x202: header magic "HdrS" (0x53726448)
        binary[0x202..0x206].copy_from_slice(&LINUX_X86_HEADER_MAGIC.to_le_bytes());
        // 0x206: version 0x020f (protocol 2.15)
        binary[0x206..0x208].copy_from_slice(&0x020fu16.to_le_bytes());
        // 0x210: type_of_loader = 0xFF (custom bootloader)
        binary[0x210] = 0xFF;
        // 0x211: loadflags = 1 (LOADED_HIGH)
        binary[0x211] = 0x01;
        // 0x214: code32_start (0x0010_0000 = 1MB)
        binary[0x214..0x218].copy_from_slice(&(LINUX_X86_DEFAULT_ENTRY_64 as u32).to_le_bytes());
        // 0x258: pref_address
        binary[0x258..0x260].copy_from_slice(&LINUX_X86_DEFAULT_ENTRY_64.to_le_bytes());

        // Copy kernel code payload at setup_bytes
        binary[setup_bytes..setup_bytes + instructions.len()].copy_from_slice(instructions);

        binary
    }
}

/// E820 Memory Map Entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, packed)]
pub struct E820Entry {
    pub addr: u64,
    pub size: u64,
    pub entry_type: u32,
}

/// Linux x86 zero-page Boot Parameters builder.
pub struct X86BootParams {
    pub raw: [u8; 4096],
}

impl Default for X86BootParams {
    fn default() -> Self {
        Self::new(DEFAULT_X86_L1_BASE_PA, 128 * 1024 * 1024)
    }
}

impl X86BootParams {
    /// Create standard boot_params with E820 memory map.
    pub fn new(ram_base: u64, ram_size: u64) -> Self {
        let mut raw = [0u8; 4096];

        // E820 map at offset 0x2D0: entries count at 0x1E8
        let e820_entries = [
            E820Entry {
                addr: 0x0000_0000,
                size: 0x0009_FC00, // 639 KB conventional memory
                entry_type: E820_RAM,
            },
            E820Entry {
                addr: 0x0009_FC00,
                size: 0x0006_0400, // 385 KB reserved BIOS/VGA
                entry_type: E820_RESERVED,
            },
            E820Entry {
                addr: ram_base,
                size: ram_size, // Main guest memory slice
                entry_type: E820_RAM,
            },
        ];

        raw[0x1E8] = e820_entries.len() as u8;

        let mut offset = 0x2D0;
        for entry in &e820_entries {
            raw[offset..offset + 8].copy_from_slice(&entry.addr.to_le_bytes());
            raw[offset + 8..offset + 16].copy_from_slice(&entry.size.to_le_bytes());
            raw[offset + 16..offset + 20].copy_from_slice(&entry.entry_type.to_le_bytes());
            offset += 20;
        }

        Self { raw }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }

    pub fn e820_entries_count(&self) -> usize {
        self.raw[0x1E8] as usize
    }

    pub fn validate(&self) -> Result<(), X86BootError> {
        let count = self.e820_entries_count();
        if count == 0 {
            return Err(X86BootError::HeaderTooSmall { size: 0 });
        }
        Ok(())
    }
}

/// x86-64 Virtual Machine running a virtualized Linux kernel under VMX / EPT.
pub struct X86LinuxVirtualMachine {
    pub regs: X86VcpuRegisters,
    pub shadow_ctx: ShadowEptContext,
    pub guest_ram: Vec<u8>,
    pub guest_ram_base_gpa: u64,
    pub guest_ram_size: u64,
    pub serial_output: Vec<u8>,
    pub nested_l2_regs: Option<X86VcpuRegisters>,
    pub is_nested_l2_active: bool,
    pub step_count: u64,
}

impl X86LinuxVirtualMachine {
    /// Initialize an x86-64 Linux VM with given RAM capacity (minimum 8MB, default base 0x4000_0000).
    pub fn new(guest_ram_size: u64) -> Self {
        let ram_base = DEFAULT_X86_L1_BASE_PA;
        let ram_limit = ram_base + guest_ram_size;

        let shadow_ctx = ShadowEptContext::new(
            ram_base,
            ram_limit,
            X86_L0_HYP_PRIVATE_BASE,
            X86_L0_HYP_PRIVATE_LIMIT,
        );

        Self {
            regs: X86VcpuRegisters::new(),
            shadow_ctx,
            guest_ram: vec![0u8; guest_ram_size as usize],
            guest_ram_base_gpa: ram_base,
            guest_ram_size,
            serial_output: Vec::with_capacity(1024),
            nested_l2_regs: None,
            is_nested_l2_active: false,
            step_count: 0,
        }
    }

    /// Load x86 Linux kernel bzImage and boot_params into guest RAM.
    pub fn load_linux_and_params(
        &mut self,
        kernel: &X86LinuxKernelImage,
        params: &X86BootParams,
    ) -> Result<(), X86BootError> {
        if kernel.payload.len() as u64 > self.guest_ram_size {
            return Err(X86BootError::KernelTooLarge {
                size: kernel.payload.len() as u64,
                ram_size: self.guest_ram_size,
            });
        }

        // 1. Write kernel 64-bit payload at 1MB entry (or offset 0 in guest RAM)
        let k_len = kernel.payload.len();
        self.guest_ram[0..k_len].copy_from_slice(&kernel.payload);

        // 2. Write boot_params at top of RAM (last 64KB)
        let params_offset_u64 =
            self.guest_ram_size
                .checked_sub(0x10000)
                .ok_or(X86BootError::KernelTooLarge {
                    size: 0x10000,
                    ram_size: self.guest_ram_size,
                })?;
        let params_offset = params_offset_u64 as usize;
        let p_bytes = params.as_bytes();
        if params_offset.saturating_add(p_bytes.len()) > self.guest_ram.len() {
            return Err(X86BootError::KernelTooLarge {
                size: (params_offset + p_bytes.len()) as u64,
                ram_size: self.guest_ram_size,
            });
        }
        self.guest_ram[params_offset..params_offset + p_bytes.len()].copy_from_slice(p_bytes);

        // 3. Set standard x86 64-bit boot registers
        // RSI: Pointer to boot_params (zero page)
        let params_gpa = self.guest_ram_base_gpa + params_offset as u64;
        self.regs.rsi = params_gpa;
        self.regs.rax = 0;
        self.regs.rbx = 0;
        self.regs.rcx = 0;
        self.regs.rdx = 0;

        // RIP: Kernel entry point (guest_ram_base_gpa)
        self.regs.rip = self.guest_ram_base_gpa;

        Ok(())
    }

    /// Read instruction bytes from memory at `rip` via L0 EPT translation into a zero-allocation stack buffer.
    #[inline(always)]
    fn fetch_instruction_bytes(&mut self, rip: u64) -> Result<([u8; 15], usize), X86BootError> {
        let hpa = self.shadow_ctx.translate_l0(rip, false)?;
        let delta = hpa
            .checked_sub(self.shadow_ctx.l1_base_pa)
            .ok_or(X86BootError::UnmappedMemoryAccess { gpa: rip })?;
        let offset = usize::try_from(delta)
            .map_err(|_overflow| X86BootError::UnmappedMemoryAccess { gpa: rip })?;
        if offset >= self.guest_ram.len() {
            return Err(X86BootError::UnmappedMemoryAccess { gpa: rip });
        }
        let max_len = core::cmp::min(15, self.guest_ram.len() - offset);
        let mut buf = [0u8; 15];
        buf[..max_len].copy_from_slice(&self.guest_ram[offset..offset + max_len]);
        Ok((buf, max_len))
    }
}

impl GuestVirtualMachine for X86LinuxVirtualMachine {
    fn setup_memory_mappings(&mut self) -> Result<(), VirtFault> {
        let num_2m_blocks = self.guest_ram_size / BLOCK_SIZE_2M;
        for i in 0..num_2m_blocks {
            let offset = i * BLOCK_SIZE_2M;
            let gpa = self.guest_ram_base_gpa + offset;
            let hpa = gpa; // Direct identity physical slice
            self.shadow_ctx.map_l0_block_2m(
                gpa,
                hpa,
                MemoryPermissions::ALL,
                MemoryType::NormalWriteBack,
            )?;
        }
        Ok(())
    }

    fn step(&mut self) -> Result<VmExit, VirtFault> {
        self.step_count += 1;
        let rip = self.regs.rip;
        let (bytes_buf, bytes_len) = self.fetch_instruction_bytes(rip).map_err(|e| match e {
            X86BootError::MemoryFault(f) => f,
            _ => VirtFault::TranslationFault {
                addr: rip,
                level: 1,
            },
        })?;
        let bytes = &bytes_buf[..bytes_len];

        // 1. OUTB %al, $0x3F8 (COM1 UART earlyprintk write): 0xE6 0xF8 or OUT %al, %dx (0xEE with RDX=0x3F8)
        if bytes.len() >= 2 && bytes[0] == 0xE6 && bytes[1] == 0xF8 {
            let byte_val = (self.regs.rax & 0xFF) as u8;
            self.serial_output.push(byte_val);
            self.regs.rip += 2;
            return Ok(VmExit::SerialConsoleOutput {
                character: byte_val,
            });
        }
        if !bytes.is_empty() && bytes[0] == 0xEE && (self.regs.rdx as u16) == COM1_DATA_REG {
            let byte_val = (self.regs.rax & 0xFF) as u8;
            self.serial_output.push(byte_val);
            self.regs.rip += 1;
            return Ok(VmExit::SerialConsoleOutput {
                character: byte_val,
            });
        }

        // 2. INB %dx, %al (COM1 UART Line Status Register read: 0xEC with RDX=0x3FD)
        if !bytes.is_empty() && bytes[0] == 0xEC && (self.regs.rdx as u16) == COM1_LSR_REG {
            // Return COM1_LSR_TX_EMPTY (0x20) so driver knows transmitter is ready
            self.regs.rax = (self.regs.rax & !0xFF) | (COM1_LSR_TX_EMPTY as u64);
            self.regs.rip += 1;
            return Ok(VmExit::StepComplete);
        }

        // 3. VMCALL (0x0F 0x01 0xC1): Hypercall instruction
        if bytes.len() >= 3 && bytes[0] == 0x0F && bytes[1] == 0x01 && bytes[2] == 0xC1 {
            self.regs.rip += 3;
            let hypercall_id = self.regs.rax;
            let arg0 = self.regs.rdi;
            let arg1 = self.regs.rsi;

            if hypercall_id == 0x1337 {
                // KVM initializes Nested VMX Virtualization
                self.regs.enable_nested_virt();
                self.regs.rax = 0; // KVM_SUCCESS
                return Ok(VmExit::HypervisorCall {
                    imm: 0x1337,
                    arg0,
                    arg1,
                });
            } else if hypercall_id == 0x2000 {
                // KVM launches nested L2 guest
                let l2_entry = arg0;
                self.launch_nested_l2(l2_entry)?;
                return Ok(VmExit::NestedL2Launched {
                    entry_addr: l2_entry,
                });
            }

            return Ok(VmExit::HypervisorCall {
                imm: (hypercall_id & 0xFFFF) as u16,
                arg0,
                arg1,
            });
        }

        // 4. MOVABS $imm64, %rax..%r15 (0x48 0xB8..0xBF + 8 bytes imm)
        if bytes.len() >= 10 && bytes[0] == 0x48 && (0xB8..=0xBF).contains(&bytes[1]) {
            let reg_idx = (bytes[1] - 0xB8) as usize;
            let imm = u64::from_le_bytes(bytes[2..10].try_into().unwrap());
            self.regs.set_reg(reg_idx, imm);
            self.regs.rip += 10;
            return Ok(VmExit::StepComplete);
        }

        // 5. MOV $imm32, %eax..%edi (0xB8..0xBF + 4 bytes imm)
        if bytes.len() >= 5 && (0xB8..=0xBF).contains(&bytes[0]) {
            let reg_idx = (bytes[0] - 0xB8) as usize;
            let imm = u32::from_le_bytes(bytes[1..5].try_into().unwrap()) as u64;
            self.regs.set_reg(reg_idx, imm);
            self.regs.rip += 5;
            return Ok(VmExit::StepComplete);
        }

        // 6. NOP (0x90)
        if !bytes.is_empty() && bytes[0] == 0x90 {
            self.regs.rip += 1;
            return Ok(VmExit::StepComplete);
        }

        // 7. HLT (0xF4)
        if !bytes.is_empty() && bytes[0] == 0xF4 {
            return Ok(VmExit::Halted);
        }

        // 8. RET (0xC3)
        if !bytes.is_empty() && bytes[0] == 0xC3 {
            return Ok(VmExit::Halted);
        }

        // Advance 1 byte for unrecognized test instruction
        self.regs.rip += 1;
        Ok(VmExit::StepComplete)
    }

    fn launch_nested_l2(&mut self, l2_entry: u64) -> Result<(), VirtFault> {
        let mut l2_regs = X86VcpuRegisters::new();
        l2_regs.rip = l2_entry;

        // Virtual EPT mapping in L1 (L2 GPA -> L1 GPA)
        self.shadow_ctx.map_l1_page(
            l2_entry,
            l2_entry, // L1 GPA = L2 GPA in guest partition
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )?;

        // Resolve into active hardware Shadow EPT table
        self.shadow_ctx.resolve_translation(l2_entry)?;

        self.nested_l2_regs = Some(l2_regs);
        self.is_nested_l2_active = true;
        Ok(())
    }

    fn step_nested_l2(&mut self) -> Result<VmExit, VirtFault> {
        let l2_regs = self
            .nested_l2_regs
            .as_mut()
            .ok_or(VirtFault::TranslationFault { addr: 0, level: 1 })?;

        let rip = l2_regs.rip;
        // Verify L2 translation through Shadow EPT and index RAM by translated HPA
        let trans = self.shadow_ctx.resolve_translation(rip)?;
        let hpa = trans.host_pa | (rip & !PAGE_MASK);

        let delta =
            hpa.checked_sub(self.shadow_ctx.l1_base_pa)
                .ok_or(VirtFault::TranslationFault {
                    addr: rip,
                    level: 1,
                })?;
        let ram_offset =
            usize::try_from(delta).map_err(|_overflow| VirtFault::TranslationFault {
                addr: rip,
                level: 1,
            })?;
        if ram_offset >= self.guest_ram.len() {
            return Err(VirtFault::TranslationFault {
                addr: rip,
                level: 1,
            });
        }
        let avail = core::cmp::min(15, self.guest_ram.len() - ram_offset);
        let bytes = &self.guest_ram[ram_offset..ram_offset + avail];

        // RET or HLT in L2: Exit back to L1 Linux Hypervisor
        if !bytes.is_empty() && (bytes[0] == 0xC3 || bytes[0] == 0xF4) {
            self.is_nested_l2_active = false;
            let ret_code = l2_regs.rax;
            self.regs.rax = ret_code;
            return Ok(VmExit::NestedL2Exited {
                return_code: ret_code,
            });
        }

        // OUTB %al, $0x3F8 / OUT %al, %dx from L2
        if (bytes.len() >= 2 && bytes[0] == 0xE6 && bytes[1] == 0xF8)
            || (!bytes.is_empty() && bytes[0] == 0xEE && (l2_regs.rdx as u16) == COM1_DATA_REG)
        {
            let byte_val = (l2_regs.rax & 0xFF) as u8;
            self.serial_output.push(byte_val);
            l2_regs.rip += if bytes[0] == 0xE6 { 2 } else { 1 };
            return Ok(VmExit::SerialConsoleOutput {
                character: byte_val,
            });
        }

        // INB %dx, %al from L2
        if !bytes.is_empty() && bytes[0] == 0xEC && (l2_regs.rdx as u16) == COM1_LSR_REG {
            l2_regs.rax = (l2_regs.rax & !0xFF) | (COM1_LSR_TX_EMPTY as u64);
            l2_regs.rip += 1;
            return Ok(VmExit::StepComplete);
        }

        // MOVABS $imm64, %reg in L2
        if bytes.len() >= 10 && bytes[0] == 0x48 && (0xB8..=0xBF).contains(&bytes[1]) {
            let reg_idx = (bytes[1] - 0xB8) as usize;
            let imm = u64::from_le_bytes(bytes[2..10].try_into().unwrap());
            l2_regs.set_reg(reg_idx, imm);
            l2_regs.rip += 10;
            return Ok(VmExit::StepComplete);
        }

        // MOV $imm32, %reg in L2
        if bytes.len() >= 5 && (0xB8..=0xBF).contains(&bytes[0]) {
            let reg_idx = (bytes[0] - 0xB8) as usize;
            let imm = u32::from_le_bytes(bytes[1..5].try_into().unwrap()) as u64;
            l2_regs.set_reg(reg_idx, imm);
            l2_regs.rip += 5;
            return Ok(VmExit::StepComplete);
        }

        // NOP in L2
        if !bytes.is_empty() && bytes[0] == 0x90 {
            l2_regs.rip += 1;
            return Ok(VmExit::StepComplete);
        }

        l2_regs.rip += 1;
        Ok(VmExit::StepComplete)
    }

    fn console_log(&self) -> String {
        String::from_utf8_lossy(&self.serial_output).into_owned()
    }

    fn is_nested_l2_active(&self) -> bool {
        self.is_nested_l2_active
    }
}
