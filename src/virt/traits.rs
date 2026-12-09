//! Unified Hardware Virtualization and Two-Dimensional Paging Abstractions.
//!
//! Provides architecture-agnostic traits unifying ARMv8.4-A Nested Virtualization (Stage-2)
//! and x86-64 Nested Virtualization (Intel VT-x / EPT and AMD-V / NPT).

use alloc::string::String;
use core::fmt;

/// Architecture-neutral memory access permissions for two-dimensional paging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryPermissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl MemoryPermissions {
    pub const NONE: Self = Self {
        read: false,
        write: false,
        execute: false,
    };
    pub const READ_ONLY: Self = Self {
        read: true,
        write: false,
        execute: false,
    };
    pub const READ_WRITE: Self = Self {
        read: true,
        write: true,
        execute: false,
    };
    pub const READ_EXECUTE: Self = Self {
        read: true,
        write: false,
        execute: true,
    };
    pub const ALL: Self = Self {
        read: true,
        write: true,
        execute: true,
    };

    /// Compute monotonic permission intersection (child rights bounded by parent).
    #[inline(always)]
    pub const fn intersect(self, other: Self) -> Self {
        Self {
            read: self.read & other.read,
            write: self.write & other.write,
            execute: self.execute & other.execute,
        }
    }

    #[inline(always)]
    pub const fn is_readable(self) -> bool {
        self.read
    }

    #[inline(always)]
    pub const fn is_writable(self) -> bool {
        self.write
    }

    #[inline(always)]
    pub const fn is_executable(self) -> bool {
        self.execute
    }
}

/// Single-branch unsigned range check: evaluates `base <= val && val < limit`.
#[inline(always)]
pub const fn in_range(val: u64, base: u64, limit: u64) -> bool {
    val.wrapping_sub(base) < limit.wrapping_sub(base)
}

/// Architecture-neutral memory caching and device attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MemoryType {
    #[default]
    NormalWriteBack,
    Device,
    Uncacheable,
    WriteCombining,
}

/// Generic page translation faults for two-dimensional nested translation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VirtFault {
    /// Translation fault on unmapped address
    TranslationFault { addr: u64, level: u32 },
    /// Permission violation (e.g. write to read-only page or execute on XN/no-exec)
    PermissionFault {
        addr: u64,
        requested_write: bool,
        requested_exec: bool,
    },
    /// Attempted access outside guest physical partition slice
    IsolationViolation {
        addr: u64,
        attempted_pa: u64,
        allowed_base: u64,
        allowed_limit: u64,
    },
    /// Attempted access to hypervisor private memory or secure monitor
    HypervisorProtectedMemoryAccess { addr: u64, attempted_pa: u64 },
    /// Synchronous write-protection trap on L1 guest page table frame
    WriteProtectTrap { frame_pa: u64 },
    /// Radix table allocation quota exceeded
    QuotaExceeded { allocated: usize, max: usize },
    /// Address misalignment
    AddressMisaligned(u64),
}

impl fmt::Display for VirtFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TranslationFault { addr, level } => {
                write!(f, "Nested translation fault at address {addr:#x} (level {level})")
            }
            Self::PermissionFault {
                addr,
                requested_write,
                requested_exec,
            } => write!(
                f,
                "Nested permission fault at address {addr:#x} (write: {requested_write}, exec: {requested_exec})"
            ),
            Self::IsolationViolation {
                addr,
                attempted_pa,
                allowed_base,
                allowed_limit,
            } => write!(
                f,
                "ISOLATION VIOLATION: Address {addr:#x} resolved to {attempted_pa:#x} \
                 outside authorized bounds [{allowed_base:#x}..{allowed_limit:#x})!"
            ),
            Self::HypervisorProtectedMemoryAccess { addr, attempted_pa } => write!(
                f,
                "PRIVILEGE ESCALATION VIOLATION: Address {addr:#x} targeted hypervisor private frame {attempted_pa:#x}!"
            ),
            Self::WriteProtectTrap { frame_pa } => {
                write!(f, "Write-protect trap on L1 page table frame {frame_pa:#x}")
            }
            Self::QuotaExceeded { allocated, max } => {
                write!(f, "Page table quota exceeded: {allocated} >= {max}")
            }
            Self::AddressMisaligned(addr) => write!(f, "Address misaligned: {addr:#x}"),
        }
    }
}

/// Resolved physical translation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowTranslationInfo {
    pub guest_addr: u64,
    pub intermediate_addr: u64,
    pub host_pa: u64,
    pub permissions: MemoryPermissions,
    pub mem_type: MemoryType,
}

/// Abstract Page Descriptor.
pub trait PageDescriptorTrait: Copy + Clone {
    fn raw(&self) -> u64;
    fn output_address(&self) -> u64;
    fn is_valid(&self) -> bool;
    fn is_writable(&self) -> bool;
    fn is_executable(&self) -> bool;
    fn permissions(&self) -> MemoryPermissions;
}

/// Architecture-agnostic 4-level two-dimensional page table (Stage-2 / EPT / NPT).
pub trait TwoDimensionalPageTable {
    type Descriptor: PageDescriptorTrait;

    /// Map a 4KB leaf page.
    fn map_page(
        &mut self,
        guest_addr: u64,
        host_pa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault>;

    /// Map a 2MB large page.
    fn map_block_2m(
        &mut self,
        guest_addr: u64,
        host_pa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault>;

    /// Map a 1GB huge page.
    fn map_block_1g(
        &mut self,
        guest_addr: u64,
        host_pa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault>;

    /// Unmap an address, shattering large pages if needed.
    fn unmap_page(&mut self, guest_addr: u64) -> Result<Option<u64>, VirtFault>;

    /// Lookup an address translation in the radix tree.
    fn lookup(&self, guest_addr: u64) -> Option<Self::Descriptor>;

    /// Clear all mappings and reset table pages to root.
    fn clear_all(&mut self);

    /// Total number of 4KB page table frames allocated.
    fn allocated_tables(&self) -> usize;
}

/// Abstract Shadow Translation Context managing L0, L1, and active Shadow hardware tables.
pub trait ShadowContext {
    /// Resolve an L2 guest translation through two-dimensional walk and install into Shadow table.
    fn resolve_translation(&mut self, guest_addr: u64) -> Result<ShadowTranslationInfo, VirtFault>;

    /// Handle a hardware stage-2 / EPT fault, write-protect trap, or allocation demand.
    fn handle_page_fault(
        &mut self,
        fault_addr: u64,
        is_write: bool,
    ) -> Result<ShadowTranslationInfo, VirtFault>;

    /// Translate an L1 hypervisor address directly through L0 table (GPA -> HPA).
    fn translate_l0(&mut self, gpa: u64, is_write: bool) -> Result<u64, VirtFault>;

    /// Register and write-protect an L1 guest page table frame.
    fn register_and_protect_l1_table(&mut self, frame_pa: u64) -> Result<(), VirtFault>;

    /// Check if a physical frame is write-protected for page table tracking.
    fn is_l1_table_protected(&self, frame_pa: u64) -> bool;

    /// Invalidate a single TLB entry.
    fn invalidate_tlb(&mut self, addr: u64);

    /// Flush the entire shadow TLB cache.
    fn flush_tlb(&mut self);

    /// Return slice of write-protected L1 page table frames.
    fn protected_l1_frames(&self) -> &[u64];
}

/// Generic VM Exit reasons across architectures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmExit {
    StepComplete,
    Halted,
    SerialConsoleOutput { character: u8 },
    HypervisorCall { imm: u16, arg0: u64, arg1: u64 },
    NestedL2Launched { entry_addr: u64 },
    NestedL2Exited { return_code: u64 },
    PageFault(VirtFault),
}

/// Abstract vCPU register and execution state.
pub trait HypervisorVcpu {
    fn instruction_pointer(&self) -> u64;
    fn set_instruction_pointer(&mut self, ip: u64);
    fn stack_pointer(&self) -> u64;
    fn set_stack_pointer(&mut self, sp: u64);
    fn get_general_reg(&self, index: usize) -> u64;
    fn set_general_reg(&mut self, index: usize, val: u64);
    fn is_nested_virt_enabled(&self) -> bool;
}

/// Abstract Guest Virtual Machine capable of booting a virtualized Linux kernel.
pub trait GuestVirtualMachine {
    /// Configure host stage-2 / EPT mappings with 2MB blocks.
    fn setup_memory_mappings(&mut self) -> Result<(), VirtFault>;

    /// Step execution of the current vCPU by a single instruction.
    fn step(&mut self) -> Result<VmExit, VirtFault>;

    /// Launch a nested L2 guest inside the virtual machine.
    fn launch_nested_l2(&mut self, l2_entry: u64) -> Result<(), VirtFault>;

    /// Step execution of the nested L2 guest vCPU.
    fn step_nested_l2(&mut self) -> Result<VmExit, VirtFault>;

    /// Return accumulated serial console log (PL011 or COM1 UART).
    fn console_log(&self) -> String;

    /// Return true if the nested L2 guest is currently active.
    fn is_nested_l2_active(&self) -> bool;
}
