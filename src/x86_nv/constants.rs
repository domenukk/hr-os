//! Architectural Constants for x86-64 Nested Virtualization and Intel EPT / AMD NPT.

/// Page size configuration (4KB granule).
pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);
pub const PAGE_SHIFT: u32 = 12;

/// Level indexing shift amounts for 4-level 48-bit x86-64 EPT translation.
pub const LEVEL4_PML4_SHIFT: u32 = 39;
pub const LEVEL3_PDPT_SHIFT: u32 = 30;
pub const LEVEL2_PD_SHIFT: u32 = 21;
pub const LEVEL1_PT_SHIFT: u32 = 12;

/// Number of 64-bit entries per radix table page.
pub const ENTRIES_PER_TABLE: usize = 512;
pub const INDEX_MASK: u64 = 0x1FF;

/// Block sizes for large-page optimizations.
pub const BLOCK_SIZE_2M: u64 = 2 * 1024 * 1024;
pub const BLOCK_MASK_2M: u64 = !(BLOCK_SIZE_2M - 1);
pub const BLOCK_SHIFT_2M: u32 = 21;

pub const BLOCK_SIZE_1G: u64 = 1024 * 1024 * 1024;
pub const BLOCK_MASK_1G: u64 = !(BLOCK_SIZE_1G - 1);
pub const BLOCK_SHIFT_1G: u32 = 30;

// ── EPT Paging-Structure Entry Bits ─────────────────────────────────

/// Bit 0: Read access
pub const EPT_READ: u64 = 1 << 0;

/// Bit 1: Write access
pub const EPT_WRITE: u64 = 1 << 1;

/// Bit 2: Execute access (user or supervisor)
pub const EPT_EXECUTE: u64 = 1 << 2;

/// Memory caching types in bits 5:3
pub const EPT_MEM_TYPE_UC: u64 = 0 << 3; // Uncacheable
pub const EPT_MEM_TYPE_WC: u64 = 1 << 3; // Write-Combining
pub const EPT_MEM_TYPE_WT: u64 = 4 << 3; // Write-Through
pub const EPT_MEM_TYPE_WP: u64 = 5 << 3; // Write-Protected
pub const EPT_MEM_TYPE_WB: u64 = 6 << 3; // Write-Back
pub const EPT_MEM_TYPE_MASK: u64 = 7 << 3;

/// Bit 6: Ignore PAT memory type
pub const EPT_IGNORE_PAT: u64 = 1 << 6;

/// Bit 7: Large page marker (Level 2 PD = 2MB, Level 3 PDPT = 1GB)
pub const EPT_LARGE_PAGE: u64 = 1 << 7;

/// Bit 8: Accessed flag (if enabled in EPTP)
pub const EPT_ACCESSED: u64 = 1 << 8;

/// Bit 9: Dirty flag (if enabled in EPTP for leaf entries)
pub const EPT_DIRTY: u64 = 1 << 9;

/// Bit 10: Execute access for user-mode linear addresses (MBEC)
pub const EPT_USER_EXECUTE: u64 = 1 << 10;

/// Bit 63: Suppress #VE (Virtualization Exception)
pub const EPT_SUPPRESS_VE: u64 = 1 << 63;

/// Physical address mask (bits 51:12)
pub const EPT_PHYS_ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Common permission masks
pub const EPT_PERM_READ_WRITE: u64 = EPT_READ | EPT_WRITE;
pub const EPT_PERM_READ_EXEC: u64 = EPT_READ | EPT_EXECUTE;
pub const EPT_PERM_ALL: u64 = EPT_READ | EPT_WRITE | EPT_EXECUTE;

// ── EPTP (Extended Page Table Pointer) Register Bits ────────────────

/// EPTP memory type (bits 2:0)
pub const EPTP_MEM_TYPE_WB: u64 = 6;

/// EPTP page-walk length (bits 5:3, value is length - 1; 3 means 4 levels)
pub const EPTP_WALK_LENGTH_4: u64 = 3 << 3;

/// EPTP enable accessed and dirty flags (bit 6)
pub const EPTP_ENABLE_AD: u64 = 1 << 6;

/// EPTP supervisor shadow stack control (bit 7)
pub const EPTP_SSS_CONTROL: u64 = 1 << 7;

// ── VMX VM Exit Reasons ─────────────────────────────────────────────

pub const EXIT_REASON_EXCEPTION_NMI: u32 = 0;
pub const EXIT_REASON_EXTERNAL_INTERRUPT: u32 = 1;
pub const EXIT_REASON_TRIPLE_FAULT: u32 = 2;
pub const EXIT_REASON_CPUID: u32 = 10;
pub const EXIT_REASON_HLT: u32 = 12;
pub const EXIT_REASON_INVD: u32 = 13;
pub const EXIT_REASON_INVLPG: u32 = 14;
pub const EXIT_REASON_VMLAUNCH: u32 = 15;
pub const EXIT_REASON_VMRESUME: u32 = 16;
pub const EXIT_REASON_VMCALL: u32 = 18;
pub const EXIT_REASON_CR_ACCESS: u32 = 28;
pub const EXIT_REASON_IO_INSTRUCTION: u32 = 30;
pub const EXIT_REASON_MSR_READ: u32 = 31;
pub const EXIT_REASON_MSR_WRITE: u32 = 32;
pub const EXIT_REASON_EPT_VIOLATION: u32 = 48;
pub const EXIT_REASON_EPT_MISCONFIG: u32 = 49;
pub const EXIT_REASON_INVEPT: u32 = 50;

// ── EPT Violation Exit Qualification Bits ───────────────────────────

pub const EPT_VIOLATION_READ: u64 = 1 << 0;
pub const EPT_VIOLATION_WRITE: u64 = 1 << 1;
pub const EPT_VIOLATION_EXEC: u64 = 1 << 2;
pub const EPT_VIOLATION_READABLE: u64 = 1 << 3;
pub const EPT_VIOLATION_WRITABLE: u64 = 1 << 4;
pub const EPT_VIOLATION_EXECUTABLE: u64 = 1 << 5;
pub const EPT_VIOLATION_GPA_VALID: u64 = 1 << 7;
pub const EPT_VIOLATION_TRANSLATION_WALK: u64 = 1 << 8;

// ── COM1 16550A UART Serial Port Constants ──────────────────────────

pub const COM1_PORT_BASE: u16 = 0x03F8;
pub const COM1_DATA_REG: u16 = 0x03F8;
pub const COM1_IER_REG: u16 = 0x03F9;
pub const COM1_IIR_FCR_REG: u16 = 0x03FA;
pub const COM1_LCR_REG: u16 = 0x03FB;
pub const COM1_MCR_REG: u16 = 0x03FC;
pub const COM1_LSR_REG: u16 = 0x03FD;
pub const COM1_MSR_REG: u16 = 0x03FE;
pub const COM1_SCRATCH_REG: u16 = 0x03FF;
pub const COM1_PORT_SIZE: u16 = 8;

pub const COM1_LSR_TX_EMPTY: u8 = 0x20;
pub const COM1_LSR_DATA_READY: u8 = 0x01;

// ── x86-64 Linux Boot Protocol Constants ────────────────────────────

/// Linux x86 boot header magic ("HdrS" = 0x53726448).
pub const LINUX_X86_HEADER_MAGIC: u32 = 0x5372_6448;
pub const LINUX_X86_BOOT_FLAG: u16 = 0xAA55;
pub const LINUX_X86_SETUP_SECTS_DEFAULT: u8 = 4;
pub const LINUX_X86_DEFAULT_ENTRY_64: u64 = 0x0010_0000; // 1 MB entry
pub const LINUX_X86_BOOT_PARAMS_ADDR: u64 = 0x0001_0000; // 64 KB zero page
pub const LINUX_X86_CMDLINE_ADDR: u64 = 0x0002_0000; // 128 KB command line

pub const E820_RAM: u32 = 1;
pub const E820_RESERVED: u32 = 2;
pub const E820_ACPI: u32 = 3;
pub const E820_NVS: u32 = 4;

// ── Physical Address Bounds & Quotas ────────────────────────────────

pub const DEFAULT_X86_L1_BASE_PA: u64 = 0x4000_0000; // 1 GB base
pub const DEFAULT_X86_L1_LIMIT_PA: u64 = 0x8000_0000; // 2 GB limit (1 GB slice)

pub const X86_L0_HYP_PRIVATE_BASE: u64 = 0x2000_0000; // 512 MB private L0 space
pub const X86_L0_HYP_PRIVATE_LIMIT: u64 = 0x3000_0000;

pub const X86_SMM_BASE: u64 = 0x000A_0000; // SMRAM / Legacy VGA
pub const X86_SMM_LIMIT: u64 = 0x0010_0000; // 1 MB legacy BIOS/SMM window

pub const MAX_X86_SHADOW_TABLE_PAGES: usize = 2048;

// ── Control Register & MSR Flags ────────────────────────────────────

pub const X86_CR0_PE: u64 = 1 << 0; // Protection Enable
pub const X86_CR0_MP: u64 = 1 << 1; // Monitor Coprocessor
pub const X86_CR0_ET: u64 = 1 << 4; // Extension Type
pub const X86_CR0_NE: u64 = 1 << 5; // Numeric Error
pub const X86_CR0_WP: u64 = 1 << 16; // Write Protect
pub const X86_CR0_PG: u64 = 1 << 31; // Paging

pub const X86_CR4_PAE: u64 = 1 << 5; // Physical Address Extension
pub const X86_CR4_OSFXSR: u64 = 1 << 9; // OS support for FXSAVE and FXRSTOR
pub const X86_CR4_OSXMMEXCPT: u64 = 1 << 10; // OS support for unmasked SIMD floating-point exceptions
pub const X86_CR4_VMXE: u64 = 1 << 13; // Virtual Machine Extensions Enable

pub const X86_EFER_LME: u64 = 1 << 8; // Long Mode Enable
pub const X86_EFER_LMA: u64 = 1 << 10; // Long Mode Active
pub const X86_EFER_NXE: u64 = 1 << 11; // No-Execute Enable
