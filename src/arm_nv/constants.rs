//! Architectural Constants for ARMv8-A Nested Virtualization and Stage-2 Translation.

/// Page size configuration (4KB granule).
pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_MASK: u64 = !(PAGE_SIZE - 1);
pub const PAGE_SHIFT: u32 = 12;

/// Level indexing shift amounts for 4-level 48-bit IPA translation.
pub const LEVEL0_SHIFT: u32 = 39;
pub const LEVEL1_SHIFT: u32 = 30;
pub const LEVEL2_SHIFT: u32 = 21;
pub const LEVEL3_SHIFT: u32 = 12;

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

// ── Stage 2 Descriptor Bits ─────────────────────────────────────────

/// Bit 0: Valid entry marker
pub const S2_DESC_VALID: u64 = 1 << 0;

/// Bit 1: Table descriptor (Levels 0..2) or Page descriptor (Level 3)
pub const S2_DESC_TABLE_OR_PAGE: u64 = 1 << 1;

/// Descriptor type bits (bits 1:0)
pub const S2_DESC_TYPE_MASK: u64 = 0b11;
pub const S2_DESC_TYPE_INVALID: u64 = 0b00;
pub const S2_DESC_TYPE_BLOCK: u64 = 0b01;
pub const S2_DESC_TYPE_TABLE_OR_PAGE: u64 = 0b11;

/// Memory attribute types for Stage 2 translations
pub const S2_ATTR_MEM_DEVICE_NGNRE: u64 = 0x1 << 2;
pub const S2_ATTR_MEM_NORMAL_WB: u64 = 0xF << 2;

/// Access permissions for Stage 2 (bits 7:6)
pub const S2_AP_SHIFT: u32 = 6;
pub const S2_AP_NONE: u64 = 0b00 << S2_AP_SHIFT;
pub const S2_AP_READ_ONLY: u64 = 0b01 << S2_AP_SHIFT;
pub const S2_AP_WRITE_ONLY: u64 = 0b10 << S2_AP_SHIFT;
pub const S2_AP_READ_WRITE: u64 = 0b11 << S2_AP_SHIFT;

/// Shareability domain (bits 9:8)
pub const S2_SH_NON_SHAREABLE: u64 = 0b00 << 8;
pub const S2_SH_OUTER_SHAREABLE: u64 = 0b10 << 8;
pub const S2_SH_INNER_SHAREABLE: u64 = 0b11 << 8;

/// Access Flag (bit 10)
pub const S2_AF_ACCESSED: u64 = 1 << 10;

/// Execute-Never attribute (bits 54:53)
pub const S2_XN_SHIFT: u32 = 53;
pub const S2_XN_NONE: u64 = 0b00 << S2_XN_SHIFT;
pub const S2_XN_ALL: u64 = 0b10 << S2_XN_SHIFT;
pub const S2_XN_MASK: u64 = 0b11 << S2_XN_SHIFT; // 0x0060_0000_0000_0000

// ── Nested Virtualization Control Registers ─────────────────────────

/// HCR_EL2 (Hypervisor Configuration Register) bitfields
pub const HCR_VM: u64 = 1 << 0; // Virtualization enable
pub const HCR_FMO: u64 = 1 << 3; // FIQ routing to EL2
pub const HCR_IMO: u64 = 1 << 4; // IRQ routing to EL2
pub const HCR_AMO: u64 = 1 << 5; // SError routing to EL2
pub const HCR_NV: u64 = 1 << 42; // Nested Virtualization enable (ARMv8.4-NV)
pub const HCR_NV1: u64 = 1 << 43; // Nested Virtualization redirect 1
pub const HCR_NV2: u64 = 1 << 44; // Nested Virtualization redirect 2 (memory-mapped registers)
pub const HCR_AT: u64 = 1 << 45; // Address translation trap enable

/// Default nested hypervisor HCR configuration
pub const HCR_NESTED_BASE_FLAGS: u64 = HCR_VM | HCR_FMO | HCR_IMO | HCR_AMO | HCR_NV | HCR_NV2;

/// VTCR_EL2 (Virtualization Translation Control Register) bitfields
pub const VTCR_T0SZ_48BIT: u64 = 16;
pub const VTCR_SL0_LEVEL0: u64 = 0b10 << 6;
pub const VTCR_IRGN0_WB: u64 = 0b01 << 8;
pub const VTCR_ORGN0_WB: u64 = 0b01 << 10;
pub const VTCR_SH0_INNER: u64 = 0b11 << 12;
pub const VTCR_TG0_4K: u64 = 0b00 << 14;
pub const VTCR_PS_48BIT: u64 = 0b101 << 16;

/// ESR_EL2 (Exception Syndrome Register) bitfields
pub const ESR_EC_SHIFT: u32 = 26;
pub const ESR_EC_DATA_ABORT_LOWER: u64 = 0x24 << ESR_EC_SHIFT;
pub const ESR_EC_INST_ABORT_LOWER: u64 = 0x20 << ESR_EC_SHIFT;
pub const ESR_EC_HVC64: u64 = 0x16 << ESR_EC_SHIFT;
pub const ESR_EC_SMC64: u64 = 0x17 << ESR_EC_SHIFT;
pub const ESR_EC_SYSREG_TRAP: u64 = 0x18 << ESR_EC_SHIFT;
pub const ESR_ISV: u64 = 1 << 24;
pub const ESR_WNR: u64 = 1 << 6;
pub const ESR_FSC_TRANS_L0: u64 = 0b000100;
pub const ESR_FSC_TRANS_L1: u64 = 0b000101;
pub const ESR_FSC_TRANS_L2: u64 = 0b000110;
pub const ESR_FSC_TRANS_L3: u64 = 0b000111;
pub const ESR_FSC_PERM_L3: u64 = 0b001111;

// ── Physical Address & Memory Partition Bounds ──────────────────────

/// Host physical memory bounds assigned to L1 hypervisor partition.
pub const DEFAULT_L1_BASE_PA: u64 = 0x8000_0000;
pub const DEFAULT_L1_LIMIT_PA: u64 = 0xC000_0000; // 1 GB L1 physical slice

/// L0 Hypervisor private memory bounds (isolated and untouchable by L1 or L2).
pub const L0_HYP_PRIVATE_BASE: u64 = 0x4000_0000;
pub const L0_HYP_PRIVATE_LIMIT: u64 = 0x5000_0000; // 256 MB private L0 space

/// EL3 Secure Monitor bounds.
pub const SECURE_MONITOR_BASE: u64 = 0x0000_0000;
pub const SECURE_MONITOR_LIMIT: u64 = 0x1000_0000; // 256 MB secure monitor space

/// Maximum shadow page table quota per guest (prevents exhaustion DoS).
pub const MAX_SHADOW_TABLE_PAGES: usize = 2048;

// ── Linux ARM64 Platform & Boot Constants ───────────────────────────

/// Linux AArch64 kernel header magic number ("ARM\x64").
pub const LINUX_AARCH64_MAGIC: u32 = 0x644d_5241;
pub const LINUX_AARCH64_HEADER_SIZE: usize = 64;
pub const LINUX_DEFAULT_TEXT_OFFSET: u64 = 0x0008_0000; // 512KB

/// Flattened Device Tree (FDT/DTB) magic number (big-endian 0xd00dfeed).
pub const LINUX_DTB_MAGIC: u32 = 0xd00d_feed;

/// Emulated peripherals on ARM virt machine.
pub const PL011_UART_BASE_PA: u64 = 0x0900_0000;
pub const PL011_UART_SIZE: u64 = 0x1000;
pub const GICD_BASE_PA: u64 = 0x0800_0000;
pub const GICD_SIZE: u64 = 0x10000;
pub const GICC_BASE_PA: u64 = 0x0801_0000;
pub const GICC_SIZE: u64 = 0x10000;
