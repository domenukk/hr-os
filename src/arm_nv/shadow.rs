//! Secure Shadow Stage-2 Translation Context and Fault Engine for ARM Nested Virtualization.

use alloc::vec::Vec;
use core::fmt;

use super::{
    constants::*,
    page_table::{RadixError, Stage2RadixTable},
};
use crate::virt::traits::{
    in_range, MemoryPermissions, MemoryType, ShadowContext, ShadowTranslationInfo, VirtFault,
};

/// Stage-2 Data Abort and Security Faults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stage2Fault {
    /// Translation fault on unmapped address
    TranslationFault { ipa: u64, level: u32 },
    /// Permission fault (e.g. write to read-only stage-2 page)
    PermissionFault { ipa: u64, requested_write: bool },
    /// Attempted access to host physical address outside L1 partition
    IsolationViolation {
        ipa: u64,
        attempted_pa: u64,
        allowed_base: u64,
        allowed_limit: u64,
    },
    /// Attempted access to L0 hypervisor or secure monitor reserved memory
    HypervisorProtectedMemoryAccess { ipa: u64, attempted_pa: u64 },
    /// Synchronous write-protection trap on L1 guest page table page
    WriteProtectTrap { frame_pa: u64 },
    /// Underlying radix table capacity error
    RadixFailure(RadixError),
}

impl fmt::Display for Stage2Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TranslationFault { ipa, level } => {
                write!(
                    f,
                    "Stage-2 translation fault at IPA {ipa:#x} (level {level})"
                )
            }
            Self::PermissionFault {
                ipa,
                requested_write,
            } => write!(
                f,
                "Stage-2 permission fault at IPA {ipa:#x} (write requested: {requested_write})"
            ),
            Self::IsolationViolation {
                ipa,
                attempted_pa,
                allowed_base,
                allowed_limit,
            } => write!(
                f,
                "SECURITY ISOLATION VIOLATION: IPA {ipa:#x} resolved to PA {attempted_pa:#x} \
                 outside authorized L1 bounds [{allowed_base:#x}..{allowed_limit:#x})!"
            ),
            Self::HypervisorProtectedMemoryAccess { ipa, attempted_pa } => write!(
                f,
                "SECURITY PRIVILEGE ESCALATION VIOLATION: IPA {ipa:#x} targeted L0 hypervisor \
                 or secure monitor private frame {attempted_pa:#x}!"
            ),
            Self::WriteProtectTrap { frame_pa } => {
                write!(
                    f,
                    "Synchronous write-protect trap on L1 page table frame {frame_pa:#x}"
                )
            }
            Self::RadixFailure(e) => write!(f, "Stage-2 Radix failure: {e}"),
        }
    }
}

impl From<RadixError> for Stage2Fault {
    fn from(e: RadixError) -> Self {
        Self::RadixFailure(e)
    }
}

impl From<Stage2Fault> for VirtFault {
    fn from(fault: Stage2Fault) -> Self {
        match fault {
            Stage2Fault::TranslationFault { ipa, level } => {
                VirtFault::TranslationFault { addr: ipa, level }
            }
            Stage2Fault::PermissionFault {
                ipa,
                requested_write,
            } => VirtFault::PermissionFault {
                addr: ipa,
                requested_write,
                requested_exec: false,
            },
            Stage2Fault::IsolationViolation {
                ipa,
                attempted_pa,
                allowed_base,
                allowed_limit,
            } => VirtFault::IsolationViolation {
                addr: ipa,
                attempted_pa,
                allowed_base,
                allowed_limit,
            },
            Stage2Fault::HypervisorProtectedMemoryAccess { ipa, attempted_pa } => {
                VirtFault::HypervisorProtectedMemoryAccess {
                    addr: ipa,
                    attempted_pa,
                }
            }
            Stage2Fault::WriteProtectTrap { frame_pa } => VirtFault::WriteProtectTrap { frame_pa },
            Stage2Fault::RadixFailure(err) => err.into(),
        }
    }
}

impl From<ShadowTranslation> for ShadowTranslationInfo {
    fn from(t: ShadowTranslation) -> Self {
        let is_write = t.permissions == S2_AP_READ_WRITE;
        let is_read = t.permissions == S2_AP_READ_ONLY || is_write;
        let is_exec = (t.mem_attr & S2_XN_MASK) == 0;
        let mem_type = if (t.mem_attr & S2_ATTR_MEM_DEVICE_NGNRE) != 0 {
            MemoryType::Device
        } else {
            MemoryType::NormalWriteBack
        };
        Self {
            guest_addr: t.ipa,
            intermediate_addr: t.gpa_l1,
            host_pa: t.pa_host,
            permissions: MemoryPermissions {
                read: is_read,
                write: is_write,
                execute: is_exec,
            },
            mem_type,
        }
    }
}

/// Resolved Stage-2 Shadow Translation record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowTranslation {
    pub ipa: u64,
    pub gpa_l1: u64,
    pub pa_host: u64,
    pub permissions: u64,
    pub mem_attr: u64,
}

/// Telemetry counters for nested virtualization performance.
#[repr(align(64))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ShadowStats {
    pub translations_resolved: u64,
    pub fast_path_hits: u64,
    pub stage2_faults: u64,
    pub write_protect_traps: u64,
    pub tlb_invalidations: u64,
}

/// Number of 2-way set-associative TLB sets (256 sets x 2 ways = 512 entries).
const SHADOW_TLB_SETS: usize = 256;
const SHADOW_TLB_WAYS: usize = 2;
const SHADOW_BLOCK_TLB_SIZE: usize = 16;

#[derive(Clone, Copy, Default)]
pub struct ShadowTlbEntry {
    pub ipa: u64,
    pub pa_host: u64,
    pub permissions: u64,
    pub mem_attr: u64,
    pub valid: bool,
}

#[derive(Clone, Copy, Default)]
pub struct ShadowBlockTlbEntry {
    pub ipa: u64,
    pub pa_host: u64,
    pub size_mask: u64,
    pub permissions: u64,
    pub mem_attr: u64,
    pub valid: bool,
}

#[repr(align(64))]
pub struct ShadowTlb {
    sets: [[ShadowTlbEntry; SHADOW_TLB_WAYS]; SHADOW_TLB_SETS],
    lru: [u8; SHADOW_TLB_SETS],
    block_entries: [ShadowBlockTlbEntry; SHADOW_BLOCK_TLB_SIZE],
    valid_block_mask: u16,
}

impl ShadowTlb {
    pub const fn new() -> Self {
        Self {
            sets: [[ShadowTlbEntry {
                ipa: 0,
                pa_host: 0,
                permissions: 0,
                mem_attr: 0,
                valid: false,
            }; SHADOW_TLB_WAYS]; SHADOW_TLB_SETS],
            lru: [0; SHADOW_TLB_SETS],
            block_entries: [ShadowBlockTlbEntry {
                ipa: 0,
                pa_host: 0,
                size_mask: 0,
                permissions: 0,
                mem_attr: 0,
                valid: false,
            }; SHADOW_BLOCK_TLB_SIZE],
            valid_block_mask: 0,
        }
    }

    #[inline(always)]
    fn index(ipa: u64) -> usize {
        (((ipa >> PAGE_SHIFT) ^ (ipa >> 20) ^ (ipa >> 28)) as usize) & (SHADOW_TLB_SETS - 1)
    }

    #[inline(always)]
    pub fn lookup(&self, ipa: u64) -> Option<ShadowTranslation> {
        let aligned_ipa = ipa & PAGE_MASK;

        // 1. Fast-path check in Block TLB (2MB / 1GB) via bitmask iterator
        let mut mask = self.valid_block_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            let entry = &self.block_entries[idx];
            if (ipa & entry.size_mask) == entry.ipa {
                let offset = ipa & !entry.size_mask;
                return Some(ShadowTranslation {
                    ipa: aligned_ipa,
                    gpa_l1: 0,
                    pa_host: (entry.pa_host & entry.size_mask) | (offset & PAGE_MASK),
                    permissions: entry.permissions,
                    mem_attr: entry.mem_attr,
                });
            }
            mask &= mask - 1;
        }

        // 2. Fast-path check in 2-way 4KB Set-Associative Cache
        let set_idx = Self::index(ipa);
        let set = &self.sets[set_idx];
        if set[0].valid && set[0].ipa == aligned_ipa {
            return Some(ShadowTranslation {
                ipa: set[0].ipa,
                gpa_l1: 0,
                pa_host: set[0].pa_host,
                permissions: set[0].permissions,
                mem_attr: set[0].mem_attr,
            });
        }
        if set[1].valid && set[1].ipa == aligned_ipa {
            return Some(ShadowTranslation {
                ipa: set[1].ipa,
                gpa_l1: 0,
                pa_host: set[1].pa_host,
                permissions: set[1].permissions,
                mem_attr: set[1].mem_attr,
            });
        }
        None
    }

    #[inline(always)]
    pub fn insert(&mut self, trans: &ShadowTranslation) {
        let aligned_ipa = trans.ipa & PAGE_MASK;
        let set_idx = Self::index(aligned_ipa);
        let way = if self.sets[set_idx][0].valid && self.sets[set_idx][0].ipa == aligned_ipa {
            0
        } else if self.sets[set_idx][1].valid && self.sets[set_idx][1].ipa == aligned_ipa {
            1
        } else {
            self.lru[set_idx] as usize
        };

        self.sets[set_idx][way] = ShadowTlbEntry {
            ipa: aligned_ipa,
            pa_host: trans.pa_host & PAGE_MASK,
            permissions: trans.permissions,
            mem_attr: trans.mem_attr,
            valid: true,
        };
        self.lru[set_idx] = (way ^ 1) as u8;
    }

    #[inline(always)]
    pub fn insert_block(
        &mut self,
        ipa: u64,
        pa_host: u64,
        size_mask: u64,
        permissions: u64,
        mem_attr: u64,
    ) {
        let base_ipa = ipa & size_mask;
        let base_pa = pa_host & size_mask;
        for (i, entry) in self.block_entries.iter_mut().enumerate() {
            if (self.valid_block_mask & (1 << i)) == 0
                || (entry.ipa == base_ipa && entry.size_mask == size_mask)
            {
                *entry = ShadowBlockTlbEntry {
                    ipa: base_ipa,
                    pa_host: base_pa,
                    size_mask,
                    permissions,
                    mem_attr,
                    valid: true,
                };
                self.valid_block_mask |= 1 << i;
                return;
            }
        }
        self.block_entries[0] = ShadowBlockTlbEntry {
            ipa: base_ipa,
            pa_host: base_pa,
            size_mask,
            permissions,
            mem_attr,
            valid: true,
        };
        self.valid_block_mask |= 1;
    }

    #[inline(always)]
    pub fn invalidate(&mut self, ipa: u64) {
        let aligned_ipa = ipa & PAGE_MASK;
        let set_idx = Self::index(aligned_ipa);
        for way in &mut self.sets[set_idx] {
            if way.valid && way.ipa == aligned_ipa {
                way.valid = false;
            }
        }
        let mut mask = self.valid_block_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            let block = &mut self.block_entries[idx];
            if (ipa & block.size_mask) == block.ipa {
                block.valid = false;
                self.valid_block_mask &= !(1 << idx);
            }
            mask &= mask - 1;
        }
    }

    #[inline(always)]
    pub fn flush(&mut self) {
        for set in &mut self.sets {
            set[0].valid = false;
            set[1].valid = false;
        }
        self.valid_block_mask = 0;
    }
}

impl Default for ShadowTlb {
    fn default() -> Self {
        Self::new()
    }
}

/// Secure Shadow Stage-2 Context managing L0, L1, and active Shadow S2 tables.
pub struct ShadowStage2Context {
    pub l1_base_pa: u64,
    pub l1_limit_pa: u64,
    pub l0_hyp_private_base: u64,
    pub l0_hyp_private_limit: u64,

    /// L0 Stage 2: Translates L1 Physical Address (GPA) -> Host Physical Address (PA)
    pub l0_s2_table: Stage2RadixTable,
    /// L1 Virtual Stage 2: Translates Guest Intermediate Physical Address (IPA) -> Guest Physical Address (GPA)
    pub l1_s2_table: Stage2RadixTable,
    /// Active Hardware Shadow Stage 2: Directly loaded into hardware VTTBR_EL2
    pub shadow_s2_table: Stage2RadixTable,
    /// High-speed hardware TLB emulation cache
    pub tlb: ShadowTlb,

    /// Set of L1 GPAs hosting guest L1 stage-2 page tables.
    pub protected_l1_frames: Vec<u64>,
    /// Set of backing host physical addresses (`target_pa`) for protected L1 page tables,
    /// enforcing Theorem 6 across any L0 GPA alias.
    pub protected_l1_host_pas: Vec<u64>,
    pub stats: ShadowStats,
}

impl ShadowStage2Context {
    /// Create a new secure shadow stage-2 context.
    pub fn new(
        l1_base_pa: u64,
        l1_limit_pa: u64,
        l0_hyp_private_base: u64,
        l0_hyp_private_limit: u64,
    ) -> Self {
        Self {
            l1_base_pa,
            l1_limit_pa,
            l0_hyp_private_base,
            l0_hyp_private_limit,
            l0_s2_table: Stage2RadixTable::new(MAX_SHADOW_TABLE_PAGES),
            l1_s2_table: Stage2RadixTable::new(MAX_SHADOW_TABLE_PAGES),
            shadow_s2_table: Stage2RadixTable::new(MAX_SHADOW_TABLE_PAGES),
            tlb: ShadowTlb::new(),
            protected_l1_frames: Vec::with_capacity(32),
            protected_l1_host_pas: Vec::with_capacity(32),
            stats: ShadowStats::default(),
        }
    }

    fn record_protected_host_pa(&mut self, target_pa: u64) {
        let aligned = target_pa & PAGE_MASK;
        if !self.protected_l1_host_pas.contains(&aligned) {
            self.protected_l1_host_pas.push(aligned);
        }
    }

    /// Returns `true` if `pa_host` backs any protected L1 page table (including via L0 GPA aliases).
    pub fn is_host_pa_protected(&self, pa_host: u64) -> bool {
        let aligned = pa_host & PAGE_MASK;
        if self.protected_l1_host_pas.contains(&aligned) {
            return true;
        }
        self.protected_l1_frames.iter().any(|&gpa| {
            self.l0_s2_table
                .lookup(gpa)
                .is_some_and(|d| d.is_valid() && d.output_address() == aligned)
        })
    }

    fn host_pa_range_2m_has_protected(&self, base_2m_pa: u64) -> bool {
        let aligned_2m = base_2m_pa & BLOCK_MASK_2M;
        if self
            .protected_l1_host_pas
            .iter()
            .any(|&pa| (pa & BLOCK_MASK_2M) == aligned_2m)
        {
            return true;
        }
        self.protected_l1_frames.iter().any(|&gpa| {
            self.l0_s2_table
                .lookup(gpa)
                .is_some_and(|d| d.is_valid() && (d.output_address() & BLOCK_MASK_2M) == aligned_2m)
        })
    }

    /// Map a 2MB Block in L0 Stage 2 (GPA -> PA), enforcing Theorem 6 on protected host PAs.
    pub fn map_l0_block_2m(
        &mut self,
        gpa: u64,
        pa: u64,
        perms: u64,
        mem_attr: u64,
    ) -> Result<(), Stage2Fault> {
        self.l0_s2_table.map_block_2m(gpa, pa, perms, mem_attr)?;
        let base_gpa = gpa & BLOCK_MASK_2M;
        let base_pa = pa & BLOCK_MASK_2M;
        let newly_backed: Vec<u64> = self
            .protected_l1_frames
            .iter()
            .copied()
            .filter(|&f| (f & BLOCK_MASK_2M) == base_gpa)
            .map(|f| base_pa | (f & (BLOCK_SIZE_2M - 1)))
            .collect();
        for p in newly_backed {
            self.record_protected_host_pa(p);
        }
        if perms == S2_AP_READ_WRITE {
            let affected_pas: Vec<u64> = self
                .protected_l1_host_pas
                .iter()
                .copied()
                .filter(|&p| (p & BLOCK_MASK_2M) == base_pa)
                .collect();
            for p in affected_pas {
                let alias_gpa = base_gpa | (p & (BLOCK_SIZE_2M - 1));
                self.l0_s2_table
                    .update_permissions(alias_gpa, S2_AP_READ_ONLY)?;
                self.shadow_s2_table.downgrade_writable_for_pa(p);
            }
            if !self.protected_l1_host_pas.is_empty() {
                self.tlb.flush();
            }
        }
        Ok(())
    }

    /// Map a 2MB Block in L1 Stage 2 (IPA -> GPA).
    pub fn map_l1_block_2m(
        &mut self,
        ipa: u64,
        gpa: u64,
        perms: u64,
        mem_attr: u64,
    ) -> Result<(), Stage2Fault> {
        self.l1_s2_table.map_block_2m(ipa, gpa, perms, mem_attr)?;
        Ok(())
    }

    /// Map a 4KB page in L0 Stage 2 (GPA -> PA), enforcing Theorem 6 on protected L1 GPAs and alias PAs.
    pub fn map_l0_page(
        &mut self,
        gpa: u64,
        pa: u64,
        perms: u64,
        mem_attr: u64,
    ) -> Result<(), Stage2Fault> {
        let aligned_gpa = gpa & PAGE_MASK;
        let aligned_pa = pa & PAGE_MASK;
        if self.protected_l1_frames.contains(&aligned_gpa) {
            self.record_protected_host_pa(aligned_pa);
        }
        let effective_perms = if perms == S2_AP_READ_WRITE && self.is_host_pa_protected(aligned_pa)
        {
            self.shadow_s2_table.downgrade_writable_for_pa(aligned_pa);
            self.tlb.flush();
            S2_AP_READ_ONLY
        } else {
            perms
        };
        self.l0_s2_table
            .map_page(gpa, pa, effective_perms, mem_attr)?;
        Ok(())
    }

    /// Map a 4KB page in L1 Stage 2 (IPA -> GPA).
    pub fn map_l1_page(
        &mut self,
        ipa: u64,
        gpa: u64,
        perms: u64,
        mem_attr: u64,
    ) -> Result<(), Stage2Fault> {
        self.l1_s2_table.map_page(ipa, gpa, perms, mem_attr)?;
        Ok(())
    }

    /// Register a physical frame as hosting an L1 stage-2 page table.
    /// If already mapped writable in `l0_s2_table` (including inside a 2MB/1GB block),
    /// shatters if needed, downgrades the 4KB frame to `S2_AP_READ_ONLY` (preserving `S2_XN_MASK`),
    /// and flushes all cached Shadow TLB & active Shadow Stage-2 entries (Theorem 6).
    pub fn register_and_protect_l1_table(&mut self, frame_pa: u64) -> Result<(), Stage2Fault> {
        let aligned_pa = frame_pa & PAGE_MASK;
        if !self.protected_l1_frames.contains(&aligned_pa) {
            self.protected_l1_frames.push(aligned_pa);
        }
        if let Some(desc) = self.l0_s2_table.lookup(aligned_pa) {
            if desc.is_valid() {
                let target_pa = desc.output_address();
                self.record_protected_host_pa(target_pa);
                self.l0_s2_table.downgrade_all_aliases_for_pa(target_pa)?;
                if let Err(_alias_fault) =
                    self.shadow_s2_table.downgrade_all_aliases_for_pa(target_pa)
                {
                    self.shadow_s2_table.downgrade_writable_for_pa(target_pa);
                }
            }
        }
        self.tlb.flush();
        Ok(())
    }

    /// Checks if a physical frame is write-protected for L1 page table tracking.
    pub fn is_l1_table_protected(&self, frame_pa: u64) -> bool {
        self.protected_l1_frames.contains(&(frame_pa & PAGE_MASK))
    }

    #[inline(always)]
    fn ranges_overlap(start_a: u64, end_a: u64, start_b: u64, end_b: u64) -> bool {
        start_a < end_b && start_b < end_a
    }

    /// Translate GPA -> Host PA for L1 Hypervisor through L0 Stage-2 table.
    /// Checks spatial bounds, hypervisor reserved areas, read/write permissions, and write-protect traps.
    pub fn translate_l0(&mut self, gpa: u64, is_write: bool) -> Result<u64, Stage2Fault> {
        let aligned_gpa = gpa & PAGE_MASK;

        // Write-Protection Trapping on protected L1 page table frames
        if is_write && self.is_l1_table_protected(aligned_gpa) {
            self.stats.write_protect_traps += 1;
            self.tlb.flush();
            self.shadow_s2_table.clear_all();
            return Err(Stage2Fault::WriteProtectTrap {
                frame_pa: aligned_gpa,
            });
        }

        let l0_desc =
            self.l0_s2_table
                .lookup(aligned_gpa)
                .ok_or(Stage2Fault::TranslationFault {
                    ipa: aligned_gpa,
                    level: 3,
                })?;

        if !l0_desc.is_valid() {
            return Err(Stage2Fault::TranslationFault {
                ipa: aligned_gpa,
                level: 3,
            });
        }

        let pa = l0_desc.output_address() | (gpa & !PAGE_MASK);
        if is_write && self.is_host_pa_protected(l0_desc.output_address()) {
            self.stats.write_protect_traps += 1;
            self.tlb.flush();
            self.shadow_s2_table.clear_all();
            return Err(Stage2Fault::WriteProtectTrap {
                frame_pa: aligned_gpa,
            });
        }

        // Hypervisor and Secure Monitor Private Memory Check (4KB + full 2MB span for block entries)
        if in_range(pa, self.l0_hyp_private_base, self.l0_hyp_private_limit)
            || pa < SECURE_MONITOR_LIMIT
        {
            return Err(Stage2Fault::HypervisorProtectedMemoryAccess {
                ipa: aligned_gpa,
                attempted_pa: pa,
            });
        }
        if l0_desc.is_block() {
            let base_2m_pa = pa & BLOCK_MASK_2M;
            let end_2m_pa = base_2m_pa.saturating_add(BLOCK_SIZE_2M);
            if Self::ranges_overlap(
                base_2m_pa,
                end_2m_pa,
                self.l0_hyp_private_base,
                self.l0_hyp_private_limit,
            ) || Self::ranges_overlap(base_2m_pa, end_2m_pa, 0, SECURE_MONITOR_LIMIT)
            {
                return Err(Stage2Fault::HypervisorProtectedMemoryAccess {
                    ipa: aligned_gpa,
                    attempted_pa: pa,
                });
            }
        }

        // Spatial isolation check
        if !in_range(pa, self.l1_base_pa, self.l1_limit_pa) {
            return Err(Stage2Fault::IsolationViolation {
                ipa: aligned_gpa,
                attempted_pa: pa,
                allowed_base: self.l1_base_pa,
                allowed_limit: self.l1_limit_pa,
            });
        }

        if l0_desc.permissions() == S2_AP_NONE || (!is_write && !l0_desc.is_readable()) {
            return Err(Stage2Fault::PermissionFault {
                ipa: aligned_gpa,
                requested_write: is_write,
            });
        }
        if is_write && !l0_desc.is_writable() {
            return Err(Stage2Fault::PermissionFault {
                ipa: aligned_gpa,
                requested_write: true,
            });
        }

        Ok(pa)
    }

    /// Resolves and validates a complete two-level stage-2 translation (IPA -> Host PA).
    pub fn resolve_translation(&mut self, ipa: u64) -> Result<ShadowTranslation, Stage2Fault> {
        let aligned_ipa = ipa & PAGE_MASK;

        // 1. Fast-Path: Check Shadow TLB Cache
        if let Some(trans) = self.tlb.lookup(aligned_ipa) {
            self.stats.fast_path_hits += 1;
            return Ok(trans);
        }

        // 2. Fast-Path: Check Active Shadow Stage 2 table
        if let Some(shadow_desc) = self.shadow_s2_table.lookup(aligned_ipa) {
            if shadow_desc.is_valid() {
                self.stats.fast_path_hits += 1;
                let trans = ShadowTranslation {
                    ipa: aligned_ipa,
                    gpa_l1: 0,
                    pa_host: shadow_desc.output_address(),
                    permissions: shadow_desc.permissions(),
                    mem_attr: shadow_desc.raw()
                        & (S2_ATTR_MEM_NORMAL_WB | S2_ATTR_MEM_DEVICE_NGNRE | S2_XN_MASK),
                };
                self.tlb.insert(&trans);
                return Ok(trans);
            }
        }

        // 3. Walk L1 Virtual Stage 2: IPA -> GPA
        let l1_desc =
            self.l1_s2_table
                .lookup(aligned_ipa)
                .ok_or(Stage2Fault::TranslationFault {
                    ipa: aligned_ipa,
                    level: 3,
                })?;

        if !l1_desc.is_valid() {
            return Err(Stage2Fault::TranslationFault {
                ipa: aligned_ipa,
                level: 3,
            });
        }
        let gpa_l1 = l1_desc.output_address();
        let l1_perms = l1_desc.permissions();

        // 4. Walk L0 Stage 2: GPA -> Host PA
        let l0_desc = self
            .l0_s2_table
            .lookup(gpa_l1)
            .ok_or(Stage2Fault::TranslationFault {
                ipa: aligned_ipa,
                level: 3,
            })?;

        if !l0_desc.is_valid() {
            return Err(Stage2Fault::TranslationFault {
                ipa: aligned_ipa,
                level: 3,
            });
        }
        let pa_host = l0_desc.output_address();
        let l0_perms = l0_desc.permissions();

        // 5. Formal Security Invariant 2: Hypervisor & Secure Monitor Non-Overlap Check
        if in_range(pa_host, self.l0_hyp_private_base, self.l0_hyp_private_limit)
            || pa_host < SECURE_MONITOR_LIMIT
        {
            return Err(Stage2Fault::HypervisorProtectedMemoryAccess {
                ipa: aligned_ipa,
                attempted_pa: pa_host,
            });
        }
        if l0_desc.is_block() {
            let base_2m_pa = pa_host & BLOCK_MASK_2M;
            let end_2m_pa = base_2m_pa.saturating_add(BLOCK_SIZE_2M);
            if Self::ranges_overlap(
                base_2m_pa,
                end_2m_pa,
                self.l0_hyp_private_base,
                self.l0_hyp_private_limit,
            ) {
                return Err(Stage2Fault::HypervisorProtectedMemoryAccess {
                    ipa: aligned_ipa,
                    attempted_pa: base_2m_pa.max(self.l0_hyp_private_base),
                });
            }
            if Self::ranges_overlap(base_2m_pa, end_2m_pa, 0, SECURE_MONITOR_LIMIT) {
                return Err(Stage2Fault::HypervisorProtectedMemoryAccess {
                    ipa: aligned_ipa,
                    attempted_pa: base_2m_pa,
                });
            }
        }

        // 6. Formal Security Invariant 1: Spatial Memory Isolation Check
        if !in_range(pa_host, self.l1_base_pa, self.l1_limit_pa) {
            return Err(Stage2Fault::IsolationViolation {
                ipa: aligned_ipa,
                attempted_pa: pa_host,
                allowed_base: self.l1_base_pa,
                allowed_limit: self.l1_limit_pa,
            });
        }

        // 7. Formal Security Invariant 3: Permission Monotonicity (Intersection) + W^X XN composition
        if l1_perms == S2_AP_NONE || l0_perms == S2_AP_NONE {
            return Err(Stage2Fault::PermissionFault {
                ipa: aligned_ipa,
                requested_write: false,
            });
        }
        let can_read = l1_desc.is_readable() && l0_desc.is_readable();
        let can_write = l1_desc.is_writable()
            && l0_desc.is_writable()
            && !self.is_l1_table_protected(gpa_l1)
            && !self.is_host_pa_protected(pa_host);
        let shadow_perms = match (can_read, can_write) {
            (true, true) => S2_AP_READ_WRITE,
            (true, false) => S2_AP_READ_ONLY,
            (false, true) => S2_AP_WRITE_ONLY,
            (false, false) => {
                return Err(Stage2Fault::PermissionFault {
                    ipa: aligned_ipa,
                    requested_write: false,
                });
            }
        };

        let xn_bits = (l1_desc.raw() | l0_desc.raw()) & S2_XN_MASK;
        let mem_attr =
            (l0_desc.raw() & (S2_ATTR_MEM_NORMAL_WB | S2_ATTR_MEM_DEVICE_NGNRE)) | xn_bits;

        // 8. Install synthesized mapping into active Shadow Stage 2 table
        let base_2m_pa = pa_host & BLOCK_MASK_2M;
        let end_2m_pa = base_2m_pa.saturating_add(BLOCK_SIZE_2M);
        let can_map_2m = l1_desc.is_block()
            && l0_desc.is_block()
            && (aligned_ipa & !BLOCK_MASK_2M) == 0
            && base_2m_pa >= self.l1_base_pa
            && end_2m_pa <= self.l1_limit_pa
            && !Self::ranges_overlap(
                base_2m_pa,
                end_2m_pa,
                self.l0_hyp_private_base,
                self.l0_hyp_private_limit,
            )
            && !Self::ranges_overlap(base_2m_pa, end_2m_pa, 0, SECURE_MONITOR_LIMIT)
            && !self
                .protected_l1_frames
                .iter()
                .any(|&f| (f & BLOCK_MASK_2M) == (gpa_l1 & BLOCK_MASK_2M))
            && !self.host_pa_range_2m_has_protected(base_2m_pa);

        if can_map_2m {
            let base_2m_ipa = aligned_ipa & BLOCK_MASK_2M;
            self.shadow_s2_table
                .map_block_2m(base_2m_ipa, base_2m_pa, shadow_perms, mem_attr)?;
            self.tlb.insert_block(
                base_2m_ipa,
                base_2m_pa,
                BLOCK_MASK_2M,
                shadow_perms,
                mem_attr,
            );
        } else {
            self.shadow_s2_table
                .map_page(aligned_ipa, pa_host, shadow_perms, mem_attr)?;
        }

        let trans = ShadowTranslation {
            ipa: aligned_ipa,
            gpa_l1,
            pa_host,
            permissions: shadow_perms,
            mem_attr,
        };

        self.tlb.insert(&trans);
        self.stats.translations_resolved += 1;
        Ok(trans)
    }

    /// Handles a Stage-2 data abort from hardware.
    pub fn handle_stage2_data_abort(
        &mut self,
        fault_ipa: u64,
        is_write: bool,
    ) -> Result<ShadowTranslation, Stage2Fault> {
        self.stats.stage2_faults += 1;
        let aligned_ipa = fault_ipa & PAGE_MASK;

        // Write-Protection Trapping for L1 Page Table synchronization (both direct & aliased L2 IPA -> L1 GPA)
        if is_write {
            if self.is_l1_table_protected(aligned_ipa) {
                self.stats.write_protect_traps += 1;
                self.tlb.flush();
                self.shadow_s2_table.clear_all();
                return Err(Stage2Fault::WriteProtectTrap {
                    frame_pa: aligned_ipa,
                });
            }
            if let Some(l1_desc) = self.l1_s2_table.lookup(aligned_ipa) {
                if l1_desc.is_valid() {
                    let gpa_l1 = l1_desc.output_address();
                    let alias_pa_protected = self.l0_s2_table.lookup(gpa_l1).is_some_and(|d| {
                        d.is_valid() && self.is_host_pa_protected(d.output_address())
                    });
                    if self.is_l1_table_protected(gpa_l1) || alias_pa_protected {
                        self.stats.write_protect_traps += 1;
                        self.tlb.flush();
                        self.shadow_s2_table.clear_all();
                        return Err(Stage2Fault::WriteProtectTrap { frame_pa: gpa_l1 });
                    }
                }
            }
        }

        // Normal translation resolution or permission check
        let trans = self.resolve_translation(fault_ipa)?;
        if !is_write
            && trans.permissions != S2_AP_READ_ONLY
            && trans.permissions != S2_AP_READ_WRITE
        {
            return Err(Stage2Fault::PermissionFault {
                ipa: aligned_ipa,
                requested_write: false,
            });
        }
        if is_write && trans.permissions != S2_AP_READ_WRITE {
            return Err(Stage2Fault::PermissionFault {
                ipa: aligned_ipa,
                requested_write: true,
            });
        }

        Ok(trans)
    }

    /// Invalidate shadow mappings for an IPA (e.g., guest executed TLBI IPAS2E1IS).
    pub fn handle_tlb_invalidation(&mut self, ipa: u64) -> Result<bool, Stage2Fault> {
        self.stats.tlb_invalidations += 1;
        let aligned = ipa & PAGE_MASK;
        self.tlb.invalidate(aligned);
        let unmapped = self.shadow_s2_table.unmap_page(aligned)?;
        Ok(unmapped.is_some())
    }

    /// Invalidate all shadow translations (e.g. TLBI VMALLS12E1IS or context switch).
    pub fn handle_tlb_invalidation_all(&mut self) {
        self.stats.tlb_invalidations += 1;
        self.tlb.flush();
        self.shadow_s2_table.clear_all();
    }
}

impl ShadowContext for ShadowStage2Context {
    fn resolve_translation(&mut self, guest_addr: u64) -> Result<ShadowTranslationInfo, VirtFault> {
        self.resolve_translation(guest_addr)
            .map(Into::into)
            .map_err(VirtFault::from)
    }

    fn handle_page_fault(
        &mut self,
        fault_addr: u64,
        is_write: bool,
    ) -> Result<ShadowTranslationInfo, VirtFault> {
        self.handle_stage2_data_abort(fault_addr, is_write)
            .map(Into::into)
            .map_err(VirtFault::from)
    }

    fn translate_l0(&mut self, gpa: u64, is_write: bool) -> Result<u64, VirtFault> {
        self.translate_l0(gpa, is_write).map_err(VirtFault::from)
    }

    fn register_and_protect_l1_table(&mut self, frame_pa: u64) -> Result<(), VirtFault> {
        self.register_and_protect_l1_table(frame_pa)
            .map_err(VirtFault::from)
    }

    fn is_l1_table_protected(&self, frame_pa: u64) -> bool {
        self.is_l1_table_protected(frame_pa)
    }

    fn invalidate_tlb(&mut self, addr: u64) {
        if let Err(_inv_fault) = self.handle_tlb_invalidation(addr) {
            self.handle_tlb_invalidation_all();
        }
    }

    fn flush_tlb(&mut self) {
        self.handle_tlb_invalidation_all();
    }

    fn protected_l1_frames(&self) -> &[u64] {
        &self.protected_l1_frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_arm_stage2_wx_xn_preserved_across_update_shatter_and_shadow_walk() {
        let mut ctx = ShadowStage2Context::new(
            DEFAULT_L1_BASE_PA,
            DEFAULT_L1_LIMIT_PA,
            L0_HYP_PRIVATE_BASE,
            L0_HYP_PRIVATE_LIMIT,
        );
        ctx.map_l0_block_2m(
            0x8000_0000,
            0x8000_0000,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB | S2_XN_MASK,
        )
        .unwrap();
        ctx.l0_s2_table
            .update_permissions(0x8000_1000, S2_AP_READ_ONLY)
            .unwrap();

        let d_ro = ctx.l0_s2_table.lookup(0x8000_1000).unwrap();
        assert!(!d_ro.is_writable());
        assert_eq!(d_ro.raw() & S2_XN_MASK, S2_XN_MASK);

        let d_sib = ctx.l0_s2_table.lookup(0x8000_2000).unwrap();
        assert_eq!(d_sib.raw() & S2_XN_MASK, S2_XN_MASK);

        ctx.map_l1_page(
            0x2000_0000,
            0x8000_2000,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
        let t = ctx.resolve_translation(0x2000_0000).unwrap();
        assert_eq!(t.mem_attr & S2_XN_MASK, S2_XN_MASK);
        ctx.tlb.flush();
        let t2 = ctx.resolve_translation(0x2000_0000).unwrap();
        assert_eq!(t2.mem_attr & S2_XN_MASK, S2_XN_MASK);
    }

    #[test]
    fn test_arm_2m_block_overlap_and_ap_none_read_fault_rejected() {
        // Hyp carve-out [0x8010_0000..0x8018_0000) inside 2MB block [0x8000_0000..0x8020_0000)
        let mut ctx = ShadowStage2Context::new(0x8000_0000, 0xC000_0000, 0x8010_0000, 0x8018_0000);
        ctx.map_l1_block_2m(
            0x1000_0000,
            0x8000_0000,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
        ctx.map_l0_block_2m(
            0x8000_0000,
            0x8000_0000,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
        assert!(matches!(
            ctx.resolve_translation(0x1000_0000),
            Err(Stage2Fault::HypervisorProtectedMemoryAccess { .. })
        ));

        // AP_NONE in L0 faults on read
        let mut ctx2 = ShadowStage2Context::new(
            DEFAULT_L1_BASE_PA,
            DEFAULT_L1_LIMIT_PA,
            L0_HYP_PRIVATE_BASE,
            L0_HYP_PRIVATE_LIMIT,
        );
        ctx2.map_l0_page(0x8000_0000, 0x8000_0000, S2_AP_NONE, S2_ATTR_MEM_NORMAL_WB)
            .unwrap();
        assert!(matches!(
            ctx2.translate_l0(0x8000_0000, false),
            Err(Stage2Fault::PermissionFault {
                requested_write: false,
                ..
            })
        ));
    }

    #[test]
    fn test_arm_aliased_l2_ipa_write_protect_trap_and_tlb_invalidation_fallback() {
        let mut ctx = ShadowStage2Context::new(
            DEFAULT_L1_BASE_PA,
            DEFAULT_L1_LIMIT_PA,
            L0_HYP_PRIVATE_BASE,
            L0_HYP_PRIVATE_LIMIT,
        );
        ctx.map_l0_page(
            0x8000_4000,
            0x8000_4000,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
        ctx.map_l1_page(
            0x3000_0000,
            0x8000_4000,
            S2_AP_READ_WRITE,
            S2_ATTR_MEM_NORMAL_WB,
        )
        .unwrap();
        let trans = ctx.resolve_translation(0x3000_0000).unwrap();
        assert_eq!(trans.pa_host, 0x8000_4000);
        ctx.register_and_protect_l1_table(0x8000_4000).unwrap();
        assert!(matches!(
            ctx.handle_stage2_data_abort(0x3000_0000, true),
            Err(Stage2Fault::WriteProtectTrap {
                frame_pa: 0x8000_4000
            })
        ));
        assert!(ctx.handle_tlb_invalidation(0x3000_0000).is_ok());
    }
}
