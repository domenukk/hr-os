//! x86-64 Shadow EPT (Extended Page Tables) Context and Translation Engine.
//!
//! Provides two-dimensional shadow page table composition, direct-mapped TLB caching,
//! permission intersection, write-protection traps, and INVEPT invalidation.

use alloc::vec::Vec;

use super::{constants::*, page_table::EptRadixTable};
use crate::virt::traits::{
    in_range, MemoryPermissions, MemoryType, PageDescriptorTrait, ShadowContext,
    ShadowTranslationInfo, TwoDimensionalPageTable, VirtFault,
};

/// Telemetry counters for x86-64 nested virtualization performance.
#[repr(align(64))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EptStats {
    pub translations_resolved: u64,
    pub fast_path_hits: u64,
    pub ept_violations: u64,
    pub write_protect_traps: u64,
    pub invept_invalidations: u64,
}

/// Number of 2-way set-associative TLB sets (256 sets x 2 ways = 512 entries).
const EPT_TLB_SETS: usize = 256;
const EPT_TLB_WAYS: usize = 2;
const BLOCK_TLB_SIZE: usize = 16;

#[derive(Clone, Copy, Default)]
pub struct EptTlbEntry {
    pub gpa: u64,
    pub hpa: u64,
    pub permissions: MemoryPermissions,
    pub mem_type: MemoryType,
    pub valid: bool,
}

#[derive(Clone, Copy, Default)]
pub struct EptBlockTlbEntry {
    pub gpa: u64,
    pub hpa: u64,
    pub size_mask: u64,
    pub permissions: MemoryPermissions,
    pub mem_type: MemoryType,
    pub valid: bool,
}

#[repr(align(64))]
pub struct EptTlb {
    sets: [[EptTlbEntry; EPT_TLB_WAYS]; EPT_TLB_SETS],
    lru: [u8; EPT_TLB_SETS],
    block_entries: [EptBlockTlbEntry; BLOCK_TLB_SIZE],
    valid_block_mask: u16,
}

impl EptTlb {
    pub const fn new() -> Self {
        Self {
            sets: [[EptTlbEntry {
                gpa: 0,
                hpa: 0,
                permissions: MemoryPermissions::NONE,
                mem_type: MemoryType::NormalWriteBack,
                valid: false,
            }; EPT_TLB_WAYS]; EPT_TLB_SETS],
            lru: [0; EPT_TLB_SETS],
            block_entries: [EptBlockTlbEntry {
                gpa: 0,
                hpa: 0,
                size_mask: 0,
                permissions: MemoryPermissions::NONE,
                mem_type: MemoryType::NormalWriteBack,
                valid: false,
            }; BLOCK_TLB_SIZE],
            valid_block_mask: 0,
        }
    }

    #[inline(always)]
    fn index(gpa: u64) -> usize {
        (((gpa >> PAGE_SHIFT) ^ (gpa >> 20) ^ (gpa >> 28)) as usize) & (EPT_TLB_SETS - 1)
    }

    #[inline(always)]
    pub fn lookup(&self, gpa: u64) -> Option<ShadowTranslationInfo> {
        let aligned_gpa = gpa & PAGE_MASK;

        // 1. Fast-path check in Block TLB (2MB / 1GB) via bitmask iterator
        let mut mask = self.valid_block_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            let entry = &self.block_entries[idx];
            if (gpa & entry.size_mask) == entry.gpa {
                let offset = gpa & !entry.size_mask;
                return Some(ShadowTranslationInfo {
                    guest_addr: aligned_gpa,
                    intermediate_addr: 0,
                    host_pa: (entry.hpa & entry.size_mask) | (offset & PAGE_MASK),
                    permissions: entry.permissions,
                    mem_type: entry.mem_type,
                });
            }
            mask &= mask - 1;
        }

        // 2. Fast-path check in 2-way 4KB Set-Associative Cache
        let set_idx = Self::index(gpa);
        let set = &self.sets[set_idx];
        if set[0].valid && set[0].gpa == aligned_gpa {
            return Some(ShadowTranslationInfo {
                guest_addr: set[0].gpa,
                intermediate_addr: 0,
                host_pa: set[0].hpa,
                permissions: set[0].permissions,
                mem_type: set[0].mem_type,
            });
        }
        if set[1].valid && set[1].gpa == aligned_gpa {
            return Some(ShadowTranslationInfo {
                guest_addr: set[1].gpa,
                intermediate_addr: 0,
                host_pa: set[1].hpa,
                permissions: set[1].permissions,
                mem_type: set[1].mem_type,
            });
        }
        None
    }

    #[inline(always)]
    pub fn insert(&mut self, trans: &ShadowTranslationInfo) {
        let aligned_gpa = trans.guest_addr & PAGE_MASK;
        let set_idx = Self::index(aligned_gpa);
        let way = if self.sets[set_idx][0].valid && self.sets[set_idx][0].gpa == aligned_gpa {
            0
        } else if self.sets[set_idx][1].valid && self.sets[set_idx][1].gpa == aligned_gpa {
            1
        } else {
            self.lru[set_idx] as usize
        };

        self.sets[set_idx][way] = EptTlbEntry {
            gpa: aligned_gpa,
            hpa: trans.host_pa & PAGE_MASK,
            permissions: trans.permissions,
            mem_type: trans.mem_type,
            valid: true,
        };
        self.lru[set_idx] = (way ^ 1) as u8;
    }

    #[inline(always)]
    pub fn insert_block(
        &mut self,
        gpa: u64,
        hpa: u64,
        size_mask: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) {
        let base_gpa = gpa & size_mask;
        let base_hpa = hpa & size_mask;
        for (i, entry) in self.block_entries.iter_mut().enumerate() {
            if (self.valid_block_mask & (1 << i)) == 0
                || (entry.gpa == base_gpa && entry.size_mask == size_mask)
            {
                *entry = EptBlockTlbEntry {
                    gpa: base_gpa,
                    hpa: base_hpa,
                    size_mask,
                    permissions: perms,
                    mem_type,
                    valid: true,
                };
                self.valid_block_mask |= 1 << i;
                return;
            }
        }
        self.block_entries[0] = EptBlockTlbEntry {
            gpa: base_gpa,
            hpa: base_hpa,
            size_mask,
            permissions: perms,
            mem_type,
            valid: true,
        };
        self.valid_block_mask |= 1;
    }

    #[inline(always)]
    pub fn invalidate(&mut self, gpa: u64) {
        let aligned_gpa = gpa & PAGE_MASK;
        let set_idx = Self::index(aligned_gpa);
        for way in &mut self.sets[set_idx] {
            if way.valid && way.gpa == aligned_gpa {
                way.valid = false;
            }
        }
        let mut mask = self.valid_block_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            let block = &mut self.block_entries[idx];
            if (gpa & block.size_mask) == block.gpa {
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

impl Default for EptTlb {
    fn default() -> Self {
        Self::new()
    }
}

/// Secure Shadow EPT Context managing L0 EPT, L1 virtual EPT, and hardware Shadow EPT.
pub struct ShadowEptContext {
    pub l1_base_pa: u64,
    pub l1_limit_pa: u64,
    pub l0_hyp_private_base: u64,
    pub l0_hyp_private_limit: u64,

    /// L0 EPT: Translates L1 Physical Address (GPA) -> Host Physical Address (HPA)
    pub l0_ept_table: EptRadixTable,
    /// L1 Virtual EPT: Translates Guest Physical Address (L2 GPA) -> L1 GPA
    pub l1_ept_table: EptRadixTable,
    /// Active Hardware Shadow EPT: Directly loaded into hardware EPTP
    pub shadow_ept_table: EptRadixTable,
    /// High-speed hardware TLB emulation cache
    pub tlb: EptTlb,

    /// Set of L1 GPAs hosting guest L1 EPT page tables.
    pub protected_l1_frames: Vec<u64>,
    /// Set of backing host physical addresses (`target_pa`) for protected L1 EPT tables,
    /// enforcing Theorem 6 across any L0 GPA alias.
    pub protected_l1_host_pas: Vec<u64>,
    pub stats: EptStats,
}

impl ShadowEptContext {
    /// Create a new secure shadow EPT context.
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
            l0_ept_table: EptRadixTable::new(MAX_X86_SHADOW_TABLE_PAGES),
            l1_ept_table: EptRadixTable::new(MAX_X86_SHADOW_TABLE_PAGES),
            shadow_ept_table: EptRadixTable::new(MAX_X86_SHADOW_TABLE_PAGES),
            tlb: EptTlb::new(),
            protected_l1_frames: Vec::with_capacity(32),
            protected_l1_host_pas: Vec::with_capacity(32),
            stats: EptStats::default(),
        }
    }

    fn record_protected_host_pa(&mut self, target_hpa: u64) {
        let aligned = target_hpa & PAGE_MASK;
        if !self.protected_l1_host_pas.contains(&aligned) {
            self.protected_l1_host_pas.push(aligned);
        }
    }

    /// Returns `true` if `hpa` backs any protected L1 EPT table (including via L0 GPA aliases).
    pub fn is_host_pa_protected(&self, hpa: u64) -> bool {
        let aligned = hpa & PAGE_MASK;
        if self.protected_l1_host_pas.contains(&aligned) {
            return true;
        }
        self.protected_l1_frames.iter().any(|&gpa| {
            self.l0_ept_table
                .lookup(gpa)
                .is_some_and(|d| d.is_valid() && d.output_address() == aligned)
        })
    }

    fn host_pa_range_2m_has_protected(&self, base_2m_hpa: u64) -> bool {
        let aligned_2m = base_2m_hpa & BLOCK_MASK_2M;
        if self
            .protected_l1_host_pas
            .iter()
            .any(|&pa| (pa & BLOCK_MASK_2M) == aligned_2m)
        {
            return true;
        }
        self.protected_l1_frames.iter().any(|&gpa| {
            self.l0_ept_table
                .lookup(gpa)
                .is_some_and(|d| d.is_valid() && (d.output_address() & BLOCK_MASK_2M) == aligned_2m)
        })
    }

    /// Map a 2MB Block in L0 EPT (GPA -> HPA), enforcing Theorem 6 on protected host PAs.
    pub fn map_l0_block_2m(
        &mut self,
        gpa: u64,
        hpa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        self.l0_ept_table.map_block_2m(gpa, hpa, perms, mem_type)?;
        let base_gpa = gpa & BLOCK_MASK_2M;
        let base_hpa = hpa & BLOCK_MASK_2M;
        let newly_backed: Vec<u64> = self
            .protected_l1_frames
            .iter()
            .copied()
            .filter(|&f| (f & BLOCK_MASK_2M) == base_gpa)
            .map(|f| base_hpa | (f & (BLOCK_SIZE_2M - 1)))
            .collect();
        for p in newly_backed {
            self.record_protected_host_pa(p);
        }
        if perms.write {
            let mut ro_perms = perms;
            ro_perms.write = false;
            let affected_pas: Vec<u64> = self
                .protected_l1_host_pas
                .iter()
                .copied()
                .filter(|&p| (p & BLOCK_MASK_2M) == base_hpa)
                .collect();
            for p in affected_pas {
                let alias_gpa = base_gpa | (p & (BLOCK_SIZE_2M - 1));
                self.l0_ept_table
                    .map_page(alias_gpa, p, ro_perms, mem_type)?;
                self.shadow_ept_table.downgrade_writable_for_pa(p);
            }
            if !self.protected_l1_host_pas.is_empty() {
                self.tlb.flush();
            }
        }
        Ok(())
    }

    /// Map a 2MB Block in L1 EPT (L2 GPA -> L1 GPA).
    pub fn map_l1_block_2m(
        &mut self,
        l2_gpa: u64,
        l1_gpa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        self.l1_ept_table
            .map_block_2m(l2_gpa, l1_gpa, perms, mem_type)
    }

    /// Map a 4KB page in L0 EPT (GPA -> HPA), enforcing Theorem 6 on protected L1 GPAs and alias HPAs.
    pub fn map_l0_page(
        &mut self,
        gpa: u64,
        hpa: u64,
        mut perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        let aligned_gpa = gpa & PAGE_MASK;
        let aligned_hpa = hpa & PAGE_MASK;
        if self.protected_l1_frames.contains(&aligned_gpa) {
            self.record_protected_host_pa(aligned_hpa);
        }
        if perms.write && self.is_host_pa_protected(aligned_hpa) {
            perms.write = false;
            self.shadow_ept_table.downgrade_writable_for_pa(aligned_hpa);
            self.tlb.flush();
        }
        self.l0_ept_table.map_page(gpa, hpa, perms, mem_type)
    }

    /// Map a 4KB page in L1 EPT (L2 GPA -> L1 GPA).
    pub fn map_l1_page(
        &mut self,
        l2_gpa: u64,
        l1_gpa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        self.l1_ept_table.map_page(l2_gpa, l1_gpa, perms, mem_type)
    }

    /// Invalidate shadow EPT translations for a specific GPA (INVEPT type 1).
    pub fn handle_invept_individual(&mut self, gpa: u64) {
        self.stats.invept_invalidations += 1;
        self.tlb.invalidate(gpa);
        if let Err(_unmap_fault) = self.shadow_ept_table.unmap_page(gpa & PAGE_MASK) {
            self.tlb.flush();
            self.shadow_ept_table.clear_all();
        }
    }

    /// Flush all shadow EPT translations (INVEPT type 2, all-context).
    pub fn handle_invept_all(&mut self) {
        self.stats.invept_invalidations += 1;
        self.tlb.flush();
        self.shadow_ept_table.clear_all();
    }
}

/// Decodes the architectural EPT memory type bits (`5:3`) from a raw EPT descriptor.
#[inline(always)]
const fn decode_ept_mem_type(raw: u64) -> MemoryType {
    match raw & EPT_MEM_TYPE_MASK {
        EPT_MEM_TYPE_UC => MemoryType::Uncacheable,
        EPT_MEM_TYPE_WC => MemoryType::WriteCombining,
        _ => MemoryType::NormalWriteBack,
    }
}

/// Conservatively combines L1 and L0 EPT memory types (Intel SDM Vol. 3C §29.3.7.2):
/// `Uncacheable` / `Device` dominates all types, and `WriteCombining` dominates `NormalWriteBack`.
#[inline(always)]
const fn combine_ept_mem_types(l1: MemoryType, l0: MemoryType) -> MemoryType {
    match (l1, l0) {
        (MemoryType::Uncacheable | MemoryType::Device, _)
        | (_, MemoryType::Uncacheable | MemoryType::Device) => MemoryType::Uncacheable,
        (MemoryType::WriteCombining, _) | (_, MemoryType::WriteCombining) => {
            MemoryType::WriteCombining
        }
        (MemoryType::NormalWriteBack, MemoryType::NormalWriteBack) => MemoryType::NormalWriteBack,
    }
}

/// Half-open interval overlap check for `[start_a, end_a)` and `[start_b, end_b)`.
#[inline(always)]
const fn ranges_overlap(start_a: u64, end_a: u64, start_b: u64, end_b: u64) -> bool {
    start_a < end_b && start_b < end_a
}

impl ShadowContext for ShadowEptContext {
    fn resolve_translation(&mut self, gpa: u64) -> Result<ShadowTranslationInfo, VirtFault> {
        let aligned_gpa = gpa & PAGE_MASK;

        // 1. Fast-Path: Check Shadow EPT TLB Cache
        if let Some(trans) = self.tlb.lookup(aligned_gpa) {
            self.stats.fast_path_hits += 1;
            return Ok(trans);
        }

        // 2. Fast-Path: Check Active Shadow EPT table
        if let Some(shadow_desc) = self.shadow_ept_table.lookup(aligned_gpa) {
            if shadow_desc.is_valid() {
                self.stats.fast_path_hits += 1;
                let trans = ShadowTranslationInfo {
                    guest_addr: aligned_gpa,
                    intermediate_addr: 0,
                    host_pa: shadow_desc.output_address(),
                    permissions: shadow_desc.permissions(),
                    mem_type: decode_ept_mem_type(shadow_desc.raw()),
                };
                self.tlb.insert(&trans);
                return Ok(trans);
            }
        }

        // 3. Walk L1 Virtual EPT: L2 GPA -> L1 GPA
        let l1_desc = self
            .l1_ept_table
            .lookup(aligned_gpa)
            .ok_or(VirtFault::TranslationFault {
                addr: aligned_gpa,
                level: 1,
            })?;

        if !l1_desc.is_valid() {
            return Err(VirtFault::TranslationFault {
                addr: aligned_gpa,
                level: 1,
            });
        }
        let l1_gpa = l1_desc.output_address();
        let l1_perms = l1_desc.permissions();

        // 4. Walk L0 EPT: L1 GPA -> HPA
        let l0_desc = self
            .l0_ept_table
            .lookup(l1_gpa)
            .ok_or(VirtFault::TranslationFault {
                addr: aligned_gpa,
                level: 1,
            })?;

        if !l0_desc.is_valid() {
            return Err(VirtFault::TranslationFault {
                addr: aligned_gpa,
                level: 1,
            });
        }
        let hpa = l0_desc.output_address();
        let l0_perms = l0_desc.permissions();

        // 5. Formal Invariant 2: Hypervisor & SMM Non-Overlap Check
        // Check both the accessed 4 KiB page and the full 2 MiB [paddr, paddr + 0x20_0000)
        // huge-page span whenever a large page mapping is active.
        if in_range(hpa, self.l0_hyp_private_base, self.l0_hyp_private_limit)
            || in_range(hpa, X86_SMM_BASE, X86_SMM_LIMIT)
        {
            return Err(VirtFault::HypervisorProtectedMemoryAccess {
                addr: aligned_gpa,
                attempted_pa: hpa,
            });
        }
        if l0_desc.is_large_page() {
            let base_2m_hpa = hpa & BLOCK_MASK_2M;
            let end_2m_hpa = base_2m_hpa.saturating_add(BLOCK_SIZE_2M);
            if ranges_overlap(
                base_2m_hpa,
                end_2m_hpa,
                self.l0_hyp_private_base,
                self.l0_hyp_private_limit,
            ) {
                return Err(VirtFault::HypervisorProtectedMemoryAccess {
                    addr: aligned_gpa,
                    attempted_pa: base_2m_hpa.max(self.l0_hyp_private_base),
                });
            }
            if ranges_overlap(base_2m_hpa, end_2m_hpa, X86_SMM_BASE, X86_SMM_LIMIT) {
                return Err(VirtFault::HypervisorProtectedMemoryAccess {
                    addr: aligned_gpa,
                    attempted_pa: base_2m_hpa.max(X86_SMM_BASE),
                });
            }
        }

        // 6. Formal Invariant 1: Spatial Memory Isolation Check
        if !in_range(hpa, self.l1_base_pa, self.l1_limit_pa) {
            return Err(VirtFault::IsolationViolation {
                addr: aligned_gpa,
                attempted_pa: hpa,
                allowed_base: self.l1_base_pa,
                allowed_limit: self.l1_limit_pa,
            });
        }

        // 7. Formal Invariant 3: Permission Monotonicity & Memory Type Composition
        let mut shadow_perms = l1_perms.intersect(l0_perms);
        if self.is_l1_table_protected(l1_gpa) || self.is_host_pa_protected(hpa) {
            shadow_perms.write = false;
        }
        if !shadow_perms.read && !shadow_perms.write && !shadow_perms.execute {
            return Err(VirtFault::PermissionFault {
                addr: aligned_gpa,
                requested_write: false,
                requested_exec: false,
            });
        }
        let shadow_mem_type = combine_ept_mem_types(
            decode_ept_mem_type(l1_desc.raw()),
            decode_ept_mem_type(l0_desc.raw()),
        );

        // 8. Install synthesized mapping into active Shadow EPT table
        let base_2m_hpa = hpa & BLOCK_MASK_2M;
        let end_2m_hpa = base_2m_hpa.saturating_add(BLOCK_SIZE_2M);
        let can_map_2m = l1_desc.is_large_page()
            && l0_desc.is_large_page()
            && (aligned_gpa & !BLOCK_MASK_2M) == 0
            && base_2m_hpa >= self.l1_base_pa
            && end_2m_hpa <= self.l1_limit_pa
            && !self
                .protected_l1_frames
                .iter()
                .any(|&f| (f & BLOCK_MASK_2M) == (l1_gpa & BLOCK_MASK_2M))
            && !self.host_pa_range_2m_has_protected(base_2m_hpa);

        if can_map_2m {
            let base_2m_gpa = aligned_gpa & BLOCK_MASK_2M;
            self.shadow_ept_table.map_block_2m(
                base_2m_gpa,
                base_2m_hpa,
                shadow_perms,
                shadow_mem_type,
            )?;
            self.tlb.insert_block(
                base_2m_gpa,
                base_2m_hpa,
                BLOCK_MASK_2M,
                shadow_perms,
                shadow_mem_type,
            );
        } else {
            self.shadow_ept_table
                .map_page(aligned_gpa, hpa, shadow_perms, shadow_mem_type)?;
        }

        let trans = ShadowTranslationInfo {
            guest_addr: aligned_gpa,
            intermediate_addr: l1_gpa,
            host_pa: hpa,
            permissions: shadow_perms,
            mem_type: shadow_mem_type,
        };

        self.tlb.insert(&trans);
        self.stats.translations_resolved += 1;
        Ok(trans)
    }

    fn handle_page_fault(
        &mut self,
        fault_addr: u64,
        is_write: bool,
    ) -> Result<ShadowTranslationInfo, VirtFault> {
        self.stats.ept_violations += 1;
        let aligned_addr = fault_addr & PAGE_MASK;

        // Write-Protection Trapping for L1 EPT synchronization (direct & aliased L2 GPA -> L1 GPA)
        if is_write {
            if self.is_l1_table_protected(aligned_addr) {
                self.stats.write_protect_traps += 1;
                self.tlb.flush();
                self.shadow_ept_table.clear_all();
                return Err(VirtFault::WriteProtectTrap {
                    frame_pa: aligned_addr,
                });
            }
            if let Some(l1_desc) = self.l1_ept_table.lookup(aligned_addr) {
                if l1_desc.is_valid() {
                    let l1_gpa = l1_desc.output_address();
                    let alias_hpa_protected = self.l0_ept_table.lookup(l1_gpa).is_some_and(|d| {
                        d.is_valid() && self.is_host_pa_protected(d.output_address())
                    });
                    if self.is_l1_table_protected(l1_gpa) || alias_hpa_protected {
                        self.stats.write_protect_traps += 1;
                        self.tlb.flush();
                        self.shadow_ept_table.clear_all();
                        return Err(VirtFault::WriteProtectTrap { frame_pa: l1_gpa });
                    }
                }
            }
        }

        let trans = self.resolve_translation(fault_addr)?;

        if !is_write && !trans.permissions.is_readable() {
            return Err(VirtFault::PermissionFault {
                addr: aligned_addr,
                requested_write: false,
                requested_exec: false,
            });
        }
        if is_write && !trans.permissions.is_writable() {
            return Err(VirtFault::PermissionFault {
                addr: aligned_addr,
                requested_write: true,
                requested_exec: false,
            });
        }

        Ok(trans)
    }

    fn translate_l0(&mut self, gpa: u64, is_write: bool) -> Result<u64, VirtFault> {
        let aligned_gpa = gpa & PAGE_MASK;

        // Write-Protection Trapping on protected L1 EPT frames
        if is_write && self.is_l1_table_protected(aligned_gpa) {
            self.stats.write_protect_traps += 1;
            self.tlb.flush();
            self.shadow_ept_table.clear_all();
            return Err(VirtFault::WriteProtectTrap {
                frame_pa: aligned_gpa,
            });
        }

        let l0_desc = self
            .l0_ept_table
            .lookup(aligned_gpa)
            .ok_or(VirtFault::TranslationFault {
                addr: aligned_gpa,
                level: 1,
            })?;

        if !l0_desc.is_valid() {
            return Err(VirtFault::TranslationFault {
                addr: aligned_gpa,
                level: 1,
            });
        }

        let hpa = l0_desc.output_address() | (gpa & !PAGE_MASK);
        if is_write && self.is_host_pa_protected(l0_desc.output_address()) {
            self.stats.write_protect_traps += 1;
            self.tlb.flush();
            self.shadow_ept_table.clear_all();
            return Err(VirtFault::WriteProtectTrap {
                frame_pa: aligned_gpa,
            });
        }

        // Hypervisor and SMM Private Memory Check (4 KiB + full 2 MiB span for large pages)
        if in_range(hpa, self.l0_hyp_private_base, self.l0_hyp_private_limit)
            || in_range(hpa, X86_SMM_BASE, X86_SMM_LIMIT)
        {
            return Err(VirtFault::HypervisorProtectedMemoryAccess {
                addr: aligned_gpa,
                attempted_pa: hpa,
            });
        }
        if l0_desc.is_large_page() {
            let base_2m_hpa = hpa & BLOCK_MASK_2M;
            let end_2m_hpa = base_2m_hpa.saturating_add(BLOCK_SIZE_2M);
            if ranges_overlap(
                base_2m_hpa,
                end_2m_hpa,
                self.l0_hyp_private_base,
                self.l0_hyp_private_limit,
            ) || ranges_overlap(base_2m_hpa, end_2m_hpa, X86_SMM_BASE, X86_SMM_LIMIT)
            {
                return Err(VirtFault::HypervisorProtectedMemoryAccess {
                    addr: aligned_gpa,
                    attempted_pa: hpa,
                });
            }
        }

        // Spatial isolation check
        if !in_range(hpa, self.l1_base_pa, self.l1_limit_pa) {
            return Err(VirtFault::IsolationViolation {
                addr: aligned_gpa,
                attempted_pa: hpa,
                allowed_base: self.l1_base_pa,
                allowed_limit: self.l1_limit_pa,
            });
        }

        if !is_write && !l0_desc.permissions().is_readable() {
            return Err(VirtFault::PermissionFault {
                addr: aligned_gpa,
                requested_write: false,
                requested_exec: false,
            });
        }
        if is_write && !l0_desc.is_writable() {
            return Err(VirtFault::PermissionFault {
                addr: aligned_gpa,
                requested_write: true,
                requested_exec: false,
            });
        }

        Ok(hpa)
    }

    fn register_and_protect_l1_table(&mut self, frame_pa: u64) -> Result<(), VirtFault> {
        let aligned_pa = frame_pa & PAGE_MASK;
        if !self.protected_l1_frames.contains(&aligned_pa) {
            self.protected_l1_frames.push(aligned_pa);
        }
        if let Some(desc) = self.l0_ept_table.lookup(aligned_pa) {
            if desc.is_valid() {
                let target_pa = desc.output_address();
                self.record_protected_host_pa(target_pa);
                self.l0_ept_table.downgrade_all_aliases_for_pa(target_pa)?;
                if let Err(_alias_fault) = self
                    .shadow_ept_table
                    .downgrade_all_aliases_for_pa(target_pa)
                {
                    self.shadow_ept_table.downgrade_writable_for_pa(target_pa);
                }
            }
        }
        self.tlb.flush();
        Ok(())
    }

    #[inline(always)]
    fn is_l1_table_protected(&self, frame_pa: u64) -> bool {
        self.protected_l1_frames.contains(&(frame_pa & PAGE_MASK))
    }

    fn invalidate_tlb(&mut self, addr: u64) {
        self.handle_invept_individual(addr);
    }

    fn flush_tlb(&mut self) {
        self.handle_invept_all();
    }

    fn protected_l1_frames(&self) -> &[u64] {
        &self.protected_l1_frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ept_memory_type_preservation_and_uc_dominance() {
        let mut ctx = ShadowEptContext::new(0x4000_0000, 0x8000_0000, 0x2000_0000, 0x3000_0000);

        // 1. L1 WriteBack + L0 Uncacheable => Uncacheable (UC dominates)
        ctx.map_l1_page(
            0x1000,
            0x4000_1000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        ctx.map_l0_page(
            0x4000_1000,
            0x5000_1000,
            MemoryPermissions::READ_WRITE,
            MemoryType::Uncacheable,
        )
        .unwrap();
        let t1 = ctx.resolve_translation(0x1000).unwrap();
        assert_eq!(t1.mem_type, MemoryType::Uncacheable);

        // Flush TLB only so Fast-Path 2 (shadow_ept_table lookup) is exercised!
        ctx.tlb.flush();
        let t1_shadow_hit = ctx.resolve_translation(0x1000).unwrap();
        assert_eq!(t1_shadow_hit.mem_type, MemoryType::Uncacheable);

        // 2. L1 WriteCombining + L0 WriteBack => WriteCombining
        ctx.map_l1_page(
            0x2000,
            0x4000_2000,
            MemoryPermissions::READ_WRITE,
            MemoryType::WriteCombining,
        )
        .unwrap();
        ctx.map_l0_page(
            0x4000_2000,
            0x5000_2000,
            MemoryPermissions::READ_WRITE,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        let t2 = ctx.resolve_translation(0x2000).unwrap();
        assert_eq!(t2.mem_type, MemoryType::WriteCombining);
    }

    #[test]
    fn test_2m_huge_page_interior_overlap_with_hyp_and_smm_rejected() {
        // Hypervisor private carve-out [0x5010_0000, 0x5018_0000) inside 2 MiB block [0x5000_0000, 0x5020_0000)
        let mut ctx = ShadowEptContext::new(0x0000_0000, 0x8000_0000, 0x5010_0000, 0x5018_0000);
        ctx.map_l1_block_2m(
            0x1000_0000,
            0x4000_0000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        ctx.map_l0_block_2m(
            0x4000_0000,
            0x5000_0000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();

        // Even though base HPA 0x5000_0000 is below 0x5010_0000, the 2 MiB block overlaps hyp private memory!
        let err = ctx.resolve_translation(0x1000_0000).unwrap_err();
        assert!(matches!(
            err,
            VirtFault::HypervisorProtectedMemoryAccess { .. }
        ));

        // 2 MiB block [0x0000_0000, 0x0020_0000) overlaps SMM [0x000A_0000, 0x0010_0000)
        ctx.map_l1_block_2m(
            0x2000_0000,
            0x4200_0000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        ctx.map_l0_block_2m(
            0x4200_0000,
            0x0000_0000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .unwrap();
        let smm_err = ctx.resolve_translation(0x2000_0000).unwrap_err();
        assert!(matches!(
            smm_err,
            VirtFault::HypervisorProtectedMemoryAccess { .. }
        ));
    }
}
