//! 4-Level x86-64 EPT (Extended Page Tables) Radix Tree with 2MB/1GB Blocks & Dynamic Shattering.

use alloc::boxed::Box;
use core::fmt;

use super::constants::*;
use crate::virt::traits::{
    MemoryPermissions, MemoryType, PageDescriptorTrait, TwoDimensionalPageTable, VirtFault,
};

/// 64-bit Intel EPT Paging-Structure Entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct EptDescriptor(pub u64);

impl EptDescriptor {
    #[inline(always)]
    pub const fn raw(self) -> u64 {
        self.0
    }

    #[inline(always)]
    pub const fn is_valid(self) -> bool {
        (self.0 & (EPT_READ | EPT_WRITE | EPT_EXECUTE)) != 0
    }

    #[inline(always)]
    pub const fn is_readable(self) -> bool {
        (self.0 & EPT_READ) != 0
    }

    #[inline(always)]
    pub const fn is_writable(self) -> bool {
        (self.0 & EPT_WRITE) != 0
    }

    #[inline(always)]
    pub const fn is_executable(self) -> bool {
        (self.0 & EPT_EXECUTE) != 0
    }

    #[inline(always)]
    pub const fn is_large_page(self) -> bool {
        (self.0 & EPT_LARGE_PAGE) != 0
    }

    #[inline(always)]
    pub const fn output_address(self) -> u64 {
        self.0 & EPT_PHYS_ADDR_MASK
    }

    #[inline(always)]
    pub const fn block_output_address(self, level: u32) -> u64 {
        match level {
            3 => self.0 & BLOCK_MASK_1G,
            2 => self.0 & BLOCK_MASK_2M,
            _ => self.output_address(),
        }
    }
}

impl PageDescriptorTrait for EptDescriptor {
    fn raw(&self) -> u64 {
        self.0
    }

    fn output_address(&self) -> u64 {
        EptDescriptor::output_address(*self)
    }

    fn is_valid(&self) -> bool {
        EptDescriptor::is_valid(*self)
    }

    fn is_writable(&self) -> bool {
        EptDescriptor::is_writable(*self)
    }

    fn is_executable(&self) -> bool {
        EptDescriptor::is_executable(*self)
    }

    fn permissions(&self) -> MemoryPermissions {
        MemoryPermissions {
            read: self.is_readable(),
            write: EptDescriptor::is_writable(*self),
            execute: EptDescriptor::is_executable(*self),
        }
    }
}

impl fmt::Display for EptDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "EPT-Desc(pa={:#x}, r={}, w={}, x={}, large={})",
            self.output_address(),
            self.is_readable(),
            self.is_writable(),
            self.is_executable(),
            self.is_large_page(),
        )
    }
}

/// Nodes within the 4-level EPT Radix Tree.
enum EptRadixNode {
    /// Intermediate table branch (PML4, PDPT, or PD)
    Branch {
        children: Box<[Option<EptRadixNode>; ENTRIES_PER_TABLE]>,
    },
    /// Direct large-page mapping (Level 3 = 1GB, Level 2 = 2MB)
    Block {
        level: u32,
        descriptor: EptDescriptor,
    },
    /// 4KB leaf page entry (Level 1 PT)
    Leaf { descriptor: EptDescriptor },
}

/// Recursively count the number of allocated table pages in an EPT radix subtree.
fn count_allocated_subtables(node: &EptRadixNode) -> usize {
    match node {
        EptRadixNode::Branch { children } => {
            let mut count = 1;
            for child in children.iter().flatten() {
                count += count_allocated_subtables(child);
            }
            count
        }
        EptRadixNode::Block { .. } | EptRadixNode::Leaf { .. } => 0,
    }
}

/// 4-Level x86-64 EPT Page Table Structure (PML4 -> PDPT -> PD -> PT).
pub struct EptRadixTable {
    root_children: Box<[Option<EptRadixNode>; ENTRIES_PER_TABLE]>,
    allocated_tables: usize,
    max_quota: usize,
}

impl EptRadixTable {
    /// Create a new EPT radix table with a maximum quota limit.
    pub fn new(max_quota: usize) -> Self {
        Self {
            root_children: Box::new(core::array::from_fn(|_| None)),
            allocated_tables: 1, // Root PML4 table allocated
            max_quota,
        }
    }

    #[inline(always)]
    fn check_quota(&self) -> Result<(), VirtFault> {
        if self.allocated_tables >= self.max_quota {
            Err(VirtFault::QuotaExceeded {
                allocated: self.allocated_tables,
                max: self.max_quota,
            })
        } else {
            Ok(())
        }
    }

    #[inline(always)]
    fn encode_flags(perms: MemoryPermissions, mem_type: MemoryType) -> u64 {
        let mut flags = 0u64;
        if perms.read {
            flags |= EPT_READ;
        }
        if perms.write {
            flags |= EPT_WRITE;
        }
        if perms.execute {
            flags |= EPT_EXECUTE;
        }
        flags |= match mem_type {
            MemoryType::NormalWriteBack => EPT_MEM_TYPE_WB,
            MemoryType::Uncacheable => EPT_MEM_TYPE_UC,
            MemoryType::WriteCombining => EPT_MEM_TYPE_WC,
            MemoryType::Device => EPT_MEM_TYPE_UC,
        };
        flags |= EPT_ACCESSED | EPT_DIRTY;
        flags
    }

    /// Shatter a Level 3 PDPT (1GB) block into 512 Level 2 PD (2MB) blocks if present at `(l4_idx, l3_idx)`.
    fn shatter_1g_block_if_needed(
        &mut self,
        l4_idx: usize,
        l3_idx: usize,
    ) -> Result<(), VirtFault> {
        let block_1g_info = match &self.root_children[l4_idx] {
            Some(EptRadixNode::Branch { children, .. }) => match &children[l3_idx] {
                Some(EptRadixNode::Block {
                    level: 3,
                    descriptor,
                }) => Some((
                    descriptor.block_output_address(3),
                    descriptor.raw() & !EPT_PHYS_ADDR_MASK,
                )),
                _ => None,
            },
            _ => None,
        };

        if let Some((base_1g_pa, block_flags)) = block_1g_info {
            self.check_quota()?;
            let mut l2_blocks: Box<[Option<EptRadixNode>; ENTRIES_PER_TABLE]> =
                Box::new(core::array::from_fn(|_| None));
            for i in 0..ENTRIES_PER_TABLE {
                let block_2m_pa = base_1g_pa + (i as u64 * BLOCK_SIZE_2M);
                let block_2m_desc = (block_2m_pa & BLOCK_MASK_2M) | block_flags | EPT_LARGE_PAGE;
                l2_blocks[i] = Some(EptRadixNode::Block {
                    level: 2,
                    descriptor: EptDescriptor(block_2m_desc),
                });
            }
            if let Some(EptRadixNode::Branch { children, .. }) = &mut self.root_children[l4_idx] {
                children[l3_idx] = Some(EptRadixNode::Branch {
                    children: l2_blocks,
                });
                self.allocated_tables += 1;
            }
        }
        Ok(())
    }
}

impl TwoDimensionalPageTable for EptRadixTable {
    type Descriptor = EptDescriptor;

    fn map_page(
        &mut self,
        gpa: u64,
        hpa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        if (gpa & !PAGE_MASK) != 0 {
            return Err(VirtFault::AddressMisaligned(gpa));
        }
        if (hpa & !PAGE_MASK) != 0 {
            return Err(VirtFault::AddressMisaligned(hpa));
        }

        let l4_idx = ((gpa >> LEVEL4_PML4_SHIFT) & INDEX_MASK) as usize;
        let l3_idx = ((gpa >> LEVEL3_PDPT_SHIFT) & INDEX_MASK) as usize;
        let l2_idx = ((gpa >> LEVEL2_PD_SHIFT) & INDEX_MASK) as usize;
        let l1_idx = ((gpa >> LEVEL1_PT_SHIFT) & INDEX_MASK) as usize;

        // Traverse / allocate Level 4 PML4
        if self.root_children[l4_idx].is_none() {
            self.check_quota()?;
            self.root_children[l4_idx] = Some(EptRadixNode::Branch {
                children: Box::new(core::array::from_fn(|_| None)),
            });
            self.allocated_tables += 1;
        }

        // If Level 3 PDPT is a 1GB Block, shatter it into 512 x 2MB blocks first
        self.shatter_1g_block_if_needed(l4_idx, l3_idx)?;

        // Traverse / allocate Level 3 PDPT
        let l3_missing = match &self.root_children[l4_idx] {
            Some(EptRadixNode::Branch { children, .. }) => children[l3_idx].is_none(),
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 4,
                })
            }
        };
        if l3_missing {
            self.check_quota()?;
            if let Some(EptRadixNode::Branch { children, .. }) = &mut self.root_children[l4_idx] {
                children[l3_idx] = Some(EptRadixNode::Branch {
                    children: Box::new(core::array::from_fn(|_| None)),
                });
                self.allocated_tables += 1;
            }
        }

        // Check Level 2 PD: if it's a 2MB Block, shatter it into 512 4KB pages!
        let l2_info = match &self.root_children[l4_idx] {
            Some(EptRadixNode::Branch { children: l3_c, .. }) => match &l3_c[l3_idx] {
                Some(EptRadixNode::Branch { children: l2_c, .. }) => match &l2_c[l2_idx] {
                    Some(EptRadixNode::Block {
                        level: 2,
                        descriptor,
                    }) => Some((
                        true,
                        descriptor.block_output_address(2),
                        descriptor.raw() & !EPT_PHYS_ADDR_MASK,
                    )),
                    None => Some((false, 0, 0)),
                    _ => None,
                },
                _ => {
                    return Err(VirtFault::TranslationFault {
                        addr: gpa,
                        level: 3,
                    })
                }
            },
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 4,
                })
            }
        };

        if let Some((is_block, block_base_pa, block_flags)) = l2_info {
            self.check_quota()?;
            if is_block {
                let mut l1_pages: Box<[Option<EptRadixNode>; ENTRIES_PER_TABLE]> =
                    Box::new(core::array::from_fn(|_| None));
                for i in 0..ENTRIES_PER_TABLE {
                    let leaf_pa = block_base_pa + (i as u64 * PAGE_SIZE);
                    let leaf_desc = (leaf_pa & PAGE_MASK) | (block_flags & !EPT_LARGE_PAGE);
                    l1_pages[i] = Some(EptRadixNode::Leaf {
                        descriptor: EptDescriptor(leaf_desc),
                    });
                }
                if let Some(EptRadixNode::Branch { children: l3_c, .. }) =
                    &mut self.root_children[l4_idx]
                {
                    if let Some(EptRadixNode::Branch { children: l2_c, .. }) = &mut l3_c[l3_idx] {
                        l2_c[l2_idx] = Some(EptRadixNode::Branch { children: l1_pages });
                        self.allocated_tables += 1;
                    }
                }
            } else if let Some(EptRadixNode::Branch { children: l3_c, .. }) =
                &mut self.root_children[l4_idx]
            {
                if let Some(EptRadixNode::Branch { children: l2_c, .. }) = &mut l3_c[l3_idx] {
                    l2_c[l2_idx] = Some(EptRadixNode::Branch {
                        children: Box::new(core::array::from_fn(|_| None)),
                    });
                    self.allocated_tables += 1;
                }
            }
        }

        // Install Level 1 Leaf entry
        let l4_branch = self.root_children[l4_idx].as_mut().unwrap();
        let l3_children = match l4_branch {
            EptRadixNode::Branch { children, .. } => children,
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 4,
                })
            }
        };
        let l3_branch = l3_children[l3_idx].as_mut().unwrap();
        let l2_children = match l3_branch {
            EptRadixNode::Branch { children, .. } => children,
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 3,
                })
            }
        };
        let l2_branch = l2_children[l2_idx].as_mut().unwrap();
        let l1_children = match l2_branch {
            EptRadixNode::Branch { children, .. } => children,
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 2,
                })
            }
        };

        let raw = (hpa & PAGE_MASK) | Self::encode_flags(perms, mem_type);
        l1_children[l1_idx] = Some(EptRadixNode::Leaf {
            descriptor: EptDescriptor(raw),
        });

        Ok(())
    }

    fn map_block_2m(
        &mut self,
        gpa: u64,
        hpa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        if (gpa & !BLOCK_MASK_2M) != 0 {
            return Err(VirtFault::AddressMisaligned(gpa));
        }
        if (hpa & !BLOCK_MASK_2M) != 0 {
            return Err(VirtFault::AddressMisaligned(hpa));
        }

        let l4_idx = ((gpa >> LEVEL4_PML4_SHIFT) & INDEX_MASK) as usize;
        let l3_idx = ((gpa >> LEVEL3_PDPT_SHIFT) & INDEX_MASK) as usize;
        let l2_idx = ((gpa >> LEVEL2_PD_SHIFT) & INDEX_MASK) as usize;

        // Traverse / allocate Level 4 PML4
        if self.root_children[l4_idx].is_none() {
            self.check_quota()?;
            self.root_children[l4_idx] = Some(EptRadixNode::Branch {
                children: Box::new(core::array::from_fn(|_| None)),
            });
            self.allocated_tables += 1;
        }

        // If Level 3 PDPT is a 1GB Block, shatter it into 512 x 2MB blocks
        self.shatter_1g_block_if_needed(l4_idx, l3_idx)?;

        // Traverse / allocate Level 3 PDPT
        let l3_missing = match &self.root_children[l4_idx] {
            Some(EptRadixNode::Branch { children, .. }) => children[l3_idx].is_none(),
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 4,
                })
            }
        };
        if l3_missing {
            self.check_quota()?;
            if let Some(EptRadixNode::Branch { children, .. }) = &mut self.root_children[l4_idx] {
                children[l3_idx] = Some(EptRadixNode::Branch {
                    children: Box::new(core::array::from_fn(|_| None)),
                });
                self.allocated_tables += 1;
            }
        }

        // Install Level 2 2MB Block
        let l4_branch = self.root_children[l4_idx].as_mut().unwrap();
        let l3_children = match l4_branch {
            EptRadixNode::Branch { children, .. } => children,
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 4,
                })
            }
        };
        let l3_branch = l3_children[l3_idx].as_mut().unwrap();
        let l2_children = match l3_branch {
            EptRadixNode::Branch { children, .. } => children,
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 3,
                })
            }
        };

        let raw = (hpa & BLOCK_MASK_2M) | Self::encode_flags(perms, mem_type) | EPT_LARGE_PAGE;
        let old = l2_children[l2_idx].replace(EptRadixNode::Block {
            level: 2,
            descriptor: EptDescriptor(raw),
        });
        if let Some(old_node) = old {
            let reclaimed = count_allocated_subtables(&old_node);
            self.allocated_tables = self.allocated_tables.saturating_sub(reclaimed);
        }

        Ok(())
    }

    fn map_block_1g(
        &mut self,
        gpa: u64,
        hpa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        if (gpa & !BLOCK_MASK_1G) != 0 {
            return Err(VirtFault::AddressMisaligned(gpa));
        }
        if (hpa & !BLOCK_MASK_1G) != 0 {
            return Err(VirtFault::AddressMisaligned(hpa));
        }

        let l4_idx = ((gpa >> LEVEL4_PML4_SHIFT) & INDEX_MASK) as usize;
        let l3_idx = ((gpa >> LEVEL3_PDPT_SHIFT) & INDEX_MASK) as usize;

        if self.root_children[l4_idx].is_none() {
            self.check_quota()?;
            self.root_children[l4_idx] = Some(EptRadixNode::Branch {
                children: Box::new(core::array::from_fn(|_| None)),
            });
            self.allocated_tables += 1;
        }

        let l4_branch = self.root_children[l4_idx].as_mut().unwrap();
        let l3_children = match l4_branch {
            EptRadixNode::Branch { children, .. } => children,
            _ => {
                return Err(VirtFault::TranslationFault {
                    addr: gpa,
                    level: 4,
                })
            }
        };

        let raw = (hpa & BLOCK_MASK_1G) | Self::encode_flags(perms, mem_type) | EPT_LARGE_PAGE;
        let old = l3_children[l3_idx].replace(EptRadixNode::Block {
            level: 3,
            descriptor: EptDescriptor(raw),
        });
        if let Some(old_node) = old {
            let reclaimed = count_allocated_subtables(&old_node);
            self.allocated_tables = self.allocated_tables.saturating_sub(reclaimed);
        }

        Ok(())
    }

    fn unmap_page(&mut self, gpa: u64) -> Result<Option<u64>, VirtFault> {
        if (gpa & !PAGE_MASK) != 0 {
            return Err(VirtFault::AddressMisaligned(gpa));
        }

        let l4_idx = ((gpa >> LEVEL4_PML4_SHIFT) & INDEX_MASK) as usize;
        let l3_idx = ((gpa >> LEVEL3_PDPT_SHIFT) & INDEX_MASK) as usize;
        let l2_idx = ((gpa >> LEVEL2_PD_SHIFT) & INDEX_MASK) as usize;
        let l1_idx = ((gpa >> LEVEL1_PT_SHIFT) & INDEX_MASK) as usize;

        if self.root_children[l4_idx].is_none() {
            return Ok(None);
        }

        // If Level 3 PDPT is a 1GB Block, shatter it into 512 x 2MB blocks first
        self.shatter_1g_block_if_needed(l4_idx, l3_idx)?;

        // If it's a 2MB block, shatter it first
        let l2_block_info = match &self.root_children[l4_idx] {
            Some(EptRadixNode::Branch { children: l3_c, .. }) => match &l3_c[l3_idx] {
                Some(EptRadixNode::Branch { children: l2_c, .. }) => match &l2_c[l2_idx] {
                    Some(EptRadixNode::Block {
                        level: 2,
                        descriptor,
                    }) => Some((
                        descriptor.block_output_address(2),
                        descriptor.raw() & !EPT_PHYS_ADDR_MASK,
                    )),
                    _ => None,
                },
                _ => return Ok(None),
            },
            _ => return Ok(None),
        };

        if let Some((block_base_pa, block_flags)) = l2_block_info {
            self.check_quota()?;
            let mut l1_pages: Box<[Option<EptRadixNode>; ENTRIES_PER_TABLE]> =
                Box::new(core::array::from_fn(|_| None));
            for i in 0..ENTRIES_PER_TABLE {
                let leaf_pa = block_base_pa + (i as u64 * PAGE_SIZE);
                let leaf_desc = (leaf_pa & PAGE_MASK) | (block_flags & !EPT_LARGE_PAGE);
                l1_pages[i] = Some(EptRadixNode::Leaf {
                    descriptor: EptDescriptor(leaf_desc),
                });
            }
            if let Some(EptRadixNode::Branch { children: l3_c, .. }) =
                &mut self.root_children[l4_idx]
            {
                if let Some(EptRadixNode::Branch { children: l2_c, .. }) = &mut l3_c[l3_idx] {
                    l2_c[l2_idx] = Some(EptRadixNode::Branch { children: l1_pages });
                    self.allocated_tables += 1;
                }
            }
        }

        let l4_node = match self.root_children[l4_idx].as_mut() {
            Some(n) => n,
            None => return Ok(None),
        };
        let l3_children = match l4_node {
            EptRadixNode::Branch { children, .. } => children,
            _ => return Ok(None),
        };
        let l3_node = match l3_children[l3_idx].as_mut() {
            Some(n) => n,
            None => return Ok(None),
        };
        let l2_children = match l3_node {
            EptRadixNode::Branch { children, .. } => children,
            _ => return Ok(None),
        };
        let l2_node = match l2_children[l2_idx].as_mut() {
            Some(n) => n,
            None => return Ok(None),
        };
        let l1_children = match l2_node {
            EptRadixNode::Branch { children, .. } => children,
            _ => return Ok(None),
        };

        if let Some(EptRadixNode::Leaf { descriptor }) = l1_children[l1_idx].take() {
            Ok(Some(descriptor.output_address()))
        } else {
            Ok(None)
        }
    }

    #[inline]
    fn lookup(&self, gpa: u64) -> Option<Self::Descriptor> {
        let l4_idx = ((gpa >> LEVEL4_PML4_SHIFT) & INDEX_MASK) as usize;
        let l3_idx = ((gpa >> LEVEL3_PDPT_SHIFT) & INDEX_MASK) as usize;
        let l2_idx = ((gpa >> LEVEL2_PD_SHIFT) & INDEX_MASK) as usize;
        let l1_idx = ((gpa >> LEVEL1_PT_SHIFT) & INDEX_MASK) as usize;

        let l4_node = self.root_children[l4_idx].as_ref()?;
        let l3_children = match l4_node {
            EptRadixNode::Branch { children, .. } => children,
            _ => return None,
        };

        let l3_node = l3_children[l3_idx].as_ref()?;
        match l3_node {
            EptRadixNode::Block {
                level: 3,
                descriptor,
            } => {
                let offset = gpa & (BLOCK_SIZE_1G - 1);
                let out_pa = descriptor.block_output_address(3) | offset;
                let raw = (descriptor.raw() & !EPT_PHYS_ADDR_MASK) | (out_pa & PAGE_MASK);
                Some(EptDescriptor(raw))
            }
            EptRadixNode::Branch { children, .. } => {
                let l2_node = children[l2_idx].as_ref()?;
                match l2_node {
                    EptRadixNode::Block {
                        level: 2,
                        descriptor,
                    } => {
                        let offset = gpa & (BLOCK_SIZE_2M - 1);
                        let out_pa = descriptor.block_output_address(2) | offset;
                        let raw = (descriptor.raw() & !EPT_PHYS_ADDR_MASK) | (out_pa & PAGE_MASK);
                        Some(EptDescriptor(raw))
                    }
                    EptRadixNode::Branch { children: l1_c, .. } => match l1_c[l1_idx].as_ref()? {
                        EptRadixNode::Leaf { descriptor } if descriptor.is_valid() => {
                            Some(*descriptor)
                        }
                        _ => None,
                    },
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn clear_all(&mut self) {
        *self.root_children = core::array::from_fn(|_| None);
        self.allocated_tables = 1;
    }

    fn allocated_tables(&self) -> usize {
        self.allocated_tables
    }
}

impl EptRadixTable {
    /// Downgrades any writable leaf or huge-page descriptor targeting `target_hpa` to read-only.
    pub fn downgrade_writable_for_pa(&mut self, target_hpa: u64) {
        let aligned_hpa = target_hpa & PAGE_MASK;
        fn walk(node: &mut EptRadixNode, aligned_hpa: u64) {
            match node {
                EptRadixNode::Leaf { descriptor } => {
                    if descriptor.is_valid()
                        && descriptor.is_writable()
                        && descriptor.output_address() == aligned_hpa
                    {
                        descriptor.0 &= !EPT_WRITE;
                    }
                }
                EptRadixNode::Block { level, descriptor } => {
                    let mask = if *level == 3 {
                        BLOCK_MASK_1G
                    } else {
                        BLOCK_MASK_2M
                    };
                    if descriptor.is_valid()
                        && descriptor.is_writable()
                        && descriptor.block_output_address(*level) == (aligned_hpa & mask)
                    {
                        descriptor.0 &= !EPT_WRITE;
                    }
                }
                EptRadixNode::Branch { children } => {
                    for child in children.iter_mut().flatten() {
                        walk(child, aligned_hpa);
                    }
                }
            }
        }
        for child in self.root_children.iter_mut().flatten() {
            walk(child, aligned_hpa);
        }
    }

    /// Shatters any 1 GiB / 2 MiB block and downgrades EVERY writable 4 KiB GPA (including aliases)
    /// targeting `target_hpa` to read-only while preserving sibling pages and memory types.
    pub fn downgrade_all_aliases_for_pa(&mut self, target_hpa: u64) -> Result<(), VirtFault> {
        let aligned_hpa = target_hpa & PAGE_MASK;
        let mut aliases: alloc::vec::Vec<(u64, u64)> = alloc::vec::Vec::new();
        for (l4_idx, l4_opt) in self.root_children.iter().enumerate() {
            let Some(EptRadixNode::Branch { children: l3_c }) = l4_opt else {
                continue;
            };
            let l4_base = (l4_idx as u64) << LEVEL4_PML4_SHIFT;
            for (l3_idx, l3_opt) in l3_c.iter().enumerate() {
                let Some(l3_node) = l3_opt else { continue };
                let l3_base = l4_base | ((l3_idx as u64) << LEVEL3_PDPT_SHIFT);
                match l3_node {
                    EptRadixNode::Block {
                        level: 3,
                        descriptor,
                    } if descriptor.is_valid()
                        && descriptor.is_writable()
                        && descriptor.block_output_address(3) == (aligned_hpa & BLOCK_MASK_1G) =>
                    {
                        aliases.push((
                            l3_base | (aligned_hpa & (BLOCK_SIZE_1G - 1)),
                            descriptor.raw(),
                        ));
                    }
                    EptRadixNode::Branch { children: l2_c } => {
                        for (l2_idx, l2_opt) in l2_c.iter().enumerate() {
                            let Some(l2_node) = l2_opt else { continue };
                            let l2_base = l3_base | ((l2_idx as u64) << LEVEL2_PD_SHIFT);
                            match l2_node {
                                EptRadixNode::Block {
                                    level: 2,
                                    descriptor,
                                } if descriptor.is_valid()
                                    && descriptor.is_writable()
                                    && descriptor.block_output_address(2)
                                        == (aligned_hpa & BLOCK_MASK_2M) =>
                                {
                                    aliases.push((
                                        l2_base | (aligned_hpa & (BLOCK_SIZE_2M - 1)),
                                        descriptor.raw(),
                                    ));
                                }
                                EptRadixNode::Branch { children: l1_c } => {
                                    for (l1_idx, l1_opt) in l1_c.iter().enumerate() {
                                        if let Some(EptRadixNode::Leaf { descriptor }) = l1_opt {
                                            if descriptor.is_valid()
                                                && descriptor.is_writable()
                                                && descriptor.output_address() == aligned_hpa
                                            {
                                                aliases.push((
                                                    l2_base | ((l1_idx as u64) << LEVEL1_PT_SHIFT),
                                                    descriptor.raw(),
                                                ));
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        for (gpa, raw) in aliases {
            let desc = EptDescriptor(raw);
            let mut ro_perms = desc.permissions();
            ro_perms.write = false;
            let mem_type = match raw & EPT_MEM_TYPE_MASK {
                EPT_MEM_TYPE_UC => MemoryType::Uncacheable,
                EPT_MEM_TYPE_WC => MemoryType::WriteCombining,
                _ => MemoryType::NormalWriteBack,
            };
            self.map_page(gpa, aligned_hpa, ro_perms, mem_type)?;
        }
        Ok(())
    }
}
