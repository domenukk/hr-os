//! 4-Level ARMv8-A Stage-2 Radix Page Table Engine with Block Mapping and Shattering.

use alloc::boxed::Box;
use core::fmt;

use super::constants::*;
use crate::virt::traits::{
    MemoryPermissions, MemoryType, PageDescriptorTrait, TwoDimensionalPageTable, VirtFault,
};

/// Errors arising during stage-2 radix table operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RadixError {
    AddressMisaligned(u64),
    QuotaExceeded { allocated: usize, max: usize },
    InvalidLevel(u32),
    EntryAlreadyMapped(u64),
}

impl fmt::Display for RadixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddressMisaligned(addr) => {
                write!(f, "Address {addr:#x} is misaligned for requested granule")
            }
            Self::QuotaExceeded { allocated, max } => {
                write!(
                    f,
                    "Shadow page quota exceeded: {allocated}/{max} pages allocated"
                )
            }
            Self::InvalidLevel(lvl) => write!(f, "Invalid page table level: {lvl}"),
            Self::EntryAlreadyMapped(ipa) => {
                write!(f, "IPA {ipa:#x} is already mapped in stage-2 table")
            }
        }
    }
}

impl From<RadixError> for VirtFault {
    fn from(err: RadixError) -> Self {
        match err {
            RadixError::AddressMisaligned(a) => VirtFault::AddressMisaligned(a),
            RadixError::QuotaExceeded { allocated, max } => {
                VirtFault::QuotaExceeded { allocated, max }
            }
            RadixError::InvalidLevel(l) => VirtFault::TranslationFault { addr: 0, level: l },
            RadixError::EntryAlreadyMapped(a) => VirtFault::TranslationFault { addr: a, level: 3 },
        }
    }
}

/// A parsed Stage-2 64-bit descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Stage2Descriptor(pub u64);

impl Stage2Descriptor {
    pub const fn invalid() -> Self {
        Self(0)
    }

    pub const fn is_valid(self) -> bool {
        (self.0 & S2_DESC_VALID) != 0
    }

    pub const fn is_table(self) -> bool {
        self.is_valid() && ((self.0 & S2_DESC_TYPE_MASK) == S2_DESC_TYPE_TABLE_OR_PAGE)
    }

    pub const fn is_block(self) -> bool {
        self.is_valid() && ((self.0 & S2_DESC_TYPE_MASK) == S2_DESC_TYPE_BLOCK)
    }

    pub const fn is_page(self) -> bool {
        self.is_valid() && ((self.0 & S2_DESC_TYPE_MASK) == S2_DESC_TYPE_TABLE_OR_PAGE)
    }

    pub const fn output_address(self) -> u64 {
        self.0 & PAGE_MASK & 0x0000_FFFF_FFFF_F000
    }

    pub const fn block_output_address(self, level: u32) -> u64 {
        match level {
            1 => self.0 & BLOCK_MASK_1G & 0x0000_FFFF_FFFF_0000,
            2 => self.0 & BLOCK_MASK_2M & 0x0000_FFFF_FFFF_0000,
            _ => self.output_address(),
        }
    }

    pub const fn permissions(self) -> u64 {
        self.0 & S2_AP_READ_WRITE
    }

    pub const fn is_writable(self) -> bool {
        self.permissions() == S2_AP_READ_WRITE
    }

    pub const fn is_readable(self) -> bool {
        self.permissions() == S2_AP_READ_ONLY || self.permissions() == S2_AP_READ_WRITE
    }

    pub const fn is_executable(self) -> bool {
        (self.0 & S2_XN_MASK) == 0
    }

    pub const fn raw(self) -> u64 {
        self.0
    }
}

impl PageDescriptorTrait for Stage2Descriptor {
    fn raw(&self) -> u64 {
        self.0
    }

    fn output_address(&self) -> u64 {
        Stage2Descriptor::output_address(*self)
    }

    fn is_valid(&self) -> bool {
        Stage2Descriptor::is_valid(*self)
    }

    fn is_writable(&self) -> bool {
        Stage2Descriptor::is_writable(*self)
    }

    fn is_executable(&self) -> bool {
        Stage2Descriptor::is_executable(*self)
    }

    fn permissions(&self) -> MemoryPermissions {
        MemoryPermissions {
            read: Stage2Descriptor::is_readable(*self),
            write: Stage2Descriptor::is_writable(*self),
            execute: Stage2Descriptor::is_executable(*self),
        }
    }
}

/// A single 4KB page table containing 512 64-bit entries.
#[derive(Clone)]
pub struct TablePage {
    pub entries: Box<[Stage2Descriptor; ENTRIES_PER_TABLE]>,
}

impl TablePage {
    pub fn new() -> Self {
        Self {
            entries: Box::new([Stage2Descriptor::invalid(); ENTRIES_PER_TABLE]),
        }
    }
}

impl Default for TablePage {
    fn default() -> Self {
        Self::new()
    }
}

/// Node representing an internal, block, or leaf level of the 4-level radix tree.
#[derive(Clone)]
pub enum RadixNode {
    /// Non-leaf table pointing to child radix nodes
    Branch {
        descriptor: Stage2Descriptor,
        children: Box<[Option<RadixNode>; ENTRIES_PER_TABLE]>,
    },
    /// Large Block translation: Level 1 (1GB) or Level 2 (2MB)
    Block {
        level: u32,
        descriptor: Stage2Descriptor,
    },
    /// Leaf 4KB page translation (Level 3)
    Leaf { descriptor: Stage2Descriptor },
}

/// Recursively count the number of allocated table pages in a Stage-2 radix subtree.
fn count_allocated_subtables(node: &RadixNode) -> usize {
    match node {
        RadixNode::Branch { children, .. } => {
            let mut count = 1;
            for child in children.iter().flatten() {
                count += count_allocated_subtables(child);
            }
            count
        }
        RadixNode::Block { .. } | RadixNode::Leaf { .. } => 0,
    }
}

/// 4-Level ARMv8-A Stage-2 Radix Page Table with strict allocation quota.
#[derive(Clone)]
pub struct Stage2RadixTable {
    root_children: Box<[Option<RadixNode>; ENTRIES_PER_TABLE]>,
    allocated_tables: usize,
    max_quota: usize,
}

impl Stage2RadixTable {
    /// Create a new Stage-2 radix table with a maximum table allocation quota.
    pub fn new(quota_pages: usize) -> Self {
        Self {
            root_children: Box::new(core::array::from_fn(|_| None)),
            allocated_tables: 1, // root table counts as 1
            max_quota: quota_pages,
        }
    }

    /// Return the number of 4KB table pages currently allocated.
    pub const fn allocated_pages(&self) -> usize {
        self.allocated_tables
    }

    /// Return remaining quota.
    pub const fn remaining_quota(&self) -> usize {
        self.max_quota.saturating_sub(self.allocated_tables)
    }

    /// Shatters a Level 1 (1 GiB) block into 512 Level 2 (2 MiB) blocks if present at `(l0_idx, l1_idx)`.
    fn shatter_1g_block_if_needed(
        &mut self,
        l0_idx: usize,
        l1_idx: usize,
    ) -> Result<(), RadixError> {
        let block_1g_info = match &self.root_children[l0_idx] {
            Some(RadixNode::Branch { children, .. }) => match &children[l1_idx] {
                Some(RadixNode::Block {
                    level: 1,
                    descriptor,
                }) => Some((
                    descriptor.block_output_address(1),
                    descriptor.raw() & (0xFFF | S2_XN_MASK),
                )),
                _ => None,
            },
            _ => None,
        };

        if let Some((base_1g_pa, block_raw_flags)) = block_1g_info {
            self.check_quota()?;
            let preserved_flags = block_raw_flags
                & (S2_AP_READ_WRITE
                    | S2_ATTR_MEM_NORMAL_WB
                    | S2_ATTR_MEM_DEVICE_NGNRE
                    | S2_SH_INNER_SHAREABLE
                    | S2_AF_ACCESSED
                    | S2_XN_MASK);
            let mut l2_blocks: Box<[Option<RadixNode>; ENTRIES_PER_TABLE]> =
                Box::new(core::array::from_fn(|_| None));
            for i in 0..ENTRIES_PER_TABLE {
                let block_2m_pa = base_1g_pa + (i as u64 * BLOCK_SIZE_2M);
                let block_2m_desc = (block_2m_pa & BLOCK_MASK_2M)
                    | S2_DESC_VALID
                    | S2_DESC_TYPE_BLOCK
                    | preserved_flags;
                l2_blocks[i] = Some(RadixNode::Block {
                    level: 2,
                    descriptor: Stage2Descriptor(block_2m_desc),
                });
            }
            if let Some(RadixNode::Branch { children, .. }) = &mut self.root_children[l0_idx] {
                children[l1_idx] = Some(RadixNode::Branch {
                    descriptor: Stage2Descriptor(S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE),
                    children: l2_blocks,
                });
                self.allocated_tables += 1;
            }
        }
        Ok(())
    }

    /// Maps a 2MB Block (Level 2) into the stage-2 page table.
    pub fn map_block_2m(
        &mut self,
        ipa: u64,
        pa: u64,
        perms: u64,
        mem_attr: u64,
    ) -> Result<(), RadixError> {
        if (ipa & !BLOCK_MASK_2M) != 0 {
            return Err(RadixError::AddressMisaligned(ipa));
        }
        if (pa & !BLOCK_MASK_2M) != 0 {
            return Err(RadixError::AddressMisaligned(pa));
        }

        let l0_idx = ((ipa >> LEVEL0_SHIFT) & INDEX_MASK) as usize;
        let l1_idx = ((ipa >> LEVEL1_SHIFT) & INDEX_MASK) as usize;
        let l2_idx = ((ipa >> LEVEL2_SHIFT) & INDEX_MASK) as usize;

        // Traverse / allocate Level 0
        if self.root_children[l0_idx].is_none() {
            self.check_quota()?;
            self.root_children[l0_idx] = Some(RadixNode::Branch {
                descriptor: Stage2Descriptor(S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE),
                children: Box::new(core::array::from_fn(|_| None)),
            });
            self.allocated_tables += 1;
        }

        // If Level 1 is a 1GB Block, shatter it into 512 x 2MB blocks first
        self.shatter_1g_block_if_needed(l0_idx, l1_idx)?;

        // Check and allocate Level 1
        let l1_missing = match &self.root_children[l0_idx] {
            Some(RadixNode::Branch { children, .. }) => children[l1_idx].is_none(),
            _ => return Err(RadixError::InvalidLevel(0)),
        };
        if l1_missing {
            self.check_quota()?;
            if let Some(RadixNode::Branch { children, .. }) = &mut self.root_children[l0_idx] {
                children[l1_idx] = Some(RadixNode::Branch {
                    descriptor: Stage2Descriptor(S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE),
                    children: Box::new(core::array::from_fn(|_| None)),
                });
                self.allocated_tables += 1;
            }
        }

        // Install Level 2 Block Descriptor (2MB)
        let l0_branch = self.root_children[l0_idx].as_mut().unwrap();
        let l1_children = match l0_branch {
            RadixNode::Branch { children, .. } => children,
            _ => return Err(RadixError::InvalidLevel(0)),
        };

        let l1_branch = l1_children[l1_idx].as_mut().unwrap();
        let l2_children = match l1_branch {
            RadixNode::Branch { children, .. } => children,
            _ => return Err(RadixError::InvalidLevel(1)),
        };

        let desc_raw = (pa & BLOCK_MASK_2M)
            | S2_DESC_VALID
            | S2_DESC_TYPE_BLOCK
            | (perms & S2_AP_READ_WRITE)
            | (mem_attr & (S2_ATTR_MEM_NORMAL_WB | S2_ATTR_MEM_DEVICE_NGNRE | S2_XN_MASK))
            | S2_SH_INNER_SHAREABLE
            | S2_AF_ACCESSED;

        let old = l2_children[l2_idx].replace(RadixNode::Block {
            level: 2,
            descriptor: Stage2Descriptor(desc_raw),
        });
        if let Some(old_node) = old {
            let reclaimed = count_allocated_subtables(&old_node);
            self.allocated_tables = self.allocated_tables.saturating_sub(reclaimed);
        }

        Ok(())
    }

    /// Maps a 4KB IPA to a PA with the specified stage-2 permissions and memory attributes.
    /// If the IPA falls within an existing 2MB block, the block is shattered into 512 4KB pages.
    pub fn map_page(
        &mut self,
        ipa: u64,
        pa: u64,
        perms: u64,
        mem_attr: u64,
    ) -> Result<(), RadixError> {
        if (ipa & !PAGE_MASK) != 0 {
            return Err(RadixError::AddressMisaligned(ipa));
        }
        if (pa & !PAGE_MASK) != 0 {
            return Err(RadixError::AddressMisaligned(pa));
        }

        let l0_idx = ((ipa >> LEVEL0_SHIFT) & INDEX_MASK) as usize;
        let l1_idx = ((ipa >> LEVEL1_SHIFT) & INDEX_MASK) as usize;
        let l2_idx = ((ipa >> LEVEL2_SHIFT) & INDEX_MASK) as usize;
        let l3_idx = ((ipa >> LEVEL3_SHIFT) & INDEX_MASK) as usize;

        // Traverse / allocate Level 0
        if self.root_children[l0_idx].is_none() {
            self.check_quota()?;
            self.root_children[l0_idx] = Some(RadixNode::Branch {
                descriptor: Stage2Descriptor(S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE),
                children: Box::new(core::array::from_fn(|_| None)),
            });
            self.allocated_tables += 1;
        }

        // If Level 1 is a 1GB Block, shatter it into 512 x 2MB blocks first
        self.shatter_1g_block_if_needed(l0_idx, l1_idx)?;

        // Check and allocate Level 1
        let l1_missing = match &self.root_children[l0_idx] {
            Some(RadixNode::Branch { children, .. }) => children[l1_idx].is_none(),
            _ => return Err(RadixError::InvalidLevel(0)),
        };
        if l1_missing {
            self.check_quota()?;
            if let Some(RadixNode::Branch { children, .. }) = &mut self.root_children[l0_idx] {
                children[l1_idx] = Some(RadixNode::Branch {
                    descriptor: Stage2Descriptor(S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE),
                    children: Box::new(core::array::from_fn(|_| None)),
                });
                self.allocated_tables += 1;
            }
        }

        // Check Level 2 node: if it is a 2MB Block, shatter it into 512 4KB pages!
        let l2_info = match &self.root_children[l0_idx] {
            Some(RadixNode::Branch { children: l1_c, .. }) => match &l1_c[l1_idx] {
                Some(RadixNode::Branch { children: l2_c, .. }) => match &l2_c[l2_idx] {
                    Some(RadixNode::Block {
                        level: 2,
                        descriptor,
                    }) => Some((
                        true,
                        descriptor.block_output_address(2),
                        descriptor.raw() & (0xFFF | S2_XN_MASK),
                    )),
                    None => Some((false, 0, 0)),
                    _ => None,
                },
                _ => return Err(RadixError::InvalidLevel(1)),
            },
            _ => return Err(RadixError::InvalidLevel(0)),
        };

        if let Some((is_block, block_base_pa, block_raw_flags)) = l2_info {
            self.check_quota()?;
            if is_block {
                let mut l3_pages: Box<[Option<RadixNode>; ENTRIES_PER_TABLE]> =
                    Box::new(core::array::from_fn(|_| None));
                for i in 0..ENTRIES_PER_TABLE {
                    let leaf_pa = block_base_pa + (i as u64 * PAGE_SIZE);
                    let leaf_desc = (leaf_pa & PAGE_MASK)
                        | S2_DESC_VALID
                        | S2_DESC_TYPE_TABLE_OR_PAGE
                        | (block_raw_flags
                            & (S2_AP_READ_WRITE
                                | S2_ATTR_MEM_NORMAL_WB
                                | S2_ATTR_MEM_DEVICE_NGNRE
                                | S2_SH_INNER_SHAREABLE
                                | S2_AF_ACCESSED
                                | S2_XN_MASK));
                    l3_pages[i] = Some(RadixNode::Leaf {
                        descriptor: Stage2Descriptor(leaf_desc),
                    });
                }
                if let Some(RadixNode::Branch { children: l1_c, .. }) =
                    &mut self.root_children[l0_idx]
                {
                    if let Some(RadixNode::Branch { children: l2_c, .. }) = &mut l1_c[l1_idx] {
                        l2_c[l2_idx] = Some(RadixNode::Branch {
                            descriptor: Stage2Descriptor(
                                S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE,
                            ),
                            children: l3_pages,
                        });
                        self.allocated_tables += 1;
                    }
                }
            } else if let Some(RadixNode::Branch { children: l1_c, .. }) =
                &mut self.root_children[l0_idx]
            {
                if let Some(RadixNode::Branch { children: l2_c, .. }) = &mut l1_c[l1_idx] {
                    l2_c[l2_idx] = Some(RadixNode::Branch {
                        descriptor: Stage2Descriptor(S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE),
                        children: Box::new(core::array::from_fn(|_| None)),
                    });
                    self.allocated_tables += 1;
                }
            }
        }

        // Install Level 3 Leaf entry
        let l0_branch = self.root_children[l0_idx].as_mut().unwrap();
        let l1_children = match l0_branch {
            RadixNode::Branch { children, .. } => children,
            _ => return Err(RadixError::InvalidLevel(0)),
        };
        let l1_branch = l1_children[l1_idx].as_mut().unwrap();
        let l2_children = match l1_branch {
            RadixNode::Branch { children, .. } => children,
            _ => return Err(RadixError::InvalidLevel(1)),
        };
        let l2_branch = l2_children[l2_idx].as_mut().unwrap();
        let l3_children = match l2_branch {
            RadixNode::Branch { children, .. } => children,
            _ => return Err(RadixError::InvalidLevel(2)),
        };

        let desc_raw = (pa & PAGE_MASK)
            | S2_DESC_VALID
            | S2_DESC_TYPE_TABLE_OR_PAGE
            | (perms & S2_AP_READ_WRITE)
            | (mem_attr & (S2_ATTR_MEM_NORMAL_WB | S2_ATTR_MEM_DEVICE_NGNRE | S2_XN_MASK))
            | S2_SH_INNER_SHAREABLE
            | S2_AF_ACCESSED;

        l3_children[l3_idx] = Some(RadixNode::Leaf {
            descriptor: Stage2Descriptor(desc_raw),
        });

        Ok(())
    }

    /// Updates Stage-2 access permissions on an existing mapped 4KB page (shattering 2MB blocks if needed)
    /// while preserving existing memory attributes and `S2_XN_MASK` (`0x0060_0000_0000_0000`) W^X bits.
    pub fn update_permissions(&mut self, ipa: u64, new_perms: u64) -> Result<(), RadixError> {
        if (ipa & !PAGE_MASK) != 0 {
            return Err(RadixError::AddressMisaligned(ipa));
        }
        let Some(existing) = self.lookup(ipa) else {
            return Err(RadixError::InvalidLevel(3));
        };
        let preserved_attr =
            existing.raw() & (S2_ATTR_MEM_NORMAL_WB | S2_ATTR_MEM_DEVICE_NGNRE | S2_XN_MASK);
        self.map_page(ipa, existing.output_address(), new_perms, preserved_attr)
    }

    /// Lookup an active translation for an IPA.
    /// Accurately resolves 1GB blocks (L1), 2MB blocks (L2), and 4KB pages (L3).
    #[inline]
    pub fn lookup(&self, ipa: u64) -> Option<Stage2Descriptor> {
        let l0_idx = ((ipa >> LEVEL0_SHIFT) & INDEX_MASK) as usize;
        let l1_idx = ((ipa >> LEVEL1_SHIFT) & INDEX_MASK) as usize;
        let l2_idx = ((ipa >> LEVEL2_SHIFT) & INDEX_MASK) as usize;
        let l3_idx = ((ipa >> LEVEL3_SHIFT) & INDEX_MASK) as usize;

        let l0_node = self.root_children[l0_idx].as_ref()?;
        let l1_children = match l0_node {
            RadixNode::Branch { children, .. } => children,
            _ => return None,
        };

        let l1_node = l1_children[l1_idx].as_ref()?;
        match l1_node {
            RadixNode::Block {
                level: 1,
                descriptor,
            } => {
                let offset = ipa & (BLOCK_SIZE_1G - 1);
                let out_pa = descriptor.block_output_address(1) | offset;
                let desc = (descriptor.raw() & (0xFFF | S2_XN_MASK)) | (out_pa & PAGE_MASK);
                Some(Stage2Descriptor(desc))
            }
            RadixNode::Branch { children, .. } => {
                let l2_node = children[l2_idx].as_ref()?;
                match l2_node {
                    RadixNode::Block {
                        level: 2,
                        descriptor,
                    } => {
                        let offset = ipa & (BLOCK_SIZE_2M - 1);
                        let out_pa = descriptor.block_output_address(2) | offset;
                        let desc = (descriptor.raw() & (0xFFF | S2_XN_MASK)) | (out_pa & PAGE_MASK);
                        Some(Stage2Descriptor(desc))
                    }
                    RadixNode::Branch { children: l3_c, .. } => match l3_c[l3_idx].as_ref()? {
                        RadixNode::Leaf { descriptor } if descriptor.is_valid() => {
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

    /// Unmap an IPA, returning the previous physical address if mapped.
    pub fn unmap_page(&mut self, ipa: u64) -> Result<Option<u64>, RadixError> {
        if (ipa & !PAGE_MASK) != 0 {
            return Err(RadixError::AddressMisaligned(ipa));
        }

        let l0_idx = ((ipa >> LEVEL0_SHIFT) & INDEX_MASK) as usize;
        let l1_idx = ((ipa >> LEVEL1_SHIFT) & INDEX_MASK) as usize;
        let l2_idx = ((ipa >> LEVEL2_SHIFT) & INDEX_MASK) as usize;
        let l3_idx = ((ipa >> LEVEL3_SHIFT) & INDEX_MASK) as usize;

        if self.root_children[l0_idx].is_none() {
            return Ok(None);
        }

        // If Level 1 is a 1GB block, shatter it into 512 x 2MB blocks first
        self.shatter_1g_block_if_needed(l0_idx, l1_idx)?;

        // If it's a 2MB block, shatter it first so we can unmap the single 4KB page
        let l2_block_info = match &self.root_children[l0_idx] {
            Some(RadixNode::Branch { children: l1_c, .. }) => match &l1_c[l1_idx] {
                Some(RadixNode::Branch { children: l2_c, .. }) => match &l2_c[l2_idx] {
                    Some(RadixNode::Block {
                        level: 2,
                        descriptor,
                    }) => Some((
                        descriptor.block_output_address(2),
                        descriptor.raw() & (0xFFF | S2_XN_MASK),
                    )),
                    _ => None,
                },
                _ => return Ok(None),
            },
            _ => return Ok(None),
        };

        if let Some((block_base_pa, block_raw_flags)) = l2_block_info {
            self.check_quota()?;
            let mut l3_pages: Box<[Option<RadixNode>; ENTRIES_PER_TABLE]> =
                Box::new(core::array::from_fn(|_| None));
            for i in 0..ENTRIES_PER_TABLE {
                let leaf_pa = block_base_pa + (i as u64 * PAGE_SIZE);
                let leaf_desc = (leaf_pa & PAGE_MASK)
                    | S2_DESC_VALID
                    | S2_DESC_TYPE_TABLE_OR_PAGE
                    | block_raw_flags;
                l3_pages[i] = Some(RadixNode::Leaf {
                    descriptor: Stage2Descriptor(leaf_desc),
                });
            }
            if let Some(RadixNode::Branch { children: l1_c, .. }) = &mut self.root_children[l0_idx]
            {
                if let Some(RadixNode::Branch { children: l2_c, .. }) = &mut l1_c[l1_idx] {
                    l2_c[l2_idx] = Some(RadixNode::Branch {
                        descriptor: Stage2Descriptor(S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE),
                        children: l3_pages,
                    });
                    self.allocated_tables += 1;
                }
            }
        }

        let l0_node = match self.root_children[l0_idx].as_mut() {
            Some(n) => n,
            None => return Ok(None),
        };
        let l1_children = match l0_node {
            RadixNode::Branch { children, .. } => children,
            _ => return Ok(None),
        };

        let l1_node = match l1_children[l1_idx].as_mut() {
            Some(n) => n,
            None => return Ok(None),
        };
        let l2_children = match l1_node {
            RadixNode::Branch { children, .. } => children,
            _ => return Ok(None),
        };

        let l2_node = match l2_children[l2_idx].as_mut() {
            Some(n) => n,
            None => return Ok(None),
        };

        let l3_children = match l2_node {
            RadixNode::Branch { children, .. } => children,
            _ => return Ok(None),
        };

        if let Some(RadixNode::Leaf { descriptor }) = l3_children[l3_idx].take() {
            let pa = descriptor.output_address();
            Ok(Some(pa))
        } else {
            Ok(None)
        }
    }

    /// Downgrades any writable leaf or block descriptor targeting `target_pa` to `S2_AP_READ_ONLY`
    /// while preserving all attributes and `S2_XN_MASK`.
    pub fn downgrade_writable_for_pa(&mut self, target_pa: u64) {
        let aligned_pa = target_pa & PAGE_MASK;
        fn walk(node: &mut RadixNode, aligned_pa: u64) {
            match node {
                RadixNode::Leaf { descriptor } => {
                    if descriptor.is_valid()
                        && descriptor.is_writable()
                        && descriptor.output_address() == aligned_pa
                    {
                        descriptor.0 = (descriptor.0 & !S2_AP_READ_WRITE) | S2_AP_READ_ONLY;
                    }
                }
                RadixNode::Block { level, descriptor } => {
                    let mask = if *level == 1 {
                        BLOCK_MASK_1G
                    } else {
                        BLOCK_MASK_2M
                    };
                    if descriptor.is_valid()
                        && descriptor.is_writable()
                        && descriptor.block_output_address(*level) == (aligned_pa & mask)
                    {
                        descriptor.0 = (descriptor.0 & !S2_AP_READ_WRITE) | S2_AP_READ_ONLY;
                    }
                }
                RadixNode::Branch { children, .. } => {
                    for child in children.iter_mut().flatten() {
                        walk(child, aligned_pa);
                    }
                }
            }
        }
        for child in self.root_children.iter_mut().flatten() {
            walk(child, aligned_pa);
        }
    }

    /// Shatters any 1 GiB / 2 MiB block and downgrades EVERY writable 4 KiB GPA (including aliases)
    /// targeting `target_pa` to `S2_AP_READ_ONLY` while preserving sibling pages and `S2_XN_MASK`.
    pub fn downgrade_all_aliases_for_pa(&mut self, target_pa: u64) -> Result<(), RadixError> {
        let aligned_pa = target_pa & PAGE_MASK;
        let mut alias_ipas = alloc::vec::Vec::new();
        for (l0_idx, l0_opt) in self.root_children.iter().enumerate() {
            let Some(RadixNode::Branch { children: l1_c, .. }) = l0_opt else {
                continue;
            };
            let l0_base = (l0_idx as u64) << LEVEL0_SHIFT;
            for (l1_idx, l1_opt) in l1_c.iter().enumerate() {
                let Some(l1_node) = l1_opt else { continue };
                let l1_base = l0_base | ((l1_idx as u64) << LEVEL1_SHIFT);
                match l1_node {
                    RadixNode::Block {
                        level: 1,
                        descriptor,
                    } if descriptor.is_valid()
                        && descriptor.is_writable()
                        && descriptor.block_output_address(1) == (aligned_pa & BLOCK_MASK_1G) =>
                    {
                        alias_ipas.push(l1_base | (aligned_pa & (BLOCK_SIZE_1G - 1)));
                    }
                    RadixNode::Branch { children: l2_c, .. } => {
                        for (l2_idx, l2_opt) in l2_c.iter().enumerate() {
                            let Some(l2_node) = l2_opt else { continue };
                            let l2_base = l1_base | ((l2_idx as u64) << LEVEL2_SHIFT);
                            match l2_node {
                                RadixNode::Block {
                                    level: 2,
                                    descriptor,
                                } if descriptor.is_valid()
                                    && descriptor.is_writable()
                                    && descriptor.block_output_address(2)
                                        == (aligned_pa & BLOCK_MASK_2M) =>
                                {
                                    alias_ipas.push(l2_base | (aligned_pa & (BLOCK_SIZE_2M - 1)));
                                }
                                RadixNode::Branch { children: l3_c, .. } => {
                                    for (l3_idx, l3_opt) in l3_c.iter().enumerate() {
                                        if let Some(RadixNode::Leaf { descriptor }) = l3_opt {
                                            if descriptor.is_valid()
                                                && descriptor.is_writable()
                                                && descriptor.output_address() == aligned_pa
                                            {
                                                alias_ipas.push(
                                                    l2_base | ((l3_idx as u64) << LEVEL3_SHIFT),
                                                );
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
        for ipa in alias_ipas {
            self.update_permissions(ipa, S2_AP_READ_ONLY)?;
        }
        Ok(())
    }

    /// Clear all mappings and reset table pages to root.
    pub fn clear_all(&mut self) {
        *self.root_children = core::array::from_fn(|_| None);
        self.allocated_tables = 1;
    }

    #[inline(always)]
    fn check_quota(&self) -> Result<(), RadixError> {
        if self.allocated_tables >= self.max_quota {
            Err(RadixError::QuotaExceeded {
                allocated: self.allocated_tables,
                max: self.max_quota,
            })
        } else {
            Ok(())
        }
    }

    /// Maps a 1GB Block (Level 1) into the stage-2 page table.
    pub fn map_block_1g(
        &mut self,
        ipa: u64,
        pa: u64,
        perms: u64,
        mem_attr: u64,
    ) -> Result<(), RadixError> {
        if (ipa & !BLOCK_MASK_1G) != 0 {
            return Err(RadixError::AddressMisaligned(ipa));
        }
        if (pa & !BLOCK_MASK_1G) != 0 {
            return Err(RadixError::AddressMisaligned(pa));
        }

        let l0_idx = ((ipa >> LEVEL0_SHIFT) & INDEX_MASK) as usize;
        let l1_idx = ((ipa >> LEVEL1_SHIFT) & INDEX_MASK) as usize;

        // Traverse / allocate Level 0
        if self.root_children[l0_idx].is_none() {
            self.check_quota()?;
            self.root_children[l0_idx] = Some(RadixNode::Branch {
                descriptor: Stage2Descriptor(S2_DESC_VALID | S2_DESC_TYPE_TABLE_OR_PAGE),
                children: Box::new(core::array::from_fn(|_| None)),
            });
            self.allocated_tables += 1;
        }

        let l0_branch = self.root_children[l0_idx].as_mut().unwrap();
        let l1_children = match l0_branch {
            RadixNode::Branch { children, .. } => children,
            _ => return Err(RadixError::InvalidLevel(0)),
        };

        let desc_raw = (pa & BLOCK_MASK_1G)
            | S2_DESC_VALID
            | S2_DESC_TYPE_BLOCK
            | (perms & S2_AP_READ_WRITE)
            | (mem_attr & (S2_ATTR_MEM_NORMAL_WB | S2_ATTR_MEM_DEVICE_NGNRE | S2_XN_MASK))
            | S2_SH_INNER_SHAREABLE
            | S2_AF_ACCESSED;

        let old = l1_children[l1_idx].replace(RadixNode::Block {
            level: 1,
            descriptor: Stage2Descriptor(desc_raw),
        });
        if let Some(old_node) = old {
            let reclaimed = count_allocated_subtables(&old_node);
            self.allocated_tables = self.allocated_tables.saturating_sub(reclaimed);
        }

        Ok(())
    }
}

impl TwoDimensionalPageTable for Stage2RadixTable {
    type Descriptor = Stage2Descriptor;

    fn map_page(
        &mut self,
        guest_addr: u64,
        host_pa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        let arm_perms = if perms.write {
            S2_AP_READ_WRITE
        } else if perms.read {
            S2_AP_READ_ONLY
        } else {
            0
        };
        let mut arm_attr = match mem_type {
            MemoryType::NormalWriteBack | MemoryType::WriteCombining => S2_ATTR_MEM_NORMAL_WB,
            MemoryType::Device | MemoryType::Uncacheable => S2_ATTR_MEM_DEVICE_NGNRE,
        };
        if !perms.execute {
            arm_attr |= S2_XN_ALL;
        }
        self.map_page(guest_addr, host_pa, arm_perms, arm_attr)
            .map_err(VirtFault::from)
    }

    fn map_block_2m(
        &mut self,
        guest_addr: u64,
        host_pa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        let arm_perms = if perms.write {
            S2_AP_READ_WRITE
        } else if perms.read {
            S2_AP_READ_ONLY
        } else {
            0
        };
        let mut arm_attr = match mem_type {
            MemoryType::NormalWriteBack | MemoryType::WriteCombining => S2_ATTR_MEM_NORMAL_WB,
            MemoryType::Device | MemoryType::Uncacheable => S2_ATTR_MEM_DEVICE_NGNRE,
        };
        if !perms.execute {
            arm_attr |= S2_XN_ALL;
        }
        self.map_block_2m(guest_addr, host_pa, arm_perms, arm_attr)
            .map_err(VirtFault::from)
    }

    fn map_block_1g(
        &mut self,
        guest_addr: u64,
        host_pa: u64,
        perms: MemoryPermissions,
        mem_type: MemoryType,
    ) -> Result<(), VirtFault> {
        let arm_perms = if perms.write {
            S2_AP_READ_WRITE
        } else if perms.read {
            S2_AP_READ_ONLY
        } else {
            0
        };
        let mut arm_attr = match mem_type {
            MemoryType::NormalWriteBack | MemoryType::WriteCombining => S2_ATTR_MEM_NORMAL_WB,
            MemoryType::Device | MemoryType::Uncacheable => S2_ATTR_MEM_DEVICE_NGNRE,
        };
        if !perms.execute {
            arm_attr |= S2_XN_ALL;
        }
        self.map_block_1g(guest_addr, host_pa, arm_perms, arm_attr)
            .map_err(VirtFault::from)
    }

    fn unmap_page(&mut self, guest_addr: u64) -> Result<Option<u64>, VirtFault> {
        self.unmap_page(guest_addr).map_err(VirtFault::from)
    }

    fn lookup(&self, guest_addr: u64) -> Option<Self::Descriptor> {
        self.lookup(guest_addr)
    }

    fn clear_all(&mut self) {
        self.clear_all();
    }

    fn allocated_tables(&self) -> usize {
        self.allocated_pages()
    }
}
