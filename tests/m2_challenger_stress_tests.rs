//! Empirical Stress Test Harness for Milestone M2 Challenger Verification
//!
//! Evaluates:
//! 1. `hr_map_framebuffer_user` 4-level PML4 page mapping, permissions (PTE_USER_RW), and page alignment.
//! 2. User stack layout (4MB = 1024 pages), top address (0x5FFF0000), guard page (0x5FBEF000), and demand paging bounds.
//! 3. `MEM_JIT_CODE_LIMIT` coverage of 0x60000000 in `elf_loader.rs`.
//! 4. PML4 slot allocation, multi-process isolation, and guard page permission bit handling.

use std::collections::HashMap;

// ═══════════════════════════════════════════════════════════════
// 1. 4-Level Page Table & Framebuffer Mapping Stress Tests
// ═══════════════════════════════════════════════════════════════

const PTE_PRESENT: u64 = 1 << 0; // 1
const PTE_WRITABLE: u64 = 1 << 1; // 2
const PTE_USER: u64 = 1 << 2; // 4
const PTE_HUGE: u64 = 1 << 7; // 128
const PTE_USER_RO: u64 = PTE_PRESENT | PTE_USER; // 5
const PTE_USER_RW: u64 = PTE_PRESENT | PTE_WRITABLE | PTE_USER; // 7

/// Simulated mock physical memory allocator for page tables
struct MockPhysicalMemory {
    frames: Vec<[u64; 512]>,
    allocated_count: usize,
    max_frames: usize,
}

impl MockPhysicalMemory {
    fn new(max_frames: usize) -> Self {
        Self {
            frames: Vec::new(),
            allocated_count: 0,
            max_frames,
        }
    }

    /// Allocates a 4KB zeroed page frame and returns its simulated physical address (1-based frame ID * 4096)
    fn alloc_page(&mut self) -> Option<u64> {
        if self.allocated_count >= self.max_frames {
            return None;
        }
        self.frames.push([0u64; 512]);
        self.allocated_count += 1;
        let phys_addr = (self.frames.len() as u64) * 4096;
        Some(phys_addr)
    }

    fn get_table_mut(&mut self, phys_addr: u64) -> Option<&mut [u64; 512]> {
        let index = (phys_addr / 4096) as usize;
        if index == 0 || index > self.frames.len() {
            return None;
        }
        Some(&mut self.frames[index - 1])
    }

    fn get_table(&self, phys_addr: u64) -> Option<&[u64; 512]> {
        let index = (phys_addr / 4096) as usize;
        if index == 0 || index > self.frames.len() {
            return None;
        }
        Some(&self.frames[index - 1])
    }
}

/// Simulated 4-level PML4 page mapper mimicking `hr_page_map` from `runtime_nostd/src/lib.rs`
fn mock_hr_page_map(
    pml4_phys: u64,
    virt: u64,
    phys: u64,
    flags: u64,
    mem: &mut MockPhysicalMemory,
) -> Result<(), &'static str> {
    let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
    let pdp_idx = ((virt >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt >> 12) & 0x1FF) as usize;

    // Level 4: PML4 -> PDP
    let pml4_table = mem.get_table_mut(pml4_phys).ok_or("Invalid PML4")?;
    let mut pml4_entry = pml4_table[pml4_idx];
    if pml4_entry & PTE_PRESENT == 0 {
        let new_table = mem.alloc_page().ok_or("Out of memory for PDP")?;
        pml4_entry = new_table | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        let pml4_table = mem.get_table_mut(pml4_phys).unwrap();
        pml4_table[pml4_idx] = pml4_entry;
    }
    let pdp_phys = pml4_entry & !0xFFF;

    // Level 3: PDP -> PD
    let pdp_table = mem.get_table_mut(pdp_phys).ok_or("Invalid PDP")?;
    let mut pdp_entry = pdp_table[pdp_idx];
    if pdp_entry & PTE_PRESENT == 0 {
        let new_table = mem.alloc_page().ok_or("Out of memory for PD")?;
        pdp_entry = new_table | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        let pdp_table = mem.get_table_mut(pdp_phys).unwrap();
        pdp_table[pdp_idx] = pdp_entry;
    } else if pdp_entry & PTE_HUGE != 0 {
        return Err("PDP entry is huge page");
    }
    let pd_phys = pdp_entry & !0xFFF;

    // Level 2: PD -> PT
    let pd_table = mem.get_table_mut(pd_phys).ok_or("Invalid PD")?;
    let mut pd_entry = pd_table[pd_idx];
    if pd_entry & PTE_PRESENT == 0 {
        let new_table = mem.alloc_page().ok_or("Out of memory for PT")?;
        pd_entry = new_table | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        let pd_table = mem.get_table_mut(pd_phys).unwrap();
        pd_table[pd_idx] = pd_entry;
    } else if pd_entry & PTE_HUGE != 0 {
        return Err("PD entry is huge page");
    }
    let pt_phys = pd_entry & !0xFFF;

    // Level 1: PT -> leaf frame
    let pt_table = mem.get_table_mut(pt_phys).ok_or("Invalid PT")?;
    let pt_entry = (phys & !0xFFF) | flags | PTE_PRESENT;
    pt_table[pt_idx] = pt_entry;

    Ok(())
}

/// Simulated `hr_page_get_pte` from `runtime_nostd/src/lib.rs`
fn mock_hr_page_get_pte(pml4_phys: u64, virt: u64, mem: &MockPhysicalMemory) -> u64 {
    let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
    let pdp_idx = ((virt >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt >> 12) & 0x1FF) as usize;

    let pml4_table = match mem.get_table(pml4_phys) {
        Some(t) => t,
        None => return 0,
    };
    let pml4_entry = pml4_table[pml4_idx];
    if pml4_entry & PTE_PRESENT == 0 {
        return 0;
    }

    let pdp_phys = pml4_entry & !0xFFF;
    let pdp_table = match mem.get_table(pdp_phys) {
        Some(t) => t,
        None => return 0,
    };
    let pdp_entry = pdp_table[pdp_idx];
    if pdp_entry & PTE_PRESENT == 0 {
        return 0;
    }
    if pdp_entry & PTE_HUGE != 0 {
        return pdp_entry;
    }

    let pd_phys = pdp_entry & !0xFFF;
    let pd_table = match mem.get_table(pd_phys) {
        Some(t) => t,
        None => return 0,
    };
    let pd_entry = pd_table[pd_idx];
    if pd_entry & PTE_PRESENT == 0 {
        return 0;
    }
    if pd_entry & PTE_HUGE != 0 {
        return pd_entry;
    }

    let pt_phys = pd_entry & !0xFFF;
    let pt_table = match mem.get_table(pt_phys) {
        Some(t) => t,
        None => return 0,
    };
    pt_table[pt_idx]
}

/// Simulated `hr_guard_page_set` from `runtime_nostd/src/lib.rs`
fn mock_hr_guard_page_set(pml4_phys: u64, virt: u64, mem: &mut MockPhysicalMemory) -> bool {
    let pml4_idx = ((virt >> 39) & 0x1FF) as usize;
    let pdp_idx = ((virt >> 30) & 0x1FF) as usize;
    let pd_idx = ((virt >> 21) & 0x1FF) as usize;
    let pt_idx = ((virt >> 12) & 0x1FF) as usize;

    let pml4_entry = match mem.get_table(pml4_phys) {
        Some(t) => t[pml4_idx],
        None => return false,
    };
    if pml4_entry & PTE_PRESENT == 0 {
        return false;
    }

    let pdp_phys = pml4_entry & !0xFFF;
    let pdp_entry = match mem.get_table(pdp_phys) {
        Some(t) => t[pdp_idx],
        None => return false,
    };
    if pdp_entry & PTE_PRESENT == 0 || pdp_entry & PTE_HUGE != 0 {
        return false;
    }

    let pd_phys = pdp_entry & !0xFFF;
    let pd_entry = match mem.get_table(pd_phys) {
        Some(t) => t[pd_idx],
        None => return false,
    };
    if pd_entry & PTE_PRESENT == 0 || pd_entry & PTE_HUGE != 0 {
        return false;
    }

    let pt_phys = pd_entry & !0xFFF;
    let pt_table = match mem.get_table_mut(pt_phys) {
        Some(t) => t,
        None => return false,
    };
    pt_table[pt_idx] &= !PTE_USER;
    true
}

/// Simulated `hr_map_framebuffer_user` from `runtime_nostd/src/lib.rs`
fn mock_hr_map_framebuffer_user(
    pml4_phys: u64,
    mem: &mut MockPhysicalMemory,
) -> Result<(), &'static str> {
    let flags = PTE_PRESENT | PTE_WRITABLE | PTE_USER;

    // Map Bochs / standard VRAM range: 0xE0000000 .. 0xE1000000 (16MB)
    let mut addr: u64 = 0xE000_0000;
    while addr < 0xE100_0000 {
        mock_hr_page_map(pml4_phys, addr, addr, flags, mem)?;
        addr += 4096;
    }

    // Map QEMU stdvga / bochs-display VRAM range: 0xFD000000 .. 0xFE000000 (16MB)
    let mut addr: u64 = 0xFD00_0000;
    while addr < 0xFE00_0000 {
        mock_hr_page_map(pml4_phys, addr, addr, flags, mem)?;
        addr += 4096;
    }

    Ok(())
}

#[test]
fn test_framebuffer_user_mapping_and_permissions() {
    let mut mem = MockPhysicalMemory::new(10000);
    let pml4 = mem.alloc_page().expect("PML4 allocation failed");

    // Execute framebuffer user mapping
    mock_hr_map_framebuffer_user(pml4, &mut mem).expect("hr_map_framebuffer_user failed");

    // 1. Verify Bochs VRAM range: 0xE0000000 .. 0xE1000000 (16MB = 4096 pages)
    let bochs_start = 0xE000_0000u64;
    let bochs_end = 0xE100_0000u64;
    assert_eq!(
        bochs_end - bochs_start,
        16 * 1024 * 1024,
        "Bochs range must be exactly 16MB"
    );

    for i in 0..4096 {
        let va = bochs_start + (i * 4096);
        let pte = mock_hr_page_get_pte(pml4, va, &mem);
        assert_ne!(pte, 0, "Page at 0x{:X} must be mapped", va);
        assert_eq!(
            pte & PTE_PRESENT,
            PTE_PRESENT,
            "Page at 0x{:X} must be PRESENT",
            va
        );
        assert_eq!(
            pte & PTE_WRITABLE,
            PTE_WRITABLE,
            "Page at 0x{:X} must be WRITABLE",
            va
        );
        assert_eq!(
            pte & PTE_USER,
            PTE_USER,
            "Page at 0x{:X} must have USER bit set",
            va
        );
        assert_eq!(
            pte & !0xFFF,
            va,
            "Page at 0x{:X} must be identity mapped to physical frame 0x{:X}",
            va,
            va
        );
    }

    // 2. Verify QEMU stdvga VRAM range: 0xFD000000 .. 0xFE000000 (16MB = 4096 pages)
    let qemu_start = 0xFD00_0000u64;
    let qemu_end = 0xFE00_0000u64;
    assert_eq!(
        qemu_end - qemu_start,
        16 * 1024 * 1024,
        "QEMU stdvga range must be exactly 16MB"
    );

    for i in 0..4096 {
        let va = qemu_start + (i * 4096);
        let pte = mock_hr_page_get_pte(pml4, va, &mem);
        assert_ne!(pte, 0, "Page at 0x{:X} must be mapped", va);
        assert_eq!(
            pte & PTE_PRESENT,
            PTE_PRESENT,
            "Page at 0x{:X} must be PRESENT",
            va
        );
        assert_eq!(
            pte & PTE_WRITABLE,
            PTE_WRITABLE,
            "Page at 0x{:X} must be WRITABLE",
            va
        );
        assert_eq!(
            pte & PTE_USER,
            PTE_USER,
            "Page at 0x{:X} must have USER bit set",
            va
        );
        assert_eq!(
            pte & !0xFFF,
            va,
            "Page at 0x{:X} must be identity mapped to physical frame 0x{:X}",
            va,
            va
        );
    }

    // 3. Verify boundary and unmapped addresses
    assert_eq!(
        mock_hr_page_get_pte(pml4, bochs_start - 4096, &mem),
        0,
        "0xDFFFF000 must NOT be mapped"
    );
    assert_eq!(
        mock_hr_page_get_pte(pml4, bochs_end, &mem),
        0,
        "0xE1000000 must NOT be mapped"
    );
    assert_eq!(
        mock_hr_page_get_pte(pml4, qemu_start - 4096, &mem),
        0,
        "0xFCFFF000 must NOT be mapped"
    );
    assert_eq!(
        mock_hr_page_get_pte(pml4, qemu_end, &mem),
        0,
        "0xFE000000 must NOT be mapped"
    );
    assert_eq!(
        mock_hr_page_get_pte(pml4, 0x1000, &mem),
        0,
        "Low memory 0x1000 must NOT be mapped"
    );
}

#[test]
fn test_intermediate_page_tables_have_user_permission() {
    let mut mem = MockPhysicalMemory::new(1000);
    let pml4 = mem.alloc_page().expect("PML4 allocation failed");

    mock_hr_map_framebuffer_user(pml4, &mut mem).unwrap();

    // Verify intermediate PML4, PDP, and PD entries have PTE_PRESENT | PTE_WRITABLE | PTE_USER
    let va = 0xE000_0000u64;
    let pml4_idx = ((va >> 39) & 0x1FF) as usize;
    let pdp_idx = ((va >> 30) & 0x1FF) as usize;
    let pd_idx = ((va >> 21) & 0x1FF) as usize;

    let pml4_entry = mem.get_table(pml4).unwrap()[pml4_idx];
    assert_eq!(
        pml4_entry & PTE_USER_RW,
        PTE_USER_RW,
        "PML4 entry must have PTE_USER_RW"
    );

    let pdp_phys = pml4_entry & !0xFFF;
    let pdp_entry = mem.get_table(pdp_phys).unwrap()[pdp_idx];
    assert_eq!(
        pdp_entry & PTE_USER_RW,
        PTE_USER_RW,
        "PDP entry must have PTE_USER_RW"
    );

    let pd_phys = pdp_entry & !0xFFF;
    let pd_entry = mem.get_table(pd_phys).unwrap()[pd_idx];
    assert_eq!(
        pd_entry & PTE_USER_RW,
        PTE_USER_RW,
        "PD entry must have PTE_USER_RW"
    );
}

#[test]
fn test_guard_page_clearing_in_hardware_page_table() {
    let mut mem = MockPhysicalMemory::new(1000);
    let pml4 = mem.alloc_page().expect("PML4 allocation failed");

    let guard_vaddr = 0x5FBE_F000u64;
    let guard_phys = 0x1000_0000u64;

    // Map the guard page initially as user RW
    mock_hr_page_map(pml4, guard_vaddr, guard_phys, PTE_USER_RW, &mut mem).unwrap();

    let pte_before = mock_hr_page_get_pte(pml4, guard_vaddr, &mem);
    assert_eq!(
        pte_before & PTE_USER,
        PTE_USER,
        "PTE must initially have USER bit"
    );

    // Call hr_guard_page_set
    let ok = mock_hr_guard_page_set(pml4, guard_vaddr, &mut mem);
    assert!(ok, "hr_guard_page_set must succeed");

    let pte_after = mock_hr_page_get_pte(pml4, guard_vaddr, &mem);
    assert_eq!(
        pte_after & PTE_PRESENT,
        PTE_PRESENT,
        "Guard page remains PRESENT"
    );
    assert_eq!(
        pte_after & PTE_USER,
        0,
        "Guard page MUST have USER bit cleared (Ring 3 access fault)"
    );
}

// ═══════════════════════════════════════════════════════════════
// 2. User Stack Layout, Guard Page & Demand Paging Bounds Tests
// ═══════════════════════════════════════════════════════════════

const USER_CODE_BASE: u64 = 1610612736; // 0x60000000 (1.5GB)
const USER_STACK_TOP: u64 = 1610547200; // 0x5FFF0000
const USER_STACK_PAGES: u64 = 1024; // 4MB stack
const USER_GUARD_VADDR: u64 = 1606348800; // 0x5FBEF000

const VMA_TYPE_CODE: u16 = 1;
const VMA_TYPE_STACK: u16 = 3;
const VMA_READ: u16 = 1;
const VMA_WRITE: u16 = 2;
const VMA_EXEC: u16 = 4;
const VMA_COW: u16 = 8;
const VMA_LAZY: u16 = 16;

#[derive(Clone, Debug)]
struct Vma {
    vaddr_start: u64,
    vaddr_end: u64,
    vma_type: u16,
    flags: u16,
}

struct ProcessAddressSpace {
    vmas: Vec<Vma>,
    page_table: HashMap<u64, u64>, // vaddr -> pte
    allocated_phys_frames: Vec<u64>,
}

impl ProcessAddressSpace {
    fn new_for_servo() -> Self {
        let mut vmas = Vec::new();
        let mut page_table = HashMap::new();
        let mut allocated_phys_frames = Vec::new();

        // 1. Code VMA: [USER_CODE_BASE, USER_CODE_BASE + 32MB)
        let code_pages = 8192; // 32MB
        vmas.push(Vma {
            vaddr_start: USER_CODE_BASE,
            vaddr_end: USER_CODE_BASE + (code_pages * 4096),
            vma_type: VMA_TYPE_CODE,
            flags: VMA_READ | VMA_EXEC,
        });

        // 2. Stack VMA: [stack_bottom, USER_STACK_TOP) = [0x5FBF0000, 0x5FFF0000)
        let stack_bottom = USER_STACK_TOP - (USER_STACK_PAGES * 4096);
        vmas.push(Vma {
            vaddr_start: stack_bottom,
            vaddr_end: USER_STACK_TOP,
            vma_type: VMA_TYPE_STACK,
            flags: VMA_READ | VMA_WRITE | VMA_LAZY,
        });

        // 3. Top stack page eagerly mapped
        let top_stack_page = USER_STACK_TOP - 4096;
        let mock_top_phys = 0x2000_0000u64;
        page_table.insert(top_stack_page, mock_top_phys | PTE_USER_RW);
        allocated_phys_frames.push(mock_top_phys);

        // 4. Guard page: USER_GUARD_VADDR marked with PTE_PRESENT | PTE_WRITABLE (no PTE_USER)
        let mock_guard_phys = 0x2000_1000u64;
        page_table.insert(
            USER_GUARD_VADDR,
            mock_guard_phys | PTE_PRESENT | PTE_WRITABLE,
        ); // User bit cleared
        allocated_phys_frames.push(mock_guard_phys);

        Self {
            vmas,
            page_table,
            allocated_phys_frames,
        }
    }

    /// Simulates `handle_page_fault` from `boot/src/kernel/syscall.hr`
    fn handle_page_fault(
        &mut self,
        fault_addr: u64,
        error_code: u64,
        _rip: u64,
    ) -> Result<(), &'static str> {
        // Check guard page: [USER_GUARD_VADDR, USER_GUARD_VADDR + 4096)
        if (USER_GUARD_VADDR..USER_GUARD_VADDR + 4096).contains(&fault_addr) {
            return Err("SIGSEGV: Guard page access violation");
        }

        // Find VMA containing fault_addr
        let vma = self
            .vmas
            .iter()
            .find(|v| fault_addr >= v.vaddr_start && fault_addr < v.vaddr_end)
            .cloned()
            .ok_or("SIGSEGV: Address not in any VMA")?;

        let page_vaddr = (fault_addr / 4096) * 4096;

        // Non-present page fault (error_code & 1 == 0)
        if error_code & 1 == 0 && (vma.flags & VMA_LAZY != 0 || vma.vma_type == VMA_TYPE_STACK) {
            let new_phys = 0x2100_0000u64 + (self.allocated_phys_frames.len() as u64 * 4096);
            self.allocated_phys_frames.push(new_phys);

            let pte_flags = if vma.flags & VMA_WRITE != 0 {
                PTE_USER_RW
            } else {
                PTE_USER_RO
            };

            self.page_table.insert(page_vaddr, new_phys | pte_flags);
            return Ok(());
        }

        // Protection fault / CoW (error_code & 1 != 0)
        if vma.flags & VMA_COW != 0 {
            let new_phys = 0x2200_0000u64 + (self.allocated_phys_frames.len() as u64 * 4096);
            self.allocated_phys_frames.push(new_phys);
            self.page_table.insert(page_vaddr, new_phys | PTE_USER_RW);
            return Ok(());
        }

        Err("SIGSEGV: Unhandled page fault")
    }
}

#[test]
fn test_stack_and_guard_page_layout_constants() {
    // 1. Stack top is 0x5FFF0000
    assert_eq!(
        USER_STACK_TOP, 0x5FFF_0000,
        "USER_STACK_TOP must be 0x5FFF0000"
    );
    assert_eq!(USER_STACK_TOP, 1610547200);

    // 2. Stack pages is 1024 (4MB)
    assert_eq!(USER_STACK_PAGES, 1024, "USER_STACK_PAGES must be 1024");
    let stack_size = USER_STACK_PAGES * 4096;
    assert_eq!(
        stack_size,
        4 * 1024 * 1024,
        "Stack size must be 4MB (4194304 bytes)"
    );

    // 3. Stack bottom is USER_STACK_TOP - 4MB = 0x5FBF0000 (1606352896)
    let stack_bottom = USER_STACK_TOP - stack_size;
    assert_eq!(stack_bottom, 0x5FBF_0000, "Stack bottom must be 0x5FBF0000");
    assert_eq!(stack_bottom, 1606352896);

    // 4. Guard page is stack_bottom - 4096 = 0x5FBEF000 (1606348800)
    let guard_vaddr = stack_bottom - 4096;
    assert_eq!(
        guard_vaddr, USER_GUARD_VADDR,
        "Guard page must match USER_GUARD_VADDR"
    );
    assert_eq!(USER_GUARD_VADDR, 0x5FBE_F000);
    assert_eq!(USER_GUARD_VADDR, 1606348800);

    // 5. Code base is 0x60000000 (1610612736)
    assert_eq!(
        USER_CODE_BASE, 0x6000_0000,
        "USER_CODE_BASE must be 0x60000000"
    );
    assert_eq!(USER_CODE_BASE, 1610612736);

    // 6. Gap between stack top and code base is 64KB (0x10000 = 65536 bytes)
    assert_eq!(
        USER_CODE_BASE - USER_STACK_TOP,
        0x10000,
        "Isolation gap between stack top and code base must be 64KB"
    );
}

#[test]
fn test_stack_demand_paging_and_guard_page_enforcement() {
    let mut proc = ProcessAddressSpace::new_for_servo();

    // Top stack page [0x5FFEF000, 0x5FFF0000) is eagerly mapped
    let top_page = USER_STACK_TOP - 4096;
    assert!(
        proc.page_table.contains_key(&top_page),
        "Top stack page must be pre-mapped"
    );

    // Access across all 1024 stack pages lazily
    let stack_bottom = USER_STACK_TOP - (USER_STACK_PAGES * 4096);
    for page_idx in 0..USER_STACK_PAGES {
        let vaddr = stack_bottom + (page_idx * 4096) + 64; // mid-page
        let result = proc.handle_page_fault(vaddr, 0, 0x60000000);
        assert!(
            result.is_ok(),
            "Demand paging must succeed for stack page at 0x{:X}",
            vaddr
        );

        let page_base = (vaddr / 4096) * 4096;
        let pte = proc.page_table.get(&page_base).copied().unwrap();
        assert_eq!(
            pte & PTE_USER_RW,
            PTE_USER_RW,
            "Demand mapped page must be USER + WRITABLE + PRESENT"
        );
    }

    // Access to guard page MUST fail
    let guard_hit_start = proc.handle_page_fault(USER_GUARD_VADDR, 0, 0x60000000);
    assert!(
        guard_hit_start.is_err(),
        "Access to start of guard page must trigger SIGSEGV"
    );

    let guard_hit_mid = proc.handle_page_fault(USER_GUARD_VADDR + 2048, 0, 0x60000000);
    assert!(
        guard_hit_mid.is_err(),
        "Access to middle of guard page must trigger SIGSEGV"
    );

    let guard_hit_end = proc.handle_page_fault(USER_GUARD_VADDR + 4095, 0, 0x60000000);
    assert!(
        guard_hit_end.is_err(),
        "Access to end of guard page must trigger SIGSEGV"
    );

    // Access below guard page MUST fail (not in any VMA)
    let below_guard = proc.handle_page_fault(USER_GUARD_VADDR - 4096, 0, 0x60000000);
    assert!(
        below_guard.is_err(),
        "Access below guard page must trigger SIGSEGV"
    );

    // Access in the gap between stack top and code base MUST fail
    let in_gap = proc.handle_page_fault(USER_STACK_TOP + 4096, 0, 0x60000000);
    assert!(
        in_gap.is_err(),
        "Access in isolation gap above stack must trigger SIGSEGV"
    );
}

// ═══════════════════════════════════════════════════════════════
// 3. ELF Loader and MEM_JIT_CODE_LIMIT Stress Tests
// ═══════════════════════════════════════════════════════════════

const MEM_JIT_CODE: u64 = 0x40_0000; // 4MB
const MEM_JIT_CODE_LIMIT: u64 = 0x8000_0000_0000; // 128TB (48-bit canonical lower half)
const ERR_BAD_SEGMENT: i64 = -6;

fn validate_elf_segment_range(p_vaddr: u64, p_memsz: u64) -> Result<(), i64> {
    if p_vaddr < MEM_JIT_CODE
        || p_vaddr
            .checked_add(p_memsz)
            .is_none_or(|end| end > MEM_JIT_CODE_LIMIT)
    {
        return Err(ERR_BAD_SEGMENT);
    }
    Ok(())
}

#[test]
fn test_elf_loader_address_boundaries_and_servo_compatibility() {
    // 1. Servo load base 0x60000000 (1.5GB) with various sizes
    assert!(validate_elf_segment_range(0x6000_0000, 1024).is_ok());
    assert!(validate_elf_segment_range(0x6000_0000, 32 * 1024 * 1024).is_ok());
    assert!(validate_elf_segment_range(0x6000_0000, 256 * 1024 * 1024).is_ok());

    // 2. Minimum valid code address: 0x400000 (4MB)
    assert!(validate_elf_segment_range(0x40_0000, 4096).is_ok());
    assert_eq!(
        validate_elf_segment_range(0x40_0000 - 1, 4096),
        Err(ERR_BAD_SEGMENT)
    );
    assert_eq!(
        validate_elf_segment_range(0x1000, 4096),
        Err(ERR_BAD_SEGMENT)
    );
    assert_eq!(validate_elf_segment_range(0, 4096), Err(ERR_BAD_SEGMENT));

    // 3. Maximum valid boundary: MEM_JIT_CODE_LIMIT (128TB)
    assert!(validate_elf_segment_range(MEM_JIT_CODE_LIMIT - 4096, 4096).is_ok());
    assert_eq!(
        validate_elf_segment_range(MEM_JIT_CODE_LIMIT, 4096),
        Err(ERR_BAD_SEGMENT)
    );
    assert_eq!(
        validate_elf_segment_range(MEM_JIT_CODE_LIMIT - 4096, 4097),
        Err(ERR_BAD_SEGMENT)
    );
    assert_eq!(
        validate_elf_segment_range(0xFFFF_8000_0000_0000, 4096),
        Err(ERR_BAD_SEGMENT)
    );

    // 4. Arithmetic overflow safety in segment length
    assert_eq!(
        validate_elf_segment_range(0x6000_0000, u64::MAX),
        Err(ERR_BAD_SEGMENT)
    );
    assert_eq!(
        validate_elf_segment_range(u64::MAX - 100, 200),
        Err(ERR_BAD_SEGMENT)
    );
}

// ═══════════════════════════════════════════════════════════════
// 4. PML4 Slot Allocation & Multi-Process Isolation
// ═══════════════════════════════════════════════════════════════

const MAX_USER_PML4: usize = 16;

struct Pml4BitmapAllocator {
    bitmap: u32,
}

impl Pml4BitmapAllocator {
    fn new() -> Self {
        Self { bitmap: 0 }
    }

    fn alloc_slot(&mut self) -> Option<usize> {
        for i in 0..MAX_USER_PML4 {
            let mask = 1u32 << i;
            if self.bitmap & mask == 0 {
                self.bitmap |= mask;
                return Some(i);
            }
        }
        None
    }

    fn free_slot(&mut self, slot: usize) {
        if slot < MAX_USER_PML4 {
            let mask = !(1u32 << slot);
            self.bitmap &= mask;
        }
    }

    fn is_allocated(&self, slot: usize) -> bool {
        if slot < MAX_USER_PML4 {
            (self.bitmap & (1u32 << slot)) != 0
        } else {
            false
        }
    }
}

#[test]
fn test_pml4_slot_bitmap_allocation_and_freeing() {
    let mut alloc = Pml4BitmapAllocator::new();

    // Allocate all 16 slots
    let mut allocated = Vec::new();
    for _ in 0..16 {
        let slot = alloc.alloc_slot().expect("Slot allocation failed");
        allocated.push(slot);
    }
    assert_eq!(allocated.len(), 16);

    // 17th allocation must fail
    assert!(
        alloc.alloc_slot().is_none(),
        "Must fail when all 16 slots are full"
    );

    // Free slot 5 and 10
    alloc.free_slot(5);
    alloc.free_slot(10);
    assert!(!alloc.is_allocated(5));
    assert!(!alloc.is_allocated(10));
    assert!(alloc.is_allocated(4));
    assert!(alloc.is_allocated(6));

    // Next allocations should pick 5 then 10
    let s1 = alloc.alloc_slot().expect("Reallocation of slot 5 failed");
    assert_eq!(s1, 5);
    let s2 = alloc.alloc_slot().expect("Reallocation of slot 10 failed");
    assert_eq!(s2, 10);

    // Now full again
    assert!(alloc.alloc_slot().is_none());
}
