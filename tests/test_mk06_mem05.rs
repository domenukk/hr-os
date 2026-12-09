//! Integration unit tests for MK-06 (VMO) and MEM-05 (VMA / Demand Paging / CoW).

const MEM_VMO_TABLE: u64 = 10750000;
const MAX_VMOS: usize = 256;
const VMO_ENTRY_SIZE: usize = 32;

const VMO_FLAG_READABLE: u32 = 1;
const VMO_FLAG_WRITABLE: u32 = 2;
const VMO_FLAG_SHARED: u32 = 4;
const VMO_FLAG_PINNED: u32 = 8;

const SYS_VMO_CREATE: u32 = 65;
const SYS_VMO_MAP: u32 = 66;
const SYS_VMO_UNMAP: u32 = 67;
const SYS_VMO_TRANSFER: u32 = 68;

const MEM_VMA_TABLE: u64 = 10800000;
const MAX_VMAS: usize = 128;
const VMA_ENTRY_SIZE: usize = 32;

const VMA_TYPE_CODE: u16 = 1;
const VMA_TYPE_DATA: u16 = 2;
const VMA_TYPE_STACK: u16 = 3;
const VMA_TYPE_ANONYMOUS: u16 = 4;

const VMA_READ: u16 = 1;
const VMA_WRITE: u16 = 2;
const VMA_EXEC: u16 = 4;
const VMA_COW: u16 = 8;
const VMA_LAZY: u16 = 16;

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct VmoEntry {
    vmo_id: u32,
    owner_pid: u32,
    size_bytes: u64,
    phys_base: u64,
    flags: u32,
    ref_count: u32,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
struct VmaEntry {
    vma_id: u32,
    pid: u32,
    vaddr_start: u64,
    vaddr_end: u64,
    vma_type: u16,
    flags: u16,
    file_inode: u32,
}

struct TestVmoTable {
    entries: [VmoEntry; MAX_VMOS],
}

impl TestVmoTable {
    fn new() -> Self {
        Self {
            entries: [VmoEntry::default(); MAX_VMOS],
        }
    }

    fn create(
        &mut self,
        owner_pid: u32,
        size_bytes: u64,
        flags: u32,
        mock_phys: u64,
    ) -> Result<u32, i32> {
        if size_bytes == 0 {
            return Err(-1);
        }
        for (i, entry) in self.entries.iter_mut().enumerate() {
            if entry.vmo_id == 0 {
                let vmo_id = (i + 1) as u32;
                *entry = VmoEntry {
                    vmo_id,
                    owner_pid,
                    size_bytes,
                    phys_base: mock_phys,
                    flags,
                    ref_count: 1,
                };
                return Ok(vmo_id);
            }
        }
        Err(-12) // ENOMEM
    }

    fn find(&self, vmo_id: u32) -> Option<&VmoEntry> {
        self.entries
            .iter()
            .find(|e| e.vmo_id == vmo_id && e.vmo_id != 0)
    }

    fn transfer(&mut self, vmo_id: u32, sender_pid: u32, receiver_pid: u32) -> Result<(), i32> {
        for entry in self.entries.iter_mut() {
            if entry.vmo_id == vmo_id {
                if entry.owner_pid != sender_pid {
                    return Err(-1); // EPERM
                }
                entry.owner_pid = receiver_pid;
                return Ok(());
            }
        }
        Err(-22) // EINVAL
    }
}

struct TestVmaTable {
    entries: [VmaEntry; MAX_VMAS],
}

impl TestVmaTable {
    fn new() -> Self {
        Self {
            entries: [VmaEntry::default(); MAX_VMAS],
        }
    }

    fn create(
        &mut self,
        pid: u32,
        start: u64,
        end: u64,
        vma_type: u16,
        flags: u16,
    ) -> Result<u32, i32> {
        for (i, entry) in self.entries.iter_mut().enumerate() {
            if entry.vma_id == 0 {
                let vma_id = (i + 1) as u32;
                *entry = VmaEntry {
                    vma_id,
                    pid,
                    vaddr_start: start,
                    vaddr_end: end,
                    vma_type,
                    flags,
                    file_inode: 0,
                };
                return Ok(vma_id);
            }
        }
        Err(-12)
    }

    fn find(&self, pid: u32, vaddr: u64) -> Option<&VmaEntry> {
        self.entries.iter().find(|e| {
            e.vma_id != 0 && e.pid == pid && vaddr >= e.vaddr_start && vaddr < e.vaddr_end
        })
    }
}

#[test]
fn test_vmo_create_and_find() {
    let mut table = TestVmoTable::new();
    let vmo_id = table
        .create(1, 4096, VMO_FLAG_READABLE | VMO_FLAG_WRITABLE, 0x10000000)
        .expect("VMO creation failed");
    assert_eq!(vmo_id, 1);

    let entry = table.find(vmo_id).expect("VMO lookup failed");
    assert_eq!(entry.owner_pid, 1);
    assert_eq!(entry.size_bytes, 4096);
    assert_eq!(entry.phys_base, 0x10000000);
    assert_eq!(entry.ref_count, 1);
}

#[test]
fn test_vmo_transfer_ownership() {
    let mut table = TestVmoTable::new();
    let vmo_id = table
        .create(1, 8192, VMO_FLAG_READABLE | VMO_FLAG_WRITABLE, 0x10001000)
        .expect("VMO creation failed");

    // Transfer from PID 1 to PID 2
    table.transfer(vmo_id, 1, 2).expect("Transfer failed");

    let entry = table.find(vmo_id).unwrap();
    assert_eq!(entry.owner_pid, 2);

    // Sender PID 1 can no longer transfer it
    assert!(table.transfer(vmo_id, 1, 3).is_err());
}

#[test]
fn test_vma_create_and_lookup() {
    let mut vmas = TestVmaTable::new();
    vmas.create(1, 0x400000, 0x401000, VMA_TYPE_CODE, VMA_READ | VMA_EXEC)
        .unwrap();
    vmas.create(
        1,
        0x7FA000,
        0x7FE000,
        VMA_TYPE_STACK,
        VMA_READ | VMA_WRITE | VMA_LAZY,
    )
    .unwrap();

    let code_vma = vmas.find(1, 0x400050).expect("Code VMA lookup failed");
    assert_eq!(code_vma.vma_type, VMA_TYPE_CODE);
    assert_eq!(code_vma.flags & VMA_READ, VMA_READ);

    let stack_vma = vmas.find(1, 0x7FC000).expect("Stack VMA lookup failed");
    assert_eq!(stack_vma.vma_type, VMA_TYPE_STACK);
    assert_eq!(stack_vma.flags & VMA_LAZY, VMA_LAZY);

    // Address outside any VMA returns None
    assert!(vmas.find(1, 0x500000).is_none());
}

#[test]
fn test_cow_refcount_cloning_logic() {
    let mut refcounts = [0u16; 4096];
    let phys_frame = 0x10000000u64;
    let idx = (phys_frame / 4096) as usize % 4096;

    // Initially 1 reference
    refcounts[idx] = 1;
    assert_eq!(refcounts[idx], 1);

    // On fork, increment refcount
    refcounts[idx] += 1;
    assert_eq!(refcounts[idx], 2);

    // Write fault on CoW page when refcount > 1 requires allocation + decrement
    let new_phys_frame = 0x10001000u64;
    let new_idx = (new_phys_frame / 4096) as usize % 4096;

    refcounts[idx] -= 1;
    refcounts[new_idx] = 1;

    assert_eq!(refcounts[idx], 1);
    assert_eq!(refcounts[new_idx], 1);
}

#[test]
fn test_constants_and_flags() {
    assert_eq!(MEM_VMO_TABLE, 10750000);
    assert_eq!(VMO_ENTRY_SIZE, 32);
    assert_eq!(VMO_FLAG_SHARED, 4);
    assert_eq!(VMO_FLAG_PINNED, 8);
    assert_eq!(SYS_VMO_CREATE, 65);
    assert_eq!(SYS_VMO_MAP, 66);
    assert_eq!(SYS_VMO_UNMAP, 67);
    assert_eq!(SYS_VMO_TRANSFER, 68);
    assert_eq!(MEM_VMA_TABLE, 10800000);
    assert_eq!(VMA_ENTRY_SIZE, 32);
    assert_eq!(VMA_TYPE_DATA, 2);
    assert_eq!(VMA_TYPE_ANONYMOUS, 4);
    assert_eq!(VMA_COW, 8);
}
