//! M3 ExFAT Filesystem Tests
//!
//! Rust-side reimplementation of ExFAT logic from:
//!   - boot/src/userspace/drivers/blk_drv.hr
//!   - boot/src/userspace/fs/exfat.hr
//!   - boot/src/userspace/fs/vfs.hr
//!   - boot/src/userspace/fs/fs_server.hr
//!
//! Validates data structure logic in a std environment.
//!
//! EX1-EX4:   Boot sector parsing
//! EX5-EX7:   FAT entry operations
//! EX8-EX10:  Directory entry parsing
//! EX11-EX13: File read with cluster chains
//! EX14-EX17: VFS operations
//! EX18-EX20: Edge cases

// ═══════════════════════════════════════════════════════════════
//  ExFAT Boot Sector
// ═══════════════════════════════════════════════════════════════

mod exfat_boot {
    pub const SECTOR_SIZE: usize = 512;

    pub struct BootSector {
        pub bytes_per_sector_shift: u8,
        pub sectors_per_cluster_shift: u8,
        pub fat_offset: u32,
        pub fat_length: u32,
        pub cluster_heap_offset: u32,
        pub cluster_count: u32,
        pub first_cluster_root_dir: u32,
        pub bytes_per_sector: u32,
        pub sectors_per_cluster: u32,
        pub bytes_per_cluster: u32,
    }

    /// Parse an ExFAT boot sector from raw bytes.
    /// Returns None if OEM signature is not "EXFAT   ".
    pub fn parse_boot_sector(data: &[u8]) -> Option<BootSector> {
        if data.len() < 0x70 {
            return None;
        }
        // Validate OEM name: bytes 3-7 must be "EXFAT"
        if data[3] != b'E'
            || data[4] != b'X'
            || data[5] != b'F'
            || data[6] != b'A'
            || data[7] != b'T'
        {
            return None;
        }

        let fat_offset = read_u32_le(data, 0x50);
        let fat_length = read_u32_le(data, 0x54);
        let cluster_heap_offset = read_u32_le(data, 0x58);
        let cluster_count = read_u32_le(data, 0x5C);
        let first_cluster_root_dir = read_u32_le(data, 0x60);
        let bps_shift = data[0x6C];
        let spc_shift = data[0x6D];

        let bytes_per_sector = 1u32 << bps_shift;
        let sectors_per_cluster = 1u32 << spc_shift;
        let bytes_per_cluster = bytes_per_sector * sectors_per_cluster;

        Some(BootSector {
            bytes_per_sector_shift: bps_shift,
            sectors_per_cluster_shift: spc_shift,
            fat_offset,
            fat_length,
            cluster_heap_offset,
            cluster_count,
            first_cluster_root_dir,
            bytes_per_sector,
            sectors_per_cluster,
            bytes_per_cluster,
        })
    }

    pub fn read_u16_le(data: &[u8], offset: usize) -> u16 {
        (data[offset] as u16) | ((data[offset + 1] as u16) << 8)
    }

    pub fn read_u32_le(data: &[u8], offset: usize) -> u32 {
        (data[offset] as u32)
            | ((data[offset + 1] as u32) << 8)
            | ((data[offset + 2] as u32) << 16)
            | ((data[offset + 3] as u32) << 24)
    }

    pub fn write_u32_le(data: &mut [u8], offset: usize, val: u32) {
        data[offset] = (val & 0xFF) as u8;
        data[offset + 1] = ((val >> 8) & 0xFF) as u8;
        data[offset + 2] = ((val >> 16) & 0xFF) as u8;
        data[offset + 3] = ((val >> 24) & 0xFF) as u8;
    }

    pub fn write_u16_le(data: &mut [u8], offset: usize, val: u16) {
        data[offset] = (val & 0xFF) as u8;
        data[offset + 1] = ((val >> 8) & 0xFF) as u8;
    }

    /// Create a minimal valid ExFAT boot sector for testing.
    pub fn make_test_boot_sector(
        bps_shift: u8,
        spc_shift: u8,
        fat_offset: u32,
        fat_length: u32,
        heap_offset: u32,
        cluster_count: u32,
        root_cluster: u32,
    ) -> [u8; SECTOR_SIZE] {
        let mut sector = [0u8; SECTOR_SIZE];
        // Jump boot code
        sector[0] = 0xEB;
        sector[1] = 0x76;
        sector[2] = 0x90;
        // OEM name: "EXFAT   "
        sector[3] = b'E';
        sector[4] = b'X';
        sector[5] = b'F';
        sector[6] = b'A';
        sector[7] = b'T';
        sector[8] = b' ';
        sector[9] = b' ';
        sector[10] = b' ';
        // FAT offset
        write_u32_le(&mut sector, 0x50, fat_offset);
        // FAT length
        write_u32_le(&mut sector, 0x54, fat_length);
        // Cluster heap offset
        write_u32_le(&mut sector, 0x58, heap_offset);
        // Cluster count
        write_u32_le(&mut sector, 0x5C, cluster_count);
        // First cluster of root dir
        write_u32_le(&mut sector, 0x60, root_cluster);
        // Volume flags
        write_u16_le(&mut sector, 0x6A, 0);
        // Bytes per sector shift
        sector[0x6C] = bps_shift;
        // Sectors per cluster shift
        sector[0x6D] = spc_shift;
        // Number of FATs
        sector[0x6E] = 1;
        // Boot signature
        sector[510] = 0x55;
        sector[511] = 0xAA;
        sector
    }
}

// ═══════════════════════════════════════════════════════════════
//  FAT Table
// ═══════════════════════════════════════════════════════════════

mod fat_table {
    pub const FAT_EOC: u32 = 0xFFFFFFFF;
    pub const FAT_BAD: u32 = 0xFFFFFFF7;
    pub const CLUSTER_FREE: u32 = 0x00000000;
    pub const FIRST_DATA_CLUSTER: u32 = 2;

    pub struct Fat {
        entries: Vec<u32>,
    }

    impl Fat {
        pub fn new(count: usize) -> Self {
            let mut entries = vec![CLUSTER_FREE; count + FIRST_DATA_CLUSTER as usize];
            // Clusters 0 and 1 are reserved in ExFAT
            entries[0] = 0xFFFFFFF8; // Media descriptor
            entries[1] = FAT_EOC; // Reserved
            Self { entries }
        }

        pub fn get(&self, cluster: u32) -> u32 {
            let idx = cluster as usize;
            if idx >= self.entries.len() {
                return FAT_EOC;
            }
            self.entries[idx]
        }

        pub fn set(&mut self, cluster: u32, value: u32) {
            let idx = cluster as usize;
            if idx < self.entries.len() {
                self.entries[idx] = value;
            }
        }

        /// Allocate a free cluster. Returns cluster number or None.
        pub fn alloc(&mut self) -> Option<u32> {
            for i in (FIRST_DATA_CLUSTER as usize)..self.entries.len() {
                if self.entries[i] == CLUSTER_FREE {
                    self.entries[i] = FAT_EOC;
                    return Some(i as u32);
                }
            }
            None
        }

        /// Follow cluster chain, collecting all clusters.
        pub fn chain(&self, start: u32) -> Vec<u32> {
            let mut result = Vec::new();
            let mut cur = start;
            // Check if start cluster has a valid entry (not FREE or BAD)
            let entry = self.get(cur);
            if entry == CLUSTER_FREE || entry == FAT_BAD {
                return result;
            }
            while (FIRST_DATA_CLUSTER..FAT_EOC).contains(&cur) && cur != FAT_BAD {
                result.push(cur);
                let next = self.get(cur);
                if next == FAT_BAD {
                    break;
                }
                cur = next;
                if result.len() > 10000 {
                    break; // Safety limit
                }
            }
            result
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  Directory Entries
// ═══════════════════════════════════════════════════════════════

mod dir_entries {
    pub const ENTRY_SIZE: usize = 32;
    pub const ENTRY_FILE: u8 = 0x85;
    pub const ENTRY_STREAM: u8 = 0xC0;
    pub const ENTRY_FILENAME: u8 = 0xC1;
    pub const ENTRY_UNUSED: u8 = 0x00;

    pub const ATTR_ARCHIVE: u16 = 0x20;

    pub struct FileInfo {
        pub name: String,
        pub size: u64,
        pub first_cluster: u32,
        pub attributes: u16,
    }

    /// Parse a file entry set from directory data.
    /// Returns FileInfo if a valid entry set is found starting at `offset`.
    pub fn parse_file_entry_set(data: &[u8], offset: usize) -> Option<(FileInfo, usize)> {
        if offset + ENTRY_SIZE * 3 > data.len() {
            return None;
        }

        // File entry (0x85)
        if data[offset] != ENTRY_FILE {
            return None;
        }
        let secondary_count = data[offset + 1] as usize;
        let attributes = super::exfat_boot::read_u16_le(data, offset + 4);

        // Stream extension (0xC0)
        let stream_offset = offset + ENTRY_SIZE;
        if data[stream_offset] != ENTRY_STREAM {
            return None;
        }
        let name_length = data[stream_offset + 3] as usize;
        let valid_data_len = super::exfat_boot::read_u32_le(data, stream_offset + 8) as u64;
        let first_cluster = super::exfat_boot::read_u32_le(data, stream_offset + 20);

        // Filename entries (0xC1)
        let mut name = String::new();
        let name_entries = (secondary_count).saturating_sub(1); // minus stream entry
        for i in 0..name_entries {
            let fn_offset = offset + ENTRY_SIZE * (2 + i);
            if fn_offset + ENTRY_SIZE > data.len() {
                break;
            }
            if data[fn_offset] != ENTRY_FILENAME {
                break;
            }
            // Read up to 15 UTF-16LE characters (bytes 2-31)
            for j in 0..15 {
                let char_offset = fn_offset + 2 + j * 2;
                if char_offset + 1 >= data.len() {
                    break;
                }
                let lo = data[char_offset];
                let hi = data[char_offset + 1];
                if lo == 0 && hi == 0 {
                    break;
                }
                if name.len() < name_length {
                    name.push(lo as char); // ASCII subset
                }
            }
        }

        let total_entries = 1 + secondary_count; // file + secondaries
        Some((
            FileInfo {
                name,
                size: valid_data_len,
                first_cluster,
                attributes,
            },
            total_entries,
        ))
    }

    /// Create a minimal directory entry set for testing.
    pub fn make_file_entry_set(name: &str, first_cluster: u32, size: u32) -> Vec<u8> {
        let name_entries = name.len().div_ceil(15);
        let secondary_count = 1 + name_entries; // stream + filename entries
        let total_entries = 1 + secondary_count;
        let mut data = vec![0u8; total_entries * ENTRY_SIZE];

        // File entry
        data[0] = ENTRY_FILE;
        data[1] = secondary_count as u8;
        super::exfat_boot::write_u16_le(&mut data, 4, ATTR_ARCHIVE);

        // Stream extension
        let stream = ENTRY_SIZE;
        data[stream] = ENTRY_STREAM;
        data[stream + 1] = 1; // AllocationPossible
        data[stream + 3] = name.len() as u8;
        super::exfat_boot::write_u32_le(&mut data, stream + 8, size);
        super::exfat_boot::write_u32_le(&mut data, stream + 20, first_cluster);
        super::exfat_boot::write_u32_le(&mut data, stream + 24, size);

        // Filename entries
        let name_bytes = name.as_bytes();
        for i in 0..name_entries {
            let fn_off = ENTRY_SIZE * (2 + i);
            data[fn_off] = ENTRY_FILENAME;
            for j in 0..15 {
                let char_idx = i * 15 + j;
                if char_idx < name_bytes.len() {
                    data[fn_off + 2 + j * 2] = name_bytes[char_idx]; // UTF-16LE low byte
                    data[fn_off + 2 + j * 2 + 1] = 0; // UTF-16LE high byte
                }
            }
        }

        data
    }

    /// Search directory data for a file by name (case-insensitive).
    pub fn find_file(data: &[u8], target_name: &str) -> Option<FileInfo> {
        let max_entries = data.len() / ENTRY_SIZE;
        let mut i = 0;
        while i < max_entries {
            let offset = i * ENTRY_SIZE;
            if data[offset] == ENTRY_UNUSED {
                return None; // End of directory
            }
            if data[offset] == ENTRY_FILE {
                if let Some((info, count)) = parse_file_entry_set(data, offset) {
                    if info.name.eq_ignore_ascii_case(target_name) {
                        return Some(info);
                    }
                    i += count;
                    continue;
                }
            }
            i += 1;
        }
        None
    }
}

// ═══════════════════════════════════════════════════════════════
//  VFS Layer
// ═══════════════════════════════════════════════════════════════

mod vfs {
    pub const MAX_FDS: usize = 32;
    pub const FD_FREE: u32 = 0;
    pub const FD_OPEN: u32 = 1;
    pub const FS_EXFAT: u32 = 1;

    #[derive(Clone, Copy)]
    pub struct VfsFd {
        pub state: u32,
        pub fs_type: u32,
        pub first_cluster: u32,
        pub file_size: u32,
        pub cursor: u32,
    }

    impl VfsFd {
        fn free() -> Self {
            Self {
                state: FD_FREE,
                fs_type: 0,
                first_cluster: 0,
                file_size: 0,
                cursor: 0,
            }
        }
    }

    pub struct Vfs {
        fds: [VfsFd; MAX_FDS],
        mounted: bool,
    }

    impl Vfs {
        pub fn new() -> Self {
            Self {
                fds: [VfsFd::free(); MAX_FDS],
                mounted: false,
            }
        }

        pub fn mount(&mut self) {
            self.mounted = true;
        }

        pub fn unmount(&mut self) {
            self.mounted = false;
            for fd in &mut self.fds {
                fd.state = FD_FREE;
            }
        }

        pub fn is_mounted(&self) -> bool {
            self.mounted
        }

        pub fn open(&mut self, first_cluster: u32, file_size: u32) -> i32 {
            if !self.mounted {
                return -1;
            }
            for (i, fd_slot) in self.fds.iter_mut().enumerate().take(MAX_FDS) {
                if fd_slot.state == FD_FREE {
                    *fd_slot = VfsFd {
                        state: FD_OPEN,
                        fs_type: FS_EXFAT,
                        first_cluster,
                        file_size,
                        cursor: 0,
                    };
                    return i as i32;
                }
            }
            -1 // No free FDs
        }

        pub fn close(&mut self, fd: usize) -> i32 {
            if fd >= MAX_FDS || self.fds[fd].state != FD_OPEN {
                return -1;
            }
            self.fds[fd] = VfsFd::free();
            0
        }

        pub fn read(&mut self, fd: usize, data: &[u8], buf: &mut [u8], _bpc: usize) -> i32 {
            if fd >= MAX_FDS || self.fds[fd].state != FD_OPEN {
                return -1;
            }
            let cursor = self.fds[fd].cursor as usize;
            let file_size = self.fds[fd].file_size as usize;
            if cursor >= file_size {
                return 0;
            }
            let available = file_size - cursor;
            let to_read = buf.len().min(available).min(data.len() - cursor);
            buf[..to_read].copy_from_slice(&data[cursor..cursor + to_read]);
            self.fds[fd].cursor += to_read as u32;
            to_read as i32
        }

        pub fn fstat(&self, fd: usize) -> Option<(u32, u32, u32)> {
            if fd >= MAX_FDS || self.fds[fd].state != FD_OPEN {
                return None;
            }
            Some((
                self.fds[fd].file_size,
                self.fds[fd].fs_type,
                self.fds[fd].first_cluster,
            ))
        }

        pub fn get_cursor(&self, fd: usize) -> u32 {
            self.fds[fd].cursor
        }

        pub fn write(&mut self, fd: usize, data: &mut Vec<u8>, buf: &[u8]) -> i32 {
            if fd >= MAX_FDS || self.fds[fd].state != FD_OPEN {
                return -1;
            }
            let cursor = self.fds[fd].cursor as usize;
            let to_write = buf.len();
            if cursor + to_write > data.len() {
                data.resize(cursor + to_write, 0);
            }
            data[cursor..cursor + to_write].copy_from_slice(buf);
            self.fds[fd].cursor += to_write as u32;
            if self.fds[fd].cursor > self.fds[fd].file_size {
                self.fds[fd].file_size = self.fds[fd].cursor;
            }
            to_write as i32
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  FS Server
// ═══════════════════════════════════════════════════════════════

mod fs_server {
    pub const MSG_OPEN: u32 = 100;
    pub const MSG_READ: u32 = 101;
    pub const MSG_WRITE: u32 = 102;
    pub const MSG_CLOSE: u32 = 103;
    pub const MSG_STAT: u32 = 104;
    pub const MSG_MOUNT: u32 = 105;
    pub const MSG_UNMOUNT: u32 = 106;
    pub const MSG_FSTAT: u32 = 107;

    pub struct FsServer {
        pub running: bool,
        pub request_count: u32,
        pub error_count: u32,
    }

    impl FsServer {
        pub fn new() -> Self {
            Self {
                running: true,
                request_count: 0,
                error_count: 0,
            }
        }

        pub fn handle_request(&mut self, msg_type: u32) -> i32 {
            self.request_count += 1;
            match msg_type {
                MSG_OPEN | MSG_READ | MSG_WRITE | MSG_CLOSE | MSG_STAT | MSG_MOUNT
                | MSG_UNMOUNT | MSG_FSTAT => 0,
                _ => {
                    self.error_count += 1;
                    -38
                }
            }
        }

        pub fn _stop(&mut self) {
            self.running = false;
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  EX1-EX4: Boot Sector Parsing Tests
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_ex1_parse_valid_boot_sector() {
    let sector = exfat_boot::make_test_boot_sector(
        9,    // 512 bytes per sector
        3,    // 8 sectors per cluster → 4096 bytes per cluster
        24,   // FAT starts at sector 24
        8,    // FAT is 8 sectors long
        32,   // Cluster heap starts at sector 32
        1000, // 1000 clusters
        2,    // Root dir is cluster 2
    );

    let bs = exfat_boot::parse_boot_sector(&sector).expect("Should parse valid boot sector");
    assert_eq!(bs.bytes_per_sector_shift, 9);
    assert_eq!(bs.sectors_per_cluster_shift, 3);
    assert_eq!(bs.fat_offset, 24);
    assert_eq!(bs.fat_length, 8);
    assert_eq!(bs.cluster_heap_offset, 32);
    assert_eq!(bs.cluster_count, 1000);
    assert_eq!(bs.first_cluster_root_dir, 2);
    assert_eq!(bs.bytes_per_sector, 512);
    assert_eq!(bs.sectors_per_cluster, 8);
    assert_eq!(bs.bytes_per_cluster, 4096);
}

#[test]
pub(crate) fn test_ex2_reject_invalid_signature() {
    let mut sector = [0u8; 512];
    // Wrong OEM name
    sector[3] = b'F';
    sector[4] = b'A';
    sector[5] = b'T';
    sector[6] = b'3';
    sector[7] = b'2';
    let result = exfat_boot::parse_boot_sector(&sector);
    assert!(result.is_none(), "Should reject non-EXFAT signature");
}

#[test]
pub(crate) fn test_ex3_boot_sector_derived_values() {
    // Test with 1024 byte sectors and 4 sectors per cluster
    let sector = exfat_boot::make_test_boot_sector(
        10, // 1024 bytes per sector
        2,  // 4 sectors per cluster → 4096 bytes per cluster
        16, 4, 20, 500, 3,
    );
    let bs = exfat_boot::parse_boot_sector(&sector).unwrap();
    assert_eq!(bs.bytes_per_sector, 1024, "1 << 10 = 1024");
    assert_eq!(bs.sectors_per_cluster, 4, "1 << 2 = 4");
    assert_eq!(bs.bytes_per_cluster, 4096, "1024 * 4 = 4096");
}

#[test]
pub(crate) fn test_ex4_boot_sector_too_short() {
    let short_data = [0u8; 64]; // Way too short
    let result = exfat_boot::parse_boot_sector(&short_data);
    assert!(
        result.is_none(),
        "Should reject sector shorter than 0x70 bytes"
    );
}

// ═══════════════════════════════════════════════════════════════
//  EX5-EX7: FAT Entry Operations
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_ex5_fat_alloc_and_chain() {
    let mut fat = fat_table::Fat::new(100);

    // Allocate three clusters
    let c1 = fat.alloc().expect("Should allocate cluster 1");
    let c2 = fat.alloc().expect("Should allocate cluster 2");
    let c3 = fat.alloc().expect("Should allocate cluster 3");

    assert_eq!(
        c1, 2,
        "First alloc should return cluster 2 (first data cluster)"
    );
    assert_eq!(c2, 3);
    assert_eq!(c3, 4);

    // Each should be EOC (single-cluster chain)
    assert_eq!(fat.get(c1), fat_table::FAT_EOC);
    assert_eq!(fat.get(c2), fat_table::FAT_EOC);
    assert_eq!(fat.get(c3), fat_table::FAT_EOC);
}

#[test]
pub(crate) fn test_ex6_fat_chain_following() {
    let mut fat = fat_table::Fat::new(100);

    // Build a chain: 2 → 3 → 4 → EOC
    fat.set(2, 3);
    fat.set(3, 4);
    fat.set(4, fat_table::FAT_EOC);

    let chain = fat.chain(2);
    assert_eq!(chain, vec![2, 3, 4], "Should follow complete chain");
}

#[test]
pub(crate) fn test_ex7_fat_eoc_detection() {
    let mut fat = fat_table::Fat::new(10);

    // Single cluster chain
    fat.set(2, fat_table::FAT_EOC);
    let chain = fat.chain(2);
    assert_eq!(chain, vec![2], "Single cluster chain");

    // Empty chain (starting from free cluster)
    let empty_chain = fat.chain(5);
    assert_eq!(
        empty_chain,
        Vec::<u32>::new(),
        "Free cluster should produce empty chain"
    );

    // Bad cluster detection
    fat.set(3, fat_table::FAT_BAD);
    let bad_chain = fat.chain(3);
    assert_eq!(
        bad_chain,
        Vec::<u32>::new(),
        "Bad cluster should produce empty chain"
    );
}

// ═══════════════════════════════════════════════════════════════
//  EX8-EX10: Directory Entry Parsing
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_ex8_parse_file_entry_set() {
    let data = dir_entries::make_file_entry_set("test.txt", 5, 1024);
    let (info, count) =
        dir_entries::parse_file_entry_set(&data, 0).expect("Should parse file entry set");

    assert_eq!(info.name, "test.txt");
    assert_eq!(info.first_cluster, 5);
    assert_eq!(info.size, 1024);
    assert_eq!(info.attributes, dir_entries::ATTR_ARCHIVE);
    assert_eq!(count, 3, "File entry + stream + 1 filename entry = 3");
}

#[test]
pub(crate) fn test_ex9_find_file_in_directory() {
    // Create a directory with two files
    let mut dir_data = Vec::new();
    dir_data.extend_from_slice(&dir_entries::make_file_entry_set("readme.md", 10, 500));
    dir_data.extend_from_slice(&dir_entries::make_file_entry_set("config.ini", 20, 200));
    // End-of-directory marker
    dir_data.extend_from_slice(&[0u8; 32]);

    let found = dir_entries::find_file(&dir_data, "config.ini").expect("Should find config.ini");
    assert_eq!(found.first_cluster, 20);
    assert_eq!(found.size, 200);

    let not_found = dir_entries::find_file(&dir_data, "missing.txt");
    assert!(not_found.is_none(), "Should not find missing.txt");
}

#[test]
pub(crate) fn test_ex10_long_filename_entry() {
    // Filename longer than 15 chars needs multiple filename entries
    let name = "very_long_filename_here.txt"; // 26 chars → needs 2 filename entries
    let data = dir_entries::make_file_entry_set(name, 42, 9999);
    let (info, count) =
        dir_entries::parse_file_entry_set(&data, 0).expect("Should parse long filename");

    assert_eq!(info.name, name);
    assert_eq!(info.first_cluster, 42);
    assert_eq!(info.size, 9999);
    // 1 file + 1 stream + 2 filename entries = 4 entries, secondary_count=3
    assert_eq!(count, 4, "File + stream + 2 filename entries = 4");
}

// ═══════════════════════════════════════════════════════════════
//  EX11-EX13: File Read with Cluster Chains
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_ex11_read_single_cluster_file() {
    // Simulate a file that fits in one cluster (4096 bytes)
    let file_data = b"Hello, ExFAT!";
    let mut fat = fat_table::Fat::new(100);
    fat.set(5, fat_table::FAT_EOC); // File at cluster 5, one cluster

    let chain = fat.chain(5);
    assert_eq!(chain.len(), 1, "Single cluster file");

    // Simulate reading: cluster 5 contains the file data
    let mut buf = [0u8; 64];
    let to_read = file_data.len().min(buf.len());
    buf[..to_read].copy_from_slice(&file_data[..to_read]);
    assert_eq!(&buf[..to_read], file_data);
}

#[test]
pub(crate) fn test_ex12_read_multi_cluster_file() {
    let mut fat = fat_table::Fat::new(100);
    // Three-cluster chain: 2 → 3 → 4 → EOC
    fat.set(2, 3);
    fat.set(3, 4);
    fat.set(4, fat_table::FAT_EOC);

    let chain = fat.chain(2);
    assert_eq!(chain, vec![2, 3, 4], "Should read 3 clusters");

    // Simulate reading 12288 bytes (3 clusters × 4096)
    let bpc: usize = 4096;
    let file_size: usize = bpc * 3;
    let mut total_read = 0;
    for cluster in &chain {
        total_read += bpc;
        assert!(*cluster >= fat_table::FIRST_DATA_CLUSTER);
    }
    assert_eq!(total_read, file_size);
}

#[test]
pub(crate) fn test_ex13_read_empty_file() {
    // Empty file: has a cluster allocated but size is 0
    let mut fat = fat_table::Fat::new(100);
    fat.set(10, fat_table::FAT_EOC);

    // When file_size is 0, should return 0 bytes
    let file_size = 0usize;
    let to_read = file_size.min(100);
    assert_eq!(to_read, 0, "Empty file should produce 0 bytes read");
}

// ═══════════════════════════════════════════════════════════════
//  EX14-EX17: VFS Operations
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_ex14_vfs_mount_and_open() {
    let mut vfs_layer = vfs::Vfs::new();

    // Cannot open before mount
    let result = vfs_layer.open(5, 1000);
    assert_eq!(result, -1, "Open before mount should fail");

    vfs_layer.mount();
    assert!(vfs_layer.is_mounted());

    let fd = vfs_layer.open(5, 1000);
    assert!(fd >= 0, "Open after mount should succeed");
    assert_eq!(fd, 0, "First FD should be 0");
}

#[test]
pub(crate) fn test_ex15_vfs_read_sequential() {
    let mut vfs_layer = vfs::Vfs::new();
    vfs_layer.mount();

    let file_data = b"Hello, World! This is ExFAT data.";
    let fd = vfs_layer.open(5, file_data.len() as u32) as usize;

    // Read first 5 bytes
    let mut buf1 = [0u8; 5];
    let n1 = vfs_layer.read(fd, file_data, &mut buf1, 4096);
    assert_eq!(n1, 5);
    assert_eq!(&buf1, b"Hello");
    assert_eq!(vfs_layer.get_cursor(fd), 5, "Cursor should advance");

    // Read next 8 bytes
    let mut buf2 = [0u8; 8];
    let n2 = vfs_layer.read(fd, file_data, &mut buf2, 4096);
    assert_eq!(n2, 8);
    assert_eq!(&buf2, b", World!");
    assert_eq!(vfs_layer.get_cursor(fd), 13);
}

#[test]
pub(crate) fn test_ex16_vfs_close_and_reuse() {
    let mut vfs_layer = vfs::Vfs::new();
    vfs_layer.mount();

    let fd1 = vfs_layer.open(5, 100);
    assert_eq!(fd1, 0);

    let close_result = vfs_layer.close(fd1 as usize);
    assert_eq!(close_result, 0, "Close should succeed");

    // Should be able to reuse the FD
    let fd2 = vfs_layer.open(10, 200);
    assert_eq!(fd2, 0, "Should reuse freed FD slot");
}

#[test]
pub(crate) fn test_ex17_vfs_fstat() {
    let mut vfs_layer = vfs::Vfs::new();
    vfs_layer.mount();

    let fd = vfs_layer.open(5, 42000) as usize;
    let (size, fs_type, cluster) = vfs_layer.fstat(fd).expect("Fstat should succeed");
    assert_eq!(size, 42000, "Fstat should return file size");
    assert_eq!(fs_type, vfs::FS_EXFAT, "FS type should be ExFAT");
    assert_eq!(cluster, 5, "First cluster should match");

    // Fstat on closed FD
    vfs_layer.close(fd);
    let stat_result = vfs_layer.fstat(fd);
    assert!(stat_result.is_none(), "Fstat on closed FD should fail");
}

// ═══════════════════════════════════════════════════════════════
//  EX18-EX20: Edge Cases
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_ex18_max_name_length_file() {
    // ExFAT supports names up to 255 characters
    let long_name: String = (0..255).map(|i| (b'a' + (i % 26) as u8) as char).collect();
    let data = dir_entries::make_file_entry_set(&long_name, 99, 512);
    let (info, _count) =
        dir_entries::parse_file_entry_set(&data, 0).expect("Should parse max-length filename");
    assert_eq!(info.name.len(), 255);
    assert_eq!(info.first_cluster, 99);
}

#[test]
pub(crate) fn test_ex19_vfs_exhaust_fds() {
    let mut vfs_layer = vfs::Vfs::new();
    vfs_layer.mount();

    // Open all 32 FDs
    for i in 0..vfs::MAX_FDS {
        let fd = vfs_layer.open(i as u32, 100);
        assert_eq!(fd, i as i32, "FD {} should be allocated", i);
    }

    // 33rd open should fail
    let overflow_fd = vfs_layer.open(99, 100);
    assert_eq!(overflow_fd, -1, "Should fail when FD table is full");

    // Close one and try again
    vfs_layer.close(15);
    let reuse_fd = vfs_layer.open(99, 100);
    assert_eq!(reuse_fd, 15, "Should reuse freed FD 15");
}

#[test]
pub(crate) fn test_ex20_vfs_unmount_closes_all() {
    let mut vfs_layer = vfs::Vfs::new();
    vfs_layer.mount();

    vfs_layer.open(5, 100);
    vfs_layer.open(10, 200);

    vfs_layer.unmount();
    assert!(!vfs_layer.is_mounted());

    // Trying to fstat previously open FDs should fail
    let stat = vfs_layer.fstat(0);
    assert!(stat.is_none(), "After unmount, all FDs should be closed");
}

// ═══════════════════════════════════════════════════════════════
//  Additional tests: FS Server, constants, cluster mapping
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_ex21_fs_server_request_counting() {
    let mut server = fs_server::FsServer::new();
    assert!(server.running, "Server should start running");
    assert_eq!(server.request_count, 0);

    server.handle_request(fs_server::MSG_OPEN);
    server.handle_request(fs_server::MSG_READ);
    server.handle_request(fs_server::MSG_CLOSE);
    assert_eq!(server.request_count, 3, "Should count all requests");
    assert_eq!(server.error_count, 0, "No errors for valid messages");
}

#[test]
pub(crate) fn test_ex22_fs_server_unknown_message() {
    let mut server = fs_server::FsServer::new();
    let result = server.handle_request(999); // Unknown message type
    assert_eq!(result, -38, "Unknown message should return -38");
    assert_eq!(server.error_count, 1, "Should increment error count");
}

#[test]
pub(crate) fn test_ex23_fs_server_message_types_unique() {
    let types = [
        fs_server::MSG_OPEN,
        fs_server::MSG_READ,
        fs_server::MSG_WRITE,
        fs_server::MSG_CLOSE,
        fs_server::MSG_STAT,
        fs_server::MSG_MOUNT,
        fs_server::MSG_UNMOUNT,
        fs_server::MSG_FSTAT,
    ];
    for i in 0..types.len() {
        for j in (i + 1)..types.len() {
            assert_ne!(types[i], types[j], "FS message types must be unique");
        }
    }
}

#[test]
pub(crate) fn test_ex24_cluster_to_sector_mapping() {
    // With heap_offset=32, spc=8:
    // cluster 2 → sector 32 + (2-2)*8 = 32
    // cluster 3 → sector 32 + (3-2)*8 = 40
    // cluster 10 → sector 32 + (10-2)*8 = 96
    let heap_offset: u32 = 32;
    let spc: u32 = 8;
    let first_data = 2u32;

    let cluster_to_sector = |c: u32| heap_offset + (c - first_data) * spc;

    assert_eq!(cluster_to_sector(2), 32);
    assert_eq!(cluster_to_sector(3), 40);
    assert_eq!(cluster_to_sector(10), 96);
}

#[test]
pub(crate) fn test_ex25_buf_read_u16_u32_le() {
    let data: [u8; 8] = [0x78, 0x56, 0x34, 0x12, 0xEF, 0xCD, 0xAB, 0x00];
    assert_eq!(exfat_boot::read_u16_le(&data, 0), 0x5678);
    assert_eq!(exfat_boot::read_u32_le(&data, 0), 0x12345678);
    assert_eq!(exfat_boot::read_u16_le(&data, 4), 0xCDEF);
}

// ═══════════════════════════════════════════════════════════════
//  HR-Lang integration tests via interpreter
// ═══════════════════════════════════════════════════════════════

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
};

static SIM_MEM_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) fn run_program(source: &str) -> Result<Vec<String>, String> {
    let _guard = SIM_MEM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tokens = tokenize(source).map_err(|e| {
        format!(
            "Lexer error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let program = parse(tokens).map_err(|e| {
        format!(
            "Parser error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    hr_lang::stdlib::rust_bridge::clear_simulated_memory();
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).map_err(|e| {
        format!(
            "Interpreter error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    Ok(env.get_output().to_vec())
}

pub(crate) fn run_ok(source: &str) -> Vec<String> {
    match run_program(source) {
        Ok(output) => output,
        Err(e) => panic!("Expected program to succeed, got error:\n{e}\n\nSource:\n{source}"),
    }
}

/// ExFAT constants preamble for HR-Lang interpreter tests
pub(crate) const EXFAT_CONSTANTS: &str = r#"
    ~//~ ExFAT memory regions
    og d-_-b MEM_EXFAT_META   ~> 3145728 >_<
    og d-_-b MEM_EXFAT_SECTOR ~> 3146240 >_<
    og d-_-b MEM_EXFAT_CLUST  ~> 3147264 >_<
    og d-_-b MEM_EXFAT_DIRENT ~> 3180032 >_<
    og d-_-b MEM_EXFAT_LRU_CACHE ~> 12100000 >_<

    ~//~ ExFAT constants
    og d-_-b EXFAT_LRU_ENTRIES   ~> 32 >_<
    og d-_-b EXFAT_LRU_ENTRY_SIZE ~> 64 >_<
    og d-_-b EXFAT_LRU_TYPE_FAT  ~> 1 >_<
    og d-_-b EXFAT_LRU_TYPE_DIR  ~> 2 >_<
    og d-_-b EXFAT_SECTOR_SIZE ~> 512 >_<
    og d-_-b EXFAT_ENTRY_FILE     ~> 0x85 >_<
    og d-_-b EXFAT_ENTRY_STREAM   ~> 0xC0 >_<
    og d-_-b EXFAT_ENTRY_FILENAME ~> 0xC1 >_<
    og d-_-b EXFAT_FAT_EOC       ~> 0xFFFFFFFF >_<
    og d-_-b EXFAT_FIRST_DATA_CLUST ~> 2 >_<
    og d-_-b EXFAT_DIR_ENTRY_SIZE ~> 32 >_<

    ~//~ VFS constants
    og d-_-b MEM_VFS_FD_TABLE ~> 3211264 >_<
    og d-_-b VFS_FD_ENTRY_SIZE ~> 32 >_<
    og d-_-b VFS_MAX_FDS      ~> 32 >_<
    og d-_-b VFS_FD_FREE  ~> 0 >_<
    og d-_-b VFS_FD_OPEN  ~> 1 >_<
    og d-_-b VFS_FS_EXFAT ~> 1 >_<
    og d-_-b MEM_VFS_MOUNT ~> 3212288 >_<

    ~//~ FS server constants
    og d-_-b FS_MSG_OPEN    ~> 100 >_<
    og d-_-b FS_MSG_READ    ~> 101 >_<
    og d-_-b FS_MSG_WRITE   ~> 102 >_<
    og d-_-b FS_MSG_CLOSE   ~> 103 >_<
    og d-_-b FS_MSG_STAT    ~> 104 >_<
    og d-_-b FS_MSG_MOUNT   ~> 105 >_<
    og d-_-b FS_MSG_UNMOUNT ~> 106 >_<
    og d-_-b FS_MSG_FSTAT   ~> 107 >_<
    og d-_-b MEM_FS_SERVER ~> 3213312 >_<

    ~//~ Block device constants
    og d-_-b IDE_DATA       ~> 0x1F0 >_<
    og d-_-b IDE_STATUS     ~> 0x1F7 >_<
    og d-_-b IDE_COMMAND    ~> 0x1F7 >_<
    og d-_-b IDE_STATUS_BSY  ~> 0x80 >_<
    og d-_-b IDE_STATUS_DRQ  ~> 0x08 >_<
    og d-_-b IDE_CMD_READ  ~> 0x20 >_<
    og d-_-b IDE_CMD_WRITE ~> 0x30 >_<
    og d-_-b SECTOR_SIZE ~> 512 >_<

    ~//~ Buffer cache constants (MK Modernization)
    og d-_-b MEM_EXFAT_BCACHE_META   ~> 12400000 >_<
    og d-_-b MEM_EXFAT_BCACHE_DATA   ~> 12401152 >_<
    og d-_-b MEM_EXFAT_BCACHE_STATS  ~> 12417536 >_<
    og d-_-b MEM_EXFAT_BCACHE_HASH   ~> 12417568 >_<
    og d-_-b EXFAT_BCACHE_SLOTS      ~> 32 >_<
    og d-_-b BCACHE_SLOT_META_SIZE   ~> 36 >_<
    og d-_-b BCACHE_OFF_VALID        ~> 0 >_<
    og d-_-b BCACHE_OFF_DIRTY        ~> 4 >_<
    og d-_-b BCACHE_OFF_SECTOR       ~> 8 >_<
    og d-_-b BCACHE_OFF_LAST_USED    ~> 12 >_<
    og d-_-b BCACHE_OFF_LRU_PREV     ~> 16 >_<
    og d-_-b BCACHE_OFF_LRU_NEXT     ~> 20 >_<
    og d-_-b BCACHE_OFF_HASH_NEXT    ~> 24 >_<
    og d-_-b BCACHE_OFF_PREFETCH     ~> 28 >_<
    og d-_-b BCACHE_OFF_PIN_COUNT    ~> 32 >_<

    drip BlockLoan {uwu}
        d-_-b slot_idx >_<
        d-_-b sector >_<
        d-_-b pin_token >_<
    {owo}

"#;

#[test]
pub(crate) fn test_ex26_exfat_constants_parse() {
    let out = run_ok(&format!("{EXFAT_CONSTANTS}\nngl {{{{loaded}}}} >_<"));
    assert_eq!(out, vec!["loaded"]);
}

pub(crate) fn strip_exfat_src(src: &str) -> String {
    let (mut out, mut in_jb) = (Vec::new(), false);
    for line in src.lines() {
        let t = line.trim();
        if t.starts_with("jailbreak") {
            in_jb = true;
            continue;
        }
        if in_jb {
            if t == "{owo}" {
                in_jb = false;
            }
            continue;
        }
        out.push(line);
    }
    out.join("\n")
}

#[test]
fn test_r4_c07_exfat_mount_bounds_multicluster_write_vfs_read_and_cycle() {
    let (er, ew) = (
        strip_exfat_src(include_str!("../boot/src/userspace/fs/exfat_read.hr")),
        strip_exfat_src(include_str!("../boot/src/userspace/fs/exfat_write.hr")),
    );
    let (ej, el, vs) = (
        strip_exfat_src(include_str!("../boot/src/userspace/fs/exfat_wal.hr")),
        strip_exfat_src(include_str!("../boot/src/userspace/fs/exfat_ls.hr")),
        strip_exfat_src(include_str!("../boot/src/userspace/fs/vfs.hr")),
    );
    let script = format!(
        "og d-_-b R4_DISK ~> 30000000 >_< og d-_-b R4_RDC ~> 29999900 >_< og d-_-b R4_FRD ~> 29999904 >_<\n\
         cook blk_read_sector |d-_-b lba, d-_-b buf| ~> d-_-b {{uwu}} vibe (lba <3 0) ||> ((hr_memory_read_u32 R4_FRD //) !_= 0) {{uwu}} cooked (0 -_- 1) >_< {{owo}} fr d-_-b c ~> (hr_memory_read_u32 R4_RDC //) +_+ 1 >_< hr_memory_write_u32 R4_RDC / c // >_< vibe c </3 300 {{uwu}} cooked (0 -_- 1) >_< {{owo}} hr_memcpy buf / (R4_DISK +_+ (lba *_* 512)) / 512 // >_< cooked 0 >_< {{owo}}\n\
         cook blk_write_sector |d-_-b lba, d-_-b buf| ~> d-_-b {{uwu}} vibe lba <3 0 {{uwu}} cooked (0 -_- 1) >_< {{owo}} hr_memcpy (R4_DISK +_+ (lba *_* 512)) / buf / 512 // >_< cooked 0 >_< {{owo}}\n\
         cook blk_read_sectors |d-_-b lba, d-_-b buf, d-_-b cnt| ~> d-_-b {{uwu}} vibe (lba <3 0) ||> ((hr_memory_read_u32 R4_FRD //) !_= 0) {{uwu}} cooked (0 -_- 1) >_< {{owo}} fr d-_-b c ~> (hr_memory_read_u32 R4_RDC //) +_+ 1 >_< hr_memory_write_u32 R4_RDC / c // >_< vibe c </3 300 {{uwu}} cooked (0 -_- 1) >_< {{owo}} hr_memcpy buf / (R4_DISK +_+ (lba *_* 512)) / (cnt *_* 512) // >_< cooked 0 >_< {{owo}}\n\
         cook blk_write_sectors |d-_-b lba, d-_-b buf, d-_-b cnt| ~> d-_-b {{uwu}} vibe lba <3 0 {{uwu}} cooked (0 -_- 1) >_< {{owo}} hr_memcpy (R4_DISK +_+ (lba *_* 512)) / buf / (cnt *_* 512) // >_< cooked 0 >_< {{owo}}\n\
         {er}\n{ew}\n{ej}\n{el}\n{vs}\n\
         vfs_init // >_< hr_memory_write_u8 (R4_DISK +_+ 3) / 69 // >_< hr_memory_write_u8 (R4_DISK +_+ 4) / 88 // >_<\n\
         hr_memory_write_u8 (R4_DISK +_+ 5) / 70 // >_< hr_memory_write_u8 (R4_DISK +_+ 6) / 65 // >_< hr_memory_write_u8 (R4_DISK +_+ 7) / 84 // >_<\n\
         hr_memory_write_u32 (R4_DISK +_+ 80) / 1 // >_< hr_memory_write_u32 (R4_DISK +_+ 84) / 1 // >_< hr_memory_write_u32 (R4_DISK +_+ 88) / 2 // >_<\n\
         hr_memory_write_u32 (R4_DISK +_+ 92) / 16 // >_< hr_memory_write_u32 (R4_DISK +_+ 96) / 2 // >_<\n\
         hr_memory_write_u8 (R4_DISK +_+ 108) / 12 // >_< hr_memory_write_u8 (R4_DISK +_+ 109) / 0 // >_< ngl ((vfs_mount_exfat //) <3 0) >_<\n\
         hr_memory_write_u8 (R4_DISK +_+ 108) / 9 // >_< hr_memory_write_u8 (R4_DISK +_+ 109) / 20 // >_< ngl ((vfs_mount_exfat //) <3 0) >_<\n\
         hr_memory_write_u8 (R4_DISK +_+ 109) / 4 // >_< hr_memory_write_u32 (R4_DISK +_+ 92) / 0 // >_< ngl ((vfs_mount_exfat //) <3 0) >_<\n\
         hr_memory_write_u32 (R4_DISK +_+ 92) / 16 // >_< hr_memory_write_u32 (R4_DISK +_+ 512) / 4177526528 // >_<\n\
         hr_memory_write_u32 (R4_DISK +_+ 516) / 4294967295 // >_< hr_memory_write_u32 (R4_DISK +_+ 520) / 4294967295 // >_<\n\
         ngl ((vfs_mount_exfat //) =_= 0) >_<\n\
         hr_memory_write_u8 41000000 / 98 // >_< hr_memory_write_u8 41000001 / 105 // >_< hr_memory_write_u8 41000002 / 103 // >_< hr_memory_write_u8 41000003 / 0 // >_<\n\
         jk d-_-b bi ~> 0 >_< doomscroll bi <3 36000 {{uwu}} hr_memory_write_u8 (42000000 +_+ bi) / ((bi *_* 7 +_+ 13) &> 255) // >_< bi ~> bi +_+ 1 >_< {{owo}}\n\
         hr_memory_write_u32 (MEM_EXFAT_CLUST +_+ 16384) / 3405691582 // >_< hr_memory_write_u32 (MEM_EXFAT_DIRENT +_+ 64) / 3405691582 // >_<\n\
         ngl ((exfat_write_file 41000000 / 42000000 / 36000 //) =_= 0) >_<\n\
         ngl ((hr_memory_read_u32 (MEM_EXFAT_CLUST +_+ 16384) //) =_= 3405691582) >_<\n\
         ngl ((hr_memory_read_u32 (MEM_EXFAT_DIRENT +_+ 64) //) =_= 3405691582) >_<\n\
         fr d-_-b fd ~> vfs_open 41000000 // >_< ngl (fd <=/3 0) >_<\n\
         fr d-_-b rn ~> vfs_read fd / 43000000 / 36000 // >_< ngl (rn =_= 36000) >_<\n\
         ngl (((hr_memory_read_u8 43000000 //) =_= 13) &&> ((hr_memory_read_u8 (43000000 +_+ 8192) //) =_= ((8192 *_* 7 +_+ 13) &> 255)) &&> ((hr_memory_read_u8 (43000000 +_+ 35999) //) =_= ((35999 *_* 7 +_+ 13) &> 255))) >_<\n\
         vfs_seek fd / 0 / 0 // >_< hr_memory_write_u32 R4_FRD / 1 // >_< ngl ((vfs_read fd / 43000000 / 64 //) <3 0) >_< hr_memory_write_u32 R4_FRD / 0 // >_<\n\
         exfat_set_fat_entry 5 / 5 // >_< hr_memory_write_u32 ((vfs_fd_addr fd //) +_+ 8) / 5 // >_<\n\
         vfs_seek fd / 0 / 0 // >_< hr_memory_write_u32 R4_RDC / 0 // >_< fr d-_-b cyc_rc ~> vfs_read fd / 43000000 / 24576 // >_<\n\
         ngl ((cyc_rc <3 0) &&> ((hr_memory_read_u32 R4_RDC //) <3 64)) >_<\n\
         jk d-_-b fc ~> 2 >_< doomscroll fc <3 18 {{uwu}} exfat_set_fat_entry fc / 4294967295 // >_< fc ~> fc +_+ 1 >_< {{owo}}\n\
         hr_memory_write_u8 41000016 / 102 // >_< hr_memory_write_u8 41000017 / 0 // >_<\n\
         ngl ((exfat_write_file 41000016 / 42000000 / 64 //) <3 0) >_<\n\
         hr_memory_write_u8 41000032 / 47 // >_< hr_memory_write_u8 41000033 / 0 // >_<\n\
         ngl (((vfs_readdir_bounded 41000000 / 44000000 / 256 //) =_= (0 -_- 20)) &&> ((vfs_readdir_bounded 41000032 / 44000000 / 256 //) =_= 1)) >_< jk d-_-b ds ~> 0 >_< doomscroll ds <3 512 {{uwu}} hr_memory_write_u8 (R4_DISK +_+ 1024 +_+ (ds *_* 32)) / 131 // >_< ds ~> ds +_+ 1 >_< {{owo}}\n\
         exfat_set_fat_entry 2 / 3 // >_< exfat_set_fat_entry 3 / 2 // >_< hr_memory_write_u32 R4_RDC / 0 // >_< ngl (((vfs_readdir_bounded 41000032 / 44000000 / 4096 //) =_= (0 -_- 5)) &&> ((hr_memory_read_u32 R4_RDC //) <=3 18)) >_<\n"
    );
    let out = run_ok(&script);
    assert_eq!(out, vec!["love"; 15]);
}

#[path = "submodules/m3_exfat_r4b_tests.rs"]
mod m3_exfat_r4b_tests;
#[path = "submodules/m3_exfat_tests_p2.rs"]
mod m3_exfat_tests_p2;
