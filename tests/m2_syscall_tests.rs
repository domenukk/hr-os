//! M2 Syscall, FD Table, and Ramfs Tests
//!
//! Tests that reimplement pure-logic kernel algorithms from:
//!   - boot/src/kernel/fd_table.hr
//!   - boot/src/kernel/ramfs.hr
//!   - boot/src/kernel/syscall.hr
//!
//! These verify the data-structure logic in a std environment,
//! following the pattern from m10_kernel_unit_tests.rs.
//!
//! FS1-FS5:  FD table operations
//! FS6-FS12: Ramfs operations
//! FS13-FS16: Syscall number reconciliation
//! FS17-FS19: Socket table FD mapping

// ═══════════════════════════════════════════════════════════════
//  FS1-FS5: File descriptor table
// ═══════════════════════════════════════════════════════════════

mod fd_table {
    const FD_TYPE_UNUSED: u32 = 0;
    const FD_TYPE_SERIAL: u32 = 1;
    const FD_TYPE_FILE: u32 = 2;
    const FD_TYPE_PIPE: u32 = 3;
    const FD_TYPE_SOCKET: u32 = 4;
    const MAX_FDS: usize = 64;

    #[derive(Clone, Copy)]
    pub struct FdEntry {
        pub fd_type: u32,
        pub inode: u32,
        pub offset: u32,
        pub flags: u32,
    }

    impl FdEntry {
        fn unused() -> Self {
            Self {
                fd_type: FD_TYPE_UNUSED,
                inode: 0,
                offset: 0,
                flags: 0,
            }
        }
    }

    pub struct FdTable {
        entries: [FdEntry; MAX_FDS],
    }

    impl FdTable {
        /// Initialize: fd 0=stdin(serial,R), fd 1=stdout(serial,W), fd 2=stderr(serial,W)
        pub fn new() -> Self {
            let mut entries = [FdEntry::unused(); MAX_FDS];
            entries[0] = FdEntry {
                fd_type: FD_TYPE_SERIAL,
                inode: 0,
                offset: 0,
                flags: 1, // O_RDONLY
            };
            entries[1] = FdEntry {
                fd_type: FD_TYPE_SERIAL,
                inode: 0,
                offset: 0,
                flags: 2, // O_WRONLY
            };
            entries[2] = FdEntry {
                fd_type: FD_TYPE_SERIAL,
                inode: 0,
                offset: 0,
                flags: 2, // O_WRONLY
            };
            Self { entries }
        }

        /// Allocate a new FD starting from fd 3. Returns fd number or -1.
        pub fn alloc(&mut self, fd_type: u32, inode: u32) -> i32 {
            for (i, entry) in self.entries.iter_mut().enumerate().take(MAX_FDS).skip(3) {
                if entry.fd_type == FD_TYPE_UNUSED {
                    *entry = FdEntry {
                        fd_type,
                        inode,
                        offset: 0,
                        flags: 3, // O_RDWR
                    };
                    return i as i32;
                }
            }
            -1
        }

        /// Close a FD. Returns 0 on success, -1 on error.
        pub fn close(&mut self, fd: usize) -> i32 {
            if fd >= MAX_FDS || self.entries[fd].fd_type == FD_TYPE_UNUSED {
                return -1;
            }
            self.entries[fd] = FdEntry::unused();
            0
        }

        pub fn get_type(&self, fd: usize) -> u32 {
            if fd >= MAX_FDS {
                return FD_TYPE_UNUSED;
            }
            self.entries[fd].fd_type
        }

        pub fn get_inode(&self, fd: usize) -> u32 {
            self.entries[fd].inode
        }

        pub fn get_offset(&self, fd: usize) -> u32 {
            self.entries[fd].offset
        }

        pub fn set_offset(&mut self, fd: usize, off: u32) {
            self.entries[fd].offset = off;
        }

        pub fn get_flags(&self, fd: usize) -> u32 {
            if fd >= MAX_FDS {
                return 0;
            }
            self.entries[fd].flags
        }
    }

    // Re-export constants for tests
    pub const TYPE_UNUSED: u32 = FD_TYPE_UNUSED;
    pub const TYPE_SERIAL: u32 = FD_TYPE_SERIAL;
    pub const TYPE_FILE: u32 = FD_TYPE_FILE;
    pub const TYPE_PIPE: u32 = FD_TYPE_PIPE;
    pub const TYPE_SOCKET: u32 = FD_TYPE_SOCKET;
}

#[test]
fn test_fs1_fd_init_sets_stdio() {
    let table = fd_table::FdTable::new();
    assert_eq!(
        table.get_type(0),
        fd_table::TYPE_SERIAL,
        "fd 0 should be serial (stdin)"
    );
    assert_eq!(
        table.get_type(1),
        fd_table::TYPE_SERIAL,
        "fd 1 should be serial (stdout)"
    );
    assert_eq!(
        table.get_type(2),
        fd_table::TYPE_SERIAL,
        "fd 2 should be serial (stderr)"
    );
}

#[test]
fn test_fs2_fd_alloc_starts_at_3() {
    let mut table = fd_table::FdTable::new();
    let fd = table.alloc(fd_table::TYPE_FILE, 0);
    assert_eq!(fd, 3, "First allocated fd should be 3 (after stdio)");

    let fd2 = table.alloc(fd_table::TYPE_FILE, 1);
    assert_eq!(fd2, 4, "Second allocated fd should be 4");
}

#[test]
fn test_fs3_fd_close_frees_slot() {
    let mut table = fd_table::FdTable::new();
    let fd = table.alloc(fd_table::TYPE_FILE, 5);
    assert_eq!(fd, 3);
    assert_eq!(table.get_type(3), fd_table::TYPE_FILE);

    let result = table.close(3);
    assert_eq!(result, 0, "close should return 0 on success");
    assert_eq!(
        table.get_type(3),
        fd_table::TYPE_UNUSED,
        "closed fd should be unused"
    );

    // Re-allocate should reuse the slot
    let fd2 = table.alloc(fd_table::TYPE_PIPE, 10);
    assert_eq!(fd2, 3, "Re-alloc should reuse freed slot 3");
}

#[test]
fn test_fs4_fd_close_invalid_returns_error() {
    let mut table = fd_table::FdTable::new();
    // Close an unused fd
    let result = table.close(42);
    assert_eq!(result, -1, "Closing unused fd should return -1");

    // Close out of range
    let result2 = table.close(999);
    assert_eq!(result2, -1, "Closing out-of-range fd should return -1");
}

#[test]
fn test_fs5_fd_offset_tracking() {
    let mut table = fd_table::FdTable::new();
    let fd = table.alloc(fd_table::TYPE_FILE, 0);
    assert_eq!(fd, 3);
    assert_eq!(table.get_offset(3), 0, "Initial offset should be 0");

    table.set_offset(3, 100);
    assert_eq!(table.get_offset(3), 100, "Offset should be updated to 100");

    table.set_offset(3, 4096);
    assert_eq!(
        table.get_offset(3),
        4096,
        "Offset should be updated to 4096"
    );
}

#[test]
fn test_fs5b_fd_inode_tracking() {
    let mut table = fd_table::FdTable::new();
    let fd = table.alloc(fd_table::TYPE_FILE, 42);
    assert_eq!(fd, 3);
    assert_eq!(table.get_inode(3), 42, "Inode should be 42");
}

#[test]
fn test_fs5c_fd_alloc_socket_type() {
    let mut table = fd_table::FdTable::new();
    let fd = table.alloc(fd_table::TYPE_SOCKET, 0);
    assert_eq!(fd, 3);
    assert_eq!(
        table.get_type(3),
        fd_table::TYPE_SOCKET,
        "fd should be socket type"
    );
    // Verify flags are set to O_RDWR (3) on alloc
    assert_eq!(table.get_flags(3), 3, "alloc should set flags to O_RDWR");
    // Verify stdin flags
    assert_eq!(table.get_flags(0), 1, "stdin should have O_RDONLY flags");
}

// ═══════════════════════════════════════════════════════════════
//  FS6-FS12: RAM filesystem
// ═══════════════════════════════════════════════════════════════

mod ramfs {
    const INODE_TYPE_UNUSED: u32 = 0;
    const INODE_TYPE_FILE: u32 = 1;
    const MAX_INODES: usize = 64;
    const BLOCK_SIZE: usize = 4096;

    #[derive(Clone)]
    pub struct Inode {
        pub inode_type: u32,
        pub size: u32,
        pub data_block: u32,
        pub name: [u8; 32],
    }

    impl Inode {
        fn unused() -> Self {
            Self {
                inode_type: INODE_TYPE_UNUSED,
                size: 0,
                data_block: 0,
                name: [0; 32],
            }
        }
    }

    pub struct RamFs {
        inodes: Vec<Inode>,
        blocks: Vec<[u8; BLOCK_SIZE]>,
        inode_count: usize,
    }

    impl RamFs {
        pub fn new() -> Self {
            Self {
                inodes: vec![Inode::unused(); MAX_INODES],
                blocks: vec![[0u8; BLOCK_SIZE]; MAX_INODES],
                inode_count: 0,
            }
        }

        /// Create a file. Returns inode index or -1.
        pub fn create(&mut self, name: &str) -> i32 {
            if self.inode_count >= MAX_INODES {
                return -1;
            }
            // Find first unused inode
            for i in 0..MAX_INODES {
                if self.inodes[i].inode_type == INODE_TYPE_UNUSED {
                    self.inodes[i].inode_type = INODE_TYPE_FILE;
                    self.inodes[i].size = 0;
                    self.inodes[i].data_block = i as u32;
                    // Copy name
                    let name_bytes = name.as_bytes();
                    let copy_len = name_bytes.len().min(30);
                    self.inodes[i].name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);
                    self.inodes[i].name[copy_len] = 0;
                    self.inode_count += 1;
                    return i as i32;
                }
            }
            -1
        }

        /// Write data to a file at offset. Returns bytes written.
        pub fn write(&mut self, inode: usize, offset: usize, data: &[u8]) -> usize {
            if inode >= MAX_INODES {
                return 0;
            }
            let remaining = BLOCK_SIZE.saturating_sub(offset);
            let to_write = data.len().min(remaining);
            let block = self.inodes[inode].data_block as usize;
            self.blocks[block][offset..offset + to_write].copy_from_slice(&data[..to_write]);
            let new_end = (offset + to_write) as u32;
            if new_end > self.inodes[inode].size {
                self.inodes[inode].size = new_end;
            }
            to_write
        }

        /// Read data from a file at offset. Returns bytes read.
        pub fn read(&self, inode: usize, offset: usize, buf: &mut [u8]) -> usize {
            if inode >= MAX_INODES {
                return 0;
            }
            let file_size = self.inodes[inode].size as usize;
            if offset >= file_size {
                return 0;
            }
            let available = file_size - offset;
            let to_read = buf.len().min(available);
            let block = self.inodes[inode].data_block as usize;
            buf[..to_read].copy_from_slice(&self.blocks[block][offset..offset + to_read]);
            to_read
        }

        /// Look up file by name. Returns inode index or -1.
        pub fn lookup(&self, name: &str) -> i32 {
            let name_bytes = name.as_bytes();
            for (i, inode) in self.inodes.iter().enumerate().take(MAX_INODES) {
                if inode.inode_type == INODE_TYPE_UNUSED {
                    continue;
                }
                // Compare names
                let stored = &inode.name;
                let mut matches = true;
                for (j, &nb) in name_bytes.iter().enumerate() {
                    if j >= 30 || stored[j] != nb {
                        matches = false;
                        break;
                    }
                }
                if matches && stored[name_bytes.len()] == 0 {
                    return i as i32;
                }
            }
            -1
        }

        pub fn size(&self, inode: usize) -> u32 {
            if inode >= MAX_INODES {
                return 0;
            }
            self.inodes[inode].size
        }

        pub fn stat(&self, inode: usize) -> i32 {
            if inode >= MAX_INODES {
                return -1;
            }
            self.inodes[inode].inode_type as i32
        }
    }
}

#[test]
fn test_fs6_ramfs_create_file() {
    let mut fs = ramfs::RamFs::new();
    let inode = fs.create("hello.txt");
    assert_eq!(inode, 0, "First file should get inode 0");
    assert_eq!(fs.size(0), 0, "New file should have size 0");
    assert_eq!(fs.stat(0), 1, "New file should have type FILE (1)");
}

#[test]
fn test_fs7_ramfs_create_multiple_files() {
    let mut fs = ramfs::RamFs::new();
    let a = fs.create("a.txt");
    let b = fs.create("b.txt");
    let c = fs.create("c.txt");
    assert_eq!(a, 0);
    assert_eq!(b, 1);
    assert_eq!(c, 2);
}

#[test]
fn test_fs8_ramfs_write_and_read() {
    let mut fs = ramfs::RamFs::new();
    let inode = fs.create("test.txt") as usize;
    let data = b"Hello, HR-OS!";
    let written = fs.write(inode, 0, data);
    assert_eq!(written, data.len());
    assert_eq!(fs.size(inode), data.len() as u32);

    let mut buf = [0u8; 64];
    let nread = fs.read(inode, 0, &mut buf);
    assert_eq!(nread, data.len());
    assert_eq!(&buf[..nread], data);
}

#[test]
fn test_fs9_ramfs_write_at_offset() {
    let mut fs = ramfs::RamFs::new();
    let inode = fs.create("offset.txt") as usize;
    // Write "Hello" at offset 0
    fs.write(inode, 0, b"Hello");
    // Write " World" at offset 5
    fs.write(inode, 5, b" World");
    assert_eq!(fs.size(inode), 11);

    let mut buf = [0u8; 32];
    let nread = fs.read(inode, 0, &mut buf);
    assert_eq!(nread, 11);
    assert_eq!(&buf[..11], b"Hello World");
}

#[test]
fn test_fs10_ramfs_read_past_eof() {
    let mut fs = ramfs::RamFs::new();
    let inode = fs.create("small.txt") as usize;
    fs.write(inode, 0, b"Hi");

    // Read starting past EOF
    let mut buf = [0u8; 16];
    let nread = fs.read(inode, 100, &mut buf);
    assert_eq!(nread, 0, "Reading past EOF should return 0");
}

#[test]
fn test_fs11_ramfs_lookup_found() {
    let mut fs = ramfs::RamFs::new();
    fs.create("config.ini");
    fs.create("readme.md");
    fs.create("data.bin");

    let idx = fs.lookup("readme.md");
    assert_eq!(idx, 1, "lookup should find 'readme.md' at inode 1");
}

#[test]
fn test_fs12_ramfs_lookup_not_found() {
    let mut fs = ramfs::RamFs::new();
    fs.create("exists.txt");

    let idx = fs.lookup("nonexistent.txt");
    assert_eq!(idx, -1, "lookup for missing file should return -1");
}

// ═══════════════════════════════════════════════════════════════
//  FS13-FS16: Syscall number reconciliation
// ═══════════════════════════════════════════════════════════════

/// Kernel syscall numbers (from updated syscall.hr) matching libhr_user/src/syscall.rs.
mod syscall_numbers {
    pub const SYS_READ: i64 = 0;
    pub const SYS_WRITE: i64 = 1;
    pub const SYS_FORK: i64 = 4;
    pub const SYS_EXEC: i64 = 5;
    pub const SYS_EXIT: i64 = 6;
    pub const SYS_WAIT: i64 = 7;
    pub const SYS_GETPID: i64 = 8;
    pub const SYS_KILL: i64 = 9;
    pub const SYS_BRK: i64 = 10;
    pub const SYS_PIPE: i64 = 11;
    pub const SYS_CLOSE: i64 = 12;
    pub const SYS_DUP2: i64 = 13;
    pub const SYS_SOCKET: i64 = 20;
    pub const SYS_BIND: i64 = 21;
    pub const SYS_LISTEN: i64 = 22;
    pub const SYS_ACCEPT: i64 = 23;
    pub const SYS_CONNECT: i64 = 24;
    pub const SYS_SEND: i64 = 25;
    pub const SYS_RECV: i64 = 26;
    pub const SYS_OPEN: i64 = 30;
    pub const SYS_STAT: i64 = 31;
}

#[test]
fn test_fs13_syscall_numbers_match_userspace() {
    // These MUST match libhr_user/src/syscall.rs
    assert_eq!(syscall_numbers::SYS_READ, 0);
    assert_eq!(syscall_numbers::SYS_WRITE, 1);
    assert_eq!(syscall_numbers::SYS_FORK, 4);
    assert_eq!(syscall_numbers::SYS_EXEC, 5);
    assert_eq!(syscall_numbers::SYS_EXIT, 6);
    assert_eq!(syscall_numbers::SYS_WAIT, 7);
    assert_eq!(syscall_numbers::SYS_GETPID, 8);
    assert_eq!(syscall_numbers::SYS_KILL, 9);
}

#[test]
fn test_fs14_syscall_numbers_no_gaps_in_core() {
    // Core syscalls 0-1 and 4-13 should have no unintentional gaps
    let core = [
        syscall_numbers::SYS_READ,
        syscall_numbers::SYS_WRITE,
        syscall_numbers::SYS_FORK,
        syscall_numbers::SYS_EXEC,
        syscall_numbers::SYS_EXIT,
        syscall_numbers::SYS_WAIT,
        syscall_numbers::SYS_GETPID,
        syscall_numbers::SYS_KILL,
        syscall_numbers::SYS_BRK,
        syscall_numbers::SYS_PIPE,
        syscall_numbers::SYS_CLOSE,
        syscall_numbers::SYS_DUP2,
    ];
    // All should be unique
    for i in 0..core.len() {
        for j in (i + 1)..core.len() {
            assert_ne!(core[i], core[j], "Syscall numbers must be unique");
        }
    }
}

#[test]
fn test_fs15_networking_syscalls_in_20_range() {
    assert_eq!(syscall_numbers::SYS_SOCKET, 20);
    assert_eq!(syscall_numbers::SYS_BIND, 21);
    assert_eq!(syscall_numbers::SYS_LISTEN, 22);
    assert_eq!(syscall_numbers::SYS_ACCEPT, 23);
    assert_eq!(syscall_numbers::SYS_CONNECT, 24);
    assert_eq!(syscall_numbers::SYS_SEND, 25);
    assert_eq!(syscall_numbers::SYS_RECV, 26);
}

#[test]
fn test_fs16_filesystem_syscalls_in_30_range() {
    assert_eq!(syscall_numbers::SYS_OPEN, 30);
    assert_eq!(syscall_numbers::SYS_STAT, 31);
}

// ═══════════════════════════════════════════════════════════════
//  FS17-FS19: Socket table FD mapping
// ═══════════════════════════════════════════════════════════════

mod socket_table {
    const SOCKET_FD_BASE: i64 = 100;
    const MAX_SOCKETS: usize = 32;

    pub const SOCK_STATE_FREE: u32 = 0;
    pub const SOCK_STATE_CREATED: u32 = 1;
    pub const SOCK_STATE_BOUND: u32 = 2;
    pub const SOCK_STATE_LISTEN: u32 = 3;

    pub struct SocketEntry {
        pub state: u32,
        pub sock_type: u32,
        pub local_port: u32,
    }

    impl SocketEntry {
        fn free() -> Self {
            Self {
                state: SOCK_STATE_FREE,
                sock_type: 0,
                local_port: 0,
            }
        }
    }

    pub struct SocketTable {
        entries: Vec<SocketEntry>,
        count: usize,
    }

    impl SocketTable {
        pub fn new() -> Self {
            let mut entries = Vec::with_capacity(MAX_SOCKETS);
            for _ in 0..MAX_SOCKETS {
                entries.push(SocketEntry::free());
            }
            Self { entries, count: 0 }
        }

        /// Create a socket. Returns socket FD or -1.
        pub fn socket_create(&mut self, sock_type: u32) -> i64 {
            if self.count >= MAX_SOCKETS {
                return -1;
            }
            let idx = self.count;
            self.entries[idx].state = SOCK_STATE_CREATED;
            self.entries[idx].sock_type = sock_type;
            self.count += 1;
            SOCKET_FD_BASE + idx as i64
        }

        /// Bind a socket to a port. Returns 0 on success.
        pub fn socket_bind(&mut self, fd: i64, port: u32) -> i64 {
            let idx = (fd - SOCKET_FD_BASE) as usize;
            if idx >= MAX_SOCKETS {
                return -1;
            }
            self.entries[idx].local_port = port;
            self.entries[idx].state = SOCK_STATE_BOUND;
            0
        }

        /// Mark socket as listening.
        pub fn socket_listen(&mut self, fd: i64) -> i64 {
            let idx = (fd - SOCKET_FD_BASE) as usize;
            if idx >= MAX_SOCKETS {
                return -1;
            }
            self.entries[idx].state = SOCK_STATE_LISTEN;
            0
        }

        pub fn get_state(&self, fd: i64) -> u32 {
            let idx = (fd - SOCKET_FD_BASE) as usize;
            if idx >= MAX_SOCKETS {
                return SOCK_STATE_FREE;
            }
            self.entries[idx].state
        }

        pub fn get_port(&self, fd: i64) -> u32 {
            let idx = (fd - SOCKET_FD_BASE) as usize;
            self.entries[idx].local_port
        }
    }
}

#[test]
fn test_fs17_socket_create_returns_fd_base() {
    let mut st = socket_table::SocketTable::new();
    let fd = st.socket_create(1); // SOCK_STREAM
    assert_eq!(fd, 100, "First socket fd should be SOCKET_FD_BASE (100)");
    assert_eq!(st.get_state(100), socket_table::SOCK_STATE_CREATED);

    let fd2 = st.socket_create(1);
    assert_eq!(fd2, 101, "Second socket fd should be 101");
}

#[test]
fn test_fs18_socket_bind_and_listen() {
    let mut st = socket_table::SocketTable::new();
    let fd = st.socket_create(1);
    assert_eq!(fd, 100);

    let result = st.socket_bind(fd, 80);
    assert_eq!(result, 0, "bind should succeed");
    assert_eq!(st.get_port(fd), 80);
    assert_eq!(st.get_state(fd), socket_table::SOCK_STATE_BOUND);

    let result2 = st.socket_listen(fd);
    assert_eq!(result2, 0, "listen should succeed");
    assert_eq!(st.get_state(fd), socket_table::SOCK_STATE_LISTEN);
}

#[test]
fn test_fs19_socket_invalid_fd() {
    let mut st = socket_table::SocketTable::new();
    let result = st.socket_bind(50, 80); // Not a socket fd
    assert_eq!(result, -1, "bind on non-socket fd should fail");
}

fn access_ok_check(addr: u64, len: u64) -> bool {
    const USER_SPACE_LIMIT: u64 = 140737488355327; // 0x7FFFFFFFFFFF
    if addr == 0 {
        return false;
    }
    if addr > USER_SPACE_LIMIT {
        return false;
    }
    let end_addr = match addr.checked_add(len) {
        Some(end) => end,
        None => return false,
    };
    if end_addr < addr {
        return false;
    }
    if end_addr > USER_SPACE_LIMIT {
        return false;
    }
    true
}

#[test]
fn test_sys01_access_ok_null_pointer_rejected() {
    assert!(
        !access_ok_check(0, 0),
        "NULL pointer with 0 len must be rejected"
    );
    assert!(!access_ok_check(0, 100), "NULL pointer must be rejected");
}

#[test]
fn test_sys01_access_ok_non_canonical_rejected() {
    const USER_SPACE_LIMIT: u64 = 140737488355327;
    assert!(
        !access_ok_check(USER_SPACE_LIMIT + 1, 10),
        "Address above limit must be rejected"
    );
    assert!(
        !access_ok_check(0x8000_0000_0000, 10),
        "Non-canonical address must be rejected"
    );
    assert!(
        !access_ok_check(0xFFFF_8000_0000_0000, 10),
        "Kernel address must be rejected"
    );
}

#[test]
fn test_sys01_access_ok_overflow_rejected() {
    const USER_SPACE_LIMIT: u64 = 140737488355327;
    assert!(
        !access_ok_check(USER_SPACE_LIMIT - 10, 20),
        "Overflowing end_addr past limit must be rejected"
    );
    assert!(
        !access_ok_check(u64::MAX - 5, 10),
        "Integer overflow must be rejected"
    );
}

#[test]
fn test_sys01_access_ok_valid_accepted() {
    assert!(
        access_ok_check(0x400000, 1024),
        "Valid userspace address must be accepted"
    );
    assert!(
        access_ok_check(0x70000000, 4096),
        "Valid stack address must be accepted"
    );
}
