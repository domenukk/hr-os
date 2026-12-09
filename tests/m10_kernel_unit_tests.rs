//! M10 Kernel Unit Tests
//!
//! 23 tests that reimplement pure-logic algorithms from runtime_nostd and
//! verify them independently in a std environment. These cover:
//!   K1-K5:   Bitmap allocator (alloc.rs)
//!   K6-K10:  IPC pipes (ipc.rs)
//!   K11-K14: Networking helpers (net/mod.rs, net/ipv4.rs, net/ethernet.rs)
//!   K15-K18: TCP socket mapping (net/tcp.rs)
//!   K19-K21: Syscall helpers (syscall.rs)
//!   K22-K23: Process scheduling helpers (process.rs)

// ═══════════════════════════════════════════════════════════════
//  K1-K5: Bitmap allocator reimplemented for std
// ═══════════════════════════════════════════════════════════════

/// A bitmap-based frame allocator matching runtime_nostd/src/alloc.rs logic.
///
/// The real allocator uses static mutable globals; we reimplement the
/// core logic with a struct so we can test without `#![no_std]`.
mod bitmap_alloc {
    const BITMAP_SIZE: usize = 8;
    const BITS_PER_ENTRY: usize = 64;

    pub struct BitmapAllocator {
        bitmap: [u64; BITMAP_SIZE],
        total_frames: usize,
        frame_base: usize,
    }

    impl BitmapAllocator {
        pub fn new(base: usize, total_frames: usize) -> Self {
            let capped = if total_frames > BITMAP_SIZE * BITS_PER_ENTRY {
                BITMAP_SIZE * BITS_PER_ENTRY
            } else {
                total_frames
            };
            Self {
                bitmap: [0u64; BITMAP_SIZE],
                total_frames: capped,
                frame_base: base,
            }
        }

        /// Allocate one frame. Returns physical address or None.
        pub fn alloc_frame(&mut self) -> Option<usize> {
            let mut i = 0;
            while i < BITMAP_SIZE {
                if self.bitmap[i] != u64::MAX {
                    let mut bit = 0;
                    while bit < BITS_PER_ENTRY {
                        let frame_index = i * BITS_PER_ENTRY + bit;
                        if frame_index >= self.total_frames {
                            return None;
                        }
                        if self.bitmap[i] & (1u64 << bit) == 0 {
                            self.bitmap[i] |= 1u64 << bit;
                            return Some(self.frame_base + frame_index * 4096);
                        }
                        bit += 1;
                    }
                }
                i += 1;
            }
            None
        }

        /// Allocate `count` contiguous frames.
        pub fn alloc_frames_contiguous(&mut self, count: usize) -> Option<usize> {
            if count == 0 {
                return None;
            }
            // Brute-force scan for `count` consecutive free frames
            let max_start = if self.total_frames >= count {
                self.total_frames - count
            } else {
                return None;
            };
            let mut start = 0;
            'outer: while start <= max_start {
                let mut j = 0;
                while j < count {
                    let idx = start + j;
                    let word = idx / BITS_PER_ENTRY;
                    let bit = idx % BITS_PER_ENTRY;
                    if self.bitmap[word] & (1u64 << bit) != 0 {
                        start = idx + 1;
                        continue 'outer;
                    }
                    j += 1;
                }
                // Found a run — mark them all as allocated
                let mut j = 0;
                while j < count {
                    let idx = start + j;
                    let word = idx / BITS_PER_ENTRY;
                    let bit = idx % BITS_PER_ENTRY;
                    self.bitmap[word] |= 1u64 << bit;
                    j += 1;
                }
                return Some(self.frame_base + start * 4096);
            }
            None
        }

        pub fn used_frames(&self) -> usize {
            let mut count = 0;
            for word in &self.bitmap {
                count += word.count_ones() as usize;
            }
            count
        }

        pub fn total_frames(&self) -> usize {
            self.total_frames
        }
    }
}

#[test]
fn test_k1_bitmap_alloc_single_frame() {
    let mut alloc = bitmap_alloc::BitmapAllocator::new(0x1000, 64);
    assert_eq!(alloc.total_frames(), 64);
    let frame = alloc.alloc_frame();
    assert_eq!(frame, Some(0x1000));
    assert_eq!(alloc.used_frames(), 1);
}

#[test]
fn test_k2_bitmap_alloc_fills_up() {
    let total = 16;
    let mut alloc = bitmap_alloc::BitmapAllocator::new(0x0, total);
    for i in 0..total {
        let frame = alloc.alloc_frame();
        assert_eq!(
            frame,
            Some(i * 4096),
            "Frame {} should be at {:#x}",
            i,
            i * 4096
        );
    }
    assert_eq!(alloc.used_frames(), total);
    // Next allocation should fail
    assert_eq!(
        alloc.alloc_frame(),
        None,
        "Should be exhausted after {} frames",
        total
    );
}

#[test]
fn test_k3_bitmap_alloc_contiguous() {
    let mut alloc = bitmap_alloc::BitmapAllocator::new(0x10_0000, 128);
    let block = alloc.alloc_frames_contiguous(4);
    assert_eq!(block, Some(0x10_0000));
    assert_eq!(alloc.used_frames(), 4);

    // Allocate another contiguous block — should start after the first
    let block2 = alloc.alloc_frames_contiguous(4);
    assert_eq!(block2, Some(0x10_0000 + 4 * 4096));
    assert_eq!(alloc.used_frames(), 8);
}

#[test]
fn test_k4_bitmap_contiguous_fails_when_insufficient() {
    let mut alloc = bitmap_alloc::BitmapAllocator::new(0x0, 4);
    // Allocate 2 frames, leaving 2 free
    alloc.alloc_frame();
    alloc.alloc_frame();
    // Request 3 contiguous — should fail
    assert_eq!(
        alloc.alloc_frames_contiguous(3),
        None,
        "Not enough contiguous frames"
    );
}

#[test]
fn test_k5_bitmap_alloc_zero_contiguous_returns_none() {
    let mut alloc = bitmap_alloc::BitmapAllocator::new(0x0, 64);
    assert_eq!(alloc.alloc_frames_contiguous(0), None);
}

// ═══════════════════════════════════════════════════════════════
//  K6-K10: IPC pipe ring buffer logic
// ═══════════════════════════════════════════════════════════════

mod pipe_ring {
    pub const PIPE_BUF_SIZE: usize = 4096;

    pub struct PipeBuffer {
        pub buf: [u8; PIPE_BUF_SIZE],
        pub write_pos: usize,
        pub read_pos: usize,
        pub len: usize,
        pub readers: u8,
        pub writers: u8,
    }

    impl PipeBuffer {
        pub fn new() -> Self {
            Self {
                buf: [0; PIPE_BUF_SIZE],
                write_pos: 0,
                read_pos: 0,
                len: 0,
                readers: 1,
                writers: 1,
            }
        }

        pub fn write(&mut self, data: &[u8]) -> usize {
            let mut written = 0;
            for &byte in data {
                if self.len >= PIPE_BUF_SIZE {
                    break;
                }
                self.buf[self.write_pos] = byte;
                self.write_pos = (self.write_pos + 1) % PIPE_BUF_SIZE;
                self.len += 1;
                written += 1;
            }
            written
        }

        pub fn read(&mut self, out: &mut [u8]) -> usize {
            let mut nread = 0;
            while nread < out.len() && self.len > 0 {
                out[nread] = self.buf[self.read_pos];
                self.read_pos = (self.read_pos + 1) % PIPE_BUF_SIZE;
                self.len -= 1;
                nread += 1;
            }
            nread
        }
    }
}

#[test]
fn test_k6_pipe_write_then_read() {
    let mut pipe = pipe_ring::PipeBuffer::new();
    let written = pipe.write(b"Hello, pipe!");
    assert_eq!(written, 12);
    assert_eq!(pipe.len, 12);

    let mut buf = [0u8; 32];
    let nread = pipe.read(&mut buf);
    assert_eq!(nread, 12);
    assert_eq!(&buf[..12], b"Hello, pipe!");
    assert_eq!(pipe.len, 0);
}

#[test]
fn test_k7_pipe_wraps_around() {
    let mut pipe = pipe_ring::PipeBuffer::new();
    // Fill close to capacity
    let big = vec![0xABu8; pipe_ring::PIPE_BUF_SIZE - 4];
    let written = pipe.write(&big);
    assert_eq!(written, pipe_ring::PIPE_BUF_SIZE - 4);

    // Read most of it to advance read_pos
    let mut sink = vec![0u8; pipe_ring::PIPE_BUF_SIZE - 4];
    let nread = pipe.read(&mut sink);
    assert_eq!(nread, pipe_ring::PIPE_BUF_SIZE - 4);

    // Write data that wraps around the ring
    let wrap_data = b"WRAP_AROUND_DATA";
    let written = pipe.write(wrap_data);
    assert_eq!(written, wrap_data.len());

    // Read it back
    let mut out = [0u8; 32];
    let nread = pipe.read(&mut out);
    assert_eq!(nread, wrap_data.len());
    assert_eq!(&out[..wrap_data.len()], wrap_data);
}

#[test]
fn test_k8_pipe_full_rejects_excess() {
    let mut pipe = pipe_ring::PipeBuffer::new();
    let data = vec![0x42u8; pipe_ring::PIPE_BUF_SIZE];
    let written = pipe.write(&data);
    assert_eq!(written, pipe_ring::PIPE_BUF_SIZE);

    // Buffer is full — next write should write 0 bytes
    let extra = pipe.write(b"excess");
    assert_eq!(extra, 0, "Full pipe should reject writes");
}

#[test]
fn test_k9_pipe_read_empty_returns_zero() {
    let mut pipe = pipe_ring::PipeBuffer::new();
    let mut buf = [0u8; 16];
    let nread = pipe.read(&mut buf);
    assert_eq!(nread, 0, "Reading from empty pipe should return 0");
}

#[test]
fn test_k10_pipe_ref_counting() {
    let mut pipe = pipe_ring::PipeBuffer::new();
    assert_eq!(pipe.readers, 1);
    assert_eq!(pipe.writers, 1);

    // Simulate fork: increment reader/writer
    pipe.readers += 1;
    pipe.writers += 1;
    assert_eq!(pipe.readers, 2);
    assert_eq!(pipe.writers, 2);

    // Simulate close on one side
    pipe.writers -= 1;
    assert_eq!(pipe.writers, 1);

    // Final close
    pipe.readers -= 1;
    pipe.writers -= 1;
    assert_eq!(pipe.readers, 1);
    assert_eq!(pipe.writers, 0);
}

// ═══════════════════════════════════════════════════════════════
//  K11-K14: Networking helpers
// ═══════════════════════════════════════════════════════════════

/// Reimplementation of the byte-order helpers from runtime_nostd/src/net/mod.rs.
mod net_helpers {
    #[inline]
    pub fn read_u16_be(data: &[u8], offset: usize) -> u16 {
        ((data[offset] as u16) << 8) | (data[offset + 1] as u16)
    }

    #[inline]
    pub fn write_u16_be(buf: &mut [u8], offset: usize, value: u16) {
        buf[offset] = (value >> 8) as u8;
        buf[offset + 1] = (value & 0xFF) as u8;
    }

    #[inline]
    pub fn read_u32_be(data: &[u8], offset: usize) -> u32 {
        ((data[offset] as u32) << 24)
            | ((data[offset + 1] as u32) << 16)
            | ((data[offset + 2] as u32) << 8)
            | (data[offset + 3] as u32)
    }

    #[inline]
    pub fn write_u32_be(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset] = (value >> 24) as u8;
        buf[offset + 1] = ((value >> 16) & 0xFF) as u8;
        buf[offset + 2] = ((value >> 8) & 0xFF) as u8;
        buf[offset + 3] = (value & 0xFF) as u8;
    }

    /// RFC 1071 Internet checksum — reimplemented from net/ipv4.rs.
    pub fn ip_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            let word = ((data[i] as u32) << 8) | (data[i + 1] as u32);
            sum += word;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// Build an Ethernet frame — reimplemented from net/ethernet.rs.
    pub fn build_frame(
        buf: &mut [u8],
        dst_mac: &[u8; 6],
        src_mac: &[u8; 6],
        ethertype: u16,
        payload: &[u8],
    ) -> usize {
        let total = 14 + payload.len();
        if buf.len() < total {
            return 0;
        }
        buf[..6].copy_from_slice(dst_mac);
        buf[6..12].copy_from_slice(src_mac);
        write_u16_be(buf, 12, ethertype);
        buf[14..14 + payload.len()].copy_from_slice(payload);
        total
    }
}

#[test]
fn test_k11_read_write_u16_be() {
    let mut buf = [0u8; 4];
    net_helpers::write_u16_be(&mut buf, 0, 0x1234);
    assert_eq!(buf[0], 0x12);
    assert_eq!(buf[1], 0x34);
    assert_eq!(net_helpers::read_u16_be(&buf, 0), 0x1234);

    // Write at offset
    net_helpers::write_u16_be(&mut buf, 2, 0xABCD);
    assert_eq!(net_helpers::read_u16_be(&buf, 2), 0xABCD);
}

#[test]
fn test_k12_read_write_u32_be() {
    let mut buf = [0u8; 8];
    net_helpers::write_u32_be(&mut buf, 0, 0xDEAD_BEEF);
    assert_eq!(buf[0], 0xDE);
    assert_eq!(buf[1], 0xAD);
    assert_eq!(buf[2], 0xBE);
    assert_eq!(buf[3], 0xEF);
    assert_eq!(net_helpers::read_u32_be(&buf, 0), 0xDEAD_BEEF);

    // IP address encoding
    net_helpers::write_u32_be(&mut buf, 4, 0x0A00_0001); // 10.0.0.1
    assert_eq!(net_helpers::read_u32_be(&buf, 4), 0x0A00_0001);
}

#[test]
fn test_k13_ip_checksum_known_header() {
    // Construct a minimal IPv4 header (20 bytes) with known correct checksum.
    let mut header = [0u8; 20];
    header[0] = 0x45; // Version 4, IHL 5
    header[1] = 0x00; // DSCP+ECN
    net_helpers::write_u16_be(&mut header, 2, 40); // Total length
    net_helpers::write_u16_be(&mut header, 4, 0x0001); // ID
    net_helpers::write_u16_be(&mut header, 6, 0x4000); // Don't fragment
    header[8] = 64; // TTL
    header[9] = 6; // TCP
                   // Checksum is 0 for computation
    header[10] = 0;
    header[11] = 0;
    // Source: 192.168.1.1
    net_helpers::write_u32_be(&mut header, 12, 0xC0A8_0101);
    // Dest: 10.0.0.1
    net_helpers::write_u32_be(&mut header, 16, 0x0A00_0001);

    let cksum = net_helpers::ip_checksum(&header);
    // Write the checksum back
    net_helpers::write_u16_be(&mut header, 10, cksum);

    // Verify: checksum of a correct header should be 0
    assert_eq!(
        net_helpers::ip_checksum(&header),
        0,
        "IP checksum verification should yield 0"
    );
}

#[test]
fn test_k14_build_ethernet_frame() {
    let dst = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]; // broadcast
    let src = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let ethertype = 0x0800; // IPv4
    let payload = [0xDE, 0xAD, 0xBE, 0xEF];

    let mut buf = [0u8; 64];
    let len = net_helpers::build_frame(&mut buf, &dst, &src, ethertype, &payload);
    assert_eq!(len, 14 + 4);

    // Verify header
    assert_eq!(&buf[0..6], &dst);
    assert_eq!(&buf[6..12], &src);
    assert_eq!(net_helpers::read_u16_be(&buf, 12), 0x0800);

    // Verify payload
    assert_eq!(&buf[14..18], &payload);
}

// ═══════════════════════════════════════════════════════════════
//  K15-K18: TCP socket FD mapping and ephemeral port allocation
// ═══════════════════════════════════════════════════════════════

mod tcp_helpers {
    const SOCKET_FD_BASE: u64 = 100;
    const MAX_SOCKETS: u64 = 32;

    pub fn fd_to_socket_index(fd: u64) -> Option<usize> {
        if (SOCKET_FD_BASE..SOCKET_FD_BASE + MAX_SOCKETS).contains(&fd) {
            Some((fd - SOCKET_FD_BASE) as usize)
        } else {
            None
        }
    }

    pub fn socket_index_to_fd(idx: usize) -> i64 {
        (SOCKET_FD_BASE + idx as u64) as i64
    }

    pub struct EphemeralPortAllocator {
        next_port: u16,
    }

    impl EphemeralPortAllocator {
        pub fn new() -> Self {
            Self { next_port: 49152 }
        }

        pub fn alloc(&mut self) -> u16 {
            let port = self.next_port;
            self.next_port = if self.next_port == 65535 {
                49152
            } else {
                self.next_port + 1
            };
            port
        }
    }

    /// TCP checksum with pseudo-header — reimplemented from net/tcp.rs.
    pub fn tcp_checksum(src_ip: u32, dst_ip: u32, tcp_data: &[u8]) -> u16 {
        let tcp_len = tcp_data.len() as u32;
        let mut sum: u32 = 0;

        let src_be = src_ip.to_be();
        let dst_be = dst_ip.to_be();

        sum += (src_be >> 16) & 0xFFFF;
        sum += src_be & 0xFFFF;
        sum += (dst_be >> 16) & 0xFFFF;
        sum += dst_be & 0xFFFF;
        sum += 6; // PROTO_TCP
        sum += tcp_len;

        let mut i = 0;
        while i + 1 < tcp_data.len() {
            let word = ((tcp_data[i] as u32) << 8) | (tcp_data[i + 1] as u32);
            sum += word;
            i += 2;
        }
        if i < tcp_data.len() {
            sum += (tcp_data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }
}

#[test]
fn test_k15_fd_to_socket_mapping_valid() {
    assert_eq!(tcp_helpers::fd_to_socket_index(100), Some(0));
    assert_eq!(tcp_helpers::fd_to_socket_index(131), Some(31));
    assert_eq!(tcp_helpers::socket_index_to_fd(0), 100);
    assert_eq!(tcp_helpers::socket_index_to_fd(31), 131);
}

#[test]
fn test_k16_fd_to_socket_mapping_out_of_range() {
    assert_eq!(tcp_helpers::fd_to_socket_index(99), None, "Below base");
    assert_eq!(tcp_helpers::fd_to_socket_index(132), None, "Above max");
    assert_eq!(tcp_helpers::fd_to_socket_index(0), None, "Zero");
    assert_eq!(tcp_helpers::fd_to_socket_index(u64::MAX), None, "Max u64");
}

#[test]
fn test_k17_ephemeral_port_allocation() {
    let mut alloc = tcp_helpers::EphemeralPortAllocator::new();
    assert_eq!(alloc.alloc(), 49152);
    assert_eq!(alloc.alloc(), 49153);
    assert_eq!(alloc.alloc(), 49154);
}

#[test]
fn test_k18_ephemeral_port_wraps_at_65535() {
    let mut alloc = tcp_helpers::EphemeralPortAllocator::new();
    // Advance to 65535
    while alloc.alloc() != 65535 {}
    // Next should wrap around to 49152
    assert_eq!(alloc.alloc(), 49152);
}

#[test]
fn test_k18b_tcp_checksum_known_segment() {
    // Build a minimal 20-byte TCP header (SYN, no payload) and verify
    // the checksum round-trips correctly.
    let src_ip: u32 = 0xC0A8_0101; // 192.168.1.1
    let dst_ip: u32 = 0x0A00_0001; // 10.0.0.1

    let mut seg = [0u8; 20];
    // Source port = 49152
    seg[0] = 0xC0;
    seg[1] = 0x00;
    // Dest port = 80
    seg[2] = 0x00;
    seg[3] = 0x50;
    // Seq = 1000
    net_helpers::write_u32_be(&mut seg, 4, 1000);
    // Ack = 0
    net_helpers::write_u32_be(&mut seg, 8, 0);
    // Data offset = 5 (20 bytes), flags = SYN (0x02)
    seg[12] = 5 << 4;
    seg[13] = 0x02;
    // Window = 8192
    net_helpers::write_u16_be(&mut seg, 14, 8192);
    // Checksum = 0 for computation
    seg[16] = 0;
    seg[17] = 0;

    let cksum = tcp_helpers::tcp_checksum(src_ip, dst_ip, &seg);
    // Write checksum back
    net_helpers::write_u16_be(&mut seg, 16, cksum);

    // Verify: recomputing over correct segment should yield 0
    let verify = tcp_helpers::tcp_checksum(src_ip, dst_ip, &seg);
    assert_eq!(verify, 0, "TCP checksum verification should yield 0");
}

// ═══════════════════════════════════════════════════════════════
//  K19-K21: Syscall helpers
// ═══════════════════════════════════════════════════════════════

mod syscall_helpers {
    /// User buffer validation — reimplemented from runtime_nostd/src/syscall.rs.
    const USER_CODE_BASE: u64 = 0x0010_0000;
    const USER_ADDR_MAX: u64 = 0x0080_0000_0000;

    pub fn validate_user_buffer(ptr: u64, len: u64) -> bool {
        if ptr == 0 || len == 0 {
            return false;
        }
        if ptr < USER_CODE_BASE {
            return false;
        }
        match ptr.checked_add(len) {
            Some(end) => end <= USER_ADDR_MAX,
            None => false,
        }
    }

    /// Write a u32 as decimal digits — reimplemented from runtime_nostd/src/syscall.rs.
    pub fn write_u32_to_buf(buf: &mut [u8], start: usize, val: u32) -> usize {
        if val == 0 {
            if start < buf.len() {
                buf[start] = b'0';
                return start + 1;
            }
            return start;
        }
        let mut digits = [0u8; 10];
        let mut count = 0usize;
        let mut v = val;
        while v > 0 {
            digits[count] = b'0' + (v % 10) as u8;
            v /= 10;
            count += 1;
        }
        let mut pos = start;
        while count > 0 && pos < buf.len() {
            count -= 1;
            buf[pos] = digits[count];
            pos += 1;
        }
        pos
    }
}

#[test]
fn test_k19_validate_user_buffer_accepts_valid() {
    // Valid: a 1KB buffer at 1MB
    assert!(syscall_helpers::validate_user_buffer(0x10_0000, 1024));
    // Valid: buffer at top of user space
    assert!(syscall_helpers::validate_user_buffer(
        0x007F_FFFF_FC00,
        1024
    ));
}

#[test]
fn test_k20_validate_user_buffer_rejects_invalid() {
    // Null pointer
    assert!(!syscall_helpers::validate_user_buffer(0, 100));
    // Zero length
    assert!(!syscall_helpers::validate_user_buffer(0x10_0000, 0));
    // Below USER_CODE_BASE (kernel space)
    assert!(!syscall_helpers::validate_user_buffer(0x1000, 100));
    // Overflow
    assert!(!syscall_helpers::validate_user_buffer(u64::MAX - 10, 100));
    // Exceeds USER_ADDR_MAX
    assert!(!syscall_helpers::validate_user_buffer(0x0080_0000_0000, 1));
}

#[test]
fn test_k21_write_u32_to_buf() {
    let mut buf = [0u8; 16];

    // Zero
    let pos = syscall_helpers::write_u32_to_buf(&mut buf, 0, 0);
    assert_eq!(pos, 1);
    assert_eq!(&buf[0..1], b"0");

    // Normal number
    let pos = syscall_helpers::write_u32_to_buf(&mut buf, 0, 12345);
    assert_eq!(pos, 5);
    assert_eq!(&buf[0..5], b"12345");

    // Large number
    let pos = syscall_helpers::write_u32_to_buf(&mut buf, 0, u32::MAX);
    assert_eq!(pos, 10);
    assert_eq!(&buf[0..10], b"4294967295");
}

// ═══════════════════════════════════════════════════════════════
//  K22-K23: Process state helpers
// ═══════════════════════════════════════════════════════════════

mod process_helpers {
    #[derive(Clone, Copy, PartialEq)]
    pub enum ProcessState {
        Unused,
        Ready,
        Running,
        Blocked,
        Zombie,
    }

    pub fn state_name(state: ProcessState) -> &'static [u8] {
        match state {
            ProcessState::Unused => b"unused ",
            ProcessState::Ready => b"ready  ",
            ProcessState::Running => b"running",
            ProcessState::Blocked => b"blocked",
            ProcessState::Zombie => b"zombie ",
        }
    }
}

#[test]
fn test_k22_process_state_name_mapping() {
    use process_helpers::{state_name, ProcessState};

    assert_eq!(state_name(ProcessState::Unused), b"unused ");
    assert_eq!(state_name(ProcessState::Ready), b"ready  ");
    assert_eq!(state_name(ProcessState::Running), b"running");
    assert_eq!(state_name(ProcessState::Blocked), b"blocked");
    assert_eq!(state_name(ProcessState::Zombie), b"zombie ");
}

#[test]
fn test_k23_process_state_fixed_width_output() {
    use process_helpers::{state_name, ProcessState};

    // All state names should be exactly 7 bytes for column alignment in `ps` output
    let states = [
        ProcessState::Unused,
        ProcessState::Ready,
        ProcessState::Running,
        ProcessState::Blocked,
        ProcessState::Zombie,
    ];
    for state in &states {
        assert_eq!(
            state_name(*state).len(),
            7,
            "State {:?} name should be 7 bytes for fixed-width ps output",
            std::mem::discriminant(state)
        );
    }
}
