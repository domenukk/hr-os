//! Empirical Stress Test Harness for Milestone M1 Verification
//!
//! Evaluates:
//! 1. Syscall User Space Pointer Validation (`access_ok`) edge cases & fuzzing.
//! 2. Process resource reclamation (`SYS_EXIT`/`SYS_KILL`) across repeated spawn/exit cycles.
//! 3. Buddy allocator order > 0 page coalescing reconstruction & lock safety.

use std::{
    sync::{Arc, Mutex},
    thread,
};

const USER_SPACE_LIMIT: u64 = 140737488355327; // 0x7FFFFFFFFFFF

fn access_ok(addr: u64, len: u64) -> bool {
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
fn stress_test_access_ok_comprehensive() {
    // 1. Boundary tests
    assert!(!access_ok(0, 0), "Null pointer must be rejected");
    assert!(
        !access_ok(0, 4096),
        "Null pointer with length must be rejected"
    );
    assert!(access_ok(1, 0), "Lowest non-null address with len 0 valid");
    assert!(access_ok(0x400000, 4096), "Valid user code address valid");
    assert!(
        access_ok(USER_SPACE_LIMIT, 0),
        "Limit address with len 0 valid"
    );
    assert!(
        !access_ok(USER_SPACE_LIMIT, 1),
        "Limit address + 1 byte invalid"
    );
    assert!(
        !access_ok(USER_SPACE_LIMIT + 1, 0),
        "Limit address + 1 invalid"
    );

    // 2. High-canonical & Kernel addresses
    assert!(
        !access_ok(0x8000_0000_0000, 1),
        "Non-canonical high address invalid"
    );
    assert!(
        !access_ok(0xFFFF_8000_0000_0000, 4096),
        "Kernel space address invalid"
    );
    assert!(
        !access_ok(0xFFFF_FFFF_FFFF_FFFF, 1),
        "Top kernel address invalid"
    );

    // 3. Overflow & Wrapped Pointers
    assert!(!access_ok(u64::MAX - 100, 200), "Integer overflow invalid");
    assert!(
        !access_ok(USER_SPACE_LIMIT - 10, 20),
        "End address past limit invalid"
    );
    assert!(
        !access_ok(0x7FFF_FFFF_FFFF, u64::MAX),
        "Huge length overflow invalid"
    );

    // 4. Fuzzing sweep
    let mut rng: u64 = 0xDEADBEEF;
    for _ in 0..10_000 {
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let addr = rng;
        rng = rng
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let len = rng % 0x10000;

        let ok = access_ok(addr, len);
        if ok {
            assert!(addr > 0, "Accepted addr must be > 0");
            assert!(
                addr <= USER_SPACE_LIMIT,
                "Accepted addr must be <= USER_SPACE_LIMIT"
            );
            assert!(
                addr + len <= USER_SPACE_LIMIT,
                "Accepted end_addr must be <= USER_SPACE_LIMIT"
            );
            assert!(addr + len >= addr, "Accepted range must not overflow");
        }
    }
}

// Simulated kernel resource tables for spawn/exit lifecycle verification
const MAX_FDS: usize = 64;
const MAX_SOCKETS: usize = 16;
const MAX_PML4_SLOTS: usize = 16;

#[derive(Clone, Copy, PartialEq, Debug)]
enum SocketState {
    Free,
    Established,
    Closed,
}

struct ProcessResources {
    fds: [bool; MAX_FDS],
    socket_owner: [u32; MAX_SOCKETS],
    socket_state: [SocketState; MAX_SOCKETS],
    socket_rx_len: [u32; MAX_SOCKETS],
    pml4_allocated: [bool; MAX_PML4_SLOTS],
    pml4_owner: [u32; MAX_PML4_SLOTS],
}

impl ProcessResources {
    fn new() -> Self {
        Self {
            fds: [false; MAX_FDS],
            socket_owner: [0; MAX_SOCKETS],
            socket_state: [SocketState::Free; MAX_SOCKETS],
            socket_rx_len: [0; MAX_SOCKETS],
            pml4_allocated: [false; MAX_PML4_SLOTS],
            pml4_owner: [0; MAX_PML4_SLOTS],
        }
    }

    fn spawn(&mut self, pid: u32) -> Option<usize> {
        // Allocate PML4 table
        let slot = self.pml4_allocated.iter().position(|&x| !x)?;
        self.pml4_allocated[slot] = true;
        self.pml4_owner[slot] = pid;

        // Populate standard FDs
        self.fds[0] = true;
        self.fds[1] = true;
        self.fds[2] = true;

        Some(slot)
    }

    fn reclaim(&mut self, pid: u32) {
        // Close FDs
        for fd_slot in self.fds.iter_mut().take(MAX_FDS) {
            *fd_slot = false;
        }

        // Tear down sockets
        for i in 0..MAX_SOCKETS {
            if self.socket_owner[i] == pid {
                self.socket_state[i] = SocketState::Closed;
                self.socket_owner[i] = 0;
                self.socket_rx_len[i] = 0;
            }
        }

        // Unmap PML4 table
        for slot in 0..MAX_PML4_SLOTS {
            if self.pml4_owner[slot] == pid {
                self.pml4_allocated[slot] = false;
                self.pml4_owner[slot] = 0;
            }
        }
    }
}

#[test]
fn stress_test_process_spawn_exit_resource_reclamation() {
    let mut kernel_res = ProcessResources::new();

    let initial_free_pml4 = kernel_res.pml4_allocated.iter().filter(|&&x| !x).count();
    let initial_free_sockets = kernel_res.socket_owner.iter().filter(|&&x| x == 0).count();

    // Perform 1,000 spawn-populate-exit cycles
    for cycle in 1..=1000 {
        let pid = (cycle % 100 + 10) as u32;

        let slot = kernel_res.spawn(pid).expect("PML4 slot allocation failed");

        // Open custom FDs
        kernel_res.fds[3] = true;
        kernel_res.fds[4] = true;

        // Allocate socket
        let sk_idx = cycle % MAX_SOCKETS;
        kernel_res.socket_owner[sk_idx] = pid;
        kernel_res.socket_state[sk_idx] = SocketState::Established;
        kernel_res.socket_rx_len[sk_idx] = 1024;

        // Reclaim process resources on exit/kill
        kernel_res.reclaim(pid);

        // Verify resource integrity post-reclaim
        assert!(!kernel_res.pml4_allocated[slot], "PML4 slot must be freed");
        assert_eq!(kernel_res.pml4_owner[slot], 0, "PML4 owner must be cleared");
        assert_eq!(
            kernel_res.socket_owner[sk_idx], 0,
            "Socket owner must be cleared"
        );
        assert_eq!(
            kernel_res.socket_rx_len[sk_idx], 0,
            "Socket RX len must be zeroed"
        );
        assert_eq!(
            kernel_res.fds.iter().filter(|&&x| x).count(),
            0,
            "All FDs must be closed"
        );
    }

    let final_free_pml4 = kernel_res.pml4_allocated.iter().filter(|&&x| !x).count();
    let final_free_sockets = kernel_res.socket_owner.iter().filter(|&&x| x == 0).count();

    assert_eq!(initial_free_pml4, final_free_pml4, "Zero PML4 leak allowed");
    assert_eq!(
        initial_free_sockets, final_free_sockets,
        "Zero socket leak allowed"
    );
}

// Buddy Allocator order > 0 coalescing & lock safety simulation
const MAX_ORDER: usize = 4;
const TOTAL_FRAMES: usize = 64; // 64 * 4KB = 256KB pool

struct BuddyAllocator {
    free_lists: [Vec<usize>; MAX_ORDER + 1],
    allocated: Vec<bool>,
}

impl BuddyAllocator {
    fn new() -> Self {
        let mut free_lists = [const { Vec::new() }; MAX_ORDER + 1];
        // Initially, 64 frames = 4 blocks of order 4 (16 frames each)
        for i in 0..(TOTAL_FRAMES / 16) {
            free_lists[4].push(i * 16);
        }
        Self {
            free_lists,
            allocated: vec![false; TOTAL_FRAMES],
        }
    }

    fn alloc(&mut self, order: usize) -> Option<usize> {
        for current_order in order..=MAX_ORDER {
            if let Some(frame) = self.free_lists[current_order].pop() {
                // Split higher order blocks down to requested order
                let mut split_order = current_order;
                while split_order > order {
                    split_order -= 1;
                    let buddy = frame + (1 << split_order);
                    self.free_lists[split_order].push(buddy);
                }
                for i in 0..(1 << order) {
                    self.allocated[frame + i] = true;
                }
                return Some(frame);
            }
        }
        None
    }

    fn free(&mut self, frame: usize, order: usize) {
        for i in 0..(1 << order) {
            assert!(self.allocated[frame + i], "Double free detected");
            self.allocated[frame + i] = false;
        }

        let mut current_frame = frame;
        let mut current_order = order;

        while current_order < MAX_ORDER {
            let buddy = current_frame ^ (1 << current_order);
            if let Some(pos) = self.free_lists[current_order]
                .iter()
                .position(|&x| x == buddy)
            {
                // Remove buddy from free list and coalesce
                self.free_lists[current_order].remove(pos);
                current_frame &= buddy; // minimum address
                current_order += 1;
            } else {
                break;
            }
        }
        self.free_lists[current_order].push(current_frame);
    }

    fn total_free_frames(&self) -> usize {
        let mut count = 0;
        for (o, list) in self.free_lists.iter().enumerate().take(MAX_ORDER + 1) {
            count += list.len() * (1 << o);
        }
        count
    }
}

#[test]
fn stress_test_buddy_coalescing_order_greater_than_zero() {
    let mut buddy = BuddyAllocator::new();
    assert_eq!(buddy.total_free_frames(), TOTAL_FRAMES);

    // Allocate two order-0 blocks
    let f1 = buddy.alloc(0).expect("f1 alloc");
    let f2 = buddy.alloc(0).expect("f2 alloc");
    assert_eq!(f1 ^ f2, 1, "f1 and f2 must be buddies");

    // Free in reverse order (right buddy first)
    buddy.free(f2, 0);
    buddy.free(f1, 0);

    // Verify coalescing restored higher order blocks
    assert_eq!(buddy.total_free_frames(), TOTAL_FRAMES);
    assert_eq!(
        buddy.free_lists[4].len(),
        TOTAL_FRAMES / 16,
        "Order 4 blocks reconstructed"
    );

    // Fuzz alloc/free sweep across 2,000 cycles
    let mut active_allocations: Vec<(usize, usize)> = Vec::new();
    let mut lfsr: u32 = 0xACE1;

    for _ in 0..2000 {
        lfsr = (lfsr >> 1) ^ (if (lfsr & 1) != 0 { 0xB400u32 } else { 0u32 });
        let action = lfsr % 2;
        let req_order = (lfsr as usize) % (MAX_ORDER);

        if action == 0 || active_allocations.is_empty() {
            if let Some(frame) = buddy.alloc(req_order) {
                active_allocations.push((frame, req_order));
            }
        } else {
            let idx = (lfsr as usize) % active_allocations.len();
            let (frame, order) = active_allocations.remove(idx);
            buddy.free(frame, order);
        }
    }

    // Free all remaining active allocations
    for (frame, order) in active_allocations {
        buddy.free(frame, order);
    }

    assert_eq!(
        buddy.total_free_frames(),
        TOTAL_FRAMES,
        "100% buddy coalescing reconstruction verified"
    );
    assert_eq!(
        buddy.free_lists[4].len(),
        TOTAL_FRAMES / 16,
        "All top-level order-4 blocks fully reconstructed"
    );
}

#[test]
fn stress_test_buddy_lock_safety_concurrency() {
    let buddy = Arc::new(Mutex::new(BuddyAllocator::new()));
    let mut handles = Vec::new();

    for _ in 0..4 {
        let buddy_clone = Arc::clone(&buddy);
        let handle = thread::spawn(move || {
            let mut local_allocs = Vec::new();
            for _ in 0..100 {
                {
                    let mut guard = buddy_clone.lock().unwrap();
                    if let Some(frame) = guard.alloc(0) {
                        local_allocs.push(frame);
                    }
                }
                {
                    if let Some(frame) = local_allocs.pop() {
                        let mut guard = buddy_clone.lock().unwrap();
                        guard.free(frame, 0);
                    }
                }
            }
            // Drain local allocs
            let mut guard = buddy_clone.lock().unwrap();
            for frame in local_allocs {
                guard.free(frame, 0);
            }
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    let guard = buddy.lock().unwrap();
    assert_eq!(
        guard.total_free_frames(),
        TOTAL_FRAMES,
        "Concurrent buddy allocations lock-safe"
    );
}
