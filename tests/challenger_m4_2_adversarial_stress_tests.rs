//! Milestone 4 Challenger 2: Tier 5 HR-OS Microkernel Adversarial Hardening Suite
//!
//! Empirical Challenger verification covering:
//! 1. Pinned Buffer Lifecycle Stress:
//!    - Concurrent multi-threaded DMA buffer allocations and lifecycle transitions
//!    - Rapid transmission cycles: CpuOwned -> DeviceOwned -> hardware DMA -> CpuOwned
//!    - Unpinning underflow rejections: double/multiple unpin attempts rejected with pin_count staying 0
//!    - Hardware descriptor ring exhaustion: ring-full rejection without descriptor corruption, resuming upon reap
//! 2. ExFAT Buffer Cache Stress:
//!    - 100,000-operation pseudo-random access workload under pinned zero-copy loans
//!    - 0-byte memory collision and bit-for-bit data fidelity verified against an independent ground-truth oracle
//!    - All-pinned cache stress: all slots pinned rejects new allocation cleanly (-1) without corrupting LRU/hash
//! 3. Multi-Process Capability Delegation Stress:
//!    - Deep delegation trees up to MAX_CAP_DEPTH (16 levels) and rejection beyond depth limit
//!    - Complex multi-process branching hierarchy (10+ PIDs) with strict rights attenuation
//!    - Transitive DFS revocation: recursive invalidation of multi-level subtrees with ancestor/sibling isolation
//!    - ABA generation counter and cross-process privilege escalation defense
//! 4. io_uring High-Throughput Event Submission with Pre-Registered Pinned Buffers:
//!    - Pre-registered pinned buffer lifecycle, pool limits (MAX_PINNED_BUFFERS = 64), and size validation
//!    - In-flight buffer protection: unregister rejection (-EBUSY) during active processing, unpin underflow defense
//!    - High-throughput SQE/CQE ring wrapping stress with pre-registered pinned buffers
//!    - Adversarial fault injections (out-of-bounds offsets, invalid buf_id) with safe unpin recovery

use std::{
    collections::{HashMap, VecDeque},
    marker::PhantomData,
    sync::Mutex,
    thread,
};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

// ═════════════════════════════════════════════════════════════════════════════
// TEST HARNESS SYNCHRONIZATION & INTERPRETER BRIDGE
// ═════════════════════════════════════════════════════════════════════════════

pub(crate) static HR_TEST_MUTEX: Mutex<()> = Mutex::new(());

pub(crate) fn run_hr(source: &str) -> Vec<String> {
    let _lock = HR_TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    rust_bridge::clear_simulated_memory();

    let tokens = tokenize(source).unwrap_or_else(|e| {
        panic!(
            "Lexer failed:\n{}\n\nSource:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; "),
            source
        )
    });
    let program = parse(tokens).unwrap_or_else(|e| {
        panic!(
            "Parser failed:\n{}\n\nSource:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; "),
            source
        )
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        eprintln!("INTERPRETER ERRORS: {:?}", e);
        panic!("Interpreter failed: {:?}", e)
    });
    env.get_output().to_vec()
}

// ═════════════════════════════════════════════════════════════════════════════
// DOMAIN MODELS FOR COMPILED HIGH-VOLUME STRESS TESTING
// ═════════════════════════════════════════════════════════════════════════════

// ── Two-State DMA Buffer Ownership ──────────────────────────────────────────

#[derive(Debug)]
pub struct CpuOwned;
#[derive(Debug)]
pub struct DeviceOwned;

#[derive(Debug)]
pub struct DmaBuffer<State> {
    pub id: u32,
    pub physical_addr: u64,
    pub size: usize,
    pub pin_count: u32,
    pub storage: Vec<u8>,
    _state: PhantomData<State>,
}

impl<State> DmaBuffer<State> {
    pub fn size(&self) -> usize {
        self.size
    }
}

impl DmaBuffer<CpuOwned> {
    pub fn new(id: u32, physical_addr: u64, size: usize) -> Self {
        Self {
            id,
            physical_addr,
            size,
            pin_count: 1,
            storage: vec![0u8; size],
            _state: PhantomData,
        }
    }

    pub fn write_bytes(&mut self, offset: usize, data: &[u8]) -> Result<(), &'static str> {
        if offset + data.len() > self.size {
            return Err("DMA write buffer overflow");
        }
        self.storage[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn read_bytes(&self, offset: usize, len: usize) -> Result<&[u8], &'static str> {
        if offset + len > self.size {
            return Err("DMA read buffer overflow");
        }
        Ok(&self.storage[offset..offset + len])
    }

    pub fn pin(&mut self) -> u32 {
        self.pin_count = self.pin_count.saturating_add(1);
        self.pin_count
    }

    pub fn unpin(&mut self) -> Result<u32, &'static str> {
        if self.pin_count == 0 {
            return Err("Double unpin underflow rejection");
        }
        self.pin_count -= 1;
        Ok(self.pin_count)
    }

    pub fn give_to_device(self) -> Result<DmaBuffer<DeviceOwned>, (Self, &'static str)> {
        if self.pin_count == 0 {
            return Err((self, "Cannot transfer unpinned buffer to device"));
        }
        Ok(DmaBuffer {
            id: self.id,
            physical_addr: self.physical_addr,
            size: self.size,
            pin_count: self.pin_count,
            storage: self.storage,
            _state: PhantomData,
        })
    }
}

impl DmaBuffer<DeviceOwned> {
    pub fn physical_addr(&self) -> u64 {
        self.physical_addr
    }

    pub fn device_mutate(&mut self, offset: usize, data: &[u8]) {
        if offset + data.len() <= self.size {
            self.storage[offset..offset + data.len()].copy_from_slice(data);
        }
    }

    pub fn reclaim_from_device(self) -> DmaBuffer<CpuOwned> {
        DmaBuffer {
            id: self.id,
            physical_addr: self.physical_addr,
            size: self.size,
            pin_count: self.pin_count,
            storage: self.storage,
            _state: PhantomData,
        }
    }
}

// ── E1000 RX/TX Ring Model ──────────────────────────────────────────────────

pub(crate) const RING_CAPACITY: usize = 16;
pub(crate) const DESC_STATUS_DD: u8 = 0x01;

#[derive(Clone, Copy, Debug, Default)]
pub struct E1000Desc {
    pub buffer_addr: u64,
    pub length: u16,
    pub status: u8,
}

pub struct E1000RingModel {
    pub descriptors: [E1000Desc; RING_CAPACITY],
    pub head: usize,
    pub tail: usize,
    pub buffers: Vec<Option<DmaBuffer<DeviceOwned>>>,
}

impl Default for E1000RingModel {
    fn default() -> Self {
        Self::new()
    }
}

impl E1000RingModel {
    pub fn new() -> Self {
        let mut buffers = Vec::with_capacity(RING_CAPACITY);
        for _ in 0..RING_CAPACITY {
            buffers.push(None);
        }
        Self {
            descriptors: [E1000Desc::default(); RING_CAPACITY],
            head: 0,
            tail: 0,
            buffers,
        }
    }

    pub fn submit_buffer(&mut self, buf: DmaBuffer<DeviceOwned>) -> Result<(), &'static str> {
        let next_tail = (self.tail + 1) % RING_CAPACITY;
        if next_tail == self.head {
            return Err("E1000 Ring Full");
        }
        let idx = self.tail;
        self.descriptors[idx].buffer_addr = buf.physical_addr();
        self.descriptors[idx].length = buf.size() as u16;
        self.descriptors[idx].status = 0;
        self.buffers[idx] = Some(buf);
        self.tail = next_tail;
        Ok(())
    }

    pub fn simulate_device_process(&mut self, data: &[u8]) -> bool {
        if self.head == self.tail {
            return false;
        }
        let idx = self.head;
        if let Some(ref mut buf) = self.buffers[idx] {
            buf.device_mutate(0, data);
            self.descriptors[idx].status |= DESC_STATUS_DD;
            self.descriptors[idx].length = data.len() as u16;
            true
        } else {
            false
        }
    }

    pub fn poll_reap(&mut self) -> Option<DmaBuffer<CpuOwned>> {
        if self.head == self.tail {
            return None;
        }
        let idx = self.head;
        if (self.descriptors[idx].status & DESC_STATUS_DD) != 0 {
            self.head = (self.head + 1) % RING_CAPACITY;
            self.buffers[idx].take().map(|b| b.reclaim_from_device())
        } else {
            None
        }
    }
}

// ── ExFAT Buffer Cache Model for 100,000-Op Oracle Testing ──────────────────

pub const SECTOR_BYTES: usize = 512;
pub const MODEL_CACHE_SLOTS: usize = 16;

#[derive(Clone)]
pub struct ModelCacheSlot {
    pub lba: u32,
    pub valid: bool,
    pub dirty: bool,
    pub pin_count: u32,
    pub data: [u8; SECTOR_BYTES],
}

pub struct ModelExfatCache {
    pub slots: [ModelCacheSlot; MODEL_CACHE_SLOTS],
    pub lru: VecDeque<usize>,
    pub evictions: u64,
    pub flushes: u64,
    pub hits: u64,
    pub misses: u64,
    pub backing_store: HashMap<u32, [u8; SECTOR_BYTES]>,
}

impl Default for ModelExfatCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ModelExfatCache {
    pub fn new() -> Self {
        let slots = std::array::from_fn(|_| ModelCacheSlot {
            lba: 0,
            valid: false,
            dirty: false,
            pin_count: 0,
            data: [0u8; SECTOR_BYTES],
        });
        let mut lru = VecDeque::with_capacity(MODEL_CACHE_SLOTS);
        for i in 0..MODEL_CACHE_SLOTS {
            lru.push_back(i);
        }
        Self {
            slots,
            lru,
            evictions: 0,
            flushes: 0,
            hits: 0,
            misses: 0,
            backing_store: HashMap::new(),
        }
    }

    pub fn find_or_alloc_slot(&mut self, lba: u32) -> Result<usize, &'static str> {
        // 1. Check existing
        for i in 0..MODEL_CACHE_SLOTS {
            if self.slots[i].valid && self.slots[i].lba == lba {
                self.lru.retain(|&idx| idx != i);
                self.lru.push_back(i);
                self.hits += 1;
                return Ok(i);
            }
        }
        self.misses += 1;

        // 2. Evict unpinned victim from LRU
        let mut victim = None;
        for (pos, &idx) in self.lru.iter().enumerate() {
            if self.slots[idx].pin_count == 0 {
                victim = Some((pos, idx));
                break;
            }
        }

        if let Some((pos, idx)) = victim {
            if self.slots[idx].valid {
                if self.slots[idx].dirty {
                    // Write back dirty block
                    self.backing_store
                        .insert(self.slots[idx].lba, self.slots[idx].data);
                    self.flushes += 1;
                    self.slots[idx].dirty = false;
                }
                self.evictions += 1;
            }

            self.lru.remove(pos);
            self.lru.push_back(idx);

            // Load sector from backing store or zero
            let loaded_data = self
                .backing_store
                .get(&lba)
                .map_or([0u8; SECTOR_BYTES], |&sector| sector);
            self.slots[idx].valid = true;
            self.slots[idx].lba = lba;
            self.slots[idx].dirty = false;
            self.slots[idx].pin_count = 0;
            self.slots[idx].data = loaded_data;
            Ok(idx)
        } else {
            Err("All buffer cache slots are pinned! No evictable slot available.")
        }
    }

    pub fn pin_read(&mut self, lba: u32) -> Result<&[u8; SECTOR_BYTES], &'static str> {
        let slot = self.find_or_alloc_slot(lba)?;
        self.slots[slot].pin_count += 1;
        Ok(&self.slots[slot].data)
    }

    pub fn pin_write<F>(&mut self, lba: u32, mutator: F) -> Result<(), &'static str>
    where
        F: FnOnce(&mut [u8; SECTOR_BYTES]),
    {
        let slot = self.find_or_alloc_slot(lba)?;
        self.slots[slot].pin_count += 1;
        self.slots[slot].dirty = true;
        mutator(&mut self.slots[slot].data);
        Ok(())
    }

    pub fn unpin(&mut self, lba: u32) -> Result<(), &'static str> {
        for slot in &mut self.slots {
            if slot.valid && slot.lba == lba {
                if slot.pin_count > 0 {
                    slot.pin_count -= 1;
                    return Ok(());
                } else {
                    return Err("Underflow: unpinning unpinned block");
                }
            }
        }
        Err("LBA not found in cache")
    }

    pub fn sync(&mut self) -> u32 {
        let mut count = 0;
        for slot in &mut self.slots {
            if slot.valid && slot.dirty && slot.pin_count == 0 {
                self.backing_store.insert(slot.lba, slot.data);
                slot.dirty = false;
                self.flushes += 1;
                count += 1;
            }
        }
        count
    }
}

// ── Xorshift64 Deterministic Fuzzing Generator ──────────────────────────────

pub(crate) struct Xorshift64(u64);

impl Xorshift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x5EED_CAFE_BABE_F00D
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_bounded(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }
}

// ═════════════════════════════════════════════════════════════════════════════
// OBJECTIVE 1: PINNED BUFFER LIFECYCLE & DMA DESCRIPTOR RING STRESS
// ═════════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_dma_concurrent_multi_threaded_allocation_and_boundary_isolation() {
    const NUM_THREADS: usize = 8;
    const BUFS_PER_THREAD: usize = 50;

    let handles: Vec<_> = (0..NUM_THREADS)
        .map(|t_id| {
            thread::spawn(move || {
                let mut local_buffers = Vec::with_capacity(BUFS_PER_THREAD);
                for b_id in 0..BUFS_PER_THREAD {
                    let id = (t_id * 1000 + b_id) as u32;
                    let phys_addr = 0x1000_0000 + (id as u64 * 4096);
                    let mut buf = DmaBuffer::new(id, phys_addr, 4096);

                    // Write unique pattern
                    let pattern = [(t_id as u8).wrapping_add(b_id as u8); 64];
                    buf.write_bytes(0, &pattern).expect("write pattern ok");

                    // Verify read
                    let read_back = buf.read_bytes(0, 64).expect("read pattern ok");
                    assert_eq!(read_back, &pattern[..]);

                    local_buffers.push(buf);
                }
                local_buffers
            })
        })
        .collect();

    let mut total_allocated = 0;
    let mut phys_addrs = HashMap::new();

    for handle in handles {
        let bufs = handle.join().expect("thread join ok");
        for b in bufs {
            total_allocated += 1;
            assert!(
                phys_addrs.insert(b.physical_addr, b.id).is_none(),
                "Physical address collision detected: 0x{:X}",
                b.physical_addr
            );
        }
    }

    assert_eq!(total_allocated, NUM_THREADS * BUFS_PER_THREAD);
}

#[test]
pub(crate) fn test_adv_dma_lifecycle_transitions_and_unpin_underflow_rejection() {
    let mut buf = DmaBuffer::new(1, 0x2000_0000, 1024);
    assert_eq!(buf.pin_count, 1);

    // Increment pin
    assert_eq!(buf.pin(), 2);
    assert_eq!(buf.unpin().unwrap(), 1);
    assert_eq!(buf.unpin().unwrap(), 0);

    // Unpin when pin_count == 0 must be rejected
    let underflow_err = buf.unpin().unwrap_err();
    assert_eq!(underflow_err, "Double unpin underflow rejection");
    assert_eq!(
        buf.pin_count, 0,
        "Pin count must not wrap or underflow below 0"
    );

    // Cannot give unpinned buffer to device
    let (mut buf, dev_err) = match buf.give_to_device() {
        Ok(_) => panic!("expected unpinned transfer to fail"),
        Err((b, err)) => (b, err),
    };
    assert_eq!(dev_err, "Cannot transfer unpinned buffer to device");

    // Re-pin and transfer to device
    buf.pin();
    let mut dev_buf = buf
        .give_to_device()
        .map_err(|(_, e)| e)
        .expect("transfer ok");

    // Device mutates memory
    dev_buf.device_mutate(0, &[0xDE, 0xAD, 0xBE, 0xEF]);

    // Reclaim to CPU
    let cpu_buf = dev_buf.reclaim_from_device();
    let read_back = cpu_buf.read_bytes(0, 4).expect("read ok");
    assert_eq!(read_back, &[0xDE, 0xAD, 0xBE, 0xEF]);
}

#[test]
pub(crate) fn test_adv_dma_hardware_descriptor_ring_exhaustion_and_wrap_around() {
    let mut ring = E1000RingModel::new();

    // Fill ring to maximum capacity: RING_CAPACITY - 1 = 15 buffers
    for i in 0..15 {
        let mut b = DmaBuffer::new(i as u32, 0x3000_0000 + (i as u64 * 4096), 1500);
        b.write_bytes(0, &[i as u8; 4]).unwrap();
        let dev_b = b.give_to_device().map_err(|(_, e)| e).unwrap();
        ring.submit_buffer(dev_b)
            .expect("submit within capacity ok");
    }

    // 16th submission must be rejected with Ring Full
    let overflow_buf = DmaBuffer::new(99, 0x3FFF_0000, 1500)
        .give_to_device()
        .map_err(|(_, e)| e)
        .unwrap();
    let err = ring.submit_buffer(overflow_buf).unwrap_err();
    assert_eq!(err, "E1000 Ring Full");

    // Verify existing descriptors unharmed: simulate device completion for first 5 buffers
    for i in 0..5 {
        let packet = [0xAA, 0xBB, i as u8];
        assert!(ring.simulate_device_process(&packet));
        let reaped = ring.poll_reap().expect("reap processed buffer");
        let reaped_data = reaped.read_bytes(0, 3).unwrap();
        assert_eq!(reaped_data, &packet);
    }

    // Now 5 slots are freed; subsequent submissions must succeed
    for i in 0..5 {
        let b = DmaBuffer::new(100 + i as u32, 0x4000_0000 + (i as u64 * 4096), 1500)
            .give_to_device()
            .unwrap();
        ring.submit_buffer(b)
            .expect("submission into freed slots ok");
    }

    // Full 1,000-packet wrap-around stress test
    for i in 0..1000 {
        let data = [(i & 0xFF) as u8; 8];
        assert!(ring.simulate_device_process(&data));
        let reaped = ring.poll_reap().expect("poll reap ok");
        assert_eq!(reaped.read_bytes(0, 8).unwrap(), &data);

        let new_b = DmaBuffer::new((2000 + i) as u32, 0x5000_0000, 1500)
            .give_to_device()
            .unwrap();
        ring.submit_buffer(new_b)
            .expect("continuous wrap submit ok");
    }
}

#[test]
pub(crate) fn test_adv_hr_e1000_unpin_underflow_prevention_in_interpreter() {
    let src = r#"
        drip DmaPacketBuffer {uwu}
            d-_-b id >_<
            d-_-b phys_addr >_<
            d-_-b size >_<
            d-_-b is_device_owned >_<
            d-_-b pin_count >_<
        {owo}

        cook dma_packet_buffer_create |d-_-b id, d-_-b phys_addr, d-_-b size| ~> DmaPacketBuffer {uwu}
            cooked DmaPacketBuffer {|
                id: id,
                phys_addr: phys_addr,
                size: size,
                is_device_owned: 0,
                pin_count: 1
            |} >_<
        {owo}

        cook dma_packet_buffer_unpin |&jk DmaPacketBuffer buf| ~> vibes {uwu}
            vibe buf's pin_count <=3 0 {uwu}
                cooked nah >_< ~//~ Underflow blocked
            {owo}
            buf's pin_count ~> buf's pin_count -_- 1 >_<
            cooked love >_<
        {owo}

        jk DmaPacketBuffer buf ~> dma_packet_buffer_create 1 / 1048576 / 1500 // >_<
        ngl buf's pin_count >_<

        ~//~ 1st unpin: succeeds (love)
        fr vibes u1 ~> dma_packet_buffer_unpin &jk buf // >_<
        ngl u1 >_<
        ngl buf's pin_count >_<

        ~//~ 2nd unpin: blocked (nah), pin_count remains 0
        fr vibes u2 ~> dma_packet_buffer_unpin &jk buf // >_<
        ngl u2 >_<
        ngl buf's pin_count >_<

        ~//~ 3rd unpin: blocked (nah), pin_count remains 0
        fr vibes u3 ~> dma_packet_buffer_unpin &jk buf // >_<
        ngl u3 >_<
        ngl buf's pin_count >_<
    "#;

    let out = run_hr(src);
    assert_eq!(out[0], "1", "initial pin_count is 1");
    assert_eq!(out[1], "love", "1st unpin succeeds");
    assert_eq!(out[2], "0", "pin_count is 0");
    assert_eq!(out[3], "nah", "2nd unpin rejected (nah)");
    assert_eq!(out[4], "0", "pin_count stays 0 (no underflow)");
    assert_eq!(out[5], "nah", "3rd unpin rejected (nah)");
    assert_eq!(out[6], "0", "pin_count stays 0");
}

// ═════════════════════════════════════════════════════════════════════════════
// OBJECTIVE 2: ExFAT BUFFER CACHE 100,000-OP STRESS & ALL-PINNED HARDENING
// ═════════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_exfat_100k_random_access_pinned_loans_zero_collision_stress() {
    let mut cache = ModelExfatCache::new();
    let mut oracle: HashMap<u32, [u8; SECTOR_BYTES]> = HashMap::new();
    let mut active_pinned_lbas: VecDeque<u32> = VecDeque::new();

    let mut rng = Xorshift64::new(0xABCD_1234_CAFE_8888);
    const TOTAL_OPS: usize = 100_000;
    const SECTOR_UNIVERSE: u32 = 256;

    for op in 0..TOTAL_OPS {
        let op_type = rng.next_bounded(4);
        let lba = rng.next_bounded(SECTOR_UNIVERSE as u64) as u32;

        match op_type {
            0 => {
                // PIN READ & VERIFY AGAINST ORACLE
                if active_pinned_lbas.len() < MODEL_CACHE_SLOTS - 2 {
                    match cache.pin_read(lba) {
                        Ok(block) => {
                            let expected = oracle.get(&lba).map_or([0u8; SECTOR_BYTES], |&s| s);
                            assert_eq!(
                                block, &expected,
                                "Data collision / bit mismatch on LBA {lba} at op {op}"
                            );
                            active_pinned_lbas.push_back(lba);
                        }
                        Err(err) => assert!(!err.is_empty()),
                    }
                }
            }
            1 => {
                // PIN WRITE & UPDATE ORACLE
                if active_pinned_lbas.len() < MODEL_CACHE_SLOTS - 2 {
                    let val = (op & 0xFF) as u8;
                    let write_res = cache.pin_write(lba, |buf| {
                        buf.fill(val);
                        buf[0] = (lba & 0xFF) as u8;
                        buf[1] = ((lba >> 8) & 0xFF) as u8;
                    });
                    match write_res {
                        Ok(()) => {
                            let mut expected = [val; SECTOR_BYTES];
                            expected[0] = (lba & 0xFF) as u8;
                            expected[1] = ((lba >> 8) & 0xFF) as u8;
                            oracle.insert(lba, expected);
                            active_pinned_lbas.push_back(lba);
                        }
                        Err(err) => assert!(!err.is_empty()),
                    }
                }
            }
            2 => {
                // UNPIN AN ACTIVE LOAN
                if let Some(pinned_lba) = active_pinned_lbas.pop_front() {
                    cache.unpin(pinned_lba).expect("unpin active loan");
                }
            }
            _ => {
                // PERIODIC DIRTY SYNC
                if op % 500 == 0 {
                    cache.sync();
                }
            }
        }
    }

    // Unpin any remaining active pins
    while let Some(lba) = active_pinned_lbas.pop_front() {
        cache.unpin(lba).expect("unpin remaining active loan");
    }
    cache.sync();

    // Final full verification pass: read every sector from oracle and compare
    for (&lba, expected) in &oracle {
        let block = cache.pin_read(lba).expect("read sector ok");
        assert_eq!(
            block, expected,
            "Final integrity check failed for LBA {lba}"
        );
        cache.unpin(lba).expect("unpin ok");
    }

    println!(
        "[ExFAT 100k Stress] Hits: {}, Misses: {}, Evictions: {}, Flushes: {}",
        cache.hits, cache.misses, cache.evictions, cache.flushes
    );
    assert!(cache.hits > 0, "Cache must register hits");
    assert!(cache.evictions > 0, "Cache must evict under 100k load");
}

#[test]
pub(crate) fn test_adv_exfat_all_pinned_cache_clean_error_return_and_recovery() {
    let mut cache = ModelExfatCache::new();

    // Pin all 16 slots with LBAs 100..116
    for i in 0..MODEL_CACHE_SLOTS {
        let lba = 100 + i as u32;
        cache.pin_read(lba).expect("pin slot ok");
    }

    // Every slot is now pinned
    for slot in &cache.slots {
        assert!(slot.valid);
        assert_eq!(slot.pin_count, 1);
    }

    // Overcommit allocation: requesting a new un-cached LBA (999) MUST FAIL
    let alloc_err = cache.find_or_alloc_slot(999).unwrap_err();
    assert_eq!(
        alloc_err,
        "All buffer cache slots are pinned! No evictable slot available."
    );

    // Verify invariant: none of the 16 pinned slots was evicted or modified
    for (i, slot) in cache.slots.iter().enumerate().take(MODEL_CACHE_SLOTS) {
        let expected_lba = 100 + i as u32;
        assert_eq!(slot.lba, expected_lba);
        assert_eq!(slot.pin_count, 1);
    }

    // Unpin one slot (LBA 100)
    cache.unpin(100).expect("unpin 100 ok");
    assert_eq!(cache.slots[cache.lru[0]].pin_count, 0);

    // New allocation for LBA 999 must now immediately succeed and claim that slot
    let reclaimed_slot = cache.find_or_alloc_slot(999).expect("alloc after unpin ok");
    assert_eq!(cache.slots[reclaimed_slot].lba, 999);
}

#[test]
pub(crate) fn test_adv_hr_exfat_all_pinned_returns_minus_one_and_preserves_bcache() {
    const EXFAT_SOURCE: &str = concat!(
        include_str!("../boot/src/userspace/fs/exfat_read.hr"),
        "\n",
        include_str!("../boot/src/userspace/fs/exfat_write.hr"),
        "\n",
        include_str!("../boot/src/userspace/fs/exfat_wal.hr")
    );

    let src = format!(
        r#"
        cook blk_read_sector |d-_-b s, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}
        cook blk_write_sector |d-_-b s, d-_-b b| ~> d-_-b {{uwu}} cooked 0 >_< {{owo}}

        {EXFAT_SOURCE}

        exfat_bcache_init // >_<

        ~//~ 1. Pin all 32 buffer cache slots with distinct sectors 100..131
        grind i <-- 0..32 {{uwu}}
            fr d-_-b sec ~> 100 +_+ i >_<
            fr d-_-b s ~> exfat_bcache_alloc_slot sec // >_<
            fr d-_-b s_meta ~> MEM_EXFAT_BCACHE_META +_+ (s *_* BCACHE_SLOT_META_SIZE) >_<
            hr_memory_write_u32 (s_meta +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
        {{owo}}

        ~//~ 2. Overcommit allocation when all 32 slots are pinned: must return -1
        fr d-_-b overcommit ~> exfat_bcache_alloc_slot 999 // >_<
        ngl overcommit >_<

        ~//~ 3. Lookup 999 must return -1 (not registered in hash table)
        ngl exfat_bcache_lookup 999 // >_<

        ~//~ 4. Verify slot 0 still contains sector 100 and pin_count 1
        fr d-_-b s0_meta ~> MEM_EXFAT_BCACHE_META >_<
        ngl hr_memory_read_u32 (s0_meta +_+ BCACHE_OFF_SECTOR) // >_<
        ngl hr_memory_read_u32 (s0_meta +_+ BCACHE_OFF_PIN_COUNT) // >_<

        ~//~ 5. Unpin slot 0 (decrement pin_count to 0)
        hr_memory_write_u32 (s0_meta +_+ BCACHE_OFF_PIN_COUNT) / 0 // >_<

        ~//~ 6. Now allocate sector 999: must succeed (reclaims slot 0)
        fr d-_-b reclaimed ~> exfat_bcache_alloc_slot 999 // >_<
        ngl reclaimed >_<
        ngl exfat_bcache_lookup 999 // >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "alloc_slot returns -1 when all slots pinned");
    assert_eq!(out[1], "-1", "sector 999 not registered");
    assert_eq!(out[2], "100", "slot 0 sector intact");
    assert_eq!(out[3], "1", "slot 0 pin_count intact");
    assert_eq!(out[4], "0", "alloc_slot reclaims unpinned slot 0");
    assert_eq!(out[5], "0", "lookup 999 finds slot 0");
}

// ═════════════════════════════════════════════════════════════════════════════
// OBJECTIVE 3: MULTI-PROCESS CAPABILITY DELEGATION & REVOCATION STRESS
// ═════════════════════════════════════════════════════════════════════════════

pub(crate) const IPC_CONSTANTS: &str = r#"
    og d-_-b MEM_PORT_DIRECTORY     ~> 11837440 >_<
    og d-_-b MEM_PORT_TABLE         ~> 11837440 >_<
    og d-_-b MEM_PORT_SUBTABLE_LOCKS ~> 11839488 >_<
    og d-_-b MEM_PORT_COUNT         ~> 11841536 >_<
    og d-_-b MEM_NEXT_PORT_ID       ~> 11841540 >_<
    og d-_-b MEM_NEXT_CAP           ~> 11841544 >_<
    og d-_-b MEM_PORT_SUBTABLE_POOL ~> 13000000 >_<
    og d-_-b MEM_PORT_MSG_POOL      ~> 11849728 >_<
    og d-_-b PORT_ENTRY_SIZE        ~> 48 >_<
    og d-_-b PORT_MSG_SIZE          ~> 24 >_<
    og d-_-b PORT_MSG_CAPACITY      ~> 16 >_<
    og d-_-b PORT_MSG_POOL_STRIDE   ~> 384 >_<
    og d-_-b MAX_PORTS              ~> 32 >_<
    og d-_-b PORT_STATE_FREE        ~> 0 >_<
    og d-_-b PORT_STATE_OPEN        ~> 1 >_<
    og d-_-b PORT_STATE_CLOSED      ~> 2 >_<
    og d-_-b PORT_FLAG_NONE         ~> 0 >_<
    og d-_-b PORT_FLAG_IRQ          ~> 1 >_<
    og d-_-b CAP_TOKEN_NONE         ~> 0 >_<
    og d-_-b MEM_CAP_TABLE          ~> 2250000 >_<
    og d-_-b MEM_CAP_COUNT          ~> 2251000 >_<
    og d-_-b MAX_CAPS               ~> 64 >_<
    og d-_-b CAP_ENTRY_SIZE         ~> 48 >_<
    og d-_-b MAX_CAP_DEPTH          ~> 16 >_<
    og d-_-b MEM_RCU_GEN_COUNTER    ~> 2251004 >_<
    og d-_-b MEM_RCU_READER_COUNT   ~> 2251008 >_<
    og d-_-b MSG_TYPE_VMO_GRANT     ~> 4 >_<
    og d-_-b MSG_TYPE_VMO_TRANSFER  ~> 5 >_<
    og d-_-b RIGHT_NONE             ~> 0 >_<
    og d-_-b RIGHT_READ             ~> 1 >_<
    og d-_-b RIGHT_WRITE            ~> 2 >_<
    og d-_-b RIGHT_GRANT            ~> 4 >_<
    og d-_-b RIGHT_REVOKE           ~> 8 >_<
    og d-_-b RIGHT_TRANSFER         ~> 16 >_<
    og d-_-b RIGHT_ALL              ~> 31 >_<
    og d-_-b MEM_VMO_TABLE          ~> 2260000 >_<
    og d-_-b MAX_VMOS               ~> 32 >_<
    og d-_-b VMO_ENTRY_SIZE         ~> 32 >_<
    og d-_-b MEM_IPC_TRANSFER_SLOTS ~> 2270000 >_<
    og d-_-b IPC_TRANSFER_SLOT_SIZE ~> 32 >_<
"#;

pub(crate) const IPC_PORT_SOURCE: &str = concat!(
    include_str!("../boot/src/kernel/cap_index.hr"),
    "\n",
    include_str!("../boot/src/kernel/ipc_port.hr")
);

#[test]
pub(crate) fn test_adv_multi_process_deep_delegation_chain_16_levels_and_depth_limit() {
    let src = format!(
        concat!(
            r#"
        {IPC_CONSTANTS}
        {IPC_PORT_SOURCE}

        port_init // >_<
        jk d-_-b port ~> port_create 1 // >_<
        jk d-_-b root_token ~> port_get_cap_sec port / 1 // >_<

        jk d-_-b cur_cap_id ~> 0 >_<
        jk d-_-b cur_pid ~> 1 >_<
        jk d-_-b success_count ~> 0 >_<

        ~//~ Delegate 16 levels deep across processes 2..17
        grind depth <-- 1..17 {{uwu}}
            jk d-_-b target_pid ~> depth +_+ 1 >_<
            jk d-_-b tok ~> port_grant_rights port / cur_pid / cur_cap_id / target_pid / RIGHT_ALL // >_<
            vibe tok "#,
            "!_=",
            r#" (0 -_- 1) {{uwu}}
                success_count ~> success_count +_+ 1 >_<
                jk d-_-b cap_base ~> cap_node_base_by_token port / tok // >_<
                cur_cap_id ~> hr_memory_read_u32 cap_base // >_<
                cur_pid ~> target_pid >_<
            {{owo}}
        {{owo}}

        ngl success_count >_<

        ~//~ Level 17 delegation (exceeding MAX_CAP_DEPTH = 16) MUST return -1
        jk d-_-b overflow_tok ~> port_grant_rights port / cur_pid / cur_cap_id / 18 / RIGHT_ALL // >_<
        ngl overflow_tok >_<
        "#
        ),
        IPC_CONSTANTS = IPC_CONSTANTS,
        IPC_PORT_SOURCE = IPC_PORT_SOURCE
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "16", "Successfully delegated 16 levels deep");
    assert_eq!(out[1], "-1", "Level 17 delegation rejected with -1");
}

#[test]
pub(crate) fn test_adv_multi_process_hierarchical_branching_tree_transitive_revocation() {
    let src = format!(
        r#"
        {IPC_CONSTANTS}
        {IPC_PORT_SOURCE}

        port_init // >_<
        jk d-_-b port ~> port_create 10 // >_<
        jk d-_-b root_token ~> port_get_cap_sec port / 10 // >_<

        ~//~ ── Subtree Alpha: PID 10 -> PID 20 (R+W+G+Revoke) ────────────────
        jk d-_-b tok_20 ~> port_grant_rights port / 10 / 0 / 20 / (RIGHT_READ +_+ RIGHT_WRITE +_+ RIGHT_GRANT +_+ RIGHT_REVOKE) // >_<
        jk d-_-b cap20_base ~> cap_node_base_by_token port / tok_20 // >_<
        jk d-_-b cap20_id ~> hr_memory_read_u32 cap20_base // >_<

        ~//~ Level 2: PID 20 -> PID 30 (R+W+G)
        jk d-_-b tok_30 ~> port_grant_rights port / 20 / cap20_id / 30 / (RIGHT_READ +_+ RIGHT_WRITE +_+ RIGHT_GRANT) // >_<
        jk d-_-b cap30_base ~> cap_node_base_by_token port / tok_30 // >_<
        jk d-_-b cap30_id ~> hr_memory_read_u32 cap30_base // >_<

        ~//~ Level 3: PID 30 -> PID 40 (R+W)
        jk d-_-b tok_40 ~> port_grant_rights port / 30 / cap30_id / 40 / (RIGHT_READ +_+ RIGHT_WRITE) // >_<
        jk d-_-b cap40_base ~> cap_node_base_by_token port / tok_40 // >_<
        jk d-_-b cap40_id ~> hr_memory_read_u32 cap40_base // >_<

        ~//~ PID 40 has no RIGHT_GRANT: attempting delegation to PID 45 must fail (-1)
        jk d-_-b esc_45 ~> port_grant_rights port / 40 / cap40_id / 45 / RIGHT_READ // >_<
        ngl esc_45 >_<

        ~//~ ── Subtree Beta (Independent): PID 10 -> PID 50 (R+W) ───────────
        jk d-_-b tok_50 ~> port_grant_rights port / 10 / 0 / 50 / (RIGHT_READ +_+ RIGHT_WRITE) // >_<

        ~//~ Verify all capabilities active
        ngl port_send port / 20 / tok_20 / 1 / 1 / 0 / 0 / 0 // >_<
        ngl port_send port / 30 / tok_30 / 1 / 2 / 0 / 0 / 0 // >_<
        ngl port_send port / 40 / tok_40 / 1 / 3 / 0 / 0 / 0 // >_<
        ngl port_send port / 50 / tok_50 / 1 / 4 / 0 / 0 / 0 // >_<

        ~//~ Unauthorized Revocation Attack: PID 50 tries to revoke PID 20's tree
        jk d-_-b unauth_rev ~> cap_tree_revoke_transitive cap20_id / 50 // >_<
        ngl unauth_rev >_<

        ~//~ Authorized Transitive DFS Revocation by Root (PID 10) on Cap 20
        jk d-_-b rev_count ~> cap_tree_revoke_transitive cap20_id / 10 // >_<
        ngl rev_count >_<

        ~//~ Verify Subtree Alpha is completely dead: tokens 20, 30, 40 must return -3
        ngl port_send port / 20 / tok_20 / 1 / 10 / 0 / 0 / 0 // >_<
        ngl port_send port / 30 / tok_30 / 1 / 20 / 0 / 0 / 0 // >_<
        ngl port_send port / 40 / tok_40 / 1 / 30 / 0 / 0 / 0 // >_<

        ~//~ Verify Subtree Beta (PID 50) and Root are 100% active and preserved
        ngl port_send port / 50 / tok_50 / 1 / 50 / 0 / 0 / 0 // >_<
        ngl port_send port / 10 / root_token / 1 / 100 / 0 / 0 / 0 // >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "PID 40 without RIGHT_GRANT cannot delegate");
    assert_eq!(out[1], "0", "tok_20 send ok");
    assert_eq!(out[2], "0", "tok_30 send ok");
    assert_eq!(out[3], "0", "tok_40 send ok");
    assert_eq!(out[4], "0", "tok_50 send ok");
    assert_eq!(out[5], "-1", "unauthorized revocation rejected with -1");
    assert_eq!(out[6], "3", "transitive revocation revoked exactly 3 nodes");
    assert_eq!(out[7], "-3", "tok_20 rejected after revocation");
    assert_eq!(out[8], "-3", "tok_30 transitively revoked");
    assert_eq!(out[9], "-3", "tok_40 transitively revoked");
    assert_eq!(out[10], "0", "Subtree Beta (PID 50) preserved and active");
    assert_eq!(out[11], "0", "Root token preserved and active");
}

// ═════════════════════════════════════════════════════════════════════════════
// OBJECTIVE 4: io_uring HIGH-THROUGHPUT & PRE-REGISTERED PINNED BUFFER STRESS
// ═════════════════════════════════════════════════════════════════════════════

pub(crate) const IORING_PREAMBLE: &str = r#"
    og d-_-b MAX_IORINGS            ~> 8 >_<
    og d-_-b MEM_IORING_SQ_TABLE    ~> 2340000 >_<
    og d-_-b MEM_IORING_CQ_TABLE    ~> 2360000 >_<
    og d-_-b IORING_OP_NOP          ~> 0 >_<
    og d-_-b IORING_OP_READ         ~> 1 >_<
    og d-_-b IORING_OP_WRITE        ~> 2 >_<
    og d-_-b IORING_OP_POLL         ~> 3 >_<
    og d-_-b IORING_OP_VMO_MAP      ~> 4 >_<
    og d-_-b IORING_CQE_F_BUFFER    ~> 1 >_<
    og d-_-b IORING_CQE_F_MORE      ~> 2 >_<
    og d-_-b IORING_SQ_NEED_WAKEUP  ~> 1 >_<
    og d-_-b IORING_SQ_CQ_OVERFLOW  ~> 2 >_<
    og d-_-b ERR_EFAULT             ~> (0 -_- 14) >_<
    og d-_-b FD_TYPE_FILE           ~> 1 >_<
    og d-_-b FD_TYPE_SERIAL         ~> 2 >_<
    og d-_-b COM1_DATA              ~> 0x3F8 >_<

    cook syscall_current_pid || ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook fd_get_type |d-_-b pid, d-_-b fd| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook fd_get_inode |d-_-b pid, d-_-b fd| ~> d-_-b {uwu} cooked 10 >_< {owo}
    cook ramfs_read |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook ramfs_write |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook vmo_map_obj |d-_-b vmo_id, d-_-b pid, d-_-b vaddr, d-_-b flags| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook serial_putchar |d-_-b c| ~> d-_-b {uwu} cooked 0 >_< {owo}
"#;

pub(crate) const IORING_SOURCE: &str = include_str!("../boot/src/kernel/ioring.hr");

#[test]
pub(crate) fn test_adv_ioring_pre_registered_buffer_lifecycle_and_in_flight_protection() {
    let src = format!(
        r#"
        {IORING_PREAMBLE}
        {IORING_SOURCE}

        ioring_init // >_<

        ~//~ 1. Zero size registration must fail with -22 (EINVAL)
        jk d-_-b bad_size ~> ioring_register_buffer 1 / 1048576 / 0 // >_<
        ngl bad_size >_<

        ~//~ 2. Register buffer 1 (4096 bytes for PID 1)
        jk d-_-b b1 ~> ioring_register_buffer 1 / 1048576 / 4096 // >_<
        ngl b1 >_<

        ~//~ 3. Pin buffer 1 for in-flight SQE
        jk d-_-b pin1 ~> ioring_pin_buffer b1 / 1 // >_<
        ngl pin1 >_<
        ngl ioring_buffer_in_flight b1 // >_<

        ~//~ 4. Attempt unregister while in-flight: must fail with -16 (EBUSY)
        jk d-_-b unreg_busy ~> ioring_unregister_buffer 1 / b1 // >_<
        ngl unreg_busy >_<

        ~//~ 5. Cross-PID unregister attack: PID 2 tries to unregister PID 1's buffer -> -1 (EPERM)
        jk d-_-b unreg_eperm ~> ioring_unregister_buffer 2 / b1 // >_<
        ngl unreg_eperm >_<

        ~//~ 6. Unpin buffer and verify in_flight reaches 0
        ioring_unpin_buffer b1 // >_<
        ngl ioring_buffer_in_flight b1 // >_<

        ~//~ 7. Unpin underflow attempt: must return 0 and not underflow
        ngl ioring_unpin_buffer b1 // >_<
        ngl ioring_buffer_in_flight b1 // >_<

        ~//~ 8. Unregister now succeeds (0)
        jk d-_-b unreg_ok ~> ioring_unregister_buffer 1 / b1 // >_<
        ngl unreg_ok >_<

        ~//~ 9. Lookup on unregistered buffer returns 0
        ngl ioring_buffer_lookup b1 // >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "-22", "size 0 registration rejected (-22 EINVAL)");
    assert_eq!(out[1], "1", "buffer 1 registered with id 1");
    assert_eq!(out[2], "1", "buffer 1 pinned successfully");
    assert_eq!(out[3], "1", "in_flight count is 1");
    assert_eq!(
        out[4], "-16",
        "unregistering in-flight buffer returns -16 (EBUSY)"
    );
    assert_eq!(out[5], "-1", "cross-PID unregister returns -1 (EPERM)");
    assert_eq!(out[6], "0", "in_flight count decrements to 0");
    assert_eq!(out[7], "0", "unpin underflow returns 0");
    assert_eq!(out[8], "0", "in_flight count stays 0");
    assert_eq!(out[9], "0", "unregister succeeds with 0");
    assert_eq!(out[10], "0", "lookup on unregistered buffer returns 0");
}

#[path = "submodules/challenger_m4_2_adversarial_stress_tests_p2.rs"]
mod challenger_m4_2_adversarial_stress_tests_p2;
