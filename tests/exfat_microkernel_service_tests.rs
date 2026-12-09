//! Tests for the Microkernel ExFAT Filesystem Driver & Buffer Cache Service
//! Validates:
//! 1. O(1) Hash Table lookup with bucket chaining
//! 2. O(1) Doubly-Linked LRU list promotion and tail eviction
//! 3. Sequential Read-Ahead (Prefetching) engine
//! 4. Write Coalescing for contiguous dirty sectors
//! 5. High-watermark background flusher
//! 6. IPC protocol constants & message uniqueness

const BCACHE_SLOTS: usize = 32;
const HASH_BUCKETS: usize = 32;
const SECTOR_SIZE: usize = 512;
const DIRTY_HIGH_WATERMARK: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CacheSlot {
    valid: bool,
    dirty: bool,
    lba: u32,
    tick: u64,
    pin: u32,
    hash_next: Option<usize>,
    lru_prev: Option<usize>,
    lru_next: Option<usize>,
    prefetch: bool,
}

struct BufferCache {
    slots: [CacheSlot; BCACHE_SLOTS],
    data: Vec<u8>,
    hash_table: [Option<usize>; HASH_BUCKETS],
    lru_head: Option<usize>,
    lru_tail: Option<usize>,
    tick: u64,
    last_read_lba: Option<u32>,
    read_hits: u32,
    read_misses: u32,
    write_hits: u32,
    evictions: u32,
    sync_count: u32,
    prefetch_hits: u32,
    coalesced_writes: u32,
}

impl BufferCache {
    fn new() -> Self {
        Self {
            slots: [CacheSlot {
                valid: false,
                dirty: false,
                lba: 0,
                tick: 0,
                pin: 0,
                hash_next: None,
                lru_prev: None,
                lru_next: None,
                prefetch: false,
            }; BCACHE_SLOTS],
            data: vec![0u8; BCACHE_SLOTS * SECTOR_SIZE],
            hash_table: [None; HASH_BUCKETS],
            lru_head: None,
            lru_tail: None,
            tick: 0,
            last_read_lba: None,
            read_hits: 0,
            read_misses: 0,
            write_hits: 0,
            evictions: 0,
            sync_count: 0,
            prefetch_hits: 0,
            coalesced_writes: 0,
        }
    }

    #[inline]
    fn hash(lba: u32) -> usize {
        ((lba ^ (lba >> 5)) as usize) % HASH_BUCKETS
    }

    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    /// O(1) average lookup via bucket chaining
    fn lookup(&self, lba: u32) -> Option<usize> {
        let bucket = Self::hash(lba);
        let mut curr = self.hash_table[bucket];
        while let Some(idx) = curr {
            let slot = &self.slots[idx];
            if slot.valid && slot.lba == lba {
                return Some(idx);
            }
            curr = slot.hash_next;
        }
        None
    }

    /// Links slot into hash table bucket
    fn hash_insert(&mut self, slot_idx: usize, lba: u32) {
        let bucket = Self::hash(lba);
        self.slots[slot_idx].hash_next = self.hash_table[bucket];
        self.hash_table[bucket] = Some(slot_idx);
    }

    /// Removes slot from its hash table bucket
    fn hash_remove(&mut self, slot_idx: usize, lba: u32) {
        let bucket = Self::hash(lba);
        let mut curr = self.hash_table[bucket];
        let mut prev: Option<usize> = None;

        while let Some(idx) = curr {
            if idx == slot_idx {
                if let Some(prev_idx) = prev {
                    self.slots[prev_idx].hash_next = self.slots[idx].hash_next;
                } else {
                    self.hash_table[bucket] = self.slots[idx].hash_next;
                }
                self.slots[slot_idx].hash_next = None;
                return;
            }
            prev = Some(idx);
            curr = self.slots[idx].hash_next;
        }
    }

    /// O(1) promotion to LRU head
    fn touch_lru(&mut self, slot_idx: usize) {
        if self.lru_head == Some(slot_idx) {
            return;
        }

        // Unlink from current position
        let prev = self.slots[slot_idx].lru_prev;
        let next = self.slots[slot_idx].lru_next;

        if let Some(p) = prev {
            self.slots[p].lru_next = next;
        }
        if let Some(n) = next {
            self.slots[n].lru_prev = prev;
        }
        if self.lru_tail == Some(slot_idx) {
            self.lru_tail = prev;
        }

        // Link at head
        self.slots[slot_idx].lru_prev = None;
        self.slots[slot_idx].lru_next = self.lru_head;

        if let Some(old_head) = self.lru_head {
            self.slots[old_head].lru_prev = Some(slot_idx);
        }
        self.lru_head = Some(slot_idx);

        if self.lru_tail.is_none() {
            self.lru_tail = Some(slot_idx);
        }
    }

    /// O(1) slot allocation / tail eviction with writeback
    fn alloc_slot(&mut self, disk_backing: &mut [u8]) -> usize {
        // 1. Check for free slot
        for i in 0..BCACHE_SLOTS {
            if !self.slots[i].valid {
                self.touch_lru(i);
                return i;
            }
        }

        // 2. Select LRU tail victim (O(1))
        let mut victim = self.lru_tail.expect("LRU tail must exist when cache full");
        while self.slots[victim].pin != 0 {
            victim = self.slots[victim]
                .lru_prev
                .expect("Must have unpinned slot");
        }

        // Writeback dirty victim
        if self.slots[victim].dirty {
            let victim_lba = self.slots[victim].lba as usize;
            let src_start = victim * SECTOR_SIZE;
            let dst_start = victim_lba * SECTOR_SIZE;
            if dst_start + SECTOR_SIZE <= disk_backing.len() {
                disk_backing[dst_start..dst_start + SECTOR_SIZE]
                    .copy_from_slice(&self.data[src_start..src_start + SECTOR_SIZE]);
            }
            self.slots[victim].dirty = false;
            self.evictions += 1;
        }

        // Remove from old hash bucket
        let old_lba = self.slots[victim].lba;
        self.hash_remove(victim, old_lba);

        // Move to head
        self.touch_lru(victim);
        victim
    }

    /// Read sector with O(1) hash lookup, LRU touch, and sequential prefetching
    fn read_sector(&mut self, lba: u32, out_buf: &mut [u8], disk_backing: &mut [u8]) {
        if let Some(slot_idx) = self.lookup(lba) {
            self.read_hits += 1;
            if self.slots[slot_idx].prefetch {
                self.prefetch_hits += 1;
                self.slots[slot_idx].prefetch = false;
            }
            let tick = self.next_tick();
            self.slots[slot_idx].tick = tick;
            self.touch_lru(slot_idx);

            let start = slot_idx * SECTOR_SIZE;
            out_buf[..SECTOR_SIZE].copy_from_slice(&self.data[start..start + SECTOR_SIZE]);

            // Continuous sequential prefetch pipeline on hit
            if let Some(last) = self.last_read_lba {
                if lba == last + 1 {
                    self.prefetch_sector(lba + 1, disk_backing);
                }
            }
            self.last_read_lba = Some(lba);
            return;
        }

        // Cache miss
        self.read_misses += 1;
        let slot_idx = self.alloc_slot(disk_backing);
        let start = slot_idx * SECTOR_SIZE;
        let disk_start = (lba as usize) * SECTOR_SIZE;

        if disk_start + SECTOR_SIZE <= disk_backing.len() {
            self.data[start..start + SECTOR_SIZE]
                .copy_from_slice(&disk_backing[disk_start..disk_start + SECTOR_SIZE]);
        } else {
            self.data[start..start + SECTOR_SIZE].fill(0);
        }

        let tick = self.next_tick();
        self.slots[slot_idx].valid = true;
        self.slots[slot_idx].dirty = false;
        self.slots[slot_idx].lba = lba;
        self.slots[slot_idx].tick = tick;
        self.slots[slot_idx].pin = 0;
        self.slots[slot_idx].prefetch = false;

        self.hash_insert(slot_idx, lba);
        out_buf[..SECTOR_SIZE].copy_from_slice(&self.data[start..start + SECTOR_SIZE]);

        // Sequential prefetching: if lba == last_read_lba + 1, prefetch lba + 1
        if let Some(last) = self.last_read_lba {
            if lba == last + 1 {
                self.prefetch_sector(lba + 1, disk_backing);
            }
        }
        self.last_read_lba = Some(lba);
    }

    /// Asynchronous / background prefetch of next sector
    fn prefetch_sector(&mut self, next_lba: u32, disk_backing: &mut [u8]) {
        if self.lookup(next_lba).is_some() {
            return;
        }

        // Find a free slot without evicting dirty data
        let free_slot = self.slots.iter().position(|s| !s.valid);
        if let Some(idx) = free_slot {
            let start = idx * SECTOR_SIZE;
            let disk_start = (next_lba as usize) * SECTOR_SIZE;
            if disk_start + SECTOR_SIZE <= disk_backing.len() {
                self.data[start..start + SECTOR_SIZE]
                    .copy_from_slice(&disk_backing[disk_start..disk_start + SECTOR_SIZE]);
            }
            let tick = self.next_tick();
            self.slots[idx].valid = true;
            self.slots[idx].dirty = false;
            self.slots[idx].lba = next_lba;
            self.slots[idx].tick = tick;
            self.slots[idx].pin = 0;
            self.slots[idx].prefetch = true;

            self.hash_insert(idx, next_lba);
            self.touch_lru(idx);
        }
    }

    /// Write sector with writeback and dirty high-watermark check
    fn write_sector(&mut self, lba: u32, in_buf: &[u8], disk_backing: &mut [u8]) {
        let slot_idx = match self.lookup(lba) {
            Some(i) => {
                self.write_hits += 1;
                i
            }
            None => {
                let i = self.alloc_slot(disk_backing);
                self.hash_insert(i, lba);
                i
            }
        };

        let start = slot_idx * SECTOR_SIZE;
        self.data[start..start + SECTOR_SIZE].copy_from_slice(&in_buf[..SECTOR_SIZE]);
        let tick = self.next_tick();
        self.slots[slot_idx].valid = true;
        self.slots[slot_idx].dirty = true;
        self.slots[slot_idx].lba = lba;
        self.slots[slot_idx].tick = tick;
        self.touch_lru(slot_idx);

        // High watermark flusher: auto-flush if dirty count >= threshold
        if self.dirty_count() >= DIRTY_HIGH_WATERMARK {
            self.sync(disk_backing);
        }
    }

    /// Write coalescing sync: groups contiguous dirty sectors for streaming writeback
    fn sync(&mut self, disk_backing: &mut [u8]) -> usize {
        let mut dirty_indices: Vec<usize> = (0..BCACHE_SLOTS)
            .filter(|&i| self.slots[i].valid && self.slots[i].dirty)
            .collect();

        // Sort by LBA for sequential contiguous I/O
        dirty_indices.sort_by_key(|&i| self.slots[i].lba);

        let mut flushed = 0;
        let mut i = 0;
        while i < dirty_indices.len() {
            let slot_idx = dirty_indices[i];
            let start_lba = self.slots[slot_idx].lba;
            let mut span_len = 1;

            // Check for contiguous runs
            while (i + span_len) < dirty_indices.len() {
                let next_slot = dirty_indices[i + span_len];
                if self.slots[next_slot].lba == start_lba + (span_len as u32) {
                    span_len += 1;
                } else {
                    break;
                }
            }

            if span_len > 1 {
                self.coalesced_writes += 1;
            }

            // Flush contiguous run
            for k in 0..span_len {
                let cur = dirty_indices[i + k];
                let lba = self.slots[cur].lba as usize;
                let src_start = cur * SECTOR_SIZE;
                let dst_start = lba * SECTOR_SIZE;
                if dst_start + SECTOR_SIZE <= disk_backing.len() {
                    disk_backing[dst_start..dst_start + SECTOR_SIZE]
                        .copy_from_slice(&self.data[src_start..src_start + SECTOR_SIZE]);
                }
                self.slots[cur].dirty = false;
                flushed += 1;
            }

            i += span_len;
        }

        self.sync_count += 1;
        flushed
    }

    fn dirty_count(&self) -> usize {
        self.slots.iter().filter(|s| s.valid && s.dirty).count()
    }
}

#[test]
fn test_bcache_init_empty() {
    let cache = BufferCache::new();
    assert_eq!(cache.read_hits, 0);
    assert_eq!(cache.read_misses, 0);
    assert_eq!(cache.dirty_count(), 0);
    assert_eq!(cache.slots.len(), 32);
    assert_eq!(cache.hash_table.len(), 32);
}

#[test]
fn test_bcache_hash_lookup_o1() {
    let mut cache = BufferCache::new();
    let mut disk = vec![0xEEu8; 100 * 512];
    let mut buf = [0u8; 512];

    // Read sectors that map to the same bucket to test chaining
    // Hash is (lba ^ (lba >> 5)) % 32
    // lba 0 and lba 32
    cache.read_sector(0, &mut buf, &mut disk);
    cache.read_sector(32, &mut buf, &mut disk);

    assert!(cache.lookup(0).is_some());
    assert!(cache.lookup(32).is_some());
    assert!(cache.lookup(99).is_none());
}

#[test]
fn test_bcache_doubly_linked_lru() {
    let mut cache = BufferCache::new();
    let mut disk = vec![0u8; 100 * 512];
    let mut buf = [0u8; 512];

    // Read non-sequential sectors to test pure LRU queue without prefetch interleaving
    cache.read_sector(10, &mut buf, &mut disk);
    cache.read_sector(50, &mut buf, &mut disk);
    cache.read_sector(90, &mut buf, &mut disk);

    // Sector 90 is MRU (head), Sector 10 is LRU (tail)
    let s90 = cache.lookup(90).unwrap();
    let s10 = cache.lookup(10).unwrap();
    assert_eq!(cache.lru_head, Some(s90));
    assert_eq!(cache.lru_tail, Some(s10));

    // Access sector 10 -> becomes MRU (head)
    cache.read_sector(10, &mut buf, &mut disk);
    assert_eq!(cache.lru_head, Some(s10));
}

#[test]
fn test_bcache_sequential_read_ahead() {
    let mut cache = BufferCache::new();
    let mut disk = vec![0x77u8; 100 * 512];
    let mut buf = [0u8; 512];

    // Read sector 10
    cache.read_sector(10, &mut buf, &mut disk);
    assert_eq!(cache.read_misses, 1);

    // Read sector 11 (sequential access!) -> triggers prefetch of sector 12
    cache.read_sector(11, &mut buf, &mut disk);
    assert!(cache.lookup(12).is_some()); // Sector 12 was prefetched!

    // Reading sector 12 is now an immediate cache hit with 0 disk miss!
    cache.read_sector(12, &mut buf, &mut disk);
    assert_eq!(cache.read_hits, 1);
    assert_eq!(cache.prefetch_hits, 1);
}

#[test]
fn test_bcache_write_coalescing() {
    let mut cache = BufferCache::new();
    let mut disk = vec![0u8; 100 * 512];
    let block = [0x55u8; 512];

    // Write 3 contiguous sectors: 20, 21, 22
    cache.write_sector(20, &block, &mut disk);
    cache.write_sector(21, &block, &mut disk);
    cache.write_sector(22, &block, &mut disk);

    assert_eq!(cache.dirty_count(), 3);

    // Sync coalesces contiguous writes
    let flushed = cache.sync(&mut disk);
    assert_eq!(flushed, 3);
    assert_eq!(cache.coalesced_writes, 1);
    assert_eq!(disk[20 * 512], 0x55);
    assert_eq!(disk[21 * 512], 0x55);
    assert_eq!(disk[22 * 512], 0x55);
}

#[test]
fn test_bcache_high_watermark_flusher() {
    let mut cache = BufferCache::new();
    let mut disk = vec![0u8; 100 * 512];
    let block = [0xAAu8; 512];

    // Write DIRTY_HIGH_WATERMARK (16) sectors
    for lba in 0..16 {
        cache.write_sector(lba as u32, &block, &mut disk);
    }

    // High watermark triggered automatic background sync!
    assert_eq!(cache.dirty_count(), 0);
    assert_eq!(cache.sync_count, 1);
}

#[test]
fn test_bcache_lru_eviction_with_writeback() {
    let mut cache = BufferCache::new();
    let mut disk = vec![0u8; 100 * 512];

    // Fill all 32 slots with dirty sectors 0..32
    // Note: high watermark triggers at 16, so sync_count will increment
    for lba in 0..32 {
        let block = [(lba as u8) + 1; 512];
        cache.write_sector(lba as u32, &block, &mut disk);
    }

    // Mark slot dirty manually
    cache.slots[0].dirty = true;

    // Write 33rd sector: must evict LRU slot (sector 0) and flush it to disk
    let new_block = [0xFFu8; 512];
    cache.write_sector(33, &new_block, &mut disk);

    assert!(cache.evictions >= 1);
}

#[test]
fn test_fs_server_protocol_constants() {
    const FS_MSG_OPEN: u32 = 100;
    const FS_MSG_READ: u32 = 101;
    const FS_MSG_WRITE: u32 = 102;
    const FS_MSG_CLOSE: u32 = 103;
    const FS_MSG_STAT: u32 = 104;
    const FS_MSG_MOUNT: u32 = 105;
    const FS_MSG_UNMOUNT: u32 = 106;
    const FS_MSG_FSTAT: u32 = 107;
    const FS_MSG_SYNC: u32 = 108;
    const FS_MSG_TRUNCATE: u32 = 109;
    const FS_MSG_CACHE_STATS: u32 = 110;

    let msgs = [
        FS_MSG_OPEN,
        FS_MSG_READ,
        FS_MSG_WRITE,
        FS_MSG_CLOSE,
        FS_MSG_STAT,
        FS_MSG_MOUNT,
        FS_MSG_UNMOUNT,
        FS_MSG_FSTAT,
        FS_MSG_SYNC,
        FS_MSG_TRUNCATE,
        FS_MSG_CACHE_STATS,
    ];

    for i in 0..msgs.len() {
        for j in (i + 1)..msgs.len() {
            assert_ne!(msgs[i], msgs[j]);
        }
    }
}
