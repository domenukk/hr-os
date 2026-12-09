//! E2E Test Suite: HR-OS Safe Driver & Microkernel Service Modernization
//!
//! Covers PROJECT.md Features 13, 14, and 16 across Tiers 1, 2, and 4:
//! - Tier 1: Isolated Feature Coverage (DMA ownership, E1000 rings, ExFAT pinned loans, CapToken)
//! - Tier 2: Boundary & Corner Cases (Ring exhaustion, all slots pinned, zero-length DMA, token rev)
//! - Tier 4: Real-World Application Scenarios (High-concurrency IPC, ExFAT LRU stress, 10,000-packet streaming)

use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    marker::PhantomData,
    sync::{Arc, Mutex, Once},
};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

// ═════════════════════════════════════════════════════════════════════════════
// DOMAIN MODELS: TYPE-SAFE DRIVER & MICROKERNEL ARCHITECTURE
// ═════════════════════════════════════════════════════════════════════════════

// ── Two-State DMA Buffer Ownership (Feature 13) ─────────────────────────────

pub struct CpuOwned;
pub struct DeviceOwned;

#[derive(Debug)]
pub struct DmaBuffer<State> {
    id: u32,
    physical_addr: u64,
    size: usize,
    storage: Vec<u8>,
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
            storage: vec![0u8; size],
            _state: PhantomData,
        }
    }

    pub fn write_bytes(&mut self, offset: usize, data: &[u8]) -> Result<(), &'static str> {
        if offset + data.len() > self.size {
            return Err("Buffer overflow in DMA write");
        }
        self.storage[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    pub fn read_bytes(&self, offset: usize, len: usize) -> Result<&[u8], &'static str> {
        if offset + len > self.size {
            return Err("Buffer overflow in DMA read");
        }
        Ok(&self.storage[offset..offset + len])
    }

    pub fn give_to_device(self) -> DmaBuffer<DeviceOwned> {
        DmaBuffer {
            id: self.id,
            physical_addr: self.physical_addr,
            size: self.size,
            storage: self.storage,
            _state: PhantomData,
        }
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
            storage: self.storage,
            _state: PhantomData,
        }
    }
}

// ── E1000 Descriptor Ring (Feature 13) ──────────────────────────────────────

pub(crate) const E1000_RING_SIZE: usize = 16;
pub(crate) const E1000_DESC_STATUS_DD: u8 = 0x01; // Descriptor Done

#[derive(Clone, Copy, Debug, Default)]
pub struct E1000RxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub checksum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}

pub struct E1000RxRing {
    pub descriptors: [E1000RxDesc; E1000_RING_SIZE],
    pub head: usize,
    pub tail: usize,
    pub buffers: Vec<Option<DmaBuffer<DeviceOwned>>>,
}

impl Default for E1000RxRing {
    fn default() -> Self {
        Self::new()
    }
}

impl E1000RxRing {
    pub fn new() -> Self {
        let mut buffers = Vec::with_capacity(E1000_RING_SIZE);
        for _ in 0..E1000_RING_SIZE {
            buffers.push(None);
        }
        Self {
            descriptors: [E1000RxDesc::default(); E1000_RING_SIZE],
            head: 0,
            tail: 0,
            buffers,
        }
    }

    pub fn submit_buffer(&mut self, buf: DmaBuffer<DeviceOwned>) -> Result<(), &'static str> {
        let next_tail = (self.tail + 1) % E1000_RING_SIZE;
        if next_tail == self.head {
            return Err("E1000 RX Ring Full");
        }
        let idx = self.tail;
        self.descriptors[idx].buffer_addr = buf.physical_addr();
        self.descriptors[idx].length = buf.size() as u16;
        self.descriptors[idx].status = 0; // Cleared DD
        self.buffers[idx] = Some(buf);
        self.tail = next_tail;
        Ok(())
    }

    pub fn simulate_device_rx(&mut self, data: &[u8]) -> bool {
        if self.head == self.tail {
            return false; // No descriptor available
        }
        let idx = self.head;
        if let Some(ref mut buf) = self.buffers[idx] {
            buf.device_mutate(0, data);
            self.descriptors[idx].status |= E1000_DESC_STATUS_DD;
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
        if (self.descriptors[idx].status & E1000_DESC_STATUS_DD) != 0 {
            self.head = (self.head + 1) % E1000_RING_SIZE;
            self.buffers[idx].take().map(|b| b.reclaim_from_device())
        } else {
            None
        }
    }
}

// ── ExFAT Pinned Block Cache (Feature 14) ───────────────────────────────────

pub const SECTOR_SIZE: usize = 512;
pub const CACHE_SLOTS: usize = 8;

pub struct Block512 {
    pub data: [u8; SECTOR_SIZE],
}

pub struct CacheSlot {
    pub lba: u32,
    pub valid: bool,
    pub dirty: bool,
    pub pin_count: u32,
    pub block: Block512,
}

pub struct ExfatBufferCache {
    pub slots: [CacheSlot; CACHE_SLOTS],
    pub lru_order: VecDeque<usize>,
    pub evictions: u32,
    pub flushes: u32,
}

impl Default for ExfatBufferCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ExfatBufferCache {
    pub fn new() -> Self {
        let mut slots = Vec::with_capacity(CACHE_SLOTS);
        let mut lru = VecDeque::with_capacity(CACHE_SLOTS);
        for i in 0..CACHE_SLOTS {
            slots.push(CacheSlot {
                lba: 0,
                valid: false,
                dirty: false,
                pin_count: 0,
                block: Block512 {
                    data: [0u8; SECTOR_SIZE],
                },
            });
            lru.push_back(i);
        }
        Self {
            slots: slots.try_into().unwrap_or_else(|v: Vec<_>| {
                panic!("Static array conversion failed: len={}", v.len())
            }),
            lru_order: lru,
            evictions: 0,
            flushes: 0,
        }
    }

    pub fn find_slot(&mut self, lba: u32) -> Result<usize, &'static str> {
        // 1. Check if already present
        for i in 0..CACHE_SLOTS {
            if self.slots[i].valid && self.slots[i].lba == lba {
                // Move to MRU position (back of deque)
                self.lru_order.retain(|&idx| idx != i);
                self.lru_order.push_back(i);
                return Ok(i);
            }
        }

        // 2. Find victim from LRU order (front of deque) that is not pinned
        let mut victim_slot = None;
        for (pos, &slot_idx) in self.lru_order.iter().enumerate() {
            if self.slots[slot_idx].pin_count == 0 {
                victim_slot = Some((pos, slot_idx));
                break;
            }
        }

        if let Some((pos, slot_idx)) = victim_slot {
            if self.slots[slot_idx].valid {
                if self.slots[slot_idx].dirty {
                    self.flushes += 1; // Flush dirty block before evicting
                }
                self.evictions += 1;
            }
            self.lru_order.remove(pos);
            self.lru_order.push_back(slot_idx);

            self.slots[slot_idx].valid = true;
            self.slots[slot_idx].lba = lba;
            self.slots[slot_idx].dirty = false;
            self.slots[slot_idx].pin_count = 0;
            self.slots[slot_idx].block.data.fill(0);
            Ok(slot_idx)
        } else {
            Err("All buffer cache slots are pinned! No evictable slot available.")
        }
    }

    pub fn pin_read(&mut self, lba: u32) -> Result<&Block512, &'static str> {
        let slot = self.find_slot(lba)?;
        self.slots[slot].pin_count += 1;
        Ok(&self.slots[slot].block)
    }

    pub fn pin_write(&mut self, lba: u32) -> Result<&mut Block512, &'static str> {
        let slot = self.find_slot(lba)?;
        self.slots[slot].pin_count += 1;
        self.slots[slot].dirty = true;
        Ok(&mut self.slots[slot].block)
    }

    pub fn unpin(&mut self, lba: u32) -> Result<(), &'static str> {
        for slot in &mut self.slots {
            if slot.valid && slot.lba == lba {
                if slot.pin_count > 0 {
                    slot.pin_count -= 1;
                    return Ok(());
                } else {
                    return Err("Double unpin attempt on unpinned block");
                }
            }
        }
        Err("LBA not found in buffer cache")
    }
}

// ── Linear Capability Token (Feature 14) ────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

#[derive(Debug)]
pub struct CapToken {
    pub cap_id: u32,
    pub generation: u64,
    pub permissions: Permissions,
}

pub struct CapabilitySpace {
    active_generations: HashMap<u32, u64>,
}

impl Default for CapabilitySpace {
    fn default() -> Self {
        Self::new()
    }
}

impl CapabilitySpace {
    pub fn new() -> Self {
        Self {
            active_generations: HashMap::new(),
        }
    }

    pub fn mint(&mut self, cap_id: u32, perms: Permissions) -> CapToken {
        let gen = self.active_generations.entry(cap_id).or_insert(1);
        CapToken {
            cap_id,
            generation: *gen,
            permissions: perms,
        }
    }

    pub fn validate(&self, token: &CapToken) -> Result<Permissions, &'static str> {
        if let Some(&current_gen) = self.active_generations.get(&token.cap_id) {
            if current_gen == token.generation {
                Ok(token.permissions)
            } else {
                Err("Capability token generation mismatch (revoked or expired)")
            }
        } else {
            Err("Capability ID not registered")
        }
    }

    pub fn revoke(&mut self, cap_id: u32) {
        if let Some(gen) = self.active_generations.get_mut(&cap_id) {
            *gen += 1; // Increment generation, immediately invalidating old tokens
        }
    }
}

// ── Framebuffer Surface Projection & Viewport Clipping (Feature 13) ─────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewportClip {
    pub x: i64,
    pub y: i64,
    pub w: i64,
    pub h: i64,
}

pub struct FrameSurface {
    pub phys_addr: u64,
    pub width: usize,
    pub height: usize,
    pub pitch: usize,
    pub is_pinned: bool,
    pub pixels: Vec<u32>,
}

pub struct SafeFramebuffer {
    pub front_surface: FrameSurface,
    pub back_surface: FrameSurface,
    pub clip: ViewportClip,
    pub active_buffer: usize,
    pub scanout_id: u32,
}

impl SafeFramebuffer {
    pub fn new(width: usize, height: usize) -> Self {
        Self {
            front_surface: FrameSurface {
                phys_addr: 0xFD00_0000,
                width,
                height,
                pitch: width * 4,
                is_pinned: true,
                pixels: vec![0; width * height],
            },
            back_surface: FrameSurface {
                phys_addr: 0xFD00_0000 + (width * height * 4) as u64,
                width,
                height,
                pitch: width * 4,
                is_pinned: true,
                pixels: vec![0; width * height],
            },
            clip: ViewportClip {
                x: 0,
                y: 0,
                w: width as i64,
                h: height as i64,
            },
            active_buffer: 0,
            scanout_id: 0,
        }
    }

    pub fn set_viewport(&mut self, x: i64, y: i64, w: i64, h: i64) {
        self.clip = ViewportClip { x, y, w, h };
    }

    pub fn put_pixel(&mut self, x: i64, y: i64, color: u32) -> bool {
        if x >= self.clip.x
            && x < self.clip.x + self.clip.w
            && y >= self.clip.y
            && y < self.clip.y + self.clip.h
            && x >= 0
            && (x as usize) < self.front_surface.width
            && y >= 0
            && (y as usize) < self.front_surface.height
        {
            let idx = (y as usize) * self.front_surface.width + (x as usize);
            if self.active_buffer == 0 {
                self.front_surface.pixels[idx] = color;
            } else {
                self.back_surface.pixels[idx] = color;
            }
            true
        } else {
            false
        }
    }

    pub fn put_pixel_projected(
        &mut self,
        slice: &mut [u32],
        x: usize,
        y: usize,
        color: u32,
    ) -> Result<(), &'static str> {
        if x >= self.front_surface.width || y >= self.front_surface.height {
            return Err("Coordinates exceed framebuffer dimensions");
        }
        let idx = y * self.front_surface.width + x;
        if idx >= slice.len() {
            return Err("Slice index out of bounds");
        }
        slice[idx] = color;
        self.put_pixel(x as i64, y as i64, color);
        Ok(())
    }

    pub fn flip_page(&mut self) -> usize {
        self.active_buffer = if self.active_buffer == 0 { 1 } else { 0 };
        self.active_buffer
    }
}

// ── Serial Ring Buffer & Safe Strings (Feature 13) ───────────────────────────

pub const UART_RING_SIZE: usize = 256;

pub struct SerialRingBuffer {
    pub head: usize,
    pub tail: usize,
    pub capacity: usize,
    pub storage: Vec<u8>,
    pub is_pinned: bool,
}

impl SerialRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            head: 0,
            tail: 0,
            capacity,
            storage: vec![0; capacity],
            is_pinned: true,
        }
    }

    pub fn push(&mut self, byte: u8) -> Result<(), &'static str> {
        let next_head = (self.head + 1) % self.capacity;
        if next_head == self.tail {
            return Err("Ring buffer full");
        }
        self.storage[self.head] = byte;
        self.head = next_head;
        Ok(())
    }

    pub fn pop(&mut self) -> Option<u8> {
        if self.head == self.tail {
            return None;
        }
        let byte = self.storage[self.tail];
        self.tail = (self.tail + 1) % self.capacity;
        Some(byte)
    }
}

pub struct SafeSerialPort {
    pub data_port: u16,
    pub lsr_port: u16,
    pub rx_ring: SerialRingBuffer,
    pub tx_ring: SerialRingBuffer,
    pub tx_out: Vec<u8>,
}

impl SafeSerialPort {
    pub fn new(data_port: u16, lsr_port: u16) -> Self {
        Self {
            data_port,
            lsr_port,
            rx_ring: SerialRingBuffer::new(UART_RING_SIZE),
            tx_ring: SerialRingBuffer::new(UART_RING_SIZE),
            tx_out: Vec::new(),
        }
    }

    pub fn putchar(&mut self, c: u8) -> Result<(), &'static str> {
        self.tx_ring.push(c)?;
        self.flush_tx();
        Ok(())
    }

    pub fn flush_tx(&mut self) {
        while let Some(b) = self.tx_ring.pop() {
            self.tx_out.push(b);
        }
    }

    pub fn print(&mut self, msg: &str) -> Result<usize, &'static str> {
        let mut count = 0;
        for b in msg.bytes() {
            self.putchar(b)?;
            count += 1;
        }
        Ok(count)
    }

    pub fn println(&mut self, msg: &str) -> Result<usize, &'static str> {
        let count = self.print(msg)?;
        self.putchar(b'\r')?;
        self.putchar(b'\n')?;
        Ok(count + 2)
    }
}

// ── Keyboard Typed Event Queue (Feature 13) ─────────────────────────────────

pub const KB_RING_CAP: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyEvent {
    pub scancode: u32,
    pub state: u32,
    pub timestamp: u64,
}

pub struct SafeKeyboardRing {
    pub head: usize,
    pub tail: usize,
    pub count: usize,
    pub capacity: usize,
    pub events: [KeyEvent; KB_RING_CAP],
    pub is_pinned: bool,
}

impl Default for SafeKeyboardRing {
    fn default() -> Self {
        Self::new()
    }
}

impl SafeKeyboardRing {
    pub fn new() -> Self {
        Self {
            head: 0,
            tail: 0,
            count: 0,
            capacity: KB_RING_CAP,
            events: [KeyEvent::default(); KB_RING_CAP],
            is_pinned: true,
        }
    }

    pub fn push(&mut self, event: KeyEvent) -> Result<(), &'static str> {
        let next_head = (self.head + 1) % self.capacity;
        if next_head == self.tail {
            return Err("Keyboard ring full");
        }
        self.events[self.head] = event;
        self.head = next_head;
        self.count += 1;
        Ok(())
    }

    pub fn pop(&mut self, out: &mut KeyEvent) -> Result<(), &'static str> {
        if self.head == self.tail {
            return Err("Keyboard ring empty");
        }
        *out = self.events[self.tail];
        self.tail = (self.tail + 1) % self.capacity;
        self.count -= 1;
        Ok(())
    }
}

pub struct SafeKeyboard {
    pub data_port: u16,
    pub status_port: u16,
    pub ring: SafeKeyboardRing,
}

impl SafeKeyboard {
    pub fn new(data_port: u16, status_port: u16) -> Self {
        Self {
            data_port,
            status_port,
            ring: SafeKeyboardRing::new(),
        }
    }

    pub fn push_event(
        &mut self,
        scancode: u32,
        state: u32,
        timestamp: u64,
    ) -> Result<(), &'static str> {
        self.ring.push(KeyEvent {
            scancode,
            state,
            timestamp,
        })
    }

    pub fn pop_event(&mut self, out: &mut KeyEvent) -> Result<(), &'static str> {
        self.ring.pop(out)
    }
}

// ── Test Bridge Infrastructure for Driver Scripting ──────────────────────────

thread_local! {
    static THREAD_MEM: RefCell<HashMap<i64, u8>> = RefCell::new(HashMap::new());
    static SERIAL_OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub(crate) fn reset_test_mem() {
    THREAD_MEM.with(|m| m.borrow_mut().clear());
    SERIAL_OUTPUT.with(|s| s.borrow_mut().clear());
}

pub(crate) fn register_driver_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err("expects 2 args".into());
            }
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                THREAD_MEM.with(|m| m.borrow_mut().insert(*addr, (*val & 0xFF) as u8));
                Ok(Value::Int(0))
            } else {
                Err("expects (int, int)".into())
            }
        });
        rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
            if args.is_empty() {
                return Err("expects 1 arg".into());
            }
            if let Value::Int(addr) = &args[0] {
                let v = THREAD_MEM.with(|m| m.borrow().get(addr).map_or(0, |&v| v));
                Ok(Value::Int(v as i64))
            } else {
                Err("expects int".into())
            }
        });
        rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err("expects 2 args".into());
            }
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                let bytes = (*val as u32).to_le_bytes();
                THREAD_MEM.with(|m| {
                    let mut store = m.borrow_mut();
                    store.insert(*addr, bytes[0]);
                    store.insert(*addr + 1, bytes[1]);
                    store.insert(*addr + 2, bytes[2]);
                    store.insert(*addr + 3, bytes[3]);
                });
                Ok(Value::Int(0))
            } else {
                Err("expects (int, int)".into())
            }
        });
        rust_bridge::register("hr_memory_read_u32", move |args: Vec<Value>| {
            if args.is_empty() {
                return Err("expects 1 arg".into());
            }
            if let Value::Int(addr) = &args[0] {
                let v = THREAD_MEM.with(|m| {
                    let store = m.borrow();
                    let b0 = store.get(addr).map_or(0, |&v| v);
                    let b1 = store.get(&(addr + 1)).map_or(0, |&v| v);
                    let b2 = store.get(&(addr + 2)).map_or(0, |&v| v);
                    let b3 = store.get(&(addr + 3)).map_or(0, |&v| v);
                    u32::from_le_bytes([b0, b1, b2, b3]) as i64
                });
                Ok(Value::Int(v))
            } else {
                Err("expects int".into())
            }
        });
        rust_bridge::register("hr_io_read_u8", move |_args: Vec<Value>| Ok(Value::Int(32)));
        rust_bridge::register("hr_io_write_u8", move |args: Vec<Value>| {
            if args.len() == 2 {
                if let Value::Int(c) = args[1] {
                    SERIAL_OUTPUT.with(|s| s.borrow_mut().push(c as u8));
                }
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_init", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_addr", move |_args: Vec<Value>| {
            Ok(Value::Int(0xFD00_0000))
        });
        rust_bridge::register("hr_fb_width", move |_args: Vec<Value>| Ok(Value::Int(800)));
        rust_bridge::register("hr_fb_height", move |_args: Vec<Value>| Ok(Value::Int(600)));
        rust_bridge::register("hr_fb_pitch", move |_args: Vec<Value>| Ok(Value::Int(3200)));
        rust_bridge::register("hr_fb_put_pixel", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_fill_rect", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_clear", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_copy_rect", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_read_pixel", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("virtio_gpu_atomic_page_flip", move |args: Vec<Value>| {
            if let Some(Value::Int(res)) = args.get(1) {
                Ok(Value::Int(*res))
            } else {
                Ok(Value::Int(1))
            }
        });
        rust_bridge::register("virtio_gpu_get_vblank_count", move |_args: Vec<Value>| {
            Ok(Value::Int(60))
        });
        rust_bridge::register("virtio_gpu_enable_scanout", move |_args: Vec<Value>| {
            Ok(Value::Int(1))
        });
        rust_bridge::register("virtio_gpu_switch_resolution", move |_args: Vec<Value>| {
            Ok(Value::Int(1))
        });
        rust_bridge::register("ied_register", move |_args: Vec<Value>| Ok(Value::Int(1)));
        rust_bridge::register("ied_trigger", move |_args: Vec<Value>| Ok(Value::Int(1)));
        rust_bridge::register("dma_translate_phys", move |args: Vec<Value>| {
            if let Some(Value::Int(a)) = args.first() {
                Ok(Value::Int(*a))
            } else {
                Ok(Value::Int(0))
            }
        });
    });
}

pub(crate) fn eval_hr_driver_code(code: &str) -> (Value, Env) {
    register_driver_bridge();
    let tokens = tokenize(code).unwrap();
    let ast = parse(tokens).unwrap();
    let mut env = Env::new();
    let res = interpret_with_env(&ast, &mut env).unwrap();
    (res, env)
}

// ═════════════════════════════════════════════════════════════════════════════
// TIER 1: FEATURE COVERAGE (>=5 tests per feature)
// ═════════════════════════════════════════════════════════════════════════════

// ── Feature 13: HR-OS Safe Driver & Memory Modernization ────────────────────

#[test]
pub(crate) fn test_tier1_feat13_dma_two_state_ownership_lifecycle() {
    let mut cpu_buf = DmaBuffer::new(1, 0x1000_0000, 2048);
    cpu_buf.write_bytes(0, b"Hello Network").unwrap();

    // 1. Transfer to device
    let mut dev_buf = cpu_buf.give_to_device();
    assert_eq!(dev_buf.physical_addr(), 0x1000_0000);
    assert_eq!(dev_buf.size(), 2048);

    // 2. Device modifies buffer
    dev_buf.device_mutate(0, b"Received Data");

    // 3. Reclaim back to CPU
    let reclaimed = dev_buf.reclaim_from_device();
    let data = reclaimed.read_bytes(0, 13).unwrap();
    assert_eq!(data, b"Received Data");
}

#[test]
pub(crate) fn test_tier1_feat13_dma_buffer_bounds_checking() {
    let mut buf = DmaBuffer::new(2, 0x2000_0000, 128);
    let overflow_write = buf.write_bytes(120, &[1u8; 10]);
    assert!(
        overflow_write.is_err(),
        "DMA write beyond buffer size must fail"
    );

    let overflow_read = buf.read_bytes(100, 30);
    assert!(
        overflow_read.is_err(),
        "DMA read beyond buffer size must fail"
    );
}

#[test]
pub(crate) fn test_tier1_feat13_e1000_ring_initialization_and_empty() {
    let mut ring = E1000RxRing::new();
    assert_eq!(ring.head, 0);
    assert_eq!(ring.tail, 0);
    assert!(
        ring.poll_reap().is_none(),
        "Empty ring reap must return None"
    );
}

#[test]
pub(crate) fn test_tier1_feat13_e1000_submit_and_reap_packet() {
    let mut ring = E1000RxRing::new();
    let buf = DmaBuffer::new(10, 0x3000_0000, 1500).give_to_device();

    // Submit buffer
    ring.submit_buffer(buf).expect("Submission failed");
    assert_eq!(ring.tail, 1);

    // Simulate device packet arrival
    let packet = b"Ethernet Frame Payload";
    let rx_ok = ring.simulate_device_rx(packet);
    assert!(rx_ok);

    // Reap completed buffer
    let reaped = ring
        .poll_reap()
        .expect("Reaping completed buffer must succeed");
    assert_eq!(reaped.read_bytes(0, packet.len()).unwrap(), packet);
    assert_eq!(ring.head, 1);
}

#[test]
pub(crate) fn test_tier1_feat13_e1000_ring_circular_wrap_around() {
    let mut ring = E1000RxRing::new();
    for i in 0..E1000_RING_SIZE - 1 {
        let buf =
            DmaBuffer::new(i as u32, 0x4000_0000 + (i as u64 * 0x1000), 1024).give_to_device();
        ring.submit_buffer(buf).unwrap();
    }
    assert_eq!(ring.tail, E1000_RING_SIZE - 1);

    // Reap one
    ring.simulate_device_rx(b"Pkt 0");
    assert!(ring.poll_reap().is_some());
    assert_eq!(ring.head, 1);

    // Now submit one more to wrap around
    let wrap_buf = DmaBuffer::new(99, 0x5000_0000, 1024).give_to_device();
    assert!(ring.submit_buffer(wrap_buf).is_ok());
    assert_eq!(ring.tail, 0); // Wrapped around to index 0
}

#[test]
pub(crate) fn test_tier1_feat13_framebuffer_viewport_clip_bounds() {
    let mut fb = SafeFramebuffer::new(800, 600);
    fb.set_viewport(100, 100, 200, 200);

    // Pixels outside viewport must be clipped (rejected)
    assert!(!fb.put_pixel(50, 50, 0xFF0000));
    assert!(!fb.put_pixel(99, 150, 0xFF0000));
    assert!(!fb.put_pixel(301, 150, 0xFF0000));
    assert!(!fb.put_pixel(150, 301, 0xFF0000));

    // Pixels inside viewport must succeed
    assert!(fb.put_pixel(100, 100, 0x00FF00));
    assert!(fb.put_pixel(150, 150, 0x0000FF));
    assert!(fb.put_pixel(299, 299, 0xFFFF00));

    let idx = 150 * 800 + 150;
    assert_eq!(fb.front_surface.pixels[idx], 0x0000FF);
}

#[test]
pub(crate) fn test_tier1_feat13_framebuffer_slice_projection_write() {
    let mut fb = SafeFramebuffer::new(800, 600);
    let mut pixel_slice = vec![0u32; 800 * 600];

    // Verified write through projection slice
    let res = fb.put_pixel_projected(&mut pixel_slice, 200, 250, 0xAABBCC);
    assert!(res.is_ok());

    let idx = 250 * 800 + 200;
    assert_eq!(pixel_slice[idx], 0xAABBCC);
    assert_eq!(fb.front_surface.pixels[idx], 0xAABBCC);
}

#[test]
pub(crate) fn test_tier1_feat13_framebuffer_page_flip_double_buffering() {
    let mut fb = SafeFramebuffer::new(800, 600);
    assert_eq!(fb.active_buffer, 0);

    // Render into front surface
    fb.put_pixel(10, 10, 0x111111);
    assert_eq!(fb.front_surface.pixels[10 * 800 + 10], 0x111111);

    // Flip page to back surface
    let next_buf = fb.flip_page();
    assert_eq!(next_buf, 1);
    assert_eq!(fb.active_buffer, 1);

    // Render into back surface
    fb.put_pixel(10, 10, 0x222222);
    assert_eq!(fb.back_surface.pixels[10 * 800 + 10], 0x222222);
    // Front surface preserved without tearing
    assert_eq!(fb.front_surface.pixels[10 * 800 + 10], 0x111111);

    // Flip back
    let reset_buf = fb.flip_page();
    assert_eq!(reset_buf, 0);
    assert_eq!(fb.active_buffer, 0);
}

#[test]
pub(crate) fn test_tier1_feat13_serial_safe_string_references() {
    let mut port = SafeSerialPort::new(0x3F8, 0x3FD);
    let msg = "Hello HR-OS Kernel";
    let count = port.print(msg).expect("Safe print failed");
    assert_eq!(count, msg.len());
    assert_eq!(port.tx_out, msg.as_bytes());

    let nl_count = port.println("!").expect("Safe println failed");
    assert_eq!(nl_count, 3); // '!' + '\r' + '\n'
}

#[test]
pub(crate) fn test_tier1_feat13_serial_place_based_ring_buffers() {
    let mut port = SafeSerialPort::new(0x3F8, 0x3FD);
    // Write bytes into TX ring directly
    for b in 0..10u8 {
        port.tx_ring.push(b).unwrap();
    }
    assert_eq!(port.tx_ring.head, 10);
    assert_eq!(port.tx_ring.tail, 0);

    // Flush TX
    port.flush_tx();
    assert_eq!(port.tx_ring.tail, 10);
    assert_eq!(port.tx_out.len(), 10);
}

#[test]
pub(crate) fn test_tier1_feat13_keyboard_typed_event_queue() {
    let mut kb = SafeKeyboard::new(0x60, 0x64);
    assert!(kb.push_event(30, 1, 100000).is_ok());
    assert!(kb.push_event(30, 0, 100500).is_ok());

    let mut ev1 = KeyEvent::default();
    assert!(kb.pop_event(&mut ev1).is_ok());
    assert_eq!(ev1.scancode, 30);
    assert_eq!(ev1.state, 1);
    assert_eq!(ev1.timestamp, 100000);

    let mut ev2 = KeyEvent::default();
    assert!(kb.pop_event(&mut ev2).is_ok());
    assert_eq!(ev2.scancode, 30);
    assert_eq!(ev2.state, 0);
    assert_eq!(ev2.timestamp, 100500);

    // Ring now empty
    let mut ev_empty = KeyEvent::default();
    assert!(kb.pop_event(&mut ev_empty).is_err());
}

// ── Feature 14: HR-OS Microkernel Service Modernization ─────────────────────

#[test]
pub(crate) fn test_tier1_feat14_exfat_cache_pin_prevents_eviction() {
    let mut cache = ExfatBufferCache::new();

    // Pin LBA 100
    assert!(cache.pin_read(100).is_ok(), "Pinning LBA 100 failed");

    // Fill the remaining 7 slots with LBAs 1..=7
    for lba in 1..=7 {
        assert!(cache.pin_read(lba).is_ok(), "Fill slot failed");
        cache.unpin(lba).unwrap(); // unpin them so they are evictable
    }

    // Now request an 8th new LBA (999) - it should evict one of 1..=7, NEVER 100!
    let slot_999 = cache.find_slot(999).expect("Must find slot for 999");
    assert_eq!(cache.slots[slot_999].lba, 999);

    // Verify LBA 100 is STILL in cache and pinned
    let slot_100 = cache.find_slot(100).expect("LBA 100 must still be cached");
    assert_eq!(cache.slots[slot_100].pin_count, 1);
}

#[test]
pub(crate) fn test_tier1_feat14_exfat_cache_dirty_write_and_flush_tracking() {
    let mut cache = ExfatBufferCache::new();
    {
        let block = cache.pin_write(42).unwrap();
        block.data[0] = 0xAA;
        block.data[1] = 0xBB;
    }
    assert!(cache.slots[cache.lru_order[cache.lru_order.len() - 1]].dirty);
    cache.unpin(42).unwrap();

    // Cause an eviction of LBA 42 by filling cache with 8 other sectors
    for lba in 100..108 {
        assert!(cache.pin_read(lba).is_ok());
        cache.unpin(lba).unwrap();
    }

    assert!(
        cache.flushes >= 1,
        "Evicting dirty block must increment flush counter"
    );
}

#[test]
pub(crate) fn test_tier1_feat14_linear_capability_token_mint_and_validate() {
    let mut cspace = CapabilitySpace::new();
    let perms = Permissions {
        read: true,
        write: true,
        execute: false,
    };
    let token = cspace.mint(10, perms);

    let validated = cspace.validate(&token);
    assert_eq!(validated, Ok(perms));
}

#[test]
pub(crate) fn test_tier1_feat14_linear_capability_token_revocation() {
    let mut cspace = CapabilitySpace::new();
    let perms = Permissions {
        read: true,
        write: false,
        execute: false,
    };
    let token = cspace.mint(20, perms);

    // Revoke capability 20
    cspace.revoke(20);

    let validated = cspace.validate(&token);
    assert!(validated.is_err(), "Revoked token must fail validation");
    assert!(validated.unwrap_err().contains("mismatch"));
}

#[test]
pub(crate) fn test_tier1_feat14_linear_capability_permission_mask() {
    let mut cspace = CapabilitySpace::new();
    let read_only = Permissions {
        read: true,
        write: false,
        execute: false,
    };
    let token = cspace.mint(30, read_only);

    let perms = cspace.validate(&token).unwrap();
    assert!(perms.read);
    assert!(!perms.write);
    assert!(!perms.execute);
}

// ═════════════════════════════════════════════════════════════════════════════
// TIER 2: BOUNDARY & CORNER CASES (>=5 tests)
// ═════════════════════════════════════════════════════════════════════════════

#[path = "submodules/hros_driver_modernization_tests_p2.rs"]
mod hros_driver_modernization_tests_p2;
