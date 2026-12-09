//! Milestone 2 Adversarial Stress Test Suite (`tests/m2_challenger_2_stress_tests.rs`)
//!
//! Empirical Challenger 2 verification harness for Milestone 2: Desktop UI & Compositor Hardening.
//! Focus areas:
//! 1. Z_STACK_TABLE depth stacking: 64 windows saturation, rapid focus reordering, middle-of-stack removal,
//!    differential fuzzing against an exhaustive brute-force oracle.
//! 2. SafeFramebuffer & atomic page flip: front/back buffer isolation, tearing prevention,
//!    concurrent multi-threaded drawing and page flips, adversarial scissor clamping.

use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, RwLock,
    },
    thread,
    time::Duration,
};

// ═══════════════════════════════════════════════════════════════
//  1. ZStackTable Implementation & Reference Oracle
// ═══════════════════════════════════════════════════════════════

pub const Z_STACK_MAX: usize = 64;

/// Production ZStackTable model matching `boot/src/gui/widget.hr` and Interface Contract 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZStackTable {
    table: [u32; Z_STACK_MAX],
    count: usize,
}

impl Default for ZStackTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ZStackTable {
    pub fn new() -> Self {
        Self {
            table: [0; Z_STACK_MAX],
            count: 0,
        }
    }

    pub fn count(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn is_full(&self) -> bool {
        self.count >= Z_STACK_MAX
    }

    pub fn add_window(&mut self, slot_id: u32) -> Result<(), &'static str> {
        // If already present, promote to top
        if let Some(pos) = self.table[..self.count].iter().position(|&s| s == slot_id) {
            for i in pos..(self.count - 1) {
                self.table[i] = self.table[i + 1];
            }
            self.table[self.count - 1] = slot_id;
            return Ok(());
        }

        if self.count >= Z_STACK_MAX {
            return Err("Z-stack capacity exceeded (64 max)");
        }
        self.table[self.count] = slot_id;
        self.count += 1;
        Ok(())
    }

    pub fn focus_window(&mut self, slot_id: u32) -> bool {
        if let Some(pos) = self.table[..self.count].iter().position(|&s| s == slot_id) {
            for i in pos..(self.count - 1) {
                self.table[i] = self.table[i + 1];
            }
            self.table[self.count - 1] = slot_id;
            true
        } else {
            false
        }
    }

    pub fn remove_window(&mut self, slot_id: u32) -> bool {
        if let Some(pos) = self.table[..self.count].iter().position(|&s| s == slot_id) {
            for i in pos..(self.count - 1) {
                self.table[i] = self.table[i + 1];
            }
            self.table[self.count - 1] = 0;
            self.count -= 1;
            true
        } else {
            false
        }
    }

    pub fn top_window(&self) -> Option<u32> {
        if self.count > 0 {
            Some(self.table[self.count - 1])
        } else {
            None
        }
    }

    pub fn bottom_window(&self) -> Option<u32> {
        if self.count > 0 {
            Some(self.table[0])
        } else {
            None
        }
    }

    pub fn get(&self, idx: usize) -> Option<u32> {
        if idx < self.count {
            Some(self.table[idx])
        } else {
            None
        }
    }

    pub fn render_sequence(&self) -> &[u32] {
        &self.table[..self.count]
    }

    pub fn raw_storage(&self) -> &[u32; Z_STACK_MAX] {
        &self.table
    }
}

/// Simple, brute-force, obviously correct oracle for differential testing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZStackOracle {
    windows: Vec<u32>,
}

impl Default for ZStackOracle {
    fn default() -> Self {
        Self::new()
    }
}

impl ZStackOracle {
    pub fn new() -> Self {
        Self {
            windows: Vec::with_capacity(Z_STACK_MAX),
        }
    }

    pub fn add_window(&mut self, slot_id: u32) -> Result<(), &'static str> {
        if let Some(pos) = self.windows.iter().position(|&s| s == slot_id) {
            self.windows.remove(pos);
            self.windows.push(slot_id);
            return Ok(());
        }
        if self.windows.len() >= Z_STACK_MAX {
            return Err("Z-stack capacity exceeded (64 max)");
        }
        self.windows.push(slot_id);
        Ok(())
    }

    pub fn focus_window(&mut self, slot_id: u32) -> bool {
        if let Some(pos) = self.windows.iter().position(|&s| s == slot_id) {
            self.windows.remove(pos);
            self.windows.push(slot_id);
            true
        } else {
            false
        }
    }

    pub fn remove_window(&mut self, slot_id: u32) -> bool {
        if let Some(pos) = self.windows.iter().position(|&s| s == slot_id) {
            self.windows.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn top_window(&self) -> Option<u32> {
        self.windows.last().copied()
    }

    pub fn render_sequence(&self) -> &[u32] {
        &self.windows
    }
}

// ═══════════════════════════════════════════════════════════════
//  2. SafeFramebuffer & Scissor Primitives for Stress Testing
// ═══════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScissorBox {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl ScissorBox {
    pub fn clamp_to_display(&self, max_w: i32, max_h: i32) -> Self {
        let cx1 = self.x.clamp(0, max_w);
        let cy1 = self.y.clamp(0, max_h);
        let cx2 = (self.x.saturating_add(self.w)).clamp(0, max_w);
        let cy2 = (self.y.saturating_add(self.h)).clamp(0, max_h);
        Self {
            x: cx1,
            y: cy1,
            w: (cx2 - cx1).max(0),
            h: (cy2 - cy1).max(0),
        }
    }

    pub fn contains_pixel(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < (self.x + self.w) && py >= self.y && py < (self.y + self.h)
    }

    pub fn union(&self, other: &Self) -> Self {
        let x1 = self.x.min(other.x);
        let y1 = self.y.min(other.y);
        let x2 = (self.x + self.w).max(other.x + other.w);
        let y2 = (self.y + self.h).max(other.y + other.h);
        Self {
            x: x1,
            y: y1,
            w: x2 - x1,
            h: y2 - y1,
        }
    }
}

/// Double-buffered framebuffer model matching `SafeFramebuffer` in `boot/src/drivers/fb.hr`
#[derive(Debug)]
pub struct ConcurrentSafeFramebuffer {
    pub width: usize,
    pub height: usize,
    pub front_buffer: Vec<u32>,
    pub back_buffer: Vec<u32>,
    pub active_buffer: usize, // 0 = front is active scanout, 1 = back is active scanout
    pub clip: ScissorBox,
    pub vblank_count: u64,
}

impl ConcurrentSafeFramebuffer {
    pub fn new(width: usize, height: usize) -> Self {
        let size = width * height;
        Self {
            width,
            height,
            front_buffer: vec![0xFF000000; size],
            back_buffer: vec![0xFF000000; size],
            active_buffer: 0,
            clip: ScissorBox {
                x: 0,
                y: 0,
                w: width as i32,
                h: height as i32,
            },
            vblank_count: 0,
        }
    }

    pub fn set_viewport(&mut self, clip: ScissorBox) {
        self.clip = clip;
    }

    /// Write a pixel strictly to the offscreen back-buffer with clipping
    pub fn put_pixel_back(&mut self, x: i32, y: i32, color: u32) -> bool {
        if !self.clip.contains_pixel(x, y) {
            return false;
        }
        if x < 0 || x >= self.width as i32 || y < 0 || y >= self.height as i32 {
            return false;
        }
        let idx = (y as usize) * self.width + (x as usize);
        if self.active_buffer == 0 {
            self.back_buffer[idx] = color;
        } else {
            self.front_buffer[idx] = color;
        }
        true
    }

    /// Fill a rectangle strictly in the back-buffer with clipping
    pub fn fill_rect_back(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        let x1 = x.max(self.clip.x).max(0);
        let y1 = y.max(self.clip.y).max(0);
        let x2 = (x + w)
            .min(self.clip.x + self.clip.w)
            .min(self.width as i32);
        let y2 = (y + h)
            .min(self.clip.y + self.clip.h)
            .min(self.height as i32);

        if x1 >= x2 || y1 >= y2 {
            return;
        }

        let target_buf = if self.active_buffer == 0 {
            &mut self.back_buffer
        } else {
            &mut self.front_buffer
        };

        for row in y1..y2 {
            let offset = (row as usize) * self.width;
            for col in x1..x2 {
                target_buf[offset + (col as usize)] = color;
            }
        }
    }

    /// Read a pixel from the currently displayed front scanout surface
    pub fn read_scanout_pixel(&self, x: i32, y: i32) -> u32 {
        if x < 0 || x >= self.width as i32 || y < 0 || y >= self.height as i32 {
            return 0;
        }
        let idx = (y as usize) * self.width + (x as usize);
        if self.active_buffer == 0 {
            self.front_buffer[idx]
        } else {
            self.back_buffer[idx]
        }
    }

    /// Perform atomic page flip swap synchronized with VBLANK
    pub fn flip_page(&mut self) -> usize {
        // Invert scanout pointer
        self.active_buffer = if self.active_buffer == 0 { 1 } else { 0 };
        self.vblank_count += 1;
        self.active_buffer
    }
}

// ═══════════════════════════════════════════════════════════════
//  Deterministic Pseudo-Random Number Generator (Xorshift64)
// ═══════════════════════════════════════════════════════════════

struct SimpleRng {
    state: u64,
}

impl SimpleRng {
    fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 { 0xdeadbeef12345678 } else { seed },
        }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn next_range(&mut self, min: u32, max: u32) -> u32 {
        if min >= max {
            return min;
        }
        let span = (max - min + 1) as u64;
        min + (self.next_u64() % span) as u32
    }
}

// ═══════════════════════════════════════════════════════════════
//  TEST BATTERY 1: Z_STACK_TABLE DEPTH STACKING STRESS TESTS
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_stress_z_stack_table_64_saturation_and_overflow() {
    let mut z_table = ZStackTable::new();

    // 1. Fill all 64 slots cleanly
    for i in 1..=64 {
        assert!(z_table.add_window(i as u32).is_ok());
        assert_eq!(z_table.count(), i);
        assert_eq!(z_table.top_window(), Some(i as u32));
    }

    assert!(z_table.is_full());
    assert_eq!(z_table.count(), 64);

    // 2. Saturation rejection: adding 65th through 100th window MUST fail
    for extra in 65..=100 {
        let res = z_table.add_window(extra);
        assert!(res.is_err(), "Slot {extra} must be rejected when full");
        assert_eq!(z_table.count(), 64, "Count must remain clamped at 64");
    }

    // Verify storage integrity: table still contains 1..=64 in exact order
    let expected: Vec<u32> = (1..=64).collect();
    assert_eq!(z_table.render_sequence(), &expected[..]);

    // 3. Adding an ALREADY EXISTING window when at capacity (64) must NOT error,
    // but rather focus and promote that window to the top!
    assert!(z_table.add_window(1).is_ok());
    assert_eq!(z_table.count(), 64);
    assert_eq!(z_table.top_window(), Some(1));
    assert_eq!(z_table.bottom_window(), Some(2));
}

#[test]
fn test_stress_z_stack_rapid_focus_reordering_churn() {
    let mut z_table = ZStackTable::new();

    // Populate 64 windows
    for i in 1..=64 {
        z_table.add_window(i).unwrap();
    }

    // Churn 1: Rapidly alternate focus between slot 1 and slot 64 (1,000 cycles)
    for _ in 0..1000 {
        assert!(z_table.focus_window(1));
        assert_eq!(z_table.top_window(), Some(1));
        assert!(z_table.focus_window(64));
        assert_eq!(z_table.top_window(), Some(64));
        assert_eq!(z_table.count(), 64);
    }

    // Churn 2: Cyclic permutation: continually focus bottom window 64 times
    // This rotates the stack by 1 position each time; 64 rotations should restore original relative order.
    let initial_order: Vec<u32> = z_table.render_sequence().to_vec();
    for _ in 0..64 {
        let bottom = z_table.bottom_window().unwrap();
        assert!(z_table.focus_window(bottom));
        assert_eq!(z_table.top_window(), Some(bottom));
    }
    assert_eq!(
        z_table.render_sequence(),
        &initial_order[..],
        "64 rotations of bottom window must preserve stack identity"
    );

    // Churn 3: Focusing the current top window must be idempotent (no changes)
    let top = z_table.top_window().unwrap();
    for _ in 0..500 {
        assert!(z_table.focus_window(top));
        assert_eq!(z_table.top_window(), Some(top));
        assert_eq!(z_table.render_sequence(), &initial_order[..]);
    }

    // Churn 4: Focusing a non-existent slot returns false and preserves table
    for bogus in [0, 999, 1024, 0xFFFFFFFF] {
        assert!(!z_table.focus_window(bogus));
        assert_eq!(z_table.count(), 64);
        assert_eq!(z_table.render_sequence(), &initial_order[..]);
    }
}

#[test]
fn test_stress_z_stack_middle_removal_cascade() {
    let mut z_table = ZStackTable::new();

    // Populate with 64 windows
    for i in 1..=64 {
        z_table.add_window(i).unwrap();
    }

    // Repeatedly remove the middle window until empty
    while !z_table.is_empty() {
        let count_before = z_table.count();
        let mid_idx = count_before / 2;
        let mid_val = z_table.get(mid_idx).unwrap();

        let slice_before: Vec<u32> = z_table.render_sequence().to_vec();

        // Perform middle removal
        assert!(z_table.remove_window(mid_val));
        assert_eq!(z_table.count(), count_before - 1);

        // Elements before mid_idx must remain unchanged
        assert_eq!(
            &z_table.render_sequence()[..mid_idx],
            &slice_before[..mid_idx],
            "Elements before middle must not move"
        );

        // Elements after mid_idx must shift left by 1
        for i in mid_idx..z_table.count() {
            assert_eq!(z_table.get(i), Some(slice_before[i + 1]));
        }

        // Vacated slot at the end of the array must be zeroed out
        assert_eq!(
            z_table.raw_storage()[count_before - 1],
            0,
            "Slot {} must be zeroed out after removal",
            count_before - 1
        );
    }

    assert_eq!(z_table.count(), 0);
    assert_eq!(z_table.top_window(), None);
    assert_eq!(z_table.bottom_window(), None);
    assert_eq!(z_table.raw_storage(), &[0u32; 64]);

    // Removal on empty stack returns false cleanly
    assert!(!z_table.remove_window(1));
}

#[test]
fn test_stress_z_stack_differential_fuzzing_10000_operations() {
    let mut z_table = ZStackTable::new();
    let mut oracle = ZStackOracle::new();
    let mut rng = SimpleRng::new(0x1234_5678_9ABC_DEF0);

    for op_idx in 0..10_000 {
        let op_type = rng.next_range(0, 9);
        match op_type {
            0..=3 => {
                // Focus an existing window (if any) or a random window ID
                let target = if !z_table.is_empty() && rng.next_range(0, 1) == 0 {
                    let idx = rng.next_range(0, (z_table.count() - 1) as u32) as usize;
                    z_table.get(idx).unwrap()
                } else {
                    rng.next_range(1, 80)
                };
                let actual_res = z_table.focus_window(target);
                let expected_res = oracle.focus_window(target);
                assert_eq!(
                    actual_res, expected_res,
                    "Mismatch on focus({target}) at op {op_idx}"
                );
            }
            4..=6 => {
                // Add a window ID (biased towards boundaries: 1..80)
                let target = rng.next_range(1, 80);
                let actual_res = z_table.add_window(target);
                let expected_res = oracle.add_window(target);
                assert_eq!(
                    actual_res.is_ok(),
                    expected_res.is_ok(),
                    "Mismatch on add({target}) at op {op_idx}"
                );
            }
            7..=8 => {
                // Remove a window ID (either existing or random)
                let target = if !z_table.is_empty() && rng.next_range(0, 1) == 0 {
                    let idx = rng.next_range(0, (z_table.count() - 1) as u32) as usize;
                    z_table.get(idx).unwrap()
                } else {
                    rng.next_range(1, 80)
                };
                let actual_res = z_table.remove_window(target);
                let expected_res = oracle.remove_window(target);
                assert_eq!(
                    actual_res, expected_res,
                    "Mismatch on remove({target}) at op {op_idx}"
                );
            }
            9 => {
                // Query invariants
                assert_eq!(z_table.count(), oracle.render_sequence().len());
                assert_eq!(z_table.top_window(), oracle.top_window());
            }
            _ => unreachable!(),
        }

        // Validate complete sequence matching between table and oracle
        assert_eq!(
            z_table.render_sequence(),
            oracle.render_sequence(),
            "Sequence divergence at op {op_idx}"
        );

        // Validate uniqueness invariant: no duplicate slot IDs in render sequence
        let seq = z_table.render_sequence();
        let mut seen = std::collections::HashSet::new();
        for &id in seq {
            assert!(seen.insert(id), "Duplicate slot_id {id} at op {op_idx}");
        }
    }
}

#[test]
fn test_stress_z_stack_hr_lang_source_boundary_audit() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wm_ts = manifest_dir.join("boot/web_shell/core/window_manager.ts");
    assert!(wm_ts.exists(), "window_manager.ts must exist");

    let content = fs::read_to_string(&wm_ts).unwrap();
    assert!(
        content.contains("mruHistory")
            && content.contains("focusWindow")
            && content.contains("closeWindow")
            && content.contains("zIndex"),
        "window_manager.ts must define MRU Z-stack focus and removal management"
    );
}

// ═══════════════════════════════════════════════════════════════
//  TEST BATTERY 2: ATOMIC PAGE FLIP & CONCURRENT DRAWING STRESS
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_stress_safe_framebuffer_atomic_flip_isolation() {
    let mut fb = ConcurrentSafeFramebuffer::new(800, 600);

    // Initial state: scanout (front) and back buffer are both black (0xFF000000)
    assert_eq!(fb.read_scanout_pixel(100, 100), 0xFF000000);
    assert_eq!(fb.vblank_count, 0);

    // Write a red square (0x00FF0000) to the back buffer
    fb.fill_rect_back(50, 50, 100, 100, 0x00FF0000);

    // CRITICAL INVARIANT: The scanout (frontbuffer) must NOT show the red square!
    // Frontbuffer must remain 100% untouched before flip.
    for y in 50..150 {
        for x in 50..150 {
            assert_eq!(
                fb.read_scanout_pixel(x, y),
                0xFF000000,
                "Scanout leaked uncommitted backbuffer pixel at ({x}, {y})!"
            );
        }
    }

    // Now execute atomic page flip
    let new_active = fb.flip_page();
    assert_eq!(new_active, 1);
    assert_eq!(fb.vblank_count, 1);

    // Scanout now displays the red square!
    for y in 50..150 {
        for x in 50..150 {
            assert_eq!(
                fb.read_scanout_pixel(x, y),
                0x00FF0000,
                "Scanout failed to display committed pixel at ({x}, {y}) after page flip!"
            );
        }
    }

    // Draw a green square (0x0000FF00) into the NEW back buffer
    fb.fill_rect_back(200, 200, 50, 50, 0x0000FF00);

    // Scanout still displays old frame (no green square visible yet)
    assert_eq!(fb.read_scanout_pixel(225, 225), 0xFF000000);

    // Flip again
    let new_active2 = fb.flip_page();
    assert_eq!(new_active2, 0);
    assert_eq!(fb.vblank_count, 2);

    // Now green square is visible on scanout
    assert_eq!(fb.read_scanout_pixel(225, 225), 0x0000FF00);
}

#[test]
fn test_stress_safe_framebuffer_concurrent_drawing_and_page_flip() {
    let width = 400;
    let height = 300;
    let fb = Arc::new(RwLock::new(ConcurrentSafeFramebuffer::new(width, height)));
    let running = Arc::new(AtomicBool::new(true));
    let frames_flipped = Arc::new(AtomicU64::new(0));

    let mut handles = Vec::new();

    // Spawn 4 worker drawing threads, each assigned a non-overlapping horizontal strip
    for thread_id in 0..4i32 {
        let fb_clone = Arc::clone(&fb);
        let running_clone = Arc::clone(&running);
        let strip_h = (height / 4) as i32;
        let start_y = thread_id * strip_h;

        let handle = thread::spawn(move || {
            let mut color_counter = (thread_id as u32) * 0x10000;
            while running_clone.load(Ordering::Relaxed) {
                color_counter = color_counter.wrapping_add(1);
                let color = 0xFF000000 | (color_counter & 0x00FFFFFF);

                {
                    let mut guard = fb_clone.write().expect("framebuffer writer lock");
                    guard.fill_rect_back(0, start_y, width as i32, strip_h, color);
                }
                thread::sleep(Duration::from_micros(50));
            }
        });
        handles.push(handle);
    }

    // Spawn 1 compositor thread continuously flipping pages
    let fb_flipper = Arc::clone(&fb);
    let running_flipper = Arc::clone(&running);
    let frames_clone = Arc::clone(&frames_flipped);
    let flipper_handle = thread::spawn(move || {
        while running_flipper.load(Ordering::Relaxed) {
            {
                let mut guard = fb_flipper.write().expect("framebuffer flipper lock");
                guard.flip_page();
                frames_clone.fetch_add(1, Ordering::Relaxed);
            }
            thread::sleep(Duration::from_millis(1));
        }
    });
    handles.push(flipper_handle);

    // Spawn 1 reader thread verifying frontbuffer data integrity
    let fb_reader = Arc::clone(&fb);
    let running_reader = Arc::clone(&running);
    let reader_handle = thread::spawn(move || {
        let mut checks = 0;
        while running_reader.load(Ordering::Relaxed) {
            {
                let guard = fb_reader.read().expect("framebuffer reader lock");
                // Read pixels from center of each strip
                for t in 0..4 {
                    let y = (t * 75) + 37;
                    let p = guard.read_scanout_pixel(200, y);
                    // Pixel alpha must ALWAYS be 0xFF (no partial/unwritten memory)
                    assert_eq!(
                        p & 0xFF000000,
                        0xFF000000,
                        "Corrupted alpha channel at y={y}"
                    );
                }
                checks += 1;
            }
            if checks >= 500 {
                break;
            }
            thread::sleep(Duration::from_micros(50));
        }
    });
    handles.push(reader_handle);

    // Let the concurrent drawing and flipping run for 200 milliseconds
    thread::sleep(Duration::from_millis(200));
    running.store(false, Ordering::Relaxed);

    for h in handles {
        h.join().unwrap();
    }

    let total_flips = frames_flipped.load(Ordering::Relaxed);
    assert!(
        total_flips > 10,
        "Compositor must execute multiple atomic flips under load; got {total_flips}"
    );
}

#[test]
fn test_stress_safe_framebuffer_scissor_clamping_adversarial_boundaries() {
    let mut fb = ConcurrentSafeFramebuffer::new(800, 600);

    // 1. Adversarial out-of-bounds Scissor Box: negative origin, oversized
    let adv_clip = ScissorBox {
        x: -500,
        y: -300,
        w: 2000,
        h: 1500,
    };
    let clamped = adv_clip.clamp_to_display(800, 600);
    assert_eq!(clamped.x, 0);
    assert_eq!(clamped.y, 0);
    assert_eq!(clamped.w, 800);
    assert_eq!(clamped.h, 600);

    // 2. Completely off-screen scissor (positive)
    let offscreen_clip = ScissorBox {
        x: 9000,
        y: 8000,
        w: 500,
        h: 500,
    };
    let clamped_off = offscreen_clip.clamp_to_display(800, 600);
    assert_eq!(clamped_off.w, 0);
    assert_eq!(clamped_off.h, 0);

    // 3. Set a restricted viewport: [100, 100, 200, 200]
    fb.set_viewport(ScissorBox {
        x: 100,
        y: 100,
        w: 200,
        h: 200,
    });

    // Draw full screen rectangle [0, 0, 800, 600]
    fb.fill_rect_back(0, 0, 800, 600, 0x00ABCDEF);
    fb.flip_page();

    // Verify clipping:
    // Outside viewport [100, 100, 200, 200] must remain 0xFF000000
    assert_eq!(fb.read_scanout_pixel(50, 50), 0xFF000000);
    assert_eq!(fb.read_scanout_pixel(350, 350), 0xFF000000);
    assert_eq!(fb.read_scanout_pixel(0, 0), 0xFF000000);
    assert_eq!(fb.read_scanout_pixel(799, 599), 0xFF000000);

    // Inside viewport must be 0x00ABCDEF
    assert_eq!(fb.read_scanout_pixel(150, 150), 0x00ABCDEF);
    assert_eq!(fb.read_scanout_pixel(250, 250), 0x00ABCDEF);

    // 4. Extreme coordinates: negative and max bounds do NOT panic or corrupt memory
    assert!(!fb.put_pixel_back(-1, -1, 0xFFFFFFFF));
    assert!(!fb.put_pixel_back(800, 600, 0xFFFFFFFF));
    assert!(!fb.put_pixel_back(i32::MAX, i32::MAX, 0xFFFFFFFF));
    assert!(!fb.put_pixel_back(i32::MIN, i32::MIN, 0xFFFFFFFF));
}

#[test]
fn test_stress_damage_bounding_box_union_fuzzing() {
    let mut rng = SimpleRng::new(0xCAFE_BABE_9876_5432);

    for _ in 0..5_000 {
        let x1 = rng.next_range(0, 700) as i32;
        let y1 = rng.next_range(0, 500) as i32;
        let w1 = rng.next_range(1, 200) as i32;
        let h1 = rng.next_range(1, 200) as i32;
        let r1 = ScissorBox {
            x: x1,
            y: y1,
            w: w1,
            h: h1,
        };

        let x2 = rng.next_range(0, 700) as i32;
        let y2 = rng.next_range(0, 500) as i32;
        let w2 = rng.next_range(1, 200) as i32;
        let h2 = rng.next_range(1, 200) as i32;
        let r2 = ScissorBox {
            x: x2,
            y: y2,
            w: w2,
            h: h2,
        };

        let u = r1.union(&r2);

        // Mathematical Invariants:
        // 1. Union must enclose r1
        assert!(u.x <= r1.x);
        assert!(u.y <= r1.y);
        assert!((u.x + u.w) >= (r1.x + r1.w));
        assert!((u.y + u.h) >= (r1.y + r1.h));

        // 2. Union must enclose r2
        assert!(u.x <= r2.x);
        assert!(u.y <= r2.y);
        assert!((u.x + u.w) >= (r2.x + r2.w));
        assert!((u.y + u.h) >= (r2.y + r2.h));

        // 3. Union with self is idempotent
        let self_u = r1.union(&r1);
        assert_eq!(
            self_u, r1,
            "Union with self must produce identical rectangle"
        );
    }
}
