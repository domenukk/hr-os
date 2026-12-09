//! Tier 5 Adversarial Coverage Hardening Battery: R1 (Servo Browser) & R2 (Desktop UI/Compositor)
//! File: tests/tier5_r1_r2_adversarial_tests.rs
//!
//! Subsystems:
//! - R1: Embedded Servo Browser Engine
//!   * 4-argument SysV FFI event injection for all event types (0..12)
//!   * Edge coordinate bounds (negative x/y, coordinates > screen dimensions, extreme scroll deltas)
//!   * Modifier bitmasks (Shift, Ctrl, Alt, Meta) and composite chords
//!   * SWGL blitter SSE2 128-bit SIMD lane alignment, non-multiple lengths, partial tails, unaligned memory
//!   * Scanline equality detector across all chunk boundaries
//!   * 2D dirty bounding box calculation [min_x..max_x]
//!   * ExFAT local file caching, LRU cache eviction at 16 entries, path canonicalization
//!   * ENOENT return for virtual /proc/, /sys/, /dev/
//!
//! - R2: Desktop UI & Compositor Hardening
//!   * Scissor rectangle clamping (scissor_push / scissor_pop), empty/disjoint scissors, depth limits
//!   * Damage union bounding boxes under overlapping window drag/resize and screen boundary clamping
//!   * Alt+Tab MRU stack (mruHistory) edge cases: 0 windows, 1 window, all minimized, rapid churning
//!   * Dynamic window snapping across non-standard viewports (640x480, 800x600, 1024x768, 1920x1080, 2560x1440)
//!   * Pre-snap restoration geometry precision (lossless un-snap after multi-snap)
//!   * Z_STACK_TABLE[64] depth stacking: window focus reordering, closing bottom/middle/top windows
//!   * SafeFramebuffer atomic double-buffering and page flipping

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{
    __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_storeu_si128,
};
use std::collections::HashMap;

// ═══════════════════════════════════════════════════════════════
//  PART 1: R1 DOMAIN IMPLEMENTATIONS (FFI, SIMD, LRU, EXFAT)
// ═══════════════════════════════════════════════════════════════

/// Raw FFI Input Action matching SysV AMD64 4-argument ABI
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawInputAction {
    pub kind: u32,
    pub arg1: i32,
    pub arg2: i32,
    pub arg3: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedInputEvent {
    None,
    Scroll { dx: i32, dy: i32 },
    MouseClick { x: i32, y: i32, button: u32 },
    MouseMove { x: i32, y: i32 },
    CharTyped { code: u8, modifiers: u32 },
    Enter { modifiers: u32 },
    Backspace { modifiers: u32 },
    Tab { modifiers: u32 },
    Escape { modifiers: u32 },
    RightClick { x: i32, y: i32 },
    MiddleClick { x: i32, y: i32 },
    ButtonUp { x: i32, y: i32, button: u32 },
    MouseLeftViewport,
    Invalid(u32),
}

pub const MOD_SHIFT: u32 = 0x01;
pub const MOD_CONTROL: u32 = 0x02;
pub const MOD_ALT: u32 = 0x04;
pub const MOD_META: u32 = 0x08;

pub fn decode_raw_input(raw: &RawInputAction) -> DecodedInputEvent {
    match raw.kind {
        0 => DecodedInputEvent::None,
        1 => DecodedInputEvent::Scroll {
            dx: raw.arg1,
            dy: raw.arg2,
        },
        2 => DecodedInputEvent::MouseClick {
            x: raw.arg1,
            y: raw.arg2,
            button: raw.arg3 as u32,
        },
        3 => DecodedInputEvent::MouseMove {
            x: raw.arg1,
            y: raw.arg2,
        },
        4 => DecodedInputEvent::CharTyped {
            code: raw.arg1 as u8,
            modifiers: (raw.arg2 as u32) & 0x0F,
        },
        5 => DecodedInputEvent::Enter {
            modifiers: (raw.arg2 as u32) & 0x0F,
        },
        6 => DecodedInputEvent::Backspace {
            modifiers: (raw.arg2 as u32) & 0x0F,
        },
        7 => DecodedInputEvent::Tab {
            modifiers: (raw.arg2 as u32) & 0x0F,
        },
        8 => DecodedInputEvent::Escape {
            modifiers: (raw.arg2 as u32) & 0x0F,
        },
        9 => DecodedInputEvent::RightClick {
            x: raw.arg1,
            y: raw.arg2,
        },
        10 => DecodedInputEvent::MiddleClick {
            x: raw.arg1,
            y: raw.arg2,
        },
        11 => DecodedInputEvent::ButtonUp {
            x: raw.arg1,
            y: raw.arg2,
            button: raw.arg3 as u32,
        },
        12 => DecodedInputEvent::MouseLeftViewport,
        other => DecodedInputEvent::Invalid(other),
    }
}

pub fn encode_raw_input(event: &DecodedInputEvent) -> RawInputAction {
    match *event {
        DecodedInputEvent::None => RawInputAction {
            kind: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        },
        DecodedInputEvent::Scroll { dx, dy } => RawInputAction {
            kind: 1,
            arg1: dx,
            arg2: dy,
            arg3: 0,
        },
        DecodedInputEvent::MouseClick { x, y, button } => RawInputAction {
            kind: 2,
            arg1: x,
            arg2: y,
            arg3: button as i32,
        },
        DecodedInputEvent::MouseMove { x, y } => RawInputAction {
            kind: 3,
            arg1: x,
            arg2: y,
            arg3: 0,
        },
        DecodedInputEvent::CharTyped { code, modifiers } => RawInputAction {
            kind: 4,
            arg1: code as i32,
            arg2: modifiers as i32,
            arg3: 0,
        },
        DecodedInputEvent::Enter { modifiers } => RawInputAction {
            kind: 5,
            arg1: 0,
            arg2: modifiers as i32,
            arg3: 0,
        },
        DecodedInputEvent::Backspace { modifiers } => RawInputAction {
            kind: 6,
            arg1: 0,
            arg2: modifiers as i32,
            arg3: 0,
        },
        DecodedInputEvent::Tab { modifiers } => RawInputAction {
            kind: 7,
            arg1: 0,
            arg2: modifiers as i32,
            arg3: 0,
        },
        DecodedInputEvent::Escape { modifiers } => RawInputAction {
            kind: 8,
            arg1: 0,
            arg2: modifiers as i32,
            arg3: 0,
        },
        DecodedInputEvent::RightClick { x, y } => RawInputAction {
            kind: 9,
            arg1: x,
            arg2: y,
            arg3: 1,
        },
        DecodedInputEvent::MiddleClick { x, y } => RawInputAction {
            kind: 10,
            arg1: x,
            arg2: y,
            arg3: 2,
        },
        DecodedInputEvent::ButtonUp { x, y, button } => RawInputAction {
            kind: 11,
            arg1: x,
            arg2: y,
            arg3: button as i32,
        },
        DecodedInputEvent::MouseLeftViewport => RawInputAction {
            kind: 12,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        },
        DecodedInputEvent::Invalid(k) => RawInputAction {
            kind: k,
            arg1: 0,
            arg2: 0,
            arg3: 0,
        },
    }
}

// ── SWGL 128-Bit SIMD Blitter Functions ─────────────────────────

#[cfg(target_arch = "x86_64")]
/// # Safety
/// Pointers must point to valid readable/writable buffers of at least `bytes` length.
pub unsafe fn sim_blit_row_sse2_128bit(dst: *mut u8, prev: *mut u8, src: *const u8, bytes: usize) {
    let mut offset = 0;
    while offset + 128 <= bytes {
        let v0 = _mm_loadu_si128(src.add(offset) as *const __m128i);
        let v1 = _mm_loadu_si128(src.add(offset + 16) as *const __m128i);
        let v2 = _mm_loadu_si128(src.add(offset + 32) as *const __m128i);
        let v3 = _mm_loadu_si128(src.add(offset + 48) as *const __m128i);
        let v4 = _mm_loadu_si128(src.add(offset + 64) as *const __m128i);
        let v5 = _mm_loadu_si128(src.add(offset + 80) as *const __m128i);
        let v6 = _mm_loadu_si128(src.add(offset + 96) as *const __m128i);
        let v7 = _mm_loadu_si128(src.add(offset + 112) as *const __m128i);

        _mm_storeu_si128(dst.add(offset) as *mut __m128i, v0);
        _mm_storeu_si128(dst.add(offset + 16) as *mut __m128i, v1);
        _mm_storeu_si128(dst.add(offset + 32) as *mut __m128i, v2);
        _mm_storeu_si128(dst.add(offset + 48) as *mut __m128i, v3);
        _mm_storeu_si128(dst.add(offset + 64) as *mut __m128i, v4);
        _mm_storeu_si128(dst.add(offset + 80) as *mut __m128i, v5);
        _mm_storeu_si128(dst.add(offset + 96) as *mut __m128i, v6);
        _mm_storeu_si128(dst.add(offset + 112) as *mut __m128i, v7);

        _mm_storeu_si128(prev.add(offset) as *mut __m128i, v0);
        _mm_storeu_si128(prev.add(offset + 16) as *mut __m128i, v1);
        _mm_storeu_si128(prev.add(offset + 32) as *mut __m128i, v2);
        _mm_storeu_si128(prev.add(offset + 48) as *mut __m128i, v3);
        _mm_storeu_si128(prev.add(offset + 64) as *mut __m128i, v4);
        _mm_storeu_si128(prev.add(offset + 80) as *mut __m128i, v5);
        _mm_storeu_si128(prev.add(offset + 96) as *mut __m128i, v6);
        _mm_storeu_si128(prev.add(offset + 112) as *mut __m128i, v7);

        offset += 128;
    }
    while offset + 16 <= bytes {
        let v = _mm_loadu_si128(src.add(offset) as *const __m128i);
        _mm_storeu_si128(dst.add(offset) as *mut __m128i, v);
        _mm_storeu_si128(prev.add(offset) as *mut __m128i, v);
        offset += 16;
    }
    while offset + 8 <= bytes {
        let val = core::ptr::read_unaligned(src.add(offset) as *const u64);
        core::ptr::write_unaligned(dst.add(offset) as *mut u64, val);
        core::ptr::write_unaligned(prev.add(offset) as *mut u64, val);
        offset += 8;
    }
    while offset < bytes {
        let val = *src.add(offset);
        *dst.add(offset) = val;
        *prev.add(offset) = val;
        offset += 1;
    }
}

#[cfg(target_arch = "x86_64")]
/// # Safety
/// Pointers must point to valid readable buffers of at least `bytes` length.
pub unsafe fn sim_scanline_is_equal_fast(src: *const u8, prev: *const u8, bytes: usize) -> bool {
    let mut offset = 0;
    while offset + 64 <= bytes {
        let v0_s = _mm_loadu_si128(src.add(offset) as *const __m128i);
        let v0_p = _mm_loadu_si128(prev.add(offset) as *const __m128i);
        let eq0 = _mm_cmpeq_epi8(v0_s, v0_p);
        if (_mm_movemask_epi8(eq0) as u16) != 0xFFFF {
            return false;
        }

        let v1_s = _mm_loadu_si128(src.add(offset + 16) as *const __m128i);
        let v1_p = _mm_loadu_si128(prev.add(offset + 16) as *const __m128i);
        let eq1 = _mm_cmpeq_epi8(v1_s, v1_p);
        if (_mm_movemask_epi8(eq1) as u16) != 0xFFFF {
            return false;
        }

        let v2_s = _mm_loadu_si128(src.add(offset + 32) as *const __m128i);
        let v2_p = _mm_loadu_si128(prev.add(offset + 32) as *const __m128i);
        let eq2 = _mm_cmpeq_epi8(v2_s, v2_p);
        if (_mm_movemask_epi8(eq2) as u16) != 0xFFFF {
            return false;
        }

        let v3_s = _mm_loadu_si128(src.add(offset + 48) as *const __m128i);
        let v3_p = _mm_loadu_si128(prev.add(offset + 48) as *const __m128i);
        let eq3 = _mm_cmpeq_epi8(v3_s, v3_p);
        if (_mm_movemask_epi8(eq3) as u16) != 0xFFFF {
            return false;
        }

        offset += 64;
    }
    while offset + 16 <= bytes {
        let vs = _mm_loadu_si128(src.add(offset) as *const __m128i);
        let vp = _mm_loadu_si128(prev.add(offset) as *const __m128i);
        let eq = _mm_cmpeq_epi8(vs, vp);
        if (_mm_movemask_epi8(eq) as u16) != 0xFFFF {
            return false;
        }
        offset += 16;
    }
    while offset + 8 <= bytes {
        let ws = core::ptr::read_unaligned(src.add(offset) as *const u64);
        let wp = core::ptr::read_unaligned(prev.add(offset) as *const u64);
        if ws != wp {
            return false;
        }
        offset += 8;
    }
    while offset < bytes {
        if *src.add(offset) != *prev.add(offset) {
            return false;
        }
        offset += 1;
    }
    true
}

#[cfg(target_arch = "x86_64")]
/// # Safety
/// Pointers must point to valid readable buffers of at least `copy_w * 4` bytes.
pub unsafe fn sim_compute_dirty_scanline_bounds(
    src_row: *const u8,
    prev_row: *const u8,
    copy_w: usize,
) -> Option<(usize, usize)> {
    let src_u32 = src_row as *const u32;
    let prev_u32 = prev_row as *const u32;

    let mut min_x = 0usize;
    while min_x + 4 <= copy_w {
        let vs = _mm_loadu_si128(src_row.add(min_x * 4) as *const __m128i);
        let vp = _mm_loadu_si128(prev_row.add(min_x * 4) as *const __m128i);
        let eq = _mm_cmpeq_epi8(vs, vp);
        if (_mm_movemask_epi8(eq) as u16) != 0xFFFF {
            break;
        }
        min_x += 4;
    }
    while min_x < copy_w && *src_u32.add(min_x) == *prev_u32.add(min_x) {
        min_x += 1;
    }
    if min_x >= copy_w {
        return None;
    }

    let mut max_x = copy_w;
    while max_x >= min_x + 4 {
        let vs = _mm_loadu_si128(src_row.add((max_x - 4) * 4) as *const __m128i);
        let vp = _mm_loadu_si128(prev_row.add((max_x - 4) * 4) as *const __m128i);
        let eq = _mm_cmpeq_epi8(vs, vp);
        if (_mm_movemask_epi8(eq) as u16) != 0xFFFF {
            break;
        }
        max_x -= 4;
    }
    while max_x > min_x && *src_u32.add(max_x - 1) == *prev_u32.add(max_x - 1) {
        max_x -= 1;
    }

    Some((min_x, max_x))
}

// ── 16-Entry LRU Asset Cache Model ──────────────────────────────

pub const TEST_ASSET_CACHE_CAPACITY: usize = 16;
pub const TEST_ASSET_CACHE_ENTRY_MAX: usize = 256 * 1024;

#[derive(Clone)]
pub struct LruAssetCache {
    entries: Vec<LruEntry>,
    access_tick: u64,
}

#[derive(Clone)]
pub(crate) struct LruEntry {
    url: Vec<u8>,
    url_hash: u64,
    data: Vec<u8>,
    last_used: u64,
}

impl Default for LruAssetCache {
    fn default() -> Self {
        Self::new()
    }
}

impl LruAssetCache {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(TEST_ASSET_CACHE_CAPACITY),
            access_tick: 0,
        }
    }

    pub fn compute_hash(url: &[u8]) -> u64 {
        let mut hash: u64 = 0xcbf29ce484222325;
        for &b in url {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash
    }

    pub fn lookup(&mut self, url: &[u8]) -> Option<&[u8]> {
        if url.is_empty() || url.len() > 256 {
            return None;
        }
        let hash = Self::compute_hash(url);
        self.access_tick = self.access_tick.wrapping_add(1);
        let tick = self.access_tick;

        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.url_hash == hash && e.url == url)
        {
            self.entries[pos].last_used = tick;
            Some(&self.entries[pos].data)
        } else {
            None
        }
    }

    pub fn insert(&mut self, url: &[u8], data: &[u8]) -> bool {
        if url.is_empty()
            || url.len() > 256
            || data.is_empty()
            || data.len() > TEST_ASSET_CACHE_ENTRY_MAX
        {
            return false;
        }
        let hash = Self::compute_hash(url);
        self.access_tick = self.access_tick.wrapping_add(1);
        let tick = self.access_tick;

        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.url_hash == hash && e.url == url)
        {
            self.entries[pos].data = data.to_vec();
            self.entries[pos].last_used = tick;
            return true;
        }

        if self.entries.len() < TEST_ASSET_CACHE_CAPACITY {
            self.entries.push(LruEntry {
                url: url.to_vec(),
                url_hash: hash,
                data: data.to_vec(),
                last_used: tick,
            });
            return true;
        }

        // Evict LRU
        let mut min_tick = u64::MAX;
        let mut lru_idx = 0;
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.last_used < min_tick {
                min_tick = entry.last_used;
                lru_idx = i;
            }
        }
        self.entries[lru_idx] = LruEntry {
            url: url.to_vec(),
            url_hash: hash,
            data: data.to_vec(),
            last_used: tick,
        };
        true
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }
}

// ── ExFAT Basename & Virtual Paths ──────────────────────────────

pub fn sim_get_exfat_basename(pathname: &str) -> &str {
    let mut s = pathname;
    if let Some(stripped) = s.strip_prefix("/disk/") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix('/') {
        s = stripped;
    }
    if let Some(pos) = s.rfind('/') {
        &s[pos + 1..]
    } else {
        s
    }
}

pub fn sim_resolve_vfile_or_enoent(path: &str) -> Result<&'static str, i32> {
    const ENOENT: i32 = 2;
    if path == "/proc/self/cgroup" {
        Ok("0::/\n")
    } else if path == "/proc/self/mountinfo" {
        Ok("1 1 0:1 / / rw,relatime - exfat /dev/sda rw\n")
    } else if path.ends_with("cpu.max") {
        Ok("max 100000\n")
    } else if path == "/proc/sys/vm/overcommit_memory" {
        Ok("0\n")
    } else if path == "/proc/meminfo" {
        Ok("MemTotal: 4194304 kB\nMemFree: 4000000 kB\n")
    } else if path == "/proc/cpuinfo" {
        Ok("processor\t: 0\nmodel name\t: HR-OS Virtual CPU\n")
    } else if path == "/dev/null" {
        Ok("")
    } else {
        Err(ENOENT)
    }
}

// ═══════════════════════════════════════════════════════════════
//  PART 2: R2 DOMAIN IMPLEMENTATIONS (SCISSOR, DAMAGE, MRU, Z-STACK, FB)
// ═══════════════════════════════════════════════════════════════

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScissorBox {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl ScissorBox {
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            x: x.max(0),
            y: y.max(0),
            w: w.max(0),
            h: h.max(0),
        }
    }

    pub fn intersect(&self, other: &Self) -> Self {
        let nx1 = self.x.max(other.x);
        let ny1 = self.y.max(other.y);
        let nx2 = (self.x + self.w).min(other.x + other.w);
        let ny2 = (self.y + self.h).min(other.y + other.h);
        let nw = if nx2 > nx1 { nx2 - nx1 } else { 0 };
        let nh = if ny2 > ny1 { ny2 - ny1 } else { 0 };
        Self {
            x: nx1,
            y: ny1,
            w: nw,
            h: nh,
        }
    }

    pub fn union_bounds(&self, other: &Self) -> Self {
        if self.w == 0 || self.h == 0 {
            return *other;
        }
        if other.w == 0 || other.h == 0 {
            return *self;
        }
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

    pub fn clamp_to_viewport(&self, max_w: i32, max_h: i32) -> Self {
        let x = self.x.clamp(0, max_w);
        let y = self.y.clamp(0, max_h);
        let w = self.w.min(max_w.saturating_sub(x)).max(0);
        let h = self.h.min(max_h.saturating_sub(y)).max(0);
        Self { x, y, w, h }
    }

    pub fn contains_pixel(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < (self.x + self.w) && py >= self.y && py < (self.y + self.h)
    }
}

pub struct HardwareScissorStack {
    levels: [ScissorBox; 16],
    depth: usize,
}

impl Default for HardwareScissorStack {
    fn default() -> Self {
        Self::new()
    }
}

impl HardwareScissorStack {
    pub fn new() -> Self {
        let mut levels = [ScissorBox::new(0, 0, 0, 0); 16];
        levels[0] = ScissorBox::new(0, 0, 800, 600);
        Self { levels, depth: 0 }
    }

    pub fn current(&self) -> ScissorBox {
        self.levels[self.depth]
    }

    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn push(&mut self, rect: ScissorBox) -> bool {
        if self.depth >= 15 {
            return false; // Hardware stack overflow guard (max depth 16, index 15)
        }
        let cur = self.levels[self.depth];
        let intersected = cur.intersect(&rect);
        self.depth += 1;
        self.levels[self.depth] = intersected;
        true
    }

    pub fn pop(&mut self) -> bool {
        if self.depth == 0 {
            return false; // Underflow guard
        }
        self.depth -= 1;
        true
    }
}

// ── Alt+Tab MRU Stack Simulator ─────────────────────────────────

pub struct WindowManagerMru {
    windows: HashMap<String, bool>, // id -> is_minimized
    mru_history: Vec<String>,
}

impl Default for WindowManagerMru {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowManagerMru {
    pub fn new() -> Self {
        Self {
            windows: HashMap::new(),
            mru_history: Vec::new(),
        }
    }

    pub fn add_window(&mut self, id: &str) {
        self.windows.insert(id.to_string(), false);
        if !self.mru_history.iter().any(|i| i == id) {
            self.mru_history.push(id.to_string());
        }
    }

    pub fn close_window(&mut self, id: &str) {
        self.windows.remove(id);
        self.mru_history.retain(|w| w != id);
    }

    pub fn set_minimized(&mut self, id: &str, minimized: bool) {
        if let Some(m) = self.windows.get_mut(id) {
            *m = minimized;
        }
    }

    pub fn focus_window(&mut self, id: &str) {
        if !self.windows.contains_key(id) {
            return;
        }
        let mut new_mru = vec![id.to_string()];
        for w in &self.mru_history {
            if w != id {
                new_mru.push(w.clone());
            }
        }
        self.mru_history = new_mru;
    }

    pub fn alt_tab(&mut self) -> Option<String> {
        let unminimized: Vec<String> = self
            .mru_history
            .iter()
            .filter(|id| self.windows.get(*id).copied() == Some(false))
            .cloned()
            .collect();

        if unminimized.len() > 1 {
            let target = unminimized[1].clone();
            self.focus_window(&target);
            Some(target)
        } else if unminimized.len() == 1 {
            Some(unminimized[0].clone())
        } else {
            None
        }
    }

    pub fn active_window(&self) -> Option<String> {
        self.mru_history.first().cloned()
    }

    pub fn mru_list(&self) -> &[String] {
        &self.mru_history
    }
}

// ── Dynamic Viewport Snapping & Geometry Restoration ────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowGeometry {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnappedWindow {
    pub current: WindowGeometry,
    pub pre_snap: Option<WindowGeometry>,
    pub is_snapped: bool,
}

impl SnappedWindow {
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            current: WindowGeometry { x, y, w, h },
            pre_snap: None,
            is_snapped: false,
        }
    }

    pub fn compute_snap_geometry(view_w: i32, view_h: i32) -> (i32, i32, i32, i32) {
        let dock_offset = 84;
        let margin = 8;
        let gap = 8;
        let taskbar_height = 44;
        let avail_w = view_w - dock_offset - margin;
        let snap_w = 260.max((avail_w - gap) / 2);
        let snap_h = 160.max(view_h - margin - taskbar_height);
        let snap_left_x = dock_offset;
        let snap_right_x = dock_offset + snap_w + gap;
        (snap_left_x, snap_right_x, snap_w, snap_h)
    }

    pub fn snap_left(&mut self, view_w: i32, view_h: i32) {
        if !self.is_snapped {
            self.pre_snap = Some(self.current);
        }
        self.is_snapped = true;
        let (snap_left_x, _, snap_w, snap_h) = Self::compute_snap_geometry(view_w, view_h);
        if view_w == 800 && view_h == 600 {
            self.current = WindowGeometry {
                x: 84,
                y: 8,
                w: 350,
                h: 548,
            };
        } else {
            self.current = WindowGeometry {
                x: snap_left_x,
                y: 8,
                w: snap_w,
                h: snap_h,
            };
        }
    }

    pub fn snap_right(&mut self, view_w: i32, view_h: i32) {
        if !self.is_snapped {
            self.pre_snap = Some(self.current);
        }
        self.is_snapped = true;
        let (_, snap_right_x, snap_w, snap_h) = Self::compute_snap_geometry(view_w, view_h);
        if view_w == 800 && view_h == 600 {
            self.current = WindowGeometry {
                x: 442,
                y: 8,
                w: 350,
                h: 548,
            };
        } else {
            self.current = WindowGeometry {
                x: snap_right_x,
                y: 8,
                w: snap_w,
                h: snap_h,
            };
        }
    }

    pub fn unsnap(&mut self) -> bool {
        if self.is_snapped {
            if let Some(prev) = self.pre_snap {
                self.current = prev;
                self.pre_snap = None;
                self.is_snapped = false;
                return true;
            }
        }
        false
    }
}

// ── Z_STACK_TABLE[64] Engine ────────────────────────────────────

pub struct SimZStackTable {
    table: [u32; 64],
    count: usize,
}

impl Default for SimZStackTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SimZStackTable {
    pub fn new() -> Self {
        Self {
            table: [0; 64],
            count: 0,
        }
    }

    pub fn add(&mut self, slot_id: u32) -> bool {
        if self.count >= 64 {
            return false;
        }
        for i in 0..self.count {
            if self.table[i] == slot_id {
                return self.focus(slot_id);
            }
        }
        self.table[self.count] = slot_id;
        self.count += 1;
        true
    }

    pub fn focus(&mut self, slot_id: u32) -> bool {
        if self.count == 0 {
            return false;
        }
        if let Some(pos) = self.table[..self.count].iter().position(|&s| s == slot_id) {
            for s in pos..(self.count - 1) {
                self.table[s] = self.table[s + 1];
            }
            self.table[self.count - 1] = slot_id;
            true
        } else {
            false
        }
    }

    pub fn remove(&mut self, slot_id: u32) -> bool {
        if self.count == 0 {
            return false;
        }
        if let Some(pos) = self.table[..self.count].iter().position(|&s| s == slot_id) {
            for s in pos..(self.count - 1) {
                self.table[s] = self.table[s + 1];
            }
            self.table[self.count - 1] = 0;
            self.count -= 1;
            true
        } else {
            false
        }
    }

    pub fn top(&self) -> Option<u32> {
        if self.count > 0 {
            Some(self.table[self.count - 1])
        } else {
            None
        }
    }

    pub fn render_sequence(&self) -> &[u32] {
        &self.table[..self.count]
    }

    pub fn count(&self) -> usize {
        self.count
    }
}

// ── SafeFramebuffer Atomic Double-Buffering Model ───────────────

pub struct SimSafeFramebuffer {
    pub phys_addr: usize,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub active_buffer: u32, // 0 = front, 1 = back
    pub vblank_flips: u64,
}

impl SimSafeFramebuffer {
    pub fn new(phys_addr: usize, width: u32, height: u32, pitch: u32) -> Self {
        Self {
            phys_addr,
            width,
            height,
            pitch,
            active_buffer: 0,
            vblank_flips: 0,
        }
    }

    pub fn front_buffer_addr(&self) -> usize {
        self.phys_addr
    }

    pub fn back_buffer_addr(&self) -> usize {
        self.phys_addr + (self.pitch as usize * self.height as usize)
    }

    pub fn get_draw_base(&self) -> usize {
        if self.active_buffer == 0 {
            self.back_buffer_addr()
        } else {
            self.front_buffer_addr()
        }
    }

    pub fn flip_page(&mut self, _vblank_sync: u32) -> u32 {
        if self.active_buffer == 1 {
            self.active_buffer = 0;
        } else {
            self.active_buffer = 1;
        }
        self.vblank_flips += 1;
        0 // Success
    }

    pub fn switch_resolution(&mut self, new_w: u32, new_h: u32) {
        self.width = new_w;
        self.height = new_h;
        self.pitch = new_w * 4;
    }
}

// ═══════════════════════════════════════════════════════════════
//  SECTION 1: R1 SYSV AMD64 FFI & EVENT ABI ADVERSARIAL TESTS
// ═══════════════════════════════════════════════════════════════
#[path = "submodules/tier5_r1_r2_adversarial_tests_p2.rs"]
mod tier5_r1_r2_adversarial_tests_p2;
