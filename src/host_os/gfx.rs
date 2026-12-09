//! 🖥️ Host Graphics & Input Driver (`HOST-03`)
//!
//! Provides a high-performance host window framebuffer presentation driver,
//! dirty rectangle damage tracking, non-temporal streaming copy, VBLANK
//! synchronization, window compositing, and mouse/keyboard event injection.

use std::{
    collections::VecDeque,
    sync::{LazyLock, RwLock},
};

use hr_lang::{
    interpreter::value::Value,
    stdlib::rust_bridge::{self, sim_write_bytes},
};

/// Default Host Framebuffer dimensions
pub const DEFAULT_HOST_WIDTH: u32 = 800;
pub const DEFAULT_HOST_HEIGHT: u32 = 600;
pub const DEFAULT_HOST_PITCH: u32 = DEFAULT_HOST_WIDTH * 4;
pub const DEFAULT_HOST_BPP: u32 = 32;
pub const DEFAULT_HOST_FB_ADDR: i64 = 0x00D5_9F80; // 14_000_000 simulated address
pub const COLOR_OPAQUE_BLACK: u32 = 0xFF00_0000;

/// Input event types
pub const HOST_EVENT_KEY_DOWN: u32 = 1;
pub const HOST_EVENT_KEY_UP: u32 = 2;
pub const HOST_EVENT_MOUSE_MOVE: u32 = 3;
pub const HOST_EVENT_MOUSE_DOWN: u32 = 4;
pub const HOST_EVENT_SCROLL: u32 = 6;

/// Structure representing a dirty rectangle
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirtyRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// Host input event
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostInputEvent {
    pub event_type: u32,
    pub param1: u32, // scancode / x / dx
    pub param2: u32, // ascii / y / dy
    pub param3: u32, // buttons / mods
    pub timestamp_ms: u64,
}

/// Host Graphics & Input Driver State
pub struct HostGfxDriver {
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub bpp: u32,
    pub fb_addr: i64,
    pub backbuffer: Vec<u32>,
    pub frontbuffer: Vec<u32>,
    pub dirty_rects: Vec<DirtyRect>,
    pub input_queue: VecDeque<HostInputEvent>,
    pub mouse_x: i32,
    pub mouse_y: i32,
    pub mouse_buttons: u32,
    pub vblank_counter: u64,
    pub is_active: bool,
}

/// Maximum sane host framebuffer dimension per axis (prevents `width * height` overflow / OOM).
pub const MAX_HOST_DIMENSION: u32 = 8192;

impl HostGfxDriver {
    pub fn new(width: u32, height: u32) -> Self {
        let safe_w = if width > 0 && width <= MAX_HOST_DIMENSION {
            width
        } else {
            DEFAULT_HOST_WIDTH
        };
        let safe_h = if height > 0 && height <= MAX_HOST_DIMENSION {
            height
        } else {
            DEFAULT_HOST_HEIGHT
        };
        const DEFAULT_PIXEL_COUNT: usize = (DEFAULT_HOST_WIDTH * DEFAULT_HOST_HEIGHT) as usize;
        let size = match (safe_w as usize).checked_mul(safe_h as usize) {
            Some(px) => px,
            None => DEFAULT_PIXEL_COUNT,
        };
        let pitch = match safe_w.checked_mul(4) {
            Some(p) => p,
            None => DEFAULT_HOST_PITCH,
        };
        Self {
            width: safe_w,
            height: safe_h,
            pitch,
            bpp: 32,
            fb_addr: DEFAULT_HOST_FB_ADDR,
            backbuffer: vec![COLOR_OPAQUE_BLACK; size],
            frontbuffer: vec![COLOR_OPAQUE_BLACK; size],
            dirty_rects: Vec::with_capacity(32),
            input_queue: VecDeque::with_capacity(128),
            mouse_x: 0,
            mouse_y: 0,
            mouse_buttons: 0,
            vblank_counter: 0,
            is_active: false,
        }
    }

    pub fn init(&mut self, width: u32, height: u32) -> i64 {
        const DEFAULT_PIXEL_COUNT: usize = (DEFAULT_HOST_WIDTH * DEFAULT_HOST_HEIGHT) as usize;
        self.width = if width > 0 && width <= MAX_HOST_DIMENSION {
            width
        } else {
            DEFAULT_HOST_WIDTH
        };
        self.height = if height > 0 && height <= MAX_HOST_DIMENSION {
            height
        } else {
            DEFAULT_HOST_HEIGHT
        };
        self.pitch = match self.width.checked_mul(4) {
            Some(p) => p,
            None => DEFAULT_HOST_PITCH,
        };
        self.bpp = 32;
        let size = match (self.width as usize).checked_mul(self.height as usize) {
            Some(px) => px,
            None => DEFAULT_PIXEL_COUNT,
        };
        self.backbuffer = vec![COLOR_OPAQUE_BLACK; size];
        self.frontbuffer = vec![COLOR_OPAQUE_BLACK; size];
        self.dirty_rects.clear();
        self.input_queue.clear();
        self.mouse_x = (self.width / 2) as i32;
        self.mouse_y = (self.height / 2) as i32;
        self.mouse_buttons = 0;
        self.vblank_counter = 0;
        self.is_active = true;
        self.fb_addr
    }

    pub fn reset(&mut self) {
        self.init(DEFAULT_HOST_WIDTH, DEFAULT_HOST_HEIGHT);
    }

    pub fn clear(&mut self, color: u32) {
        self.backbuffer.fill(color);
        self.dirty_rects.push(DirtyRect {
            x: 0,
            y: 0,
            w: self.width as i32,
            h: self.height as i32,
        });
    }

    pub fn write_pixel(&mut self, x: i32, y: i32, color: u32) {
        if x >= 0 && x < self.width as i32 && y >= 0 && y < self.height as i32 {
            let idx = (y as u32 * self.width + x as u32) as usize;
            if idx < self.backbuffer.len() {
                self.backbuffer[idx] = color;
                self.dirty_rects.push(DirtyRect { x, y, w: 1, h: 1 });
            }
        }
    }

    pub fn read_pixel(&self, x: i32, y: i32) -> u32 {
        if x >= 0 && x < self.width as i32 && y >= 0 && y < self.height as i32 {
            let idx = (y as u32 * self.width + x as u32) as usize;
            if idx < self.frontbuffer.len() {
                return self.frontbuffer[idx];
            }
        }
        0
    }

    pub fn read_back_pixel(&self, x: i32, y: i32) -> u32 {
        if x >= 0 && x < self.width as i32 && y >= 0 && y < self.height as i32 {
            let idx = (y as u32 * self.width + x as u32) as usize;
            if idx < self.backbuffer.len() {
                return self.backbuffer[idx];
            }
        }
        0
    }

    /// Present a dirty rectangle from source address to host display buffer
    pub fn present_rect(&mut self, src_addr: i64, x: i32, y: i32, w: i32, h: i32) -> i64 {
        if w <= 0 || h <= 0 {
            return 0;
        }

        let clamp_x = x.clamp(0, self.width as i32);
        let clamp_y = y.clamp(0, self.height as i32);
        let clamp_w = w.min(self.width as i32 - clamp_x);
        let clamp_h = h.min(self.height as i32 - clamp_y);

        if clamp_w <= 0 || clamp_h <= 0 {
            return 0;
        }

        // Fast bulk copy scanlines from simulated memory with single lock acquisition
        hr_lang::stdlib::rust_bridge::sim_read_pixels(
            src_addr,
            self.pitch as usize,
            (
                clamp_x as usize,
                clamp_y as usize,
                clamp_w as usize,
                clamp_h as usize,
            ),
            &mut self.backbuffer,
            &mut self.frontbuffer,
            self.width as usize,
        );

        self.dirty_rects.push(DirtyRect {
            x: clamp_x,
            y: clamp_y,
            w: clamp_w,
            h: clamp_h,
        });

        self.vblank_counter += 1;
        1
    }

    /// Present directly from an in-memory pixel buffer (fast path for tests / JIT)
    pub fn present_buffer(
        &mut self,
        pixels: &[u32],
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        stride: u32,
    ) -> i64 {
        if w <= 0 || h <= 0 {
            return 0;
        }

        let clamp_x = x.clamp(0, self.width as i32);
        let clamp_y = y.clamp(0, self.height as i32);
        let clamp_w = w.min(self.width as i32 - clamp_x);
        let clamp_h = h.min(self.height as i32 - clamp_y);

        if clamp_w <= 0 || clamp_h <= 0 {
            return 0;
        }

        let actual_stride = if stride > 0 {
            stride as usize
        } else {
            w as usize
        };

        for row in 0..clamp_h {
            let dst_y = clamp_y + row;
            let Some(src_offset) = (row as usize).checked_mul(actual_stride) else {
                break;
            };
            let Some(dst_idx) = (dst_y as usize)
                .checked_mul(self.width as usize)
                .and_then(|v| v.checked_add(clamp_x as usize))
            else {
                break;
            };

            for col in 0..clamp_w {
                let src_idx = src_offset.saturating_add(col as usize);
                let dst_cell = dst_idx.saturating_add(col as usize);
                if src_idx < pixels.len() && dst_cell < self.backbuffer.len() {
                    let p = pixels[src_idx];
                    self.backbuffer[dst_cell] = p;
                    self.frontbuffer[dst_cell] = p;
                }
            }
        }

        self.dirty_rects.push(DirtyRect {
            x: clamp_x,
            y: clamp_y,
            w: clamp_w,
            h: clamp_h,
        });

        self.vblank_counter += 1;
        1
    }

    /// Full buffer flip / VBLANK sync
    pub fn flip(&mut self) -> i64 {
        self.frontbuffer.copy_from_slice(&self.backbuffer);
        self.dirty_rects.clear();
        self.vblank_counter += 1;
        self.vblank_counter as i64
    }

    /// Composites a window surface with optional alpha blending
    pub fn composite_surface(
        &mut self,
        dst_x: i32,
        dst_y: i32,
        w: i32,
        h: i32,
        src_pixels: &[u32],
        global_alpha: u8,
    ) {
        if w <= 0 || h <= 0 || global_alpha == 0 {
            return;
        }

        for row in 0..h {
            let Some(cur_y) = dst_y.checked_add(row) else {
                break;
            };
            if cur_y < 0 || cur_y >= self.height as i32 {
                continue;
            }

            for col in 0..w {
                let Some(cur_x) = dst_x.checked_add(col) else {
                    break;
                };
                if cur_x < 0 || cur_x >= self.width as i32 {
                    continue;
                }

                let Some(src_idx) = (row as usize)
                    .checked_mul(w as usize)
                    .and_then(|v| v.checked_add(col as usize))
                else {
                    break;
                };
                if src_idx >= src_pixels.len() {
                    break;
                }

                let src_color = src_pixels[src_idx];
                let Some(dst_idx) = (cur_y as usize)
                    .checked_mul(self.width as usize)
                    .and_then(|v| v.checked_add(cur_x as usize))
                else {
                    continue;
                };
                if dst_idx >= self.backbuffer.len() {
                    continue;
                }

                if global_alpha == 255 {
                    self.backbuffer[dst_idx] = src_color;
                } else {
                    let dst_color = self.backbuffer[dst_idx];
                    let alpha = global_alpha as u32;
                    let inv_alpha = 255 - alpha;

                    let sr = (src_color >> 16) & 0xFF;
                    let sg = (src_color >> 8) & 0xFF;
                    let sb = src_color & 0xFF;

                    let dr = (dst_color >> 16) & 0xFF;
                    let dg = (dst_color >> 8) & 0xFF;
                    let db = dst_color & 0xFF;

                    let out_r = ((sr * alpha + dr * inv_alpha) / 255) & 0xFF;
                    let out_g = ((sg * alpha + dg * inv_alpha) / 255) & 0xFF;
                    let out_b = ((sb * alpha + db * inv_alpha) / 255) & 0xFF;

                    self.backbuffer[dst_idx] = (out_r << 16) | (out_g << 8) | out_b;
                }
            }
        }

        self.dirty_rects.push(DirtyRect {
            x: dst_x.max(0),
            y: dst_y.max(0),
            w: w.min(self.width as i32 - dst_x.max(0)),
            h: h.min(self.height as i32 - dst_y.max(0)),
        });
    }

    /// Input Event Injection
    pub fn inject_key(&mut self, scancode: u32, pressed: bool) {
        let event = HostInputEvent {
            event_type: if pressed {
                HOST_EVENT_KEY_DOWN
            } else {
                HOST_EVENT_KEY_UP
            },
            param1: scancode,
            param2: if pressed { 1 } else { 0 },
            param3: 0,
            timestamp_ms: self.vblank_counter * 16,
        };
        self.input_queue.push_back(event);
    }

    pub fn inject_mouse(&mut self, x: i32, y: i32, buttons: u32) {
        self.mouse_x = x.clamp(0, self.width as i32 - 1);
        self.mouse_y = y.clamp(0, self.height as i32 - 1);
        self.mouse_buttons = buttons;

        let event = HostInputEvent {
            event_type: if buttons != 0 {
                HOST_EVENT_MOUSE_DOWN
            } else {
                HOST_EVENT_MOUSE_MOVE
            },
            param1: self.mouse_x as u32,
            param2: self.mouse_y as u32,
            param3: buttons,
            timestamp_ms: self.vblank_counter * 16,
        };
        self.input_queue.push_back(event);
    }

    pub fn inject_scroll(&mut self, dx: i32, dy: i32) {
        let event = HostInputEvent {
            event_type: HOST_EVENT_SCROLL,
            param1: dx as u32,
            param2: dy as u32,
            param3: 0,
            timestamp_ms: self.vblank_counter * 16,
        };
        self.input_queue.push_back(event);
    }

    pub fn poll_input(&mut self, out_addr: i64) -> i64 {
        if let Some(ev) = self.input_queue.pop_front() {
            if out_addr != 0 {
                sim_write_bytes(out_addr, ev.event_type as i64, 4);
                sim_write_bytes(out_addr + 4, ev.param1 as i64, 4);
                sim_write_bytes(out_addr + 8, ev.param2 as i64, 4);
                sim_write_bytes(out_addr + 12, ev.param3 as i64, 4);
            }
            1
        } else {
            0
        }
    }

    pub fn has_event(&self) -> bool {
        !self.input_queue.is_empty()
    }
}

/// Global Singleton Host Graphics Driver
pub static GLOBAL_HOST_GFX: LazyLock<RwLock<HostGfxDriver>> =
    LazyLock::new(|| RwLock::new(HostGfxDriver::new(DEFAULT_HOST_WIDTH, DEFAULT_HOST_HEIGHT)));

/// Registers all Host Graphics Bridge functions with HR-Lang runtime
pub fn register_host_gfx_bridge() {
    rust_bridge::register("hr_host_gfx_init", |args| {
        let parse_dim = |v: &Value, default_dim: u32| -> u32 {
            match v {
                Value::Int(n) if *n > 0 && *n <= MAX_HOST_DIMENSION as i64 => *n as u32,
                _ => default_dim,
            }
        };
        let (w, h) = if args.len() >= 2 {
            (
                parse_dim(&args[0], DEFAULT_HOST_WIDTH),
                parse_dim(&args[1], DEFAULT_HOST_HEIGHT),
            )
        } else {
            (DEFAULT_HOST_WIDTH, DEFAULT_HOST_HEIGHT)
        };

        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        let addr = driver.init(w, h);
        Ok(Value::Int(addr))
    });

    rust_bridge::register("hr_host_gfx_addr", |_| {
        let driver = GLOBAL_HOST_GFX.read().unwrap();
        Ok(Value::Int(driver.fb_addr))
    });

    rust_bridge::register("hr_host_gfx_width", |_| {
        let driver = GLOBAL_HOST_GFX.read().unwrap();
        Ok(Value::Int(driver.width as i64))
    });

    rust_bridge::register("hr_host_gfx_height", |_| {
        let driver = GLOBAL_HOST_GFX.read().unwrap();
        Ok(Value::Int(driver.height as i64))
    });

    rust_bridge::register("hr_host_gfx_pitch", |_| {
        let driver = GLOBAL_HOST_GFX.read().unwrap();
        Ok(Value::Int(driver.pitch as i64))
    });

    rust_bridge::register("hr_host_gfx_present", |args| {
        if args.len() < 5 {
            return Err(format!(
                "hr_host_gfx_present expects 5 arguments, got {}",
                args.len()
            ));
        }
        let (src_addr, x, y, w, h) = match (&args[0], &args[1], &args[2], &args[3], &args[4]) {
            (Value::Int(a), Value::Int(x), Value::Int(y), Value::Int(w), Value::Int(h)) => {
                (*a, *x as i32, *y as i32, *w as i32, *h as i32)
            }
            _ => return Err("hr_host_gfx_present expects (int, int, int, int, int)".to_string()),
        };

        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        let res = driver.present_rect(src_addr, x, y, w, h);
        Ok(Value::Int(res))
    });

    rust_bridge::register("hr_host_gfx_clear", |args| {
        let color = if !args.is_empty() {
            match args[0] {
                Value::Int(c) => c as u32,
                _ => 0,
            }
        } else {
            0
        };
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        driver.clear(color);
        Ok(Value::Int(0))
    });

    rust_bridge::register("hr_host_gfx_flip", |_| {
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        let res = driver.flip();
        Ok(Value::Int(res))
    });

    rust_bridge::register("hr_host_gfx_read_pixel", |args| {
        if args.len() < 2 {
            return Err("hr_host_gfx_read_pixel expects 2 arguments (x, y)".to_string());
        }
        let (x, y) = match (&args[0], &args[1]) {
            (Value::Int(x), Value::Int(y)) => (*x as i32, *y as i32),
            _ => return Err("hr_host_gfx_read_pixel expects (int, int)".to_string()),
        };
        let driver = GLOBAL_HOST_GFX.read().unwrap();
        let color = driver.read_pixel(x, y);
        Ok(Value::Int(color as i64))
    });

    rust_bridge::register("hr_host_gfx_write_pixel", |args| {
        if args.len() < 3 {
            return Err("hr_host_gfx_write_pixel expects 3 arguments (x, y, color)".to_string());
        }
        let (x, y, color) = match (&args[0], &args[1], &args[2]) {
            (Value::Int(x), Value::Int(y), Value::Int(c)) => (*x as i32, *y as i32, *c as u32),
            _ => return Err("hr_host_gfx_write_pixel expects (int, int, int)".to_string()),
        };
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        driver.write_pixel(x, y, color);
        Ok(Value::Int(0))
    });

    rust_bridge::register("hr_host_input_poll", |args| {
        let out_addr = if !args.is_empty() {
            match args[0] {
                Value::Int(addr) => addr,
                _ => 0,
            }
        } else {
            0
        };
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        let res = driver.poll_input(out_addr);
        Ok(Value::Int(res))
    });

    rust_bridge::register("hr_host_input_has_event", |_| {
        let driver = GLOBAL_HOST_GFX.read().unwrap();
        Ok(Value::Int(if driver.has_event() { 1 } else { 0 }))
    });

    rust_bridge::register("hr_host_inject_key", |args| {
        if args.len() < 2 {
            return Err("hr_host_inject_key expects 2 arguments (scancode, pressed)".to_string());
        }
        let (sc, pr) = match (&args[0], &args[1]) {
            (Value::Int(sc), Value::Int(pr)) => (*sc as u32, *pr != 0),
            _ => return Err("hr_host_inject_key expects (int, int)".to_string()),
        };
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        driver.inject_key(sc, pr);
        Ok(Value::Int(1))
    });

    rust_bridge::register("hr_host_inject_mouse", |args| {
        if args.len() < 3 {
            return Err("hr_host_inject_mouse expects 3 arguments (x, y, buttons)".to_string());
        }
        let (x, y, btn) = match (&args[0], &args[1], &args[2]) {
            (Value::Int(x), Value::Int(y), Value::Int(btn)) => (*x as i32, *y as i32, *btn as u32),
            _ => return Err("hr_host_inject_mouse expects (int, int, int)".to_string()),
        };
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        driver.inject_mouse(x, y, btn);
        Ok(Value::Int(1))
    });

    rust_bridge::register("hr_host_inject_scroll", |args| {
        if args.len() < 2 {
            return Err("hr_host_inject_scroll expects 2 arguments (dx, dy)".to_string());
        }
        let (dx, dy) = match (&args[0], &args[1]) {
            (Value::Int(dx), Value::Int(dy)) => (*dx as i32, *dy as i32),
            _ => return Err("hr_host_inject_scroll expects (int, int)".to_string()),
        };
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        driver.inject_scroll(dx, dy);
        Ok(Value::Int(1))
    });

    rust_bridge::register("hr_host_vblank_wait", |_| {
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        driver.vblank_counter += 1;
        Ok(Value::Int(driver.vblank_counter as i64))
    });

    rust_bridge::register("hr_host_vblank_count", |_| {
        let driver = GLOBAL_HOST_GFX.read().unwrap();
        Ok(Value::Int(driver.vblank_counter as i64))
    });

    rust_bridge::register("hr_host_gfx_reset", |_| {
        let mut driver = GLOBAL_HOST_GFX.write().unwrap();
        driver.init(DEFAULT_HOST_WIDTH, DEFAULT_HOST_HEIGHT);
        Ok(Value::Int(0))
    });
}
