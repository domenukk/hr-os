//! 🚀 Host OS Runner — Executes HR-OS natively as a Linux host process.
//!
//! Provides:
//! 1) Simulated flat physical memory management with 64-bit address space.
//! 2) Monotonic host timer & tick synchronization.
//! 3) Terminal and buffered console I/O routing.
//! 4) Host Platform & Input event bridge FFI.
//! 5) Execution orchestration for `boot/src/main_host.hr`, `boot/kernel_full.hr`, or standalone `.hr` files.

use std::{
    collections::HashMap,
    io::Write,
    sync::{
        atomic::{AtomicI64, AtomicU64, Ordering},
        OnceLock, RwLock,
    },
    time::{Duration, Instant},
};

use colored::Colorize;
use hr_lang::{
    interpreter::{self, env::Env, value::Value},
    stdlib::rust_bridge,
};

// ── Host Simulated Physical Memory ─────────────────────────────────

/// Simulated flat physical memory for host execution.
#[derive(Debug)]
pub struct HostMemory {
    storage: HashMap<i64, u8>,
    size_limit: usize,
}

impl HostMemory {
    /// Creates a new HostMemory with the given maximum byte capacity.
    pub fn new(size_limit: usize) -> Self {
        Self {
            storage: HashMap::new(),
            size_limit,
        }
    }

    pub fn read_u8(&self, addr: i64) -> u8 {
        const ZERO_BYTE: u8 = 0;
        match self.storage.get(&addr).copied() {
            Some(b) => b,
            None => ZERO_BYTE,
        }
    }

    pub fn write_u8(&mut self, addr: i64, val: u8) {
        if addr >= 0 && (addr as usize) < self.size_limit {
            self.storage.insert(addr, val);
        }
    }

    pub fn read_u16(&self, addr: i64) -> u16 {
        let b0 = self.read_u8(addr) as u16;
        let b1 = self.read_u8(addr + 1) as u16;
        b0 | (b1 << 8)
    }

    pub fn write_u16(&mut self, addr: i64, val: u16) {
        let bytes = val.to_le_bytes();
        self.write_u8(addr, bytes[0]);
        self.write_u8(addr + 1, bytes[1]);
    }

    pub fn read_u32(&self, addr: i64) -> u32 {
        let b0 = self.read_u8(addr) as u32;
        let b1 = self.read_u8(addr + 1) as u32;
        let b2 = self.read_u8(addr + 2) as u32;
        let b3 = self.read_u8(addr + 3) as u32;
        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
    }

    pub fn write_u32(&mut self, addr: i64, val: u32) {
        let bytes = val.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            self.write_u8(addr + i as i64, *b);
        }
    }

    pub fn read_u64(&self, addr: i64) -> u64 {
        let mut bytes = [0u8; 8];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = self.read_u8(addr + i as i64);
        }
        u64::from_le_bytes(bytes)
    }

    pub fn write_u64(&mut self, addr: i64, val: u64) {
        let bytes = val.to_le_bytes();
        for (i, b) in bytes.iter().enumerate() {
            self.write_u8(addr + i as i64, *b);
        }
    }

    pub fn memcpy(&mut self, dst: i64, src: i64, len: usize) {
        if dst < 0 || src < 0 {
            return;
        }
        let bounded_len = len.min(self.size_limit);
        let mut temp = Vec::with_capacity(bounded_len);
        for i in 0..bounded_len {
            let Some(s_addr) = src.checked_add(i as i64) else {
                break;
            };
            temp.push(self.read_u8(s_addr));
        }
        for (i, byte) in temp.into_iter().enumerate() {
            let Some(d_addr) = dst.checked_add(i as i64) else {
                break;
            };
            self.write_u8(d_addr, byte);
        }
    }

    pub fn clear(&mut self) {
        self.storage.clear();
    }

    pub fn allocated_bytes(&self) -> usize {
        self.storage.len()
    }
}

// ── Host Console State ─────────────────────────────────────────────

/// Console state tracking terminal output, captured test buffers, and flushing.
#[derive(Debug)]
pub struct HostConsoleState {
    pub output_buffer: Vec<u8>,
    pub interactive: bool,
    pub echo_to_stdout: bool,
}

impl HostConsoleState {
    pub fn new(interactive: bool, echo_to_stdout: bool) -> Self {
        Self {
            output_buffer: Vec::new(),
            interactive,
            echo_to_stdout,
        }
    }

    fn flush_stdout_if_echo(&self) {
        if self.echo_to_stdout {
            if let Err(err) = std::io::stdout().flush() {
                if err.kind() != std::io::ErrorKind::BrokenPipe {
                    eprintln!("warning: host console stdout flush failed: {err}");
                }
            }
        }
    }

    pub fn write_byte(&mut self, byte: u8) {
        self.output_buffer.push(byte);
        if self.echo_to_stdout {
            if let Err(err) = std::io::stdout().write_all(&[byte]) {
                if err.kind() != std::io::ErrorKind::BrokenPipe {
                    eprintln!("warning: host console stdout write failed: {err}");
                }
            }
            if byte == b'\n' {
                self.flush_stdout_if_echo();
            }
        }
    }

    pub fn write_str(&mut self, msg: &str) {
        self.output_buffer.extend_from_slice(msg.as_bytes());
        if self.echo_to_stdout {
            print!("{msg}");
            self.flush_stdout_if_echo();
        }
    }

    pub fn flush(&mut self) {
        self.flush_stdout_if_echo();
    }

    pub fn get_output_string(&self) -> String {
        String::from_utf8_lossy(&self.output_buffer).into_owned()
    }

    pub fn clear(&mut self) {
        self.output_buffer.clear();
    }
}

// ── Global Host State Singletons ───────────────────────────────────

static GLOBAL_HOST_MEM: OnceLock<RwLock<HostMemory>> = OnceLock::new();
static GLOBAL_HOST_CONSOLE: OnceLock<RwLock<HostConsoleState>> = OnceLock::new();
static GLOBAL_HOST_START_TIME: OnceLock<Instant> = OnceLock::new();
static GLOBAL_TICK_FREQ: AtomicU64 = AtomicU64::new(1000);
static GLOBAL_CUSTOM_TICKS: AtomicI64 = AtomicI64::new(-1);

fn get_host_mem() -> &'static RwLock<HostMemory> {
    GLOBAL_HOST_MEM.get_or_init(|| RwLock::new(HostMemory::new(2 * 1024 * 1024 * 1024)))
}

pub fn clear_host_mem() {
    if let Some(mem) = GLOBAL_HOST_MEM.get() {
        mem.write().unwrap().clear();
    }
}

fn get_host_console() -> &'static RwLock<HostConsoleState> {
    GLOBAL_HOST_CONSOLE.get_or_init(|| RwLock::new(HostConsoleState::new(false, false)))
}

fn get_host_start_time() -> Instant {
    *GLOBAL_HOST_START_TIME.get_or_init(Instant::now)
}

// ── Host OS Configuration & Statistics ─────────────────────────────

/// Configuration parameters for launching HR-OS on the host.
#[derive(Debug, Clone)]
pub struct HostOsConfig {
    /// Target file path to boot (e.g. `boot/src/main_host.hr` or `boot/kernel_full.hr`).
    pub file: String,
    /// Maximum simulated physical memory capacity in bytes.
    pub simulated_memory_size: usize,
    /// Monotonic timer frequency in Hz.
    pub tick_freq_hz: u64,
    /// Whether terminal I/O is attached to interactive standard I/O.
    pub interactive: bool,
    /// Echo console output directly to host stdout.
    pub echo_to_stdout: bool,
    /// Execution timeout in milliseconds (optional).
    pub timeout_ms: Option<u64>,
    /// Enable JIT compilation for host runner if supported.
    pub jit: bool,
}

impl Default for HostOsConfig {
    fn default() -> Self {
        Self {
            file: "boot/src/main_host.hr".to_string(),
            simulated_memory_size: 128 * 1024 * 1024, // 128 MB
            tick_freq_hz: 1000,
            interactive: false,
            echo_to_stdout: false,
            timeout_ms: None,
            jit: false,
        }
    }
}

impl HostOsConfig {
    pub fn new(file: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            ..Default::default()
        }
    }

    pub fn with_interactive(mut self, interactive: bool) -> Self {
        self.interactive = interactive;
        self.echo_to_stdout = interactive;
        self
    }

    pub fn with_echo(mut self, echo: bool) -> Self {
        self.echo_to_stdout = echo;
        self
    }

    pub fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn with_jit(mut self, jit: bool) -> Self {
        self.jit = jit;
        self
    }
}

/// Statistics and output collected from a Host OS run.
#[derive(Debug, Clone)]
pub struct HostOsStats {
    pub file: String,
    pub elapsed_duration: std::time::Duration,
    pub ticks_elapsed: u64,
    pub bytes_allocated: usize,
    pub output: String,
    pub exit_code: i32,
}

// ── Host OS Runner ─────────────────────────────────────────────────

/// The Host OS Runner executes HR-OS kernel code natively on Linux.
pub struct HostOsRunner {
    config: HostOsConfig,
    start_time: Instant,
}

impl HostOsRunner {
    pub fn new(config: HostOsConfig) -> Self {
        Self {
            config,
            start_time: Instant::now(),
        }
    }

    /// Returns elapsed execution time since runner instantiation.
    pub fn elapsed(&self) -> Duration {
        self.start_time.elapsed()
    }

    /// Reset all simulated memory, console buffers, and timers.
    pub fn reset() {
        get_host_mem()
            .write()
            .unwrap_or_else(|err| {
                eprintln!("warning: host memory lock poisoned during reset: {err}");
                err.into_inner()
            })
            .clear();
        get_host_console()
            .write()
            .unwrap_or_else(|err| {
                eprintln!("warning: host console lock poisoned during reset: {err}");
                err.into_inner()
            })
            .clear();
        GLOBAL_CUSTOM_TICKS.store(-1, Ordering::SeqCst);
        rust_bridge::clear_simulated_memory();
    }

    /// Manually override monotonic ticks (useful for deterministic tests).
    pub fn set_custom_ticks(ticks: i64) {
        GLOBAL_CUSTOM_TICKS.store(ticks, Ordering::SeqCst);
    }

    /// Register default host HAL bridge without requiring runner instance.
    pub fn register_default_bridge() {
        let config = HostOsConfig::default();
        let runner = HostOsRunner::new(config);
        runner.register_host_bridge();
    }

    /// Register all Host HAL bridge functions into the global Rust bridge.
    pub fn register_host_bridge(&self) {
        GLOBAL_TICK_FREQ.store(self.config.tick_freq_hz, Ordering::SeqCst);

        // Update console echo settings
        {
            let mut console = get_host_console().write().unwrap_or_else(|err| {
                eprintln!("warning: host console lock poisoned during register: {err}");
                err.into_inner()
            });
            console.interactive = self.config.interactive;
            console.echo_to_stdout = self.config.echo_to_stdout;
        }

        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // 1. Host Console FFI
            rust_bridge::register("hr_host_write_byte", |args| {
                if args.is_empty() {
                    return Err("hr_host_write_byte expects 1 arg (byte)".to_string());
                }
                if let Value::Int(b) = &args[0] {
                    let byte = (*b & 0xFF) as u8;
                    get_host_console()
                        .write()
                        .unwrap_or_else(|err| {
                            eprintln!("warning: host console lock poisoned in write_byte: {err}");
                            err.into_inner()
                        })
                        .write_byte(byte);
                    Ok(Value::Int(0))
                } else {
                    Err("hr_host_write_byte expects int".to_string())
                }
            });

            rust_bridge::register("hr_host_write_str", |args| {
                if args.is_empty() {
                    return Err("hr_host_write_str expects 1 arg (msg)".to_string());
                }
                let text = match &args[0] {
                    Value::Str(s) => s.clone(),
                    Value::Int(addr) => {
                        // C-string pointer in simulated memory
                        let mem = get_host_mem().read().unwrap();
                        let mut bytes = Vec::new();
                        let mut curr = *addr;
                        while curr >= 0 && bytes.len() < mem.size_limit {
                            let b = mem.read_u8(curr);
                            if b == 0 {
                                break;
                            }
                            bytes.push(b);
                            let Some(next) = curr.checked_add(1) else {
                                break;
                            };
                            curr = next;
                        }
                        String::from_utf8_lossy(&bytes).into_owned()
                    }
                    other => format!("{other}"),
                };
                get_host_console()
                    .write()
                    .unwrap_or_else(|err| {
                        eprintln!("warning: host console lock poisoned in write_str: {err}");
                        err.into_inner()
                    })
                    .write_str(&text);
                Ok(Value::Int(text.len() as i64))
            });

            rust_bridge::register("hr_host_read_byte", |_args| {
                // Non-blocking read from mock or stdin
                Ok(Value::Int(0 - 1))
            });

            rust_bridge::register("hr_host_flush", |_args| {
                get_host_console()
                    .write()
                    .unwrap_or_else(|err| {
                        eprintln!("warning: host console lock poisoned in flush: {err}");
                        err.into_inner()
                    })
                    .flush();
                Ok(Value::Void)
            });

            // 2. Monotonic Timer FFI
            rust_bridge::register("hr_host_get_ticks", |_args| {
                let custom = GLOBAL_CUSTOM_TICKS.load(Ordering::SeqCst);
                if custom >= 0 {
                    return Ok(Value::Int(custom));
                }
                let elapsed = get_host_start_time().elapsed();
                let freq = GLOBAL_TICK_FREQ.load(Ordering::SeqCst);
                let ticks = (elapsed.as_secs_f64() * freq as f64) as i64;
                Ok(Value::Int(ticks))
            });

            rust_bridge::register("hr_get_ticks", |_args| {
                let custom = GLOBAL_CUSTOM_TICKS.load(Ordering::SeqCst);
                if custom >= 0 {
                    return Ok(Value::Int(custom));
                }
                let elapsed = get_host_start_time().elapsed();
                let freq = GLOBAL_TICK_FREQ.load(Ordering::SeqCst);
                let ticks = (elapsed.as_secs_f64() * freq as f64) as i64;
                Ok(Value::Int(ticks))
            });

            rust_bridge::register("hr_host_sleep_ms", |args| {
                if let Some(Value::Int(ms)) = args.first() {
                    if *ms > 0 {
                        std::thread::sleep(std::time::Duration::from_millis(*ms as u64));
                    }
                }
                Ok(Value::Void)
            });

            rust_bridge::register("hr_pit_init", |args| {
                if let Some(Value::Int(freq)) = args.first() {
                    if *freq > 0 {
                        GLOBAL_TICK_FREQ.store(*freq as u64, Ordering::SeqCst);
                    }
                }
                Ok(Value::Void)
            });

            // 3. Host Platform & Input FFI
            rust_bridge::register("hr_host_poll_key", |_args| {
                Ok(Value::Int(0 - 1)) // No key pressed in default non-interactive
            });

            rust_bridge::register("hr_host_key_to_ascii", |args| {
                if let Some(Value::Int(sc)) = args.first() {
                    let ch = match *sc {
                        1..=10 => *sc + 48,
                        28 => 10, // Enter
                        57 => 32, // Space
                        _ => *sc,
                    };
                    Ok(Value::Int(ch))
                } else {
                    Ok(Value::Int(0 - 1))
                }
            });

            rust_bridge::register("hr_host_platform_info", |args| {
                let info_type = match args.first() {
                    Some(Value::Int(n)) => *n,
                    _ => 0,
                };

                let res = match info_type {
                    0 => 1,                      // Platform Kind: 1 = Linux Host
                    1 => num_cpus::get() as i64, // CPU Core Count
                    2 => 128 * 1024 * 1024,      // Simulated Phys RAM bytes
                    3 => 64,                     // 64-bit Architecture
                    _ => 0,
                };
                Ok(Value::Int(res))
            });

            // 4. Memory Bridge Synchronized with HostMemory
            rust_bridge::register("hr_memory_write_u8", |args| {
                if args.len() != 2 {
                    return Err("hr_memory_write_u8 expects (addr, val)".to_string());
                }
                match (&args[0], &args[1]) {
                    (Value::Int(addr), Value::Int(val)) => {
                        let mut mem = get_host_mem().write().unwrap();
                        mem.write_u8(*addr, (*val & 0xFF) as u8);
                        Ok(Value::Int(0))
                    }
                    _ => Err("hr_memory_write_u8 expects (int, int)".to_string()),
                }
            });

            rust_bridge::register("hr_memory_read_u8", |args| {
                if args.len() != 1 {
                    return Err("hr_memory_read_u8 expects (addr)".to_string());
                }
                match &args[0] {
                    Value::Int(addr) => {
                        let mem = get_host_mem().read().unwrap();
                        Ok(Value::Int(mem.read_u8(*addr) as i64))
                    }
                    _ => Err("hr_memory_read_u8 expects int".to_string()),
                }
            });

            rust_bridge::register("hr_memory_write_u16", |args| {
                if args.len() != 2 {
                    return Err("hr_memory_write_u16 expects (addr, val)".to_string());
                }
                match (&args[0], &args[1]) {
                    (Value::Int(addr), Value::Int(val)) => {
                        let mut mem = get_host_mem().write().unwrap();
                        mem.write_u16(*addr, *val as u16);
                        Ok(Value::Int(0))
                    }
                    _ => Err("hr_memory_write_u16 expects (int, int)".to_string()),
                }
            });

            rust_bridge::register("hr_memory_read_u16", |args| {
                if args.len() != 1 {
                    return Err("hr_memory_read_u16 expects (addr)".to_string());
                }
                match &args[0] {
                    Value::Int(addr) => {
                        let mem = get_host_mem().read().unwrap();
                        Ok(Value::Int(mem.read_u16(*addr) as i64))
                    }
                    _ => Err("hr_memory_read_u16 expects int".to_string()),
                }
            });

            rust_bridge::register("hr_memory_write_u32", |args| {
                if args.len() != 2 {
                    return Err("hr_memory_write_u32 expects (addr, val)".to_string());
                }
                match (&args[0], &args[1]) {
                    (Value::Int(addr), Value::Int(val)) => {
                        let mut mem = get_host_mem().write().unwrap();
                        mem.write_u32(*addr, *val as u32);
                        Ok(Value::Int(0))
                    }
                    _ => Err("hr_memory_write_u32 expects (int, int)".to_string()),
                }
            });

            rust_bridge::register("hr_memory_read_u32", |args| {
                if args.len() != 1 {
                    return Err("hr_memory_read_u32 expects (addr)".to_string());
                }
                match &args[0] {
                    Value::Int(addr) => {
                        let mem = get_host_mem().read().unwrap();
                        Ok(Value::Int(mem.read_u32(*addr) as i64))
                    }
                    _ => Err("hr_memory_read_u32 expects int".to_string()),
                }
            });

            rust_bridge::register("hr_memory_write_u64", |args| {
                if args.len() != 2 {
                    return Err("hr_memory_write_u64 expects (addr, val)".to_string());
                }
                match (&args[0], &args[1]) {
                    (Value::Int(addr), Value::Int(val)) => {
                        let mut mem = get_host_mem().write().unwrap();
                        mem.write_u64(*addr, *val as u64);
                        Ok(Value::Int(0))
                    }
                    _ => Err("hr_memory_write_u64 expects (int, int)".to_string()),
                }
            });

            rust_bridge::register("hr_memory_read_u64", |args| {
                if args.len() != 1 {
                    return Err("hr_memory_read_u64 expects (addr)".to_string());
                }
                match &args[0] {
                    Value::Int(addr) => {
                        let mem = get_host_mem().read().unwrap();
                        Ok(Value::Int(mem.read_u64(*addr) as i64))
                    }
                    _ => Err("hr_memory_read_u64 expects int".to_string()),
                }
            });

            rust_bridge::register("hr_memcpy", |args| {
                if args.len() != 3 {
                    return Err("hr_memcpy expects (dst, src, len)".to_string());
                }
                match (&args[0], &args[1], &args[2]) {
                    (Value::Int(dst), Value::Int(src), Value::Int(len)) => {
                        if *dst < 0 || *src < 0 || *len < 0 {
                            return Err(format!(
                                "hr_memcpy expects non-negative (dst={dst}, src={src}, len={len})"
                            ));
                        }
                        let mut mem = get_host_mem().write().unwrap();
                        if (*len as usize) > mem.size_limit {
                            return Err(format!(
                                "hr_memcpy length {len} exceeds simulated memory limit {}",
                                mem.size_limit
                            ));
                        }
                        mem.memcpy(*dst, *src, *len as usize);
                        Ok(Value::Int(0))
                    }
                    _ => Err("hr_memcpy expects (int, int, int)".to_string()),
                }
            });

            rust_bridge::register("hr_print_str", |args| {
                if let Some(arg) = args.first() {
                    let msg = match arg {
                        Value::Str(s) => s.clone(),
                        Value::Int(n) => n.to_string(),
                        other => other.to_string(),
                    };
                    get_host_console()
                        .write()
                        .unwrap_or_else(|err| {
                            eprintln!("warning: host console lock poisoned in hr_print_str: {err}");
                            err.into_inner()
                        })
                        .write_str(&msg);
                }
                Ok(Value::Void)
            });

            rust_bridge::register("hr_print_int", |args| {
                if let Some(Value::Int(n)) = args.first() {
                    let msg = n.to_string();
                    get_host_console()
                        .write()
                        .unwrap_or_else(|err| {
                            eprintln!("warning: host console lock poisoned in hr_print_int: {err}");
                            err.into_inner()
                        })
                        .write_str(&msg);
                }
                Ok(Value::Void)
            });

            // 5. Driver & Hardware Stubs for host execution
            rust_bridge::register("hr_arch_id", |_args| Ok(Value::Int(1))); // 1 = x86_64 host
            rust_bridge::register("hr_fb_init", |_args| Ok(Value::Int(1)));
            rust_bridge::register("hr_mouse_init", |_args| Ok(Value::Int(1)));
            rust_bridge::register("hr_mouse_x", |_args| Ok(Value::Int(400)));
            rust_bridge::register("hr_mouse_y", |_args| Ok(Value::Int(300)));
            rust_bridge::register("hr_kb_has_key", |_args| Ok(Value::Int(0)));
            rust_bridge::register("hr_kb_get_key", |_args| Ok(Value::Int(0)));
            rust_bridge::register("hr_scancode_to_ascii", |args| {
                if let Some(Value::Int(sc)) = args.first() {
                    Ok(Value::Int(*sc))
                } else {
                    Ok(Value::Int(0))
                }
            });
            rust_bridge::register("hr_alloc_cleanup", |_args| Ok(Value::Void));
            rust_bridge::register("hr_alloc_used", |_args| Ok(Value::Int(1024 * 1024)));
            rust_bridge::register("hr_alloc_total", |_args| Ok(Value::Int(128 * 1024 * 1024)));
            rust_bridge::register("hr_jit_init_symbols", |_args| Ok(Value::Void));
            rust_bridge::register("hr_fxsave", |_args| Ok(Value::Void));
            rust_bridge::register("hr_fxrstor", |_args| Ok(Value::Void));
            rust_bridge::register("hr_frame_ref_inc", |args| {
                let Some(Value::Int(phys)) = args.first() else {
                    return Err("hr_frame_ref_inc expects (phys)".to_string());
                };
                if *phys < 0 {
                    return Ok(Value::Int(0));
                }
                let page = *phys & !4_095;
                if (rust_bridge::SIM_REFCOUNT_MIN_PHYS..rust_bridge::SIM_REFCOUNT_MAX_PHYS)
                    .contains(&page)
                {
                    let slot = rust_bridge::SIM_REFCOUNT_BASE
                        + ((page - rust_bridge::SIM_REFCOUNT_MIN_PHYS) / 4_096) * 4;
                    let mut mem = get_host_mem().write().unwrap();
                    let next = mem.read_u32(slot).saturating_add(1);
                    mem.write_u32(slot, next);
                    return Ok(Value::Int(next as i64));
                }
                Ok(Value::Int(1))
            });
            rust_bridge::register("hr_frame_ref_dec", |args| {
                let Some(Value::Int(phys)) = args.first() else {
                    return Err("hr_frame_ref_dec expects (phys)".to_string());
                };
                if *phys < 0 {
                    return Ok(Value::Int(0));
                }
                let page = *phys & !4_095;
                if (rust_bridge::SIM_REFCOUNT_MIN_PHYS..rust_bridge::SIM_REFCOUNT_MAX_PHYS)
                    .contains(&page)
                {
                    let slot = rust_bridge::SIM_REFCOUNT_BASE
                        + ((page - rust_bridge::SIM_REFCOUNT_MIN_PHYS) / 4_096) * 4;
                    let mut mem = get_host_mem().write().unwrap();
                    let next = mem.read_u32(slot).saturating_sub(1);
                    mem.write_u32(slot, next);
                    return Ok(Value::Int(next as i64));
                }
                Ok(Value::Int(0))
            });
            rust_bridge::register("hr_copy_from_user", |args| {
                let [Value::Int(kdst), Value::Int(usrc), Value::Int(len)] = args.as_slice() else {
                    return Err("hr_copy_from_user expects (kdst, usrc, len)".to_string());
                };
                if !rust_bridge::validate_sim_user_range(*usrc, *len) || *kdst < 4_096 {
                    return Ok(Value::Int(-14));
                }
                if *len > 0 {
                    get_host_mem()
                        .write()
                        .unwrap()
                        .memcpy(*kdst, *usrc, *len as usize);
                }
                Ok(Value::Int(0))
            });
            rust_bridge::register("hr_copy_to_user", |args| {
                let [Value::Int(udst), Value::Int(ksrc), Value::Int(len)] = args.as_slice() else {
                    return Err("hr_copy_to_user expects (udst, ksrc, len)".to_string());
                };
                if !rust_bridge::validate_sim_user_range(*udst, *len) || *ksrc < 4_096 {
                    return Ok(Value::Int(-14));
                }
                if *len > 0 {
                    get_host_mem()
                        .write()
                        .unwrap()
                        .memcpy(*udst, *ksrc, *len as usize);
                }
                Ok(Value::Int(0))
            });
        });
    }
}

/// Recursively bundles a source file and its local `tax` dependencies into a unified flat HR program.
pub fn load_source_bundled_for_test(
    file_path: &str,
    visited: &mut rustc_hash::FxHashSet<String>,
) -> Result<String, String> {
    load_source_bundled(file_path, visited)
}

fn load_source_bundled(
    file_path: &str,
    visited: &mut rustc_hash::FxHashSet<String>,
) -> Result<String, String> {
    let canonical = std::fs::canonicalize(file_path)
        .map_err(|e| format!("Could not canonicalize '{file_path}': {e}"))?
        .to_string_lossy()
        .into_owned();

    if visited.contains(&canonical) {
        return Ok(String::new());
    }
    visited.insert(canonical);

    let content = std::fs::read_to_string(file_path)
        .map_err(|e| format!("Could not read '{file_path}': {e}"))?;

    let base_dir = std::path::Path::new(file_path)
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."));

    let mut result = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("tax ") {
            let rest = match trimmed.strip_prefix("tax ") {
                Some(s) => s,
                None => trimmed,
            };
            let rest = match rest.split('>').next() {
                Some(s) => s.trim(),
                None => rest.trim(),
            };
            let rest = match rest.strip_suffix(">_<") {
                Some(s) => s.trim(),
                None => rest.trim(),
            };
            let parts: Vec<&str> = rest.split("'s ").collect();
            let subpath = if parts.len() == 2 {
                format!("{}/{}.hr", parts[0].trim(), parts[1].trim())
            } else if parts.len() == 1 {
                let p = parts[0].trim().replace('\'', "/");
                format!("{p}.hr")
            } else {
                format!("{rest}.hr")
            };

            let candidate1 = base_dir.join(&subpath);
            let candidate2 = if let Some(parent) = base_dir.parent() {
                parent.join(&subpath)
            } else {
                candidate1.clone()
            };
            let candidate3 = std::path::Path::new("boot/src").join(&subpath);
            let candidate4 = std::path::Path::new("boot/src/hal").join(&subpath);

            let target_candidate = if candidate1.exists() {
                Some(candidate1)
            } else if candidate2.exists() {
                Some(candidate2)
            } else if candidate3.exists() {
                Some(candidate3)
            } else if candidate4.exists() {
                Some(candidate4)
            } else {
                None
            };

            if let Some(cand) = target_candidate {
                let bundled = load_source_bundled(&cand.to_string_lossy(), visited)?;
                result.push_str(&bundled);
                result.push('\n');
            }
        } else {
            result.push_str(line);
            result.push('\n');
        }
    }

    Ok(result)
}

impl HostOsRunner {
    /// Execute the configured HR file and return execution statistics.
    pub fn run(&mut self) -> Result<HostOsStats, String> {
        let file_path = &self.config.file;
        let mut visited = rustc_hash::FxHashSet::default();
        let source = load_source_bundled(file_path, &mut visited)?;

        self.register_host_bridge();

        let start = Instant::now();

        // Compile pipeline on flat bundled source
        let tokens = hr_lang::lexer::tokenize(&source).map_err(|errs| {
            let err_strs: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
            err_strs.join("\n")
        })?;

        let program = hr_lang::parser::parse(tokens).map_err(|errs| {
            let err_strs: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
            err_strs.join("\n")
        })?;

        hr_lang::types::check(&program).map_err(|errs| {
            let err_strs: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
            err_strs.join("\n")
        })?;

        hr_lang::consent::check_consent(&program).map_err(|errs| {
            let err_strs: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
            err_strs.join("\n")
        })?;

        hr_lang::borrow_checker::check_program(&program).map_err(|errs| {
            let err_strs: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
            err_strs.join("\n")
        })?;

        // Execute via interpreter
        let mut env = Env::new();
        if let Some(parent_dir) = std::path::Path::new(file_path).parent() {
            env.set_module_search_path(parent_dir.to_path_buf());
        }
        interpreter::interpret_with_env(&program, &mut env).map_err(|errs| {
            let err_strs: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
            err_strs.join("\n")
        })?;

        let elapsed = start.elapsed();
        let console_output = get_host_console().read().unwrap().get_output_string();
        let bytes_allocated = get_host_mem().read().unwrap().allocated_bytes();
        let ticks = (elapsed.as_secs_f64() * self.config.tick_freq_hz as f64) as u64;

        Ok(HostOsStats {
            file: file_path.clone(),
            elapsed_duration: elapsed,
            ticks_elapsed: ticks,
            bytes_allocated,
            output: console_output,
            exit_code: 0,
        })
    }
}

/// Helper function to run a host OS file with default configuration.
pub fn run_host_os(file: &str) -> Result<HostOsStats, String> {
    let config = HostOsConfig::new(file);
    let mut runner = HostOsRunner::new(config);
    runner.run()
}

// ── CLI Handlers for `host-run` and `test-host` ─────────────────────

/// Executes the `hr host-run [file.hr]` CLI subcommand.
pub fn cmd_host_run(file: Option<&str>, jit: bool, timeout_ms: Option<u64>) -> Result<(), i32> {
    const DEFAULT_HOST_ENTRY: &str = "boot/src/main_host.hr";
    let target_file = match file {
        Some(path) => path,
        None => DEFAULT_HOST_ENTRY,
    };

    eprintln!(
        "{}",
        format!("🐧 Booting HR-OS Host Runner for '{target_file}' on Linux...")
            .cyan()
            .bold()
    );

    let config = HostOsConfig::new(target_file)
        .with_interactive(true)
        .with_echo(true)
        .with_jit(jit)
        .with_timeout_ms(timeout_ms);

    let mut runner = HostOsRunner::new(config);

    match runner.run() {
        Ok(stats) => {
            eprintln!(
                "{}",
                format!(
                    "✅ HR-OS Host Runner exited cleanly in {:.3}s ({} simulated ticks, {} bytes RAM used).",
                    stats.elapsed_duration.as_secs_f64(),
                    stats.ticks_elapsed,
                    stats.bytes_allocated
                ).green().bold()
            );
            Ok(())
        }
        Err(err) => {
            eprintln!(
                "{}",
                format!("💀 Host OS Execution Error: {err}").red().bold()
            );
            Err(1)
        }
    }
}

/// Executes the `hr test-host [file.hr]` CLI subcommand.
pub fn cmd_test_host(file: Option<&str>) -> Result<(), i32> {
    eprintln!(
        "{}",
        "🧪 Running HR-OS Host Platform Test Suite...".cyan().bold()
    );

    let target_files = if let Some(f) = file {
        vec![f.to_string()]
    } else {
        vec!["boot/src/main_host.hr".to_string()]
    };

    let mut passed = 0;
    let mut failed = 0;

    for target in &target_files {
        eprint!("  Testing {} ... ", target);
        let config = HostOsConfig::new(target).with_echo(false);
        let mut runner = HostOsRunner::new(config);

        match runner.run() {
            Ok(_) => {
                eprintln!("{}", "PASS".green().bold());
                passed += 1;
            }
            Err(e) => {
                eprintln!("{}", "FAIL".red().bold());
                eprintln!("    Error: {e}");
                failed += 1;
            }
        }
    }

    eprintln!(
        "{}",
        format!("\nTest Results: {} passed, {} failed.", passed, failed).bold()
    );

    if failed == 0 {
        Ok(())
    } else {
        Err(1)
    }
}

// ── Simple fallback for num_cpus ───────────────────────────────────
mod num_cpus {
    pub fn get() -> usize {
        match std::thread::available_parallelism() {
            Ok(n) => n.get(),
            Err(err) => {
                eprintln!("warning: available_parallelism query failed: {err}");
                4
            }
        }
    }
}
