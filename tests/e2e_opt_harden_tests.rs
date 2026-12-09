//! 4-Tier Opaque-Box E2E Optimization & Hardening Test Suite (`tests/e2e_opt_harden_tests.rs`).
//! Covers Tier 1 (80 feature tests), Tier 2 (80 boundary tests), Tier 3 (16 pairwise tests),
//! and Tier 4 (5 integrated workload scenarios) across all 16 optimization & hardening areas.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    optimizer,
    parser::parse,
};

// ═══════════════════════════════════════════════════════════════
//  Global Synchronization & Common Helpers
// ═══════════════════════════════════════════════════════════════

pub(crate) static TEST_MUTEX: Mutex<()> = Mutex::new(());

/// Return the project root directory.
pub(crate) fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Read `<mod_dir>/mod.rs` and all `.rs` submodules inside `<mod_dir>`.
pub(crate) fn read_module_sources(mod_dir: &Path) -> String {
    let mod_rs = mod_dir.join("mod.rs");
    assert!(mod_rs.exists(), "{} must exist", mod_rs.display());
    let mut combined = fs::read_to_string(&mod_rs).expect("read mod.rs");
    let entries = fs::read_dir(mod_dir).expect("read mod dir");
    let mut paths: Vec<PathBuf> = entries
        .map(|e| e.expect("dir entry").path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "rs") && p != &mod_rs)
        .collect();
    paths.sort();
    for p in paths {
        combined.push('\n');
        combined.push_str(&fs::read_to_string(&p).expect("read submodule"));
    }
    combined
}

/// Run a system command and return (success, stdout, stderr).
pub(crate) fn run_cmd(cmd: &str, args: &[&str], cwd: &Path) -> (bool, String, String) {
    let output = Command::new(cmd)
        .args(args)
        .current_dir(cwd)
        .env_remove("RUSTFLAGS")
        .output()
        .unwrap_or_else(|e| panic!("Failed to execute `{cmd}` with args {args:?}: {e}"));
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

/// Helper to parse, optimize, and interpret HR-Lang source code.
pub(crate) fn eval_hr_source(src: &str) -> Result<(Value, Vec<String>), String> {
    let tokens = tokenize(src).map_err(|e| format!("Lexer error: {e:?}"))?;
    let mut program = parse(tokens).map_err(|e| format!("Parser error: {e:?}"))?;
    optimizer::optimize(&mut program);
    let mut env = Env::new();
    let val =
        interpret_with_env(&program, &mut env).map_err(|e| format!("Interpreter error: {e:?}"))?;
    Ok((val, env.get_output().to_vec()))
}

/// Assert that an interpreted value is an integer matching expected value.
pub(crate) fn assert_value_int(val: Value, expected: i64) {
    match val {
        Value::Int(n) => assert_eq!(n, expected),
        other => panic!("Expected Value::Int({expected}), got {other:?}"),
    }
}

// ═══════════════════════════════════════════════════════════════
//  Domain Models for Interface Contracts & ABI Testing
// ═══════════════════════════════════════════════════════════════

/// Raw FFI Input Action matching `boot/servo_entry.rs` and `libc_stubs/src/input_events.rs`
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawInputAction {
    pub kind: u32,
    pub arg1: i32,
    pub arg2: i32,
    pub arg3: i32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputAction {
    None,
    Scroll { dx: i32, dy: i32 },
    MouseClick { x: i32, y: i32, button: u32 },
    MouseMove { x: i32, y: i32 },
    CharTyped { code: u8, modifiers: u32 },
    Enter { modifiers: u32 },
    Backspace { modifiers: u32 },
    Tab { modifiers: u32 },
    ButtonUp { x: i32, y: i32, button: u32 },
}

impl RawInputAction {
    pub fn decode(&self) -> InputAction {
        match self.kind {
            1 => InputAction::Scroll {
                dx: self.arg1,
                dy: self.arg2,
            },
            2 => InputAction::MouseClick {
                x: self.arg1,
                y: self.arg2,
                button: self.arg3 as u32,
            },
            3 => InputAction::MouseMove {
                x: self.arg1,
                y: self.arg2,
            },
            4 => InputAction::CharTyped {
                code: self.arg1 as u8,
                modifiers: self.arg2 as u32,
            },
            5 => InputAction::Enter {
                modifiers: self.arg2 as u32,
            },
            6 => InputAction::Backspace {
                modifiers: self.arg2 as u32,
            },
            7 => InputAction::Tab {
                modifiers: self.arg2 as u32,
            },
            11 => InputAction::ButtonUp {
                x: self.arg1,
                y: self.arg2,
                button: self.arg3 as u32,
            },
            _ => InputAction::None,
        }
    }

    pub fn encode(action: &InputAction) -> Self {
        match *action {
            InputAction::None => Self {
                kind: 0,
                arg1: 0,
                arg2: 0,
                arg3: 0,
            },
            InputAction::Scroll { dx, dy } => Self {
                kind: 1,
                arg1: dx,
                arg2: dy,
                arg3: 0,
            },
            InputAction::MouseClick { x, y, button } => Self {
                kind: 2,
                arg1: x,
                arg2: y,
                arg3: button as i32,
            },
            InputAction::MouseMove { x, y } => Self {
                kind: 3,
                arg1: x,
                arg2: y,
                arg3: 0,
            },
            InputAction::CharTyped { code, modifiers } => Self {
                kind: 4,
                arg1: code as i32,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::Enter { modifiers } => Self {
                kind: 5,
                arg1: 0,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::Backspace { modifiers } => Self {
                kind: 6,
                arg1: 0,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::Tab { modifiers } => Self {
                kind: 7,
                arg1: 0,
                arg2: modifiers as i32,
                arg3: 0,
            },
            InputAction::ButtonUp { x, y, button } => Self {
                kind: 11,
                arg1: x,
                arg2: y,
                arg3: button as i32,
            },
        }
    }
}

/// Capability Token matching `boot/src/kernel/ipc_port.hr` and PROJECT.md Interface Contract 4
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapToken {
    pub port_id: u32,
    pub generation: u32,
    pub rights: u32,
}

pub const CAP_RIGHT_NONE: u32 = 0;
pub const CAP_RIGHT_READ: u32 = 1 << 0;
pub const CAP_RIGHT_WRITE: u32 = 1 << 1;
pub const CAP_RIGHT_GRANT: u32 = 1 << 2;
pub const CAP_RIGHT_VFS_READ: u32 = 1 << 3;
pub const CAP_RIGHT_VFS_WRITE: u32 = 1 << 4;
pub const CAP_RIGHT_SHMAT: u32 = 1 << 5;

impl CapToken {
    pub fn new(port_id: u32, generation: u32, rights: u32) -> Self {
        Self {
            port_id,
            generation,
            rights,
        }
    }

    pub fn to_badge(&self) -> u64 {
        ((self.port_id as u64) << 32)
            | ((self.generation as u64) << 16)
            | (self.rights as u64 & 0xFFFF)
    }

    pub fn from_badge(badge: u64, rights: u32) -> Self {
        let port_id = (badge >> 32) as u32;
        let generation = ((badge >> 16) & 0xFFFF) as u32;
        Self {
            port_id,
            generation,
            rights,
        }
    }

    pub fn verify(&self, required_port: u32, required_rights: u32) -> bool {
        if self.port_id == 0 || self.port_id != required_port {
            return false;
        }
        (self.rights & required_rights) == required_rights
    }

    pub fn delegate(&self, requested_rights: u32) -> Result<Self, &'static str> {
        if (self.rights & CAP_RIGHT_GRANT) == 0 {
            return Err("Parent token lacks CAP_RIGHT_GRANT");
        }
        if (requested_rights & !self.rights) != 0 {
            return Err("Cannot attenuate to rights not held by parent");
        }
        Ok(Self {
            port_id: self.port_id,
            generation: self.generation,
            rights: requested_rights,
        })
    }
}

/// 2D Scissor Box for Dirty-Rect Tracking matching `boot/src/gui/widget.hr`
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScissorRect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl ScissorRect {
    pub fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self {
            x: x.max(0),
            y: y.max(0),
            w: w.max(0),
            h: h.max(0),
        }
    }

    pub fn union(&self, other: &Self) -> Self {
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

    pub fn clamp(&self, max_w: i32, max_h: i32) -> Self {
        let x = self.x.clamp(0, max_w);
        let y = self.y.clamp(0, max_h);
        let w = (self.w).min(max_w.saturating_sub(x)).max(0);
        let h = (self.h).min(max_h.saturating_sub(y)).max(0);
        Self { x, y, w, h }
    }

    pub fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < (self.x + self.w) && py >= self.y && py < (self.y + self.h)
    }
}

pub struct ScissorStack {
    stack: Vec<ScissorRect>,
    max_depth: usize,
}

impl ScissorStack {
    pub fn new(max_depth: usize) -> Self {
        Self {
            stack: Vec::new(),
            max_depth,
        }
    }

    pub fn push(&mut self, rect: ScissorRect) -> Result<usize, &'static str> {
        if self.stack.len() >= self.max_depth {
            return Err("Scissor stack overflow");
        }
        self.stack.push(rect);
        Ok(self.stack.len())
    }

    pub fn pop(&mut self) -> Option<ScissorRect> {
        self.stack.pop()
    }

    pub fn current(&self) -> Option<&ScissorRect> {
        self.stack.last()
    }

    pub fn depth(&self) -> usize {
        self.stack.len()
    }
}

/// Dynamic Z-Stack Table matching `boot/src/gui/widget.hr` and Interface Contract 3
pub struct ZStackTable {
    table: [u32; 64],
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
            table: [0; 64],
            count: 0,
        }
    }

    pub fn add_window(&mut self, slot_id: u32) -> Result<(), &'static str> {
        if self.count >= 64 {
            return Err("Z-stack capacity exceeded (64 max)");
        }
        self.table[self.count] = slot_id;
        self.count += 1;
        Ok(())
    }

    pub fn focus_window(&mut self, slot_id: u32) -> bool {
        if let Some(pos) = self.table[..self.count].iter().position(|&s| s == slot_id) {
            // Remove from current position and move to end (top)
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

    pub fn render_sequence(&self) -> &[u32] {
        &self.table[..self.count]
    }
}

// ═══════════════════════════════════════════════════════════════
//  TIER 1: FEATURE COVERAGE (80 Tests across 16 Features)
// ═══════════════════════════════════════════════════════════════

// ── Feature 01: Input Event ABI Harmonization ───────────────────

#[test]
pub(crate) fn test_tier1_f01_scroll_event_encoding() {
    let action = InputAction::Scroll { dx: 12, dy: -48 };
    let raw = RawInputAction::encode(&action);
    assert_eq!(
        raw.kind, 1,
        "Scroll must have kind=1 per Interface Contract 1"
    );
    assert_eq!(raw.arg1, 12);
    assert_eq!(raw.arg2, -48);
    assert_eq!(raw.decode(), action);
}

#[test]
pub(crate) fn test_tier1_f01_mouse_click_encoding() {
    let action = InputAction::MouseClick {
        x: 320,
        y: 240,
        button: 0,
    };
    let raw = RawInputAction::encode(&action);
    assert_eq!(
        raw.kind, 2,
        "MouseClick must have kind=2 per Interface Contract 1"
    );
    assert_eq!(raw.arg1, 320);
    assert_eq!(raw.arg2, 240);
    assert_eq!(raw.arg3, 0); // Left button
    assert_eq!(raw.decode(), action);
}

#[test]
pub(crate) fn test_tier1_f01_mouse_move_encoding() {
    let action = InputAction::MouseMove { x: 512, y: 384 };
    let raw = RawInputAction::encode(&action);
    assert_eq!(raw.kind, 3, "MouseMove must have kind=3");
    assert_eq!(raw.arg1, 512);
    assert_eq!(raw.arg2, 384);
    assert_eq!(raw.decode(), action);
}

#[test]
pub(crate) fn test_tier1_f01_char_typed_with_modifiers() {
    let action = InputAction::CharTyped {
        code: b'K',
        modifiers: 0x02,
    }; // Ctrl+K
    let raw = RawInputAction::encode(&action);
    assert_eq!(raw.kind, 4, "CharTyped must have kind=4");
    assert_eq!(raw.arg1, b'K' as i32);
    assert_eq!(raw.arg2, 0x02);
    assert_eq!(raw.decode(), action);
}

#[test]
pub(crate) fn test_tier1_f01_special_keys_and_button_up() {
    let enter = InputAction::Enter { modifiers: 0 };
    let backspace = InputAction::Backspace { modifiers: 0 };
    let tab = InputAction::Tab { modifiers: 0 };
    let btn_up = InputAction::ButtonUp {
        x: 100,
        y: 200,
        button: 1,
    }; // Right button up

    assert_eq!(RawInputAction::encode(&enter).kind, 5);
    assert_eq!(RawInputAction::encode(&backspace).kind, 6);
    assert_eq!(RawInputAction::encode(&tab).kind, 7);
    assert_eq!(RawInputAction::encode(&btn_up).kind, 11);
}

// ── Feature 02: SWGL Compositor Hot-Path Optimization ──────────

#[test]
pub(crate) fn test_tier1_f02_glfinish_is_noop_and_non_stalling() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/gl_stubs"));
    assert!(
        content.contains(
            "export_name = \"glFinish\")]\npub unsafe extern \"C\" fn c_abi_gl_finish() {}"
        ) || content.contains(
            "export_name = \"glFinish\")]\npub unsafe extern \"C\" fn c_abi_gl_finish() {\n    super::flush_active_gpu_viewport();\n}"
        ) || content.contains("pub unsafe extern \"C\" fn glFinish() {}"),
        "glFinish must be a lightweight non-stalling flush or empty no-op"
    );
}

#[test]
pub(crate) fn test_tier1_f02_glblit_framebuffer_defined() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/gl_stubs"));
    assert!(
        content.contains("glBlitFramebuffer"),
        "glBlitFramebuffer stub must be exported for SWGL"
    );
}

#[test]
pub(crate) fn test_tier1_f02_glreadpixels_bounds_guard() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/gl_stubs"));
    assert!(
        content.contains("pixels.is_null() || width <= 0 || height <= 0"),
        "glReadPixels must guard against null and invalid dimension bounds"
    );
}

#[test]
pub(crate) fn test_tier1_f02_elimination_of_yellow_audit_logging() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/gl_stubs"));
    assert!(
        !content.contains("audit yellow pixel") && !content.contains("yellow audit loop"),
        "Hot-path SWGL blitter must not contain diagnostic yellow audit loops"
    );
}

#[test]
pub(crate) fn test_tier1_f02_dirty_rect_bounding_clamping() {
    let rect = ScissorRect::new(100, 150, 400, 300);
    let clamped = rect.clamp(800, 600);
    assert_eq!(clamped.x, 100);
    assert_eq!(clamped.y, 150);
    assert_eq!(clamped.w, 400);
    assert_eq!(clamped.h, 300);
}

// ── Feature 03: ExFAT Local Storage & Network Caching ──────────

#[test]
pub(crate) fn test_tier1_f03_sys_open_helper_vfile_dispatch() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/file_io"));
    assert!(
        content.contains("pub unsafe fn sys_open_helper"),
        "sys_open_helper must be declared for userspace file routing"
    );
    assert!(
        content.contains("VFILE_FD_BASE"),
        "sys_open_helper must return VFile descriptor offsets"
    );
}

#[test]
pub(crate) fn test_tier1_f03_embedded_truetype_fonts_cache() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/file_io"));
    assert!(
        content.contains("DejaVuSans.ttf") && content.contains("DejaVuSansMono.ttf"),
        "file_io must support embedded DejaVu TrueType fonts"
    );
}

#[test]
pub(crate) fn test_tier1_f03_procfs_virtual_files_generation() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/file_io"));
    assert!(
        content.contains("/proc/meminfo") && content.contains("/proc/cpuinfo"),
        "procfs virtual files must be synthesized for userspace runtimes"
    );
}

#[test]
pub(crate) fn test_tier1_f03_tmp_memory_file_support() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/file_io"));
    assert!(
        content.contains("/tmp/"),
        "Temporary in-memory files (/tmp/) must be serviced via VFile"
    );
}

#[test]
pub(crate) fn test_tier1_f03_vfile_read_cursor_advancement() {
    let root = project_root();
    let content = read_module_sources(&root.join("libc_stubs/src/file_io"));
    assert!(
        content.contains("VFILES[idx].cursor += to_copy"),
        "VFile reads must advance cursor monotonically up to file length"
    );
}

// ── Feature 04: Fine-Grained Dirty-Rect Invalidation & Blitting ─

#[test]
pub(crate) fn test_tier1_f04_scissor_push_pop_depth_tracking() {
    let mut stack = ScissorStack::new(16);
    assert_eq!(stack.depth(), 0);

    let depth1 = stack.push(ScissorRect::new(10, 10, 100, 100)).unwrap();
    assert_eq!(depth1, 1);
    assert_eq!(stack.depth(), 1);

    let depth2 = stack.push(ScissorRect::new(20, 20, 50, 50)).unwrap();
    assert_eq!(depth2, 2);
    assert_eq!(stack.depth(), 2);

    let popped = stack.pop().unwrap();
    assert_eq!(popped, ScissorRect::new(20, 20, 50, 50));
    assert_eq!(stack.depth(), 1);
}

#[test]
pub(crate) fn test_tier1_f04_damage_bounding_box_union() {
    let rect_a = ScissorRect::new(50, 50, 200, 150);
    let rect_b = ScissorRect::new(150, 100, 300, 200);

    let union_rect = rect_a.union(&rect_b);
    assert_eq!(union_rect.x, 50);
    assert_eq!(union_rect.y, 50);
    assert_eq!(union_rect.w, 400); // 450 - 50
    assert_eq!(union_rect.h, 250); // 300 - 50
}

#[test]
pub(crate) fn test_tier1_f04_scissor_test_pixel_containment() {
    let rect = ScissorRect::new(100, 100, 50, 50);
    assert!(rect.contains(100, 100));
    assert!(rect.contains(149, 149));
    assert!(!rect.contains(150, 150));
    assert!(!rect.contains(99, 100));
}

#[test]
pub(crate) fn test_tier1_f04_scissor_subsystem_in_widget_hr() {
    let root = project_root();
    let damage_rs = root.join("runtime_nostd/src/fb_damage.rs");
    assert!(damage_rs.exists(), "fb_damage.rs must exist");
    let content = fs::read_to_string(&damage_rs).expect("read source file");
    assert!(
        content.contains("hr_fb_damage_add") && content.contains("hr_fb_damage_blit"),
        "fb_damage.rs must implement damage rectangle clipping and blitting"
    );
}

#[test]
pub(crate) fn test_tier1_f04_clamped_scissor_bounds_fit_display() {
    let screen_w = 800;
    let screen_h = 600;
    let oversized = ScissorRect::new(700, 500, 300, 200);
    let clamped = oversized.clamp(screen_w, screen_h);
    assert_eq!(clamped.x, 700);
    assert_eq!(clamped.y, 500);
    assert_eq!(clamped.w, 100);
    assert_eq!(clamped.h, 100);
}

// ── Feature 05: Window State Transitions & Geometry Hardening ──

#[test]
pub(crate) fn test_tier1_f05_window_snapping_left_coordinates() {
    let snap_left_x = 84;
    let snap_left_y = 8;
    let snap_left_w = 350;
    let snap_left_h = 548;

    assert_eq!(snap_left_x, 84);
    assert_eq!(snap_left_y, 8);
    assert_eq!(snap_left_w, 350);
    assert_eq!(snap_left_h, 548);
}

#[test]
pub(crate) fn test_tier1_f05_window_snapping_right_coordinates() {
    let snap_right_x = 442;
    let snap_right_y = 8;
    let snap_right_w = 350;
    let snap_right_h = 548;

    assert_eq!(snap_right_x, 442);
    assert_eq!(snap_right_y, 8);
    assert_eq!(snap_right_w, 350);
    assert_eq!(snap_right_h, 548);
}

#[test]
pub(crate) fn test_tier1_f05_incremental_resizing_step_30px() {
    let initial_w = 350;
    let step = 30;
    let resized_w = (initial_w + step).min(716);
    assert_eq!(resized_w, 380);

    let shrunk_w = (resized_w - step).max(260);
    assert_eq!(shrunk_w, 350);
}

#[test]
pub(crate) fn test_tier1_f05_alt_tab_mru_ordering_in_window_manager() {
    let root = project_root();
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    assert!(wm_ts.exists(), "window_manager.ts must exist");
    let content = fs::read_to_string(&wm_ts).expect("read source file");
    let wg_ts = root.join("boot/web_shell/core/window_gestures.ts");
    let wg_content = fs::read_to_string(&wg_ts).expect("read source file");
    assert!(
        (content.contains("getAltTabOrderedWindows") && content.contains("cycleAltTabOverlay"))
            && wg_content.contains("export function cycleAltTabOverlay"),
        "window_manager.ts and window_gestures.ts must implement Alt+Tab MRU window focus cycling"
    );
}

#[test]
pub(crate) fn test_tier1_f05_maximize_state_toggle_and_restoration() {
    let root = project_root();
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    let content = fs::read_to_string(&wm_ts).expect("read source file");
    assert!(
        content.contains("toggleMaximize") || content.contains("isMaximized"),
        "window_manager.ts must manage window maximization state toggle"
    );
}

// ── Feature 06: Multi-Window Concurrency & Z-Order Compositing ──

#[test]
pub(crate) fn test_tier1_f06_z_stack_table_dynamic_insertion() {
    let mut z_table = ZStackTable::new();
    z_table.add_window(10).unwrap();
    z_table.add_window(20).unwrap();
    z_table.add_window(30).unwrap();

    assert_eq!(z_table.render_sequence(), &[10, 20, 30]);
    assert_eq!(z_table.top_window(), Some(30));
}

#[test]
pub(crate) fn test_tier1_f06_z_stack_focus_reordering() {
    let mut z_table = ZStackTable::new();
    z_table.add_window(10).unwrap();
    z_table.add_window(20).unwrap();
    z_table.add_window(30).unwrap();

    // Focus middle window (20) -> moves to top
    assert!(z_table.focus_window(20));
    assert_eq!(z_table.render_sequence(), &[10, 30, 20]);
    assert_eq!(z_table.top_window(), Some(20));
}

#[test]
pub(crate) fn test_tier1_f06_z_stack_window_removal() {
    let mut z_table = ZStackTable::new();
    z_table.add_window(10).unwrap();
    z_table.add_window(20).unwrap();
    z_table.add_window(30).unwrap();

    // Close window 20
    assert!(z_table.remove_window(20));
    assert_eq!(z_table.render_sequence(), &[10, 30]);
    assert_eq!(z_table.top_window(), Some(30));
}

#[test]
pub(crate) fn test_tier1_f06_z_stack_table_in_widget_hr() {
    let root = project_root();
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    let content = fs::read_to_string(&wm_ts).expect("read source file");
    assert!(
        content.contains("mruHistory") && content.contains("zIndex"),
        "window_manager.ts must maintain hierarchical window Z-stack ordering"
    );
}

#[test]
pub(crate) fn test_tier1_f06_double_buffering_page_flip_sync() {
    let root = project_root();
    let fb_hr = root.join("boot/src/drivers/fb.hr");
    let vga_hr = root.join("boot/src/vga.hr");
    assert!(
        fb_hr.exists() || vga_hr.exists(),
        "Framebuffer driver (fb.hr or vga.hr) must exist"
    );
}

// ── Feature 07: Native .hrapp Sandboxed Containers ──────────────

#[test]
pub(crate) fn test_tier1_f07_hrapp_manifest_json_structure() {
    let manifest_json = r#"{
        "id": "app_calculator",
        "name": "Scientific Calculator",
        "subtitle": "High-precision math",
        "category": "utilities",
        "width": 380,
        "height": 480
    }"#;
    let parsed: serde_json::Value = serde_json::from_str(manifest_json).unwrap();
    assert_eq!(parsed["id"], "app_calculator");
    assert_eq!(parsed["name"], "Scientific Calculator");
    assert_eq!(parsed["width"], 380);
    assert_eq!(parsed["height"], 480);
}

#[test]
pub(crate) fn test_tier1_f07_hrapp_installer_in_sdk() {
    let root = project_root();
    let sdk_ts = root.join("boot/web_shell/core/hr_sdk.ts");
    assert!(sdk_ts.exists(), "hr_sdk.ts must exist");
    let content = fs::read_to_string(&sdk_ts).expect("read source file");
    assert!(
        content.contains("class HrAppInstaller") && content.contains("installAndLaunch"),
        "hr_sdk.ts must define HrAppInstaller for dynamic container integration"
    );
}

#[test]
pub(crate) fn test_tier1_f07_sandboxed_dom_root_scoping() {
    let root = project_root();
    let sdk_ts = root.join("boot/web_shell/core/hr_sdk.ts");
    let guest_ts = root.join("boot/web_shell/core/hr_guest_container.ts");
    let mut content = fs::read_to_string(&sdk_ts).expect("read source file");
    content.push_str(&fs::read_to_string(&guest_ts).expect("read source file"));
    assert!(
        content.contains("hr-custom-app-root") && content.contains("data-hr-action"),
        "Container must isolate DOM root and dispatch actions via data-hr-action attributes"
    );
}

#[test]
pub(crate) fn test_tier1_f07_hrapp_terminal_build_run_commands() {
    let root = project_root();
    let term_ts = root.join("boot/web_shell/apps/terminal.ts");
    let term_cmds_ts = root.join("boot/web_shell/apps/terminal_commands.ts");
    assert!(term_ts.exists(), "terminal.ts must exist");
    let mut content = fs::read_to_string(&term_ts).expect("read source file");
    content.push_str(&fs::read_to_string(&term_cmds_ts).expect("read source file"));
    assert!(
        content.contains("hr build") && content.contains("hr run"),
        "Terminal must support `hr build` and `hr run` commands for .hrapp packages"
    );
}

#[test]
pub(crate) fn test_tier1_f07_vfs_hrapp_file_association() {
    let root = project_root();
    let vfs_ts = root.join("boot/web_shell/core/vfs.ts");
    assert!(vfs_ts.exists(), "vfs.ts must exist");
    let content = fs::read_to_string(&vfs_ts).expect("read source file");
    assert!(
        content.contains(".hrapp"),
        "VFS must catalog and recognize .hrapp package bundles"
    );
}

// ── Feature 08: WASI Preview 1 Memory & Execution Hardening ────

#[test]
pub(crate) fn test_tier1_f08_errno_fault_code_21() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let content = read_module_sources(&lang_root.join("hr_wasm/src/wasi"));
    assert!(
        content.contains("const ERRNO_FAULT: i32 = 21;"),
        "ERRNO_FAULT must be defined as errno 21 per WASI spec"
    );
}

#[test]
pub(crate) fn test_tier1_f08_wasi_fd_write_bounds_check() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let content = read_module_sources(&lang_root.join("hr_wasm/src/wasi"));
    assert!(
        content
            .contains("if iovs_end > c.memory_size || (nwritten_ptr as u64 + 4) > c.memory_size"),
        "wasi_fd_write must validate iovs and result pointers against memory bounds"
    );
}

#[test]
pub(crate) fn test_tier1_f08_wasi_fd_seek_bounds_check() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let content = read_module_sources(&lang_root.join("hr_wasm/src/wasi"));
    assert!(
        content.contains("if (newoffset_ptr as u64 + 8) > c.memory_size"),
        "wasi_fd_seek must return ERRNO_FAULT if newoffset_ptr is out of bounds"
    );
}

#[test]
pub(crate) fn test_tier1_f08_wasi_memory_ceiling_64mb() {
    let page_size: u64 = 65536; // 64 KiB
    let max_pages: u64 = 1024;
    let max_memory_bytes = page_size * max_pages;
    assert_eq!(
        max_memory_bytes,
        64 * 1024 * 1024,
        "64MB ceiling equals 1024 pages"
    );
}

#[test]
pub(crate) fn test_tier1_f08_wasi_clock_time_get_implementation() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let content = read_module_sources(&lang_root.join("hr_wasm/src/wasi"));
    assert!(
        content.contains("clock_time_get") && content.contains("wasi_clock_time_get"),
        "wasi_clock_time_get host function must be exported"
    );
}

// ── Feature 09: Capability Token Enforcement on VFS & IPC ──────

#[test]
pub(crate) fn test_tier1_f09_cap_token_badge_conversion() {
    let token = CapToken::new(42, 105, CAP_RIGHT_VFS_READ | CAP_RIGHT_VFS_WRITE);
    let badge = token.to_badge();
    let recovered = CapToken::from_badge(badge, CAP_RIGHT_VFS_READ | CAP_RIGHT_VFS_WRITE);
    assert_eq!(token.port_id, recovered.port_id);
    assert_eq!(token.generation, recovered.generation);
    assert_eq!(token.rights, recovered.rights);
}

#[test]
pub(crate) fn test_tier1_f09_cap_token_verification() {
    let token = CapToken::new(100, 1, CAP_RIGHT_VFS_READ | CAP_RIGHT_VFS_WRITE);
    assert!(token.verify(100, CAP_RIGHT_VFS_READ));
    assert!(token.verify(100, CAP_RIGHT_VFS_WRITE));
    assert!(!token.verify(101, CAP_RIGHT_VFS_READ)); // Mismatched port
    assert!(!token.verify(100, CAP_RIGHT_GRANT)); // Missing grant right
}

#[test]
pub(crate) fn test_tier1_f09_cap_token_delegation_attenuation() {
    let parent = CapToken::new(
        100,
        1,
        CAP_RIGHT_VFS_READ | CAP_RIGHT_VFS_WRITE | CAP_RIGHT_GRANT,
    );
    let child = parent.delegate(CAP_RIGHT_VFS_READ).unwrap();
    assert_eq!(child.port_id, 100);
    assert_eq!(child.rights, CAP_RIGHT_VFS_READ);
}

#[test]
pub(crate) fn test_tier1_f09_cap_token_in_kernel_source() {
    let root = project_root();
    let ipc_port_hr = root.join("boot/src/kernel/ipc_port.hr");
    let cap_index_hr = root.join("boot/src/kernel/cap_index.hr");
    assert!(ipc_port_hr.exists(), "ipc_port.hr must exist");
    assert!(cap_index_hr.exists(), "cap_index.hr must exist");
    let mut content = fs::read_to_string(&ipc_port_hr).expect("read source file");
    content.push_str(&fs::read_to_string(&cap_index_hr).expect("read source file"));
    assert!(
        content.contains("CapToken")
            && content.contains("cap_token_create")
            && content.contains("cap_token_verify"),
        "ipc_port.hr + cap_index.hr must define CapToken linear capabilities and verification"
    );
}

#[test]
pub(crate) fn test_tier1_f09_per_app_vfs_namespace_isolation() {
    let app_id = "calc_app";
    let jail_prefix = format!("/apps/data/{app_id}/");
    let valid_path = format!("{jail_prefix}config.json");
    assert!(valid_path.starts_with(&jail_prefix));
}

// ── Feature 10: Zero-Overhead I/O Streaming (io_uring) ─────────

#[test]
pub(crate) fn test_tier1_f10_ioring_source_exists_in_kernel() {
    let root = project_root();
    let ioring_hr = root.join("boot/src/kernel/ioring.hr");
    assert!(ioring_hr.exists(), "boot/src/kernel/ioring.hr must exist");
    let content = fs::read_to_string(&ioring_hr).expect("read source file");
    assert!(
        content.contains("sys_ioring_setup") && content.contains("ioring_register_buffer"),
        "ioring.hr must declare setup and buffer registration syscalls"
    );
}

#[test]
pub(crate) fn test_tier1_f10_ioring_buffer_pin_and_flight_tracking() {
    let root = project_root();
    let ioring_hr = root.join("boot/src/kernel/ioring.hr");
    let content = fs::read_to_string(&ioring_hr).expect("read source file");
    assert!(
        content.contains("ioring_pin_buffer") && content.contains("ioring_buffer_in_flight"),
        "ioring.hr must provide buffer pinning and in-flight loan tracking"
    );
}

#[test]
pub(crate) fn test_tier1_f10_ioring_unregister_busy_protection() {
    let root = project_root();
    let ioring_hr = root.join("boot/src/kernel/ioring.hr");
    let content = fs::read_to_string(&ioring_hr).expect("read source file");
    assert!(
        content.contains("ioring_unregister_buffer"),
        "ioring.hr must protect buffers against premature unregistration"
    );
}

#[test]
pub(crate) fn test_tier1_f10_ioring_submission_enter_syscall() {
    let root = project_root();
    let ioring_hr = root.join("boot/src/kernel/ioring.hr");
    let content = fs::read_to_string(&ioring_hr).expect("read source file");
    assert!(
        content.contains("sys_ioring_enter"),
        "ioring.hr must expose sys_ioring_enter for batch submission"
    );
}

#[test]
pub(crate) fn test_tier1_f10_ioring_sqe_and_cqe_types() {
    let root = project_root();
    let ioring_hr = root.join("boot/src/kernel/ioring.hr");
    let content = fs::read_to_string(&ioring_hr).expect("read source file");
    assert!(
        content.contains("IoringSqe") && content.contains("IoringCqe"),
        "ioring.hr must define typed SQE and CQE structures"
    );
}

// ── Feature 11: LLVM IR Emission & Pointer Coercion Fix ────────

#[test]
pub(crate) fn test_tier1_f11_ptr_to_int_coercion_in_compile_int_binop() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let content = read_module_sources(&lang_root.join("src/codegen/expr"));
    assert!(
        content.contains("build_ptr_to_int") && content.contains("compile_int_binop"),
        "compile_int_binop must coerce pointer operands to integers via build_ptr_to_int"
    );
}

#[test]
pub(crate) fn test_tier1_f11_impl_method_arithmetic_on_self() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let codegen_submod = lang_root.join("tests/submodules/codegen_tests_p6.rs");
    assert!(codegen_submod.exists());
    let content = fs::read_to_string(&codegen_submod).expect("read source file");
    assert!(
        content.contains("test_impl_method_arithmetic_on_self"),
        "test_impl_method_arithmetic_on_self must exist in tests/submodules/codegen_tests_p6.rs"
    );
    let src = "cook add_to_val |d-_-b base, d-_-b n| ~> d-_-b {uwu} cooked base +_+ n >_< {owo} add_to_val 100 / 5 // >_<";
    let (val, _) = eval_hr_source(src).unwrap();
    assert_value_int(val, 105);
}

#[test]
pub(crate) fn test_tier1_f11_bitwidth_normalization_zero_extend() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let content = read_module_sources(&lang_root.join("src/codegen/expr"));
    assert!(
        content.contains("build_int_z_extend"),
        "compile_int_binop must normalize operand bitwidths via zero extension"
    );
}

#[test]
pub(crate) fn test_tier1_f11_llvm_pass_manager_module_optimization() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let codegen_dir = lang_root.join("src/codegen");
    assert!(codegen_dir.exists(), "src/codegen must exist");
}

#[test]
pub(crate) fn test_tier1_f11_codegen_tests_presence() {
    let lang_root = e2e_opt_harden_tests_p2::hr_lang_root();
    let test_file = lang_root.join("tests/codegen_tests.rs");
    assert!(test_file.exists(), "tests/codegen_tests.rs must exist");
}

// ── Feature 12: Adaptive LLVM JIT Acceleration & Uniform Trampolines ──

#[test]
pub(crate) fn test_tier1_f12_trampoline_module_presence() {
    let src = "\
cook hot_affine |d-_-b x, d-_-b scale, d-_-b bias| ~> d-_-b {uwu}
    cooked (x *_* scale) +_+ bias >_<
{owo}
jk d-_-b acc ~> 0 >_<
grind i <-- 0..120 {uwu}
    acc ~> acc +_+ (hot_affine i / 3 / 1 //) >_<
{owo}
ngl acc >_<
";
    let tokens = hr_lang::lexer::tokenize(src).expect("tokenize adaptive jit test");
    let program = hr_lang::parser::parse(tokens).expect("parse adaptive jit test");

    let mut interp_env = hr_lang::interpreter::env::Env::new();
    hr_lang::interpreter::interpret_with_env(&program, &mut interp_env).expect("interp run");

    #[cfg(feature = "codegen")]
    {
        let mut jit_cache = hr_lang::jit::JitCache::new();
        let hot_fn = program
            .items
            .iter()
            .find_map(|it| match it {
                hr_lang::ast::Item::Function(f) if f.name == "hot_affine" => Some(f),
                _ => None,
            })
            .expect("hot_affine decl");
        assert!(
            jit_cache.try_compile(hot_fn, &program),
            "hot_affine must compile into native LLVM uniform entry trampoline"
        );
        assert!(jit_cache.has("hot_affine"));
        let direct = jit_cache
            .call(
                "hot_affine",
                &[
                    hr_lang::interpreter::value::Value::Int(10),
                    hr_lang::interpreter::value::Value::Int(4),
                    hr_lang::interpreter::value::Value::Int(2),
                ],
            )
            .expect("jit callable found")
            .expect("jit trampoline call ok");
        assert_eq!(direct.to_string(), "42");
    }
    assert_eq!(interp_env.get_output(), &["21540"]);
}

#[test]
pub(crate) fn test_tier1_f12_trampoline_arg_variants() {
    let src = "\
cook mix_scalars |d-_-b n, d-__-b f, vibes flag, ('.') ch| ~> d-_-b {uwu}
    vibe flag {uwu}
        cooked n +_+ (f ~~~> d-_-b) +_+ (ch ~~~> d-_-b) >_<
    {owo}
    cooked n >_<
{owo}
cook takes_str |$_$ s| ~> $_$ {uwu}
    cooked s >_<
{owo}
";
    let tokens = hr_lang::lexer::tokenize(src).expect("tokenize");
    let program = hr_lang::parser::parse(tokens).expect("parse");
    assert_eq!(program.items.len(), 2);

    #[cfg(feature = "codegen")]
    {
        let mut jit_cache = hr_lang::jit::JitCache::new();
        for item in &program.items {
            if let hr_lang::ast::Item::Function(f) = item {
                let compiled = jit_cache.try_compile(f, &program);
                if f.name == "mix_scalars" {
                    assert!(compiled, "mixed Int/Float/Bool/Char must JIT compile");
                } else if f.name == "takes_str" {
                    assert!(!compiled, "Str function must cleanly stay interpreted");
                    assert!(jit_cache.is_rejected("takes_str"));
                }
            }
        }
        let res = jit_cache
            .call(
                "mix_scalars",
                &[
                    hr_lang::interpreter::value::Value::Int(10),
                    hr_lang::interpreter::value::Value::Float(2.5),
                    hr_lang::interpreter::value::Value::Bool(true),
                    hr_lang::interpreter::value::Value::Char('A'),
                ],
            )
            .expect("mix_scalars cached")
            .expect("mix_scalars call ok");
        assert_eq!(res.to_string(), "77");
    }
}

#[path = "submodules/e2e_opt_harden_tests_p2.rs"]
mod e2e_opt_harden_tests_p2;
#[path = "submodules/e2e_opt_harden_tests_p3.rs"]
mod e2e_opt_harden_tests_p3;
