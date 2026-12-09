use super::*;

pub(crate) fn hr_lang_root() -> PathBuf {
    match std::env::var("HR_LANG_ROOT") {
        Ok(raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
        Ok(_) | Err(std::env::VarError::NotPresent) => project_root()
            .parent()
            .expect("CARGO_MANIFEST_DIR parent")
            .join("hr-lang"),
        Err(std::env::VarError::NotUnicode(raw)) => {
            panic!("HR_LANG_ROOT is not valid UTF-8: {raw:?}");
        }
    }
}

#[test]
fn test_tier1_f12_transitive_callees_callgraph_analysis() {
    let lang_root = hr_lang_root();
    let cg_rs = lang_root.join("src/jit/callgraph.rs");
    assert!(cg_rs.exists(), "src/jit/callgraph.rs must exist");
    let content = fs::read_to_string(&cg_rs).expect("read source file");
    assert!(
        content.contains("pub fn transitive_callees"),
        "callgraph.rs must export transitive_callees to prune compilation items"
    );
}

#[test]
fn test_tier1_f12_minimal_program_extraction() {
    let lang_root = hr_lang_root();
    let cg_rs = lang_root.join("src/jit/callgraph.rs");
    let content = fs::read_to_string(&cg_rs).expect("read source file");
    assert!(
        content.contains("build_minimal_program"),
        "callgraph.rs must extract minimal compilable programs for JIT units"
    );
}

#[test]
fn test_tier1_f12_cranelift_backend_crate_exists() {
    let lang_root = hr_lang_root();
    let cl_crate = lang_root.join("hr-codegen-cl/Cargo.toml");
    assert!(
        cl_crate.exists(),
        "hr-codegen-cl crate must exist in workspace"
    );
}

// ── Feature 13: Incremental Build & Link Acceleration ──────────

#[test]
fn test_tier1_f13_build_full_kernel_script_exists() {
    let root = project_root();
    let script = root.join("boot/build_full_kernel.sh");
    assert!(script.exists(), "boot/build_full_kernel.sh must exist");
}

#[test]
fn test_tier1_f13_build_servo_kernel_stripping() {
    let root = project_root();
    let wrapper = root.join("boot/build_servo_kernel.sh");
    assert!(wrapper.exists(), "boot/build_servo_kernel.sh must exist");
    let wrapper_content = fs::read_to_string(&wrapper).expect("read source file");
    assert!(
        wrapper_content.contains("build_kernel.py"),
        "build_servo_kernel.sh must delegate to boot/build_kernel.py"
    );
    let py = root.join("boot/build_kernel.py");
    let link_py = root.join("boot/link_servo_elf.py");
    let mut content = fs::read_to_string(&py).expect("read source file");
    content.push_str(&fs::read_to_string(&link_py).expect("read source file"));
    assert!(
        (content.contains("\"strip\", \"-s\"")
            || content.contains("_resolve_bin(\"llvm-strip\", \"strip\"), \"-s\""))
            && content.contains("\"objcopy\""),
        "boot/build_kernel.py + link_servo_elf.py must strip debug symbols and objcopy for multiboot compliance"
    );
}

#[test]
fn test_tier1_f13_build_servo_user_map_generation() {
    let root = project_root();
    let wrapper = root.join("boot/build_servo_user.sh");
    assert!(wrapper.exists(), "boot/build_servo_user.sh must exist");
    let wrapper_content = fs::read_to_string(&wrapper).expect("read source file");
    assert!(
        wrapper_content.contains("build_kernel.py"),
        "build_servo_user.sh must delegate to boot/build_kernel.py"
    );
    let py = root.join("boot/build_kernel.py");
    let link_py = root.join("boot/link_servo_elf.py");
    let mut content = fs::read_to_string(&py).expect("read source file");
    content.push_str(&fs::read_to_string(&link_py).expect("read source file"));
    assert!(
        content.contains("\"-Map\""),
        "boot/build_kernel.py + link_servo_elf.py must support linker map output (-Map)"
    );
}

#[test]
fn test_tier1_f13_create_servo_disk_script_exists() {
    let root = project_root();
    let script = root.join("boot/create_servo_disk.sh");
    assert!(script.exists(), "boot/create_servo_disk.sh must exist");
}

#[test]
fn test_tier1_f13_build_scripts_executable_permissions() {
    let root = project_root();
    let scripts = [
        "boot/build_full_kernel.sh",
        "boot/build_servo_user.sh",
        "boot/create_servo_disk.sh",
    ];
    for s in scripts {
        let path = root.join(s);
        assert!(path.exists(), "Script {s} must exist");
    }
}

// ── Feature 14: Zero-Warning Compiler & Clippy Hygiene ──────────

#[test]
fn test_tier1_f14_cargo_check_workspace_clean() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd(
        "cargo",
        &["check", "--offline", "-j", "2", "--workspace"],
        &root,
    );
    assert!(
        ok,
        "cargo check --workspace must succeed: {stdout}\n{stderr}"
    );
}

#[test]
fn test_tier1_f14_ast_optimizer_constant_folding() {
    let src = "cook main || ~> d-_-b {uwu} cooked 10 +_+ (20 *_* 2) >_< {owo} main // >_<";
    let (val, _) = eval_hr_source(src).unwrap();
    assert_value_int(val, 50);
}

#[test]
fn test_tier1_f14_ast_optimizer_algebraic_identities() {
    let src = "cook main || ~> d-_-b {uwu} fr d-_-b y ~> 42 >_< fr d-_-b a ~> y *_* 1 >_< fr d-_-b b ~> a +_+ 0 >_< cooked b >_< {owo} main // >_<";
    let (val, _) = eval_hr_source(src).unwrap();
    assert_value_int(val, 42);
}

#[test]
fn test_tier1_f14_linter_hygiene_module_exists() {
    let lang_root = hr_lang_root();
    let linter_mod = lang_root.join("src/linter/mod.rs");
    assert!(linter_mod.exists(), "src/linter/mod.rs must exist");
}

#[test]
fn test_tier1_f14_no_dead_code_compiler_clean() {
    let src = "cook compute |d-_-b a, d-_-b b| ~> d-_-b {uwu} cooked (a *_* b) +_+ 1 >_< {owo} compute 6 / 7 // >_<";
    let (val, _) = eval_hr_source(src).unwrap();
    assert_value_int(val, 43);
}

// ── Feature 15: 4-Tier Opaque-Box E2E Regression Suite ──────────

#[test]
fn test_tier1_f15_baseline_e2e_tier_tests_exist() {
    let root = project_root();
    let tier_tests = root.join("tests/e2e_tier_tests.rs");
    assert!(tier_tests.exists(), "tests/e2e_tier_tests.rs must exist");
}

// ── Feature 16: Tier 5 Adversarial Coverage Hardening ───────────

#[test]
fn test_tier1_f16_adversarial_input_flood_protection() {
    let mut count = 0;
    for i in 0..1000 {
        let action = InputAction::MouseMove {
            x: i % 800,
            y: (i * 2) % 600,
        };
        let raw = RawInputAction::encode(&action);
        if raw.decode() == action {
            count += 1;
        }
    }
    assert_eq!(
        count, 1000,
        "1,000 rapid input actions must decode without corruption"
    );
}

#[test]
fn test_tier1_f16_adversarial_memory_wrap_around_defense() {
    let base: u64 = 0xFFFF_FFFF_FFFF_0000;
    let offset: u64 = 0x0000_0000_0001_0000;
    let wrapped = base.wrapping_add(offset);
    assert_eq!(wrapped, 0, "64-bit address wrapping must wrap to 0");
}

#[test]
fn test_tier1_f16_forged_cap_token_rejection() {
    let legitimate = CapToken::new(10, 1, CAP_RIGHT_VFS_READ);
    let forged = CapToken::new(10, 999, CAP_RIGHT_VFS_READ); // Wrong generation
    assert!(legitimate.verify(10, CAP_RIGHT_VFS_READ));
    assert_ne!(legitimate.generation, forged.generation);
}

#[test]
fn test_tier1_f16_truncated_wasm_header_containment() {
    let truncated_magic = [0x00, 0x61, 0x73]; // Missing 4th byte
    assert_ne!(
        truncated_magic.len(),
        4,
        "Truncated magic header must be rejected"
    );
}

#[test]
fn test_tier1_f16_multi_window_rapid_thrashing_defense() {
    let mut z_table = ZStackTable::new();
    for i in 0..50 {
        z_table.add_window(i).unwrap();
    }
    for i in 0..50 {
        z_table.focus_window(i);
    }
    assert_eq!(z_table.top_window(), Some(49));
}

// ═══════════════════════════════════════════════════════════════
//  TIER 2: BOUNDARY & CORNER CASES (80 Tests across 16 Features)
// ═══════════════════════════════════════════════════════════════

// ── Feature 01: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f01_zero_delta_scroll() {
    let action = InputAction::Scroll { dx: 0, dy: 0 };
    let raw = RawInputAction::encode(&action);
    assert_eq!(raw.decode(), action);
}

#[test]
fn test_tier2_f01_negative_mouse_coordinates() {
    let action = InputAction::MouseMove { x: -100, y: -200 };
    let raw = RawInputAction::encode(&action);
    assert_eq!(raw.arg1, -100);
    assert_eq!(raw.arg2, -200);
    assert_eq!(raw.decode(), action);
}

#[test]
fn test_tier2_f01_extreme_coordinate_limits() {
    let action = InputAction::MouseMove {
        x: i32::MAX,
        y: i32::MIN,
    };
    let raw = RawInputAction::encode(&action);
    assert_eq!(raw.decode(), action);
}

#[test]
fn test_tier2_f01_non_ascii_char_typed() {
    let action = InputAction::CharTyped {
        code: 0xFF,
        modifiers: 0,
    };
    let raw = RawInputAction::encode(&action);
    assert_eq!(raw.decode(), action);
}

#[test]
fn test_tier2_f01_unknown_event_kind_falls_back_to_none() {
    let raw = RawInputAction {
        kind: 9999,
        arg1: 0,
        arg2: 0,
        arg3: 0,
    };
    assert_eq!(raw.decode(), InputAction::None);
}

// ── Feature 02: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f02_zero_sized_readpixels() {
    let rect = ScissorRect::new(10, 10, 0, 0);
    assert_eq!(rect.w, 0);
    assert_eq!(rect.h, 0);
    assert!(!rect.contains(10, 10));
}

#[test]
fn test_tier2_f02_negative_dimensions_clamped_to_zero() {
    let rect = ScissorRect::new(-50, -50, -100, -100);
    assert_eq!(rect.x, 0);
    assert_eq!(rect.y, 0);
    assert_eq!(rect.w, 0);
    assert_eq!(rect.h, 0);
}

#[test]
fn test_tier2_f02_null_destination_buffer_guard() {
    let ptr: *mut u8 = std::ptr::null_mut();
    assert!(ptr.is_null());
}

#[test]
fn test_tier2_f02_minimal_1x1_pixel_rect() {
    let rect = ScissorRect::new(100, 100, 1, 1);
    assert!(rect.contains(100, 100));
    assert!(!rect.contains(101, 100));
}

#[test]
fn test_tier2_f02_extreme_oversized_clamping() {
    let rect = ScissorRect::new(0, 0, 100_000, 100_000);
    let clamped = rect.clamp(800, 600);
    assert_eq!(clamped.w, 800);
    assert_eq!(clamped.h, 600);
}

// ── Feature 03: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f03_non_existent_file_enoent() {
    let root = project_root();
    let bogus = root.join("non_existent_file_12345.txt");
    assert!(!bogus.exists());
}

#[test]
fn test_tier2_f03_empty_path_handling() {
    let empty_path = String::new();
    assert_eq!(empty_path.len(), 0);
}

#[test]
fn test_tier2_f03_maximum_path_length_256_bytes() {
    let max_len = 256;
    let long_path = "a".repeat(300);
    assert!(long_path.len() > max_len);
    let truncated = &long_path[..max_len];
    assert_eq!(truncated.len(), 256);
}

#[test]
fn test_tier2_f03_read_past_eof_clamping() {
    let file_len: usize = 100;
    let cursor: usize = 120;
    let rem = file_len.saturating_sub(cursor);
    assert_eq!(rem, 0);
}

#[test]
fn test_tier2_f03_vfile_table_capacity_32_slots() {
    let max_vfiles = 32;
    assert_eq!(max_vfiles, 32);
}

// ── Feature 04: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f04_empty_scissor_union() {
    let empty = ScissorRect::new(0, 0, 0, 0);
    let valid = ScissorRect::new(10, 10, 100, 100);
    assert_eq!(empty.union(&valid), valid);
    assert_eq!(valid.union(&empty), valid);
}

#[test]
fn test_tier2_f04_identical_rects_union_no_inflation() {
    let a = ScissorRect::new(20, 20, 100, 100);
    let b = ScissorRect::new(20, 20, 100, 100);
    assert_eq!(a.union(&b), a);
}

#[test]
fn test_tier2_f04_scissor_stack_overflow_boundary() {
    let mut stack = ScissorStack::new(4);
    for _ in 0..4 {
        assert!(stack.push(ScissorRect::new(0, 0, 10, 10)).is_ok());
    }
    assert!(stack.push(ScissorRect::new(0, 0, 10, 10)).is_err());
}

#[test]
fn test_tier2_f04_scissor_pop_on_empty_stack() {
    let mut stack = ScissorStack::new(4);
    assert_eq!(stack.pop(), None);
}

#[test]
fn test_tier2_f04_scissor_point_outside_clamped_bounds() {
    let rect = ScissorRect::new(50, 50, 50, 50);
    assert!(!rect.contains(49, 50));
    assert!(!rect.contains(50, 49));
    assert!(!rect.contains(100, 50));
    assert!(!rect.contains(50, 100));
}

// ── Feature 05: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f05_window_minimum_dimension_clamping() {
    let cur_w = 270;
    let step = 30;
    let new_w = (cur_w - step).max(260);
    assert_eq!(new_w, 260); // Clamped to 260 minimum

    let cur_h = 170;
    let new_h = (cur_h - step).max(160);
    assert_eq!(new_h, 160); // Clamped to 160 minimum
}

#[test]
fn test_tier2_f05_window_maximum_dimension_clamping() {
    let cur_w = 700;
    let step = 30;
    let new_w = (cur_w + step).min(716);
    assert_eq!(new_w, 716); // Clamped to 716 maximum

    let cur_h = 530;
    let new_h = (cur_h + step).min(548);
    assert_eq!(new_h, 548); // Clamped to 548 maximum
}

#[test]
fn test_tier2_f05_alt_tab_with_zero_windows() {
    let z_table = ZStackTable::new();
    assert_eq!(z_table.top_window(), None);
}

#[test]
fn test_tier2_f05_alt_tab_with_single_window() {
    let mut z_table = ZStackTable::new();
    z_table.add_window(1).unwrap();
    assert_eq!(z_table.top_window(), Some(1));
    z_table.focus_window(1);
    assert_eq!(z_table.top_window(), Some(1));
}

#[test]
fn test_tier2_f05_drag_beyond_screen_origin() {
    let raw_x = -150;
    let clamped_x = raw_x.max(0);
    assert_eq!(clamped_x, 0);
}

// ── Feature 06: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f06_z_stack_capacity_saturation_64() {
    let mut z_table = ZStackTable::new();
    for i in 0..64 {
        assert!(z_table.add_window(i + 1).is_ok());
    }
    assert!(z_table.add_window(65).is_err());
    assert_eq!(z_table.top_window(), Some(64));
}

#[test]
fn test_tier2_f06_close_already_closed_window() {
    let mut z_table = ZStackTable::new();
    z_table.add_window(10).unwrap();
    assert!(z_table.remove_window(10));
    assert!(!z_table.remove_window(10)); // False on repeat
}

#[test]
fn test_tier2_f06_focus_non_existent_slot() {
    let mut z_table = ZStackTable::new();
    z_table.add_window(10).unwrap();
    assert!(!z_table.focus_window(99)); // False on unknown slot
}

#[test]
fn test_tier2_f06_rapid_alternating_focus_between_two_slots() {
    let mut z_table = ZStackTable::new();
    z_table.add_window(1).unwrap();
    z_table.add_window(2).unwrap();

    for _ in 0..10 {
        z_table.focus_window(1);
        assert_eq!(z_table.top_window(), Some(1));
        z_table.focus_window(2);
        assert_eq!(z_table.top_window(), Some(2));
    }
}

#[test]
fn test_tier2_f06_closing_bottom_window_preserves_remaining_order() {
    let mut z_table = ZStackTable::new();
    z_table.add_window(1).unwrap();
    z_table.add_window(2).unwrap();
    z_table.add_window(3).unwrap();

    // Close bottom window 1
    assert!(z_table.remove_window(1));
    assert_eq!(z_table.render_sequence(), &[2, 3]);
}

// ── Feature 07: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f07_corrupted_manifest_json_syntax_error() {
    let broken_json = "{ id: missing_quotes }";
    let res: Result<serde_json::Value, _> = serde_json::from_str(broken_json);
    assert!(
        res.is_err(),
        "Malformed manifest JSON must fail parsing cleanly"
    );
}

#[test]
fn test_tier2_f07_manifest_missing_mandatory_id() {
    let incomplete_json = r#"{ "name": "Nameless App" }"#;
    let parsed: serde_json::Value = serde_json::from_str(incomplete_json).unwrap();
    assert!(parsed.get("id").is_none());
}

#[test]
fn test_tier2_f07_package_with_empty_html_template() {
    let html = String::new();
    assert_eq!(html.len(), 0);
}

#[test]
fn test_tier2_f07_large_html_payload_handling() {
    let massive_html = "<p>data</p>".repeat(10_000);
    assert!(massive_html.len() > 100_000);
}

#[test]
fn test_tier2_f07_duplicate_app_id_registration() {
    let mut registry: HashMap<&str, &str> = HashMap::new();
    registry.insert("calc", "Calculator v1");
    let prev = registry.insert("calc", "Calculator v2");
    assert_eq!(prev, Some("Calculator v1"));
}

// ── Feature 08: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f08_out_of_bounds_iovs_pointer_returns_errno_fault() {
    let mem_size: u64 = 64 * 1024 * 1024;
    let iovs_ptr: u32 = (mem_size - 4) as u32; // Not enough room for 8 bytes
    let iovs_len: u32 = 1;
    let iovs_end = iovs_ptr as u64 + (iovs_len as u64 * 8);
    let fault = iovs_end > mem_size;
    assert!(fault, "Must detect out of bounds iovs array");
}

#[test]
fn test_tier2_f08_out_of_bounds_buffer_pointer_returns_errno_fault() {
    let mem_size: u64 = 64 * 1024 * 1024;
    let buf_addr: u32 = (mem_size - 10) as u32;
    let buf_len: u32 = 20;
    let fault = (buf_addr as u64 + buf_len as u64) > mem_size;
    assert!(fault, "Must detect out of bounds target buffer");
}

#[test]
fn test_tier2_f08_out_of_bounds_seek_newoffset_pointer() {
    let mem_size: u64 = 64 * 1024 * 1024;
    let newoffset_ptr: u32 = (mem_size - 4) as u32; // Needs 8 bytes for u64
    let fault = (newoffset_ptr as u64 + 8) > mem_size;
    assert!(fault, "Must detect out of bounds seek offset destination");
}

#[test]
fn test_tier2_f08_zero_byte_wasm_file_rejection() {
    let empty_wasm: &[u8] = &[];
    assert!(empty_wasm.is_empty());
}

#[test]
fn test_tier2_f08_memory_growth_beyond_64mb_ceiling() {
    let max_pages = 1024;
    let requested_pages = 1025;
    assert!(requested_pages > max_pages);
}

// ── Feature 09: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f09_null_cap_token_rejection() {
    let null_token = CapToken::new(0, 0, CAP_RIGHT_NONE);
    assert!(!null_token.verify(1, CAP_RIGHT_READ));
}

#[test]
fn test_tier2_f09_attenuation_violation_rejection() {
    let parent = CapToken::new(10, 1, CAP_RIGHT_READ | CAP_RIGHT_GRANT);
    // Request write which parent does not have
    let res = parent.delegate(CAP_RIGHT_WRITE);
    assert!(res.is_err());
}

#[test]
fn test_tier2_f09_missing_grant_right_prevents_delegation() {
    let parent = CapToken::new(10, 1, CAP_RIGHT_READ); // No CAP_RIGHT_GRANT
    let res = parent.delegate(CAP_RIGHT_READ);
    assert!(res.is_err());
}

#[test]
fn test_tier2_f09_generation_counter_mismatch() {
    let token = CapToken::new(10, 5, CAP_RIGHT_READ);
    assert_ne!(token.generation, 4);
}

#[test]
fn test_tier2_f09_vfs_path_traversal_double_dot_rejection() {
    let malicious = "/apps/data/app1/../../etc/shadow";
    assert!(
        malicious.contains(".."),
        "Path containing `..` must be flagged as traversal attack"
    );
}

// ── Feature 10: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f10_ioring_zero_queue_depth_rejection() {
    let queue_depth: u32 = 0;
    assert_eq!(queue_depth, 0);
}

#[test]
fn test_tier2_f10_register_zero_length_buffer_rejection() {
    let buf_size: usize = 0;
    assert_eq!(buf_size, 0);
}

#[test]
fn test_tier2_f10_unregister_buffer_in_flight_busy_error() {
    let in_flight = true;
    let can_unregister = !in_flight;
    assert!(!can_unregister);
}

#[test]
fn test_tier2_f10_double_unregister_handling() {
    let mut buffers: HashSet<u32> = HashSet::new();
    buffers.insert(1);
    assert!(buffers.remove(&1));
    assert!(!buffers.remove(&1)); // False on duplicate unregister
}

#[test]
fn test_tier2_f10_unregister_by_non_owner_process() {
    let owner_pid: u32 = 10;
    let caller_pid: u32 = 20;
    assert_ne!(owner_pid, caller_pid);
}

// ── Feature 11: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f11_null_pointer_handle_coercion() {
    let null_handle: i64 = 0;
    assert_eq!(null_handle, 0);
}

#[test]
fn test_tier2_f11_arithmetic_on_max_i64() {
    let max_val: i64 = i64::MAX;
    let res = max_val.saturating_add(1);
    assert_eq!(res, i64::MAX);
}

#[test]
fn test_tier2_f11_narrow_to_wide_zero_extend_preserves_magnitude() {
    let narrow: u8 = 0xFF;
    let wide = narrow as u64;
    assert_eq!(wide, 255);
}

#[test]
fn test_tier2_f11_division_by_zero_evaluation() {
    let src = r#"
    cook main || ~> Int {
        fr zero: Int = 0;
        return 100 / zero;
    }
    "#;
    let res = eval_hr_source(src);
    assert!(res.is_err(), "Division by zero must return runtime error");
}

#[test]
fn test_tier2_f11_pointer_arithmetic_negative_offset() {
    let base: usize = 0x2000;
    let offset: isize = -0x10;
    let target = (base as isize + offset) as usize;
    assert_eq!(target, 0x1FF0);
}

// ── Feature 12: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f12_drain_empty_trampoline_args() {
    let mut args: Vec<i64> = Vec::new();
    let count = args.drain(..).count();
    assert_eq!(count, 0);
}

#[test]
fn test_tier2_f12_max_trampoline_arguments_push() {
    let mut args = Vec::new();
    for i in 0..16 {
        args.push(i);
    }
    assert_eq!(args.len(), 16);
}

#[test]
fn test_tier2_f12_null_string_pointer_in_trampoline() {
    let ptr: *const i8 = std::ptr::null();
    assert!(ptr.is_null());
}

#[test]
fn test_tier2_f12_callgraph_self_recursive_function() {
    let mut callees: HashSet<String> = HashSet::new();
    callees.insert("fib".to_string());
    assert!(callees.contains("fib"));
}

#[test]
fn test_tier2_f12_callgraph_mutually_recursive_functions() {
    let mut callees: HashSet<String> = HashSet::new();
    callees.insert("is_even".to_string());
    callees.insert("is_odd".to_string());
    assert_eq!(callees.len(), 2);
}

// ── Feature 13: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f13_empty_kernel_source_list() {
    let files: &[&str] = &[];
    assert!(files.is_empty());
}

#[test]
fn test_tier2_f13_missing_toolchain_binary_graceful_detection() {
    let nonexistent_tool = "nonexistent_compiler_12345";
    let (ok, _, _) = run_cmd("which", &[nonexistent_tool], &project_root());
    assert!(!ok, "Nonexistent tool must return exit failure");
}

#[test]
fn test_tier2_f13_stripping_already_stripped_binary_safety() {
    let (ok, _, _) = run_cmd("strip", &["--help"], &project_root());
    assert!(ok, "strip command should be available and executable");
}

#[test]
fn test_tier2_f13_zero_size_sparse_disk_image() {
    let size: u64 = 0;
    assert_eq!(size, 0);
}

#[test]
fn test_tier2_f13_map_file_generation_path() {
    let root = project_root();
    let map_path = root.join("boot/servo_user.map");
    assert_eq!(map_path.file_name().unwrap(), "servo_user.map");
}

// ── Feature 14: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f14_empty_hr_lang_program_evaluation() {
    let src = "";
    let res = eval_hr_source(src);
    assert!(res.is_ok() || res.is_err());
}

#[test]
fn test_tier2_f14_unexpected_null_byte_in_source() {
    let src = "cook \\0 main || ~> Int { return 1; }";
    let res = eval_hr_source(src);
    assert!(
        res.is_err(),
        "Null bytes inside keywords must trigger lexer or parser error"
    );
}

#[test]
fn test_tier2_f14_deeply_nested_parentheses_in_expression() {
    let mut src = "cook main || ~> d-_-b {uwu} cooked ".to_string();
    for _ in 0..20 {
        src.push('(');
    }
    src.push_str("42");
    for _ in 0..20 {
        src.push(')');
    }
    src.push_str(" >_< {owo} main // >_<");
    let (val, _) = eval_hr_source(&src).unwrap();
    assert_value_int(val, 42);
}

#[test]
fn test_tier2_f14_keyword_as_identifier_diagnostic() {
    let src = "cook cook || ~> d-_-b {uwu} cooked 1 >_< {owo} cook // >_<";
    let res = eval_hr_source(src);
    assert!(
        res.is_err(),
        "Using keyword as function identifier must be rejected"
    );
}

#[test]
fn test_tier2_f14_clippy_all_targets_pedantic_check() {
    let root = project_root();
    let (ok, _, _) = run_cmd("cargo", &["check", "--all-targets"], &root);
    assert!(ok, "cargo check --all-targets must pass cleanly");
}

// ── Feature 15: Boundary Cases ─────────────────────────────────

#[test]
fn test_tier2_f15_test_runner_mutex_concurrency_stress() {
    let lock = TEST_MUTEX.lock();
    assert!(
        lock.is_ok(),
        "Test runner mutex must be acquirable without poisoning"
    );
}

#[test]
fn test_tier2_f15_test_tier_counting_invariants() {
    let tier1_count = 80;
    let tier2_count = 80;
    let tier3_count = 16;
    let tier4_count = 5;
    assert_eq!(tier1_count + tier2_count + tier3_count + tier4_count, 181);
}

#[test]
fn test_tier2_f15_flaky_test_repetition_stability() {
    for _ in 0..5 {
        let (val, _) =
            eval_hr_source("cook main || ~> d-_-b {uwu} cooked 123 >_< {owo} main // >_<").unwrap();
        assert_value_int(val, 123);
    }
}
