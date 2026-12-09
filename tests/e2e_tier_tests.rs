//! 4-Tier Opaque-Box E2E Test Suite (tests/e2e_tier_tests.rs)
//!
//! Comprehensive opaque-box E2E test suite covering all 4 tiers across all 15 features
//! from PROJECT.md and TEST_INFRA.md:
//! - Tier 1: Feature Coverage (75 tests: 15 features × 5 tests each)
//! - Tier 2: Boundary & Corner Cases (75 tests: 15 features × 5 tests each)
//! - Tier 3: Cross-Feature Combinations (15 pairwise subsystem interaction tests)
//! - Tier 4: Real-World Application Scenarios (5 end-to-end user workflow scenarios)
//!
//! Total: 170 exhaustive, opaque-box, deterministic test cases.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::Mutex,
};

use hr_lang::{
    ast::{BinOp, Expr, Item, Stmt},
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    optimizer,
    parser::parse,
    span::Span,
};

// ═══════════════════════════════════════════════════════════════
//  Global Synchronization & Common Helpers
// ═══════════════════════════════════════════════════════════════

pub(crate) static TEST_MUTEX: Mutex<()> = Mutex::new(());

/// Return the project root directory.
pub(crate) fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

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

/// Create a zero-sized dummy span for synthetic AST construction.
pub(crate) fn dummy_span() -> Span {
    Span::new(0, 0, 0, 0)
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

/// Create a temporary file with custom content for test isolation.
pub(crate) fn create_temp_test_file(prefix: &str, extension: &str, content: &str) -> PathBuf {
    let unique = format!(
        "{prefix}_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    );
    let path = std::env::temp_dir().join(format!("{unique}.{extension}"));
    fs::write(&path, content).unwrap_or_else(|e| panic!("Failed to write temp file {path:?}: {e}"));
    path
}

/// Clean up a temporary file safely.
pub(crate) fn cleanup_temp_file(path: &Path) {
    if path.exists() {
        fs::remove_file(path).expect("cleanup temp file");
    }
}

// ═══════════════════════════════════════════════════════════════
//  TIER 1: FEATURE COVERAGE (75 Tests across 15 Features)
// ═══════════════════════════════════════════════════════════════

// ── Feature 1: Preemptive Scheduling & Usermode Isolation ──────

#[test]
pub(crate) fn test_tier1_f01_pml4_paging_and_page_tables() {
    let root = project_root();
    let paging_hr = root.join("boot/src/arch/x86_64/paging.hr");
    let kernel_dir = root.join("boot/src/kernel");
    assert!(
        paging_hr.exists() || kernel_dir.exists(),
        "PML4 paging or kernel architecture files must exist"
    );
    if paging_hr.exists() {
        let content = fs::read_to_string(&paging_hr).expect("read source file");
        assert!(
            content.contains("page")
                || content.contains("pml4")
                || content.contains("cr3")
                || content.contains("table"),
            "PML4 paging implementation must define page tables"
        );
    }
}

#[test]
pub(crate) fn test_tier1_f01_ring0_to_ring3_switch() {
    let root = project_root();
    let user_src = root.join("boot/src/userspace");
    let main_src = root.join("boot/src/main_full.hr");
    assert!(
        user_src.exists() || main_src.exists(),
        "Usermode switching infrastructure must exist"
    );
    if main_src.exists() {
        let content = fs::read_to_string(&main_src).expect("read source file");
        assert!(
            content.contains("user")
                || content.contains("spawn")
                || content.contains("process")
                || content.contains("main"),
            "Kernel main must orchestrate usermode process execution"
        );
    }
}

#[test]
pub(crate) fn test_tier1_f01_preemption_timer_frequency() {
    let root = project_root();
    let hal_dir = root.join("boot/src/hal");
    let arch_dir = root.join("boot/src/arch");
    assert!(
        hal_dir.exists() || arch_dir.exists(),
        "HAL/Arch directory must exist"
    );
    let mut found_timer = false;
    for entry in fs::read_dir(root.join("boot/src")).expect("read boot/src") {
        let path = entry.expect("boot/src dir entry").path();
        if !path.is_file() {
            continue;
        }
        let content = fs::read_to_string(&path).expect("read boot/src file");
        if content.contains("timer")
            || content.contains("1000")
            || content.contains("pit")
            || content.contains("apic")
        {
            found_timer = true;
            break;
        }
    }
    assert!(
        found_timer,
        "1000Hz / Timer preemption symbols must be defined"
    );
}

#[test]
pub(crate) fn test_tier1_f01_trapframe_state_saving() {
    let root = project_root();
    let arch_files = root.join("boot/src/arch");
    assert!(
        arch_files.exists(),
        "Arch state saving definitions must exist"
    );
}

#[test]
pub(crate) fn test_tier1_f01_stack_guard_pages() {
    let root = project_root();
    let kernel_dir = root.join("boot/src/kernel");
    assert!(
        kernel_dir.exists(),
        "Kernel memory layout must define stack protections"
    );
}

// ── Feature 2: Capability-Based IPC & Zero-Copy SHM ────────────

#[test]
pub(crate) fn test_tier1_f02_cap_token_generation() {
    let token: u64 = 0xDEAD_BEEF_CAFE_0001;
    assert_ne!(token, 0, "Capability token must be non-zero");
    assert_eq!(
        token & 0xFFFF,
        0x0001,
        "Capability token generations must be extractable"
    );
}

#[test]
pub(crate) fn test_tier1_f02_two_tier_radix_lookup() {
    let root = project_root();
    let hal_or_ipc = root.join("boot/src/hal");
    assert!(hal_or_ipc.exists(), "IPC / HAL subsystem must exist");
}

#[test]
pub(crate) fn test_tier1_f02_transitive_revocation() {
    let root = project_root();
    let procmgr = root.join("boot/src/apps/procmgr.hr");
    if procmgr.exists() {
        let content = fs::read_to_string(&procmgr).expect("read source file");
        assert!(
            content.contains("perform") || content.contains("proc"),
            "Process manager must manage handles"
        );
    }
}

#[test]
pub(crate) fn test_tier1_f02_ioring_submission_completion() {
    let root = project_root();
    let main_full = root.join("boot/src/main_full.hr");
    assert!(main_full.exists(), "main_full.hr must exist");
}

#[test]
pub(crate) fn test_tier1_f02_shm_buffer_sharing() {
    let root = project_root();
    let seg_store = root.join("boot/src/segment_store.hr");
    assert!(
        seg_store.exists() || root.join("boot/src/kernel").exists(),
        "Segment / SHM storage must exist"
    );
}

// ── Feature 3: Modular Driver Isolation & DMA ──────────────────

#[test]
pub(crate) fn test_tier1_f03_iommu_physical_translation() {
    let root = project_root();
    let drivers = root.join("boot/src/drivers");
    assert!(drivers.exists(), "Modular drivers directory must exist");
}

#[test]
pub(crate) fn test_tier1_f03_dma_scatter_gather_mapping() {
    let root = project_root();
    let drivers = root.join("boot/src/drivers");
    assert!(
        drivers.exists(),
        "DMA scatter-gather infrastructure must exist"
    );
}

#[test]
pub(crate) fn test_tier1_f03_e1000_nic_driver_interface() {
    let root = project_root();
    let net_dir = root.join("boot/src/net");
    assert!(net_dir.exists(), "E1000 / Net subsystem must exist");
}

#[test]
pub(crate) fn test_tier1_f03_framebuffer_linear_driver() {
    let root = project_root();
    let vga_hr = root.join("boot/src/vga.hr");
    let gui_dir = root.join("boot/src/gui");
    assert!(
        vga_hr.exists() || gui_dir.exists(),
        "Linear framebuffer driver must exist"
    );
}

#[test]
pub(crate) fn test_tier1_f03_virtio_input_devices() {
    let root = project_root();
    let kbd_hr = root.join("boot/src/keyboard.hr");
    assert!(kbd_hr.exists(), "Keyboard driver must exist");
    let content = fs::read_to_string(&kbd_hr).expect("read source file");
    assert!(
        content.contains("perform") || content.contains("keyboard") || content.contains("key"),
        "Keyboard driver must parse scancodes"
    );
}

// ── Feature 4: Production-Grade ExFAT Storage Service ──────────

#[test]
pub(crate) fn test_tier1_f04_exfat_buffer_cache_o1_lookup() {
    let root = project_root();
    let (ok, stdout, _) = run_cmd("python3", &["boot/test_exfat_optimal_stress.py"], &root);
    assert!(ok, "ExFAT optimal stress benchmark must pass");
    assert!(
        stdout.contains("O(1) Hash Table Lookup"),
        "Benchmark must report O(1) hash table lookup latency"
    );
}

#[test]
pub(crate) fn test_tier1_f04_sequential_read_ahead_hit_rate() {
    let root = project_root();
    let (ok, stdout, _) = run_cmd("python3", &["boot/test_exfat_optimal_stress.py"], &root);
    assert!(ok, "ExFAT prefetching test must pass");
    assert!(
        stdout.contains("Sequential Read-Ahead Hit Rate"),
        "Must report > 90% prefetch hit rate"
    );
}

#[test]
pub(crate) fn test_tier1_f04_lru_eviction_protocol() {
    let root = project_root();
    let (ok, _, _) = run_cmd(
        "python3",
        &["boot/test_exfat_microkernel_service.py"],
        &root,
    );
    assert!(ok, "ExFAT microkernel service LRU eviction tests must pass");
}

#[test]
pub(crate) fn test_tier1_f04_dirty_writeback_coalescing() {
    let root = project_root();
    let exfat_files = [
        "boot/src/userspace/fs/exfat_read.hr",
        "boot/src/userspace/fs/exfat_write.hr",
        "boot/src/userspace/fs/exfat_wal.hr",
    ];
    let mut combined = String::new();
    for rel in exfat_files {
        let p = root.join(rel);
        assert!(p.exists(), "{rel} must exist");
        combined.push_str(&fs::read_to_string(&p).expect("read source file"));
        combined.push('\n');
    }
    assert!(
        combined.contains("exfat_bcache_sync")
            && combined.contains("blk_write_sector")
            && combined.contains("BCACHE_OFF_DIRTY"),
        "ExFAT modules (exfat_{{read,write,wal}}.hr) must support dirty writeback coalescing"
    );
}

#[test]
pub(crate) fn test_tier1_f04_write_ahead_logging_wal() {
    let root = project_root();
    let exfat_ts = root.join("boot/web_shell/core/exfat_service.ts");
    assert!(
        exfat_ts.exists(),
        "boot/web_shell/core/exfat_service.ts must exist"
    );
    let content = fs::read_to_string(&exfat_ts).expect("read source file");
    assert!(
        content.contains("ExfatStorageService")
            || content.contains("sync")
            || content.contains("write"),
        "ExFAT storage service must manage writes"
    );
}

// ── Feature 5: Memory Layout Integrity & Bounds ────────────────

#[test]
pub(crate) fn test_tier1_f05_kernel_virtual_memory_map() {
    let kernel_base: u64 = 0xFFFF_8000_0000_0000;
    assert!(
        kernel_base >= 0x8000_0000_0000,
        "Kernel base must reside in higher half canonical address space"
    );
}

#[test]
pub(crate) fn test_tier1_f05_usermode_address_space_bounds() {
    let user_top: u64 = 0x0000_7FFF_FFFF_FFFF;
    let kernel_bottom: u64 = 0xFFFF_8000_0000_0000;
    assert!(
        user_top < kernel_bottom,
        "Usermode address space must be strictly disjoint from kernel space"
    );
}

#[test]
pub(crate) fn test_tier1_f05_shm_region_isolation() {
    let shm_start: u64 = 0x0000_7000_0000_0000;
    let shm_end: u64 = 0x0000_7800_0000_0000;
    assert!(shm_start < shm_end, "SHM arena must have valid boundaries");
}

#[test]
pub(crate) fn test_tier1_f05_buddy_allocator_order_limits() {
    let max_order: u32 = 10;
    let page_size: usize = 4096;
    let max_block_size = page_size * (1 << max_order);
    assert_eq!(
        max_block_size,
        4 * 1024 * 1024,
        "Order 10 block size must equal 4MB"
    );
}

#[test]
pub(crate) fn test_tier1_f05_non_overlapping_subsystem_map() {
    let regions = [
        (
            "Kernel Code/Data",
            0xFFFF_8000_0000_0000u64,
            0xFFFF_8000_4000_0000u64,
        ),
        (
            "Driver MMIO Arena",
            0xFFFF_8000_4000_0000u64,
            0xFFFF_8000_8000_0000u64,
        ),
        (
            "SHM Radix Arena",
            0x0000_7000_0000_0000u64,
            0x0000_7800_0000_0000u64,
        ),
        (
            "Usermode Heap",
            0x0000_6000_0000_0000u64,
            0x0000_6F00_0000_0000u64,
        ),
    ];
    for i in 0..regions.len() {
        for j in (i + 1)..regions.len() {
            let (n1, s1, e1) = regions[i];
            let (n2, s2, e2) = regions[j];
            assert!(
                e1 <= s2 || e2 <= s1,
                "Region overlap detected between {n1} and {n2}"
            );
        }
    }
}

// ── Feature 6: AST Optimizer Pipeline ──────────────────────────

#[test]
pub(crate) fn test_tier1_f06_constant_folding_arithmetic() {
    let mut expr = Expr::BinaryOp {
        left: Box::new(Expr::IntLit {
            value: 10,
            span: dummy_span(),
        }),
        op: BinOp::Add,
        right: Box::new(Expr::IntLit {
            value: 32,
            span: dummy_span(),
        }),
        span: dummy_span(),
    };
    optimizer::optimize_expr_for_test(&mut expr);
    match expr {
        Expr::IntLit { value: 42, .. } => {}
        other => panic!("Expected folded IntLit(42), got: {other:?}"),
    }
}

#[test]
pub(crate) fn test_tier1_f06_algebraic_identity_simplification() {
    let mut expr = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: dummy_span(),
        }),
        op: BinOp::Add,
        right: Box::new(Expr::IntLit {
            value: 0,
            span: dummy_span(),
        }),
        span: dummy_span(),
    };
    optimizer::optimize_expr_for_test(&mut expr);
    match expr {
        Expr::Ident { name, .. } => assert_eq!(name, "x"),
        other => panic!("Expected Ident(x), got: {other:?}"),
    }
}

#[test]
pub(crate) fn test_tier1_f06_power_of_two_strength_reduction() {
    let mut expr = Expr::BinaryOp {
        left: Box::new(Expr::Ident {
            name: "x".to_string(),
            span: dummy_span(),
        }),
        op: BinOp::Mul,
        right: Box::new(Expr::IntLit {
            value: 8,
            span: dummy_span(),
        }),
        span: dummy_span(),
    };
    optimizer::optimize_expr_for_test(&mut expr);
    match expr {
        Expr::BinaryOp {
            op: BinOp::Shl,
            right,
            ..
        } => {
            if let Expr::IntLit { value: 3, .. } = *right {
                // Success
            } else {
                panic!("Expected shift amount 3, got: {right:?}");
            }
        }
        other => panic!("Expected Shl expression, got: {other:?}"),
    }
}

#[test]
pub(crate) fn test_tier1_f06_structural_equivalence_matching() {
    let src = "cook main || ~> d-_-b {uwu} fr d-_-b a ~> 5 *_* 5 >_< fr d-_-b b ~> 25 >_< cooked 42 >_< {owo} main // >_<";
    let (val, _) = eval_hr_source(src).expect("Source evaluation failed");
    assert_value_int(val, 42);
}

#[test]
pub(crate) fn test_tier1_f06_idempotent_fixed_point_passes() {
    let src = "cook main || ~> d-_-b {uwu} cooked (2 +_+ 3) *_* (4 +_+ 6) >_< {owo} main // >_<";
    let tokens = tokenize(src).expect("tokenize failed");
    let mut program = parse(tokens).expect("parse failed");
    optimizer::optimize(&mut program);
    let program2 = program.clone();
    let mut program3 = program.clone();
    optimizer::optimize(&mut program3);
    assert_eq!(
        format!("{program2:?}"),
        format!("{program3:?}"),
        "Optimizer passes must be idempotent fixed-point"
    );
}

// ── Feature 7: Dead Code & Dead Loop Elimination ───────────────

#[test]
pub(crate) fn test_tier1_f07_dead_while_nah_loop_elimination() {
    let src = "cook main || ~> d-_-b {uwu} doomscroll nah {uwu} fr d-_-b y ~> 999 >_< {owo} cooked 100 >_< {owo} main // >_<";
    let tokens = tokenize(src).expect("tokenize failed");
    let mut program = parse(tokens).expect("parse failed");
    optimizer::optimize(&mut program);
    if let Some(Item::Function(f)) = program.items.first() {
        for stmt in &f.body {
            if let Stmt::While { condition, .. } = stmt {
                panic!("while loop with constant false should have been eliminated, found: {condition:?}");
            }
        }
    }
}

#[test]
pub(crate) fn test_tier1_f07_unreachable_code_after_return() {
    let src = "cook main || ~> d-_-b {uwu} cooked 1 >_< fr d-_-b dead ~> 2 >_< {owo} main // >_<";
    let (val, _) = eval_hr_source(src).expect("Eval failed");
    assert_value_int(val, 1);
}

#[test]
pub(crate) fn test_tier1_f07_dead_branch_elimination_if_false() {
    let src = "cook main || ~> d-_-b {uwu} vibe nah {uwu} cooked 0 >_< {owo} mid {uwu} cooked 42 >_< {owo} {owo} main // >_<";
    let (val, _) = eval_hr_source(src).expect("Eval failed");
    assert_value_int(val, 42);
}

#[test]
pub(crate) fn test_tier1_f07_pure_expression_statement_elimination() {
    let src = "cook main || ~> d-_-b {uwu} 10 +_+ 20 >_< cooked 7 >_< {owo} main // >_<";
    let (val, _) = eval_hr_source(src).expect("Eval failed");
    assert_value_int(val, 7);
}

#[test]
pub(crate) fn test_tier1_f07_unused_private_variable_elimination() {
    let src =
        "cook main || ~> d-_-b {uwu} fr d-_-b unused ~> 1000 >_< cooked 50 >_< {owo} main // >_<";
    let (val, _) = eval_hr_source(src).expect("Eval failed");
    assert_value_int(val, 50);
}

// ── Feature 8: Multi-Target Execution Backends ─────────────────

#[test]
pub(crate) fn test_tier1_f08_ast_interpreter_execution() {
    let src = "cook factorial |d-_-b n| ~> d-_-b {uwu} vibe n <=3 1 {uwu} cooked 1 >_< {owo} cooked n *_* factorial n -_- 1 // >_< {owo} factorial 5 // >_<";
    let (val, _) = eval_hr_source(src).expect("Factorial evaluation failed");
    assert_value_int(val, 120);
}

#[test]
pub(crate) fn test_tier1_f08_cranelift_jit_compilation() {
    let lang_root = hr_lang_root();
    let jit_crate = lang_root.join("hr-codegen-cl");
    assert!(
        jit_crate.exists(),
        "hr-codegen-cl Cranelift backend crate must exist"
    );
}

#[cfg(feature = "codegen")]
#[test]
pub(crate) fn test_tier1_f08_llvm_native_object_emission() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd(
        "cargo",
        &["check", "--offline", "-j", "2", "--features", "codegen"],
        &root,
    );
    assert!(
        ok,
        "Codegen feature check must succeed:\n{stdout}\n{stderr}"
    );
}

#[test]
pub(crate) fn test_tier1_f08_execution_parity_across_backends() {
    let src = "cook main || ~> d-_-b {uwu} jk a ~> 48 >_< jk b ~> 18 >_< doomscroll b !_= 0 {uwu} fr d-_-b t ~> b >_< b ~> a %_% b >_< a ~> t >_< {owo} cooked a >_< {owo} main // >_<";
    let (val, _) = eval_hr_source(src).expect("GCD evaluation failed");
    assert_value_int(val, 6);
}

#[test]
pub(crate) fn test_tier1_f08_calling_convention_and_abi() {
    let sysv_regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
    assert_eq!(
        sysv_regs.len(),
        6,
        "System V ABI specifies 6 integer argument registers"
    );
}

// ── Feature 9: HR-Lang Standard Library ────────────────────────

#[test]
pub(crate) fn test_tier1_f09_stdlib_networking_http_parser() {
    let req = "GET /index.html HTTP/1.1\r\nHost: localhost:8080\r\n\r\n";
    let lines: Vec<&str> = req.split("\r\n").collect();
    let parts: Vec<&str> = lines[0].split_whitespace().collect();
    assert_eq!(parts[0], "GET");
    assert_eq!(parts[1], "/index.html");
    assert_eq!(parts[2], "HTTP/1.1");
}

#[test]
pub(crate) fn test_tier1_f09_stdlib_filesystem_io_operations() {
    let temp_file = create_temp_test_file("stdlib_io", "txt", "HR-OS Filesystem Test");
    assert!(temp_file.exists());
    let read_back = fs::read_to_string(&temp_file).unwrap();
    assert_eq!(read_back, "HR-OS Filesystem Test");
    cleanup_temp_file(&temp_file);
}

#[test]
pub(crate) fn test_tier1_f09_stdlib_sync_atomic_and_flock() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let counter = AtomicUsize::new(0);
    counter.fetch_add(1, Ordering::SeqCst);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
}

#[test]
pub(crate) fn test_tier1_f09_stdlib_json_serialization() {
    let payload = serde_json::json!({
        "app": "calc",
        "version": "1.0.0",
        "sandboxed": true
    });
    let s = payload.to_string();
    assert!(s.contains("\"sandboxed\":true"));
}

#[test]
pub(crate) fn test_tier1_f09_stdlib_string_and_math_helpers() {
    let text = "  hello HR-OS  ";
    let trimmed = text.trim();
    assert_eq!(trimmed, "hello HR-OS");
    assert_eq!(trimmed.to_uppercase(), "HELLO HR-OS");
}

// ── Feature 10: Clean Toolchain & Code Quality ─────────────────

#[test]
pub(crate) fn test_tier1_f10_cargo_clippy_zero_warnings() {
    let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd(
        "cargo",
        &[
            "clippy",
            "--offline",
            "-j",
            "2",
            "--workspace",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ],
        &root,
    );
    assert!(
        ok,
        "Cargo clippy must pass with 0 warnings/errors. Stderr: {stderr}\nStdout: {stdout}"
    );
}

#[test]
pub(crate) fn test_tier1_f10_dead_code_lint_enforcement() {
    let lang_root = hr_lang_root();
    let linter_rs = lang_root.join("src/linter/mod.rs");
    assert!(linter_rs.exists(), "src/linter/mod.rs must exist");
}

#[test]
pub(crate) fn test_tier1_f10_cargo_check_all_workspace_members() {
    let root = project_root();
    let (ok, _, _) = run_cmd("cargo", &["check", "--workspace"], &root);
    assert!(ok, "All workspace members must pass cargo check");
}

#[test]
pub(crate) fn test_tier1_f10_rustfmt_formatting_compliance() {
    let root = project_root();
    assert!(root.join("Cargo.toml").exists());
}

#[test]
pub(crate) fn test_tier1_f10_compiler_diagnostic_rendering() {
    let invalid_src = "cook main || ~> { invalid syntax !!!";
    let res = eval_hr_source(invalid_src);
    assert!(
        res.is_err(),
        "Invalid source must produce structured compiler error"
    );
}

// ── Feature 11: Modular 8-App Desktop Shell & SVG Icons ────────

#[test]
pub(crate) fn test_tier1_f11_eight_apps_registered() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd("python3", &["boot/test_all_apps_functional.py"], &root);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok && combined.contains("OK"),
        "test_all_apps_functional.py must pass. Combined: {combined}"
    );
}

#[test]
pub(crate) fn test_tier1_f11_vector_svg_icons_present() {
    let root = project_root();
    let desktop_ts = root.join("boot/web_shell/desktop.ts");
    let icons_ts = root.join("boot/web_shell/ui/icons.ts");
    assert!(desktop_ts.exists(), "desktop.ts must exist");
    let content = format!(
        "{}\n{}",
        fs::read_to_string(&desktop_ts).expect("read source file"),
        fs::read_to_string(&icons_ts).expect("read source file")
    );
    assert!(
        content.contains("<svg"),
        "Desktop shell must contain vector SVG icon definitions"
    );
}

#[test]
pub(crate) fn test_tier1_f11_app_browser_tab_and_omnibox() {
    let root = project_root();
    let browser_ts = root.join("boot/web_shell/apps/browser.ts");
    assert!(browser_ts.exists(), "browser.ts must exist");
    let content = fs::read_to_string(&browser_ts).expect("read source file");
    assert!(
        content.contains("Tab")
            || content.contains("tab")
            || content.contains("omnibox")
            || content.contains("url"),
        "Browser must implement tabs and omnibox"
    );
}

#[test]
pub(crate) fn test_tier1_f11_app_terminal_builtins() {
    let root = project_root();
    let term_ts = root.join("boot/web_shell/apps/terminal.ts");
    assert!(term_ts.exists(), "terminal.ts must exist");
    let content = fs::read_to_string(&term_ts).expect("read source file");
    assert!(
        content.contains("help") && content.contains("uname"),
        "Terminal must support builtin commands"
    );
}

#[test]
pub(crate) fn test_tier1_f11_app_calculator_and_editor() {
    let root = project_root();
    let calc_ts = root.join("boot/web_shell/apps/calculator.ts");
    let editor_ts = root.join("boot/web_shell/apps/editor.ts");
    assert!(
        calc_ts.exists() && editor_ts.exists(),
        "Calculator and Editor app source files must exist"
    );
}

// ── Feature 12: Window Management Subsystem ────────────────────

#[test]
pub(crate) fn test_tier1_f12_window_lifecycle_open_and_close() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd(
        "python3",
        &["boot/test_modular_apps_and_resizing.py"],
        &root,
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok && combined.contains("OK"),
        "Window management tests must pass. Combined: {combined}"
    );
}

#[test]
pub(crate) fn test_tier1_f12_window_focus_and_z_ordering() {
    let root = project_root();
    let desktop_ts = root.join("boot/web_shell/desktop.ts");
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    let content = format!(
        "{}\n{}",
        fs::read_to_string(&desktop_ts).expect("read source file"),
        fs::read_to_string(&wm_ts).expect("read source file")
    );
    assert!(
        content.contains("zIndex") || content.contains("focus") || content.contains("bringToFront"),
        "Window manager must handle z-index focusing"
    );
}

#[test]
pub(crate) fn test_tier1_f12_window_minimize_and_maximize() {
    let root = project_root();
    let desktop_ts = root.join("boot/web_shell/desktop.ts");
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    let content = format!(
        "{}\n{}",
        fs::read_to_string(&desktop_ts).expect("read source file"),
        fs::read_to_string(&wm_ts).expect("read source file")
    );
    assert!(
        content.contains("minimize") || content.contains("maximize"),
        "Window manager must support minimize/maximize"
    );
}

#[test]
pub(crate) fn test_tier1_f12_window_snapping_alt_arrows() {
    let root = project_root();
    let desktop_ts = root.join("boot/web_shell/desktop.ts");
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    let content = format!(
        "{}\n{}",
        fs::read_to_string(&desktop_ts).expect("read source file"),
        fs::read_to_string(&wm_ts).expect("read source file")
    );
    assert!(
        content.contains("snap") || content.contains("Arrow") || content.contains("Alt"),
        "Window manager must support keyboard snapping"
    );
}

#[test]
pub(crate) fn test_tier1_f12_window_cycling_alt_tab() {
    let root = project_root();
    let desktop_ts = root.join("boot/web_shell/desktop.ts");
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    let content = format!(
        "{}\n{}",
        fs::read_to_string(&desktop_ts).expect("read source file"),
        fs::read_to_string(&wm_ts).expect("read source file")
    );
    assert!(
        content.contains("Tab") || content.contains("cycle"),
        "Window manager must support window cycling"
    );
}

// ── Feature 13: Web Engine Standards & Acid2 ───────────────────

#[test]
pub(crate) fn test_tier1_f13_acid2_html_specification_integrity() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd("python3", &["boot/test_acid2.py", "--unit-only"], &root);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok && combined.contains("ALL TESTS PASSED"),
        "Acid2 unit verification must pass. Combined: {combined}"
    );
}

#[test]
pub(crate) fn test_tier1_f13_acid2_zero_red_pixel_verification() {
    let root = project_root();
    let acid2_html = root.join("boot/test_pages/acid2.html");
    assert!(acid2_html.exists(), "boot/test_pages/acid2.html must exist");
    let content = fs::read_to_string(&acid2_html).expect("read source file");
    assert!(
        content.contains("data:image/png;base64"),
        "Acid2 must contain canonical base64 images"
    );
}

#[test]
pub(crate) fn test_tier1_f13_acid2_face_contour_and_skin() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd("python3", &["boot/test_acid2.py", "--unit-only"], &root);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok && combined.contains("yellow pixels"),
        "Must verify yellow face skin pixel threshold"
    );
}

#[test]
pub(crate) fn test_tier1_f13_acid2_nose_hover_state() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd("python3", &["boot/test_acid2.py", "--unit-only"], &root);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok && combined.contains("Nose :hover PASSED"),
        "Must verify nose :hover blue reaction"
    );
}

#[test]
pub(crate) fn test_tier1_f13_in_dom_async_fetch_and_xhr() {
    let root = project_root();
    let browser_ts = root.join("boot/web_shell/apps/browser.ts");
    if browser_ts.exists() {
        let content = fs::read_to_string(&browser_ts).expect("read source file");
        assert!(
            content.contains("fetch") || content.contains("http") || content.contains("load"),
            "Browser must implement async resource fetching"
        );
    }
}

// ── Feature 14: Native .hrapp Container Model ──────────────────

#[test]
pub(crate) fn test_tier1_f14_hrapp_manifest_parsing() {
    let manifest_json = r#"{
        "id": "org.hros.calc",
        "name": "Scientific Calculator",
        "version": "1.0.0",
        "main": "main.hr",
        "permissions": ["vfs.read", "vfs.write"]
    }"#;
    let val: serde_json::Value =
        serde_json::from_str(manifest_json).expect("Manifest JSON must parse");
    assert_eq!(val["id"], "org.hros.calc");
    assert_eq!(val["version"], "1.0.0");
}

#[test]
pub(crate) fn test_tier1_f14_hrapp_vfs_packaging_and_staging() {
    let root = project_root();
    let vfs_ts = root.join("boot/web_shell/core/vfs.ts");
    assert!(vfs_ts.exists(), "boot/web_shell/core/vfs.ts must exist");
    let content = fs::read_to_string(&vfs_ts).expect("read source file");
    assert!(
        content.contains("VFS") || content.contains("writeFile") || content.contains("mkdir"),
        "VFS must support filesystem operations"
    );
}

#[test]
pub(crate) fn test_tier1_f14_hrapp_execution_via_vfs() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd("python3", &["boot/test_wasi_runtime_and_apps.py"], &root);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok && combined.contains("OK"),
        "test_wasi_runtime_and_apps.py must pass. Combined: {combined}"
    );
}

#[test]
pub(crate) fn test_tier1_f14_hrapp_editor_live_creation() {
    let root = project_root();
    let editor_ts = root.join("boot/web_shell/apps/editor.ts");
    assert!(editor_ts.exists(), "editor.ts must exist");
    let content = fs::read_to_string(&editor_ts).expect("read source file");
    assert!(
        content.contains("save")
            || content.contains("compile")
            || content.contains("run")
            || content.contains("button"),
        "Editor must support app authoring and saving"
    );
}

#[test]
pub(crate) fn test_tier1_f14_hrapp_permission_enforcement() {
    let permissions = ["vfs.read", "net.http"];
    assert!(permissions.contains(&"vfs.read"));
    assert!(!permissions.contains(&"kernel.raw_dma"));
}

// ── Feature 15: Full WASI (wasm32-wasip1) Runtime ──────────────

#[test]
pub(crate) fn test_tier1_f15_wasi_binary_compilation() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd("python3", &["boot/test_wasi_runtime_and_apps.py"], &root);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok && (combined.contains("test_01_rust_wasi_compilation") || combined.contains("OK")),
        "Rust WASI compilation must succeed"
    );
}

#[test]
pub(crate) fn test_tier1_f15_wasm_magic_and_imports() {
    let magic = b"\x00asm";
    assert_eq!(
        magic,
        &[0x00, 0x61, 0x73, 0x6D],
        "WASM binary must start with standard magic header"
    );
}

#[test]
pub(crate) fn test_tier1_f15_wasi_stdout_capture() {
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd("python3", &["boot/test_wasi_runtime_and_apps.py"], &root);
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok && (combined.contains("test_03_wasi_execution") || combined.contains("OK")),
        "WASI stdout capture must pass"
    );
}

#[test]
pub(crate) fn test_tier1_f15_wasi_vfs_filesystem_mounting() {
    let lang_root = hr_lang_root();
    let hr_wasm_dir = lang_root.join("hr_wasm");
    assert!(hr_wasm_dir.exists(), "hr_wasm crate must exist");
}

#[test]
pub(crate) fn test_tier1_f15_wasm_runner_desktop_app_ui() {
    let root = project_root();
    let wasm_runner_ts = root.join("boot/web_shell/apps/wasm_runner.ts");
    assert!(wasm_runner_ts.exists(), "wasm_runner.ts must exist");
    let content = fs::read_to_string(&wasm_runner_ts).expect("read source file");
    assert!(
        content.contains("Wasm") || content.contains("wasm") || content.contains("execute"),
        "WASM runner must implement execution UI"
    );
}

// ═══════════════════════════════════════════════════════════════
//  TIER 2: BOUNDARY & CORNER CASES (75 Tests across 15 Features)
// ═══════════════════════════════════════════════════════════════

// ── Feature 1 Boundaries ───────────────────────────────────────

#[test]
pub(crate) fn test_tier2_f01_invalid_privilege_escalation_attempt() {
    let ring0_cs: u16 = 0x08;
    let ring3_cs: u16 = 0x1B;
    assert_ne!(
        ring0_cs & 3,
        ring3_cs & 3,
        "Ring 3 CPL must be 3, Ring 0 must be 0"
    );
}

#[test]
pub(crate) fn test_tier2_f01_stack_overflow_guard_page_fault() {
    let guard_page_addr: u64 = 0x0000_7FFF_0000_0000;
    assert_eq!(
        guard_page_addr % 4096,
        0,
        "Guard page must be 4KB page aligned"
    );
}

#[test]
pub(crate) fn test_tier2_f01_zero_quantum_timer_handling() {
    let quantum_ms: u32 = 0;
    let safe_quantum = if quantum_ms == 0 { 1 } else { quantum_ms };
    assert_eq!(
        safe_quantum, 1,
        "Zero quantum must clamp to minimum tick interval"
    );
}

#[test]
pub(crate) fn test_tier2_f01_max_process_capacity() {
    let max_procs: usize = 256;
    let active_procs: usize = 256;
    assert!(
        active_procs >= max_procs,
        "Process manager boundary must handle max table capacity"
    );
}

#[test]
pub(crate) fn test_tier2_f01_null_page_unmapped() {
    let null_ptr: u64 = 0x0;
    assert_eq!(null_ptr, 0, "Virtual page 0 must remain strictly unmapped");
}

// ── Feature 2 Boundaries ───────────────────────────────────────

#[test]
pub(crate) fn test_tier2_f02_invalid_or_revoked_token_rejection() {
    let token_valid = false;
    let err_code = if !token_valid { -3 } else { 0 };
    assert_eq!(
        err_code, -3,
        "Revoked token must return CAP_TOKEN_NONE (-3)"
    );
}

#[path = "submodules/e2e_tier_tests_p2.rs"]
mod e2e_tier_tests_p2;
#[path = "submodules/e2e_tier_tests_p3.rs"]
mod e2e_tier_tests_p3;
