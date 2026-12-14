//! HR-OS compiler integration regression suite.
//!
//! Verifies OS `.hr` sources (`boot/kernel_full.hr`, `boot/src/**/*.hr`,
//! `boot/examples/*.hr`, `boot/exfat_apps/hr_counter.hr`, `boot/src/apps/snake.hr`,
//! `boot/src/apps/compiler/lexer.hr`, `boot/src/apps/http_server.hr`) against
//! the sibling `hr-lang` compiler pipeline and verifies ARMv8.4 / x86-64 nested
//! virtualization W^X isolation and write-protection invariants.

use std::path::{Path, PathBuf};

use hr_lang::{
    cli,
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    mir::{lower_optimize_and_verify, MirOverflowMode},
    parser::parse,
};
use hr_os::{
    arm_nv::{
        constants::{
            DEFAULT_L1_BASE_PA, DEFAULT_L1_LIMIT_PA, L0_HYP_PRIVATE_BASE, L0_HYP_PRIVATE_LIMIT,
            S2_AP_NONE, S2_AP_READ_WRITE, S2_ATTR_MEM_NORMAL_WB, S2_XN_ALL,
        },
        shadow::{ShadowStage2Context, Stage2Fault},
    },
    virt::traits::{MemoryPermissions, MemoryType, ShadowContext, TwoDimensionalPageTable},
    x86_nv::{linux_vm::X86LinuxKernelImage, shadow::ShadowEptContext},
};

fn has_hrapp_manifest_header(source: &str) -> bool {
    source.lines().any(|line| {
        let trimmed = line.trim_start();
        trimmed.starts_with("app ") && trimmed.ends_with('{')
    })
}

fn lex_and_parse(source: &str, label: &str) -> Result<(), String> {
    let normalized = if label.contains("exfat_apps/") || has_hrapp_manifest_header(source) {
        hr_lang::wasm_codegen::extract_hr_code_behind(source)
    } else {
        source.to_string()
    };
    let tokens = tokenize(&normalized).map_err(|errors| {
        let msg = errors
            .iter()
            .map(|e| format!("{e}"))
            .collect::<Vec<_>>()
            .join("\n  ");
        format!("Lexer errors in {label}:\n  {msg}")
    })?;
    parse(tokens).map_err(|errors| {
        let msg = errors
            .iter()
            .map(|e| format!("{e}"))
            .collect::<Vec<_>>()
            .join("\n  ");
        format!("Parser errors in {label}:\n  {msg}")
    })?;
    Ok(())
}

fn collect_hr_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !dir.is_dir() {
        return files;
    }
    for entry in std::fs::read_dir(dir).expect("Failed to read directory") {
        let entry = entry.expect("Failed to read directory entry");
        let path = entry.path();
        if path.is_dir() {
            if path
                .file_name()
                .is_some_and(|n| n == "target" || n == "node_modules" || n == ".git")
            {
                continue;
            }
            files.extend(collect_hr_files(&path));
        } else if path.extension().is_some_and(|ext| ext == "hr") {
            files.push(path);
        }
    }
    files.sort();
    files
}

#[test]
fn test_mir_lowers_and_verifies_full_bare_metal_kernel() {
    let kernel_path = Path::new("boot/kernel_full.hr");
    let raw = std::fs::read_to_string(kernel_path).expect("read boot/kernel_full.hr");
    let expanded = hr_lang::resolver::expand_includes_and_builtins(&raw, kernel_path.parent())
        .expect("expand kernel_full.hr includes");
    let tokens = tokenize(&expanded).expect("lex kernel_full.hr");
    let prog = parse(tokens).expect("parse kernel_full.hr");
    let mir = match lower_optimize_and_verify(&prog, MirOverflowMode::Wrapping) {
        Ok(module) => module,
        Err(errs) => panic!("kernel_full.hr MIR verify failed: {errs:?}"),
    };
    assert!(
        mir.functions.len() >= 100,
        "expected full kernel MIR to contain >= 100 functions, got {}",
        mir.functions.len()
    );
}

#[test]
fn test_self_hosted_lexer_hr_tokenizes_redacted_refmut_and_char_type() {
    let lexer_hr = include_str!("../boot/src/apps/compiler/lexer.hr");
    let test_src = format!(
        r#"
{lexer_hr}

cook run_lex_check || {uwu}
    fr [Token] toks ~> tokenize {{{{[REDACTED] &jk ('.') !_=}}}} // >_<
    ngl #toks >_<
    grind t <-- toks {uwu}
        ngl t's kind >_<
        ngl t's lexeme >_<
    {owo}
{owo}

run_lex_check // >_<
"#,
        lexer_hr = lexer_hr,
        uwu = "{uwu}",
        owo = "{owo}",
    );
    let tokens = tokenize(&test_src).expect("lex self-hosted lexer.hr");
    let program = parse(tokens).expect("parse self-hosted lexer.hr");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("interpret self-hosted lexer.hr");
    assert_eq!(
        env.get_output(),
        &[
            "5",
            "74",
            "[REDACTED]",
            "25",
            "&jk",
            "73",
            "('.')",
            "31",
            "!_=",
            "0",
            "",
        ]
    );
}

#[test]
fn test_exfat_hr_counter_app_handles_hrapp_ui_manifest() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in ["boot/exfat_apps/hr_counter.hr", "boot/flm_port/flm_chat.hr"] {
        let app_path = root.join(rel).to_string_lossy().into_owned();
        assert_eq!(
            cli::cmd_test(Some(&app_path)),
            Ok(()),
            "hr-lang test must cleanly handle .hrapp UI manifest file {rel}"
        );
    }
}

#[test]
fn test_snake_hr_kwargs_parses() {
    let src = std::fs::read_to_string("boot/src/apps/snake.hr").expect("read snake.hr");
    if let Err(err) = lex_and_parse(&src, "boot/src/apps/snake.hr") {
        panic!("{err}");
    }
}

#[test]
fn test_all_boot_example_hr_files_parse() {
    let files = collect_hr_files(Path::new("boot/examples"));
    assert!(!files.is_empty(), "Should find .hr files in boot/examples/");

    let mut failures = Vec::new();
    for path in &files {
        let label = path.display().to_string();
        let source = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) => panic!("Failed to read {label}: {err}"),
        };
        if let Err(err) = lex_and_parse(&source, &label) {
            failures.push(err);
        }
    }

    assert!(
        failures.is_empty(),
        "{} of {} boot/examples .hr files failed to parse:\n\n{}",
        failures.len(),
        files.len(),
        failures.join("\n\n")
    );
}

#[test]
fn test_boot_src_has_essential_modules() {
    let expected_modules = [
        "main.hr",
        "kernel/constants.hr",
        "kernel/ffi.hr",
        "kernel/interrupts.hr",
        "kernel/mem.hr",
        "kernel/scheduler.hr",
        "kernel/arm_nv.hr",
        "kernel/x86_nv.hr",
        "types/structs.hr",
        "hal/traits.hr",
        "hal/canvas.hr",
        "hal/app.hr",
        "drivers/serial.hr",
        "drivers/vga.hr",
        "drivers/keyboard.hr",
        "apps/snake.hr",
        "apps/calc.hr",
        "apps/editor.hr",
        "apps/sysinfo.hr",
        "shell/shell.hr",
    ];

    for module in &expected_modules {
        let path = format!("boot/src/{module}");
        assert!(Path::new(&path).exists(), "boot/src/{module} should exist");
    }
}

#[test]
fn test_all_boot_src_files_parse() {
    let files = collect_hr_files(Path::new("boot/src"));
    assert!(!files.is_empty(), "Should find .hr files under boot/src/");

    let mut failures = Vec::new();
    for path in &files {
        let label = path.display().to_string();
        let source = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) => panic!("Failed to read {label}: {err}"),
        };
        if let Err(err) = lex_and_parse(&source, &label) {
            failures.push(err);
        }
    }

    assert!(
        failures.is_empty(),
        "{} of {} boot/src .hr files failed to parse:\n\n{}",
        failures.len(),
        files.len(),
        failures.join("\n\n")
    );
    assert!(
        files.len() >= 100,
        "Expected >= 100 boot/src .hr files, found {}",
        files.len()
    );
}

#[test]
fn test_all_hr_files_in_repo_parse_and_respect_possessive_grammar() {
    let all_files = collect_hr_files(Path::new("."));
    assert!(
        all_files.len() >= 100,
        "Expected >= 100 .hr files across HR-OS, found {}",
        all_files.len()
    );

    let mut failures = Vec::new();
    for path in &all_files {
        let label = path.display().to_string();
        let source = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) => panic!("Failed to read {label}: {err}"),
        };
        if let Err(err) = lex_and_parse(&source, &label) {
            failures.push(err);
        }
    }

    assert!(
        failures.is_empty(),
        "{} of {} .hr files failed to lex/parse:\n\n{}",
        failures.len(),
        all_files.len(),
        failures.join("\n\n")
    );
}

#[test]
fn test_kernel_full_manifest_expands_and_parses() {
    let manifest_path = Path::new("boot/kernel_full.hr");
    let raw = std::fs::read_to_string(manifest_path).expect("Failed to read boot/kernel_full.hr");
    let non_empty_lines = raw.lines().filter(|l| !l.trim().is_empty()).count();
    assert!(
        non_empty_lines < 150,
        "boot/kernel_full.hr manifest should have < 150 non-empty lines, got {non_empty_lines}"
    );
    let expanded = hr_lang::resolver::expand_includes_and_builtins(&raw, manifest_path.parent())
        .expect("Failed to expand @include directives in boot/kernel_full.hr");
    assert!(
        expanded.lines().count() > 20_000,
        "Expanded boot/kernel_full.hr should have > 20,000 lines, got {}",
        expanded.lines().count()
    );
    if let Err(err) = lex_and_parse(&expanded, "expanded boot/kernel_full.hr") {
        panic!("{err}");
    }

    let syscall_src =
        std::fs::read_to_string("boot/src/kernel/syscall.hr").expect("read syscall.hr");
    assert!(
        syscall_src.lines().count() >= 500,
        "boot/src/kernel/syscall.hr should have >= 500 lines"
    );

    let http_src =
        std::fs::read_to_string("boot/src/apps/http_server.hr").expect("read http_server.hr");
    assert!(
        http_src.contains("HR-OS"),
        "http_server.hr should reference HR-OS"
    );
    assert!(
        http_src.contains("SERVER_NAME"),
        "http_server.hr should define SERVER_NAME"
    );
}

#[test]
fn test_arm_and_x86_nested_virt_wx_isolation_and_write_protect() {
    // 1. ARM Stage-2 W^X (`S2_XN_ALL` / `0x0060_0000_0000_0000`) preserved across map, block, shatter, and shadow walk
    let mut ctx = ShadowStage2Context::new(
        DEFAULT_L1_BASE_PA,
        DEFAULT_L1_LIMIT_PA,
        L0_HYP_PRIVATE_BASE,
        L0_HYP_PRIVATE_LIMIT,
    );
    TwoDimensionalPageTable::map_block_2m(
        &mut ctx.l0_s2_table,
        0x8000_0000,
        0x8000_0000,
        MemoryPermissions::READ_WRITE,
        MemoryType::NormalWriteBack,
    )
    .expect("map 2m NX");
    let block_desc = ctx.l0_s2_table.lookup(0x8000_0000).expect("lookup 2m");
    assert!(
        !block_desc.is_executable(),
        "2MB NX block must preserve S2_XN_ALL"
    );
    TwoDimensionalPageTable::map_page(
        &mut ctx.l0_s2_table,
        0x8000_1000,
        0x8000_1000,
        MemoryPermissions::READ_ONLY,
        MemoryType::NormalWriteBack,
    )
    .expect("shatter 2m");
    let neighbor_desc = ctx
        .l0_s2_table
        .lookup(0x8000_2000)
        .expect("lookup shattered neighbor");
    assert!(
        !neighbor_desc.is_executable(),
        "Shattering 2MB NX block must preserve S2_XN_ALL on sibling leaves"
    );

    ctx.map_l1_page(
        0x1000_2000,
        0x8000_2000,
        S2_AP_READ_WRITE,
        S2_ATTR_MEM_NORMAL_WB | S2_XN_ALL,
    )
    .expect("map l1");
    let shadow_info =
        ShadowContext::resolve_translation(&mut ctx, 0x1000_2000).expect("resolve NX");
    assert!(
        !shadow_info.permissions.execute,
        "Shadow translation must preserve NX (W^X)"
    );

    // 2. Reject S2_AP_NONE on read fault
    ctx.map_l1_page(0x1000_5000, 0x8000_5000, S2_AP_NONE, S2_ATTR_MEM_NORMAL_WB)
        .expect("map S2_AP_NONE");
    assert!(
        ctx.handle_stage2_data_abort(0x1000_5000, false).is_err(),
        "S2_AP_NONE must fault on read"
    );

    // 3. Aliased L2 IPA -> protected L1 GPA must write-trap in BOTH ARM and x86, and registration must flush stale shadow entries
    ctx.map_l1_page(
        0x2222_0000,
        0x8000_3000,
        S2_AP_READ_WRITE,
        S2_ATTR_MEM_NORMAL_WB,
    )
    .expect("map alias l1");
    let pre_trans = ctx
        .resolve_translation(0x2222_0000)
        .expect("pre-protect resolve");
    assert_eq!(pre_trans.permissions, S2_AP_READ_WRITE);
    ctx.register_and_protect_l1_table(0x8000_3000)
        .expect("protect L1 GPA");
    let trap_err = ctx.handle_stage2_data_abort(0x2222_0000, true).unwrap_err();
    assert!(
        matches!(
            trap_err,
            Stage2Fault::WriteProtectTrap {
                frame_pa: 0x8000_3000
            }
        ),
        "Write through aliased L2 IPA to protected L1 GPA must trigger WriteProtectTrap, got: {trap_err:?}"
    );

    let mut x86_ctx = ShadowEptContext::new(0x4000_0000, 0x8000_0000, 0x2000_0000, 0x3000_0000);
    x86_ctx
        .map_l0_page(
            0x4000_3000,
            0x5000_3000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .expect("map l0 ept");
    x86_ctx
        .map_l1_page(
            0x2222_0000,
            0x4000_3000,
            MemoryPermissions::ALL,
            MemoryType::NormalWriteBack,
        )
        .expect("map l1 ept");
    assert!(x86_ctx.resolve_translation(0x2222_0000).is_ok());
    x86_ctx
        .register_and_protect_l1_table(0x4000_3000)
        .expect("protect L1 EPT frame");
    assert!(
        x86_ctx.handle_page_fault(0x2222_0000, true).is_err(),
        "x86 write through aliased L2 GPA to protected L1 GPA must trap after register_and_protect_l1_table"
    );

    // 4. Short x86 bzImage header (0x254 bytes < 0x260) must return Err, never panic
    let mut short_bz = vec![0u8; 0x254];
    short_bz[0x1FE..0x200].copy_from_slice(&0xAA55u16.to_le_bytes());
    short_bz[0x202..0x206].copy_from_slice(&0x5372_6448u32.to_le_bytes());
    assert!(X86LinuxKernelImage::parse(&short_bz).is_err());
}
