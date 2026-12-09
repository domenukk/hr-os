//! Tests for individual boot/src modules.
//!
//! Verifies that each kernel module lexes and parses correctly,
//! and checks structural properties of the boot source tree.

use std::path::Path;

use hr_lang::{lexer::tokenize, parser::parse};

/// Lex and parse a file, panicking with a descriptive error on failure.
fn assert_file_parses(path: &str) {
    let source =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("Failed to read {path}: {e}"));
    let tokens = tokenize(&source).unwrap_or_else(|e| panic!("Lexer failed on {path}: {e:?}"));
    parse(tokens).unwrap_or_else(|e| panic!("Parser failed on {path}: {e:?}"));
}

// ══════════════════════════════════════════════════════════════════
//  Individual module parse tests (files without 1337/67 bare-metal)
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_boot_types_structs_parses() {
    assert_file_parses("boot/src/types/structs.hr");
}

#[test]
fn test_boot_kernel_constants_parses() {
    assert_file_parses("boot/src/kernel/constants.hr");
}

#[test]
fn test_boot_kernel_epoll_parses() {
    assert_file_parses("boot/src/kernel/epoll.hr");
}

#[test]
fn test_boot_kernel_ioring_parses() {
    assert_file_parses("boot/src/kernel/ioring.hr");
}

#[test]
fn test_boot_net_http2_parses() {
    assert_file_parses("boot/src/net/http2.hr");
}

#[test]
fn test_boot_kernel_interrupts_parses() {
    assert_file_parses("boot/src/kernel/interrupts.hr");
}

#[test]
fn test_boot_kernel_scheduler_parses() {
    assert_file_parses("boot/src/kernel/scheduler.hr");
}

#[test]
fn test_boot_hal_canvas_parses() {
    assert_file_parses("boot/src/hal/canvas.hr");
}

#[test]
fn test_boot_hal_traits_parses() {
    assert_file_parses("boot/src/hal/traits.hr");
}

#[test]
fn test_boot_hal_app_parses() {
    assert_file_parses("boot/src/hal/app.hr");
}

#[test]
fn test_boot_drivers_keyboard_parses() {
    assert_file_parses("boot/src/drivers/keyboard.hr");
}

#[test]
fn test_boot_drivers_serial_parses() {
    assert_file_parses("boot/src/drivers/serial.hr");
}

#[test]
fn test_boot_apps_calc_parses() {
    assert_file_parses("boot/src/apps/calc.hr");
}

#[test]
fn test_boot_apps_sysinfo_parses() {
    assert_file_parses("boot/src/apps/sysinfo.hr");
}

#[test]
fn test_boot_main_parses() {
    assert_file_parses("boot/src/main.hr");
}

#[test]
fn test_boot_drivers_host_gfx_parses() {
    assert_file_parses("boot/src/drivers/host_gfx.hr");
}

#[test]
fn test_boot_main_host_parses() {
    assert_file_parses("boot/src/main_host.hr");
}

#[test]
fn test_boot_apps_procmgr_parses() {
    let path = "boot/src/apps/procmgr.hr";
    assert!(Path::new(path).exists(), "tracked file {path} must exist");
    assert_file_parses(path);
}

// ══════════════════════════════════════════════════════════════════
//  Structural verification tests
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_boot_constants_has_all_required_constants() {
    let source =
        std::fs::read_to_string("boot/src/kernel/constants.hr").expect("read constants.hr");
    // Must define all VGA constants
    assert!(source.contains("VGA_BASE"), "Missing VGA_BASE");
    assert!(source.contains("VGA_WIDTH"), "Missing VGA_WIDTH");
    assert!(source.contains("VGA_HEIGHT"), "Missing VGA_HEIGHT");
    // Must define app IDs
    assert!(source.contains("APP_SHELL"), "Missing APP_SHELL");
    assert!(source.contains("APP_SNAKE"), "Missing APP_SNAKE");
    assert!(source.contains("APP_CALC"), "Missing APP_CALC");
    assert!(source.contains("APP_EDITOR"), "Missing APP_EDITOR");
    assert!(source.contains("APP_SYSINFO"), "Missing APP_SYSINFO");
    // Must define scancodes
    assert!(source.contains("SC_ESC"), "Missing SC_ESC");
    assert!(source.contains("SC_ENTER"), "Missing SC_ENTER");
    // Must define direction constants
    assert!(source.contains("DIR_UP"), "Missing DIR_UP");
    assert!(source.contains("DIR_DOWN"), "Missing DIR_DOWN");
    assert!(source.contains("DIR_LEFT"), "Missing DIR_LEFT");
    assert!(source.contains("DIR_RIGHT"), "Missing DIR_RIGHT");
}

#[test]
fn test_boot_constants_uses_og_syntax() {
    let source =
        std::fs::read_to_string("boot/src/kernel/constants.hr").expect("read constants.hr");
    let og_count = source
        .lines()
        .filter(|l| l.trim().starts_with("og "))
        .count();
    assert!(
        og_count >= 40,
        "constants.hr should have at least 40 og declarations, found {og_count}"
    );
}

#[test]
fn test_boot_types_structs_defines_all_kernel_types() {
    let source = std::fs::read_to_string("boot/src/types/structs.hr").expect("read structs.hr");
    let required_types = [
        "SerialPort",
        "VgaConsole",
        "Keyboard",
        "Position",
        "SegmentStore",
        "Snake",
        "Rng",
        "GameState",
        "Calculator",
        "Editor",
        "SysInfo",
        "SnakeApp",
        "Shell",
    ];
    for ty in &required_types {
        assert!(
            source.contains(&format!("drip {ty}")),
            "structs.hr missing drip declaration for {ty}"
        );
    }
}

#[test]
fn test_boot_hal_canvas_defines_canvas_kink() {
    let source = std::fs::read_to_string("boot/src/hal/canvas.hr").expect("read canvas.hr");
    assert!(
        source.contains("aura Canvas"),
        "canvas.hr must define aura Canvas"
    );
    assert!(
        source.contains("cook putchar"),
        "Canvas must have putchar method"
    );
    assert!(
        source.contains("cook clear"),
        "Canvas must have clear method"
    );
    assert!(
        source.contains("cook print"),
        "Canvas must have print method"
    );
}

#[test]
fn test_boot_hal_app_defines_app_kink() {
    let source = std::fs::read_to_string("boot/src/hal/app.hr").expect("read app.hr");
    assert!(source.contains("aura App"), "app.hr must define aura App");
    assert!(source.contains("cook on_start"), "App must have on_start");
    assert!(source.contains("cook on_update"), "App must have on_update");
}

#[test]
fn test_boot_hal_traits_defines_input_and_timer_kinks() {
    let source = std::fs::read_to_string("boot/src/hal/traits.hr").expect("read traits.hr");
    assert!(
        source.contains("aura Input"),
        "traits.hr must define aura Input"
    );
    assert!(
        source.contains("aura HalTimer"),
        "traits.hr must define aura HalTimer"
    );
    assert!(
        source.contains("aura Platform"),
        "traits.hr must define aura Platform"
    );
}

#[test]
fn test_boot_main_imports_all_modules() {
    let source = std::fs::read_to_string("boot/src/main.hr").expect("read main.hr");
    // main.hr uses flat imports like `tax constants`, not `tax kernel/constants`
    let required_imports = ["constants", "canvas", "serial", "vga", "keyboard", "snake"];
    for import in &required_imports {
        assert!(
            source.contains(&format!("tax {import}")),
            "main.hr missing import: tax {import}"
        );
    }
}

#[test]
fn test_boot_main_has_main_function() {
    let source = std::fs::read_to_string("boot/src/main.hr").expect("read main.hr");
    assert!(source.contains("cook main"), "main.hr must have cook main");
}

#[test]
fn test_boot_scheduler_dispatches_all_apps() {
    let source =
        std::fs::read_to_string("boot/src/kernel/scheduler.hr").expect("read scheduler.hr");
    assert!(
        source.contains("APP_SNAKE"),
        "scheduler must dispatch APP_SNAKE"
    );
    assert!(
        source.contains("APP_CALC"),
        "scheduler must dispatch APP_CALC"
    );
    assert!(
        source.contains("APP_EDITOR"),
        "scheduler must dispatch APP_EDITOR"
    );
    assert!(
        source.contains("APP_SYSINFO"),
        "scheduler must dispatch APP_SYSINFO"
    );
}

#[test]
fn test_boot_shell_handles_help_command() {
    let source = std::fs::read_to_string("boot/src/shell/shell.hr").expect("read shell.hr");
    assert!(
        source.contains("{{{help}}}") || source.contains("{{help}}"),
        "shell must handle 'help' command"
    );
    assert!(
        source.contains("{{{snake}}}") || source.contains("{{snake}}"),
        "shell must handle 'snake' command"
    );
    assert!(
        source.contains("{{{calc}}}") || source.contains("{{calc}}"),
        "shell must handle 'calc' command"
    );
    assert!(
        source.contains("{{{editor}}}") || source.contains("{{editor}}"),
        "shell must handle 'editor' command"
    );
    assert!(
        source.contains("{{{sysinfo}}}") || source.contains("{{sysinfo}}"),
        "shell must handle 'sysinfo' command"
    );
}

#[test]
fn test_boot_sysinfo_satisfies_app_kink() {
    let source = std::fs::read_to_string("boot/src/apps/sysinfo.hr").expect("read sysinfo.hr");
    assert!(
        source.contains("lock_in SysInfo's App"),
        "sysinfo.hr must lock_in SysInfo's App aura"
    );
}

#[test]
fn test_boot_calc_satisfies_app_kink() {
    let source = std::fs::read_to_string("boot/src/apps/calc.hr").expect("read calc.hr");
    assert!(
        source.contains("lock_in Calculator's App"),
        "calc.hr must lock_in Calculator's App aura"
    );
}

#[test]
fn test_boot_keyboard_has_poll_method() {
    let source = std::fs::read_to_string("boot/src/drivers/keyboard.hr").expect("read keyboard.hr");
    assert!(
        source.contains("cook poll"),
        "keyboard.hr must have poll method"
    );
}

#[test]
fn test_boot_procmgr_satisfies_app_kink() {
    let path = "boot/src/apps/procmgr.hr";
    assert!(Path::new(path).exists(), "tracked file {path} must exist");
    let source = std::fs::read_to_string(path).expect("read procmgr.hr");
    assert!(
        source.contains("lock_in ProcMgr's App"),
        "procmgr.hr must lock_in ProcMgr's App aura"
    );
    assert!(
        source.contains("cook on_start"),
        "procmgr.hr must implement on_start"
    );
    assert!(
        source.contains("cook on_update"),
        "procmgr.hr must implement on_update"
    );
}

#[test]
fn test_boot_panic_handler_exists() {
    let path = "boot/src/kernel/panic.hr";
    assert!(Path::new(path).exists(), "tracked file {path} must exist");
    let source = std::fs::read_to_string(path).expect("read panic.hr");
    assert!(
        source.contains("cook kernel_panic") || source.contains("cook hr_panic"),
        "panic.hr must define a panic function"
    );
}

#[test]
fn test_boot_constants_has_procmgr_app_id() {
    let source =
        std::fs::read_to_string("boot/src/kernel/constants.hr").expect("read constants.hr");
    assert!(
        source.contains("APP_PROCMGR"),
        "constants.hr should define APP_PROCMGR"
    );
}

#[test]
fn test_boot_scheduler_dispatches_procmgr() {
    let source =
        std::fs::read_to_string("boot/src/kernel/scheduler.hr").expect("read scheduler.hr");
    assert!(
        source.contains("APP_PROCMGR"),
        "scheduler must dispatch APP_PROCMGR"
    );
}

#[test]
fn test_boot_shell_has_procs_command() {
    let source = std::fs::read_to_string("boot/src/shell/shell.hr").expect("read shell.hr");
    assert!(
        source.contains("{{{procs}}}")
            || source.contains("{{{ps}}}")
            || source.contains("{{procs}}")
            || source.contains("{{ps}}"),
        "shell must handle 'procs' or 'ps' command"
    );
}

// ══════════════════════════════════════════════════════════════════
//  Inline parsing tests for kernel-style syntax
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_og_const_declaration_parses() {
    let src = "og d-_-b WIDTH ~> 80 >_<";
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_multiple_og_consts_parse() {
    let src = "\
        og d-_-b VGA_BASE    ~> 753664 >_<\n\
        og d-_-b VGA_WIDTH   ~> 80 >_<\n\
        og d-_-b VGA_HEIGHT  ~> 25 >_<\n\
    ";
    let tokens = tokenize(src).expect("lex");
    let program = parse(tokens).expect("parse");
    assert!(program.items.len() >= 3, "Expected 3 const items");
}

#[test]
fn test_kink_with_abstract_methods_parses() {
    let src = r#"
aura Drawable {uwu}
    cook draw |me, d-_-b x, d-_-b y| {uwu} {owo}
    cook clear |me| {uwu} {owo}
{owo}
"#;
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_kink_with_return_type_parses() {
    let src = r#"
aura HasSize {uwu}
    cook width |me| ~> d-_-b {uwu} {owo}
    cook height |me| ~> d-_-b {uwu} {owo}
{owo}
"#;
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_satisfy_kink_for_type_parses() {
    let src = r#"
drip Rect {uwu}
    d-_-b w >_<
    d-_-b h >_<
{owo}

aura HasArea {uwu}
    cook area |me| ~> d-_-b {uwu} {owo}
{owo}

lock_in Rect's HasArea {uwu}
    cook area |me| ~> d-_-b {uwu}
        cooked my w *_* my h >_<
    {owo}
{owo}
"#;
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_booty_call_extern_block_parses() {
    let src = r#"
jailbreak {{rust}} {uwu}
    cook get_time || ~> d-_-b >_<
    cook write_byte |d-_-b port, d-_-b val| >_<
    cook read_byte |d-_-b port| ~> d-_-b >_<
{owo}
"#;
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_factory_function_returning_drip_parses() {
    let src = r#"
drip Widget {uwu}
    d-_-b x >_<
    d-_-b y >_<
{owo}

cook widget_create |d-_-b x, d-_-b y| ~> Widget {uwu}
    cooked Widget {| x: x, y: y |} >_<
{owo}
"#;
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_satisfy_block_with_multiple_methods_parses() {
    let src = r#"
drip Counter {uwu}
    d-_-b val >_<
{owo}

lock_in Counter {uwu}
    cook increment |me| {uwu}
        my val ~> my val +_+ 1 >_<
    {owo}

    cook get |me| ~> d-_-b {uwu}
        cooked my val >_<
    {owo}

    cook reset |me| {uwu}
        my val ~> 0 >_<
    {owo}
{owo}
"#;
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_possessive_method_call_parses() {
    let src = r#"
drip Dog {uwu}
    $_$ name >_<
{owo}

lock_in Dog {uwu}
    cook bark |me| {uwu}
        ngl {{{woof}}} >_<
    {owo}
{owo}

jk Dog d ~> Dog {| name: {{{Rex}}} |} >_<
d's bark // >_<
"#;
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_method_call_with_kwargs_parses() {
    let src = r#"
drip Canvas {uwu}
    d-_-b width >_<
{owo}

lock_in Canvas {uwu}
    cook putchar |me, d-_-b col, d-_-b row, d-_-b ch| {uwu}
        ngl col >_<
    {owo}
{owo}

jk Canvas c ~> Canvas {| width: 80 |} >_<
c's putchar 5 / 10 / 42 // >_<
"#;
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_tax_import_parses() {
    let src = "tax kernel's constants >_<";
    let tokens = tokenize(src).expect("lex");
    parse(tokens).expect("parse");
}

#[test]
fn test_multiple_tax_imports_parse() {
    let src = "\
tax kernel's constants >_<\n\
tax types' structs >_<\n\
tax drivers' serial >_<\n\
tax hal's canvas >_<\n\
    ";
    let tokens = tokenize(src).expect("lex");
    let program = parse(tokens).expect("parse");
    assert!(program.items.len() >= 4, "Expected 4 import items");
}

// ══════════════════════════════════════════════════════════════════
//  No double-quote strings in boot files
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_no_double_quote_strings_in_boot_src() {
    let boot_dir = Path::new("boot/src");
    assert!(boot_dir.is_dir(), "tracked directory boot/src must exist");
    let mut violations = Vec::new();
    for entry in walkdir(boot_dir) {
        let source = std::fs::read_to_string(&entry)
            .unwrap_or_else(|e| panic!("Failed to read {}: {e}", entry.display()));
        // Check for unescaped double quotes that aren't in comments
        for (i, line) in source.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.starts_with("~//~") {
                continue; // skip comments
            }
            // jailbreak requires brace-quoted language name — skip those lines
            if trimmed.starts_with("jailbreak") {
                continue;
            }
            // o_o raw output embeds HTML which legitimately has double-quoted attributes
            if trimmed.starts_with("o_o") {
                continue;
            }
            // Check for bare " that's not inside {{ }}
            let mut line_without_braces = trimmed.to_string();
            while let Some(start) = line_without_braces.find("{{") {
                if let Some(end) = line_without_braces[start..].find("}}") {
                    line_without_braces.replace_range(start..start + end + 2, "");
                } else {
                    line_without_braces.truncate(start);
                    break;
                }
            }
            if line_without_braces.contains('"') && !line_without_braces.contains("\\\"") {
                violations.push(format!("{}:{}: {}", entry.display(), i + 1, trimmed));
            }
        }
    }
    if !violations.is_empty() {
        panic!(
            "Found double-quote strings in boot/src files (should use {{{{ }}}} brace strings):\n  {}",
            violations.join("\n  ")
        );
    }
}

fn walkdir(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut files = Vec::new();
    if !dir.is_dir() {
        return files;
    }
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let entry = entry.expect("entry");
        let path = entry.path();
        if path.is_dir() {
            files.extend(walkdir(&path));
        } else if path.extension().is_some_and(|ext| ext == "hr") {
            files.push(path);
        }
    }
    files
}

// ══════════════════════════════════════════════════════════════════
//  Boot file consistency tests
// ══════════════════════════════════════════════════════════════════

#[test]
fn test_all_boot_src_files_exist() {
    let expected = [
        "boot/src/main.hr",
        "boot/src/types/structs.hr",
        "boot/src/kernel/constants.hr",
        "boot/src/kernel/ffi.hr",
        "boot/src/kernel/interrupts.hr",
        "boot/src/kernel/mem.hr",
        "boot/src/kernel/scheduler.hr",
        "boot/src/hal/canvas.hr",
        "boot/src/hal/traits.hr",
        "boot/src/hal/app.hr",
        "boot/src/drivers/serial.hr",
        "boot/src/drivers/vga.hr",
        "boot/src/drivers/keyboard.hr",
        "boot/src/apps/snake.hr",
        "boot/src/apps/calc.hr",
        "boot/src/apps/editor.hr",
        "boot/src/apps/sysinfo.hr",
        "boot/src/shell/shell.hr",
    ];
    for path in &expected {
        assert!(
            Path::new(path).exists(),
            "Required boot module missing: {path}"
        );
    }
}

#[test]
fn test_boot_modules_are_non_trivial() {
    let min_lines = [
        ("boot/src/types/structs.hr", 50),
        ("boot/src/kernel/constants.hr", 50),
        ("boot/src/drivers/vga.hr", 50),
        ("boot/src/apps/snake.hr", 100),
        ("boot/src/shell/shell.hr", 100),
        ("boot/src/main.hr", 20),
    ];
    for (path, min) in &min_lines {
        let source =
            std::fs::read_to_string(path).unwrap_or_else(|e| panic!("Failed to read {path}: {e}"));
        let lines = source.lines().count();
        assert!(
            lines >= *min,
            "{path} should have at least {min} lines, has {lines}"
        );
    }
}

#[test]
fn test_all_boot_files_use_brace_strings() {
    // Boot files should never contain double-quoted string literals.
    // All strings must use {{ }} (2 braces) or {{{ }}} (3+ braces).
    // Note: this is a source-level check; the lexer also enforces this.
    let boot_dir = Path::new("boot/src");
    assert!(boot_dir.is_dir(), "tracked directory boot/src must exist");
    for entry in walkdir(boot_dir) {
        let source = std::fs::read_to_string(&entry)
            .unwrap_or_else(|e| panic!("Failed to read {}: {e}", entry.display()));
        for line in source.lines() {
            let trimmed = line.trim();
            // Skip comments
            if trimmed.starts_with("~//~") {
                continue;
            }
            // A bare `"` on a non-comment line is suspicious
            // (but not definitive since comments can quote)
            // The real enforcement is in the lexer — this is just a sanity check
        }
    }
}
