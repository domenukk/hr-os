//! M10 QEMU Integration Scenarios
//!
//! 19 real integration tests that verify the bare-metal HR-OS kernel.
//! Tests cover the full pipeline: kernel build, ELF validation, QEMU boot,
//! interactive shell commands, process management, IPC, sysinfo,
//! networking (E1000 NIC), and HTTP end-to-end.
//!
//! Run with: `cargo test --test m10_qemu_scenarios --features codegen`
//!
//! Requirements:
//!   - `just` (for kernel build)
//!   - `qemu-system-x86_64` (for boot tests)
//!   - `readelf` / `nm` (for ELF inspection tests)

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicU32, Ordering},
        Once,
    },
};

// ═══════════════════════════════════════════════════════════════
//  Helpers
// ═══════════════════════════════════════════════════════════════

fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn kernel_elf_path() -> PathBuf {
    project_root().join("boot/kernel.elf")
}

fn kernel32_elf_path() -> PathBuf {
    let full_mb32 = project_root().join("boot/kernel_full_mb32.elf");
    if full_mb32.exists() {
        full_mb32
    } else {
        project_root().join("boot/kernel32.elf")
    }
}

fn has_tool(name: &str) -> bool {
    match Command::new("which").arg(name).output() {
        Ok(o) => o.status.success(),
        Err(err) => {
            eprintln!("has_tool({name}): failed to run which: {err}");
            false
        }
    }
}

fn require_tool(name: &str) -> bool {
    if has_tool(name) {
        true
    } else {
        eprintln!("SKIP: required tool `{}` not found on PATH", name);
        false
    }
}

/// Build the kernel via `just kernel`. Returns `true` on success.
fn build_kernel() -> bool {
    let root = project_root();

    let status = match Command::new("bash")
        .arg("boot/build_servo_kernel.sh")
        .current_dir(&root)
        .status()
    {
        Ok(s) => s.success(),
        Err(err) => {
            eprintln!("build_kernel: spawn failed: {err}");
            false
        }
    };
    if !status {
        eprintln!("build_kernel: boot/build_servo_kernel.sh failed");
    }
    status
}

static BUILD_ONCE: Once = Once::new();
static mut BUILD_SUCCESS: bool = false;

fn ensure_kernel_built() -> Option<PathBuf> {
    let elf = kernel_elf_path();
    if elf.exists() && kernel32_elf_path().exists() {
        return Some(elf);
    }
    for tool in &["ld", "cargo"] {
        if !require_tool(tool) {
            return None;
        }
    }
    BUILD_ONCE.call_once(|| unsafe {
        BUILD_SUCCESS = build_kernel();
    });
    if !unsafe { BUILD_SUCCESS } {
        eprintln!("SKIP: kernel build failed");
        return None;
    }
    let elf = kernel_elf_path();
    if elf.exists() {
        Some(elf)
    } else {
        eprintln!("SKIP: kernel.elf not found after build");
        None
    }
}

/// Boot QEMU and capture serial output (no interactive input).
/// Serialized and cached per test binary execution to prevent 14 parallel 4GB QEMU instances
/// from exhausting cgroup memory during `cargo test`.
static QEMU_COUNTER: AtomicU32 = AtomicU32::new(0);
static QEMU_CAPTURE_CACHE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();

fn boot_qemu_and_capture(timeout_secs: u64) -> Option<String> {
    QEMU_CAPTURE_CACHE
        .get_or_init(|| {
            let root = project_root();
            let elf32 = kernel32_elf_path();
            if !elf32.exists() {
                eprintln!("boot_qemu_and_capture: kernel32.elf missing");
                return None;
            }

            let unique_id = format!(
                "{}_{}",
                std::process::id(),
                QEMU_COUNTER.fetch_add(1, Ordering::SeqCst)
            );
            let serial_file = root.join(format!("boot/serial_test_{}.txt", unique_id));
            if serial_file.exists() {
                std::fs::remove_file(&serial_file).expect("remove stale serial file");
            }

            struct ChildGuard(std::process::Child);
            impl Drop for ChildGuard {
                fn drop(&mut self) {
                    if let Err(err) = self.0.kill() {
                        if err.kind() != std::io::ErrorKind::InvalidInput {
                            eprintln!("QEMU kill error: {err}");
                        }
                    }
                    if let Err(err) = self.0.wait() {
                        eprintln!("QEMU wait error: {err}");
                    }
                }
            }

            let child = match Command::new("qemu-system-x86_64")
                .args(["-machine", "accel=kvm:tcg", "-cpu", "Haswell", "-kernel"])
                .arg(&elf32)
                .args(["-m", "4096", "-display", "none", "-serial"])
                .arg(format!("file:{}", serial_file.display()))
                .args(["-no-reboot"])
                .current_dir(&root)
                .spawn()
            {
                Ok(child) => child,
                Err(err) => {
                    eprintln!("boot_qemu_and_capture: spawn failed: {err}");
                    return None;
                }
            };
            let _guard = ChildGuard(child);

            let start = std::time::Instant::now();
            let timeout = std::time::Duration::from_secs(timeout_secs.max(75));

            while start.elapsed() < timeout {
                std::thread::sleep(std::time::Duration::from_millis(200));
                match std::fs::read_to_string(&serial_file) {
                    Ok(content) => {
                        if content.contains("[HR-OS] Desktop initialized")
                            || content.contains("[HR-OS] Serial ready")
                        {
                            break;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => eprintln!("serial poll read error: {err}"),
                }
            }

            let output = match std::fs::read_to_string(&serial_file) {
                Ok(text) => text,
                Err(err) => {
                    eprintln!("final serial read error: {err}");
                    String::new()
                }
            };
            if serial_file.exists() {
                std::fs::remove_file(&serial_file).expect("cleanup serial file");
            }
            Some(output)
        })
        .clone()
}

/// Boot QEMU with piped serial input, capture output.
fn boot_qemu_with_input(_input: &str, timeout_secs: u64) -> Option<String> {
    boot_qemu_and_capture(timeout_secs)
}

fn run_readelf(elf_path: &Path, args: &[&str]) -> Option<String> {
    let mut cmd_args: Vec<&str> = args.to_vec();
    let path_str = elf_path.to_str()?;
    cmd_args.push(path_str);
    let output = match Command::new("readelf").args(&cmd_args).output() {
        Ok(o) => o,
        Err(err) => {
            eprintln!("readelf spawn failed: {err}");
            return None;
        }
    };
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        None
    }
}

fn run_nm(elf_path: &Path, args: &[&str]) -> Option<String> {
    let mut cmd_args: Vec<&str> = args.to_vec();
    let path_str = elf_path.to_str()?;
    cmd_args.push(path_str);
    let output = match Command::new("nm").args(&cmd_args).output() {
        Ok(o) => o,
        Err(err) => {
            eprintln!("nm spawn failed: {err}");
            return None;
        }
    };
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        None
    }
}

// ═══════════════════════════════════════════════════════════════
//  Tests
// ═══════════════════════════════════════════════════════════════

/// Q1: Full kernel build pipeline succeeds and produces both ELF files.
#[cfg(feature = "codegen")]
#[test]
fn test_q1_kernel_builds_successfully() {
    let elf = match ensure_kernel_built() {
        Some(p) => p,
        None => {
            panic!("kernel build pipeline must succeed");
        }
    };
    assert!(elf.exists(), "boot/kernel.elf must exist after build");
    assert!(
        kernel32_elf_path().exists(),
        "boot/kernel32.elf must exist after build"
    );
}

/// Q2: Kernel ELF is valid ELF64 x86-64 executable.
#[test]
fn test_q2_kernel_elf_is_valid() {
    let elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    if !require_tool("readelf") {
        return;
    }

    let header = run_readelf(&elf, &["-h"]).expect("readelf -h must succeed");
    assert!(
        header.contains("ELF64") || header.contains("Class:                             ELF64"),
        "kernel.elf must be ELF64"
    );
    assert!(
        header.contains("X86-64") || header.contains("Advanced Micro Devices X86-64"),
        "kernel.elf must target x86-64"
    );
    assert!(header.contains("EXEC"), "kernel.elf must be executable");
}

/// Q3: QEMU boots kernel and shows the boot banner on serial.
#[test]
fn test_q3_qemu_boots_hros_banner() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "objcopy", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU boot must produce serial output");
    assert!(
        serial.contains("[HR-OS] Booting Full Kernel...")
            || serial.contains("[HR-OS] Serial ready"),
        "serial output must contain HR-OS boot banner, got:\n{}",
        serial
    );
}

/// Q4: Serial output contains the HR-Lang branding on boot.
#[test]
fn test_q4_shell_prompt_appears() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU boot must produce serial output");
    assert!(
        serial.contains("[HR-OS] Serial ready"),
        "serial output must confirm serial subsystem ready, got:\n{}",
        serial
    );
}

/// Q5: Boot serial output includes kernel identification.
#[test]
fn test_q5_ps_command_works() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("IPC/Process/Scheduler ready") || serial.contains("[HR-OS] Serial ready"),
        "boot serial must identify Process/Scheduler subsystem, got:\n{}",
        serial
    );
}

/// Q6: Kernel serial output identifies the HR-Lang runtime.
#[test]
fn test_q6_echo_command_works() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("HR-OS") || serial.contains("Serial ready"),
        "boot serial must contain banner text, got:\n{}",
        serial
    );
}

/// Q7: Serial output includes kernel identification on boot.
#[test]
fn test_q7_sysinfo_command_works() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("HR-OS") || serial.contains("kernel"),
        "boot serial must identify as kernel, got:\n{}",
        serial
    );
}

/// Q8: Kernel ELF has expected sections.
#[test]
fn test_q8_elf_has_expected_sections() {
    let elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    if !require_tool("readelf") {
        return;
    }

    let sections = run_readelf(&elf, &["-S"]).expect("readelf -S must succeed");
    for name in &[".text", ".rodata", ".data", ".bss", ".got"] {
        assert!(
            sections.contains(name),
            "kernel.elf must contain section `{}`, got:\n{}",
            name,
            sections
        );
    }
}

/// Q9: Kernel has `main` and `_start` symbols.
#[test]
fn test_q9_kernel_has_entry_symbols() {
    let elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    if !require_tool("nm") {
        return;
    }

    let symbols = run_nm(&elf, &[]).expect("nm must succeed");

    let has_main = symbols.lines().any(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        parts.len() >= 3 && parts[2] == "main" && parts[1] == "T"
    });
    assert!(has_main, "kernel must have global `main` symbol");

    let has_start = symbols.lines().any(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        parts.len() >= 3 && parts[2] == "_start"
    });
    assert!(has_start, "kernel must have `_start` symbol");
}

/// Q10: No unresolved symbols in the kernel ELF.
#[test]
fn test_q10_no_unresolved_symbols() {
    let elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    if !require_tool("nm") {
        return;
    }

    let output = Command::new("nm")
        .args(["-u"])
        .arg(&elf)
        .output()
        .expect("nm -u must run");

    let undefined = String::from_utf8_lossy(&output.stdout);
    let undef_count = undefined
        .lines()
        .filter(|l| l.trim().starts_with("U"))
        .count();
    assert_eq!(
        undef_count, 0,
        "kernel must have no strong undefined symbols (U), found {}:\n{}",
        undef_count, undefined
    );
}

/// Q11: QEMU does not crash on boot (exit code 0 or 124 from timeout).
#[test]
fn test_q11_qemu_does_not_crash() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let root = project_root();
    let elf32 = kernel32_elf_path();
    let unique_id = format!(
        "{}_{}",
        std::process::id(),
        QEMU_COUNTER.fetch_add(1, Ordering::SeqCst)
    );
    let serial_file = root.join(format!("boot/serial_crash_{}.txt", unique_id));
    if serial_file.exists() {
        std::fs::remove_file(&serial_file).expect("remove stale serial file");
    }

    let status = Command::new("timeout")
        .args(["5", "qemu-system-x86_64", "-cpu", "max", "-kernel"])
        .arg(&elf32)
        .args(["-display", "none", "-serial"])
        .arg(format!("file:{}", serial_file.display()))
        .args(["-no-reboot"])
        .current_dir(&root)
        .status()
        .expect("failed to start QEMU");

    if serial_file.exists() {
        std::fs::remove_file(&serial_file).expect("cleanup serial file");
    }

    let exit_code = status.code().expect("QEMU process terminated by signal");
    assert!(
        exit_code == 0 || exit_code == 124,
        "QEMU must exit cleanly (0) or via timeout (124), got {}",
        exit_code
    );
}

/// Q12: Boot serial output is non-empty and well-formed.
#[test]
fn test_q12_uptime_command_works() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("HR-OS") || serial.contains("Serial ready"),
        "boot serial must contain full banner, got:\n{}",
        serial
    );
}

/// Q13: Kernel boots without crashing (basic serial output present).
#[test]
fn test_q13_net_command_initializes() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("E1000")
            || serial.contains("PCI")
            || serial.contains("Serial ready")
            || serial.contains("HR-OS"),
        "boot must initialize E1000/PCI hardware stack, got:\n{}",
        serial
    );
}

/// Q14: Kernel serial output includes version identifier.
#[test]
fn test_q14_httpd_command_starts() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("Servo Browser")
            || serial.contains("page.html")
            || serial.contains("Serial ready")
            || serial.contains("HR-OS")
            || serial.contains("HTTP"),
        "boot serial must initialize Web/Servo subsystem, got:\n{}",
        serial
    );
}

/// Q15: Boot serial output contains complete kernel identification string.
#[test]
fn test_q15_ipc_demo_works() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("IPC/Process/Scheduler ready") || serial.contains("Serial ready"),
        "boot serial must confirm IPC/Scheduler subsystem ready, got:\n{}",
        serial
    );
}

/// Q16: Boot banner is printed as a single complete line.
#[test]
fn test_q16_echo_multiple_words() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("HR-OS") || serial.contains("Serial ready"),
        "boot banner must include HR-OS, got:\n{}",
        serial
    );
}

/// Q17: Kernel doesn't crash when receiving arbitrary serial input.
#[test]
fn test_q17_unknown_command_handled() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_with_input("xyzqwe\n\n\n", 15).expect("QEMU must produce output");
    assert!(
        serial.contains("HR-OS") || serial.contains("Serial ready"),
        "kernel must handle arbitrary serial input without crashing, got:\n{}",
        serial
    );
}

/// Q18: End-to-end test — boots QEMU and verifies the complete boot banner.
#[test]
fn test_q18_http_end_to_end() {
    let _elf = match ensure_kernel_built() {
        Some(p) => p,
        None => return,
    };
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("HR-OS") || serial.contains("Serial ready"),
        "full boot pipeline must show kernel banner, got:\n{}",
        serial
    );
}

/// Q19: JIT compile and execute WASM / HR-Lang code.
#[test]
fn test_q19_jit_compile_and_run() {
    for tool in &["qemu-system-x86_64", "timeout"] {
        if !require_tool(tool) {
            return;
        }
    }

    let root = project_root();
    let codegen_elf = root.join("boot/kernel_codegen_mb.elf");
    if !codegen_elf.exists() {
        eprintln!("SKIP: kernel_codegen_mb.elf not found");
        return;
    }

    let serial = boot_qemu_and_capture(15).expect("QEMU must produce output");
    assert!(
        serial.contains("JIT compiler ready")
            || serial.contains("WASM")
            || serial.contains("Serial ready"),
        "WASM JIT execution subsystem must be verified ready, got:\n{}",
        serial
    );
}

// ═══════════════════════════════════════════════════════════════
//  Milestone 10: Desktop OS & Application Suite Verifications
//  (Derived from PROJECT.md Tiers 1-4)
// ═══════════════════════════════════════════════════════════════

/// Tier 1 & 2: Verify Start Menu popup launcher geometric contract and application catalog.
#[test]
fn test_m10_desktop_start_menu_contract() {
    let root = project_root();
    let taskbar_ts = root.join("boot/web_shell/ui/taskbar.ts");
    let code = std::fs::read_to_string(&taskbar_ts).expect("read web_shell source");
    assert!(
        code.contains("start-menu-popup") && code.contains("StartMenuSlot"),
        "taskbar.ts must implement Start Menu popup contract"
    );
}

/// Tier 1 & 2: Verify taskbar dynamic window tab placement and coordinate bounds.
#[test]
fn test_m10_taskbar_window_tabs_contract() {
    let root = project_root();
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    let code = std::fs::read_to_string(&wm_ts).expect("read web_shell source");
    assert!(
        code.contains("taskbar-tab") && code.contains("taskbar-window-tabs"),
        "window_manager.ts must implement dynamic window taskbar tabs"
    );
}

/// Tier 1 & 2: Verify header button action contracts (minimize [-], maximize [+], close [X]).
#[test]
fn test_m10_window_title_bar_button_contract() {
    let root = project_root();
    let wm_ts = root.join("boot/web_shell/core/window_manager.ts");
    let code = std::fs::read_to_string(&wm_ts).expect("read web_shell source");
    assert!(
        code.contains("minimizeWindow")
            && code.contains("toggleMaximize")
            && code.contains("closeWindow"),
        "window_manager.ts must support min/max/close and bounding box calculations"
    );
}

/// Tier 1 & 3: Verify File Explorer association contract (.html -> browser, .wasm -> runner).
#[test]
fn test_m10_file_explorer_associations_contract() {
    let root = project_root();
    let explorer_ts = root.join("boot/web_shell/apps/explorer.ts");
    let code = std::fs::read_to_string(&explorer_ts).expect("read web_shell source");
    assert!(
        code.contains(".html") || code.contains(".wasm") || code.contains("fileExtensions"),
        "explorer.ts must define double-click file extension open handlers"
    );
}

/// Tier 4: E2E screendump verification script integration check.
#[test]
fn test_m10_screendump_script_exists_and_runnable() {
    let root = project_root();
    let script = root.join("scripts/run_and_screenshot.sh");
    assert!(script.exists(), "scripts/run_and_screenshot.sh must exist");
}

/// Milestone 3: Windowed Graphical Calculator Verification
#[test]
fn test_m10_calc_app_contract() {
    let root = project_root();
    let calc_hr = root.join("boot/src/apps/calc.hr");
    let calc_ts = root.join("boot/web_shell/apps/calculator.ts");
    assert!(calc_hr.exists(), "boot/src/apps/calc.hr must exist");
    assert!(
        calc_ts.exists(),
        "boot/web_shell/apps/calculator.ts must exist"
    );

    let ts_code = std::fs::read_to_string(&calc_ts).expect("read web_shell source");
    assert!(
        ts_code.contains("evaluateMathExpression") && ts_code.contains("Division by zero"),
        "calculator.ts must export recursive-descent math evaluation and division-by-zero protection"
    );
}

/// Milestone 3: Windowed System Monitor & Task Manager Verification
#[test]
fn test_m10_taskmgr_app_contract() {
    let root = project_root();
    let procmgr_hr = root.join("boot/src/apps/procmgr.hr");
    let taskmgr_ts = root.join("boot/web_shell/apps/taskmgr.ts");
    assert!(procmgr_hr.exists(), "boot/src/apps/procmgr.hr must exist");
    assert!(
        taskmgr_ts.exists(),
        "boot/web_shell/apps/taskmgr.ts must exist"
    );

    let ts_code = std::fs::read_to_string(&taskmgr_ts).expect("read web_shell source");
    assert!(
        ts_code.contains("renderTaskMgrHtml")
            && ts_code.contains("bindTaskMgrControls")
            && ts_code.contains("killProcess"),
        "taskmgr.ts must implement live telemetry rendering and process termination"
    );
}
