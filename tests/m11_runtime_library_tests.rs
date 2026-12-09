//! M11 Runtime Library Tests
//!
//! Verifies that the libhr_user crate builds into a valid static library
//! with all expected symbols for both x86_64 and aarch64 targets.

use std::{
    process::Command,
    sync::{Mutex, OnceLock},
};

static BUILD_LOCK: Mutex<()> = Mutex::new(());
static BUILT_X86_64: OnceLock<(bool, String, String)> = OnceLock::new();
static BUILT_AARCH64: OnceLock<(bool, String, String)> = OnceLock::new();

/// Helper: run a command and return (success, stdout, stderr).
fn run_cmd(cmd: &str, args: &[&str], cwd: &str) -> (bool, String, String) {
    let output = Command::new(cmd)
        .args(args)
        .current_dir(cwd)
        .env_remove("RUSTUP_TOOLCHAIN")
        .output()
        .expect("Failed to execute command");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

/// Build `libhr_user` staticlib once per target triple using nightly `build-std`.
fn ensure_runtime_built(target_triple: &str) -> (bool, String, String) {
    let cell = if target_triple == "x86_64-unknown-none" {
        &BUILT_X86_64
    } else {
        &BUILT_AARCH64
    };
    cell.get_or_init(|| {
        let _guard = BUILD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = project_root();
        let target_dir = format!("{root}/target/m11_libhr_user");
        let use_offline = std::env::var("CARGO_NET_OFFLINE").as_deref() == Ok("true")
            || std::path::Path::new(&root)
                .join("target/.cargo_home_mirror")
                .exists();
        let mut cmd = Command::new("cargo");
        cmd.arg("+nightly").arg("build");
        if use_offline {
            cmd.arg("--offline");
        }
        cmd.args([
            "-j",
            "2",
            "--lib",
            "--release",
            "--target",
            target_triple,
            "-Z",
            "build-std=core,alloc",
            "-Z",
            "build-std-features=compiler-builtins-mem",
        ])
        .current_dir(format!("{root}/libhr_user"))
        .env("CARGO_TARGET_DIR", &target_dir)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTFLAGS");
        let output = cmd.output().expect("Failed to execute cargo build");
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    })
    .clone()
}

/// Find the project root by walking up from the test binary's location.
fn project_root() -> String {
    // During `cargo test`, the manifest dir is the project root
    let manifest = env!("CARGO_MANIFEST_DIR");
    manifest.to_string()
}

/// Find the compiled static library archive across possible target directories.
fn find_archive(target_triple: &str) -> String {
    let root = project_root();
    let candidates = [
        Some(format!(
            "{root}/target/m11_libhr_user/{target_triple}/release/liblibhr_user.a"
        )),
        std::env::var_os("CARGO_TARGET_DIR").map(|t| {
            format!(
                "{}/{target_triple}/release/liblibhr_user.a",
                t.to_string_lossy()
            )
        }),
        Some(format!(
            "{root}/target/{target_triple}/release/liblibhr_user.a"
        )),
        Some(format!(
            "{root}/libhr_user/target/{target_triple}/release/liblibhr_user.a"
        )),
    ];
    for cand in candidates.into_iter().flatten() {
        if std::path::Path::new(&cand).exists() {
            return cand;
        }
    }
    format!("{root}/target/m11_libhr_user/{target_triple}/release/liblibhr_user.a")
}

// ─── Build Tests ────────────────────────────────────────────────────────────

#[test]
fn test_runtime_x86_64_build_succeeds() {
    let (ok, _stdout, stderr) = ensure_runtime_built("x86_64-unknown-none");
    assert!(ok, "x86_64 build failed: {stderr}");
}

#[test]
fn test_runtime_aarch64_build_succeeds() {
    let (ok, _stdout, stderr) = ensure_runtime_built("aarch64-unknown-none-softfloat");
    assert!(ok, "aarch64 build failed: {stderr}");
}

// ─── Archive Validity Tests ─────────────────────────────────────────────────

#[test]
fn test_runtime_x86_64_archive_is_valid() {
    let root = project_root();
    let (ok, _, stderr) = ensure_runtime_built("x86_64-unknown-none");
    assert!(ok, "Build failed: {stderr}");

    let archive = find_archive("x86_64-unknown-none");

    // Verify archive exists
    assert!(
        std::path::Path::new(&archive).exists(),
        "Archive not found at {archive}"
    );

    // Verify it's a valid archive using `ar t`
    let (ok, stdout, stderr) = run_cmd("ar", &["t", &archive], &root);
    assert!(ok, "ar t failed: {stderr}");
    assert!(
        !stdout.is_empty(),
        "Archive appears empty (ar t produced no output)"
    );
}

#[test]
fn test_runtime_aarch64_archive_is_valid() {
    let root = project_root();
    let (ok, _, stderr) = ensure_runtime_built("aarch64-unknown-none-softfloat");
    assert!(ok, "Build failed: {stderr}");

    let archive = find_archive("aarch64-unknown-none-softfloat");

    // Verify archive exists
    assert!(
        std::path::Path::new(&archive).exists(),
        "Archive not found at {archive}"
    );

    // Verify it's a valid archive using `ar t`
    let (ok, stdout, stderr) = run_cmd("ar", &["t", &archive], &root);
    assert!(ok, "ar t failed: {stderr}");
    assert!(
        !stdout.is_empty(),
        "Archive appears empty (ar t produced no output)"
    );
}

// ─── Symbol Export Tests ────────────────────────────────────────────────────

/// All symbols that must be exported from the x86_64 static library.
const REQUIRED_SYMBOLS: &[&str] = &[
    "_start",
    "hr_malloc",
    "hr_free",
    "hr_print_int",
    "hr_print_str",
    "hr_str_concat",
    "hr_str_eq",
    "hr_str_len",
    "hr_runtime_init",
    "hr_runtime_cleanup",
    "hr_oob_panic",
    "hr_syscall0",
    "hr_syscall1",
    "hr_syscall2",
    "hr_syscall3",
    "hr_syscall4",
    "hr_ipc_send",
    "hr_ipc_recv",
    "hr_tcp_connect",
    "hr_tcp_listen",
    "hr_tcp_accept",
    "hr_tcp_send",
    "hr_tcp_recv",
    "hr_str_dup",
    "hr_str_free",
    "hr_memcpy",
];

#[test]
fn test_runtime_x86_64_exports_all_required_symbols() {
    let root = project_root();
    let (ok, _, stderr) = ensure_runtime_built("x86_64-unknown-none");
    assert!(ok, "Build failed: {stderr}");

    let archive = find_archive("x86_64-unknown-none");

    // Get symbol table
    let (ok, stdout, stderr) = run_cmd("nm", &[&archive], &root);
    assert!(ok, "nm failed: {stderr}");

    let mut missing = Vec::new();
    for sym in REQUIRED_SYMBOLS {
        // Look for " T <symbol>" (global text symbol)
        let pattern = format!(" T {sym}");
        if !stdout.contains(&pattern) {
            missing.push(*sym);
        }
    }

    assert!(
        missing.is_empty(),
        "Missing symbols in x86_64 archive: {missing:?}"
    );
}

#[test]
fn test_runtime_aarch64_exports_all_required_symbols() {
    let root = project_root();
    let (ok, _, stderr) = ensure_runtime_built("aarch64-unknown-none-softfloat");
    assert!(ok, "Build failed: {stderr}");

    let archive = find_archive("aarch64-unknown-none-softfloat");

    // Get symbol table — use aarch64-linux-gnu-nm if available, otherwise nm
    let nm = match Command::new("aarch64-linux-gnu-nm")
        .arg("--version")
        .output()
    {
        Ok(_) => "aarch64-linux-gnu-nm",
        Err(err) => {
            eprintln!("aarch64-linux-gnu-nm unavailable ({err}), falling back to nm");
            "nm"
        }
    };

    let (ok, stdout, stderr) = run_cmd(nm, &[&archive], &root);
    assert!(ok, "{nm} failed: {stderr}");

    let mut missing = Vec::new();
    for sym in REQUIRED_SYMBOLS {
        let pattern = format!(" T {sym}");
        if !stdout.contains(&pattern) {
            missing.push(*sym);
        }
    }

    assert!(
        missing.is_empty(),
        "Missing symbols in aarch64 archive: {missing:?}"
    );
}

// ─── Original hr_user_* symbols also exported ───────────────────────────────

const ORIGINAL_HR_USER_SYMBOLS: &[&str] = &[
    "hr_user_print",
    "hr_user_print_num",
    "hr_user_fork",
    "hr_user_exec",
    "hr_user_exit",
    "hr_user_malloc",
    "hr_user_free",
    "hr_user_brk",
    "hr_user_socket",
    "hr_user_bind",
    "hr_user_listen",
    "hr_user_accept",
    "hr_user_connect",
    "hr_user_send",
    "hr_user_recv",
    "hr_user_pipe",
    "hr_user_close",
    "hr_user_read",
    "hr_user_write",
];

#[test]
fn test_runtime_x86_64_preserves_original_symbols() {
    let root = project_root();
    let (ok, _, stderr) = ensure_runtime_built("x86_64-unknown-none");
    assert!(ok, "Build failed: {stderr}");

    let archive = find_archive("x86_64-unknown-none");

    let (ok, stdout, stderr) = run_cmd("nm", &[&archive], &root);
    assert!(ok, "nm failed: {stderr}");

    let mut missing = Vec::new();
    for sym in ORIGINAL_HR_USER_SYMBOLS {
        let pattern = format!(" T {sym}");
        if !stdout.contains(&pattern) {
            missing.push(*sym);
        }
    }

    assert!(
        missing.is_empty(),
        "Missing original symbols in x86_64 archive: {missing:?}"
    );
}
