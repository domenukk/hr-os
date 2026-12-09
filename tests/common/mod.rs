//! Shared test utilities for HR-OS integration tests.
//!
//! Resolves the sibling `hr-lang` repository (`HR_LANG_ROOT`, defaulting to `../hr-lang`)
//! and locates or builds the `hr-lang` compiler binary (`HR_LANG_BIN` override supported).

use std::{
    env::VarError,
    path::{Path, PathBuf},
    process::Command,
    sync::OnceLock,
};

/// Memoizes the resolved `hr-lang` compiler binary so probes run at most once per test process.
static HR_BINARY: OnceLock<PathBuf> = OnceLock::new();

/// Nonexistent filename passed to `hr-lang jit` for a fast codegen capability probe.
const CODEGEN_PROBE_SENTINEL: &str = "__hr_codegen_probe_nonexistent__.hr";

/// Substring printed by `cmd_jit` when `hr-lang` was compiled without `--features codegen`.
const MISSING_CODEGEN_MARKER: &str = "--features codegen";

fn resolve_hr_lang_root() -> PathBuf {
    match std::env::var("HR_LANG_ROOT") {
        Ok(raw) => {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        Err(VarError::NotPresent) => {}
        Err(VarError::NotUnicode(raw)) => {
            panic!("HR_LANG_ROOT is not valid UTF-8: {raw:?}");
        }
    }
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let parent = manifest_dir
        .parent()
        .expect("CARGO_MANIFEST_DIR must have a parent directory");
    parent.join("hr-lang")
}

fn binary_has_codegen(bin: &Path) -> bool {
    if !bin.is_file() {
        return false;
    }
    match Command::new(bin)
        .args(["jit", CODEGEN_PROBE_SENTINEL])
        .output()
    {
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            !stderr.contains(MISSING_CODEGEN_MARKER)
        }
        Err(err) => {
            eprintln!("hr_binary probe failed for {}: {err}", bin.display());
            false
        }
    }
}

fn binary_matches_requirements(bin: &Path, require_codegen: bool) -> bool {
    if !bin.is_file() {
        return false;
    }
    if require_codegen {
        binary_has_codegen(bin)
    } else {
        true
    }
}

/// Returns the path to the sibling `hr-lang` compiler binary.
///
/// When `hr-os` tests are compiled with `--features codegen`, this guarantees the
/// resolved `hr-lang` binary has LLVM `codegen` enabled (rebuilding in `HR_LANG_ROOT`
/// only when missing or lacking `codegen`).
#[must_use]
pub fn hr_binary() -> PathBuf {
    HR_BINARY
        .get_or_init(|| {
            let require_codegen = cfg!(feature = "codegen");
            match std::env::var("HR_LANG_BIN") {
                Ok(override_bin) => {
                    let trimmed = override_bin.trim();
                    if !trimmed.is_empty() {
                        let cand = PathBuf::from(trimmed);
                        if binary_matches_requirements(&cand, require_codegen) {
                            return cand;
                        }
                    }
                }
                Err(VarError::NotPresent) => {}
                Err(VarError::NotUnicode(raw)) => {
                    panic!("HR_LANG_BIN is not valid UTF-8: {raw:?}");
                }
            }

            let hr_lang_root = resolve_hr_lang_root();
            assert!(
                hr_lang_root.join("Cargo.toml").is_file(),
                "Sibling HR-Lang checkout not found at {}. Set HR_LANG_ROOT or clone ../hr-lang.",
                hr_lang_root.display()
            );

            let candidates = [
                hr_lang_root.join("target/release/hr-lang"),
                hr_lang_root.join("target/debug/hr-lang"),
            ];
            for cand in &candidates {
                if binary_matches_requirements(cand, require_codegen) {
                    return cand.clone();
                }
            }

            let cargo = env!("CARGO");
            let use_offline = match std::env::var("CARGO_NET_OFFLINE") {
                Ok(val) => val == "true",
                Err(VarError::NotPresent) => {
                    hr_lang_root.join("target/.cargo_home_mirror").exists()
                }
                Err(VarError::NotUnicode(raw)) => {
                    panic!("CARGO_NET_OFFLINE is not valid UTF-8: {raw:?}");
                }
            };
            let target_dir = hr_lang_root.join("target");
            let built = target_dir.join("debug/hr-lang");

            let mut cmd = Command::new(cargo);
            cmd.arg("build");
            if use_offline {
                cmd.arg("--offline");
            }
            cmd.args(["-j", "2"]);
            if require_codegen {
                cmd.args(["--features", "codegen"]);
            }
            let output = cmd
                .args(["--bin", "hr-lang"])
                .current_dir(&hr_lang_root)
                .env("CARGO_TARGET_DIR", &target_dir)
                .output()
                .expect("failed to spawn `cargo build --bin hr-lang` in HR_LANG_ROOT");

            assert!(
                output.status.success(),
                "`cargo build --bin hr-lang` in {} failed with {}\nstderr:\n{}",
                hr_lang_root.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr),
            );
            assert!(
                binary_matches_requirements(&built, require_codegen),
                "rebuilt hr-lang at {} did not satisfy codegen={require_codegen}",
                built.display()
            );

            built
        })
        .clone()
}
