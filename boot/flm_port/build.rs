//! Compiles the canonical HR-Lang backend (`flm_chat_backend.hr`) into a native static archive
//! (`libflm_chat_hr.a`) linked directly into `hros-flm` (zero WASM on native HR-OS).

use std::{
    env,
    ffi::OsString,
    path::{Path, PathBuf},
    process::Command,
};

fn resolve_hr_lang_compiler(manifest_dir: &Path) -> PathBuf {
    if let Some(explicit) = env::var_os("HR_LANG_BIN") {
        let p = PathBuf::from(explicit);
        if !p.as_os_str().is_empty() {
            assert!(
                p.is_file(),
                "HR_LANG_BIN points to missing binary: {}",
                p.display()
            );
            return p;
        }
    }
    let sibling = manifest_dir.join("../../../hr-lang/target/release/hr-lang");
    if sibling.is_file() {
        return sibling;
    }
    PathBuf::from("hr-lang")
}

fn main() {
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR must be set"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set"));
    let hr_src = manifest_dir.join("flm_chat_backend.hr");
    println!("cargo:rerun-if-changed={}", hr_src.display());
    println!("cargo:rerun-if-env-changed=HR_LANG_BIN");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").expect("CARGO_CFG_TARGET_ARCH must be set");
    let hr_target = match target_arch.as_str() {
        "x86_64" => "native",
        "aarch64" => "aarch64",
        other => panic!("Unsupported target_arch for flm_chat_backend.hr: {other}"),
    };

    let hr_bin = resolve_hr_lang_compiler(&manifest_dir);
    let obj_path = out_dir.join("flm_chat_backend.o");
    let status = Command::new(&hr_bin)
        .args(["build", "--emit-obj", "--target", hr_target, "-o"])
        .arg(&obj_path)
        .arg(&hr_src)
        .status()
        .unwrap_or_else(|err| {
            panic!(
                "Failed to invoke native hr-lang compiler at {}: {err}",
                hr_bin.display()
            )
        });
    assert!(
        status.success(),
        "hr-lang failed compiling {}",
        hr_src.display()
    );

    let archive_path = out_dir.join("libflm_chat_hr.a");
    if archive_path.exists() {
        std::fs::remove_file(&archive_path).expect("failed removing stale libflm_chat_hr.a");
    }
    let ar_bin = match env::var_os("AR") {
        Some(val) if !val.is_empty() => val,
        _ => OsString::from("ar"),
    };
    let ar_status = Command::new(&ar_bin)
        .arg("rcs")
        .arg(&archive_path)
        .arg(&obj_path)
        .status()
        .unwrap_or_else(|err| panic!("Failed to invoke {:?}: {err}", ar_bin));
    assert!(
        ar_status.success(),
        "{:?} failed creating {}",
        ar_bin,
        archive_path.display()
    );

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=flm_chat_hr");
}
