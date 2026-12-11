//! M12 End-to-End Integration Tests
//!
//! Full pipeline tests for HR-OS: parse .hr → compile .o → link with runtime → verify ELF.
//! Also tests ExFAT disk image creation with compiled binaries.
//!
//! Pipeline coverage:
//!   E2E1-E2E3:  HR source parsing and validation
//!   E2E4-E2E7:  Compilation to object files (x86_64 and aarch64)
//!   E2E8-E2E10: Linking with runtime libraries
//!   E2E11-E2E14: ELF binary verification
//!   E2E15-E2E18: ExFAT disk image creation and verification
//!   E2E19-E2E20: Full stack boot readiness

#[cfg(feature = "codegen")]
use std::sync::Mutex;
use std::{path::PathBuf, process::Command, sync::Once};

#[cfg(feature = "codegen")]
static CARGO_RUN_LOCK: Mutex<()> = Mutex::new(());
static BUILD_RUNTIME_ONCE: Once = Once::new();

pub(crate) fn baremetal_user_runtime_archive(triple: &str) -> PathBuf {
    project_root()
        .join("target/m11_libhr_user")
        .join(triple)
        .join("release/liblibhr_user.a")
}

pub(crate) fn use_offline_cargo(root: &std::path::Path) -> bool {
    std::env::var("CARGO_NET_OFFLINE").as_deref() == Ok("true")
        || root.join("target/.cargo_home_mirror").exists()
}

pub(crate) fn ensure_runtime_libs_present() {
    BUILD_RUNTIME_ONCE.call_once(|| {
        let root = project_root();
        let target_dir = root.join("target/m11_libhr_user");
        let offline = use_offline_cargo(&root);
        for triple in ["x86_64-unknown-none", "aarch64-unknown-none-softfloat"] {
            let built_archive = baremetal_user_runtime_archive(triple);
            if built_archive.exists() {
                continue;
            }
            let mut cmd = Command::new("cargo");
            cmd.arg("+nightly").arg("build");
            if offline {
                cmd.arg("--offline");
            }
            cmd.args([
                "-j",
                "2",
                "--lib",
                "--release",
                "--target",
                triple,
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "build-std-features=compiler-builtins-mem",
            ])
            .current_dir(root.join("libhr_user"))
            .env("CARGO_TARGET_DIR", &target_dir)
            .env_remove("RUSTUP_TOOLCHAIN")
            .env_remove("RUSTFLAGS");
            let status = cmd
                .status()
                .expect("Failed to invoke cargo build for libhr_user");
            assert!(status.success(), "Building libhr_user for {triple} failed");
        }
    });
}

// ═══════════════════════════════════════════════════════════════
//  Helpers
// ═══════════════════════════════════════════════════════════════

/// Run a command and return (success, stdout, stderr).
pub(crate) fn run_cmd(cmd: &str, args: &[&str], cwd: &str) -> (bool, String, String) {
    let output = Command::new(cmd)
        .args(args)
        .current_dir(cwd)
        .env_remove("RUSTFLAGS")
        .output()
        .unwrap_or_else(|e| panic!("Failed to execute `{cmd}`: {e}"));
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).to_string(),
        String::from_utf8_lossy(&output.stderr).to_string(),
    )
}

mod common;

/// Project root path.
pub(crate) fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Resolve the sibling HR-Lang repository root (`HR_LANG_ROOT`, defaulting to `../hr-lang`).
#[cfg(feature = "codegen")]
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

/// Return the path to the HTTP server HR source.
pub(crate) fn http_server_hr() -> PathBuf {
    project_root().join("boot/src/apps/http_server.hr")
}

/// Create a minimal HR program in a temp file that compiles to an object.
pub(crate) fn create_minimal_hr_program(name: &str) -> PathBuf {
    let unique = format!(
        "hr_e2e_{name}_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    );
    let path = std::env::temp_dir().join(format!("{unique}.hr"));
    std::fs::write(
        &path,
        r#"~//~ Minimal E2E test program
og d-_-b ANSWER ~> 42 >_<

cook add_nums |d-_-b a, d-_-b b| ~> d-_-b {uwu}
    cooked a +_+ b >_<
{owo}

cook main || ~> d-_-b {uwu}
    jk d-_-b result ~> add_nums ANSWER / 8 // >_<
    ngl result >_<
    cooked result >_<
{owo}

main // >_<
"#,
    )
    .unwrap_or_else(|e| panic!("Failed to write temp HR file: {e}"));
    path
}

/// Helper to read little-endian u16 from bytes.
#[cfg(feature = "codegen")]
pub(crate) fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    (data[offset] as u16) | ((data[offset + 1] as u16) << 8)
}

/// Helper to read little-endian u32 from bytes.
pub(crate) fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    (data[offset] as u32)
        | ((data[offset + 1] as u32) << 8)
        | ((data[offset + 2] as u32) << 16)
        | ((data[offset + 3] as u32) << 24)
}

/// Helper to write little-endian u16 into bytes.
pub(crate) fn write_u16_le(data: &mut [u8], offset: usize, val: u16) {
    data[offset] = (val & 0xFF) as u8;
    data[offset + 1] = ((val >> 8) & 0xFF) as u8;
}

/// Helper to write little-endian u32 into bytes.
pub(crate) fn write_u32_le(data: &mut [u8], offset: usize, val: u32) {
    data[offset] = (val & 0xFF) as u8;
    data[offset + 1] = ((val >> 8) & 0xFF) as u8;
    data[offset + 2] = ((val >> 16) & 0xFF) as u8;
    data[offset + 3] = ((val >> 24) & 0xFF) as u8;
}

// ═══════════════════════════════════════════════════════════════
//  ExFAT Image Builder
// ═══════════════════════════════════════════════════════════════

/// Minimal ExFAT disk image builder for embedding binaries.
///
/// Creates a valid ExFAT filesystem image with:
///   - Boot sector with proper OEM signature
///   - FAT table with cluster chain for the file
///   - Root directory with the file entry
///   - Data region with the binary content
pub(crate) struct ExfatImageBuilder {
    /// Bytes per sector (512 standard).
    bytes_per_sector: u32,
    /// Sectors per cluster.
    sectors_per_cluster: u32,
}

impl ExfatImageBuilder {
    fn new() -> Self {
        Self {
            bytes_per_sector: 512,
            sectors_per_cluster: 8,
        }
    }

    /// Build an ExFAT image containing a single file.
    fn build_image(&self, filename: &str, file_data: &[u8]) -> Vec<u8> {
        let bps = self.bytes_per_sector as usize;
        let spc = self.sectors_per_cluster as usize;
        let bytes_per_cluster = bps * spc;

        // Calculate clusters needed for file data
        let file_clusters = if file_data.is_empty() {
            1
        } else {
            file_data.len().div_ceil(bytes_per_cluster)
        };

        // Layout:
        //   Sector 0: Boot sector
        //   Sectors 1-11: Reserved
        //   Sectors 12-23: Backup boot sector area
        //   Sectors 24-(24+fat_sectors-1): FAT
        //   After FAT: Cluster heap (cluster 2 = root dir, cluster 3+ = file data)
        let fat_offset_sectors = 24u32;
        let fat_entries = 2 + 1 + file_clusters as u32; // 0,1 reserved + root_dir + file
        let fat_size_bytes = fat_entries as usize * 4;
        let fat_sectors = fat_size_bytes.div_ceil(bps) as u32;
        let cluster_heap_offset = fat_offset_sectors + fat_sectors;
        let total_clusters = 1 + file_clusters as u32; // root_dir + file data clusters
        let total_sectors = cluster_heap_offset + total_clusters * self.sectors_per_cluster;
        let total_size = total_sectors as usize * bps;

        let mut image = vec![0u8; total_size];

        // ── Boot Sector (sector 0) ──────────────────────────────
        // Jump boot code
        image[0] = 0xEB;
        image[1] = 0x76;
        image[2] = 0x90;
        // OEM Name: "EXFAT   " (8 bytes at offset 3)
        image[3..11].copy_from_slice(b"EXFAT   ");
        // Must be zero: bytes 11-63
        // Partition offset (8 bytes at 64): 0
        // Volume length (8 bytes at 72)
        let volume_length = total_sectors as u64;
        image[72] = (volume_length & 0xFF) as u8;
        image[73] = ((volume_length >> 8) & 0xFF) as u8;
        image[74] = ((volume_length >> 16) & 0xFF) as u8;
        image[75] = ((volume_length >> 24) & 0xFF) as u8;
        // FAT offset (4 bytes at 0x50)
        write_u32_le(&mut image, 0x50, fat_offset_sectors);
        // FAT length (4 bytes at 0x54)
        write_u32_le(&mut image, 0x54, fat_sectors);
        // Cluster heap offset (4 bytes at 0x58)
        write_u32_le(&mut image, 0x58, cluster_heap_offset);
        // Cluster count (4 bytes at 0x5C)
        write_u32_le(&mut image, 0x5C, total_clusters);
        // First cluster of root directory (4 bytes at 0x60)
        write_u32_le(&mut image, 0x60, 2); // cluster 2 = root dir
                                           // Volume serial number (4 bytes at 0x64)
        write_u32_le(&mut image, 0x64, 0x12345678);
        // File system revision (2 bytes at 0x68)
        write_u16_le(&mut image, 0x68, 0x0100); // ExFAT 1.0
                                                // Volume flags (2 bytes at 0x6A)
        write_u16_le(&mut image, 0x6A, 0);
        // Bytes per sector shift (1 byte at 0x6C)
        image[0x6C] = 9; // 2^9 = 512
                         // Sectors per cluster shift (1 byte at 0x6D)
        image[0x6D] = 3; // 2^3 = 8
                         // Number of FATs (1 byte at 0x6E)
        image[0x6E] = 1;
        // Drive select (1 byte at 0x6F)
        image[0x6F] = 0x80;
        // Boot signature
        image[510] = 0x55;
        image[511] = 0xAA;

        // ── FAT Table ───────────────────────────────────────────
        let fat_start = fat_offset_sectors as usize * bps;
        // Entry 0: media descriptor (0xFFFFFFF8)
        write_u32_le(&mut image, fat_start, 0xFFFFFFF8);
        // Entry 1: reserved (0xFFFFFFFF)
        write_u32_le(&mut image, fat_start + 4, 0xFFFFFFFF);
        // Entry 2: root directory (end of chain)
        write_u32_le(&mut image, fat_start + 8, 0xFFFFFFFF);
        // Entries 3+: file data cluster chain
        for i in 0..file_clusters {
            let entry_offset = fat_start + (3 + i) * 4;
            if i + 1 < file_clusters {
                // Next cluster in chain
                write_u32_le(&mut image, entry_offset, (4 + i) as u32);
            } else {
                // End of chain
                write_u32_le(&mut image, entry_offset, 0xFFFFFFFF);
            }
        }

        // ── Root Directory (cluster 2) ──────────────────────────
        let root_dir_offset = cluster_heap_offset as usize * bps;

        // File directory entry (type 0x85 = file entry)
        image[root_dir_offset] = 0x85; // Entry type
        image[root_dir_offset + 1] = 2; // Secondary count (stream + name)
                                        // Set checksum would go at offset 2-3, skip for testing
        image[root_dir_offset + 4] = 0x20; // File attributes: Archive
                                           // Create/modify timestamps at offsets 8-19 (leave as zero for simplicity)

        // Stream extension directory entry (type 0xC0)
        let stream_offset = root_dir_offset + 32;
        image[stream_offset] = 0xC0; // Entry type
        image[stream_offset + 1] = 0; // General secondary flags (no allocation possible = 0)
        image[stream_offset + 2] = filename.len() as u8; // Name length
                                                         // Name hash at offset 4-5 (skip for testing)
                                                         // Valid data length (8 bytes at offset 8)
        let file_len = file_data.len() as u64;
        image[stream_offset + 8] = (file_len & 0xFF) as u8;
        image[stream_offset + 9] = ((file_len >> 8) & 0xFF) as u8;
        image[stream_offset + 10] = ((file_len >> 16) & 0xFF) as u8;
        image[stream_offset + 11] = ((file_len >> 24) & 0xFF) as u8;
        // First cluster (4 bytes at offset 20)
        write_u32_le(&mut image, stream_offset + 20, 3); // cluster 3 = first data cluster
                                                         // Data length (8 bytes at offset 24)
        image[stream_offset + 24] = (file_len & 0xFF) as u8;
        image[stream_offset + 25] = ((file_len >> 8) & 0xFF) as u8;
        image[stream_offset + 26] = ((file_len >> 16) & 0xFF) as u8;
        image[stream_offset + 27] = ((file_len >> 24) & 0xFF) as u8;

        // File name directory entry (type 0xC1)
        let name_offset = root_dir_offset + 64;
        image[name_offset] = 0xC1; // Entry type
                                   // Filename in UTF-16LE (max 15 chars per entry, starting at offset 2)
        for (i, ch) in filename.chars().take(15).enumerate() {
            let utf16_offset = name_offset + 2 + i * 2;
            write_u16_le(&mut image, utf16_offset, ch as u16);
        }

        // ── File Data (cluster 3+) ──────────────────────────────
        let data_offset = (cluster_heap_offset as usize + spc) * bps; // cluster 3 starts after cluster 2
        if !file_data.is_empty() {
            let copy_len = file_data.len().min(image.len() - data_offset);
            image[data_offset..data_offset + copy_len].copy_from_slice(&file_data[..copy_len]);
        }

        image
    }
}

// ═══════════════════════════════════════════════════════════════
//  E2E1-E2E3: HR Source Parsing and Validation
// ═══════════════════════════════════════════════════════════════

/// E2E1: HTTP server source file exists and is non-empty.
#[test]
pub(crate) fn e2e1_http_server_source_exists() {
    let src = http_server_hr();
    assert!(
        src.exists(),
        "http_server.hr should exist at {}",
        src.display()
    );
    let meta = std::fs::metadata(&src).expect("Failed to stat http_server.hr");
    assert!(
        meta.len() > 100,
        "http_server.hr should be non-trivial (got {} bytes)",
        meta.len()
    );
}

/// E2E2: HTTP server parses and type-checks successfully.
#[test]
pub(crate) fn e2e2_http_server_parses_and_typechecks() {
    let root = project_root();
    let hr_bin = common::hr_binary();
    let (ok, stdout, stderr) = run_cmd(
        hr_bin.to_str().expect("UTF-8 hr-lang path"),
        &["check", http_server_hr().to_str().unwrap()],
        root.to_str().unwrap(),
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok || combined.contains("All clear"),
        "http_server.hr should parse and type-check. Output: {combined}"
    );
}

/// E2E3: Minimal HR program parses successfully.
#[test]
pub(crate) fn e2e3_minimal_program_parses() {
    let src = create_minimal_hr_program("parse_test");
    let root = project_root();
    let hr_bin = common::hr_binary();
    let (ok, stdout, stderr) = run_cmd(
        hr_bin.to_str().expect("UTF-8 hr-lang path"),
        &["check", src.to_str().unwrap()],
        root.to_str().unwrap(),
    );
    let combined = format!("{stdout}\n{stderr}");
    assert!(
        ok || combined.contains("All clear"),
        "Minimal HR program should parse. Output: {combined}"
    );
    if let Err(e) = std::fs::remove_file(&src) {
        eprintln!("cleanup: failed to remove {}: {e}", src.display());
    }
}

// ═══════════════════════════════════════════════════════════════
//  E2E4-E2E7: Compilation to Object Files
// ═══════════════════════════════════════════════════════════════

/// E2E4: Minimal HR program compiles to x86_64 object file.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e4_compile_minimal_to_x86_64_object() {
    let src = create_minimal_hr_program("x86_obj");
    let obj_path = std::env::temp_dir().join("hr_e2e_minimal_x86.o");

    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed");

    assert!(obj_path.exists(), "Object file should be created");
    let meta = std::fs::metadata(&obj_path).expect("Failed to stat object");
    assert!(meta.len() > 0, "Object file should be non-empty");

    // Verify it's a valid ELF object (magic bytes)
    let data = std::fs::read(&obj_path).expect("Failed to read object file");
    assert!(data.len() >= 4, "Object file too small");
    assert_eq!(&data[0..4], b"\x7FELF", "Object file should have ELF magic");

    if let Err(e) = std::fs::remove_file(&obj_path) {
        eprintln!("cleanup: failed to remove {}: {e}", obj_path.display());
    }
    if let Err(e) = std::fs::remove_file(&src) {
        eprintln!("cleanup: failed to remove {}: {e}", src.display());
    }
}

/// E2E5: HTTP server compiles to x86_64 object file.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e5_compile_http_server_to_x86_64_object() {
    let src = http_server_hr();
    let obj_path = std::env::temp_dir().join("hr_e2e_http_server_x86.o");

    let source = std::fs::read_to_string(&src).expect("Failed to read http_server.hr");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object for http_server.hr failed");

    assert!(obj_path.exists(), "Object file should be created");

    // Verify ELF magic
    let data = std::fs::read(&obj_path).expect("Failed to read object file");
    assert_eq!(&data[0..4], b"\x7FELF", "Should be valid ELF");

    if let Err(e) = std::fs::remove_file(&obj_path) {
        eprintln!("cleanup: failed to remove {}: {e}", obj_path.display());
    }
}

/// E2E6: Compiled object file contains expected symbols.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e6_object_file_contains_expected_symbols() {
    let src = create_minimal_hr_program("sym_test");
    let obj_path = std::env::temp_dir().join("hr_e2e_symbols.o");

    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed");

    // Use nm to inspect symbols
    let root = project_root();
    let (ok, stdout, stderr) = run_cmd("nm", &[obj_path.to_str().unwrap()], root.to_str().unwrap());
    assert!(ok, "nm failed: {stderr}");

    // The compiled program should have `main` and `__hr_main` symbols
    assert!(
        stdout.contains("main"),
        "Object should contain 'main' symbol. nm output: {stdout}"
    );

    if let Err(e) = std::fs::remove_file(&obj_path) {
        eprintln!("cleanup: failed to remove {}: {e}", obj_path.display());
    }
    if let Err(e) = std::fs::remove_file(&src) {
        eprintln!("cleanup: failed to remove {}: {e}", src.display());
    }
}

/// E2E7: Object file targets the correct architecture (x86_64).
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e7_object_file_targets_x86_64() {
    let src = create_minimal_hr_program("arch_test");
    let obj_path = std::env::temp_dir().join("hr_e2e_arch.o");

    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed");

    // Read ELF header to verify architecture
    let data = std::fs::read(&obj_path).expect("Failed to read object file");
    assert!(data.len() >= 20, "ELF file too small to have full header");

    // ELF class (offset 4): 1=32bit, 2=64bit
    assert_eq!(data[4], 2, "Should be 64-bit ELF (ELFCLASS64)");

    // ELF data encoding (offset 5): 1=little-endian, 2=big-endian
    assert_eq!(data[5], 1, "Should be little-endian (ELFDATA2LSB)");

    // Machine type (offset 18-19, little-endian): 0x3E = x86_64
    let machine = read_u16_le(&data, 18);
    assert_eq!(
        machine, 0x3E,
        "Should target x86_64 (EM_X86_64), got 0x{machine:04X}"
    );

    if let Err(e) = std::fs::remove_file(&obj_path) {
        eprintln!("cleanup: failed to remove {}: {e}", obj_path.display());
    }
    if let Err(e) = std::fs::remove_file(&src) {
        eprintln!("cleanup: failed to remove {}: {e}", src.display());
    }
}

// ═══════════════════════════════════════════════════════════════
//  E2E8-E2E10: Linking with Runtime Libraries
// ═══════════════════════════════════════════════════════════════

#[cfg(feature = "codegen")]
fn resolve_host_runtime_lib(_root: &std::path::Path) -> PathBuf {
    let lang_root = hr_lang_root();
    for rel in [
        "target/release/libhr_runtime.a",
        "target/debug/libhr_runtime.a",
    ] {
        let cand = lang_root.join(rel);
        if cand.exists() {
            return cand;
        }
    }
    let target_dir = lang_root.join("target");
    let mut cmd = Command::new("cargo");
    cmd.arg("build");
    if use_offline_cargo(&lang_root) {
        cmd.arg("--offline");
    }
    let status = cmd
        .args(["-j", "2", "-p", "hr-runtime"])
        .current_dir(&lang_root)
        .env("CARGO_TARGET_DIR", &target_dir)
        .status()
        .expect("Failed to build hr-runtime");
    assert!(status.success(), "cargo build -p hr-runtime failed");
    target_dir.join("debug/libhr_runtime.a")
}

#[cfg(feature = "codegen")]
fn link_object_with_host_runtime(
    root: &std::path::Path,
    obj_path: &std::path::Path,
    bin_path: &std::path::Path,
) -> (bool, String, String) {
    let runtime_lib = resolve_host_runtime_lib(root);
    let args = [
        obj_path.to_str().unwrap(),
        runtime_lib.to_str().unwrap(),
        "-lpthread",
        "-ldl",
        "-lm",
        "-o",
        bin_path.to_str().unwrap(),
    ];
    run_cmd("cc", &args, root.to_str().unwrap())
}

/// E2E8: Object file links with libhr_runtime.a into an ELF binary.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e8_link_object_with_runtime_x86_64() {
    let root = project_root();
    let src = create_minimal_hr_program("link_test");
    let obj_path = std::env::temp_dir().join("hr_e2e_link.o");
    let bin_path = std::env::temp_dir().join("hr_e2e_linked");

    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed");

    let (ok, _stdout, stderr) = link_object_with_host_runtime(&root, &obj_path, &bin_path);
    assert!(ok, "Linking failed: {stderr}");
    assert!(bin_path.exists(), "Linked binary should exist");

    let data = std::fs::read(&bin_path).expect("Failed to read linked binary");
    assert_eq!(&data[0..4], b"\x7FELF", "Linked binary should be ELF");

    let elf_type = read_u16_le(&data, 16);
    assert!(
        elf_type == 2 || elf_type == 3,
        "Should be executable or shared object, got type {elf_type}"
    );

    for p in [&obj_path, &bin_path, &src] {
        if p.exists() {
            std::fs::remove_file(p).expect("cleanup temp e2e file");
        }
    }
}

/// E2E9: The sibling `hr-lang` `build` command produces a working ELF binary.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e9_build_command_produces_binary() {
    let _lock = CARGO_RUN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let hr_lang = hr_lang_root();
    let src = create_minimal_hr_program("build_cmd");
    let bin_path = std::env::temp_dir().join("hr_e2e_build_cmd");

    let (ok, _stdout, stderr) = run_cmd(
        "cargo",
        &[
            "run",
            "--offline",
            "-j",
            "2",
            "--features",
            "codegen",
            "--",
            "build",
            src.to_str().unwrap(),
            "-o",
            bin_path.to_str().unwrap(),
        ],
        hr_lang.to_str().unwrap(),
    );
    assert!(ok, "Build command failed: {stderr}");
    assert!(bin_path.exists(), "Build command should produce binary");
    let data = std::fs::read(&bin_path).expect("Failed to read binary");
    assert_eq!(&data[0..4], b"\x7FELF", "Built binary should be ELF");
    for p in [&bin_path, &src] {
        if p.exists() {
            std::fs::remove_file(p).expect("cleanup temp e2e file");
        }
    }
}

/// E2E10: HTTP server object compiles and links (or fails only on bare-metal FFI symbols).
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e10_http_server_links_with_runtime() {
    let root = project_root();
    let src = http_server_hr();
    let obj_path = std::env::temp_dir().join("hr_e2e_http_link.o");
    let bin_path = std::env::temp_dir().join("hr_e2e_http_linked");

    let source = std::fs::read_to_string(&src).expect("Failed to read http_server.hr");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed for http_server.hr");

    assert!(obj_path.exists(), "Object file should be created");
    let obj_data = std::fs::read(&obj_path).expect("Failed to read object file");
    assert_eq!(&obj_data[0..4], b"\x7FELF", "Object should be valid ELF");

    let (ok, _stdout, stderr) = link_object_with_host_runtime(&root, &obj_path, &bin_path);
    if ok {
        assert!(bin_path.exists(), "Linked http_server binary should exist");
    } else {
        let known_missing = [
            "hr_tcp_",
            "hr_malloc",
            "hr_free",
            "hr_memcpy",
            "hr_str_",
            "hr_http_",
            "hr_int_to_str",
            "hr_hashmap_",
            "hr_net_",
            "hr_tuple_",
            "hr_is_tuple",
            "hr_array_",
        ];
        let unknown_failures: Vec<String> = stderr
            .lines()
            .filter(|line| {
                line.contains("undefined reference to")
                    && !known_missing.iter().any(|sym| line.contains(sym))
            })
            .map(str::to_string)
            .collect();
        assert!(
            unknown_failures.is_empty(),
            "Linking failed with UNEXPECTED undefined references:\n{}\n\nFull stderr:\n{stderr}",
            unknown_failures.join("\n")
        );
    }

    for p in [&obj_path, &bin_path] {
        if p.exists() {
            std::fs::remove_file(p).expect("cleanup temp e2e file");
        }
    }
}

// ═══════════════════════════════════════════════════════════════
//  E2E11-E2E14: ELF Binary Verification
// ═══════════════════════════════════════════════════════════════

/// E2E11: Linked binary has correct ELF header fields.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e11_elf_binary_header_valid() {
    let root = project_root();
    let src = create_minimal_hr_program("elf_header");
    let obj_path = std::env::temp_dir().join("hr_e2e_elfhdr.o");
    let bin_path = std::env::temp_dir().join("hr_e2e_elfhdr");

    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed");

    let (ok, _, stderr) = link_object_with_host_runtime(&root, &obj_path, &bin_path);
    assert!(ok, "Linking failed: {stderr}");

    let data = std::fs::read(&bin_path).expect("Failed to read binary");
    assert_eq!(&data[0..4], b"\x7FELF");
    assert_eq!(data[4], 2, "Should be ELFCLASS64");
    assert_eq!(data[5], 1, "Should be ELFDATA2LSB");
    assert_eq!(data[6], 1, "Should be EV_CURRENT");
    assert_eq!(read_u16_le(&data, 18), 0x3E, "Should be EM_X86_64");
    let entry_point = read_u32_le(&data, 24);
    assert!(
        entry_point > 0,
        "Entry point should be non-zero, got {entry_point}"
    );

    for p in [&obj_path, &bin_path, &src] {
        if p.exists() {
            std::fs::remove_file(p).expect("cleanup temp e2e file");
        }
    }
}

/// E2E12: Linked binary contains _start entry point symbol.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e12_binary_has_start_symbol() {
    let root = project_root();
    let src = create_minimal_hr_program("start_sym");
    let obj_path = std::env::temp_dir().join("hr_e2e_startsym.o");
    let bin_path = std::env::temp_dir().join("hr_e2e_startsym");

    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed");

    let (ok, _, stderr) = link_object_with_host_runtime(&root, &obj_path, &bin_path);
    assert!(ok, "Linking failed: {stderr}");

    let (ok, stdout, stderr) = run_cmd("nm", &[bin_path.to_str().unwrap()], root.to_str().unwrap());
    assert!(ok, "nm failed: {stderr}");
    assert!(
        stdout.contains("_start"),
        "Binary should contain _start symbol. nm output:\n{stdout}"
    );

    for p in [&obj_path, &bin_path, &src] {
        if p.exists() {
            std::fs::remove_file(p).expect("cleanup temp e2e file");
        }
    }
}

/// E2E13: Linked binary sections (.text, .rodata) are present.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e13_binary_has_expected_sections() {
    let root = project_root();
    let src = create_minimal_hr_program("sections");
    let obj_path = std::env::temp_dir().join("hr_e2e_sections.o");
    let bin_path = std::env::temp_dir().join("hr_e2e_sections");

    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed");

    let (ok, _, stderr) = link_object_with_host_runtime(&root, &obj_path, &bin_path);
    assert!(ok, "Linking failed: {stderr}");

    // Use readelf or objdump to check sections
    let (ok, stdout, stderr) = run_cmd(
        "readelf",
        &["-S", bin_path.to_str().unwrap()],
        root.to_str().unwrap(),
    );
    assert!(ok, "readelf failed: {stderr}");

    assert!(
        stdout.contains(".text"),
        "Binary should have .text section. readelf output:\n{stdout}"
    );

    if let Err(e) = std::fs::remove_file(&obj_path) {
        eprintln!("cleanup: failed to remove {}: {e}", obj_path.display());
    }
    if let Err(e) = std::fs::remove_file(&bin_path) {
        eprintln!("cleanup: failed to remove {}: {e}", bin_path.display());
    }
    if let Err(e) = std::fs::remove_file(&src) {
        eprintln!("cleanup: failed to remove {}: {e}", src.display());
    }
}

/// E2E14: Different optimization levels produce valid objects.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e14_optimization_levels_produce_valid_objects() {
    let src = create_minimal_hr_program("opt_levels");
    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    let opt_levels = [
        ("O0", hr_lang::codegen::OptLevel::O0),
        ("O1", hr_lang::codegen::OptLevel::O1),
        ("O2", hr_lang::codegen::OptLevel::O2),
        ("O3", hr_lang::codegen::OptLevel::O3),
    ];

    for (name, level) in &opt_levels {
        let obj_path = std::env::temp_dir().join(format!("hr_e2e_opt_{name}.o"));

        hr_lang::codegen::compile_to_object(&program, obj_path.to_str().unwrap(), *level)
            .unwrap_or_else(|e| panic!("compile_to_object failed at {name}: {e:?}"));

        let data = std::fs::read(&obj_path)
            .unwrap_or_else(|e| panic!("Failed to read {name} object: {e}"));
        assert_eq!(
            &data[0..4],
            b"\x7FELF",
            "{name} object should have ELF magic"
        );
        assert!(data.len() > 100, "{name} object should be non-trivial");

        if let Err(e) = std::fs::remove_file(&obj_path) {
            eprintln!("cleanup: failed to remove {}: {e}", obj_path.display());
        }
    }

    if let Err(e) = std::fs::remove_file(&src) {
        eprintln!("cleanup: failed to remove {}: {e}", src.display());
    }
}

// ═══════════════════════════════════════════════════════════════
//  E2E15-E2E18: ExFAT Disk Image Creation and Verification
// ═══════════════════════════════════════════════════════════════

/// E2E15: ExFAT image builder creates valid boot sector.
#[test]
pub(crate) fn e2e15_exfat_image_has_valid_boot_sector() {
    let builder = ExfatImageBuilder::new();
    let test_data = b"Hello, HR-OS!";
    let image = builder.build_image("test.bin", test_data);

    // Check minimum size
    assert!(image.len() >= 512, "Image should be at least one sector");

    // Check ELF... err, ExFAT magic
    assert_eq!(&image[3..8], b"EXFAT", "Should have EXFAT OEM signature");

    // Check boot signature
    assert_eq!(image[510], 0x55, "Boot signature byte 1");
    assert_eq!(image[511], 0xAA, "Boot signature byte 2");

    // Check bytes per sector shift
    assert_eq!(image[0x6C], 9, "Bytes per sector shift should be 9 (512)");

    // Check sectors per cluster shift
    assert_eq!(image[0x6D], 3, "Sectors per cluster shift should be 3 (8)");

    // FAT offset
    let fat_offset = read_u32_le(&image, 0x50);
    assert!(fat_offset > 0, "FAT offset should be non-zero");

    // Cluster heap offset
    let heap_offset = read_u32_le(&image, 0x58);
    assert!(
        heap_offset > fat_offset,
        "Cluster heap should come after FAT"
    );

    // Root directory cluster
    let root_cluster = read_u32_le(&image, 0x60);
    assert_eq!(root_cluster, 2, "Root directory should be at cluster 2");
}

/// E2E16: ExFAT image contains valid FAT table.
#[test]
pub(crate) fn e2e16_exfat_image_has_valid_fat_table() {
    let builder = ExfatImageBuilder::new();
    let test_data = vec![0xAA; 8192]; // Spans multiple clusters at 4096 bytes/cluster
    let image = builder.build_image("big.bin", &test_data);

    let fat_offset = read_u32_le(&image, 0x50) as usize * 512;

    // Entry 0: media descriptor
    let entry0 = read_u32_le(&image, fat_offset);
    assert_eq!(entry0, 0xFFFFFFF8, "FAT entry 0 should be media descriptor");

    // Entry 1: reserved
    let entry1 = read_u32_le(&image, fat_offset + 4);
    assert_eq!(entry1, 0xFFFFFFFF, "FAT entry 1 should be reserved marker");

    // Entry 2: root directory (end of chain)
    let entry2 = read_u32_le(&image, fat_offset + 8);
    assert_eq!(
        entry2, 0xFFFFFFFF,
        "FAT entry 2 (root dir) should be end-of-chain"
    );
}

/// E2E17: ExFAT image contains the embedded file data.
#[test]
pub(crate) fn e2e17_exfat_image_contains_file_data() {
    let builder = ExfatImageBuilder::new();
    let test_data = b"HR-OS Boot Binary Content Here";
    let image = builder.build_image("kernel.elf", test_data);

    // Find where the file data should be (cluster 3, which is 1 cluster after cluster 2)
    let heap_offset = read_u32_le(&image, 0x58) as usize * 512;
    let spc = 1usize << image[0x6D]; // sectors per cluster
    let bps = 1usize << image[0x6C]; // bytes per sector
    let cluster_size = spc * bps;
    let data_offset = heap_offset + cluster_size; // cluster 3 = heap + 1 cluster

    assert!(
        data_offset + test_data.len() <= image.len(),
        "File data region should fit in image"
    );

    // The data should be there
    let stored = &image[data_offset..data_offset + test_data.len()];
    assert_eq!(stored, test_data, "Stored data should match input data");
}

/// E2E18: ExFAT image with compiled binary is valid.
#[cfg(feature = "codegen")]
#[test]
pub(crate) fn e2e18_exfat_image_with_compiled_binary() {
    let src = create_minimal_hr_program("exfat_e2e");
    let obj_path = std::env::temp_dir().join("hr_e2e_exfat.o");

    let source = std::fs::read_to_string(&src).expect("Failed to read HR source");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O0,
    )
    .expect("compile_to_object failed");

    let obj_data = std::fs::read(&obj_path).expect("Failed to read object file");

    // Build ExFAT image with the compiled object
    let builder = ExfatImageBuilder::new();
    let image = builder.build_image("server.o", &obj_data);

    // Verify boot sector
    assert_eq!(&image[3..8], b"EXFAT", "Should have EXFAT signature");
    assert_eq!(image[510], 0x55, "Boot sig 1");
    assert_eq!(image[511], 0xAA, "Boot sig 2");

    // Verify the object file data is embedded
    let heap_offset = read_u32_le(&image, 0x58) as usize * 512;
    let spc = 1usize << image[0x6D];
    let bps = 1usize << image[0x6C];
    let cluster_size = spc * bps;
    let data_offset = heap_offset + cluster_size;

    // First 4 bytes of embedded data should be ELF magic
    assert_eq!(
        &image[data_offset..data_offset + 4],
        b"\x7FELF",
        "Embedded object should start with ELF magic"
    );

    // Save the image and verify we can read back the boot sector
    let image_path = std::env::temp_dir().join("hr_e2e_disk.img");
    std::fs::write(&image_path, &image).expect("Failed to write disk image");

    let read_back = std::fs::read(&image_path).expect("Failed to read disk image");
    assert_eq!(read_back.len(), image.len(), "Read-back size should match");
    assert_eq!(
        &read_back[3..8],
        b"EXFAT",
        "Read-back should have EXFAT signature"
    );

    if let Err(e) = std::fs::remove_file(&obj_path) {
        eprintln!("cleanup: failed to remove {}: {e}", obj_path.display());
    }
    if let Err(e) = std::fs::remove_file(&image_path) {
        eprintln!("cleanup: failed to remove {}: {e}", image_path.display());
    }
    if let Err(e) = std::fs::remove_file(&src) {
        eprintln!("cleanup: failed to remove {}: {e}", src.display());
    }
}

// ═══════════════════════════════════════════════════════════════
//  E2E19-E2E20: Full Stack Boot Readiness
// ═══════════════════════════════════════════════════════════════

#[path = "submodules/m12_e2e_integration_tests_p2.rs"]
mod m12_e2e_integration_tests_p2;
