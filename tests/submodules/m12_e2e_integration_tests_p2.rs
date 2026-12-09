use super::*;

/// E2E19: Full pipeline — parse, compile, verify ELF, embed in ExFAT.
#[cfg(feature = "codegen")]
#[test]
fn e2e19_full_pipeline_parse_compile_embed() {
    // Step 1: Parse the HTTP server source
    let src = http_server_hr();
    let source = std::fs::read_to_string(&src).expect("Failed to read http_server.hr");
    let tokens = hr_lang::lexer::tokenize(&source).expect("Tokenization failed");
    let program = hr_lang::parser::parse(tokens).expect("Parsing failed");

    // Step 2: Compile to object
    let obj_path = std::env::temp_dir().join("hr_e2e_full_pipeline.o");
    hr_lang::codegen::compile_to_object(
        &program,
        obj_path.to_str().unwrap(),
        hr_lang::codegen::OptLevel::O2,
    )
    .expect("compile_to_object failed");

    // Step 3: Verify the object file
    let obj_data = std::fs::read(&obj_path).expect("Failed to read object file");
    assert_eq!(&obj_data[0..4], b"\x7FELF", "Object should be ELF");
    assert_eq!(obj_data[4], 2, "Should be 64-bit");
    assert_eq!(read_u16_le(&obj_data, 18), 0x3E, "Should target x86_64");

    // Step 4: Embed in ExFAT image
    let builder = ExfatImageBuilder::new();
    let image = builder.build_image("http_server.o", &obj_data);

    // Step 5: Verify the ExFAT image
    assert_eq!(&image[3..8], b"EXFAT", "Image should have EXFAT signature");
    let heap_offset = read_u32_le(&image, 0x58) as usize * 512;
    let spc = 1usize << image[0x6D];
    let bps = 1usize << image[0x6C];
    let data_offset = heap_offset + spc * bps;
    assert_eq!(
        &image[data_offset..data_offset + 4],
        b"\x7FELF",
        "Embedded object should start with ELF magic in ExFAT image"
    );

    // Step 6: Write image and read it back
    let image_path = std::env::temp_dir().join("hr_e2e_boot_disk.img");
    std::fs::write(&image_path, &image).expect("Failed to write image");
    let roundtrip = std::fs::read(&image_path).expect("Failed to read image");
    assert_eq!(roundtrip, image, "Round-trip read should match");

    if let Err(e) = std::fs::remove_file(&obj_path) {
        eprintln!("cleanup: failed to remove {}: {e}", obj_path.display());
    }
    if let Err(e) = std::fs::remove_file(&image_path) {
        eprintln!("cleanup: failed to remove {}: {e}", image_path.display());
    }
}

/// E2E20: Bare-metal userspace runtime archives build cleanly for both x86_64 and aarch64.
#[test]
fn e2e20_runtime_libraries_present() {
    ensure_runtime_libs_present();

    let x86_lib = baremetal_user_runtime_archive("x86_64-unknown-none");
    let aarch64_lib = baremetal_user_runtime_archive("aarch64-unknown-none-softfloat");

    for (arch, lib_path) in [("x86_64", &x86_lib), ("aarch64", &aarch64_lib)] {
        assert!(
            lib_path.exists(),
            "{arch} libhr_user archive missing at {} (build via cargo +nightly -Z build-std=core,alloc)",
            lib_path.display()
        );
        let meta = std::fs::metadata(lib_path)
            .unwrap_or_else(|e| panic!("Failed to stat {arch} runtime archive: {e}"));
        assert!(
            meta.len() > 1000,
            "{arch} runtime archive should be substantial (got {} bytes)",
            meta.len()
        );
    }
}
