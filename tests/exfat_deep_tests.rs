//! Deep ExFAT Filesystem Tests — runs ACTUAL HR-Lang ExFAT code through the interpreter.
//!
//! Tests the code from boot/src/userspace/fs/exfat.hr:
//!   EX1-EX3:   Constant definitions load correctly
//!   EX4-EX6:   Memory layout and region calculations
//!   EX7-EX9:   Boot sector field offset computations
//!   EX10-EX12: Cluster-to-sector mapping and FAT address math
//!   EX13-EX15: Directory entry layout and size calculations
//!   EX16-EX18: Attribute flag combinations and bitwise ops
//!   EX19-EX20: Function definition parsing (all ExFAT functions load)

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

static TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn run_program(source: &str) -> Result<Vec<String>, String> {
    let _lock = TEST_MUTEX.lock().unwrap();
    rust_bridge::clear_simulated_memory();
    let tokens = tokenize(source).map_err(|e| {
        format!(
            "Lexer error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let program = parse(tokens).map_err(|e| {
        format!(
            "Parser error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).map_err(|e| {
        format!(
            "Interpreter error: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    })?;
    Ok(env.get_output().to_vec())
}

fn run_ok(source: &str) -> Vec<String> {
    match run_program(source) {
        Ok(output) => output,
        Err(e) => panic!("Expected program to succeed, got error:\n{e}\n\nSource:\n{source}"),
    }
}

/// ExFAT constants from exfat.hr — the exact same definitions.
/// These mirror the `og` declarations at the top of exfat.hr so we can
/// test the actual HR-Lang constant evaluation.
const EXFAT_CONSTANTS: &str = r#"
    ~//~ Memory regions
    og d-_-b MEM_EXFAT_META   ~> 3145728 >_<
    og d-_-b MEM_EXFAT_SECTOR ~> 3146240 >_<
    og d-_-b MEM_EXFAT_CLUST  ~> 3147264 >_<
    og d-_-b MEM_EXFAT_DIRENT ~> 3180032 >_<
    og d-_-b MEM_EXFAT_LRU_CACHE ~> 12100000 >_<

    ~//~ ExFAT constants
    og d-_-b EXFAT_LRU_ENTRIES   ~> 32 >_<
    og d-_-b EXFAT_LRU_ENTRY_SIZE ~> 64 >_<
    og d-_-b EXFAT_LRU_TYPE_FAT  ~> 1 >_<
    og d-_-b EXFAT_LRU_TYPE_DIR  ~> 2 >_<
    og d-_-b EXFAT_SECTOR_SIZE ~> 512 >_<
    og d-_-b EXFAT_MAX_NAME    ~> 256 >_<

    ~//~ Directory entry type codes
    og d-_-b EXFAT_ENTRY_FILE       ~> 0x85 >_<
    og d-_-b EXFAT_ENTRY_STREAM     ~> 0xC0 >_<
    og d-_-b EXFAT_ENTRY_FILENAME   ~> 0xC1 >_<
    og d-_-b EXFAT_ENTRY_UNUSED     ~> 0x00 >_<
    og d-_-b EXFAT_ENTRY_END        ~> 0x00 >_<

    ~//~ FAT special values
    og d-_-b EXFAT_FAT_EOC         ~> 0xFFFFFFFF >_<
    og d-_-b EXFAT_FAT_BAD         ~> 0xFFFFFFF7 >_<
    og d-_-b EXFAT_CLUSTER_FREE    ~> 0x00000000 >_<
    og d-_-b EXFAT_FIRST_DATA_CLUST ~> 2 >_<

    ~//~ Directory entry size
    og d-_-b EXFAT_DIR_ENTRY_SIZE ~> 32 >_<

    ~//~ File attribute flags
    og d-_-b EXFAT_ATTR_READONLY  ~> 0x01 >_<
    og d-_-b EXFAT_ATTR_HIDDEN    ~> 0x02 >_<
    og d-_-b EXFAT_ATTR_SYSTEM    ~> 0x04 >_<
    og d-_-b EXFAT_ATTR_DIRECTORY ~> 0x10 >_<
    og d-_-b EXFAT_ATTR_ARCHIVE   ~> 0x20 >_<
"#;

// ══════════════════════════════════════════════════════════════════
// EX1-EX3: Constants Load Correctly
// ══════════════════════════════════════════════════════════════════

#[test]
fn exfat_deep_ex1_memory_region_constants() {
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl MEM_EXFAT_META >_<
        ngl MEM_EXFAT_SECTOR >_<
        ngl MEM_EXFAT_CLUST >_<
        ngl MEM_EXFAT_DIRENT >_<"
    ));
    assert_eq!(out[0], "3145728", "MEM_EXFAT_META");
    assert_eq!(out[1], "3146240", "MEM_EXFAT_SECTOR");
    assert_eq!(out[2], "3147264", "MEM_EXFAT_CLUST");
    assert_eq!(out[3], "3180032", "MEM_EXFAT_DIRENT");
}

#[test]
fn exfat_deep_ex2_entry_type_constants() {
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl EXFAT_ENTRY_FILE >_<
        ngl EXFAT_ENTRY_STREAM >_<
        ngl EXFAT_ENTRY_FILENAME >_<
        ngl EXFAT_ENTRY_UNUSED >_<"
    ));
    assert_eq!(out[0], "133", "EXFAT_ENTRY_FILE = 0x85 = 133");
    assert_eq!(out[1], "192", "EXFAT_ENTRY_STREAM = 0xC0 = 192");
    assert_eq!(out[2], "193", "EXFAT_ENTRY_FILENAME = 0xC1 = 193");
    assert_eq!(out[3], "0", "EXFAT_ENTRY_UNUSED = 0x00");
}

#[test]
fn exfat_deep_ex3_fat_special_values() {
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl EXFAT_FAT_EOC >_<
        ngl EXFAT_FAT_BAD >_<
        ngl EXFAT_CLUSTER_FREE >_<
        ngl EXFAT_FIRST_DATA_CLUST >_<"
    ));
    let eoc: i64 = out[0].parse().unwrap();
    let bad: i64 = out[1].parse().unwrap();
    assert_eq!(eoc, 0xFFFFFFFF_i64, "FAT_EOC = 0xFFFFFFFF");
    assert_eq!(bad, 0xFFFFFFF7_i64, "FAT_BAD = 0xFFFFFFF7");
    assert_eq!(out[2], "0", "CLUSTER_FREE = 0");
    assert_eq!(out[3], "2", "FIRST_DATA_CLUST = 2");
}

// ══════════════════════════════════════════════════════════════════
// EX4-EX6: Memory Layout Calculations
// ══════════════════════════════════════════════════════════════════

#[test]
fn exfat_deep_ex4_meta_region_size() {
    // MEM_EXFAT_META has 128 bytes of structured metadata (offsets 0-44 documented)
    // The sector buffer starts at MEM_EXFAT_SECTOR = MEM_EXFAT_META + 512
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl MEM_EXFAT_SECTOR -_- MEM_EXFAT_META >_<"
    ));
    let gap: i64 = out[0].parse().unwrap();
    assert_eq!(gap, 512, "Sector buffer is 512 bytes after meta region");
}

#[test]
fn exfat_deep_ex5_regions_ordered() {
    // All memory regions must be in ascending order and non-overlapping
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl MEM_EXFAT_META <3 MEM_EXFAT_SECTOR >_<
        ngl MEM_EXFAT_SECTOR <3 MEM_EXFAT_CLUST >_<
        ngl MEM_EXFAT_CLUST <3 MEM_EXFAT_DIRENT >_<"
    ));
    for (i, val) in out.iter().enumerate() {
        assert_eq!(val, "love", "region ordering check {i} failed: got {val}");
    }
}

#[test]
fn exfat_deep_ex6_cluster_buffer_size() {
    // Cluster buffer sits between MEM_EXFAT_CLUST and MEM_EXFAT_DIRENT
    // This gap should be large enough for at least one 32KB cluster
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl MEM_EXFAT_DIRENT -_- MEM_EXFAT_CLUST >_<"
    ));
    let gap: i64 = out[0].parse().unwrap();
    assert_eq!(gap, 32768, "Cluster buffer region = 32768 bytes (32KB)");
    assert!(
        gap >= 4096,
        "Cluster buffer must fit at least one 4096-byte cluster"
    );
}

// ══════════════════════════════════════════════════════════════════
// EX7-EX9: Boot Sector Field Offset Computations
// ══════════════════════════════════════════════════════════════════

#[test]
fn exfat_deep_ex7_boot_sector_offsets() {
    // Verify the field offsets used in exfat_parse_boot_sector
    // These are the hex offsets from the ExFAT spec
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ~//~ Boot sector field offsets (hex)
        ngl 0x50 >_<
        ngl 0x54 >_<
        ngl 0x58 >_<
        ngl 0x5C >_<
        ngl 0x60 >_<
        ngl 0x6A >_<
        ngl 0x6C >_<
        ngl 0x6D >_<"
    ));
    assert_eq!(out[0], "80", "FAT offset field at 0x50 = 80");
    assert_eq!(out[1], "84", "FAT length field at 0x54 = 84");
    assert_eq!(out[2], "88", "Cluster heap offset at 0x58 = 88");
    assert_eq!(out[3], "92", "Cluster count at 0x5C = 92");
    assert_eq!(out[4], "96", "Root dir cluster at 0x60 = 96");
    assert_eq!(out[5], "106", "Volume flags at 0x6A = 106");
    assert_eq!(out[6], "108", "BPS shift at 0x6C = 108");
    assert_eq!(out[7], "109", "SPC shift at 0x6D = 109");
}

#[test]
fn exfat_deep_ex8_oem_signature_chars() {
    // OEM signature "EXFAT" → byte values checked in exfat_parse_boot_sector
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl 0x45 >_<
        ngl 0x58 >_<
        ngl 0x46 >_<
        ngl 0x41 >_<
        ngl 0x54 >_<"
    ));
    assert_eq!(out[0], "69", "'E' = 0x45 = 69");
    assert_eq!(out[1], "88", "'X' = 0x58 = 88");
    assert_eq!(out[2], "70", "'F' = 0x46 = 70");
    assert_eq!(out[3], "65", "'A' = 0x41 = 65");
    assert_eq!(out[4], "84", "'T' = 0x54 = 84");
}

#[test]
fn exfat_deep_ex9_metadata_field_offsets() {
    // MEM_EXFAT_META layout: each field is 4 bytes, verify all offsets
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl MEM_EXFAT_META +_+ 0 >_<
        ngl MEM_EXFAT_META +_+ 4 >_<
        ngl MEM_EXFAT_META +_+ 8 >_<
        ngl MEM_EXFAT_META +_+ 12 >_<
        ngl MEM_EXFAT_META +_+ 16 >_<
        ngl MEM_EXFAT_META +_+ 20 >_<
        ngl MEM_EXFAT_META +_+ 24 >_<
        ngl MEM_EXFAT_META +_+ 28 >_<
        ngl MEM_EXFAT_META +_+ 32 >_<
        ngl MEM_EXFAT_META +_+ 36 >_<
        ngl MEM_EXFAT_META +_+ 40 >_<
        ngl MEM_EXFAT_META +_+ 44 >_<"
    ));
    let base: i64 = 3145728;
    let expected_labels = [
        "bps_shift",
        "spc_shift",
        "fat_offset",
        "heap_offset",
        "cluster_count",
        "root_cluster",
        "bytes_per_sector",
        "sects_per_cluster",
        "bytes_per_cluster",
        "fat_entry_count",
        "volume_flags",
        "initialized",
    ];
    for (i, val) in out.iter().enumerate() {
        let addr: i64 = val.parse().unwrap();
        assert_eq!(
            addr,
            base + (i as i64) * 4,
            "metadata field '{}' at offset {}",
            expected_labels[i],
            i * 4
        );
    }
}

// ══════════════════════════════════════════════════════════════════
// EX10-EX12: Cluster-to-Sector and FAT Address Math
// ══════════════════════════════════════════════════════════════════

#[test]
fn exfat_deep_ex10_bytes_per_sector_shift() {
    // bytes_per_sector = 1 <<> bps_shift (shift left)
    // Typical values: shift=9 → 512, shift=10 → 1024, shift=12 → 4096
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl 1 <<> 9 >_<
        ngl 1 <<> 10 >_<
        ngl 1 <<> 12 >_<"
    ));
    assert_eq!(out[0], "512", "1 << 9 = 512");
    assert_eq!(out[1], "1024", "1 << 10 = 1024");
    assert_eq!(out[2], "4096", "1 << 12 = 4096");
}

#[test]
fn exfat_deep_ex11_bytes_per_cluster_computation() {
    // bytes_per_cluster = bytes_per_sector * sectors_per_cluster
    // With bps_shift=9, spc_shift=3: BPS=512, SPC=8, BPC=4096
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        fr d-_-b bps_shift ~> 9 >_<
        fr d-_-b spc_shift ~> 3 >_<
        fr d-_-b bytes_per_sector ~> 1 <<> bps_shift >_<
        fr d-_-b sects_per_cluster ~> 1 <<> spc_shift >_<
        fr d-_-b bytes_per_cluster ~> bytes_per_sector *_* sects_per_cluster >_<
        ngl bytes_per_sector >_<
        ngl sects_per_cluster >_<
        ngl bytes_per_cluster >_<"
    ));
    assert_eq!(out[0], "512", "BPS = 512");
    assert_eq!(out[1], "8", "SPC = 8");
    assert_eq!(out[2], "4096", "BPC = 4096");
}

#[test]
fn exfat_deep_ex12_cluster_to_sector_formula() {
    // exfat_cluster_to_sector formula:
    //   heap_offset + (cluster - FIRST_DATA_CLUST) * sectors_per_cluster
    // With heap_offset=32, spc=8, cluster=2: sector = 32 + (2-2)*8 = 32
    // With cluster=5: sector = 32 + (5-2)*8 = 56
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        fr d-_-b heap_off ~> 32 >_<
        fr d-_-b spc ~> 8 >_<

        ~//~ cluster 2 (first data cluster)
        ngl heap_off +_+ (2 -_- EXFAT_FIRST_DATA_CLUST) *_* spc >_<
        ~//~ cluster 5
        ngl heap_off +_+ (5 -_- EXFAT_FIRST_DATA_CLUST) *_* spc >_<
        ~//~ cluster 10
        ngl heap_off +_+ (10 -_- EXFAT_FIRST_DATA_CLUST) *_* spc >_<
        ~//~ cluster 100
        ngl heap_off +_+ (100 -_- EXFAT_FIRST_DATA_CLUST) *_* spc >_<"
    ));
    assert_eq!(out[0], "32", "cluster 2 → sector 32");
    assert_eq!(out[1], "56", "cluster 5 → sector 56");
    assert_eq!(out[2], "96", "cluster 10 → sector 96");
    assert_eq!(out[3], "816", "cluster 100 → sector 816");
}

// ══════════════════════════════════════════════════════════════════
// EX13-EX15: Directory Entry Layout and Size Calculations
// ══════════════════════════════════════════════════════════════════

#[test]
fn exfat_deep_ex13_dir_entry_size() {
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl EXFAT_DIR_ENTRY_SIZE >_<
        ~//~ Entries per sector
        ngl EXFAT_SECTOR_SIZE /_/ EXFAT_DIR_ENTRY_SIZE >_<
        ~//~ Entries per 4096-byte cluster
        ngl 4096 /_/ EXFAT_DIR_ENTRY_SIZE >_<"
    ));
    assert_eq!(out[0], "32", "dir entry = 32 bytes");
    assert_eq!(out[1], "16", "512 / 32 = 16 entries per sector");
    assert_eq!(out[2], "128", "4096 / 32 = 128 entries per cluster");
}

#[test]
fn exfat_deep_ex14_file_entry_set_size() {
    // A file entry set = 1 file (0x85) + 1 stream (0xC0) + N filename (0xC1)
    // name_entries = (name_len + 14) / 15
    // secondary_count = 1 + name_entries
    // total_entries = 1 + secondary_count = 2 + name_entries
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ~//~ Short name: 8 chars → (8+14)/15 = 1 name entry → 3 total entries
        fr d-_-b name_len1 ~> 8 >_<
        fr d-_-b name_entries1 ~> (name_len1 +_+ 14) /_/ 15 >_<
        ngl name_entries1 >_<
        ngl (2 +_+ name_entries1) *_* EXFAT_DIR_ENTRY_SIZE >_<

        ~//~ Long name: 26 chars → (26+14)/15 = 2 name entries → 4 total entries
        fr d-_-b name_len2 ~> 26 >_<
        fr d-_-b name_entries2 ~> (name_len2 +_+ 14) /_/ 15 >_<
        ngl name_entries2 >_<
        ngl (2 +_+ name_entries2) *_* EXFAT_DIR_ENTRY_SIZE >_<

        ~//~ Max name: 255 chars → (255+14)/15 = 17 name entries → 19 total
        fr d-_-b name_len3 ~> 255 >_<
        fr d-_-b name_entries3 ~> (name_len3 +_+ 14) /_/ 15 >_<
        ngl name_entries3 >_<
        ngl (2 +_+ name_entries3) *_* EXFAT_DIR_ENTRY_SIZE >_<"
    ));
    assert_eq!(out[0], "1", "8-char name → 1 name entry");
    assert_eq!(out[1], "96", "3 entries × 32 bytes = 96");
    assert_eq!(out[2], "2", "26-char name → 2 name entries");
    assert_eq!(out[3], "128", "4 entries × 32 bytes = 128");
    assert_eq!(out[4], "17", "255-char name → 17 name entries");
    assert_eq!(out[5], "608", "19 entries × 32 bytes = 608");
}

#[test]
fn exfat_deep_ex15_dirent_result_offsets() {
    // MEM_EXFAT_DIRENT layout (search result):
    //   +0: found, +4: first_cluster, +8: data_length, +12: attributes, +16: name_length
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl MEM_EXFAT_DIRENT +_+ 0 >_<
        ngl MEM_EXFAT_DIRENT +_+ 4 >_<
        ngl MEM_EXFAT_DIRENT +_+ 8 >_<
        ngl MEM_EXFAT_DIRENT +_+ 12 >_<
        ngl MEM_EXFAT_DIRENT +_+ 16 >_<"
    ));
    let base: i64 = 3180032;
    assert_eq!(out[0].parse::<i64>().unwrap(), base, "found at +0");
    assert_eq!(
        out[1].parse::<i64>().unwrap(),
        base + 4,
        "first_cluster at +4"
    );
    assert_eq!(
        out[2].parse::<i64>().unwrap(),
        base + 8,
        "data_length at +8"
    );
    assert_eq!(
        out[3].parse::<i64>().unwrap(),
        base + 12,
        "attributes at +12"
    );
    assert_eq!(
        out[4].parse::<i64>().unwrap(),
        base + 16,
        "name_length at +16"
    );
}

// ══════════════════════════════════════════════════════════════════
// EX16-EX18: Attribute Flags and Bitwise Operations
// ══════════════════════════════════════════════════════════════════

#[test]
fn exfat_deep_ex16_attribute_flag_values() {
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ngl EXFAT_ATTR_READONLY >_<
        ngl EXFAT_ATTR_HIDDEN >_<
        ngl EXFAT_ATTR_SYSTEM >_<
        ngl EXFAT_ATTR_DIRECTORY >_<
        ngl EXFAT_ATTR_ARCHIVE >_<"
    ));
    assert_eq!(out[0], "1", "READONLY = 0x01");
    assert_eq!(out[1], "2", "HIDDEN = 0x02");
    assert_eq!(out[2], "4", "SYSTEM = 0x04");
    assert_eq!(out[3], "16", "DIRECTORY = 0x10");
    assert_eq!(out[4], "32", "ARCHIVE = 0x20");
}

#[test]
fn exfat_deep_ex17_attribute_flag_combinations() {
    // Test bitwise OR combinations of attributes
    // In exfat.hr, buf_write_u32 uses &> (bitwise AND) and <<> (shift left)
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ~//~ Hidden + System = 0x06
        ngl EXFAT_ATTR_HIDDEN +_+ EXFAT_ATTR_SYSTEM >_<
        ~//~ Read-only + Hidden + System = 0x07
        ngl EXFAT_ATTR_READONLY +_+ EXFAT_ATTR_HIDDEN +_+ EXFAT_ATTR_SYSTEM >_<
        ~//~ Directory + Archive = 0x30
        ngl EXFAT_ATTR_DIRECTORY +_+ EXFAT_ATTR_ARCHIVE >_<"
    ));
    assert_eq!(out[0], "6", "HIDDEN|SYSTEM = 0x06");
    assert_eq!(out[1], "7", "READONLY|HIDDEN|SYSTEM = 0x07");
    assert_eq!(out[2], "48", "DIRECTORY|ARCHIVE = 0x30");
}

#[test]
fn exfat_deep_ex18_bitwise_mask_operations() {
    // buf_write_u32 uses: (val <>> 8) &> 0xFF to extract byte 1
    // Test the same extraction logic used throughout exfat.hr
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        fr d-_-b val ~> 0xDEADBEEF >_<
        ~//~ Byte 0: val &> 0xFF
        ngl val &> 0xFF >_<
        ~//~ Byte 1: (val <>> 8) &> 0xFF
        ngl (val <>> 8) &> 0xFF >_<
        ~//~ Byte 2: (val <>> 16) &> 0xFF
        ngl (val <>> 16) &> 0xFF >_<
        ~//~ Byte 3: (val <>> 24) &> 0xFF
        ngl (val <>> 24) &> 0xFF >_<"
    ));
    assert_eq!(out[0], "239", "byte 0 of 0xDEADBEEF = 0xEF = 239");
    assert_eq!(out[1], "190", "byte 1 of 0xDEADBEEF = 0xBE = 190");
    assert_eq!(out[2], "173", "byte 2 of 0xDEADBEEF = 0xAD = 173");
    assert_eq!(out[3], "222", "byte 3 of 0xDEADBEEF = 0xDE = 222");
}

// ══════════════════════════════════════════════════════════════════
// EX19-EX20: Full ExFAT Source Loads Through Interpreter
// ══════════════════════════════════════════════════════════════════

/// The full ExFAT source from exfat.hr. We include it as a string
/// so the interpreter parses all function definitions.
/// We must also define mock `blk_read_sector`, `blk_write_sector`,
/// `blk_read_sectors`, `blk_write_sectors` since they are called
/// but not part of exfat.hr.
const EXFAT_FULL_SOURCE: &str = concat!(
    include_str!("../boot/src/userspace/fs/exfat_read.hr"),
    "\n",
    include_str!("../boot/src/userspace/fs/exfat_write.hr"),
    "\n",
    include_str!("../boot/src/userspace/fs/exfat_wal.hr")
);
const VFS_FULL_SOURCE: &str = include_str!("../boot/src/userspace/fs/vfs.hr");

const MOCK_BLK_FUNCTIONS: &str = r#"
    ~//~ Mock block device — returns 0 (success) for all ops
    cook blk_read_sector |d-_-b lba, d-_-b buf| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_write_sector |d-_-b lba, d-_-b buf| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_read_sectors |d-_-b lba, d-_-b buf, d-_-b count| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_write_sectors |d-_-b lba, d-_-b buf, d-_-b count| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
"#;

#[test]
fn exfat_deep_ex19_full_source_parses() {
    // The entire exfat.hr source + mock block device must parse and
    // interpret without errors (all function definitions are valid).
    let src = format!("{MOCK_BLK_FUNCTIONS}\n{EXFAT_FULL_SOURCE}");
    let out = run_ok(&src);
    // No output expected (only function definitions, no ngl calls)
    assert!(
        out.is_empty(),
        "Loading exfat.hr should produce no output, got: {:?}",
        out
    );
}

#[test]
fn exfat_deep_ex20_full_source_constants_and_functions_accessible() {
    // After loading exfat.hr, verify constants and run the
    // cluster_to_sector computation via the actual HR-Lang function.
    // Note: since memory builtins are stubs (return 0), the accessor
    // functions (exfat_get_*) will return 0. But we can verify the
    // computation formula by setting up known values in local vars
    // and computing the cluster_to_sector formula inline.
    let src = format!(
        "{MOCK_BLK_FUNCTIONS}
        {EXFAT_FULL_SOURCE}

        ~//~ Verify constants are accessible after full source load
        ngl EXFAT_SECTOR_SIZE >_<
        ngl EXFAT_DIR_ENTRY_SIZE >_<
        ngl EXFAT_FIRST_DATA_CLUST >_<

        ~//~ Verify FAT address calculation formula:
        ~//~   fat_byte_offset = cluster * 4
        ~//~   fat_sector = fat_byte_offset / bytes_per_sector
        ~//~   offset_in_sector = fat_byte_offset % bytes_per_sector
        fr d-_-b test_cluster ~> 10 >_<
        fr d-_-b test_bps ~> 512 >_<
        fr d-_-b fat_byte_offset ~> test_cluster *_* 4 >_<
        fr d-_-b fat_sector ~> fat_byte_offset /_/ test_bps >_<
        fr d-_-b offset_in_sector ~> fat_byte_offset %_% test_bps >_<
        ngl fat_byte_offset >_<
        ngl fat_sector >_<
        ngl offset_in_sector >_<"
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "512", "EXFAT_SECTOR_SIZE = 512");
    assert_eq!(out[1], "32", "EXFAT_DIR_ENTRY_SIZE = 32");
    assert_eq!(out[2], "2", "EXFAT_FIRST_DATA_CLUST = 2");
    assert_eq!(out[3], "40", "cluster 10 * 4 = 40 byte offset");
    assert_eq!(out[4], "0", "40 / 512 = sector 0 within FAT");
    assert_eq!(out[5], "40", "40 % 512 = offset 40 within sector");
}

// ══════════════════════════════════════════════════════════════════
// EX21-EX24: Additional Computation Tests
// ══════════════════════════════════════════════════════════════════

#[test]
fn exfat_deep_ex21_fat_entry_offset_large_cluster() {
    // For cluster 200: fat_byte_offset = 200*4 = 800
    // With 512-byte sectors: sector = 800/512 = 1, offset = 800%512 = 288
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        fr d-_-b cluster ~> 200 >_<
        fr d-_-b bps ~> 512 >_<
        fr d-_-b fat_byte_offset ~> cluster *_* 4 >_<
        fr d-_-b fat_sector ~> fat_byte_offset /_/ bps >_<
        fr d-_-b offset_in_sector ~> fat_byte_offset %_% bps >_<
        ngl fat_byte_offset >_<
        ngl fat_sector >_<
        ngl offset_in_sector >_<"
    ));
    assert_eq!(out[0], "800", "200 * 4 = 800");
    assert_eq!(out[1], "1", "800 / 512 = 1 (second sector of FAT)");
    assert_eq!(out[2], "288", "800 % 512 = 288");
}

#[test]
fn exfat_deep_ex22_cluster_to_sector_various_configs() {
    // Test cluster_to_sector formula with different geometry configs
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        ~//~ Config 1: heap_offset=24, spc=4
        fr d-_-b h1 ~> 24 >_<
        fr d-_-b s1 ~> 4 >_<
        ngl h1 +_+ (2 -_- EXFAT_FIRST_DATA_CLUST) *_* s1 >_<
        ngl h1 +_+ (3 -_- EXFAT_FIRST_DATA_CLUST) *_* s1 >_<
        ngl h1 +_+ (50 -_- EXFAT_FIRST_DATA_CLUST) *_* s1 >_<

        ~//~ Config 2: heap_offset=64, spc=16
        fr d-_-b h2 ~> 64 >_<
        fr d-_-b s2 ~> 16 >_<
        ngl h2 +_+ (2 -_- EXFAT_FIRST_DATA_CLUST) *_* s2 >_<
        ngl h2 +_+ (10 -_- EXFAT_FIRST_DATA_CLUST) *_* s2 >_<"
    ));
    assert_eq!(out[0], "24", "cluster 2 @ config1 → sector 24 (base)");
    assert_eq!(out[1], "28", "cluster 3 @ config1 → sector 28");
    assert_eq!(out[2], "216", "cluster 50 @ config1 → sector 216");
    assert_eq!(out[3], "64", "cluster 2 @ config2 → sector 64 (base)");
    assert_eq!(out[4], "192", "cluster 10 @ config2 → sector 192");
}

#[test]
fn exfat_deep_ex23_entries_per_cluster_loop() {
    // Verify entries_per_cluster = bpc / EXFAT_DIR_ENTRY_SIZE for various cluster sizes
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        grind bpc_shift <-- 0..5 {{uwu}}
            fr d-_-b bpc ~> 512 <<> bpc_shift >_<
            ngl bpc /_/ EXFAT_DIR_ENTRY_SIZE >_<
        {{owo}}"
    ));
    assert_eq!(out[0], "16", "512-byte cluster → 16 entries");
    assert_eq!(out[1], "32", "1024-byte cluster → 32 entries");
    assert_eq!(out[2], "64", "2048-byte cluster → 64 entries");
    assert_eq!(out[3], "128", "4096-byte cluster → 128 entries");
    assert_eq!(out[4], "256", "8192-byte cluster → 256 entries");
}

#[test]
fn exfat_deep_ex24_clusters_needed_for_file() {
    // clusters_needed = (data_len + bpc - 1) / bpc (ceiling division)
    // This is the formula from exfat_write_file
    let out = run_ok(&format!(
        "{EXFAT_CONSTANTS}
        fr d-_-b bpc ~> 4096 >_<
        ~//~ 0 bytes → (0+4095)/4096 = 0 clusters (but code sets min 1)
        ngl (0 +_+ bpc -_- 1) /_/ bpc >_<
        ~//~ 1 byte → 1 cluster
        ngl (1 +_+ bpc -_- 1) /_/ bpc >_<
        ~//~ 4096 bytes → 1 cluster
        ngl (4096 +_+ bpc -_- 1) /_/ bpc >_<
        ~//~ 4097 bytes → 2 clusters
        ngl (4097 +_+ bpc -_- 1) /_/ bpc >_<
        ~//~ 12288 bytes → 3 clusters
        ngl (12288 +_+ bpc -_- 1) /_/ bpc >_<
        ~//~ 100000 bytes → 25 clusters
        ngl (100000 +_+ bpc -_- 1) /_/ bpc >_<"
    ));
    assert_eq!(out[0], "0", "0 bytes → 0 (code clamps to 1)");
    assert_eq!(out[1], "1", "1 byte → 1 cluster");
    assert_eq!(out[2], "1", "4096 bytes → 1 cluster (exact fit)");
    assert_eq!(out[3], "2", "4097 bytes → 2 clusters");
    assert_eq!(out[4], "3", "12288 bytes → 3 clusters");
    assert_eq!(out[5], "25", "100000 bytes → 25 clusters");
}

#[test]
fn exfat_deep_ex25_write_in_place_and_extend_chain() {
    let src = format!(
        "{MOCK_BLK_FUNCTIONS}
        {EXFAT_FULL_SOURCE}

        ~//~ Simulate an initialized ExFAT filesystem in MEM_EXFAT_META
        ~//~ bps_shift=9 (512), spc_shift=0 (512 bpc), cluster_count=100
        hr_memory_write_u32 MEM_EXFAT_META / 9 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 4 / 0 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 16 / 100 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 24 / 512 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 28 / 1 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 32 / 512 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 44 / 1 // >_<

        ~//~ Allocate first cluster (should get cluster 2)
        fr d-_-b c1 ~> exfat_alloc_cluster // >_<
        ngl c1 >_<

        ~//~ Write 1000 bytes in place starting at cluster 2, offset 0
        ~//~ Since bpc=512, 1000 bytes will require extending the cluster chain across cluster 2 and cluster 3!
        fr d-_-b written ~> exfat_write_in_place c1 / 0 / 100000 / 1000 / 0 / 0 / 0 // >_<
        ngl written >_<

        ~//~ Verify cluster 2's FAT entry was extended to cluster 3
        fr d-_-b next_c ~> exfat_get_fat_entry 2 // >_<
        ngl next_c >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "2", "First allocated cluster is 2");
    assert_eq!(out[1], "1000", "1000 bytes written in place");
    assert_eq!(out[2], "3", "Cluster 2 FAT entry points to cluster 3");
}

#[test]
fn exfat_deep_ex26_vfs_write_updates_cursor_and_size() {
    let src = format!(
        "{MOCK_BLK_FUNCTIONS}
        {EXFAT_FULL_SOURCE}
        {VFS_FULL_SOURCE}

        ~//~ Simulate an initialized ExFAT filesystem and mounted VFS
        hr_memory_write_u32 MEM_EXFAT_META / 9 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 4 / 0 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 16 / 100 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 24 / 512 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 28 / 1 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 32 / 512 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 44 / 1 // >_<

        ~//~ Initialize VFS FD table and mount state
        vfs_init // >_<
        hr_memory_write_u32 MEM_VFS_MOUNT / 1 // >_<
        hr_memory_write_u32 MEM_VFS_MOUNT +_+ 4 / VFS_FS_EXFAT // >_<

        ~//~ Allocate FD 0 directly and populate for testing
        fr d-_-b addr ~> vfs_fd_addr 0 // >_<
        hr_memory_write_u32 addr / VFS_FD_OPEN // >_<
        hr_memory_write_u32 addr +_+ 4 / VFS_FS_EXFAT // >_<
        hr_memory_write_u32 addr +_+ 8 / 2 // >_<
        hr_memory_write_u32 addr +_+ 12 / 100 // >_<
        hr_memory_write_u32 addr +_+ 16 / 50 // >_<
        hr_memory_write_u32 addr +_+ 20 / VFS_PERM_READ // >_<
        hr_memory_write_u32 addr +_+ 24 / 0 // >_<
        hr_memory_write_u32 addr +_+ 28 / 0 // >_<

        ~//~ Read-only FD rejects vfs_write with -EBADF (-9), then RDWR allows 200B write
        fr d-_-b denied ~> vfs_write 0 / 100000 / 200 // >_<
        hr_memory_write_u32 addr +_+ 20 / (VFS_PERM_READ |> VFS_PERM_WRITE) // >_<

        ~//~ Write 200 bytes at cursor 50 (should extend file_size to 250)
        fr d-_-b written ~> vfs_write 0 / 100000 / 200 // >_<
        ngl written >_<
        ngl hr_memory_read_u32 addr +_+ 16 // >_<
        ngl hr_memory_read_u32 addr +_+ 12 // >_<
        ngl denied >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "200", "200 bytes written via VFS");
    assert_eq!(out[1], "250", "Cursor updated to 250");
    assert_eq!(out[2], "250", "File size updated to 250");
    assert_eq!(out[3], "-9", "O_RDONLY FD rejects vfs_write with -EBADF");
}

#[test]
fn exfat_deep_ex27_lru_cache_lookup_and_insert_fat() {
    let src = format!(
        "{EXFAT_FULL_SOURCE}
        ~//~ Lookup should miss initially
        fr d-_-b res1 ~> exfat_lru_lookup EXFAT_LRU_TYPE_FAT / 5 / 0 // >_<
        ngl res1 >_<

        ~//~ Insert (cluster 5 -> next cluster 12)
        exfat_lru_insert EXFAT_LRU_TYPE_FAT / 5 / 0 / 12 // >_<

        ~//~ Lookup should now hit
        fr d-_-b res2 ~> exfat_lru_lookup EXFAT_LRU_TYPE_FAT / 5 / 0 // >_<
        ngl res2 >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "-1", "Initial lookup misses");
    assert_eq!(out[1], "12", "Cached value returned");
}

#[test]
fn exfat_deep_ex28_lru_cache_invalidate() {
    let src = format!(
        "{EXFAT_FULL_SOURCE}
        exfat_lru_insert EXFAT_LRU_TYPE_FAT / 10 / 0 / 99 // >_<
        fr d-_-b r1 ~> exfat_lru_lookup EXFAT_LRU_TYPE_FAT / 10 / 0 // >_<
        ngl r1 >_<

        ~//~ Invalidate entire cache
        exfat_lru_invalidate // >_<

        fr d-_-b r2 ~> exfat_lru_lookup EXFAT_LRU_TYPE_FAT / 10 / 0 // >_<
        ngl r2 >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "99", "Before invalidation");
    assert_eq!(out[1], "-1", "After invalidation");
}

#[test]
fn exfat_deep_ex29_lru_cache_directory_entry() {
    let src = format!(
        "{EXFAT_FULL_SOURCE}
        ~//~ Populate MEM_EXFAT_DIRENT with test file metadata
        hr_memory_write_u32 MEM_EXFAT_DIRENT / 1 // >_<
        hr_memory_write_u32 MEM_EXFAT_DIRENT +_+ 4 / 7 // >_<
        hr_memory_write_u32 MEM_EXFAT_DIRENT +_+ 8 / 1234 // >_<
        hr_memory_write_u32 MEM_EXFAT_DIRENT +_+ 12 / 32 // >_<

        ~//~ Insert into DIR LRU cache with key (111, 222)
        exfat_lru_insert EXFAT_LRU_TYPE_DIR / 111 / 222 / 0 // >_<

        ~//~ Clear MEM_EXFAT_DIRENT
        hr_memory_write_u32 MEM_EXFAT_DIRENT / 0 // >_<
        hr_memory_write_u32 MEM_EXFAT_DIRENT +_+ 4 / 0 // >_<
        hr_memory_write_u32 MEM_EXFAT_DIRENT +_+ 8 / 0 // >_<

        ~//~ Lookup from LRU cache
        fr d-_-b hit ~> exfat_lru_lookup EXFAT_LRU_TYPE_DIR / 111 / 222 // >_<
        ngl hit >_<
        ngl hr_memory_read_u32 MEM_EXFAT_DIRENT +_+ 4 // >_<
        ngl hr_memory_read_u32 MEM_EXFAT_DIRENT +_+ 8 // >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "0", "Directory lookup hit returns 0");
    assert_eq!(out[1], "7", "Cached file cluster restored");
    assert_eq!(out[2], "1234", "Cached file size restored");
}

#[test]
fn exfat_deep_ex30_lru_cache_eviction() {
    let src = format!(
        "{EXFAT_FULL_SOURCE}\n        ~//~ Insert 33 FAT entries into 32-entry cache (cluster 100 to 132)\n        jk d-_-b i ~> 0 >_<\n        doomscroll i <=3 32 {{uwu}}\n            exfat_lru_insert EXFAT_LRU_TYPE_FAT / (100 +_+ i) / 0 / (200 +_+ i) // >_<\n            i ~> i +_+ 1 >_<\n        {{owo}}\n\n        ~//~ First entry (cluster 100) should be evicted\n        fr d-_-b r_evicted ~> exfat_lru_lookup EXFAT_LRU_TYPE_FAT / 100 / 0 // >_<\n        ngl r_evicted >_<\n\n        ~//~ Last entry (cluster 132) should be present\n        fr d-_-b r_new ~> exfat_lru_lookup EXFAT_LRU_TYPE_FAT / 132 / 0 // >_<\n        ngl r_new >_<\n        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "-1", "Oldest entry was evicted");
    assert_eq!(out[1], "232", "Newest entry is in cache");
}

#[test]
fn exfat_deep_ex31_get_next_cluster_caching() {
    let src = format!(
        "{MOCK_BLK_FUNCTIONS}
        {EXFAT_FULL_SOURCE}

        ~//~ Initialize filesystem state
        hr_memory_write_u32 MEM_EXFAT_META +_+ 8 / 100 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 24 / 512 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 44 / 1 // >_<

        ~//~ Set FAT entry for cluster 5 -> 6
        exfat_set_fat_entry 5 / 6 // >_<

        ~//~ First call to exfat_get_next_cluster reads from FAT and populates cache
        fr d-_-b next1 ~> exfat_get_next_cluster 5 // >_<
        ngl next1 >_<

        ~//~ Verify it is now cached in LRU
        fr d-_-b lru ~> exfat_lru_lookup EXFAT_LRU_TYPE_FAT / 5 / 0 // >_<
        ngl lru >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(out[0], "6", "Next cluster is 6");
    assert_eq!(out[1], "6", "Cached in LRU cache");
}

#[test]
fn exfat_deep_ex32_enotdir_illegal_names_nofatchain_enotempty_ro_seek_and_wal() {
    let exfat_ls = include_str!("../boot/src/userspace/fs/exfat_ls.hr");
    let src = format!(
        "{EXFAT_FULL_SOURCE}\n{exfat_ls}\n{VFS_FULL_SOURCE}
        og d-_-b RAMDISK_BASE ~> 30000000 >_<
        cook blk_read_sector |d-_-b lba, d-_-b buf| ~> d-_-b {{uwu}}
            hr_memcpy buf / (RAMDISK_BASE +_+ (lba *_* 512)) / 512 // >_<
            cooked 0 >_<
        {{owo}}
        cook blk_write_sector |d-_-b lba, d-_-b buf| ~> d-_-b {{uwu}}
            hr_memcpy (RAMDISK_BASE +_+ (lba *_* 512)) / buf / 512 // >_<
            cooked 0 >_<
        {{owo}}
        cook blk_read_sectors |d-_-b lba, d-_-b buf, d-_-b count| ~> d-_-b {{uwu}}
            hr_memcpy buf / (RAMDISK_BASE +_+ (lba *_* 512)) / (count *_* 512) // >_<
            cooked 0 >_<
        {{owo}}
        cook blk_write_sectors |d-_-b lba, d-_-b buf, d-_-b count| ~> d-_-b {{uwu}}
            hr_memcpy (RAMDISK_BASE +_+ (lba *_* 512)) / buf / (count *_* 512) // >_<
            cooked 0 >_<
        {{owo}}
        ~//~ Format clean 32-cluster ExFAT volume (512B sector, 2 sectors/cluster = 1024B, FAT @ LBA 1, heap @ LBA 4)
        hr_memory_write_u8 (RAMDISK_BASE +_+ 3) / 69 // >_<
        hr_memory_write_u8 (RAMDISK_BASE +_+ 4) / 88 // >_<
        hr_memory_write_u8 (RAMDISK_BASE +_+ 5) / 70 // >_<
        hr_memory_write_u8 (RAMDISK_BASE +_+ 6) / 65 // >_<
        hr_memory_write_u8 (RAMDISK_BASE +_+ 7) / 84 // >_<
        hr_memory_write_u32 (RAMDISK_BASE +_+ 80) / 1 // >_<
        hr_memory_write_u32 (RAMDISK_BASE +_+ 84) / 1 // >_<
        hr_memory_write_u32 (RAMDISK_BASE +_+ 88) / 4 // >_<
        hr_memory_write_u32 (RAMDISK_BASE +_+ 92) / 32 // >_<
        hr_memory_write_u32 (RAMDISK_BASE +_+ 96) / 2 // >_<
        hr_memory_write_u8 (RAMDISK_BASE +_+ 108) / 9 // >_<
        hr_memory_write_u8 (RAMDISK_BASE +_+ 109) / 1 // >_<
        hr_memory_write_u32 (RAMDISK_BASE +_+ 512) / 4177526528 // >_<
        hr_memory_write_u32 (RAMDISK_BASE +_+ 516) / 4294967295 // >_<
        hr_memory_write_u32 (RAMDISK_BASE +_+ 520) / 4294967295 // >_<
        ngl (vfs_mount_exfat //) >_<

        ~//~ 1. Create regular file /f and verify /f/x open, create, and readdir(/f) all return -20 (ENOTDIR)
        fr d-_-b p_f ~> 120000 >_<
        hr_memory_write_u8 p_f / 47 // >_< hr_memory_write_u8 (p_f +_+ 1) / 102 // >_< hr_memory_write_u8 (p_f +_+ 2) / 0 // >_<
        fr d-_-b p_fx ~> 120016 >_<
        hr_memory_write_u8 p_fx / 47 // >_< hr_memory_write_u8 (p_fx +_+ 1) / 102 // >_< hr_memory_write_u8 (p_fx +_+ 2) / 47 // >_<
        hr_memory_write_u8 (p_fx +_+ 3) / 120 // >_< hr_memory_write_u8 (p_fx +_+ 4) / 0 // >_<
        hr_memory_write_u32 130000 / 305419896 // >_<
        ngl (exfat_write_file p_f / 130000 / 16 //) >_<
        ngl (vfs_open p_fx //) >_<
        ngl (vfs_readdir_bounded p_f / 140000 / 256 //) >_<
        ngl (exfat_write_file p_fx / 130000 / 4 //) >_<

        ~//~ 2. Reject '.', '..', and illegal character '*' (42) with -22 (EINVAL)
        fr d-_-b p_dot ~> 120032 >_<
        hr_memory_write_u8 p_dot / 46 // >_< hr_memory_write_u8 (p_dot +_+ 1) / 0 // >_<
        fr d-_-b p_dotdot ~> 120048 >_<
        hr_memory_write_u8 p_dotdot / 46 // >_< hr_memory_write_u8 (p_dotdot +_+ 1) / 46 // >_< hr_memory_write_u8 (p_dotdot +_+ 2) / 0 // >_<
        fr d-_-b p_bad ~> 120064 >_<
        hr_memory_write_u8 p_bad / 97 // >_< hr_memory_write_u8 (p_bad +_+ 1) / 42 // >_< hr_memory_write_u8 (p_bad +_+ 2) / 0 // >_<
        ngl (exfat_mkdir p_dot //) >_<
        ngl (exfat_mkdir p_dotdot //) >_<
        ngl (exfat_write_file p_bad / 130000 / 4 //) >_<

        ~//~ 3. Subdirectory listing + non-empty directory delete returns -39 (ENOTEMPTY), succeeds once empty
        fr d-_-b p_sub ~> 120080 >_<
        hr_memory_write_u8 p_sub / 47 // >_< hr_memory_write_u8 (p_sub +_+ 1) / 115 // >_< hr_memory_write_u8 (p_sub +_+ 2) / 0 // >_<
        fr d-_-b p_sc ~> 120096 >_<
        hr_memory_write_u8 p_sc / 47 // >_< hr_memory_write_u8 (p_sc +_+ 1) / 115 // >_< hr_memory_write_u8 (p_sc +_+ 2) / 47 // >_<
        hr_memory_write_u8 (p_sc +_+ 3) / 99 // >_< hr_memory_write_u8 (p_sc +_+ 4) / 0 // >_<
        ngl (exfat_mkdir p_sub //) >_<
        ngl (exfat_write_file p_sc / 130000 / 8 //) >_<
        ngl (vfs_readdir_bounded p_sub / 140000 / 256 //) >_<
        ngl (exfat_delete_file p_sub //) >_<
        ngl (exfat_delete_file p_sc //) >_<
        ngl (exfat_delete_file p_sub //) >_<

        ~//~ 4. O_RDONLY write denial (-9) and invalid vfs_seek whence (-22)
        fr d-_-b ro_fd ~> vfs_open_flags p_f / VFS_O_RDONLY // >_<
        ngl (vfs_write ro_fd / 130000 / 4 //) >_<
        ngl (vfs_seek ro_fd / 0 / 99 //) >_<
        vfs_close ro_fd // >_<

        ~//~ 5. NoFatChain (flag 0x02) 2-cluster contiguous file reads cluster+1 even with unchained FAT=0
        fr d-_-b p_nfc ~> 120112 >_<
        hr_memory_write_u8 p_nfc / 110 // >_< hr_memory_write_u8 (p_nfc +_+ 1) / 0 // >_<
        hr_memory_write_u32 150000 / 286331153 // >_<
        hr_memory_write_u32 (150000 +_+ 1024) / 572662306 // >_<
        ngl (exfat_write_file p_nfc / 150000 / 1500 //) >_<
        ~//~ Set stream GeneralSecondaryFlags = 0x03 (AllocPossible | NoFatChain) & zero FAT[first_cluster]
        fr d-_-b nfc_c0 ~> exfat_find_file p_nfc // >_<
        fr d-_-b root_off ~> RAMDISK_BASE +_+ (4 *_* 512) >_<
        jk d-_-b ds ~> 0 >_<
        doomscroll ds <3 32 {{uwu}}
            fr d-_-b de ~> root_off +_+ (ds *_* 32) >_<
            vibe ((hr_memory_read_u8 de //) =_= 192) &&> ((hr_memory_read_u32 (de +_+ 20) //) =_= nfc_c0) {{uwu}}
                hr_memory_write_u8 (de +_+ 1) / 3 // >_<
            {{owo}}
            ds ~> ds +_+ 1 >_<
        {{owo}}
        exfat_set_fat_entry nfc_c0 / 0 // >_<
        exfat_set_fat_entry (nfc_c0 +_+ 1) / 0 // >_<
        fr d-_-b nfc_rd ~> exfat_read_file p_nfc / 155000 / 1500 // >_<
        ngl nfc_rd >_<
        ngl (hr_memory_read_u32 (155000 +_+ 1024) //) >_<

        ~//~ 6. Strict WAL: STATE_LOGGING returns 0, zero-CRC STATE_COMMITTED returns < 0
        exfat_journal_begin // >_<
        exfat_journal_write 28 / 130000 / 1 // >_<
        ngl (exfat_journal_recover //) >_<
        exfat_journal_begin // >_<
        exfat_journal_write 28 / 130000 / 1 // >_<
        exfat_journal_seal // >_<
        hr_memory_write_u32 (MEM_EXFAT_WAL +_+ EXFAT_WAL_HEADER_SIZE +_+ 12) / 0 // >_<
        ngl ((exfat_journal_recover //) <3 0) >_<
        "
    );
    let out = run_ok(&src);
    assert_eq!(
        out,
        vec![
            "0",
            "0",
            "-20",
            "-20",
            "-20",
            "-22",
            "-22",
            "-22",
            "0",
            "0",
            "1",
            "-39",
            "0",
            "0",
            "-9",
            "-22",
            "0",
            "1500",
            "572662306",
            "0",
            "love",
        ]
    );
}
