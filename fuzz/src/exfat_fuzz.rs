//! Coverage-guided `LibAFL` fuzzing harness driving HR-OS's real `exfat_drv`
//! (`ExfatDriver`, `BlockDevice`, `split_safe_exfat_path`, checksum & name-hash
//! primitives) directly over in-memory sector images with zero shadow parsers.

use libafl::{
    corpus::{Corpus, InMemoryCorpus},
    events::SimpleEventManager,
    executors::{ExitKind, InProcessExecutor},
    feedbacks::{CrashFeedback, MaxMapFeedback},
    fuzzer::{Evaluator, Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    monitors::NopMonitor,
    mutators::{havoc_mutations, HavocScheduledMutator},
    schedulers::QueueScheduler,
    stages::StdMutationalStage,
    state::{HasCorpus, HasExecutions, HasSolutions, StdState},
};
use libafl_bolts::{rands::StdRand, tuples::tuple_list};

use crate::{
    count_covered_edges,
    exfat_drv::{
        compute_entry_set_checksum, compute_name_hash, split_safe_exfat_path, BlockDevice,
        ExfatDriver, DIR_ENTRY_BYTES, ERR_EINVAL, SECTOR_BYTES,
    },
    inprocess_fuzzer_lock, CoverageBuffer, FuzzRunStats, SoftwareEdgeRecorder,
};

const MAX_EXFAT_FUZZ_IMAGE_BYTES: usize = 128 * 1024;
const MAX_EXFAT_READ_BYTES: usize = 32 * 1024;
const MAX_ENTRIES_PER_DIR_SCAN: usize = 8;
const EXFAT_OEM_NAME: [u8; 8] = *b"EXFAT   ";
const EXFAT_FIRST_DATA_CLUSTER: u32 = 2;
const EXFAT_FAT_EOC: u32 = 0xFFFF_FFFF;
const EXFAT_ENTRY_BITMAP: u8 = 0x81;
const EXFAT_ENTRY_UPCASE: u8 = 0x82;
const EXFAT_ENTRY_VOL_LABEL: u8 = 0x83;
const EXFAT_MAX_NAME_UTF16_UNITS: usize = 255;

const LOC_EXFAT_TOO_LARGE: u16 = 0x1001;
const LOC_EXFAT_PATH_OK: u16 = 0x1002;
const LOC_EXFAT_PATH_ERR: u16 = 0x1003;
const LOC_EXFAT_MOUNT_OK: u16 = 0x1010;
const LOC_EXFAT_MOUNT_ERR: u16 = 0x1011;
const LOC_EXFAT_ROOT_READDIR_OK: u16 = 0x1020;
const LOC_EXFAT_ROOT_READDIR_ERR: u16 = 0x1021;
const LOC_EXFAT_ENTRY_DIR: u16 = 0x1022;
const LOC_EXFAT_ENTRY_FILE: u16 = 0x1023;
const LOC_EXFAT_ENTRY_LONG_NAME: u16 = 0x1024;
const LOC_EXFAT_STAT_OK: u16 = 0x1025;
const LOC_EXFAT_STAT_ERR: u16 = 0x1026;
const LOC_EXFAT_READ_OK: u16 = 0x1027;
const LOC_EXFAT_READ_ERR: u16 = 0x1028;
const LOC_EXFAT_SUBDIR_OK: u16 = 0x1029;
const LOC_EXFAT_SUBDIR_ERR: u16 = 0x102A;
const LOC_EXFAT_WRITE_OK: u16 = 0x1030;
const LOC_EXFAT_WRITE_ERR: u16 = 0x1031;
const LOC_EXFAT_MKDIR_OK: u16 = 0x1032;
const LOC_EXFAT_MKDIR_ERR: u16 = 0x1033;
const LOC_EXFAT_RENAME_OK: u16 = 0x1034;
const LOC_EXFAT_RENAME_ERR: u16 = 0x1035;
const LOC_EXFAT_DELETE_OK: u16 = 0x1036;
const LOC_EXFAT_DELETE_ERR: u16 = 0x1037;

/// Bounds-checked in-memory sector device implementing HR-OS's real [`BlockDevice`] trait.
#[derive(Debug, Clone)]
pub struct MemBlockDevice {
    pub data: Vec<u8>,
    pub flushes: usize,
}

impl MemBlockDevice {
    /// Wraps `raw` into a sector-aligned block image (zero-padding a trailing partial sector).
    #[must_use]
    pub fn from_fuzzed_bytes(raw: &[u8]) -> Self {
        if raw.is_empty() {
            return Self {
                data: Vec::new(),
                flushes: 0,
            };
        }
        let sectors = raw.len().div_ceil(SECTOR_BYTES);
        let mut data = vec![0u8; sectors * SECTOR_BYTES];
        data[..raw.len()].copy_from_slice(raw);
        Self { data, flushes: 0 }
    }
}

impl BlockDevice for MemBlockDevice {
    fn capacity_sectors(&self) -> u64 {
        (self.data.len() / SECTOR_BYTES) as u64
    }

    fn read_sectors(&mut self, lba: u64, dst: &mut [u8]) -> Result<(), i64> {
        if dst.is_empty() || !dst.len().is_multiple_of(SECTOR_BYTES) {
            return Err(ERR_EINVAL);
        }
        let lba_usize = usize::try_from(lba).map_err(|_conv_err| ERR_EINVAL)?;
        let start = lba_usize.checked_mul(SECTOR_BYTES).ok_or(ERR_EINVAL)?;
        let end = start.checked_add(dst.len()).ok_or(ERR_EINVAL)?;
        if end > self.data.len() {
            return Err(ERR_EINVAL);
        }
        dst.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_sectors(&mut self, lba: u64, src: &[u8]) -> Result<(), i64> {
        if src.is_empty() || !src.len().is_multiple_of(SECTOR_BYTES) {
            return Err(ERR_EINVAL);
        }
        let lba_usize = usize::try_from(lba).map_err(|_conv_err| ERR_EINVAL)?;
        let start = lba_usize.checked_mul(SECTOR_BYTES).ok_or(ERR_EINVAL)?;
        let end = start.checked_add(src.len()).ok_or(ERR_EINVAL)?;
        if end > self.data.len() {
            return Err(ERR_EINVAL);
        }
        self.data[start..end].copy_from_slice(src);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), i64> {
        self.flushes = self.flushes.saturating_add(1);
        Ok(())
    }
}

fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn write_u32_le(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}

fn write_u64_le(buf: &mut [u8], off: usize, val: u64) {
    buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

/// Builds a minimal spec-valid blank ExFAT sector image ready for [`ExfatDriver::mount`].
fn format_minimal_exfat_image(
    spc_shift: u8,
    cluster_count: u32,
    num_fats: u8,
    active_fat: u8,
    label: &str,
) -> Vec<u8> {
    let spc = 1usize << spc_shift;
    let bpc = SECTOR_BYTES * spc;
    let fat_offset_sectors: u32 = 24;
    let fat_length_sectors: u32 = 4;
    let heap_offset_sectors: u32 = fat_offset_sectors + u32::from(num_fats) * fat_length_sectors;
    let total_sectors = heap_offset_sectors as usize + (cluster_count as usize) * spc;
    let mut img = vec![0u8; total_sectors * SECTOR_BYTES];

    // Sector 0: ExFAT Volume Boot Record (VBR).
    img[0..3].copy_from_slice(&[0xEB, 0x76, 0x90]);
    img[3..11].copy_from_slice(&EXFAT_OEM_NAME);
    write_u64_le(&mut img, 0x48, total_sectors as u64);
    write_u32_le(&mut img, 0x50, fat_offset_sectors);
    write_u32_le(&mut img, 0x54, fat_length_sectors);
    write_u32_le(&mut img, 0x58, heap_offset_sectors);
    write_u32_le(&mut img, 0x5C, cluster_count);
    write_u32_le(&mut img, 0x60, EXFAT_FIRST_DATA_CLUSTER);
    write_u32_le(&mut img, 0x64, 0x4852_F022);
    write_u16_le(&mut img, 0x68, 0x0100);
    write_u16_le(&mut img, 0x6A, u16::from(active_fat & 1));
    img[0x6C] = 9;
    img[0x6D] = spc_shift;
    img[0x6E] = num_fats;
    img[0x6F] = 0x80;
    img[0x70] = 0xFF;
    write_u16_le(&mut img, 510, 0xAA55);

    // FAT table(s): reserve cluster 2 (root), cluster 3 (bitmap), cluster 4 (upcase).
    for fat_idx in 0..usize::from(num_fats) {
        let fat_base =
            (fat_offset_sectors as usize + fat_idx * fat_length_sectors as usize) * SECTOR_BYTES;
        write_u32_le(&mut img, fat_base, 0xFFFF_FFF8);
        write_u32_le(&mut img, fat_base + 4, EXFAT_FAT_EOC);
        write_u32_le(&mut img, fat_base + 2 * 4, EXFAT_FAT_EOC);
        write_u32_le(&mut img, fat_base + 3 * 4, EXFAT_FAT_EOC);
        write_u32_le(&mut img, fat_base + 4 * 4, EXFAT_FAT_EOC);
    }

    let heap_base = heap_offset_sectors as usize * SECTOR_BYTES;
    let root_off = heap_base;
    let bmp_off = heap_base + bpc;
    let upcase_off = heap_base + 2 * bpc;

    // Cluster 3: Allocation Bitmap (clusters 2, 3, 4 allocated -> bits 0..=2 set).
    let bmp_len = (cluster_count as usize).div_ceil(8);
    img[bmp_off] = 0b0000_0111;

    // Cluster 4: Compressed Up-Case Table mapping ASCII 'a'..='z' -> 'A'..='Z'.
    let mut up_pos = upcase_off;
    write_u16_le(&mut img, up_pos, 0xFFFF);
    write_u16_le(&mut img, up_pos + 2, u16::from(b'a'));
    up_pos += 4;
    for ch in b'A'..=b'Z' {
        write_u16_le(&mut img, up_pos, u16::from(ch));
        up_pos += 2;
    }
    let upcase_len = (up_pos - upcase_off) as u64;

    // Cluster 2: Root directory metadata entries (0x81 bitmap, 0x82 upcase, 0x83 label).
    img[root_off] = EXFAT_ENTRY_BITMAP;
    img[root_off + 1] = active_fat & 1;
    write_u32_le(&mut img, root_off + 20, EXFAT_FIRST_DATA_CLUSTER + 1);
    write_u64_le(&mut img, root_off + 24, bmp_len as u64);

    let e_up = root_off + DIR_ENTRY_BYTES;
    img[e_up] = EXFAT_ENTRY_UPCASE;
    write_u32_le(&mut img, e_up + 20, EXFAT_FIRST_DATA_CLUSTER + 2);
    write_u64_le(&mut img, e_up + 24, upcase_len);

    let e_lbl = root_off + 2 * DIR_ENTRY_BYTES;
    let label_units: Vec<u16> = label.encode_utf16().take(11).collect();
    img[e_lbl] = EXFAT_ENTRY_VOL_LABEL;
    img[e_lbl + 1] = label_units.len() as u8;
    for (idx, &unit) in label_units.iter().enumerate() {
        write_u16_le(&mut img, e_lbl + 2 + idx * 2, unit);
    }

    img
}

/// Builds diverse real ExFAT disk-image seeds populated via HR-OS's own [`ExfatDriver`].
#[must_use]
pub fn build_exfat_seeds() -> Vec<Vec<u8>> {
    // Seed 1: 512 B cluster image with regular file + zero-byte file populated by real ExfatDriver.
    let blank_512 = format_minimal_exfat_image(0, 32, 1, 0, "HRSEED1");
    let mut drv1 = ExfatDriver::mount(MemBlockDevice {
        data: blank_512,
        flushes: 0,
    })
    .expect("seed 1 blank ExFAT image must mount in real ExfatDriver");
    drv1.write_file("KERNEL.ELF", b"\x7fELF_HR_OS_SEED_PAYLOAD_0123456789")
        .expect("seed 1 write KERNEL.ELF");
    drv1.write_file("empty.txt", b"")
        .expect("seed 1 write empty.txt");
    let seed_basic = drv1.block_device().data.clone();

    // Seed 2: 1024 B cluster image with nested dirs, multi-chunk UTF-16 long filename, and Unicode.
    let blank_1k = format_minimal_exfat_image(1, 32, 1, 0, "HRSEED2");
    let mut drv2 = ExfatDriver::mount(MemBlockDevice {
        data: blank_1k,
        flushes: 0,
    })
    .expect("seed 2 blank ExFAT image must mount in real ExfatDriver");
    drv2.mkdir("projects").expect("seed 2 mkdir projects");
    drv2.mkdir("projects/sub")
        .expect("seed 2 mkdir projects/sub");
    drv2.write_file(
        "projects/sub/hr_os_userspace_exfat_long_name_über_v1.hr",
        b"cook main || ~> d-_-b {uwu} cooked 42 >_< {owo}\n",
    )
    .expect("seed 2 write long file");
    let seed_nested = drv2.block_device().data.clone();

    // Seed 3: 2-FAT active_fat=1 512 B cluster image with multi-cluster file + rename history.
    let blank_dual = format_minimal_exfat_image(0, 32, 2, 1, "HRDUAL");
    let mut drv3 = ExfatDriver::mount(MemBlockDevice {
        data: blank_dual,
        flushes: 0,
    })
    .expect("seed 3 dual-FAT ExFAT image must mount in real ExfatDriver");
    let multi_cluster_payload: Vec<u8> = (0..1300usize)
        .map(|i| (i.wrapping_mul(17) & 0xFF) as u8)
        .collect();
    drv3.write_file("blob.bin", &multi_cluster_payload)
        .expect("seed 3 write multi-cluster blob");
    drv3.rename("blob.bin", "moved_blob.bin")
        .expect("seed 3 rename blob");
    let seed_dual_fat = drv3.block_device().data.clone();

    // Seed 4: Minimal 512-byte VBR-only truncated sector to exercise mount rejection paths early.
    let seed_vbr_only = seed_basic[..SECTOR_BYTES].to_vec();

    vec![seed_basic, seed_nested, seed_dual_fat, seed_vbr_only]
}

fn check_split_path_invariants(raw_path: &str, cov: &mut SoftwareEdgeRecorder) -> bool {
    match split_safe_exfat_path(raw_path) {
        Ok(parts) => {
            cov.record_loc(LOC_EXFAT_PATH_OK);
            cov.record_bucket(0x1040, parts.len().min(16));
            for seg in parts {
                if seg.is_empty()
                    || seg == "."
                    || seg == ".."
                    || seg.ends_with(' ')
                    || seg.ends_with('.')
                    || seg.contains('/')
                    || seg.contains('\\')
                    || seg.contains('\0')
                {
                    return false;
                }
                let utf16_len: usize = seg.chars().map(char::len_utf16).sum();
                if utf16_len == 0 || utf16_len > EXFAT_MAX_NAME_UTF16_UNITS {
                    return false;
                }
            }
            true
        }
        Err(rc) => {
            cov.record_loc(LOC_EXFAT_PATH_ERR);
            cov.record_bucket(0x1050, rc.unsigned_abs() as usize);
            true
        }
    }
}

fn check_driver_invariants(drv: &ExfatDriver<MemBlockDevice>) -> bool {
    let geom = drv.geometry();
    geom.bytes_per_sector == SECTOR_BYTES
        && geom.bytes_per_cluster >= SECTOR_BYTES
        && geom.bytes_per_cluster.is_multiple_of(SECTOR_BYTES)
        && drv.free_clusters() <= geom.cluster_count
}

fn exercise_mounted_exfat_driver(
    drv: &mut ExfatDriver<MemBlockDevice>,
    fuzz_bytes: &[u8],
    cov: &mut SoftwareEdgeRecorder,
) -> ExitKind {
    if !check_driver_invariants(drv) {
        eprintln!("exfat invariant violation immediately after mount");
        return ExitKind::Crash;
    }

    match drv.readdir("/") {
        Ok(entries) => {
            cov.record_loc(LOC_EXFAT_ROOT_READDIR_OK);
            cov.record_bucket(0x1060, entries.len().min(32));
            for entry in entries.iter().take(MAX_ENTRIES_PER_DIR_SCAN) {
                let utf16_len = entry.name.encode_utf16().count();
                if utf16_len > 15 {
                    cov.record_loc(LOC_EXFAT_ENTRY_LONG_NAME);
                }
                let stat_entry = match drv.stat(&entry.name) {
                    Ok(st) => {
                        cov.record_loc(LOC_EXFAT_STAT_OK);
                        cov.record_bucket(0x1070, usize::from(st.secondary_count));
                        Some(st)
                    }
                    Err(rc) => {
                        cov.record_loc(LOC_EXFAT_STAT_ERR);
                        cov.record_bucket(0x1078, rc.unsigned_abs() as usize);
                        None
                    }
                };
                if entry.is_dir() {
                    cov.record_loc(LOC_EXFAT_ENTRY_DIR);
                    match drv.readdir(&entry.name) {
                        Ok(children) => {
                            cov.record_loc(LOC_EXFAT_SUBDIR_OK);
                            cov.record_bucket(0x1080, children.len().min(16));
                            for child in children.iter().take(4) {
                                let child_path = format!("{}/{}", entry.name, child.name);
                                if !child.is_dir() {
                                    let child_stat_size = match drv.stat(&child_path) {
                                        Ok(st) => Some(st.size),
                                        Err(rc) => {
                                            cov.record_bucket(0x1084, rc.unsigned_abs() as usize);
                                            None
                                        }
                                    };
                                    match drv.read_file(&child_path, MAX_EXFAT_READ_BYTES) {
                                        Ok(body) => {
                                            cov.record_loc(LOC_EXFAT_READ_OK);
                                            if let Some(expected_size) = child_stat_size {
                                                if body.len() as u64 != expected_size {
                                                    eprintln!(
                                                        "exfat child read_file len mismatch: got {} expected {}",
                                                        body.len(),
                                                        expected_size
                                                    );
                                                    return ExitKind::Crash;
                                                }
                                            }
                                        }
                                        Err(rc) => {
                                            cov.record_loc(LOC_EXFAT_READ_ERR);
                                            cov.record_bucket(0x1088, rc.unsigned_abs() as usize);
                                        }
                                    }
                                }
                            }
                        }
                        Err(rc) => {
                            cov.record_loc(LOC_EXFAT_SUBDIR_ERR);
                            cov.record_bucket(0x1090, rc.unsigned_abs() as usize);
                        }
                    }
                } else {
                    cov.record_loc(LOC_EXFAT_ENTRY_FILE);
                    match drv.read_file(&entry.name, MAX_EXFAT_READ_BYTES) {
                        Ok(body) => {
                            cov.record_loc(LOC_EXFAT_READ_OK);
                            cov.record_bucket(0x1098, body.len().min(64));
                            if let Some(st) = &stat_entry {
                                if body.len() as u64 != st.size {
                                    eprintln!(
                                        "exfat read_file len mismatch on {:?}: got {} expected {}",
                                        entry.name,
                                        body.len(),
                                        st.size
                                    );
                                    return ExitKind::Crash;
                                }
                            }
                        }
                        Err(rc) => {
                            cov.record_loc(LOC_EXFAT_READ_ERR);
                            cov.record_bucket(0x10A0, rc.unsigned_abs() as usize);
                        }
                    }
                }
            }
        }
        Err(rc) => {
            cov.record_loc(LOC_EXFAT_ROOT_READDIR_ERR);
            cov.record_bucket(0x10A8, rc.unsigned_abs() as usize);
        }
    }

    // Exercise mutating driver operations (`mkdir`, `write_file`, `rename`, `delete`) deterministically.
    let selector = match fuzz_bytes.first() {
        Some(&b) => b,
        None => 0,
    };
    let payload_len = match fuzz_bytes.get(1) {
        Some(&b) => usize::from(b) % 96,
        None => 0,
    };
    let payload = &fuzz_bytes[..payload_len.min(fuzz_bytes.len())];

    match drv.mkdir("fuzz_dir") {
        Ok(()) => cov.record_loc(LOC_EXFAT_MKDIR_OK),
        Err(rc) => {
            cov.record_loc(LOC_EXFAT_MKDIR_ERR);
            cov.record_bucket(0x10B0, rc.unsigned_abs() as usize);
        }
    }
    if !check_driver_invariants(drv) {
        return ExitKind::Crash;
    }

    let target_name = if (selector & 1) == 0 {
        "fuzz_tmp.bin"
    } else {
        "fuzz_dir/fuzz_nested_long_filename_entry_01.bin"
    };
    match drv.write_file(target_name, payload) {
        Ok(written) => {
            cov.record_loc(LOC_EXFAT_WRITE_OK);
            if written != payload.len() {
                eprintln!(
                    "exfat write_file returned {written} for {} byte payload",
                    payload.len()
                );
                return ExitKind::Crash;
            }
            let renamed = if (selector & 1) == 0 {
                "fuzz_renamed.bin"
            } else {
                "fuzz_dir/fuzz_renamed.bin"
            };
            match drv.rename(target_name, renamed) {
                Ok(()) => {
                    cov.record_loc(LOC_EXFAT_RENAME_OK);
                    match drv.delete(renamed) {
                        Ok(()) => cov.record_loc(LOC_EXFAT_DELETE_OK),
                        Err(rc) => {
                            cov.record_loc(LOC_EXFAT_DELETE_ERR);
                            cov.record_bucket(0x10B8, rc.unsigned_abs() as usize);
                        }
                    }
                }
                Err(rc) => {
                    cov.record_loc(LOC_EXFAT_RENAME_ERR);
                    cov.record_bucket(0x10C0, rc.unsigned_abs() as usize);
                }
            }
        }
        Err(rc) => {
            cov.record_loc(LOC_EXFAT_WRITE_ERR);
            cov.record_bucket(0x10C8, rc.unsigned_abs() as usize);
        }
    }
    if !check_driver_invariants(drv) {
        return ExitKind::Crash;
    }

    ExitKind::Ok
}

/// Drives one fuzzed byte slice directly through HR-OS's real `exfat_drv` primitives and driver.
pub fn drive_exfat_input(bytes: &[u8], cov: &mut SoftwareEdgeRecorder) -> ExitKind {
    if bytes.len() > MAX_EXFAT_FUZZ_IMAGE_BYTES {
        cov.record_loc(LOC_EXFAT_TOO_LARGE);
        return ExitKind::Ok;
    }

    // 1. Exercise real path validator (`split_safe_exfat_path`) on bounded UTF-8 prefix.
    let path_slice = &bytes[..bytes.len().min(320)];
    let path_str = String::from_utf8_lossy(path_slice);
    if !check_split_path_invariants(&path_str, cov) {
        eprintln!("exfat split_safe_exfat_path invariant failure on {path_str:?}");
        return ExitKind::Crash;
    }

    // 2. Exercise real checksum & name-hash helpers and verify determinism.
    let csum_slice = &bytes[..bytes.len().min(608)];
    let csum_a = compute_entry_set_checksum(csum_slice);
    let csum_b = compute_entry_set_checksum(csum_slice);
    if csum_a != csum_b {
        return ExitKind::Crash;
    }
    let utf16_units: Vec<u16> = path_str.encode_utf16().take(64).collect();
    let hash_a = compute_name_hash(&utf16_units, &[]);
    let hash_b = compute_name_hash(&utf16_units, &[]);
    if hash_a != hash_b {
        return ExitKind::Crash;
    }

    // 3. Mount and exercise the REAL HR-OS `ExfatDriver` on the fuzzed disk image.
    let dev = MemBlockDevice::from_fuzzed_bytes(bytes);
    match ExfatDriver::mount(dev) {
        Ok(mut drv) => {
            cov.record_loc(LOC_EXFAT_MOUNT_OK);
            cov.record_bucket(0x1014, drv.geometry().bytes_per_cluster / SECTOR_BYTES);
            cov.record_bucket(0x1018, usize::from(drv.geometry().num_fats));
            exercise_mounted_exfat_driver(&mut drv, bytes, cov)
        }
        Err(rc) => {
            cov.record_loc(LOC_EXFAT_MOUNT_ERR);
            cov.record_bucket(0x101C, rc.unsigned_abs() as usize);
            ExitKind::Ok
        }
    }
}

/// Runs the in-process `LibAFL` coverage-guided fuzzer against HR-OS's real `ExfatDriver`.
pub fn run_exfat_fuzzer(iterations: usize, rng_seed: u64) -> Result<FuzzRunStats, libafl::Error> {
    let _fuzzer_guard = inprocess_fuzzer_lock()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cov_buf = CoverageBuffer::new();
    let observer = unsafe { cov_buf.make_observer("edges") };
    let mut feedback = MaxMapFeedback::new(&observer);
    let mut objective = CrashFeedback::new();

    let mut state = StdState::new(
        StdRand::with_seed(rng_seed),
        InMemoryCorpus::<BytesInput>::new(),
        InMemoryCorpus::<BytesInput>::new(),
        &mut feedback,
        &mut objective,
    )?;
    let mut mgr = SimpleEventManager::new(NopMonitor::new());
    let mut fuzzer = StdFuzzer::new(QueueScheduler::new(), feedback, objective);

    let mut harness = |input: &BytesInput| {
        let mut recorder = cov_buf.recorder();
        let target = input.target_bytes();
        drive_exfat_input(&target, &mut recorder)
    };
    let mut executor = InProcessExecutor::builder()
        .crashdump(false)
        .harness(&mut harness)
        .observers(tuple_list!(observer))
        .fuzzer(&mut fuzzer)
        .state(&mut state)
        .event_mgr(&mut mgr)
        .build()?;

    let seeds = build_exfat_seeds();
    let seed_count = seeds.len();
    for seed in seeds {
        fuzzer.add_input(&mut state, &mut executor, &mut mgr, BytesInput::new(seed))?;
    }

    let max_stage_iters = core::num::NonZeroUsize::new(8).expect("non-zero stage iters");
    let mut stages = tuple_list!(StdMutationalStage::with_max_iterations(
        HavocScheduledMutator::new(havoc_mutations()),
        max_stage_iters,
    ));
    for _ in 0..iterations {
        fuzzer.fuzz_one(&mut stages, &mut executor, &mut state, &mut mgr)?;
    }

    Ok(FuzzRunStats {
        seed_count,
        rounds: iterations,
        executions: *state.executions(),
        corpus_size: state.corpus().count(),
        covered_edges: count_covered_edges(&state),
        objectives: state.solutions().count(),
        differential_checks: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exfat_drv::{ERR_IO, EXFAT_ATTR_DIRECTORY};

    #[test]
    fn test_real_exfat_driver_seed_mount_roundtrip_and_rejection() {
        let seeds = build_exfat_seeds();
        assert_eq!(seeds.len(), 4);

        // Seed 1 mounts cleanly and preserves KERNEL.ELF & empty.txt through real ExfatDriver.
        let mut drv1 = ExfatDriver::mount(MemBlockDevice::from_fuzzed_bytes(&seeds[0]))
            .expect("seed 1 must mount in real ExfatDriver");
        assert_eq!(drv1.geometry().volume_label, "HRSEED1");
        let kernel_data = drv1
            .read_file("KERNEL.ELF", MAX_EXFAT_READ_BYTES)
            .expect("read KERNEL.ELF");
        assert_eq!(kernel_data, b"\x7fELF_HR_OS_SEED_PAYLOAD_0123456789");
        assert_eq!(
            drv1.read_file("empty.txt", MAX_EXFAT_READ_BYTES)
                .expect("read empty.txt"),
            Vec::<u8>::new()
        );

        // Seed 2 mounts cleanly and resolves nested directory + long UTF-16 filename.
        let mut drv2 = ExfatDriver::mount(MemBlockDevice::from_fuzzed_bytes(&seeds[1]))
            .expect("seed 2 must mount in real ExfatDriver");
        let proj = drv2.stat("projects").expect("stat projects");
        assert_ne!(proj.attrs & EXFAT_ATTR_DIRECTORY, 0);
        let nested_data = drv2
            .read_file(
                "projects/sub/hr_os_userspace_exfat_long_name_über_v1.hr",
                MAX_EXFAT_READ_BYTES,
            )
            .expect("read long nested file");
        assert_eq!(
            nested_data,
            b"cook main || ~> d-_-b {uwu} cooked 42 >_< {owo}\n"
        );

        // Seed 3 dual-FAT image mounts cleanly with active_fat = 1 and reads renamed blob.
        let mut drv3 = ExfatDriver::mount(MemBlockDevice::from_fuzzed_bytes(&seeds[2]))
            .expect("seed 3 dual-FAT must mount in real ExfatDriver");
        assert_eq!(drv3.geometry().num_fats, 2);
        assert_eq!(drv3.geometry().active_fat, 1);
        assert_eq!(
            drv3.read_file("moved_blob.bin", MAX_EXFAT_READ_BYTES)
                .expect("read moved_blob.bin")
                .len(),
            1300
        );

        // Mutated VBR boot signature must fail real ExfatDriver::mount with ERR_EINVAL.
        let mut bad_sig = seeds[0].clone();
        bad_sig[510] = 0x00;
        assert_eq!(
            ExfatDriver::mount(MemBlockDevice::from_fuzzed_bytes(&bad_sig)).err(),
            Some(ERR_EINVAL)
        );

        // Truncated VBR-only seed must fail mount with ERR_EINVAL.
        assert_eq!(
            ExfatDriver::mount(MemBlockDevice::from_fuzzed_bytes(&seeds[3])).err(),
            Some(ERR_EINVAL)
        );

        // Corrupt bitmap length inside root directory must fail mount with ERR_IO (no OOM).
        let mut bad_bmp = seeds[0].clone();
        let root_off = (drv1.geometry().heap_offset_sectors as usize) * SECTOR_BYTES;
        write_u64_le(&mut bad_bmp, root_off + 24, u64::MAX);
        assert_eq!(
            ExfatDriver::mount(MemBlockDevice::from_fuzzed_bytes(&bad_bmp)).err(),
            Some(ERR_IO)
        );

        // Path traversal rejection in real split_safe_exfat_path.
        assert_eq!(split_safe_exfat_path("../escape.hr"), Err(ERR_EINVAL));
        assert_eq!(split_safe_exfat_path("dir/bad\0name"), Err(ERR_EINVAL));
    }

    #[test]
    fn test_libafl_exfat_havoc_corpus_growth_350_iters() {
        let stats = run_exfat_fuzzer(350, 0xE8FA_7001).expect("ExFAT LibAFL fuzzer must succeed");
        assert!(
            stats.corpus_size > stats.seed_count,
            "expected ExFAT corpus growth above {} seeds, got {}",
            stats.seed_count,
            stats.corpus_size
        );
        assert!(stats.covered_edges > 0, "expected non-zero covered edges");
        assert_eq!(stats.objectives, 0, "expected zero ExFAT crash objectives");
    }
}
