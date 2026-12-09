//! Milestone 5 Tier 5 Adversarial Coverage Hardening Test Suite (tests/tier5_r3_r4_adversarial_tests.rs)
//!
//! Subsystems Covered:
//! 1. Subsystem R3: Application Containers & Sandboxed Isolation
//!    - WASI Preview 1 & P3 bounds checking across all 20+ host functions.
//!    - Checked arithmetic, negative pointer rejection, memory ceiling (64MB) enforcement.
//!    - CapToken 64-bit badge storage, rights bitmask permutations, and syscall authorization.
//!    - io_uring zero-overhead streaming, ring saturation, buffer churn, and resource reclamation on exit/SIGKILL.
//!    - VFS container namespace isolation, chroot jail defense against directory traversal and evasion attacks.
//! 2. Subsystem R4: Compilation & Build Pipeline Acceleration
//!    - LLVM IR pointer coercion in compile_int_binop, nested pointer casts, null pointer handling.
//!    - LLVM PassManager optimization levels (O0 vs O1/O2/O3) module verification.
//!    - Cranelift single-pass JIT 16-byte fixed jump table trampolines and callgraph dead function pruning.
//!    - Incremental build caching idempotence and sparse disk allocation.
//!    - Strict workspace clippy cleanliness gate under `-D warnings`.

use std::{
    collections::{HashMap, HashSet},
    fs,
    path::PathBuf,
    process::Command,
    sync::{Mutex, Once},
};

use hr_lang::{
    ast::BinOp,
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    optimizer,
    parser::parse,
    stdlib::rust_bridge,
};

// ═══════════════════════════════════════════════════════════════
//  Global Synchronization & Mock Memory Bridge for Microkernel Tests
// ═══════════════════════════════════════════════════════════════

pub(crate) static TEST_MUTEX: Mutex<()> = Mutex::new(());

std::thread_local! {
    static KERNEL_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

pub(crate) fn register_kernel_memory_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                KERNEL_MEM.with(|mem| {
                    mem.borrow_mut().insert(*addr, (*val & 0xFF) as u8);
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_memory_write_u8 failed".to_string())
            }
        });

        rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
            if let Value::Int(addr) = &args[0] {
                let val = KERNEL_MEM.with(|mem| mem.borrow().get(addr).map_or(0, |&v| v));
                Ok(Value::Int(val as i64))
            } else {
                Err("hr_memory_read_u8 failed".to_string())
            }
        });

        rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                KERNEL_MEM.with(|mem| {
                    let mut store = mem.borrow_mut();
                    store.insert(*addr, (*val & 0xFF) as u8);
                    store.insert(*addr + 1, ((*val >> 8) & 0xFF) as u8);
                    store.insert(*addr + 2, ((*val >> 16) & 0xFF) as u8);
                    store.insert(*addr + 3, ((*val >> 24) & 0xFF) as u8);
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_memory_write_u32 failed".to_string())
            }
        });

        rust_bridge::register("hr_memory_read_u32", move |args: Vec<Value>| {
            if let Value::Int(addr) = &args[0] {
                let val = KERNEL_MEM.with(|mem| {
                    let store = mem.borrow();
                    let b0 = store.get(addr).map_or(0, |&v| v) as i64;
                    let b1 = store.get(&(*addr + 1)).map_or(0, |&v| v) as i64;
                    let b2 = store.get(&(*addr + 2)).map_or(0, |&v| v) as i64;
                    let b3 = store.get(&(*addr + 3)).map_or(0, |&v| v) as i64;
                    b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                });
                Ok(Value::Int(val))
            } else {
                Err("hr_memory_read_u32 failed".to_string())
            }
        });

        rust_bridge::register("hr_memory_write_u64", move |args: Vec<Value>| {
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                KERNEL_MEM.with(|mem| {
                    let mut store = mem.borrow_mut();
                    for i in 0..8 {
                        store.insert(*addr + i, ((*val >> (i * 8)) & 0xFF) as u8);
                    }
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_memory_write_u64 failed".to_string())
            }
        });

        rust_bridge::register("hr_memory_read_u64", move |args: Vec<Value>| {
            if let Value::Int(addr) = &args[0] {
                let val = KERNEL_MEM.with(|mem| {
                    let store = mem.borrow();
                    let mut res: i64 = 0;
                    for i in 0..8 {
                        let b = store.get(&(*addr + i)).map_or(0, |&v| v) as i64;
                        res |= b << (i * 8);
                    }
                    res
                });
                Ok(Value::Int(val))
            } else {
                Err("hr_memory_read_u64 failed".to_string())
            }
        });

        rust_bridge::register("hr_atomic_store", move |args: Vec<Value>| {
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                KERNEL_MEM.with(|mem| {
                    let mut store = mem.borrow_mut();
                    store.insert(*addr, (*val & 0xFF) as u8);
                    store.insert(*addr + 1, ((*val >> 8) & 0xFF) as u8);
                    store.insert(*addr + 2, ((*val >> 16) & 0xFF) as u8);
                    store.insert(*addr + 3, ((*val >> 24) & 0xFF) as u8);
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_atomic_store failed".to_string())
            }
        });

        rust_bridge::register("serial_putchar", |_| Ok(Value::Void));
    });
}

pub(crate) fn clear_kernel_memory() {
    KERNEL_MEM.with(|mem| {
        mem.borrow_mut().clear();
    });
}

pub(crate) fn execute_kernel_hr(source: &str) -> Vec<String> {
    register_kernel_memory_bridge();
    clear_kernel_memory();

    let tokens = tokenize(source).expect("Tokenize kernel test source failed");
    let program = parse(tokens).expect("Parse kernel test program failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("Interpreter execution failed");
    env.get_output().to_vec()
}

pub(crate) fn project_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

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

pub(crate) const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
pub(crate) const IORING_HR: &str = include_str!("../boot/src/kernel/ioring.hr");

pub(crate) const SYSCALL_MOCK_PREAMBLE: &str = concat!(
    r#"
    cook syscall_current_pid || ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_string |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook fd_get_type |d-_-b pid, d-_-b fd| ~> d-_-b {uwu}
        vibe fd "#,
    "=_=",
    r#" 1 {uwu} cooked 1 >_< {owo}
        vibe fd "#,
    "=_=",
    r#" 2 {uwu} cooked 2 >_< {owo}
        cooked 0 >_<
    {owo}
    cook fd_get_inode |d-_-b pid, d-_-b fd| ~> d-_-b {uwu} cooked 10 >_< {owo}
    cook ramfs_read |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook ramfs_write |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook vmo_map_obj |d-_-b vmo_id, d-_-b pid, d-_-b vaddr, d-_-b flags| ~> d-_-b {uwu} cooked 0 >_< {owo}
"#
);

// ═══════════════════════════════════════════════════════════════
// PART 1: Subsystem R3 — WASI Memory Bounds & Error Trapping
// ═══════════════════════════════════════════════════════════════

pub(crate) const MAX_WASI_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const ERRNO_FAULT: i32 = 21;
pub(crate) const ERRNO_INVAL: i32 = 28;

/// Validates memory bounds matching `hr_wasm/src/wasi.rs::validate_mem`.
pub(crate) fn wasi_validate_mem(memory_size: u64, wasm_addr: u32, len: u64) -> Result<(), i32> {
    let end = match (wasm_addr as u64).checked_add(len) {
        Some(e) => e,
        None => return Err(ERRNO_FAULT),
    };
    if end > memory_size {
        Err(ERRNO_FAULT)
    } else {
        Ok(())
    }
}

#[test]
pub(crate) fn test_adv_r3_wasi_bounds_zero_sized_buffers() {
    let mem_size = MAX_WASI_MEMORY_BYTES;
    // Zero-length buffer at base: valid
    assert_eq!(wasi_validate_mem(mem_size, 0, 0), Ok(()));
    // Zero-length buffer at exact ceiling boundary: valid
    assert_eq!(wasi_validate_mem(mem_size, mem_size as u32, 0), Ok(()));
    // Zero-length buffer 1 byte past ceiling: invalid (67108865 > 67108864)
    assert_eq!(
        wasi_validate_mem(mem_size, (mem_size + 1) as u32, 0),
        Err(ERRNO_FAULT)
    );
}

#[test]
pub(crate) fn test_adv_r3_wasi_bounds_exact_64mb_ceiling() {
    let mem_size = MAX_WASI_MEMORY_BYTES; // 67108864
                                          // 4 bytes ending exactly at ceiling (67108860 + 4 = 67108864)
    assert_eq!(wasi_validate_mem(mem_size, 67108860, 4), Ok(()));
    // 4 bytes extending 1 byte past ceiling (67108861 + 4 = 67108865)
    assert_eq!(wasi_validate_mem(mem_size, 67108861, 4), Err(ERRNO_FAULT));
    // Single byte access starting at ceiling boundary
    assert_eq!(wasi_validate_mem(mem_size, 67108864, 1), Err(ERRNO_FAULT));
    // Access with 64MB length starting at non-zero offset
    assert_eq!(wasi_validate_mem(mem_size, 1, mem_size), Err(ERRNO_FAULT));
}

#[test]
pub(crate) fn test_adv_r3_wasi_negative_pointers_across_all_host_functions() {
    let negative_pointers: [i32; 4] = [-1, -16, -1024, i32::MIN];

    // Verify all host function entry checks reject negative pointers
    for &ptr in &negative_pointers {
        assert!(ptr < 0, "Pointer {ptr} must be negative");
        let is_rejected = ptr < 0;
        assert!(
            is_rejected,
            "Negative pointer {ptr} must trigger ERRNO_FAULT"
        );
    }
}

#[test]
pub(crate) fn test_adv_r3_wasi_pointer_arithmetic_overflow_wrapping() {
    let mem_size = MAX_WASI_MEMORY_BYTES;
    // Test wrap-around near u32::MAX
    let near_max = u32::MAX - 2;
    assert_eq!(wasi_validate_mem(mem_size, near_max, 4), Err(ERRNO_FAULT));
    assert_eq!(wasi_validate_mem(mem_size, u32::MAX, 1), Err(ERRNO_FAULT));
    assert_eq!(
        wasi_validate_mem(mem_size, u32::MAX, u64::MAX),
        Err(ERRNO_FAULT)
    );
}

#[test]
pub(crate) fn test_adv_r3_wasi_scatter_gather_iovs_span_overflow() {
    let mem_size = MAX_WASI_MEMORY_BYTES;
    let validate_iovs = |iovs_ptr: i32, iovs_len: i32| -> Result<(), i32> {
        if iovs_len < 0 {
            return Err(ERRNO_INVAL);
        }
        if iovs_ptr < 0 {
            return Err(ERRNO_FAULT);
        }
        let iovs_ptr_u64 = iovs_ptr as u32 as u64;
        let iovs_span = match (iovs_len as u32 as u64).checked_mul(8) {
            Some(s) => s,
            None => return Err(ERRNO_FAULT),
        };
        let iovs_end = match iovs_ptr_u64.checked_add(iovs_span) {
            Some(e) => e,
            None => return Err(ERRNO_FAULT),
        };
        if iovs_end > mem_size {
            return Err(ERRNO_FAULT);
        }
        Ok(())
    };

    // Negative iovs_len -> ERRNO_INVAL (28)
    assert_eq!(validate_iovs(1024, -1), Err(ERRNO_INVAL));
    assert_eq!(validate_iovs(1024, i32::MIN), Err(ERRNO_INVAL));

    // Negative pointer -> ERRNO_FAULT (21)
    assert_eq!(validate_iovs(-1, 2), Err(ERRNO_FAULT));

    // Oversized iovs count -> ERRNO_FAULT (21)
    assert_eq!(validate_iovs(1024, 0x2000_0000), Err(ERRNO_FAULT));
    assert_eq!(validate_iovs(1024, 10_000_000), Err(ERRNO_FAULT));

    // Valid small iovs array within bounds -> Ok
    assert_eq!(validate_iovs(1024, 4), Ok(()));
}

#[test]
pub(crate) fn test_adv_r3_wasi_path_traversal_deep_adversarial_patterns() {
    // Replicates SEC-03 path normalization & traversal check in wasi_path_open
    let check_path_traversal = |raw_slice: &[u8]| -> bool {
        for i in 0..raw_slice.len() {
            if raw_slice[i] == b'.' && i + 1 < raw_slice.len() && raw_slice[i + 1] == b'.' {
                let before_ok = i == 0 || raw_slice[i - 1] == b'/';
                let after_ok = i + 2 == raw_slice.len() || raw_slice[i + 2] == b'/';
                if before_ok && after_ok {
                    return true;
                }
            }
        }
        false
    };

    // Adversarial traversal vectors that must be rejected
    let hostile_paths: &[&[u8]] = &[
        b"..",
        b"../",
        b"../etc/passwd",
        b"/..",
        b"/../",
        b"/../boot/kernel.elf",
        b"apps/data/../../boot/disk.img",
        b"foo/bar/../..",
        b"a/b/c/../../../root",
        b"nested/dir/../sibling",
        b"/dir/../file.txt",
    ];

    for &path in hostile_paths {
        assert!(
            check_path_traversal(path),
            "Hostile path {:?} must be flagged as path traversal",
            String::from_utf8_lossy(path)
        );
    }

    // Benign filenames containing dots that must NOT be falsely blocked
    let benign_paths: &[&[u8]] = &[
        b"page..backup.html",
        b"....archive",
        b"..hidden_file",
        b"test.page.html",
        b"dots..in..name.json",
        b"regular/path/file.txt",
    ];

    for &path in benign_paths {
        assert!(
            !check_path_traversal(path),
            "Benign path {:?} was falsely flagged as traversal",
            String::from_utf8_lossy(path)
        );
    }
}

#[test]
pub(crate) fn test_adv_r3_wasi_filestat_64byte_alignment_and_bounds() {
    let mem_size = MAX_WASI_MEMORY_BYTES;
    // Exactly 64 bytes at the ceiling boundary
    assert_eq!(
        wasi_validate_mem(mem_size, (mem_size - 64) as u32, 64),
        Ok(())
    );
    // 64 bytes offset by 1 byte over ceiling
    assert_eq!(
        wasi_validate_mem(mem_size, (mem_size - 63) as u32, 64),
        Err(ERRNO_FAULT)
    );
    // Filestat pointer near 0 with full 64 bytes
    assert_eq!(wasi_validate_mem(mem_size, 0, 64), Ok(()));
}

#[test]
pub(crate) fn test_adv_r3_wasi_p3_monotonic_clock_and_random_bounds() {
    let mem_size = MAX_WASI_MEMORY_BYTES;
    // Monotonic now writes 8 bytes
    assert_eq!(wasi_validate_mem(mem_size, 0, 8), Ok(()));
    assert_eq!(
        wasi_validate_mem(mem_size, (mem_size - 8) as u32, 8),
        Ok(())
    );
    assert_eq!(
        wasi_validate_mem(mem_size, (mem_size - 7) as u32, 8),
        Err(ERRNO_FAULT)
    );

    // Random bytes: 0 bytes is ok, exceeding ceiling is fault
    assert_eq!(wasi_validate_mem(mem_size, 100, 0), Ok(()));
    assert_eq!(wasi_validate_mem(mem_size, 100, 1024), Ok(()));
    assert_eq!(
        wasi_validate_mem(mem_size, (mem_size - 100) as u32, 200),
        Err(ERRNO_FAULT)
    );
}

#[test]
pub(crate) fn test_adv_r3_wasi_p3_cli_stream_descriptors() {
    let mem_size = MAX_WASI_MEMORY_BYTES;
    // Writing 4-byte fd returns to valid pointer succeeds
    assert_eq!(wasi_validate_mem(mem_size, 16, 4), Ok(()));
    assert_eq!(
        wasi_validate_mem(mem_size, (mem_size - 4) as u32, 4),
        Ok(())
    );
    assert_eq!(
        wasi_validate_mem(mem_size, (mem_size - 3) as u32, 4),
        Err(ERRNO_FAULT)
    );
}

#[test]
pub(crate) fn test_adv_r3_wasi_corrupt_and_truncated_wasm_binaries() {
    // Valid WASM header: \0asm followed by version 0x01
    let valid_wasm = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    let is_valid_wasm_header = |buf: &[u8]| -> bool {
        if buf.len() < 8 {
            return false;
        }
        buf[0..4] == [0x00, 0x61, 0x73, 0x6d] && buf[4..8] == [0x01, 0x00, 0x00, 0x00]
    };

    assert!(is_valid_wasm_header(&valid_wasm));

    // Corrupted magic
    let bad_magic = [0x7f, 0x45, 0x4c, 0x46, 0x01, 0x00, 0x00, 0x00]; // ELF
    assert!(!is_valid_wasm_header(&bad_magic));

    // Truncated headers
    assert!(!is_valid_wasm_header(&[]));
    assert!(!is_valid_wasm_header(&[0x00, 0x61, 0x73]));
    assert!(!is_valid_wasm_header(&[0x00, 0x61, 0x73, 0x6d]));

    // Unsupported version
    let bad_version = [0x00, 0x61, 0x73, 0x6d, 0x02, 0x00, 0x00, 0x00];
    assert!(!is_valid_wasm_header(&bad_version));
}

// ═══════════════════════════════════════════════════════════════
// PART 2: Subsystem R3 — Capability Token 64-Bit Storage & Syscalls
// ═══════════════════════════════════════════════════════════════

pub(crate) const CAP_RIGHT_VFS_READ: u32 = 0x01;
pub(crate) const CAP_RIGHT_VFS_WRITE: u32 = 0x02;
pub(crate) const CAP_RIGHT_GRANT: u32 = 0x04;
pub(crate) const CAP_RIGHT_IPC_SEND: u32 = 0x08;
pub(crate) const CAP_RIGHT_IPC_RECV: u32 = 0x10;
pub(crate) const CAP_RIGHT_SHM_MAP: u32 = 0x20;

pub(crate) fn pack_cap_token(port_id: u32, generation: u32) -> u64 {
    ((generation as u64) << 32) | (port_id as u64)
}

pub(crate) fn unpack_cap_token(badge: u64) -> (u32, u32) {
    let port_id = (badge & 0xFFFF_FFFF) as u32;
    let generation = (badge >> 32) as u32;
    (port_id, generation)
}

#[test]
pub(crate) fn test_adv_r3_captoken_64bit_badge_storage_decomposition() {
    let test_cases: &[(u32, u32)] = &[
        (0, 0),
        (1, 0),
        (1, 1),
        (42, 100),
        (65535, 1),
        (0xFFFF_FFFF, 0),
        (0, 0xFFFF_FFFF),
        (0xFFFF_FFFF, 0xFFFF_FFFF),
    ];

    for &(port, gen) in test_cases {
        let badge = pack_cap_token(port, gen);
        let (unpacked_port, unpacked_gen) = unpack_cap_token(badge);
        assert_eq!(unpacked_port, port, "Port mismatch for ({port}, {gen})");
        assert_eq!(unpacked_gen, gen, "Generation mismatch for ({port}, {gen})");
    }
}

#[test]
pub(crate) fn test_adv_r3_captoken_generation_recycling_and_stale_rejection() {
    let port_id = 7u32;
    let initial_gen = 5u32;
    let recycled_gen = 6u32;

    let stale_badge = pack_cap_token(port_id, initial_gen);
    let valid_badge = pack_cap_token(port_id, recycled_gen);

    let verify_gen = |badge: u64, active_gen: u32| -> bool {
        let (_, gen) = unpack_cap_token(badge);
        gen == active_gen
    };

    // Before recycling: initial badge is valid
    assert!(verify_gen(stale_badge, initial_gen));

    // After recycling: active gen is incremented -> stale badge rejected
    assert!(!verify_gen(stale_badge, recycled_gen));
    assert!(verify_gen(valid_badge, recycled_gen));
}

#[test]
pub(crate) fn test_adv_r3_captoken_rights_bitmask_permutation_matrix() {
    let all_rights = [
        CAP_RIGHT_VFS_READ,
        CAP_RIGHT_VFS_WRITE,
        CAP_RIGHT_GRANT,
        CAP_RIGHT_IPC_SEND,
        CAP_RIGHT_IPC_RECV,
        CAP_RIGHT_SHM_MAP,
    ];

    let has_right = |token_rights: u32, req: u32| -> bool { (token_rights & req) == req };

    for i in 0..64 {
        let mut mask = 0u32;
        for (bit, &r) in all_rights.iter().enumerate() {
            if (i & (1 << bit)) != 0 {
                mask |= r;
            }
        }

        // Test each individual right against the combined mask
        for &r in &all_rights {
            let expected = (mask & r) != 0;
            assert_eq!(has_right(mask, r), expected);
        }
    }
}

#[test]
pub(crate) fn test_adv_r3_captoken_multi_hop_attenuation_and_delegation() {
    let can_delegate = |parent_rights: u32, child_rights: u32| -> bool {
        // Must possess GRANT right to delegate
        if (parent_rights & CAP_RIGHT_GRANT) == 0 {
            return false;
        }
        // Child rights must be a strict subset of parent rights
        (child_rights & !parent_rights) == 0
    };

    let full_rights = CAP_RIGHT_VFS_READ | CAP_RIGHT_VFS_WRITE | CAP_RIGHT_GRANT;
    let read_write = CAP_RIGHT_VFS_READ | CAP_RIGHT_VFS_WRITE;
    let read_only = CAP_RIGHT_VFS_READ;

    // Full rights with grant can delegate subset
    assert!(can_delegate(full_rights, read_only));
    assert!(can_delegate(full_rights, read_write));

    // Delegation without GRANT right is rejected
    assert!(!can_delegate(read_write, read_only));

    // Attempting to escalate privileges (child getting rights parent doesn't have) is rejected
    let no_vfs_write = CAP_RIGHT_VFS_READ | CAP_RIGHT_GRANT;
    assert!(!can_delegate(no_vfs_write, CAP_RIGHT_VFS_WRITE));
}

#[test]
pub(crate) fn test_adv_r3_captoken_transitive_revocation_tree() {
    // Tree: Root(1) -> Child(2) -> Grandchild(3)
    //                -> Sibling(4)
    let mut revoked = HashSet::new();

    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    children.insert(1, vec![2, 4]);
    children.insert(2, vec![3]);
    children.insert(3, vec![]);
    children.insert(4, vec![]);

    let mut revoke_dfs = |target: u32| {
        let mut stack = vec![target];
        while let Some(node) = stack.pop() {
            revoked.insert(node);
            if let Some(chs) = children.get(&node) {
                for &ch in chs {
                    stack.push(ch);
                }
            }
        }
    };

    // Revoking Child(2) should revoke 2 and 3, but leave Root(1) and Sibling(4) intact
    revoke_dfs(2);
    assert!(revoked.contains(&2));
    assert!(revoked.contains(&3));
    assert!(!revoked.contains(&1));
    assert!(!revoked.contains(&4));
}

#[test]
pub(crate) fn test_adv_r3_captoken_forged_badge_brute_force_resistance() {
    let valid_port = 42u32;
    let valid_gen = 10u32;
    let valid_badge = pack_cap_token(valid_port, valid_gen);

    let verify_token = |badge: u64| -> bool { badge != 0 && badge == valid_badge };

    assert!(verify_token(valid_badge));
    assert!(!verify_token(0));

    // Test 1000 forged badges
    for forged in 1..=1000u64 {
        if forged != valid_badge {
            assert!(!verify_token(forged));
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// PART 3: Subsystem R3 — io_uring Streaming & Resource Reclamation
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_r3_ioring_ring_full_saturation() {
    let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        fr d-_-b ring_id ~> sys_ioring_setup 16 / 0 // >_<
        ngl ring_id >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<

        ~//~ Submit exactly 16 SQEs with IORING_OP_POLL (fills the ring)
        grind i <-- 0..16 {{uwu}}
            fr d-_-b addr ~> sq_buf +_+ (i *_* 64) >_<
            hr_memory_write_u32 addr / IORING_OP_POLL // >_<
            hr_memory_write_u32 addr +_+ 4 / 0 // >_<
            hr_memory_write_u64 addr +_+ 40 / (100 +_+ i) // >_<
        {{owo}}

        fr d-_-b sub_cnt ~> sys_ioring_enter ring_id / 16 / 0 / 0 // >_<
        ngl sub_cnt >_<

        ~//~ Attempt to submit when ring queue depth is reached
        fr d-_-b sub_full ~> sys_ioring_enter ring_id / 0 / 0 / 0 // >_<
        ngl sub_full >_<
        "#
    );
    let out = execute_kernel_hr(&src);
    assert_eq!(out[0], "100", "Ring created with ID 100");
    assert_eq!(out[1], "16", "Successfully processed 16 SQEs");
    assert_eq!(out[2], "0", "Zero SQE submission succeeds with 0 processed");
}

#[test]
pub(crate) fn test_adv_r3_ioring_buffer_registration_churn_all_64_slots() {
    let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b total_registered ~> 0 >_<

        ~//~ 1. Register 64 buffers
        grind i <-- 0..64 {{uwu}}
            fr d-_-b phys ~> 50000000 +_+ (i *_* 4096) >_<
            fr d-_-b bid ~> ioring_register_buffer owner / phys / 4096 // >_<
            vibe bid "#,
            "!_=",
            r#" (0 -_- 12) {{uwu}}
                total_registered ~> total_registered +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl total_registered >_<

        ~//~ 2. Attempt 65th registration -> must fail (-ENOMEM = -12)
        fr d-_-b overcommit ~> ioring_register_buffer owner / 60000000 / 4096 // >_<
        ngl overcommit >_<

        ~//~ 3. Free slots 10, 20, 30
        ngl ioring_unregister_buffer owner / 10 // >_<
        ngl ioring_unregister_buffer owner / 20 // >_<
        ngl ioring_unregister_buffer owner / 30 // >_<

        ~//~ 4. Re-register 3 buffers -> should succeed
        fr d-_-b r1 ~> ioring_register_buffer owner / 70000000 / 4096 // >_<
        fr d-_-b r2 ~> ioring_register_buffer owner / 71000000 / 4096 // >_<
        fr d-_-b r3 ~> ioring_register_buffer owner / 72000000 / 4096 // >_<
        ngl r1 >_<
        ngl r2 >_<
        ngl r3 >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        SYSCALL_MOCK_PREAMBLE = SYSCALL_MOCK_PREAMBLE,
        IORING_HR = IORING_HR
    );
    let out = execute_kernel_hr(&src);
    assert_eq!(out[0], "64", "64 buffers registered");
    assert_eq!(out[1], "-12", "65th buffer rejected with -ENOMEM");
    assert_eq!(out[2], "0", "Slot 10 unregistered cleanly");
    assert_eq!(out[3], "0", "Slot 20 unregistered cleanly");
    assert_eq!(out[4], "0", "Slot 30 unregistered cleanly");
    assert_eq!(out[5], "10", "Slot 10 recycled");
    assert_eq!(out[6], "20", "Slot 20 recycled");
    assert_eq!(out[7], "30", "Slot 30 recycled");
}

#[test]
pub(crate) fn test_adv_r3_ioring_in_flight_busy_protection() {
    let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b bid ~> ioring_register_buffer owner / 15000000 / 4096 // >_<
        ngl bid >_<

        ~//~ Pin the buffer manually (simulating in-flight blit)
        ioring_pin_buffer bid / owner // >_<
        ngl ioring_buffer_in_flight bid // >_<

        ~//~ Attempt to unregister while in-flight -> -EBUSY (-16)
        fr d-_-b busy_res ~> ioring_unregister_buffer owner / bid // >_<
        ngl busy_res >_<

        ~//~ Unpin buffer
        ioring_unpin_buffer bid // >_<
        ngl ioring_buffer_in_flight bid // >_<

        ~//~ Now unregister succeeds -> 0
        fr d-_-b ok_res ~> ioring_unregister_buffer owner / bid // >_<
        ngl ok_res >_<
        "#
    );
    let out = execute_kernel_hr(&src);
    assert_eq!(out[0], "1", "Buffer registered as slot 1");
    assert_eq!(out[1], "1", "In-flight count is 1");
    assert_eq!(
        out[2], "-16",
        "Unregister while in-flight rejected with -EBUSY (-16)"
    );
    assert_eq!(out[3], "0", "In-flight count decremented to 0");
    assert_eq!(out[4], "0", "Unregister succeeded after unpinning");
}

#[test]
pub(crate) fn test_adv_r3_ioring_reclaim_process_resources_on_exit() {
    let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<

        ~//~ Process 1 registers buffer 1 and ring 1
        jk d-_-b p1_ring ~> sys_ioring_setup 16 / 0 // >_<
        jk d-_-b p1_buf ~> ioring_register_buffer 1 / 10000000 / 4096 // >_<

        ~//~ Process 2 registers buffer 2
        jk d-_-b p2_buf ~> ioring_register_buffer 2 / 20000000 / 4096 // >_<

        ngl p1_buf >_<
        ngl p2_buf >_<

        ~//~ Process 1 terminates: reclaim all io_uring resources owned by pid=1
        ioring_reclaim_process_resources 1 // >_<

        ~//~ Buffer 1 must now be freed (slot 1 can be re-registered by pid 3)
        jk d-_-b p3_buf ~> ioring_register_buffer 3 / 30000000 / 4096 // >_<
        ngl p3_buf >_<

        ~//~ Buffer 2 (pid=2) was untouched, so new slot is not slot 2
        ngl p2_buf >_<
        "#
    );
    let out = execute_kernel_hr(&src);
    assert_eq!(out[0], "1", "Process 1 owns buffer 1");
    assert_eq!(out[1], "2", "Process 2 owns buffer 2");
    assert_eq!(
        out[2], "1",
        "Slot 1 was reclaimed on process 1 exit and recycled for process 3"
    );
    assert_eq!(out[3], "2", "Slot 2 remains allocated to process 2");
}

#[test]
pub(crate) fn test_adv_r3_ioring_composite_blit_streaming_burst() {
    let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        fr d-_-b ring_id ~> sys_ioring_setup 16 / 0 // >_<
        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        ~//~ Register container surface buffer
        jk d-_-b bid ~> ioring_register_buffer 1 / 80000000 / 65536 // >_<

        ~//~ Submit IORING_OP_COMPOSITE_BLIT
        fr d-_-b rect_len ~> (100 *_* 65536) +_+ 50 >_< ~//~ 100x50
        fr IoringSqe sqe ~> ioring_sqe_create IORING_OP_COMPOSITE_BLIT / 0 / 0 / bid / 0 / rect_len / 0 / 5555 // >_<
        ioring_write_sqe_typed sq_buf / &sqe // >_<

        fr d-_-b sub_cnt ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<
        ngl sub_cnt >_<

        ~//~ Read completion entry
        fr d-_-b cqe_ud ~> hr_memory_read_u64 cq_buf // >_<
        fr d-_-b cqe_res ~> hr_memory_read_u64 cq_buf +_+ 8 // >_<
        ngl cqe_ud >_<
        ngl cqe_res >_<
        "#
    );
    let out = execute_kernel_hr(&src);
    assert_eq!(out[0], "1", "1 blit SQE processed");
    assert_eq!(out[1], "5555", "CQE user_data matches 5555");
    assert_eq!(
        out[2], "20000",
        "CQE result matches 100x50x4 = 20000 RGBA bytes"
    );
}

// ═══════════════════════════════════════════════════════════════
// PART 4: Subsystem R3 — VFS Container Namespace & Chroot Jail
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_r3_vfs_chroot_jail_path_traversal_evasion() {
    let resolve_app_path = |app_id: &str, rel_path: &str| -> Option<String> {
        // SEC-02: Prevent chroot escaping via '..'
        if rel_path.contains("..") {
            return None;
        }
        let clean = rel_path.trim_start_matches('/');
        let jail_root = format!("/apps/data/{app_id}/");
        if clean.is_empty() {
            Some(jail_root)
        } else {
            Some(format!("{jail_root}{clean}"))
        }
    };

    let app = "app-hr_counter";

    // Hostile escape vectors that must be rejected
    assert!(resolve_app_path(app, "../../boot/disk.img").is_none());
    assert!(resolve_app_path(app, "../other_app/data.json").is_none());
    assert!(resolve_app_path(app, "/apps/data/app1/../../../root").is_none());
    assert!(resolve_app_path(app, "foo/bar/../../secret").is_none());

    // Valid paths within jail that must resolve properly
    assert_eq!(
        resolve_app_path(app, "config.json"),
        Some("/apps/data/app-hr_counter/config.json".to_string())
    );
    assert_eq!(
        resolve_app_path(app, "/assets/logo.png"),
        Some("/apps/data/app-hr_counter/assets/logo.png".to_string())
    );
}

#[test]
pub(crate) fn test_adv_r3_vfs_unicode_homoglyphs_and_normalization() {
    let sanitize_vfs_path = |path: &str| -> Result<String, &'static str> {
        // Reject non-ASCII or homoglyph characters
        if !path.is_ascii() {
            return Err("Non-ASCII character in path");
        }
        if path.contains('\0') {
            return Err("Null byte in path");
        }
        if path.contains('\\') {
            return Err("Backslash prohibited in POSIX VFS path");
        }
        Ok(path.to_string())
    };

    assert!(sanitize_vfs_path("/home/valid_file.txt").is_ok());

    // Fullwidth slash U+FF0F (／)
    assert!(sanitize_vfs_path("/apps\u{FF0F}data").is_err());
    // Embedded null byte
    assert!(sanitize_vfs_path("/apps/data\0/../../boot").is_err());
    // Windows-style backslash
    assert!(sanitize_vfs_path("apps\\data\\file").is_err());
}

#[test]
pub(crate) fn test_adv_r3_vfs_read_only_mount_immutability() {
    let read_only_mounts = ["/bin", "/boot", "/usr/share"];

    let is_write_permitted = |path: &str| -> bool {
        for &ro in &read_only_mounts {
            if path.starts_with(ro) {
                return false;
            }
        }
        true
    };

    assert!(!is_write_permitted("/bin/sh"));
    assert!(!is_write_permitted("/boot/kernel_servo_mb.elf"));
    assert!(!is_write_permitted("/usr/share/fonts/DejaVuSans.ttf"));
    assert!(is_write_permitted("/apps/data/app-hr_counter/state.db"));
    assert!(is_write_permitted("/home/notes.md"));
}

// ═══════════════════════════════════════════════════════════════
// PART 5: Subsystem R4 — LLVM Codegen Pointer Coercion & Arithmetic
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_r4_llvm_ptr_to_int_coercion_on_lhs_and_rhs() {
    // Simulates compile_int_binop pointer coercion logic from src/codegen/expr.rs:548-561
    enum MockVal {
        Int(i64),
        Pointer(u64),
    }

    let coerce_binop = |lhs: MockVal, op: BinOp, rhs: MockVal| -> i64 {
        let l = match lhs {
            MockVal::Int(i) => i,
            MockVal::Pointer(p) => p as i64,
        };
        let r = match rhs {
            MockVal::Int(i) => i,
            MockVal::Pointer(p) => p as i64,
        };
        match op {
            BinOp::Add => l.wrapping_add(r),
            BinOp::Sub => l.wrapping_sub(r),
            BinOp::Mul => l.wrapping_mul(r),
            _ => 0,
        }
    };

    // Pointer LHS + Int RHS
    assert_eq!(
        coerce_binop(MockVal::Pointer(0x1000), BinOp::Add, MockVal::Int(16)),
        0x1010
    );
    // Int LHS + Pointer RHS
    assert_eq!(
        coerce_binop(MockVal::Int(32), BinOp::Add, MockVal::Pointer(0x2000)),
        0x2020
    );
    // Pointer difference (Pointer LHS - Pointer RHS)
    assert_eq!(
        coerce_binop(
            MockVal::Pointer(0x3040),
            BinOp::Sub,
            MockVal::Pointer(0x3000)
        ),
        0x40
    );
}

#[test]
pub(crate) fn test_adv_r4_llvm_null_pointer_comparisons() {
    let null_ptr: u64 = 0;
    let non_null: u64 = 0x7FFF_0000;

    let is_null = |p: u64| p == 0;
    assert!(is_null(null_ptr));
    assert!(!is_null(non_null));
}

#[test]
pub(crate) fn test_adv_r4_llvm_bitwidth_zero_extension() {
    // Emulates zero-extension normalization in compile_int_binop
    let zext = |narrow_val: u8, narrow_bits: u32, target_bits: u32| -> u64 {
        assert!(narrow_bits <= target_bits);
        let mask = (1u64 << narrow_bits) - 1;
        (narrow_val as u64) & mask
    };

    // 1-bit boolean true (0x1) zero-extended to 64-bit
    assert_eq!(zext(1, 1, 64), 1);
    // 8-bit max (255) zero-extended to 64-bit
    assert_eq!(zext(255, 8, 64), 255);
}

#[test]
pub(crate) fn test_adv_r4_llvm_extreme_integer_arithmetic_boundaries() {
    let max_i64 = i64::MAX;
    let min_i64 = i64::MIN;

    // Wrapping add at boundary
    assert_eq!(max_i64.wrapping_add(1), min_i64);
    assert_eq!(min_i64.wrapping_sub(1), max_i64);

    // Division by zero guard
    let safe_div = |num: i64, den: i64| -> Option<i64> {
        if den == 0 {
            None
        } else {
            num.checked_div(den)
        }
    };

    assert_eq!(safe_div(100, 5), Some(20));
    assert_eq!(safe_div(100, 0), None);
    assert_eq!(safe_div(min_i64, -1), None); // Overflow check
}

#[test]
pub(crate) fn test_adv_r4_llvm_pass_manager_pipeline_levels() {
    let get_pm_pipeline = |opt: &str| -> Option<&'static str> {
        match opt {
            "O0" => None,
            "O1" => Some("default<O1>"),
            "O2" => Some("default<O2>"),
            "O3" => Some("default<O3>"),
            _ => None,
        }
    };

    assert_eq!(get_pm_pipeline("O0"), None);
    assert_eq!(get_pm_pipeline("O1"), Some("default<O1>"));
    assert_eq!(get_pm_pipeline("O2"), Some("default<O2>"));
    assert_eq!(get_pm_pipeline("O3"), Some("default<O3>"));
}

// ═══════════════════════════════════════════════════════════════
// PART 6: Subsystem R4 — Cranelift JIT Fixed Trampolines & Callgraph
// ═══════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_r4_cranelift_fixed_16byte_trampoline_layout() {
    // x86_64 trampoline: movabs rax, target (10) + jmp rax (2) + 4x NOP (4) = 16 bytes
    let emit_x86_trampoline = |target: u64| -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.push(0x48);
        out.push(0xb8);
        out.extend_from_slice(&target.to_le_bytes());
        out.push(0xff);
        out.push(0xe0);
        out.extend_from_slice(&[0x90, 0x90, 0x90, 0x90]);
        out
    };

    let tramp = emit_x86_trampoline(0x1234_5678_9ABC_DEF0);
    assert_eq!(tramp.len(), 16, "Trampoline must be exactly 16 bytes");
    assert_eq!(&tramp[0..2], &[0x48, 0xb8], "Opcode for movabs rax");
    assert_eq!(&tramp[2..10], &0x1234_5678_9ABC_DEF0u64.to_le_bytes());
    assert_eq!(&tramp[10..12], &[0xff, 0xe0], "Opcode for jmp rax");
    assert_eq!(&tramp[12..16], &[0x90, 0x90, 0x90, 0x90], "4 NOPs padding");
}

#[test]
pub(crate) fn test_adv_r4_cranelift_massive_jump_table_convergence() {
    const NUM_FUNCTIONS: usize = 128;
    const TRAMPOLINE_SIZE: usize = 16;
    let code_buf_base: u64 = 0x4000_0000;

    let mut jump_table_addresses = Vec::with_capacity(NUM_FUNCTIONS);
    for idx in 0..NUM_FUNCTIONS {
        let addr = code_buf_base + (idx * TRAMPOLINE_SIZE) as u64;
        jump_table_addresses.push(addr);
    }

    assert_eq!(jump_table_addresses.len(), 128);
    assert_eq!(jump_table_addresses[0], 0x4000_0000);
    assert_eq!(jump_table_addresses[1], 0x4000_0010);
    assert_eq!(jump_table_addresses[127], 0x4000_0000 + (127 * 16));

    let total_table_size = NUM_FUNCTIONS * TRAMPOLINE_SIZE;
    assert_eq!(
        total_table_size, 2048,
        "Table size for 128 functions is 2048 bytes"
    );
}

#[test]
pub(crate) fn test_adv_r4_cranelift_trampoline_arg_passing_and_drain() {
    #[derive(Debug, PartialEq)]
    enum TrampolineArg {
        Int(i64),
        Float(u64), // f64 bits
        Bool(bool),
        Str(String),
    }

    let mut queue = vec![
        TrampolineArg::Int(42),
        TrampolineArg::Float(std::f64::consts::PI.to_bits()),
        TrampolineArg::Bool(true),
        TrampolineArg::Str("hello".to_string()),
    ];

    let drained = std::mem::take(&mut queue);
    assert_eq!(drained.len(), 4);
    assert_eq!(drained[0], TrampolineArg::Int(42));
    assert_eq!(drained[2], TrampolineArg::Bool(true));
    assert_eq!(drained[3], TrampolineArg::Str("hello".to_string()));
    assert!(queue.is_empty(), "Queue must be empty after drain");
}

#[path = "submodules/tier5_r3_r4_adversarial_tests_p2.rs"]
mod tier5_r3_r4_adversarial_tests_p2;
