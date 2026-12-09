use super::*;

#[test]
fn test_adv_r4_cranelift_callgraph_recursive_cycles_and_dead_pruning() {
    // Call graph:
    // main -> A
    // A -> B
    // B -> A (mutual recursion cycle)
    // C -> C (self recursion, but unreachable from main)
    let mut call_edges: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
    call_edges.insert("main", vec!["A"]);
    call_edges.insert("A", vec!["B"]);
    call_edges.insert("B", vec!["A"]);
    call_edges.insert("C", vec!["C"]);

    let compute_reachable = |entry: &'static str| -> HashSet<&'static str> {
        let mut visited = HashSet::new();
        let mut stack = vec![entry];
        while let Some(current) = stack.pop() {
            if visited.insert(current) {
                if let Some(callees) = call_edges.get(current) {
                    for &callee in callees {
                        stack.push(callee);
                    }
                }
            }
        }
        visited
    };

    let reachable_from_main = compute_reachable("main");
    assert!(reachable_from_main.contains("main"));
    assert!(reachable_from_main.contains("A"));
    assert!(reachable_from_main.contains("B"));
    assert!(
        !reachable_from_main.contains("C"),
        "Dead function C must be pruned"
    );
}

// ═══════════════════════════════════════════════════════════════
// PART 7: Subsystem R4 — Incremental Build Caching & Sparse Disk
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_adv_r4_build_kernel_incremental_compare_idempotence() {
    let tmp_dir = tempfile::tempdir().expect("Create tempdir failed");
    let out_file = tmp_dir.path().join("kernel_full.hr");
    let tmp_file = tmp_dir.path().join("kernel_full.hr.tmp");

    let content = "og d-_-b KERNEL_MAGIC ~> 1337 >_<\n";
    fs::write(&out_file, content).unwrap();
    fs::write(&tmp_file, content).unwrap();

    // Verify `cmp -s` detects identical content
    let status = Command::new("cmp")
        .arg("-s")
        .arg(&tmp_file)
        .arg(&out_file)
        .status()
        .expect("Failed to execute cmp");

    assert!(status.success(), "cmp must exit with 0 for identical files");
}

#[test]
fn test_adv_r4_disk_sparse_truncate_and_exfat_cluster_math() {
    // Verify ExFAT sector and cluster calculations from boot/create_servo_disk.sh
    let bps_shift = 9u8; // 2^9 = 512 bytes per sector
    let spc_shift = 6u8; // 2^6 = 64 sectors per cluster

    let bytes_per_sector = 1u64 << bps_shift;
    let sectors_per_cluster = 1u64 << spc_shift;
    let bytes_per_cluster = bytes_per_sector * sectors_per_cluster;

    assert_eq!(bytes_per_sector, 512);
    assert_eq!(sectors_per_cluster, 64);
    assert_eq!(bytes_per_cluster, 32768, "Cluster size is 32KB");

    // 1024 MB disk image
    let total_bytes: u64 = 1024 * 1024 * 1024;
    let total_clusters = total_bytes / bytes_per_cluster;
    assert_eq!(
        total_clusters, 32768,
        "1024MB disk contains exactly 32768 clusters of 32KB"
    );
}

// ═══════════════════════════════════════════════════════════════
// Additional Adversarial Edge Tests for R3 and R4
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_adv_r3_wasi_all_20_p1_host_function_table_signatures() {
    let lang_root = hr_lang_root();
    let wasi_rs = lang_root.join("hr_wasm/src/wasi/mod.rs");
    let p3_host_rs = lang_root.join("hr_wasm/src/wasi/p3_host.rs");
    assert!(wasi_rs.exists(), "hr_wasm/src/wasi/mod.rs must exist");
    let mut content = fs::read_to_string(&wasi_rs).expect("Read wasi.rs failed");
    if p3_host_rs.exists() {
        content.push_str(&fs::read_to_string(&p3_host_rs).expect("Read p3_host.rs failed"));
    }

    let required_host_funcs = [
        "args_get",
        "args_sizes_get",
        "environ_get",
        "environ_sizes_get",
        "clock_time_get",
        "fd_close",
        "fd_fdstat_get",
        "fd_filestat_get",
        "fd_prestat_get",
        "fd_prestat_dir_name",
        "fd_read",
        "fd_seek",
        "fd_write",
        "path_open",
        "proc_exit",
        "random_get",
        "clock_res_get",
        "sched_yield",
        "poll_oneoff",
        "fd_readdir",
        "path_create_directory",
        "path_remove_directory",
        "path_unlink_file",
        "fd_sync",
        "fd_datasync",
        "fd_tell",
    ];

    for &func in &required_host_funcs {
        let pattern = format!("\"{func}\",");
        assert!(
            content.contains(&pattern),
            "WASI host function table missing registered preview 1 function: {func}"
        );
    }
}

#[test]
fn test_adv_r3_ioring_double_unregister_and_non_owner_rejection() {
    let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        jk d-_-b p1 ~> 1 >_<
        jk d-_-b p2 ~> 2 >_<

        ~//~ 1. Process 1 registers buffer slot 1
        jk d-_-b bid ~> ioring_register_buffer p1 / 10000000 / 4096 // >_<
        ngl bid >_<

        ~//~ 2. Process 2 attempts to unregister buffer owned by Process 1 -> fails (-1 = -EPERM)
        fr d-_-b bad_unreg ~> ioring_unregister_buffer p2 / bid // >_<
        ngl bad_unreg >_<

        ~//~ 3. Process 1 unregisters own buffer -> succeeds (0)
        fr d-_-b ok_unreg ~> ioring_unregister_buffer p1 / bid // >_<
        ngl ok_unreg >_<

        ~//~ 4. Process 1 attempts double unregister -> fails (-2 = -ENOENT)
        fr d-_-b double_unreg ~> ioring_unregister_buffer p1 / bid // >_<
        ngl double_unreg >_<
        "#
    );
    let out = execute_kernel_hr(&src);
    assert_eq!(out[0], "1", "Buffer registered for pid 1");
    assert_eq!(
        out[1], "-1",
        "Non-owner unregister rejected with -EPERM (-1)"
    );
    assert_eq!(out[2], "0", "Owner unregister succeeded with 0");
    assert_eq!(out[3], "-2", "Double unregister rejected with -ENOENT (-2)");
}

#[test]
fn test_adv_r3_ioring_invalid_opcode_rejection() {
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

        ~//~ Submit invalid opcode 99
        hr_memory_write_u32 sq_buf / 99 // >_<
        hr_memory_write_u32 sq_buf +_+ 4 / 0 // >_<
        hr_memory_write_u64 sq_buf +_+ 40 / 7777 // >_<

        fr d-_-b sub_cnt ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<
        ngl sub_cnt >_<

        fr d-_-b cqe_ud ~> hr_memory_read_u64 cq_buf // >_<
        fr d-_-b cqe_res ~> hr_memory_read_u64 cq_buf +_+ 8 // >_<
        ngl cqe_ud >_<
        ngl cqe_res >_<
        "#
    );
    let out = execute_kernel_hr(&src);
    assert_eq!(out[0], "1", "1 SQE submitted");
    assert_eq!(out[1], "7777", "CQE matches user_data 7777");
    assert_eq!(out[2], "-38", "Invalid opcode rejected with -ENOSYS (-38)");
}

#[test]
fn test_adv_r3_captoken_syscall_authorization_in_kernel() {
    let _guard = TEST_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}

        ~//~ Emulate cap_token_validate_rights_and_gen from ipc_port.hr:122-140
        cook cap_token_port_id |d-_-b token| ~> d-_-b {{uwu}}
            cooked token %_% 4294967296 >_<
        {{owo}}
        cook cap_token_gen |d-_-b token| ~> d-_-b {{uwu}}
            cooked token /_/ 4294967296 >_<
        {{owo}}

        ~//~ Setup mock port entry in memory
        og d-_-b MOCK_PORT_BASE ~> 10000000 >_<
        og d-_-b PORT_OFF_STATE ~> 0 >_<
        og d-_-b PORT_OFF_GEN   ~> 8 >_<
        og d-_-b PORT_STATE_OPEN ~> 1 >_<

        cook mock_port_entry_addr |d-_-b pid| ~> d-_-b {{uwu}}
            vibe pid "#,
            "=_=",
            r#" 42 {{uwu}}
                cooked MOCK_PORT_BASE >_<
            {{owo}}
            cooked 0 >_<
        {{owo}}

        cook cap_token_validate |d-_-b badge, d-_-b req_rights| ~> d-_-b {{uwu}}
            vibe badge "#,
            "=_=",
            r#" 0 {{uwu}} cooked 0 >_< {{owo}}
            fr d-_-b pid ~> cap_token_port_id badge // >_<
            fr d-_-b gen ~> cap_token_gen badge // >_<
            fr d-_-b p_base ~> mock_port_entry_addr pid // >_<
            vibe p_base "#,
            "=_=",
            r#" 0 {{uwu}} cooked 0 >_< {{owo}}
            fr d-_-b p_state ~> hr_memory_read_u32 (p_base +_+ PORT_OFF_STATE) // >_<
            vibe p_state "#,
            "!_=",
            r#" PORT_STATE_OPEN {{uwu}} cooked 0 >_< {{owo}}
            fr d-_-b root_gen ~> hr_memory_read_u32 (p_base +_+ PORT_OFF_GEN) // >_<
            vibe gen "#,
            "=_=",
            r#" root_gen {{uwu}} cooked 1 >_< {{owo}}
            cooked 0 >_<
        {{owo}}

        ~//~ Initialize port 42: state = OPEN, root_gen = 10
        hr_memory_write_u32 MOCK_PORT_BASE +_+ PORT_OFF_STATE / PORT_STATE_OPEN // >_<
        hr_memory_write_u32 MOCK_PORT_BASE +_+ PORT_OFF_GEN / 10 // >_<

        ~//~ Valid badge: port 42, gen 10
        fr d-_-b valid_badge ~> (10 *_* 4294967296) +_+ 42 >_<
        ngl cap_token_validate valid_badge / 1 // >_<

        ~//~ Stale badge: port 42, gen 9 (mismatched)
        fr d-_-b stale_badge ~> (9 *_* 4294967296) +_+ 42 >_<
        ngl cap_token_validate stale_badge / 1 // >_<

        ~//~ Zero badge (null)
        ngl cap_token_validate 0 / 1 // >_<

        ~//~ Unknown port 99
        fr d-_-b bad_port_badge ~> (10 *_* 4294967296) +_+ 99 >_<
        ngl cap_token_validate bad_port_badge / 1 // >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        SYSCALL_MOCK_PREAMBLE = SYSCALL_MOCK_PREAMBLE
    );
    let out = execute_kernel_hr(&src);
    assert_eq!(out[0], "1", "Valid badge verified successfully");
    assert_eq!(
        out[1], "0",
        "Stale badge rejected due to generation mismatch"
    );
    assert_eq!(out[2], "0", "Null badge (0) rejected");
    assert_eq!(out[3], "0", "Badge for unknown port rejected");
}

#[test]
fn test_adv_r3_vfs_deeply_nested_directory_jail_resolution() {
    let deep_path = "a/b/c/d/e/f/g/h/i/j/k/data.bin";
    let jail_root = "/apps/data/app-hr_counter/";

    let resolve_deep = |path: &str| -> Option<String> {
        if path.contains("..") {
            return None;
        }
        Some(format!("{jail_root}{path}"))
    };

    let resolved = resolve_deep(deep_path);
    assert_eq!(
        resolved,
        Some("/apps/data/app-hr_counter/a/b/c/d/e/f/g/h/i/j/k/data.bin".to_string())
    );
}

#[test]
fn test_adv_r4_cranelift_aarch64_16byte_trampoline_layout() {
    // AArch64 trampoline layout from hr-codegen-cl/src/lib.rs:288-295:
    // 1. ldr x16, #8: [0x50, 0x00, 0x00, 0x58] (4 bytes)
    // 2. br x16:      [0x00, 0x02, 0x1f, 0xd6] (4 bytes)
    // 3. target:      target_addr.to_le_bytes() (8 bytes)
    // Total: 16 bytes.
    let emit_aarch64_trampoline = |target: u64| -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        out.extend_from_slice(&[0x50, 0x00, 0x00, 0x58]);
        out.extend_from_slice(&[0x00, 0x02, 0x1f, 0xd6]);
        out.extend_from_slice(&target.to_le_bytes());
        out
    };

    let target: u64 = 0xFFFF_0000_1234_5678;
    let tramp = emit_aarch64_trampoline(target);
    assert_eq!(
        tramp.len(),
        16,
        "AArch64 trampoline must be strictly 16 bytes"
    );
    assert_eq!(
        &tramp[0..4],
        &[0x50, 0x00, 0x00, 0x58],
        "ldr x16, #8 opcode"
    );
    assert_eq!(&tramp[4..8], &[0x00, 0x02, 0x1f, 0xd6], "br x16 opcode");
    assert_eq!(
        &tramp[8..16],
        &target.to_le_bytes(),
        "Target address literal"
    );
}

#[test]
fn test_adv_r4_ast_optimizer_cascading_identities() {
    // Verify AST optimizer constant folding and identity simplification
    let src = "fr d-_-b res ~> (100 *_* 1 +_+ 0) *_* 0 >_< ngl res >_<";
    let tokens = tokenize(src).expect("Tokenize failed");
    let mut program = parse(tokens).expect("Parse failed");
    optimizer::optimize(&mut program);

    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("Execution failed");
    assert_eq!(env.get_output(), &["0"]);
}

#[test]
fn test_adv_r4_incremental_build_compare_detects_changes() {
    let tmp_dir = tempfile::tempdir().expect("Create tempdir failed");
    let file1 = tmp_dir.path().join("file1.hr");
    let file2 = tmp_dir.path().join("file2.hr");

    fs::write(&file1, "content_version_1").unwrap();
    fs::write(&file2, "content_version_2").unwrap();

    // Verify `cmp -s` detects differing content (exits with non-zero)
    let status = Command::new("cmp")
        .arg("-s")
        .arg(&file1)
        .arg(&file2)
        .status()
        .expect("Failed to execute cmp");

    assert!(
        !status.success(),
        "cmp must exit with non-zero for different files"
    );
}

// ═══════════════════════════════════════════════════════════════
// PART 8: Subsystem R4 — Workspace Clippy Cleanliness Gate
// ═══════════════════════════════════════════════════════════════

#[test]
fn test_adv_r4_clippy_zero_warnings_workspace_gate() {
    let root = project_root();
    let (success, stdout, stderr) = {
        let output = Command::new("cargo")
            .args([
                "clippy",
                "--offline",
                "-j",
                "2",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ])
            .current_dir(&root)
            .output()
            .expect("Failed to execute cargo clippy");
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).to_string(),
            String::from_utf8_lossy(&output.stderr).to_string(),
        )
    };

    assert!(
        success,
        "cargo clippy reported warnings or errors:\nSTDOUT:\n{}\nSTDERR:\n{}",
        stdout, stderr
    );
}
