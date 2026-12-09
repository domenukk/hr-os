use super::*;

#[test]
fn test_adv_shm_dynamic_kernel_unmap_state_invalidation() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {IPC_CONSTANTS}
        {SHM_PREAMBLE}
        {IPC_PORT_SOURCE}
        {IPC_SHM_SOURCE}

        shm_init // >_<
        port_init // >_<

        jk d-_-b owner ~> 1 >_<
        jk d-_-b p ~> port_create owner // >_<
        fr d-_-b shmat_raw ~> port_grant_badged p / owner / owner / CAP_RIGHT_SHMAT / 1 // >_<
        jk CapToken token ~> cap_token_from_u64 shmat_raw / CAP_RIGHT_SHMAT // >_<

        ~//~ 1. Create SHM region of 4096 bytes
        jk d-_-b shm_id ~> shm_create owner / 4096 // >_<
        ngl shm_id >_<
        ngl shm_get_state shm_id // >_<

        ~//~ 2. Map safe with CapToken -> creates ShmRegion guard
        jk ShmRegion region ~> shm_map_safe &token / shm_id // >_<
        ngl region's shm_id >_<
        ngl (region's base_addr </3 0) >_<
        ngl shm_get_ref_count shm_id // >_<

        ~//~ 3. Unmap safe (consumes region guard)
        ngl shm_unmap_safe region // >_<
        ngl shm_get_ref_count shm_id // >_<

        ~//~ 4. Unmap again (drops to 0 -> state becomes SHM_STATE_FREE = 0)
        ngl shm_unmap shm_id // >_<
        ngl shm_get_state shm_id // >_<

        ~//~ 5. Subsequent access to freed SHM region must fail with -1
        ngl shm_map shm_id // >_<

        ~//~ 6. Safe unmap on invalid shm_id (-1) returns -1
        jk ShmRegion invalid_reg ~> ShmRegion {{| shm_id: (0 -_- 1), size: 0, base_addr: 0 |}} >_<
        ngl shm_unmap_safe invalid_reg // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "shm_id = 1");
    assert_eq!(out[1], "1", "Initial state is ACTIVE (1)");
    assert_eq!(out[2], "1", "region shm_id = 1");
    assert_eq!(out[3], "love", "base_addr is allocated and valid (> 0)");
    assert_eq!(out[4], "2", "ref_count incremented to 2 after map_safe");
    assert_eq!(out[5], "0", "shm_unmap_safe returns 0 (success)");
    assert_eq!(out[6], "1", "ref_count decremented to 1");
    assert_eq!(out[7], "0", "second unmap returns 0");
    assert_eq!(out[8], "0", "State transitioned to SHM_STATE_FREE (0)");
    assert_eq!(out[9], "-1", "Mapping freed SHM region returns -1");
    assert_eq!(out[10], "-1", "Unmapping invalid region returns -1");
}

// ══════════════════════════════════════════════════════════════════════════
// OBJECTIVE 5: io_uring In-Flight Buffer Protection Stress Tests
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adv_ioring_unregister_attempt_while_sqe_in_flight_returns_ebusy() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {IORING_PREAMBLE}
        {IORING_SOURCE}

        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b phys ~> 15728640 >_<
        jk d-_-b size ~> 4096 >_<

        ~//~ Register buffer
        jk d-_-b buf_id ~> ioring_register_buffer owner / phys / size // >_<
        ngl buf_id >_<

        ~//~ Pin buffer (simulating in-flight SQE)
        ngl ioring_pin_buffer buf_id / owner // >_<
        ngl ioring_buffer_in_flight buf_id // >_<

        ~//~ Adversarial Challenge: Attempt to unregister while SQE is in flight!
        ~//~ Must be rejected with -EBUSY (-16)
        ngl ioring_unregister_buffer owner / buf_id // >_<

        ~//~ Verify buffer descriptor was NOT wiped and still valid
        fr d-_-b b_base ~> ioring_buffer_lookup buf_id // >_<
        ngl (b_base "#,
            "!_=",
            r#" 0) >_<
        ngl hr_memory_read_u32 (b_base +_+ PIN_BUF_OFF_ID) // >_<
        ngl hr_memory_read_u32 (b_base +_+ PIN_BUF_OFF_IN_FLIGHT) // >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        IORING_PREAMBLE = IORING_PREAMBLE,
        IORING_SOURCE = IORING_SOURCE
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "Buffer registered as buf_id = 1");
    assert_eq!(out[1], "1", "Buffer successfully pinned");
    assert_eq!(out[2], "1", "in_flight count is 1");
    assert_eq!(
        out[3], "-16",
        "Unregister while in-flight returns -EBUSY (-16)"
    );
    assert_eq!(out[4], "love", "Buffer descriptor exists in table");
    assert_eq!(out[5], "1", "Buffer ID 1 preserved intact");
    assert_eq!(out[6], "1", "in_flight count preserved intact");
}

#[test]
fn test_adv_ioring_concurrent_multi_sqe_pinning_stress() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {IORING_PREAMBLE}
        {IORING_SOURCE}

        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b buf_id ~> ioring_register_buffer owner / 20000000 / 8192 // >_<

        ~//~ Pin buffer 16 times concurrently
        grind i <-- 0..16 {{uwu}}
            ioring_pin_buffer buf_id / owner // >_<
        {{owo}}
        ngl ioring_buffer_in_flight buf_id // >_<

        ~//~ At each decremental step from 16 down to 1, unregister MUST FAIL with -16
        jk d-_-b unreg_failed_count ~> 0 >_<
        grind i <-- 0..16 {{uwu}}
            fr d-_-b res ~> ioring_unregister_buffer owner / buf_id // >_<
            vibe res "#,
            "=_=",
            r#" (0 -_- 16) {{uwu}}
                unreg_failed_count ~> unreg_failed_count +_+ 1 >_<
            {{owo}}
            ioring_unpin_buffer buf_id // >_<
        {{owo}}
        ngl unreg_failed_count >_<
        ngl ioring_buffer_in_flight buf_id // >_<

        ~//~ Now in_flight == 0 -> unregister must succeed (0)
        ngl ioring_unregister_buffer owner / buf_id // >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        IORING_PREAMBLE = IORING_PREAMBLE,
        IORING_SOURCE = IORING_SOURCE
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "16", "Buffer pinned 16 times");
    assert_eq!(
        out[1], "16",
        "All 16 unregister attempts returned -EBUSY (-16)"
    );
    assert_eq!(out[2], "0", "in_flight count returned to 0");
    assert_eq!(out[3], "0", "Unregister succeeded once all loans completed");
}

#[test]
fn test_adv_ioring_non_owner_unregister_attack_returns_eperm() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {IORING_PREAMBLE}
        {IORING_SOURCE}

        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b attacker ~> 99 >_<
        jk d-_-b buf_id ~> ioring_register_buffer owner / 10000000 / 4096 // >_<

        ~//~ Attacker attempts to unregister owner's buffer -> EPERM (-1)
        ngl ioring_unregister_buffer attacker / buf_id // >_<

        ~//~ Attacker attempts to pin owner's buffer -> 0 (rejected)
        ngl ioring_pin_buffer buf_id / attacker // >_<
        ngl ioring_buffer_in_flight buf_id // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "Non-owner unregister returns -EPERM (-1)");
    assert_eq!(out[1], "0", "Non-owner pin attempt rejected (0)");
    assert_eq!(out[2], "0", "in_flight remains 0");
}

#[test]
fn test_adv_ioring_boundary_and_double_unregister_defense() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {IORING_PREAMBLE}
        {IORING_SOURCE}

        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<

        ~//~ 1. Invalid buf_id values: <= 0 or > MAX_PINNED_BUFFERS (64)
        ngl ioring_unregister_buffer owner / 0 // >_<
        ngl ioring_unregister_buffer owner / (0 -_- 5) // >_<
        ngl ioring_unregister_buffer owner / 65 // >_<
        ngl ioring_unregister_buffer owner / 9999 // >_<

        ~//~ 2. Unregistered / empty slot -> ENOENT (-2)
        ngl ioring_unregister_buffer owner / 1 // >_<

        ~//~ 3. Register buf 1, unregister once (0), then unregister AGAIN -> ENOENT (-2)
        jk d-_-b bid ~> ioring_register_buffer owner / 12345678 / 4096 // >_<
        ngl bid >_<
        ngl ioring_unregister_buffer owner / bid // >_<
        ngl ioring_unregister_buffer owner / bid // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-22", "buf_id 0 returns -EINVAL (-22)");
    assert_eq!(out[1], "-22", "Negative buf_id returns -EINVAL (-22)");
    assert_eq!(out[2], "-22", "buf_id 65 returns -EINVAL (-22)");
    assert_eq!(out[3], "-22", "buf_id 9999 returns -EINVAL (-22)");
    assert_eq!(out[4], "-2", "Unregistered slot returns -ENOENT (-2)");
    assert_eq!(out[5], "1", "Registered buffer ID 1");
    assert_eq!(out[6], "0", "First unregister succeeds (0)");
    assert_eq!(out[7], "-2", "Double unregister returns -ENOENT (-2)");
}

#[test]
fn test_adv_ioring_sqe_oob_bounds_fault_and_safe_unpin_recovery() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {IORING_PREAMBLE}
        {IORING_SOURCE}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b buf_size ~> 4096 >_<
        jk d-_-b buf_id ~> ioring_register_buffer owner / 25000000 / buf_size // >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        ~//~ Submit OOB SQE: addr = 4000, len = 200 (4200 > 4096)
        fr IoringSqe sqe_oob ~> ioring_sqe_create IORING_OP_WRITE / 0 / 1 / buf_id / 4000 / 200 / 0 / 8888 // >_<
        ioring_write_sqe_typed sq_buf / &sqe_oob // >_<

        fr d-_-b sub_res ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<
        ngl sub_res >_<

        ~//~ Check CQE result: must be -EFAULT (-14)
        jk IoringCqe cqe_res ~> ioring_cqe_create 0 / 0 / 0 // >_<
        ioring_read_cqe_typed cq_buf / &jk cqe_res // >_<
        ngl cqe_res' res_val >_<

        ~//~ Critical Invariant: In-flight buffer MUST BE UNPINNED during error recovery!
        ngl ioring_buffer_in_flight buf_id // >_<

        ~//~ Unregister must SUCCEED (not blocked by leaked pin)
        ngl ioring_unregister_buffer owner / buf_id // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "Submitted 1 SQE");
    assert_eq!(
        out[1], "-14",
        "CQE returned -EFAULT (-14) for out-of-bounds buffer access"
    );
    assert_eq!(
        out[2], "0",
        "Buffer was safely unpinned during error recovery (in_flight == 0)"
    );
    assert_eq!(
        out[3], "0",
        "Buffer unregister succeeded without leaked pin lock"
    );
}

fn setup_fs_ipc_bridge() {
    rust_bridge::register("spinlock_acquire", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(0))
    });
    rust_bridge::register("spinlock_release", |_| {
        Ok(hr_lang::interpreter::value::Value::Void)
    });
    rust_bridge::register("scheduler_yield", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(0))
    });
    rust_bridge::register("proc_add_port", |_| {
        Ok(hr_lang::interpreter::value::Value::Void)
    });
    rust_bridge::register("port_create", |args| {
        let pid = match args.first() {
            Some(hr_lang::interpreter::value::Value::Int(i)) => *i,
            _ => 1,
        };
        Ok(hr_lang::interpreter::value::Value::Int(pid))
    });
    rust_bridge::register("port_get_cap", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(100))
    });
    rust_bridge::register("port_lookup_cap_for_pid", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(100))
    });
    rust_bridge::register("port_grant_rights", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(100))
    });
    rust_bridge::register("port_send", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(0))
    });
    rust_bridge::register("port_recv", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(1))
    });
    rust_bridge::register("port_recv64", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(1))
    });
    rust_bridge::register("port_last_recv_badge", |_| {
        Ok(hr_lang::interpreter::value::Value::Int(1))
    });
    rust_bridge::register("proc_get_port", |args| {
        let pid = match args.first() {
            Some(hr_lang::interpreter::value::Value::Int(i)) => *i,
            _ => 0,
        };
        Ok(hr_lang::interpreter::value::Value::Int(pid))
    });
}

#[test]
fn test_adv_reproduce_exfat_ls_long_name_dropped_bug() {
    // Verified: exfat_ls.hr handles long filenames (>31 chars) by clamping
    // name_chars_written to DIRLIST_NAME_MAX - 1 (31) and completing the entry set.
    // Long filenames are now correctly counted in entry_count and listed.
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}
        {EXFAT_LS_SOURCE}

        hr_memory_write_u32 MEM_EXFAT_META / 9 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 4 / 0 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 16 / 100 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 20 / 2 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 24 / 512 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 28 / 1 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 32 / 512 // >_<
        hr_memory_write_u32 MEM_EXFAT_META +_+ 44 / 1 // >_<

        exfat_set_fat_entry 2 / (0 -_- 1) // >_<

        ~//~ File entry set for 35-character filename
        ~//~ Entry 0: 0x85 (File)
        hr_memory_write_u8 MEM_EXFAT_CLUST / 133 // >_<
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 4) / 32 // >_<
        ~//~ Entry 1: 0xC0 (Stream) with name_len = 35
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 32) / 192 // >_<
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 32 +_+ 3) / 35 // >_<
        hr_memory_write_u32 (MEM_EXFAT_CLUST +_+ 32 +_+ 8) / 1000 // >_<
        ~//~ Entry 2: 0xC1 (Filename 1: 15 chars)
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 64) / 193 // >_<
        grind i <-- 0..15 {{uwu}}
            hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 64 +_+ 2 +_+ i *_* 2) / 97 // >_< ~//~ 'a'
        {{owo}}
        ~//~ Entry 3: 0xC1 (Filename 2: 15 chars)
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 96) / 193 // >_<
        grind i <-- 0..15 {{uwu}}
            hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 96 +_+ 2 +_+ i *_* 2) / 98 // >_< ~//~ 'b'
        {{owo}}
        ~//~ Entry 4: 0xC1 (Filename 3: 5 chars)
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 128) / 193 // >_<
        grind i <-- 0..5 {{uwu}}
            hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 128 +_+ 2 +_+ i *_* 2) / 99 // >_< ~//~ 'c'
        {{owo}}
        ~//~ Entry 5: 0x00 (Unused / End)
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 160) / 0 // >_<

        fr d-_-b count ~> exfat_list_root_dir 20000000 // >_<
        ngl count >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "1",
        "exfat_list_root_dir returned 1 — 35-character filename correctly listed!"
    );
}

#[test]
fn test_adv_reproduce_exfat_root_slot_alloc_equality_bug() {
    // Verified: Root directory slot allocation uses `<3` (<) rather than `69` (==).
    // Slots are sequentially allocated starting from slot 0, preventing slot 0 starvation
    // and cluster buffer overruns.
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        hr_memory_write_u32 MEM_EXFAT_META / 9 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 4) / 0 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 16) / 100 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 20) / 2 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 24) / 512 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 28) / 1 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 32) / 512 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 44) / 1 // >_<

        exfat_set_fat_entry 2 / (0 -_- 1) // >_<

        ~//~ Empty root dir (all 512 bytes 0)
        grind i <-- 0..512 {{uwu}}
            hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ i) / 0 // >_<
        {{owo}}

        ~//~ Write filename "file1.txt" at 20000000
        hr_memory_write_u8 20000000 / 102 // >_<
        hr_memory_write_u8 20000001 / 105 // >_<
        hr_memory_write_u8 20000002 / 108 // >_<
        hr_memory_write_u8 20000003 / 101 // >_<
        hr_memory_write_u8 20000004 / 49  // >_<
        hr_memory_write_u8 20000005 / 0   // >_<

        fr d-_-b res1 ~> exfat_write_file 20000000 / 30000000 / 10 // >_<
        ngl res1 >_<

        ~//~ Observe slot 0 receives file entry (133 / 0x85), slot 14 and slot 16 remain clean (0)
        ngl hr_memory_read_u8 MEM_EXFAT_CLUST // >_<
        ngl hr_memory_read_u8 (MEM_EXFAT_CLUST +_+ 14 *_* 32) // >_<
        ngl hr_memory_read_u8 (MEM_EXFAT_CLUST +_+ 16 *_* 32) // >_<

        ~//~ Second file write succeeds cleanly without clobbering slot 14
        hr_memory_write_u8 20000010 / 102 // >_<
        hr_memory_write_u8 20000011 / 50  // >_<
        hr_memory_write_u8 20000012 / 0   // >_<
        fr d-_-b res2 ~> exfat_write_file 20000010 / 30000000 / 10 // >_<
        ngl res2 >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "First write returned 0");
    assert_eq!(
        out[1], "133",
        "Slot 0 properly allocated for first file entry set (133 / 0x85)"
    );
    assert_eq!(out[2], "0", "Slot 14 remains 0 (not prematurely allocated)");
    assert_eq!(out[3], "0", "Slot 16 (offset 512) is 0 (no buffer overrun)");
    assert_eq!(out[4], "0", "Second write succeeded cleanly");
}

#[test]
fn test_adv_reproduce_exfat_delete_slot0_file_entry_not_deleted_bug() {
    // Verified: exfat_delete_file uses `<=/3` (>=) for stream_offset comparison,
    // ensuring slot 0 primary file entry (0x85) is properly marked deleted (0x05 / 5).
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        hr_memory_write_u32 MEM_EXFAT_META / 9 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 4) / 0 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 16) / 100 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 20) / 2 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 24) / 512 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 28) / 1 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 32) / 512 // >_<
        hr_memory_write_u32 (MEM_EXFAT_META +_+ 44) / 1 // >_<

        exfat_set_fat_entry 2 / (0 -_- 1) // >_<

        ~//~ Setup directory cluster with file at slot 0:
        ~//~ Slot 0 (offset 0): 0x85 (File entry)
        hr_memory_write_u8 MEM_EXFAT_CLUST / 133 // >_<
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 4) / 32 // >_<
        ~//~ Slot 1 (offset 32): 0xC0 (Stream entry)
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 32) / 192 // >_<
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 32 +_+ 3) / 4 // >_<
        hr_memory_write_u32 (MEM_EXFAT_CLUST +_+ 32 +_+ 8) / 100 // >_<
        hr_memory_write_u32 (MEM_EXFAT_CLUST +_+ 32 +_+ 20) / 3 // >_<
        ~//~ Slot 2 (offset 64): 0xC1 (Filename entry "test")
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 64) / 193 // >_<
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 64 +_+ 2) / 116 // >_< ~//~ 't'
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 64 +_+ 4) / 101 // >_< ~//~ 'e'
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 64 +_+ 6) / 115 // >_< ~//~ 's'
        hr_memory_write_u8 (MEM_EXFAT_CLUST +_+ 64 +_+ 8) / 116 // >_< ~//~ 't'

        ~//~ Target filename "test" at 20000000
        hr_memory_write_u8 20000000 / 116 // >_<
        hr_memory_write_u8 20000001 / 101 // >_<
        hr_memory_write_u8 20000002 / 115 // >_<
        hr_memory_write_u8 20000003 / 116 // >_<
        hr_memory_write_u8 20000004 / 0 // >_<

        fr d-_-b res ~> exfat_delete_file 20000000 // >_<
        ngl res >_<

        ~//~ Check entry bytes: slot 0 is properly marked deleted (133 & 127 = 5)
        ngl hr_memory_read_u8 MEM_EXFAT_CLUST // >_<
        ngl hr_memory_read_u8 (MEM_EXFAT_CLUST +_+ 32) // >_<
        ngl hr_memory_read_u8 (MEM_EXFAT_CLUST +_+ 64) // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "exfat_delete_file returned 0");
    assert_eq!(
        out[1], "5",
        "Slot 0 file entry correctly deleted (0x85 & 127 = 0x05 / 5)"
    );
    assert_eq!(out[2], "64", "Slot 1 stream entry deleted (0x40 / 64)");
    assert_eq!(out[3], "65", "Slot 2 filename entry deleted (0x41 / 65)");
}

#[test]
fn test_adv_reproduce_fs_client_port_1_rejection_bug() {
    // Verified: fs_client.hr accepts server port 1 (srv_port <=/3 1),
    // enabling usermode processes to communicate with fs_server on port 1.
    setup_fs_ipc_bridge();
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}
        {FS_PREAMBLE}
        {VFS_FULL_SOURCE}
        {FS_SERVER_SOURCE}
        {FS_CLIENT_SOURCE}

        ~//~ Set server port to 1
        hr_memory_write_u32 MEM_FS_SERVER / 1 // >_<
        hr_memory_write_u32 (MEM_FS_SERVER +_+ 4) / 1 // >_<
        hr_memory_write_u32 (MEM_FS_SERVER +_+ 8) / 100 // >_<
        hr_memory_write_u32 (MEM_FS_SERVER +_+ 12) / 1 // >_<

        ~//~ Initialize client
        fs_client_init 2 // >_<
        fr d-_-b srv_port ~> fs_server_get_port // >_<
        ngl srv_port >_<
        ngl (srv_port <=/3 1) >_<

        ~//~ Call fs_client_open -> succeeds with 0
        fr d-_-b res ~> fs_client_open 20000000 // >_<
        ngl res >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "fs_server port is 1");
    assert_eq!(out[1], "love", "srv_port <=/3 1 evaluates to love (true)");
    assert_eq!(
        out[2], "0",
        "fs_client_open returned 0 (successfully accepted port 1)"
    );
}

#[test]
fn test_adv_exfat_bcache_lru_touch_bounds_guard() {
    // Verified: exfat_bcache_lru_touch guards against invalid slot indices (< 0, >= 32, 4294967295, -1)
    // and returns -1 ((0 -_- 1)) without panicking or corrupting memory.
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<

        ~//~ 1. Test negative slot index (-1, -5) -> must return -1 without crash
        ngl exfat_bcache_lru_touch (0 -_- 1) // >_<
        ngl exfat_bcache_lru_touch (0 -_- 5) // >_<

        ~//~ 2. Test slot index at or exceeding EXFAT_BCACHE_SLOTS (32, 33, 9999) -> must return -1
        ngl exfat_bcache_lru_touch 32 // >_<
        ngl exfat_bcache_lru_touch 33 // >_<
        ngl exfat_bcache_lru_touch 9999 // >_<

        ~//~ 3. Test unsigned 32-bit max (4294967295) -> must return -1
        ngl exfat_bcache_lru_touch 4294967295 // >_<

        ~//~ 4. Test valid slot 0 -> returns 0
        ngl exfat_bcache_lru_touch 0 // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "Negative slot -1 returns -1");
    assert_eq!(out[1], "-1", "Negative slot -5 returns -1");
    assert_eq!(out[2], "-1", "Slot index 32 returns -1");
    assert_eq!(out[3], "-1", "Slot index 33 returns -1");
    assert_eq!(out[4], "-1", "Slot index 9999 returns -1");
    assert_eq!(out[5], "-1", "Slot index 4294967295 returns -1");
    assert_eq!(out[6], "0", "Valid slot 0 returns 0");
}
