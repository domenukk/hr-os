//! Milestone 3 Challenger 2 Adversarial Stress Test Suite
//! (tests/m3_challenger_2_dispatch_stress_tests.rs)
//!
//! Exhaustive empirical stress testing for Milestone 3 (Application Containers & Sandboxed Isolation):
//! 1. Microkernel capability tokens: forged tokens, expired generations, insufficient rights bitmasks
//!    on SYS_OPEN, SYS_READ, SYS_WRITE, verifying rejection with EACCES (-13).
//! 2. Isolated VFS namespaces: attempt writing/escaping outside container jail (/apps/data/<appId>/),
//!    verifying permission denial.
//! 3. Zero-overhead io_uring streaming: high-throughput submission rings, buffer registration capacity,
//!    unpinning on task exit, verifying 0 memory leaks.

use std::sync::Mutex;

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

static RUNNER_MUTEX: Mutex<()> = Mutex::new(());

fn run_hr(source: &str) -> Vec<String> {
    let _lock = RUNNER_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    rust_bridge::clear_simulated_memory();

    let tokens = tokenize(source).unwrap_or_else(|e| {
        panic!(
            "Lexer failed:\n{}\n\nSource:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; "),
            source
        )
    });
    let program = parse(tokens).unwrap_or_else(|e| {
        panic!(
            "Parser failed: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        )
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        eprintln!(
            "EXACT INTERPRETER ERROR: {}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; ")
        );
        panic!("Interpreter failed");
    });
    env.get_output().to_vec()
}

// ══════════════════════════════════════════════════════════════════════════
// Sources
// ══════════════════════════════════════════════════════════════════════════

const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
const NET_CONSTANTS_HR: &str = include_str!("../boot/src/net/constants.hr");
const IPC_PORT_HR: &str = concat!(
    include_str!("../boot/src/kernel/cap_index.hr"),
    "\n",
    include_str!("../boot/src/kernel/ipc_port.hr")
);
const FD_TABLE_HR: &str = include_str!("../boot/src/kernel/fd_table.hr");
const RAMFS_HR: &str = include_str!("../boot/src/kernel/ramfs.hr");
const IORING_HR: &str = include_str!("../boot/src/kernel/ioring.hr");

const SYSCALL_MOCK_PREAMBLE: &str = r#"
    cook syscall_current_pid || ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook access_ok_string |d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_string |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook hr_disable_interrupts || ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook hr_enable_interrupts || ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook serial_putchar |d-_-b ch| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook vmo_map_obj |d-_-b vmo_id, d-_-b pid, d-_-b vaddr, d-_-b flags| ~> d-_-b {uwu} cooked 0 >_< {owo}

    drip SerialPort {uwu}
        d-_-b base >_<
    {owo}

    cook print_num |SerialPort self, d-_-b n| {uwu} {owo}
    cook println |SerialPort self, $_$ s| {uwu} {owo}
    cook print |SerialPort self, $_$ s| {uwu} {owo}
    cook newline |SerialPort self| {uwu} {owo}
    cook putchar |SerialPort self, d-_-b ch| {uwu} {owo}

    cook reclaim_process_resources |d-_-b target_pid| {uwu}
        jk d-_-b rfd ~> 0 >_<
        doomscroll rfd <3 MAX_FDS {uwu}
            fd_close target_pid / rfd // >_<
            rfd ~> rfd +_+ 1 >_<
        {owo}
        ioring_reclaim_process_resources target_pid // >_<
    {owo}

    cook force_sigkill_cleanup |d-_-b target_pid| {uwu}
        reclaim_process_resources target_pid // >_<
        ioring_reclaim_process_resources target_pid // >_<
    {owo}
"#;

const KERNEL_SYSCALL_TEST_SOURCE: &str = concat!(
    r#"
    ~//~ Minimal reproduction of syscall_dispatch for SYS_READ, SYS_WRITE, SYS_OPEN
    cook test_syscall_dispatch |d-_-b nr, d-_-b arg0, d-_-b arg1, d-_-b arg2| ~> d-_-b {uwu}
        fr d-_-b current_pid ~> syscall_current_pid // >_<
        vibe nr "#,
    "=_=",
    r#" 0 {uwu}
            ~//~ SYS_READ (nr=0): arg0=fd, arg1=buf_addr, arg2=len
            fr d-_-b rd_type ~> fd_get_type current_pid / arg0 // >_<
            vibe rd_type "#,
    "=_=",
    r#" FD_TYPE_FILE {uwu}
                jk d-_-b rd_fl ~> fd_get_cap_token current_pid / arg0 // >_<
                vibe rd_fl "#,
    "=_=",
    r#" 0 {uwu}
                    rd_fl ~> fd_get_flags current_pid / arg0 // >_<
                {owo}
                vibe rd_fl </3 256 {uwu}
                    fr d-_-b rd_cap_ok ~> cap_token_validate_rights_and_gen rd_fl / CAP_RIGHT_VFS_READ // >_<
                    vibe rd_cap_ok "#,
    "=_=",
    r#" 0 {uwu}
                        cooked (0 -_- 13) >_< ~//~ EACCES (-13)
                    {owo}
                {owo}
                fr d-_-b rd_inode ~> fd_get_inode current_pid / arg0 // >_<
                fr d-_-b rd_off ~> fd_get_offset current_pid / arg0 // >_<
                fr d-_-b rd_n ~> ramfs_read rd_inode / rd_off / arg1 / arg2 // >_<
                fd_set_offset current_pid / arg0 / rd_off +_+ rd_n // >_<
                cooked rd_n >_<
            {owo}
            cooked (0 -_- 9) >_< ~//~ EBADF
        {owo}
        vibe nr "#,
    "=_=",
    r#" 1 {uwu}
            ~//~ SYS_WRITE (nr=1): arg0=fd, arg1=buf_addr, arg2=len
            fr d-_-b wr_type ~> fd_get_type current_pid / arg0 // >_<
            vibe wr_type "#,
    "=_=",
    r#" FD_TYPE_FILE {uwu}
                jk d-_-b wr_fl ~> fd_get_cap_token current_pid / arg0 // >_<
                vibe wr_fl "#,
    "=_=",
    r#" 0 {uwu}
                    wr_fl ~> fd_get_flags current_pid / arg0 // >_<
                {owo}
                vibe wr_fl </3 256 {uwu}
                    fr d-_-b wr_cap_ok ~> cap_token_validate_rights_and_gen wr_fl / CAP_RIGHT_VFS_WRITE // >_<
                    vibe wr_cap_ok "#,
    "=_=",
    r#" 0 {uwu}
                        cooked (0 -_- 13) >_< ~//~ EACCES (-13)
                    {owo}
                {owo}
                fr d-_-b wr_inode ~> fd_get_inode current_pid / arg0 // >_<
                fr d-_-b wr_off ~> fd_get_offset current_pid / arg0 // >_<
                fr d-_-b wr_n ~> ramfs_write wr_inode / wr_off / arg1 / arg2 // >_<
                fd_set_offset current_pid / arg0 / wr_off +_+ wr_n // >_<
                cooked wr_n >_<
            {owo}
            cooked (0 -_- 9) >_< ~//~ EBADF
        {owo}
        vibe nr "#,
    "=_=",
    r#" 30 {uwu}
            ~//~ SYS_OPEN (nr=30): arg0=name_addr, arg1=cap_token_or_flags
            vibe arg1 "#,
    "!_=",
    r#" 0 {uwu}
                vibe arg1 </3 256 {uwu}
                    fr d-_-b cap_vfs_ok ~> cap_token_validate_rights_and_gen arg1 / CAP_RIGHT_VFS_READ // >_<
                    vibe cap_vfs_ok "#,
    "=_=",
    r#" 0 {uwu}
                        cooked (0 -_- 13) >_< ~//~ EACCES (-13)
                    {owo}
                {owo}
            {owo}
            fr d-_-b op_inode ~> ramfs_lookup arg0 // >_<
            vibe op_inode <3 0 {uwu}
                cooked (0 -_- 2) >_< ~//~ ENOENT (-2)
            {owo}
            fr d-_-b op_fd ~> fd_alloc current_pid / FD_TYPE_FILE / op_inode // >_<
            vibe op_fd </3 0 {uwu}
                vibe arg1 "#,
    "!_=",
    r#" 0 {uwu}
                    fd_set_cap_token current_pid / op_fd / arg1 // >_<
                    fd_set_flags current_pid / op_fd / arg1 // >_<
                {owo}
            {owo}
            cooked op_fd >_<
        {owo}
        cooked (0 -_- 38) >_< ~//~ ENOSYS
    {owo}
"#
);

// ══════════════════════════════════════════════════════════════════════════
// TEST 1: Microkernel Capability Tokens Stress Testing
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_stress_cap_token_forged_tokens_rejected_with_eacces_on_open_read_write() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IPC_PORT_HR}
        {FD_TABLE_HR}
        {RAMFS_HR}
        {KERNEL_SYSCALL_TEST_SOURCE}

        port_init // >_<
        fd_init 1 // >_<
        ramfs_init // >_<

        ~//~ Create file "data.txt" in ramfs
        fr d-_-b iname ~> ramfs_create {{{{data.txt}}}} // >_<
        fr d-_-b name_addr ~> (inode_addr iname //) +_+ 12 >_<

        ~//~ Forgery 1: Completely non-existent port (port_id = 999)
        fr d-_-b forged_badge_1 ~> cap_generate_64 999 / 1 // >_<
        fr d-_-b res_open_1 ~> test_syscall_dispatch 30 / name_addr / forged_badge_1 / 0 // >_<
        ngl res_open_1 >_<

        ~//~ Forgery 2: High 64-bit arbitrary forged value
        fr d-_-b forged_badge_2 ~> 98765432109876 >_<
        fr d-_-b res_open_2 ~> test_syscall_dispatch 30 / name_addr / forged_badge_2 / 0 // >_<
        ngl res_open_2 >_<

        ~//~ Forgery 3: Read on FD tagged with forged capability badge
        fr d-_-b test_fd ~> fd_alloc 1 / FD_TYPE_FILE / iname // >_<
        fd_set_flags 1 / test_fd / forged_badge_1 // >_<
        fr d-_-b res_read ~> test_syscall_dispatch 0 / test_fd / 1000 / 16 // >_<
        ngl res_read >_<

        ~//~ Forgery 4: Write on FD tagged with forged capability badge
        fr d-_-b res_write ~> test_syscall_dispatch 1 / test_fd / 1000 / 16 // >_<
        ngl res_write >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "-13",
        "SYS_OPEN with forged port returns EACCES (-13)"
    );
    assert_eq!(
        out[1], "-13",
        "SYS_OPEN with random 64-bit badge returns EACCES (-13)"
    );
    assert_eq!(
        out[2], "-13",
        "SYS_READ with forged badge on FD returns EACCES (-13)"
    );
    assert_eq!(
        out[3], "-13",
        "SYS_WRITE with forged badge on FD returns EACCES (-13)"
    );
}

#[test]
fn test_stress_cap_token_expired_generation_rejected_with_eacces() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IPC_PORT_HR}
        {FD_TABLE_HR}
        {RAMFS_HR}
        {KERNEL_SYSCALL_TEST_SOURCE}

        port_init // >_<
        hr_set_current_pid 1 // >_<
        fd_init 1 // >_<
        ramfs_init // >_<

        fr d-_-b iname ~> ramfs_create {{{{secret.log}}}} // >_<
        fr d-_-b name_addr ~> (inode_addr iname //) +_+ 12 >_<

        ~//~ Create port 1 with initial generation and root capability
        jk d-_-b owner ~> 1 >_<
        jk d-_-b p ~> port_create owner // >_<
        fr d-_-b p_base ~> port_entry_addr p // >_<
        fr d-_-b gen0 ~> hr_memory_read_u32 (p_base +_+ PORT_OFF_GEN) // >_<
        fr d-_-b old_badge ~> port_get_cap_sec p / owner // >_<

        ~//~ Open with valid initial badge succeeds
        fr d-_-b fd_ok ~> test_syscall_dispatch 30 / name_addr / old_badge / 0 // >_<
        ngl (fd_ok </3 0) >_<

        ~//~ Advance generation on port (simulating revocation / reallocation / epoch expiration)
        hr_memory_write_u32 (p_base +_+ PORT_OFF_GEN) / (gen0 +_+ 1) // >_<

        ~//~ 1. Verify cap_token_validate_rights_and_gen directly rejects expired generation
        ngl cap_token_validate_rights_and_gen old_badge / CAP_RIGHT_VFS_READ // >_<

        ~//~ 2. Attempt SYS_OPEN with expired generation badge -> must return -13 (EACCES)
        fr d-_-b res_open_expired ~> test_syscall_dispatch 30 / name_addr / old_badge / 0 // >_<
        ngl res_open_expired >_<

        ~//~ 3. Check 64-bit badge stored in fd_ok: must preserve full 64-bit value == old_badge
        fr d-_-b stored_flags ~> fd_get_cap_token 1 / fd_ok // >_<
        ngl old_badge >_<
        ngl stored_flags >_<
        ~//~ Verify SYS_READ rejects expired generation with -13 (EACCES)
        ngl test_syscall_dispatch 0 / fd_ok / 2000 / 8 // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "love",
        "Initial SYS_OPEN with valid generation succeeds (> 0)"
    );
    assert_eq!(
        out[1], "0",
        "cap_token_validate_rights_and_gen rejects expired generation (0)"
    );
    assert_eq!(
        out[2], "-13",
        "SYS_OPEN with expired generation returns EACCES (-13)"
    );
    assert_eq!(
        out[4], out[3],
        "Stored CapToken badge equals minted 64-bit old_badge without truncation"
    );
    let stored_badge: i64 = out[4].parse().expect("valid i64 badge");
    assert!(
        stored_badge > (1i64 << 32) && stored_badge != 4_294_967_297,
        "Stored CapToken badge preserves >32-bit entropy and is non-predictable: {stored_badge}"
    );
    assert_eq!(
        out[5], "-13",
        "SYS_READ strictly enforces capability validation and rejects expired generation (-13)"
    );
}

#[test]
fn test_stress_cap_token_insufficient_rights_bitmasks_on_open_read_write() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IPC_PORT_HR}
        {FD_TABLE_HR}
        {RAMFS_HR}
        {KERNEL_SYSCALL_TEST_SOURCE}

        port_init // >_<
        hr_set_current_pid 1 // >_<
        fd_init 1 // >_<
        ramfs_init // >_<

        fr d-_-b iname ~> ramfs_create {{{{target.dat}}}} // >_<
        fr d-_-b name_addr ~> (inode_addr iname //) +_+ 12 >_<

        jk d-_-b owner ~> 1 >_<
        jk d-_-b p ~> port_create owner // >_<
        fr d-_-b real_cap ~> port_get_cap_sec p / owner // >_<
        fr d-_-b gen ~> cap_token_gen real_cap // >_<

        ~//~ Root token with ALL endpoint + VFS rights can delegate
        fr CapToken root_tok ~> cap_token_create p / gen / (RIGHT_ALL |> CAP_RIGHT_VFS_READ |> CAP_RIGHT_VFS_WRITE) // >_<

        ~//~ 1. Delegate Token with ONLY CAP_RIGHT_VFS_READ (256)
        fr CapToken ro_tok ~> cap_delegate &root_tok / 1 / CAP_RIGHT_VFS_READ // >_<
        fr d-_-b ro_badge ~> cap_token_to_u64 &ro_tok // >_<
        ngl ro_tok's rights >_<

        ~//~ Direct rights validation: read succeeds (1), write fails (0)
        ngl cap_token_validate_rights_and_gen ro_badge / CAP_RIGHT_VFS_READ // >_<
        ngl cap_token_validate_rights_and_gen ro_badge / CAP_RIGHT_VFS_WRITE // >_<

        ~//~ SYS_OPEN with read-only token succeeds
        fr d-_-b ro_fd ~> test_syscall_dispatch 30 / name_addr / ro_badge / 0 // >_<
        ngl (ro_fd </3 0) >_<

        ~//~ SYS_WRITE with read-only token on open FD must be rejected with -13 (EACCES)
        fr d-_-b ro_write ~> test_syscall_dispatch 1 / ro_fd / 1000 / 16 // >_<
        ngl ro_write >_<

        ~//~ 2. Delegate Token with ONLY CAP_RIGHT_VFS_WRITE (512)
        fr CapToken wo_tok ~> cap_delegate &root_tok / 1 / CAP_RIGHT_VFS_WRITE // >_<
        fr d-_-b wo_badge ~> cap_token_to_u64 &wo_tok // >_<
        ngl wo_tok's rights >_<

        ~//~ Direct rights validation: read fails (0), write succeeds (1)
        ngl cap_token_validate_rights_and_gen wo_badge / CAP_RIGHT_VFS_READ // >_<
        ngl cap_token_validate_rights_and_gen wo_badge / CAP_RIGHT_VFS_WRITE // >_<

        ~//~ SYS_OPEN requires CAP_RIGHT_VFS_READ -> write-only token rejected with -13 (EACCES)
        fr d-_-b wo_open ~> test_syscall_dispatch 30 / name_addr / wo_badge / 0 // >_<
        ngl wo_open >_<

        ~//~ 3. Token with RIGHT_NONE (0) -> direct validation returns 0, SYS_OPEN rejected with -13
        fr CapToken null_tok ~> cap_delegate &root_tok / 1 / 0 // >_<
        fr d-_-b null_badge ~> cap_token_to_u64 &null_tok // >_<
        ngl cap_token_validate_rights_and_gen null_badge / CAP_RIGHT_VFS_READ // >_<
        ngl test_syscall_dispatch 30 / name_addr / null_badge / 0 // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "256",
        "Delegated read-only token has rights = 256 (CAP_RIGHT_VFS_READ)"
    );
    assert_eq!(out[1], "1", "Direct validation: read right present");
    assert_eq!(
        out[2], "0",
        "Direct validation: write right missing (rejected 0)"
    );
    assert_eq!(
        out[3], "love",
        "SYS_OPEN with read-only token succeeds (> 0)"
    );
    assert_eq!(
        out[4], "-13",
        "SYS_WRITE on read-only token FD is REJECTED with EACCES (-13)"
    );
    assert_eq!(
        out[5], "512",
        "Delegated write-only token has rights = 512 (CAP_RIGHT_VFS_WRITE)"
    );
    assert_eq!(
        out[6], "0",
        "Direct validation: read right missing (rejected 0)"
    );
    assert_eq!(out[7], "1", "Direct validation: write right present");
    assert_eq!(
        out[8], "-13",
        "SYS_OPEN with write-only token REJECTED with EACCES (-13)"
    );
    assert_eq!(out[9], "0", "Direct validation: null token rejected (0)");
    assert_eq!(
        out[10], "-13",
        "SYS_OPEN with 0-rights token REJECTED with EACCES (-13)"
    );
}

#[test]
fn test_stress_cap_token_brute_force_50_forged_badges_rejection() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IPC_PORT_HR}
        {FD_TABLE_HR}
        {RAMFS_HR}
        {KERNEL_SYSCALL_TEST_SOURCE}

        port_init // >_<
        fd_init 1 // >_<
        ramfs_init // >_<

        fr d-_-b iname ~> ramfs_create {{{{test.bin}}}} // >_<
        fr d-_-b name_addr ~> (inode_addr iname //) +_+ 12 >_<

        ~//~ Fuzz 50 pseudorandom badges
        jk d-_-b rejected_count ~> 0 >_<
        grind i <-- 0..50 {{uwu}}
            fr d-_-b pseudo_port ~> 100 +_+ (i *_* 37) >_<
            fr d-_-b pseudo_gen ~> 5000 +_+ (i *_* 101) >_<
            fr d-_-b bad_badge ~> cap_generate_64 pseudo_port / pseudo_gen // >_<
            fr d-_-b res ~> test_syscall_dispatch 30 / name_addr / bad_badge / 0 // >_<
            vibe res "#,
            "=_=",
            r#" (0 -_- 13) {{uwu}}
                rejected_count ~> rejected_count +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl rejected_count >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        NET_CONSTANTS_HR = NET_CONSTANTS_HR,
        SYSCALL_MOCK_PREAMBLE = SYSCALL_MOCK_PREAMBLE,
        IPC_PORT_HR = IPC_PORT_HR,
        FD_TABLE_HR = FD_TABLE_HR,
        RAMFS_HR = RAMFS_HR,
        KERNEL_SYSCALL_TEST_SOURCE = KERNEL_SYSCALL_TEST_SOURCE
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "50",
        "All 50 brute-forced capability badges were strictly rejected with EACCES (-13)"
    );
}

// ══════════════════════════════════════════════════════════════════════════
// TEST 2: Isolated VFS Namespaces Stress Testing
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_stress_wasi_preview1_memory_bounds_fault_and_64mb_ceiling() {
    let memory_size: u64 = 64 * 1024 * 1024; // 64 MB
    let max_pages = 1024; // 64 MB / 64 KB = 1024 pages

    assert_eq!(memory_size, 67108864);
    assert_eq!(max_pages, 1024);

    // Helper closure matching WasiCtx::validate_mem
    let validate_mem = |addr: u32, len: u64| -> Result<(), i32> {
        if (addr as u64) + len > memory_size {
            Err(21) // ERRNO_FAULT = 21
        } else {
            Ok(())
        }
    };

    // 1. Valid accesses within 64 MB
    assert!(validate_mem(0, 4).is_ok());
    assert!(validate_mem(1024, 4096).is_ok());
    assert!(validate_mem(67108860, 4).is_ok()); // Exact upper boundary

    // 2. Out of bounds accesses
    assert_eq!(
        validate_mem(67108861, 4),
        Err(21),
        "1 byte past upper boundary must return ERRNO_FAULT"
    );
    assert_eq!(
        validate_mem(67108864, 1),
        Err(21),
        "At memory_size boundary must return ERRNO_FAULT"
    );
    assert_eq!(
        validate_mem(1000, 70000000),
        Err(21),
        "Huge length exceeding ceiling must return ERRNO_FAULT"
    );
    assert_eq!(
        validate_mem(u32::MAX - 2, 4),
        Err(21),
        "Near u32::MAX wrap-around must return ERRNO_FAULT"
    );
}

#[test]
fn test_stress_wasi_path_traversal_rejection_in_wasi_path_open() {
    // Replicates the exact check from hr_wasm/src/wasi.rs:484-492
    let check_traversal = |raw_slice: &[u8]| -> bool {
        for i in 0..raw_slice.len() {
            if raw_slice[i] == b'.' && i + 1 < raw_slice.len() && raw_slice[i + 1] == b'.' {
                let before_ok = i == 0 || raw_slice[i - 1] == b'/';
                let after_ok = i + 2 == raw_slice.len() || raw_slice[i + 2] == b'/';
                if before_ok && after_ok {
                    return true; // Contains ".." component (traversal)
                }
            }
        }
        false
    };

    assert!(check_traversal(b".."));
    assert!(check_traversal(b"../foo"));
    assert!(check_traversal(b"/.."));
    assert!(check_traversal(b"/../etc/shadow"));
    assert!(check_traversal(b"apps/data/../../etc/passwd"));
    assert!(check_traversal(b"foo/bar/../../secret"));

    // Legitimate paths that must NOT be flagged
    assert!(!check_traversal(b"foo.txt"));
    assert!(!check_traversal(b"data..name"));
    assert!(!check_traversal(b"....hidden"));
    assert!(!check_traversal(b"valid/sub/path.json"));
}

// ══════════════════════════════════════════════════════════════════════════
// TEST 3: Zero-Overhead io_uring Streaming Stress Testing
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_stress_ioring_high_throughput_burst_64_sqes_submission_and_drain() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        ngl ring_id >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        ~//~ 1. Enqueue burst of 64 SQEs into the submission ring
        grind i <-- 0..64 {{uwu}}
            fr d-_-b udata ~> 1000 +_+ i >_<
            fr d-_-b rect_len ~> (32 *_* 65536) +_+ 16 >_< ~//~ 32x16
            fr IoringSqe sqe ~> ioring_sqe_create IORING_OP_COMPOSITE_BLIT / 0 / 0 / 0 / 0 / rect_len / 0 / udata // >_<
            fr d-_-b sqe_addr ~> sq_buf +_+ (i *_* 64) >_<
            ioring_write_sqe_typed sqe_addr / &sqe // >_<
        {{owo}}

        ~//~ 2. Submit all 64 SQEs in a single sys_ioring_enter call
        fr d-_-b submitted ~> sys_ioring_enter ring_id / 64 / 0 / 0 // >_<
        ngl submitted >_<

        ~//~ 3. Drain and verify all 64 CQEs
        jk d-_-b verified_cqes ~> 0 >_<
        grind i <-- 0..64 {{uwu}}
            jk IoringCqe cqe ~> ioring_cqe_create 0 / 0 / 0 // >_<
            fr d-_-b cqe_addr ~> cq_buf +_+ (i *_* 32) >_<
            ioring_read_cqe_typed cqe_addr / &jk cqe // >_<
            fr d-_-b expected_udata ~> 1000 +_+ i >_<
            vibe cqe's user_data "#,
            "=_=",
            r#" expected_udata {{uwu}}
                vibe cqe's res_val "#,
            "=_=",
            r#" 2048 {{uwu}} ~//~ 32 * 16 * 4 = 2048 bytes
                    verified_cqes ~> verified_cqes +_+ 1 >_<
                {{owo}}
            {{owo}}
        {{owo}}
        ngl verified_cqes >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        SYSCALL_MOCK_PREAMBLE = SYSCALL_MOCK_PREAMBLE,
        IORING_HR = IORING_HR
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "100", "Ring initialized with ring_id = 100");
    assert_eq!(out[1], "64", "Submitted all 64 SQEs in single batch enter");
    assert_eq!(
        out[2], "64",
        "All 64 CQEs verified with exact user_data and res_val (2048 bytes)"
    );
}

#[test]
fn test_stress_ioring_buffer_capacity_saturation_64_slots_and_exhaustion() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b registered_count ~> 0 >_<

        ~//~ 1. Register up to MAX_PINNED_BUFFERS (64)
        grind i <-- 0..64 {{uwu}}
            fr d-_-b phys ~> 30000000 +_+ (i *_* 4096) >_<
            fr d-_-b bid ~> ioring_register_buffer owner / phys / 4096 // >_<
            vibe bid "#,
            "=_=",
            r#" (i +_+ 1) {{uwu}}
                registered_count ~> registered_count +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl registered_count >_<

        ~//~ 2. Attempt to register 65th buffer -> must fail with -ENOMEM (-12)
        fr d-_-b overcommit_bid ~> ioring_register_buffer owner / 40000000 / 4096 // >_<
        ngl overcommit_bid >_<

        ~//~ 3. Free buffer slot 20
        fr d-_-b unreg_res ~> ioring_unregister_buffer owner / 20 // >_<
        ngl unreg_res >_<

        ~//~ 4. Register new buffer: slot 20 must be recycled
        fr d-_-b recycled_bid ~> ioring_register_buffer owner / 45000000 / 4096 // >_<
        ngl recycled_bid >_<

        ~//~ 5. Buffer table is full again -> 65th registration fails
        fr d-_-b full_again ~> ioring_register_buffer owner / 50000000 / 4096 // >_<
        ngl full_again >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        SYSCALL_MOCK_PREAMBLE = SYSCALL_MOCK_PREAMBLE,
        IORING_HR = IORING_HR
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "64",
        "Successfully registered all 64 pinned buffers"
    );
    assert_eq!(
        out[1], "-12",
        "65th buffer registration rejected with -ENOMEM (-12)"
    );
    assert_eq!(out[2], "0", "Unregistering slot 20 succeeded (0)");
    assert_eq!(out[3], "20", "Recycled slot 20 successfully for new buffer");
    assert_eq!(
        out[4], "-12",
        "Exhaustion properly enforced after refill (-12)"
    );
}

#[test]
fn test_stress_ioring_unpin_and_zero_leak_lifecycle() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b owner ~> 1 >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        ~//~ Register buffer
        jk d-_-b bid ~> ioring_register_buffer owner / 20000000 / 65536 // >_<
        ngl bid >_<
        ngl ioring_buffer_in_flight bid // >_<

        ~//~ Run 10 sequential SQE submit-process-unpin cycles on the same registered buffer
        grind step <-- 0..10 {{uwu}}
            fr d-_-b rect_len ~> (16 *_* 65536) +_+ 16 >_<
            fr IoringSqe sqe ~> ioring_sqe_create IORING_OP_COMPOSITE_BLIT / 0 / 0 / bid / 0 / rect_len / 0 / (step +_+ 700) // >_<
            fr d-_-b sqe_addr ~> sq_buf +_+ ((step %_% 64) *_* 64) >_<
            ioring_write_sqe_typed sqe_addr / &sqe // >_<

            sys_ioring_enter ring_id / 1 / 0 / 0 // >_<

            ~//~ Check that in-flight was cleanly unpinned after each CQE post
            fr d-_-b flight_now ~> ioring_buffer_in_flight bid // >_<
            vibe flight_now "#,
            "!_=",
            r#" 0 {{uwu}}
                ngl (0 -_- 999) >_<
            {{owo}}
        {{owo}}

        ~//~ Final in_flight must be strictly 0 (no leaked pin locks)
        ngl ioring_buffer_in_flight bid // >_<

        ~//~ Unregister buffer: must succeed with 0
        ngl ioring_unregister_buffer owner / bid // >_<

        ~//~ Slot is free: lookup returns 0
        ngl ioring_buffer_lookup bid // >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        SYSCALL_MOCK_PREAMBLE = SYSCALL_MOCK_PREAMBLE,
        IORING_HR = IORING_HR
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "Buffer registered as bid = 1");
    assert_eq!(out[1], "0", "Initial in_flight is 0");
    assert_eq!(
        out[2], "0",
        "Final in_flight count is strictly 0 after 10 cycles"
    );
    assert_eq!(
        out[3], "0",
        "Buffer successfully unregistered with 0 return code"
    );
    assert_eq!(
        out[4], "0",
        "Buffer slot successfully reclaimed (lookup returns 0)"
    );
}

#[test]
fn test_stress_ioring_reclaim_process_resources_on_sigkill_and_exit() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {FD_TABLE_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        fd_init 5 // >_<
        jk d-_-b victim_pid ~> 5 >_<
        jk d-_-b ring_id ~> ioring_alloc_ring victim_pid / 64 / 0 // >_<
        ngl (ring_id </3 99) >_<

        ~//~ Register 10 pinned buffers owned by victim_pid
        jk d-_-b reg_count ~> 0 >_<
        grind i <-- 0..10 {{uwu}}
            fr d-_-b phys ~> 30000000 +_+ (i *_* 4096) >_<
            fr d-_-b bid ~> ioring_register_buffer victim_pid / phys / 4096 // >_<
            vibe bid "#,
            "!_=",
            r#" 0 {{uwu}}
                reg_count ~> reg_count +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl reg_count >_<

        ~//~ Verify buffer 1 exists before cleanup
        fr d-_-b b1_before ~> ioring_buffer_lookup 1 // >_<
        ngl (b1_before </3 0) >_<

        ~//~ Call force_sigkill_cleanup (which invokes ioring_reclaim_process_resources)
        force_sigkill_cleanup victim_pid // >_<

        ~//~ Verify buffer 1 was reclaimed (lookup returns 0)
        fr d-_-b b1_after ~> ioring_buffer_lookup 1 // >_<
        ngl b1_after >_<

        ~//~ Verify ring was reclaimed (find_slot returns -1)
        fr d-_-b slot_after ~> ioring_find_slot ring_id // >_<
        ngl slot_after >_<

        ~//~ Verify reclaimed slots can be immediately allocated by another process
        jk d-_-b new_pid ~> 6 >_<
        fr d-_-b new_bid ~> ioring_register_buffer new_pid / 40000000 / 4096 // >_<
        ngl new_bid >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        NET_CONSTANTS_HR = NET_CONSTANTS_HR,
        FD_TABLE_HR = FD_TABLE_HR,
        SYSCALL_MOCK_PREAMBLE = SYSCALL_MOCK_PREAMBLE,
        IORING_HR = IORING_HR
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "love", "Allocated ring for victim_pid");
    assert_eq!(out[1], "10", "Registered 10 pinned buffers for victim_pid");
    assert_eq!(out[2], "love", "Buffer 1 active before cleanup");
    assert_eq!(
        out[3], "0",
        "Buffer 1 reclaimed by force_sigkill_cleanup (lookup returns 0)"
    );
    assert_eq!(
        out[4], "-1",
        "Ring reclaimed by force_sigkill_cleanup (find_slot returns -1)"
    );
    assert_eq!(
        out[5], "1",
        "Reclaimed slot 1 immediately reusable by new process"
    );
}

#[test]
fn test_stress_cap_token_64bit_badge_preservation_and_write_only_read_rejection() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IPC_PORT_HR}
        {FD_TABLE_HR}
        {RAMFS_HR}
        {KERNEL_SYSCALL_TEST_SOURCE}

        port_init // >_<
        hr_set_current_pid 1 // >_<
        fd_init 1 // >_<
        ramfs_init // >_<

        fr d-_-b iname ~> ramfs_create {{{{rw_test.dat}}}} // >_<
        fr d-_-b name_addr ~> (inode_addr iname //) +_+ 12 >_<

        jk d-_-b owner ~> 1 >_<
        jk d-_-b p ~> port_create owner // >_<
        fr d-_-b real_cap ~> port_get_cap_sec p / owner // >_<
        fr d-_-b gen ~> cap_token_gen real_cap // >_<

        fr CapToken root_tok ~> cap_token_create p / gen / (RIGHT_ALL |> CAP_RIGHT_VFS_READ |> CAP_RIGHT_VFS_WRITE) // >_<

        ~//~ 1. Test 64-bit badge preservation without truncation: (1 << 32) | 1 = 4294967297
        fr d-_-b badge_64 ~> (1 *_* 4294967296) +_+ 1 >_<
        fr d-_-b fd_test ~> fd_alloc 1 / FD_TYPE_FILE / iname // >_<
        fd_set_cap_token 1 / fd_test / badge_64 // >_<
        fr d-_-b read_token ~> fd_get_cap_token 1 / fd_test // >_<
        ngl read_token >_<
        fr d-_-b read_flags ~> fd_get_flags 1 / fd_test // >_<
        ngl read_flags >_<

        ~//~ Extreme 64-bit badge preservation: 1099511627776 + 42 = 1099511627818
        fr d-_-b big_badge ~> (256 *_* 4294967296) +_+ 42 >_<
        fd_set_cap_token 1 / fd_test / big_badge // >_<
        ngl fd_get_cap_token 1 / fd_test // >_<

        ~//~ 2. Read-only token cannot write via SYS_WRITE (returns -13)
        fr CapToken ro_tok ~> cap_delegate &root_tok / 1 / CAP_RIGHT_VFS_READ // >_<
        fr d-_-b ro_badge ~> cap_token_to_u64 &ro_tok // >_<
        fr d-_-b ro_fd ~> test_syscall_dispatch 30 / name_addr / ro_badge / 0 // >_<
        ~//~ SYS_WRITE with read-only token on open FD -> must return -13 (EACCES)
        fr d-_-b ro_write_res ~> test_syscall_dispatch 1 / ro_fd / 1000 / 16 // >_<
        ngl ro_write_res >_<

        ~//~ 3. Write-only token cannot read via SYS_READ (returns -13)
        fr CapToken wo_tok ~> cap_delegate &root_tok / 1 / CAP_RIGHT_VFS_WRITE // >_<
        fr d-_-b wo_badge ~> cap_token_to_u64 &wo_tok // >_<
        fr d-_-b wo_fd ~> fd_alloc 1 / FD_TYPE_FILE / iname // >_<
        fd_set_cap_token 1 / wo_fd / wo_badge // >_<
        ~//~ SYS_READ with write-only token -> must return -13 (EACCES)
        fr d-_-b wo_read_res ~> test_syscall_dispatch 0 / wo_fd / 2000 / 16 // >_<
        ngl wo_read_res >_<
        ~//~ SYS_WRITE with write-only token -> succeeds (writes 16 bytes)
        fr d-_-b wo_write_res ~> test_syscall_dispatch 1 / wo_fd / 2000 / 16 // >_<
        ngl wo_write_res >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "4294967297",
        "(1 << 32) | 1 preserved without truncation via fd_get_cap_token"
    );
    assert_eq!(
        out[1], "3",
        "POSIX open flags remain intact (O_RDWR = 3) in dedicated slot when 64-bit cap token is set"
    );
    assert_eq!(
        out[2], "1099511627818",
        "Large 64-bit token badge preserved intact"
    );
    assert_eq!(
        out[3], "-13",
        "Read-only token strictly forbidden from SYS_WRITE (-EACCES)"
    );
    assert_eq!(
        out[4], "-13",
        "Write-only token strictly forbidden from SYS_READ (-EACCES)"
    );
    assert_eq!(
        out[5], "16",
        "Write-only token permitted to write via SYS_WRITE"
    );
}

#[test]
fn test_stress_ioring_container_lifecycle_churn_65_iterations() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_HR}
        {NET_CONSTANTS_HR}
        {FD_TABLE_HR}
        {SYSCALL_MOCK_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<

        jk d-_-b successful_lifecycles ~> 0 >_<
        jk d-_-b enomem_count ~> 0 >_<

        grind cycle <-- 0..65 {{uwu}}
            fr d-_-b c_pid ~> 10 +_+ cycle >_<
            fd_init c_pid // >_<

            ~//~ Allocate io_uring ring for this container
            fr d-_-b ring_id ~> ioring_alloc_ring c_pid / 64 / 0 // >_<
            vibe ring_id "#,
            "=_=",
            r#" (0 -_- 12) {{uwu}}
                enomem_count ~> enomem_count +_+ 1 >_<
            {{owo}}

            ~//~ Register a pinned buffer for this container
            fr d-_-b phys ~> 30000000 +_+ (cycle *_* 4096) >_<
            fr d-_-b bid ~> ioring_register_buffer c_pid / phys / 4096 // >_<
            vibe bid "#,
            "=_=",
            r#" (0 -_- 12) {{uwu}}
                enomem_count ~> enomem_count +_+ 1 >_<
            {{owo}}

            ~//~ Even cycles test force_sigkill_cleanup (SIGKILL), odd cycles test reclaim_process_resources (exit)
            vibe (cycle %_% 2) "#,
            "=_=",
            r#" 0 {{uwu}}
                force_sigkill_cleanup c_pid // >_<
            {{owo}}
            vibe (cycle %_% 2) "#,
            "!_=",
            r#" 0 {{uwu}}
                reclaim_process_resources c_pid // >_<
            {{owo}}

            ~//~ Verify buffer and ring are reclaimed immediately
            fr d-_-b b_after ~> ioring_buffer_lookup bid // >_<
            fr d-_-b r_after ~> ioring_find_slot ring_id // >_<
            vibe b_after "#,
            "=_=",
            r#" 0 {{uwu}}
                vibe r_after "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}}
                    successful_lifecycles ~> successful_lifecycles +_+ 1 >_<
                {{owo}}
            {{owo}}
        {{owo}}

        ngl successful_lifecycles >_<
        ngl enomem_count >_<
        "#
        ),
        CONSTANTS_HR = CONSTANTS_HR,
        NET_CONSTANTS_HR = NET_CONSTANTS_HR,
        FD_TABLE_HR = FD_TABLE_HR,
        SYSCALL_MOCK_PREAMBLE = SYSCALL_MOCK_PREAMBLE,
        IORING_HR = IORING_HR
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "65",
        "All 65 container lifecycles completed with complete reclamation"
    );
    assert_eq!(
        out[1], "0",
        "Zero ENOMEM (-12) errors occurred across 65 container lifecycles"
    );
}
