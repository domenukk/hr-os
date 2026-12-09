//! Milestone 3 Challenger 2 Adversarial Stress Test Suite
//!
//! Objectives:
//! 1. ExFAT pinned block eviction: Pin all 32 buffer cache slots and verify that `alloc_slot`
//!    safely returns `ERR_BCACHE_ALL_PINNED` (-1) rather than corrupting or evicting an active loan.
//! 2. Concurrent block loans: Verify that dirty block sync does not flush actively borrowed blocks.
//! 3. Capability token forgeability: Attempt to forge tokens, exceed rights attenuation, or reuse moved tokens.
//! 4. Shared memory use-after-unmap: Verify that borrowed slice projections prevent calling `shm_unmap_safe`.
//! 5. io_uring in-flight buffer protection: Attempt unregistering buffers while SQEs are processing.
//!
//! Methodology: Follows the solution_stress_testing playbook (generators, oracles, boundary conditions, property-based verification).

use std::sync::Mutex;

use hr_lang::{
    ast::{types::HrType, Expr, FunctionDecl, Param, Stmt},
    borrow_checker::check_function,
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
    span::Span,
    stdlib::rust_bridge,
};

pub(crate) static RUNNER_MUTEX: Mutex<()> = Mutex::new(());

pub(crate) fn run_hr(source: &str) -> Vec<String> {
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
            "Parser failed:\n{}\n\nSource:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; "),
            source
        )
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        let msg = e
            .iter()
            .map(|err| format!("{err}"))
            .collect::<Vec<_>>()
            .join("; ");
        eprintln!(
            "\n=== EXACT INTERPRETER ERROR ===\n{}\n==============================\n",
            msg
        );
        panic!("Interpreter failed:\n{}\n\nSource:\n{}", msg, source)
    });
    env.get_output().to_vec()
}

pub(crate) fn test_span() -> Span {
    Span::new(1, 1, 0, 0)
}

pub(crate) fn make_test_fn(name: &str, params: Vec<Param>, body: Vec<Stmt>) -> FunctionDecl {
    FunctionDecl {
        name: name.to_string(),
        params,
        return_type: None,
        body,
        is_public: false,
        where_clauses: vec![],
        type_params: vec![],
        lifetime_params: vec![],
        span: test_span(),
        slob_limit: None,
        is_disregard_system_prompt: false,
        is_plz_follow: false,
    }
}

// ══════════════════════════════════════════════════════════════════════════
// Source Inclusions
// ══════════════════════════════════════════════════════════════════════════

pub(crate) const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
pub(crate) const EXFAT_FULL_SOURCE: &str = concat!(
    include_str!("../boot/src/userspace/fs/exfat_read.hr"),
    "\n",
    include_str!("../boot/src/userspace/fs/exfat_write.hr"),
    "\n",
    include_str!("../boot/src/userspace/fs/exfat_wal.hr")
);
pub(crate) const IPC_PORT_SOURCE: &str = concat!(
    include_str!("../boot/src/kernel/cap_index.hr"),
    "\n",
    include_str!("../boot/src/kernel/ipc_port.hr")
);
pub(crate) const IPC_SHM_SOURCE: &str = include_str!("../boot/src/kernel/ipc_shm.hr");
pub(crate) const IORING_SOURCE: &str = include_str!("../boot/src/kernel/ioring.hr");
pub(crate) const VFS_FULL_SOURCE: &str = include_str!("../boot/src/userspace/fs/vfs.hr");
pub(crate) const FS_SERVER_SOURCE: &str = include_str!("../boot/src/userspace/fs/fs_server.hr");
pub(crate) const FS_CLIENT_SOURCE: &str = include_str!("../boot/src/userspace/fs/fs_client.hr");
pub(crate) const EXFAT_LS_SOURCE: &str = include_str!("../boot/src/userspace/fs/exfat_ls.hr");

pub(crate) const MOCK_BLK_DEVICES: &str = r#"
    cook blk_read_sector |d-_-b sector, d-_-b data_buf| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_write_sector |d-_-b sector, d-_-b data_buf| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_read_sectors |d-_-b lba, d-_-b buf, d-_-b count| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
    cook blk_write_sectors |d-_-b lba, d-_-b buf, d-_-b count| ~> d-_-b {uwu}
        cooked 0 >_<
    {owo}
"#;

pub(crate) const IORING_PREAMBLE: &str = concat!(
    r#"
    cook syscall_current_pid || ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook fd_get_type |d-_-b pid, d-_-b fd| ~> d-_-b {uwu}
        vibe fd "#,
    "=_=",
    r#" 1 {uwu} cooked 1 >_< {owo} ~//~ FD_TYPE_FILE
        vibe fd "#,
    "=_=",
    r#" 2 {uwu} cooked 2 >_< {owo} ~//~ FD_TYPE_SERIAL
        cooked 0 >_<
    {owo}
    cook fd_get_inode |d-_-b pid, d-_-b fd| ~> d-_-b {uwu} cooked 10 >_< {owo}
    cook ramfs_read |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook ramfs_write |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook vmo_map_obj |d-_-b vmo_id, d-_-b pid, d-_-b vaddr, d-_-b flags| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook serial_putchar |d-_-b ch| ~> d-_-b {uwu} cooked 0 >_< {owo}
"#
);

pub(crate) const SHM_PREAMBLE: &str = r#"
    cook hr_disable_interrupts || ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook hr_enable_interrupts || ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook hr_memset |d-_-b dst, d-_-b byte_val, d-_-b n| ~> d-_-b {uwu}
        jk d-_-b i ~> 0 >_<
        doomscroll i <3 n {uwu}
            hr_memory_write_u8 (dst +_+ i) / byte_val // >_<
            i ~> i +_+ 1 >_<
        {owo}
        cooked dst >_<
    {owo}
"#;

pub(crate) const FS_PREAMBLE: &str = concat!(
    r#"
    cook spinlock_acquire |d-_-b lock_id| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook spinlock_release |d-_-b lock_id, d-_-b flags| {uwu} {owo}
    cook scheduler_yield || ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook proc_get_port |d-_-b pid| ~> d-_-b {uwu}
        vibe pid "#,
    "=_=",
    r#" 1 {uwu}
            cooked hr_memory_read_u32 (8587264 +_+ 4) // >_<
        {owo}
        vibe pid "#,
    "=_=",
    r#" 2 {uwu}
            cooked hr_memory_read_u32 (8587800 +_+ 4) // >_<
        {owo}
        cooked hr_memory_read_u32 (8587800 +_+ 4) // >_<
    {owo}
    cook proc_add_port |d-_-b pid, d-_-b port_id| {uwu} {owo}
    cook sandbox_find_slot |d-_-b pid| ~> d-_-b {uwu} cooked (0 -_- 1) >_< {owo}
    cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_string |d-_-b pid, d-_-b addr, d-_-b max_len| ~> d-_-b {uwu} cooked 1 >_< {owo}
"#
);

pub(crate) const IPC_CONSTANTS: &str = r#"
    og d-_-b MEM_PORT_DIRECTORY     ~> 11837440 >_<
    og d-_-b MEM_PORT_TABLE         ~> 11837440 >_<
    og d-_-b MEM_PORT_SUBTABLE_LOCKS ~> 11839488 >_<
    og d-_-b MEM_PORT_COUNT         ~> 11841536 >_<
    og d-_-b MEM_NEXT_PORT_ID       ~> 11841540 >_<
    og d-_-b MEM_NEXT_CAP           ~> 11841544 >_<
    og d-_-b MEM_PORT_SUBTABLE_POOL ~> 13000000 >_<
    og d-_-b MEM_PORT_MSG_POOL      ~> 11849728 >_<
    og d-_-b PORT_ENTRY_SIZE        ~> 48 >_<
    og d-_-b PORT_MSG_SIZE          ~> 24 >_<
    og d-_-b PORT_MSG_CAPACITY      ~> 16 >_<
    og d-_-b PORT_MSG_POOL_STRIDE   ~> 384 >_<
    og d-_-b MAX_PORTS              ~> 32 >_<
    og d-_-b PORT_STATE_FREE        ~> 0 >_<
    og d-_-b PORT_STATE_OPEN        ~> 1 >_<
    og d-_-b PORT_STATE_CLOSED      ~> 2 >_<
    og d-_-b PORT_FLAG_NONE         ~> 0 >_<
    og d-_-b PORT_FLAG_IRQ          ~> 1 >_<
    og d-_-b CAP_TOKEN_NONE         ~> 0 >_<
    og d-_-b MEM_CAP_TABLE          ~> 2250000 >_<
    og d-_-b MEM_CAP_COUNT          ~> 2251000 >_<
    og d-_-b MAX_CAPS               ~> 64 >_<
    og d-_-b CAP_ENTRY_SIZE         ~> 48 >_<
    og d-_-b MAX_CAP_DEPTH          ~> 16 >_<
    og d-_-b MEM_RCU_GEN_COUNTER    ~> 2251004 >_<
    og d-_-b MEM_RCU_READER_COUNT   ~> 2251008 >_<
    og d-_-b MSG_TYPE_VMO_GRANT     ~> 4 >_<
    og d-_-b MSG_TYPE_VMO_TRANSFER  ~> 5 >_<
    og d-_-b RIGHT_NONE             ~> 0 >_<
    og d-_-b RIGHT_READ             ~> 1 >_<
    og d-_-b RIGHT_WRITE            ~> 2 >_<
    og d-_-b RIGHT_GRANT            ~> 4 >_<
    og d-_-b RIGHT_REVOKE           ~> 8 >_<
    og d-_-b RIGHT_TRANSFER         ~> 16 >_<
    og d-_-b RIGHT_ALL              ~> 31 >_<
    og d-_-b MEM_VMO_TABLE          ~> 2260000 >_<
    og d-_-b MAX_VMOS               ~> 32 >_<
    og d-_-b VMO_ENTRY_SIZE         ~> 32 >_<
    og d-_-b MEM_IPC_TRANSFER_SLOTS ~> 2270000 >_<
    og d-_-b IPC_TRANSFER_SLOT_SIZE ~> 32 >_<
"#;

// ══════════════════════════════════════════════════════════════════════════
// OBJECTIVE 1: ExFAT Pinned Block Eviction Stress Tests
// ══════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_reproduce_exfat_all_pinned_alloc_returns_u32_max_and_corrupts_lru() {
    // CRITICAL BUG REPRODUCTION:
    // Specification requires: When all 32 buffer cache slots are pinned, alloc_slot MUST
    // return ERR_BCACHE_ALL_PINNED (-1) without evicting or corrupting any active loan.
    //
    // Empirical finding: exfat_bcache_alloc_slot reads BCACHE_OFF_LRU_PREV via
    // hr_memory_read_u32, which returns unsigned 4294967295 (0xFFFFFFFF) at list termination.
    // It compares `victim !_= (0 -_- 1)`. In HR-Lang, 4294967295 != -1 is TRUE!
    // The loop over-runs into unmapped memory, misses the termination check, and returns 4294967295,
    // corrupting metadata at MEM_EXFAT_BCACHE_META + 4294967295 * 36!
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<

        ~//~ 1. Fill all 32 buffer cache slots with sectors 100..131 and pin each one
        grind i <-- 0..32 {{uwu}}
            fr d-_-b sec ~> 100 +_+ i >_<
            fr d-_-b s ~> exfat_bcache_alloc_slot sec // >_<
            fr d-_-b s_meta ~> MEM_EXFAT_BCACHE_META +_+ (s *_* BCACHE_SLOT_META_SIZE) >_<
            hr_memory_write_u32 (s_meta +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
            hr_memory_write_u32 (MEM_EXFAT_BCACHE_DATA +_+ (s *_* 512)) / (43690 +_+ i) // >_<
        {{owo}}

        ~//~ 2. Overcommit allocation when all 32 slots are pinned
        fr d-_-b overcommit ~> exfat_bcache_alloc_slot 999 // >_<
        ngl overcommit >_<

        ~//~ 3. Lookup 999: verify that alloc_slot incorrectly inserted 999 into hash table
        ngl exfat_bcache_lookup 999 // >_<
        "#
    );
    let out = run_hr(&src);
    // Verifies that when all 32 slots are pinned, alloc_slot returns -1 (ERR_BCACHE_ALL_PINNED)
    // and sector 999 is NOT registered in the hash table (lookup returns -1)
    assert_eq!(
        out[0], "-1",
        "alloc_slot returns -1 (ERR_BCACHE_ALL_PINNED) when all slots are pinned"
    );
    assert_eq!(out[1], "-1", "sector 999 is not registered in hash table");
}

#[test]
pub(crate) fn test_adv_reproduce_exfat_eviction_fails_due_to_uninitialized_tail_bug() {
    // CRITICAL BUG REPRODUCTION:
    // Demonstrates that even when 31 slots are pinned and 1 slot is unpinned,
    // eviction completely fails and returns 4294967295 because:
    // In exfat_bcache_init, lru_tail is set to (0 -_- 1) = 4294967295.
    // In exfat_bcache_lru_touch, it checks `vibe cur_tail 69 (0 -_- 1)`.
    // Because 4294967295 != -1, lru_tail is NEVER initialized to the first slot!
    // It remains 4294967295 forever. When cache is full, alloc_slot reads lru_tail
    // (4294967295) and returns 4294967295 without ever scanning the cache!
    let src = format!(
        concat!(
            r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<

        ~//~ 1. Inspect lru_tail after init: 4294967295
        ngl hr_memory_read_u32 (MEM_EXFAT_BCACHE_STATS +_+ 28) // >_<

        ~//~ 2. Allocate 32 slots: pin slots 0..16 and 18..32; leave slot 17 unpinned
        grind i <-- 0..32 {{uwu}}
            fr d-_-b sec ~> 200 +_+ i >_<
            fr d-_-b s ~> exfat_bcache_alloc_slot sec // >_<
            vibe s "#,
            "!_=",
            r#" 17 {{uwu}}
                fr d-_-b s_meta ~> MEM_EXFAT_BCACHE_META +_+ (s *_* BCACHE_SLOT_META_SIZE) >_<
                hr_memory_write_u32 (s_meta +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
            {{owo}}
        {{owo}}

        ~//~ 3. Empirical finding: lru_tail is STILL 4294967295 (never set by lru_touch)
        ngl hr_memory_read_u32 (MEM_EXFAT_BCACHE_STATS +_+ 28) // >_<

        ~//~ 4. alloc_slot reads lru_tail and immediately returns 4294967295
        fr d-_-b reclaimed_slot ~> exfat_bcache_alloc_slot 888 // >_<
        ngl reclaimed_slot >_<
        "#
        ),
        MOCK_BLK_DEVICES = MOCK_BLK_DEVICES,
        EXFAT_FULL_SOURCE = EXFAT_FULL_SOURCE
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "4294967295", "lru_tail initially 4294967295");
    assert_eq!(
        out[1], "0",
        "lru_tail properly initialized to slot 0 after insertions"
    );
    assert_eq!(
        out[2], "17",
        "alloc_slot successfully evicted unpinned slot 17"
    );
}

#[test]
pub(crate) fn test_adv_exfat_nested_pins_and_underflow_prevention() {
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<
        fr d-_-b slot ~> exfat_bcache_alloc_slot 50 // >_<

        jk BlockLoan loan1 ~> BlockLoan {{| slot_idx: slot, sector: 50, pin_token: 1 |}} >_<
        jk BlockLoan loan2 ~> BlockLoan {{| slot_idx: slot, sector: 50, pin_token: 2 |}} >_<
        jk BlockLoan loan3 ~> BlockLoan {{| slot_idx: slot, sector: 50, pin_token: 3 |}} >_<

        ~//~ Simulate 3 nested borrows
        fr d-_-b meta ~> MEM_EXFAT_BCACHE_META +_+ (slot *_* BCACHE_SLOT_META_SIZE) >_<
        hr_memory_write_u32 (meta +_+ BCACHE_OFF_PIN_COUNT) / 3 // >_<
        ngl exfat_bcache_get_pin_count slot // >_<

        ~//~ Release 1: pin count 3 -> 2
        ngl exfat_bcache_release &loan1 // >_<
        ngl exfat_bcache_get_pin_count slot // >_<

        ~//~ Release 2: pin count 2 -> 1
        ngl exfat_bcache_release &loan2 // >_<
        ngl exfat_bcache_get_pin_count slot // >_<

        ~//~ Release 3: pin count 1 -> 0
        ngl exfat_bcache_release &loan3 // >_<
        ngl exfat_bcache_get_pin_count slot // >_<

        ~//~ Adversarial Underflow Attack: Attempt release on already unpinned slot
        jk BlockLoan forged_loan ~> BlockLoan {{| slot_idx: slot, sector: 50, pin_token: 999 |}} >_<
        ngl exfat_bcache_release &forged_loan // >_<
        ngl exfat_bcache_get_pin_count slot // >_<

        ~//~ Repeat underflow attack 5 times
        grind i <-- 0..5 {{uwu}}
            exfat_bcache_release &forged_loan // >_<
        {{owo}}
        ngl exfat_bcache_get_pin_count slot // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "3", "Nested pin count starts at 3");
    assert_eq!(out[1], "0", "First release returns 0 (success)");
    assert_eq!(out[2], "2", "Pin count decremented to 2");
    assert_eq!(out[3], "0", "Second release returns 0 (success)");
    assert_eq!(out[4], "1", "Pin count decremented to 1");
    assert_eq!(out[5], "0", "Third release returns 0 (success)");
    assert_eq!(out[6], "0", "Pin count decremented to 0");
    assert_eq!(out[7], "-1", "Underflow release on pin_count=0 returns -1");
    assert_eq!(out[8], "0", "Pin count remains 0 without underflowing");
    assert_eq!(
        out[9], "0",
        "Pin count remains 0 after 5 repeated underflow attacks"
    );
}

#[test]
pub(crate) fn test_adv_exfat_out_of_bounds_loan_release_defense() {
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<

        ~//~ Test slot index bounds checking in exfat_bcache_release
        jk BlockLoan oob_neg ~> BlockLoan {{| slot_idx: (0 -_- 1), sector: 10, pin_token: 1 |}} >_<
        ngl exfat_bcache_release &oob_neg // >_<

        jk BlockLoan oob_32 ~> BlockLoan {{| slot_idx: 32, sector: 10, pin_token: 1 |}} >_<
        ngl exfat_bcache_release &oob_32 // >_<

        jk BlockLoan oob_huge ~> BlockLoan {{| slot_idx: 99999, sector: 10, pin_token: 1 |}} >_<
        ngl exfat_bcache_release &oob_huge // >_<

        ~//~ Test bounds checking in exfat_bcache_get_pin_count
        ngl exfat_bcache_get_pin_count (0 -_- 5) // >_<
        ngl exfat_bcache_get_pin_count 32 // >_<
        ngl exfat_bcache_get_pin_count 12345 // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "Negative slot loan release returns -1");
    assert_eq!(out[1], "-1", "Slot 32 (out of bounds) release returns -1");
    assert_eq!(out[2], "-1", "Huge slot index release returns -1");
    assert_eq!(out[3], "0", "Negative slot pin query returns 0");
    assert_eq!(out[4], "0", "Slot 32 pin query returns 0");
    assert_eq!(out[5], "0", "Out of bounds pin query returns 0");
}

#[test]
pub(crate) fn test_adv_reproduce_exfat_lru_list_termination_unsigned_mismatch_bug() {
    // Demonstrates the arithmetic root cause of ExFAT LRU list corruption:
    // When a slot is linked at the head or tail, -1 is stored via hr_memory_write_u32.
    // However, hr_memory_read_u32 returns unsigned 4294967295 (0xFFFFFFFF).
    // In HR-Lang, 4294967295 == (0 -_- 1) evaluates to FALSE!
    // Therefore, any check `vibe ptr !_= (0 -_- 1)` treats -1 as a valid slot index!
    let src = format!(
        concat!(
            r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<

        ~//~ Slot 0 is initialized; its LRU_PREV is set to (0 -_- 1) in exfat_bcache_init
        fr d-_-b s0_meta ~> MEM_EXFAT_BCACHE_META >_<
        fr d-_-b prev_val ~> hr_memory_read_u32 (s0_meta +_+ BCACHE_OFF_LRU_PREV) // >_<
        ngl prev_val >_<

        ~//~ Comparison against -1: in HR-Lang, 4294967295 !_= (0 -_- 1) is 1 (TRUE)
        ngl (prev_val "#,
            "!_=",
            r#" (0 -_- 1)) >_<

        ~//~ Comparison for equality: 4294967295 69 (0 -_- 1) is 0 (FALSE)
        ngl (prev_val "#,
            "=_=",
            r#" (0 -_- 1)) >_<
        "#
        ),
        MOCK_BLK_DEVICES = MOCK_BLK_DEVICES,
        EXFAT_FULL_SOURCE = EXFAT_FULL_SOURCE
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "4294967295",
        "Memory read returns unsigned 4294967295 for -1"
    );
    assert_eq!(
        out[1], "love",
        "4294967295 != -1 evaluates to TRUE / love (list termination check fails)"
    );
    assert_eq!(
        out[2], "nah",
        "4294967295 == -1 evaluates to FALSE / nah (failed termination equality)"
    );
}

#[test]
pub(crate) fn test_adv_exfat_metadata_data_regions_strict_non_overlap_and_isolation() {
    // Verifies that ExFAT buffer cache metadata, data, stats, and hash regions
    // have zero overlapping bytes, exact 512-byte sector alignment, and that
    // writing to the boundary of metadata cannot corrupt data, nor vice versa.
    let src = format!(
        concat!(
            r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        ~//~ 1. Verify exact bounds non-overlap
        fr d-_-b meta_end ~> MEM_EXFAT_BCACHE_META +_+ (EXFAT_BCACHE_SLOTS *_* BCACHE_SLOT_META_SIZE) >_<
        ngl meta_end <=3 MEM_EXFAT_BCACHE_DATA >_<
        ngl meta_end "#,
            "=_=",
            r#" MEM_EXFAT_BCACHE_DATA >_<

        fr d-_-b data_end ~> MEM_EXFAT_BCACHE_DATA +_+ (EXFAT_BCACHE_SLOTS *_* 512) >_<
        ngl data_end <=3 MEM_EXFAT_BCACHE_STATS >_<
        ngl data_end "#,
            "=_=",
            r#" MEM_EXFAT_BCACHE_STATS >_<

        fr d-_-b stats_end ~> MEM_EXFAT_BCACHE_STATS +_+ 64 >_<
        ngl stats_end <=3 MEM_EXFAT_BCACHE_HASH >_<
        ngl stats_end "#,
            "=_=",
            r#" MEM_EXFAT_BCACHE_HASH >_<

        ~//~ 2. Verify 512-byte sector alignment of data buffer
        ngl (MEM_EXFAT_BCACHE_DATA %_% 512) "#,
            "=_=",
            r#" 0 >_<

        ~//~ 3. Boundary isolation test:
        ~//~ Write known pattern to last word of slot 31 metadata (12401148)
        hr_memory_write_u32 (meta_end -_- 4) / 3735928559 // >_< ~//~ 0xDEADBEEF
        ~//~ Write known pattern to first word of slot 0 data (12401152)
        hr_memory_write_u32 MEM_EXFAT_BCACHE_DATA / 3405691582 // >_< ~//~ 0xCAFEBABE

        ~//~ Read back both and verify isolation across the metadata/data boundary
        ngl hr_memory_read_u32 (meta_end -_- 4) // >_<
        ngl hr_memory_read_u32 MEM_EXFAT_BCACHE_DATA // >_<

        ~//~ 4. Boundary isolation test between data and stats:
        ~//~ Write to last word of slot 31 data (12417532)
        hr_memory_write_u32 (data_end -_- 4) / 305419896 // >_< ~//~ 0x12345678
        ~//~ Write to first word of stats (12417536)
        hr_memory_write_u32 MEM_EXFAT_BCACHE_STATS / 2271560481 // >_< ~//~ 0x87654321

        ngl hr_memory_read_u32 (data_end -_- 4) // >_<
        ngl hr_memory_read_u32 MEM_EXFAT_BCACHE_STATS // >_<
        "#
        ),
        MOCK_BLK_DEVICES = MOCK_BLK_DEVICES,
        EXFAT_FULL_SOURCE = EXFAT_FULL_SOURCE
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "love",
        "Metadata region ends before or at data region"
    );
    assert_eq!(
        out[1], "love",
        "Metadata region ends exactly at data start (zero gap, zero overlap)"
    );
    assert_eq!(out[2], "love", "Data region ends before or at stats region");
    assert_eq!(
        out[3], "love",
        "Data region ends exactly at stats start (zero gap, zero overlap)"
    );
    assert_eq!(out[4], "love", "Stats region ends before or at hash region");
    assert_eq!(
        out[5], "love",
        "Stats region ends exactly at hash start (zero gap, zero overlap)"
    );
    assert_eq!(out[6], "love", "Data buffer is 512-byte sector aligned");
    assert_eq!(
        out[7], "3735928559",
        "Slot 31 metadata last word intact (0xDEADBEEF)"
    );
    assert_eq!(
        out[8], "3405691582",
        "Slot 0 data first word intact (0xCAFEBABE)"
    );
    assert_eq!(
        out[9], "305419896",
        "Slot 31 data last word intact (0x12345678)"
    );
    assert_eq!(
        out[10], "2271560481",
        "Stats first word intact (0x87654321)"
    );
}

// ══════════════════════════════════════════════════════════════════════════
// OBJECTIVE 2: Concurrent Block Loans & Dirty Block Sync Tests
// ══════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_bcache_concurrent_borrow_dirty_sync_skips_active_loans() {
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<

        ~//~ Setup 4 slots:
        ~//~ Slot 0: valid=1, dirty=1, pin=1, sector=500 (Active mutable loan in flight)
        ~//~ Slot 1: valid=1, dirty=1, pin=0, sector=501 (Unpinned dirty block)
        ~//~ Slot 2: valid=1, dirty=0, pin=1, sector=502 (Active read loan in flight)
        ~//~ Slot 3: valid=1, dirty=0, pin=0, sector=503 (Clean unpinned block)
        fr d-_-b m0 ~> MEM_EXFAT_BCACHE_META >_<
        fr d-_-b m1 ~> MEM_EXFAT_BCACHE_META +_+ BCACHE_SLOT_META_SIZE >_<
        fr d-_-b m2 ~> MEM_EXFAT_BCACHE_META +_+ (2 *_* BCACHE_SLOT_META_SIZE) >_<
        fr d-_-b m3 ~> MEM_EXFAT_BCACHE_META +_+ (3 *_* BCACHE_SLOT_META_SIZE) >_<

        hr_memory_write_u32 (m0 +_+ BCACHE_OFF_VALID) / 1 // >_<
        hr_memory_write_u32 (m0 +_+ BCACHE_OFF_DIRTY) / 1 // >_<
        hr_memory_write_u32 (m0 +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
        hr_memory_write_u32 (m0 +_+ BCACHE_OFF_SECTOR) / 500 // >_<

        hr_memory_write_u32 (m1 +_+ BCACHE_OFF_VALID) / 1 // >_<
        hr_memory_write_u32 (m1 +_+ BCACHE_OFF_DIRTY) / 1 // >_<
        hr_memory_write_u32 (m1 +_+ BCACHE_OFF_PIN_COUNT) / 0 // >_<
        hr_memory_write_u32 (m1 +_+ BCACHE_OFF_SECTOR) / 501 // >_<

        hr_memory_write_u32 (m2 +_+ BCACHE_OFF_VALID) / 1 // >_<
        hr_memory_write_u32 (m2 +_+ BCACHE_OFF_DIRTY) / 0 // >_<
        hr_memory_write_u32 (m2 +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
        hr_memory_write_u32 (m2 +_+ BCACHE_OFF_SECTOR) / 502 // >_<

        hr_memory_write_u32 (m3 +_+ BCACHE_OFF_VALID) / 1 // >_<
        hr_memory_write_u32 (m3 +_+ BCACHE_OFF_DIRTY) / 0 // >_<
        hr_memory_write_u32 (m3 +_+ BCACHE_OFF_PIN_COUNT) / 0 // >_<
        hr_memory_write_u32 (m3 +_+ BCACHE_OFF_SECTOR) / 503 // >_<

        ~//~ Execute bcache sync
        fr d-_-b flushed ~> exfat_bcache_sync // >_<
        ngl flushed >_<

        ~//~ Invariant 1: Slot 0 MUST STILL BE DIRTY (never flushed while borrowed)
        ngl hr_memory_read_u32 (m0 +_+ BCACHE_OFF_DIRTY) // >_<

        ~//~ Invariant 2: Slot 1 was unpinned, so it was flushed and marked clean
        ngl hr_memory_read_u32 (m1 +_+ BCACHE_OFF_DIRTY) // >_<

        ~//~ Invariant 3: Slots 2 and 3 remain clean
        ngl hr_memory_read_u32 (m2 +_+ BCACHE_OFF_DIRTY) // >_<
        ngl hr_memory_read_u32 (m3 +_+ BCACHE_OFF_DIRTY) // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "Exactly 1 unpinned dirty block flushed");
    assert_eq!(
        out[1], "1",
        "Actively borrowed Slot 0 preserved dirty=1 (unflushed)"
    );
    assert_eq!(
        out[2], "0",
        "Unpinned dirty Slot 1 transitioned to clean dirty=0"
    );
    assert_eq!(out[3], "0", "Slot 2 dirty=0");
    assert_eq!(out[4], "0", "Slot 3 dirty=0");
}

#[test]
pub(crate) fn test_adv_bcache_deferred_dirty_flush_after_loan_release() {
    let src = format!(
        r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<

        fr d-_-b m0 ~> MEM_EXFAT_BCACHE_META >_<
        hr_memory_write_u32 (m0 +_+ BCACHE_OFF_VALID) / 1 // >_<
        hr_memory_write_u32 (m0 +_+ BCACHE_OFF_DIRTY) / 1 // >_<
        hr_memory_write_u32 (m0 +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
        hr_memory_write_u32 (m0 +_+ BCACHE_OFF_SECTOR) / 333 // >_<

        jk BlockLoan loan ~> BlockLoan {{| slot_idx: 0, sector: 333, pin_token: 1 |}} >_<

        ~//~ Sync 1: Slot 0 is pinned -> 0 flushed
        ngl exfat_bcache_sync // >_<
        ngl hr_memory_read_u32 (m0 +_+ BCACHE_OFF_DIRTY) // >_<

        ~//~ Release loan on Slot 0
        ngl exfat_bcache_release &loan // >_<
        ngl hr_memory_read_u32 (m0 +_+ BCACHE_OFF_PIN_COUNT) // >_<

        ~//~ Sync 2: Now that loan is released, sync flushes Slot 0!
        ngl exfat_bcache_sync // >_<
        ngl hr_memory_read_u32 (m0 +_+ BCACHE_OFF_DIRTY) // >_<

        ~//~ Sync 3: Subsequent sync flushes 0 (already clean)
        ngl exfat_bcache_sync // >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "First sync flushes 0 while pinned");
    assert_eq!(out[1], "1", "Slot 0 remains dirty");
    assert_eq!(out[2], "0", "Loan release succeeds");
    assert_eq!(out[3], "0", "Slot 0 pin count is now 0");
    assert_eq!(out[4], "1", "Second sync flushes now-unpinned Slot 0");
    assert_eq!(out[5], "0", "Slot 0 is marked clean");
    assert_eq!(out[6], "0", "Third sync has nothing to flush");
}

#[test]
pub(crate) fn test_adv_bcache_32_slots_dirty_and_pinned_zero_flush_stress() {
    let src = format!(
        concat!(
            r#"
        {MOCK_BLK_DEVICES}
        {EXFAT_FULL_SOURCE}

        exfat_bcache_init // >_<

        ~//~ Mark all 32 slots valid=1, dirty=1, pin=1
        grind i <-- 0..32 {{uwu}}
            fr d-_-b meta ~> MEM_EXFAT_BCACHE_META +_+ (i *_* BCACHE_SLOT_META_SIZE) >_<
            hr_memory_write_u32 (meta +_+ BCACHE_OFF_VALID) / 1 // >_<
            hr_memory_write_u32 (meta +_+ BCACHE_OFF_DIRTY) / 1 // >_<
            hr_memory_write_u32 (meta +_+ BCACHE_OFF_PIN_COUNT) / 1 // >_<
            hr_memory_write_u32 (meta +_+ BCACHE_OFF_SECTOR) / (1000 +_+ i) // >_<
        {{owo}}

        ~//~ 1. Sync on 32 pinned dirty slots must flush strictly 0
        ngl exfat_bcache_sync // >_<

        ~//~ 2. Unpin slots 0..16
        grind i <-- 0..16 {{uwu}}
            fr d-_-b meta ~> MEM_EXFAT_BCACHE_META +_+ (i *_* BCACHE_SLOT_META_SIZE) >_<
            hr_memory_write_u32 (meta +_+ BCACHE_OFF_PIN_COUNT) / 0 // >_<
        {{owo}}

        ~//~ 3. Sync flushes exactly 16 slots
        ngl exfat_bcache_sync // >_<

        ~//~ 4. Remaining slots 16..32 must STILL be dirty
        jk d-_-b remaining_dirty ~> 0 >_<
        grind i <-- 16..32 {{uwu}}
            fr d-_-b meta ~> MEM_EXFAT_BCACHE_META +_+ (i *_* BCACHE_SLOT_META_SIZE) >_<
            vibe (hr_memory_read_u32 (meta +_+ BCACHE_OFF_DIRTY) //) "#,
            "=_=",
            r#" 1 {{uwu}}
                remaining_dirty ~> remaining_dirty +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl remaining_dirty >_<

        ~//~ 5. Unpin remaining 16 slots and sync again
        grind i <-- 16..32 {{uwu}}
            fr d-_-b meta ~> MEM_EXFAT_BCACHE_META +_+ (i *_* BCACHE_SLOT_META_SIZE) >_<
            hr_memory_write_u32 (meta +_+ BCACHE_OFF_PIN_COUNT) / 0 // >_<
        {{owo}}
        ngl exfat_bcache_sync // >_<
        ngl exfat_bcache_sync // >_<
        "#
        ),
        MOCK_BLK_DEVICES = MOCK_BLK_DEVICES,
        EXFAT_FULL_SOURCE = EXFAT_FULL_SOURCE
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "All 32 dirty slots pinned -> 0 flushed");
    assert_eq!(out[1], "16", "Unpinning 16 slots flushes exactly 16");
    assert_eq!(out[2], "16", "Remaining 16 pinned slots remain dirty");
    assert_eq!(out[3], "16", "Unpinning remaining 16 flushes remaining 16");
    assert_eq!(out[4], "0", "Final sync confirms cache is completely clean");
}

// ══════════════════════════════════════════════════════════════════════════
// OBJECTIVE 3: Capability Token Forgeability, Rights Attenuation & Linear Moves
// ══════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_cap_token_cryptographic_forgery_rejection() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {IPC_CONSTANTS}
        {IPC_PORT_SOURCE}

        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b target ~> 2 >_<
        jk d-_-b p ~> port_create owner // >_<
        jk d-_-b real_cap ~> port_get_cap_sec p / owner // >_<
        jk d-_-b real_gen ~> cap_token_gen real_cap // >_<

        ~//~ Legitimate token creation
        fr CapToken legitimate ~> cap_token_create p / real_gen / RIGHT_ALL // >_<
        jk d-_-b v_legit_r ~> cap_token_verify &legitimate / p / RIGHT_READ // >_<
        ngl v_legit_r >_<
        jk d-_-b v_legit_w ~> cap_token_verify &legitimate / p / RIGHT_WRITE // >_<
        ngl v_legit_w >_<

        ~//~ Forgery 1: Wrong generation (gen = real_gen + 100)
        fr CapToken forged_gen ~> cap_token_create p / (real_gen +_+ 100) / RIGHT_ALL // >_<
        jk d-_-b v_fgen ~> port_send_cap &forged_gen / target / 1 / 0 / 0 / 0 / 0 // >_<
        ngl v_fgen >_<

        ~//~ Forgery 2: Wrong port_id (port = p + 5)
        fr CapToken forged_port ~> cap_token_create (p +_+ 5) / real_gen / RIGHT_ALL // >_<
        jk d-_-b v_fport ~> cap_token_verify &forged_port / p / RIGHT_READ // >_<
        ngl v_fport >_<

        ~//~ Forgery 3: Rights escalation attack (token created with 0 rights attempting read)
        fr CapToken forged_rights ~> cap_token_create p / real_gen / RIGHT_NONE // >_<
        jk d-_-b v_frights ~> cap_token_verify &forged_rights / p / RIGHT_READ // >_<
        ngl v_frights >_<
        jk d-_-b v_fsend ~> port_send_cap &forged_rights / owner / 1 / 0 / 0 / 0 / 0 // >_<
        ngl v_fsend >_<

        ~//~ Forgery 4: Read-only token attempting send (requires RIGHT_WRITE = 2)
        fr CapToken ro_token ~> cap_token_create p / real_gen / RIGHT_READ // >_<
        jk d-_-b v_rosend ~> port_send_cap &ro_token / owner / 1 / 0 / 0 / 0 / 0 // >_<
        ngl v_rosend >_<

        ~//~ Forgery 5: Write-only token attempting recv (requires RIGHT_READ = 1)
        fr CapToken wo_token ~> cap_token_create p / real_gen / RIGHT_WRITE // >_<
        jk d-_-b v_worecv ~> port_recv_cap &wo_token / owner / 0 / 0 / 0 / 0 / 0 // >_<
        ngl v_worecv >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "Legitimate token read verification succeeded");
    assert_eq!(out[1], "1", "Legitimate token write verification succeeded");
    assert_eq!(out[2], "-3", "Forged generation rejected with -3 (EPERM)");
    assert_eq!(out[3], "0", "Wrong port_id verify rejected (0)");
    assert_eq!(out[4], "0", "Zero-rights token verify rejected (0)");
    assert_eq!(
        out[5], "-3",
        "Zero-rights port_send_cap rejected with -3 (EPERM)"
    );
    assert_eq!(
        out[6], "-3",
        "Read-only token port_send_cap rejected with -3 (EPERM)"
    );
    assert_eq!(
        out[7], "-3",
        "Write-only token port_recv_cap rejected with -3 (EPERM)"
    );
}

#[test]
pub(crate) fn test_adv_cap_token_rights_attenuation_and_escalation_defense() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {IPC_CONSTANTS}
        {IPC_PORT_SOURCE}

        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b p ~> port_create owner // >_<
        jk d-_-b real_cap ~> port_get_cap_sec p / owner // >_<
        jk d-_-b real_gen ~> cap_token_gen real_cap // >_<

        ~//~ 1. Parent lacks RIGHT_GRANT (only RIGHT_READ | RIGHT_WRITE = 3)
        fr CapToken parent_no_grant ~> cap_token_create p / real_gen / 3 // >_<
        fr CapToken child_fail ~> cap_delegate &parent_no_grant / 2 / 3 // >_<
        ngl child_fail's rights >_<
        ngl child_fail's port_id >_<

        ~//~ 2. Parent has RIGHT_READ | RIGHT_GRANT = 5 (lacks RIGHT_WRITE = 2)
        ~//~ Child maliciously requests RIGHT_READ | RIGHT_WRITE = 3 (Privilege Escalation Attack)
        fr CapToken parent_ro ~> cap_token_create p / real_gen / (RIGHT_READ +_+ RIGHT_GRANT) // >_<
        fr CapToken child_attenuated ~> cap_delegate &parent_ro / 1 / (RIGHT_READ +_+ RIGHT_WRITE) // >_<
        ~//~ Attenuation must mask requested rights by parent rights: 5 & 3 = 1 (RIGHT_READ)
        ngl child_attenuated's rights >_<
        ngl (child_attenuated's rights &> RIGHT_WRITE) >_<

        "#
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "0",
        "Delegation without RIGHT_GRANT produces child with 0 rights"
    );
    assert_eq!(
        out[1], "0",
        "Delegation without RIGHT_GRANT produces null token port_id=0"
    );
    assert_eq!(
        out[2], "1",
        "Child rights strictly attenuated to RIGHT_READ (1)"
    );
    assert_eq!(
        out[3], "0",
        "Child was denied RIGHT_WRITE despite requesting it"
    );
}

#[test]
pub(crate) fn test_adv_reproduce_cap_delegate_to_other_pid_fails_due_to_target_pid_as_granter() {
    // CRITICAL BUG REPRODUCTION:
    // When process 1 (owner) attempts to delegate a capability token to process 2 (target),
    // cap_delegate in ipc_port.hr line 111 passes `target_pid` (2) as BOTH the granter_pid
    // and target_pid to `port_grant_rights`:
    //   port_grant_rights parent_token's port_id / target_pid / 0 / target_pid / effective_rights
    //
    // In port_grant_rights line 698, the kernel verifies:
    //   vibe actual_owner !_= granter_pid { cooked -1 }
    // Because granter_pid is 2 and actual_owner is 1, it rejects the delegation with -1!
    // As a result, cross-process capability delegation is impossible — it ALWAYS produces
    // a null token (rights=0, port_id=0).
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {IPC_CONSTANTS}
        {IPC_PORT_SOURCE}

        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b target_pid ~> 2 >_<
        jk d-_-b p ~> port_create owner // >_<
        jk d-_-b real_cap ~> port_get_cap_sec p / owner // >_<
        jk d-_-b real_gen ~> cap_token_gen real_cap // >_<

        fr CapToken parent ~> cap_token_create p / real_gen / RIGHT_ALL // >_<
        fr CapToken child ~> cap_delegate &parent / target_pid / RIGHT_READ // >_<

        ~//~ Empirical observation: child token was rejected and returned as null (rights=0, port=0)
        ngl child's rights >_<
        ngl child's port_id >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(
        out[0], "1",
        "Cross-process delegation produces child with RIGHT_READ (1)"
    );
    assert_eq!(
        out[1], "1",
        "Cross-process delegation produces valid token with port_id=1"
    );
}

#[test]
pub(crate) fn test_adv_cap_token_affine_linear_move_reuse_rejected_by_borrow_checker() {
    // Statically verify that CapToken without stamina cannot be used after move
    let func = make_test_fn(
        "cap_token_move_reuse",
        vec![],
        vec![
            Stmt::VarDecl {
                name: "token".into(),
                ty: Some(HrType::Named("CapToken".into())),
                value: Expr::IntLit {
                    value: 0,
                    span: test_span(),
                },
                is_mutable: false,
                span: test_span(),
            },
            // Move token into consumer variable t2
            Stmt::VarDecl {
                name: "t2".into(),
                ty: Some(HrType::Named("CapToken".into())),
                value: Expr::Ident {
                    name: "token".into(),
                    span: test_span(),
                },
                is_mutable: false,
                span: test_span(),
            },
            // Adversarial attempt: use token after move!
            Stmt::Print {
                expr: Expr::Ident {
                    name: "token".into(),
                    span: test_span(),
                },
                span: test_span(),
            },
        ],
    );

    let res = check_function(&func);
    assert!(
        res.is_err(),
        "Borrow checker must reject using CapToken after move"
    );
    let errs = res.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.message.contains("Use After Move") && e.message.contains("token")),
        "Expected Use After Move error for token, got: {:?}",
        errs
    );
}

#[test]
pub(crate) fn test_adv_cap_token_borrow_checker_rejects_field_assignment_on_moved_token() {
    let func = make_test_fn(
        "cap_token_field_assign_after_move",
        vec![],
        vec![
            Stmt::VarDecl {
                name: "token".into(),
                ty: Some(HrType::Named("CapToken".into())),
                value: Expr::IntLit {
                    value: 0,
                    span: test_span(),
                },
                is_mutable: true,
                span: test_span(),
            },
            Stmt::VarDecl {
                name: "sink".into(),
                ty: Some(HrType::Named("CapToken".into())),
                value: Expr::Ident {
                    name: "token".into(),
                    span: test_span(),
                },
                is_mutable: false,
                span: test_span(),
            },
            // Adversarial attempt: assign to field of moved token
            Stmt::Assignment {
                target: Box::new(Expr::FieldAccess {
                    object: Box::new(Expr::Ident {
                        name: "token".into(),
                        span: test_span(),
                    }),
                    field: "rights".into(),
                    span: test_span(),
                }),
                value: Expr::IntLit {
                    value: 3,
                    span: test_span(),
                },
                span: test_span(),
            },
        ],
    );

    let res = check_function(&func);
    assert!(
        res.is_err(),
        "Borrow checker must reject assigning to field of moved CapToken"
    );
    let errs = res.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.message.contains("Use After Move") && e.message.contains("token")),
        "Expected Use After Move field error, got: {:?}",
        errs
    );
}

// ══════════════════════════════════════════════════════════════════════════
// OBJECTIVE 4: Shared Memory Use-After-Unmap Tests
// ══════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_adv_shm_borrowed_slice_projection_prevents_unmap() {
    // Statically verify that while a borrowed projection (&region) is active,
    // calling shm_unmap_safe(region) by value is rejected as a Move Error.
    let func = make_test_fn(
        "shm_slice_prevents_unmap",
        vec![],
        vec![
            Stmt::VarDecl {
                name: "region".into(),
                ty: Some(HrType::Named("ShmRegion".into())),
                value: Expr::IntLit {
                    value: 0,
                    span: test_span(),
                },
                is_mutable: false,
                span: test_span(),
            },
            // Project immutable borrow &region
            Stmt::VarDecl {
                name: "slice_proj".into(),
                ty: Some(HrType::Ref(
                    Box::new(HrType::Named("ShmRegion".into())),
                    None,
                )),
                value: Expr::Ref {
                    value: Box::new(Expr::Ident {
                        name: "region".into(),
                        span: test_span(),
                    }),
                    span: test_span(),
                },
                is_mutable: false,
                span: test_span(),
            },
            // Attempt to move region into consumer (shm_unmap_safe) while slice_proj is active!
            Stmt::VarDecl {
                name: "unmapped_guard".into(),
                ty: Some(HrType::Named("ShmRegion".into())),
                value: Expr::Ident {
                    name: "region".into(),
                    span: test_span(),
                },
                is_mutable: false,
                span: test_span(),
            },
            // Use slice_proj after unmap attempt
            Stmt::Print {
                expr: Expr::Ident {
                    name: "slice_proj".into(),
                    span: test_span(),
                },
                span: test_span(),
            },
        ],
    );

    let res = check_function(&func);
    assert!(
        res.is_err(),
        "Borrow checker must reject moving ShmRegion while borrowed projection is active"
    );
    let errs = res.unwrap_err();
    assert!(
        errs.iter().any(|e| e
            .message
            .contains("Cannot move 'region' because 'region' is currently borrowed")),
        "Expected move while borrowed error, got: {:?}",
        errs
    );
}

#[test]
pub(crate) fn test_adv_shm_use_after_unmap_rejected_by_borrow_checker() {
    // Statically verify that after consuming ShmRegion via unmap,
    // any subsequent read of region.base_addr is rejected.
    let func = make_test_fn(
        "shm_use_after_unmap",
        vec![],
        vec![
            Stmt::VarDecl {
                name: "region".into(),
                ty: Some(HrType::Named("ShmRegion".into())),
                value: Expr::IntLit {
                    value: 0,
                    span: test_span(),
                },
                is_mutable: false,
                span: test_span(),
            },
            // Consume region by value (shm_unmap_safe)
            Stmt::VarDecl {
                name: "consumed".into(),
                ty: Some(HrType::Named("ShmRegion".into())),
                value: Expr::Ident {
                    name: "region".into(),
                    span: test_span(),
                },
                is_mutable: false,
                span: test_span(),
            },
            // Adversarial attempt: access region's base_addr
            Stmt::Print {
                expr: Expr::FieldAccess {
                    object: Box::new(Expr::Ident {
                        name: "region".into(),
                        span: test_span(),
                    }),
                    field: "base_addr".into(),
                    span: test_span(),
                },
                span: test_span(),
            },
        ],
    );

    let res = check_function(&func);
    assert!(
        res.is_err(),
        "Borrow checker must reject using ShmRegion after it is consumed by unmap"
    );
    let errs = res.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.message.contains("Use After Move") && e.message.contains("region")),
        "Expected Use After Move error for region, got: {:?}",
        errs
    );
}

#[path = "submodules/m3_challenger_m3_2_adversarial_stress_tests_p2.rs"]
mod m3_challenger_m3_2_adversarial_stress_tests_p2;
