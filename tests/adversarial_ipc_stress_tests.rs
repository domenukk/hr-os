//! Adversarial Capability IPC & Zero-Copy SHM Stress Test Suite
//! Empirical challenge tests covering:
//! 1. Forged 64-bit Capability Tokens (random, inverted, forged-gen, forged-port)
//! 2. Expired / ABA Recycled Port Capability Tokens
//! 3. Hierarchical Delegation, Rights Attenuation & Transitive DFS Revocation
//! 4. Unauthorized Ownership & Privilege Escalation Attacks
//! 5. Ring Buffer Queue Wrapping & Continuous Stress (10,000+ operations)
//! 6. Zero-Copy SHM Page Boundary, Ref-Count & Lifecycle Validation
//! 7. io_uring Submission / Completion Queue Engine Stress & Wrapping

use std::sync::Mutex;

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn run_hr(source: &str) -> Vec<String> {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
        panic!(
            "Interpreter failed:\n{}\n\nSource:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; "),
            source
        )
    });
    env.get_output().to_vec()
}

const IPC_CONSTANTS: &str = r#"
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

const IPC_PORT_HR: &str = concat!(
    include_str!("../boot/src/kernel/cap_index.hr"),
    "\n",
    include_str!("../boot/src/kernel/ipc_port.hr")
);

fn ipc_prog(test_code: &str) -> String {
    format!("{IPC_CONSTANTS}\n{IPC_PORT_HR}\n{test_code}")
}

const SCRATCH_BASE: u64 = 4_000_000;

// ══════════════════════════════════════════════════════════════════════════
// 1. Forged 64-Bit Capability Token Attacks
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adversarial_forged_tokens_rejected() {
    let ot = SCRATCH_BASE;
    let op0 = SCRATCH_BASE + 8;
    let op1 = SCRATCH_BASE + 16;
    let op2 = SCRATCH_BASE + 24;
    let op3 = SCRATCH_BASE + 32;

    let src = ipc_prog(&format!(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 100 >_<
        jk d-_-b attacker ~> 999 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b real_cap ~> port_get_cap_sec port_id / owner // >_<

        ~//~ Attack 1: Completely forged token (magic constant)
        jk d-_-b forged_1 ~> 3735928559 >_< ~//~ 0xDEADBEEF
        jk d-_-b res_s1 ~> port_send port_id / attacker / forged_1 / 1 / 10 / 20 / 30 / 40 // >_<
        ngl res_s1 >_<
        jk d-_-b res_r1 ~> port_recv port_id / attacker / forged_1 / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
        ngl res_r1 >_<

        ~//~ Attack 2: Token with valid port_id but forged generation (gen = 999)
        jk d-_-b forged_2 ~> (999 *_* 4294967296) +_+ port_id >_<
        jk d-_-b res_s2 ~> port_send port_id / attacker / forged_2 / 1 / 11 / 21 / 31 / 41 // >_<
        ngl res_s2 >_<

        ~//~ Attack 3: Token with valid gen but wrong port_id (port_id + 1)
        jk d-_-b real_gen ~> cap_token_gen real_cap // >_<
        jk d-_-b forged_3 ~> (real_gen *_* 4294967296) +_+ (port_id +_+ 1) >_<
        jk d-_-b res_s3 ~> port_send port_id / attacker / forged_3 / 1 / 12 / 22 / 32 / 42 // >_<
        ngl res_s3 >_<

        ~//~ Attack 4: Zero token (CAP_TOKEN_NONE)
        jk d-_-b res_s4 ~> port_send port_id / attacker / CAP_TOKEN_NONE / 1 / 13 / 23 / 33 / 43 // >_<
        ngl res_s4 >_<

        ~//~ Attack 5: Max 64-bit integer
        jk d-_-b forged_5 ~> 9223372036854775807 >_<
        jk d-_-b res_s5 ~> port_send port_id / attacker / forged_5 / 1 / 14 / 24 / 34 / 44 // >_<
        ngl res_s5 >_<

        ~//~ Legitimate send by owner must succeed
        jk d-_-b legit_s ~> port_send port_id / owner / real_cap / 42 / 1 / 2 / 3 / 4 // >_<
        ngl legit_s >_<
    "#
    ));

    let out = run_hr(&src);
    assert_eq!(out[0], "-3", "forged_1 send rejected with -3");
    assert_eq!(out[1], "-3", "forged_1 recv rejected with -3");
    assert_eq!(out[2], "-3", "forged_2 (wrong gen) send rejected with -3");
    assert_eq!(out[3], "-3", "forged_3 (wrong port) send rejected with -3");
    assert_eq!(out[4], "-3", "zero token rejected with -3");
    assert_eq!(out[5], "-3", "max int token rejected with -3");
    assert_eq!(out[6], "0", "legitimate send succeeded with 0");
}

// ══════════════════════════════════════════════════════════════════════════
// 2. Expired / ABA Port Recycling Token Invalidation
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adversarial_aba_expired_token_invalidation() {
    let src = ipc_prog(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b p1 ~> port_create owner // >_<
        jk d-_-b cap1 ~> port_get_cap_sec p1 / owner // >_<

        ~//~ Destroy port 1
        port_destroy p1 / owner // >_<

        ~//~ Old token used on destroyed port must fail
        jk d-_-b res_dead ~> port_send p1 / 2 / cap1 / 1 / 0 / 0 / 0 / 0 // >_<
        ngl res_dead >_<

        ~//~ Re-create port in the same slot (generation counter incremented)
        jk d-_-b p2 ~> port_create owner // >_<
        jk d-_-b cap2 ~> port_get_cap_sec p2 / owner // >_<

        ~//~ Attack: Try to use old cap1 on newly created p2 (same slot index)
        jk d-_-b res_aba ~> port_send p2 / 2 / cap1 / 1 / 0 / 0 / 0 / 0 // >_<
        ngl res_aba >_<

        ~//~ Legitimate cap2 must succeed on p2
        jk d-_-b res_legit ~> port_send p2 / owner / cap2 / 1 / 0 / 0 / 0 / 0 // >_<
        ngl res_legit >_<
    "#,
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "send to destroyed port returns -1");
    assert_eq!(
        out[1], "-3",
        "old cap1 fails on reused slot (ABA protection)"
    );
    assert_eq!(out[2], "0", "new cap2 succeeds on reused slot");
}

// ══════════════════════════════════════════════════════════════════════════
// 3. Multi-Level Delegation Tree & Transitive DFS Revocation
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adversarial_multi_level_tree_transitive_revocation() {
    let src = ipc_prog(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 10 >_<
        jk d-_-b port ~> port_create owner // >_<
        jk d-_-b root_token ~> port_get_cap_sec port / owner // >_<

        ~//~ Level 1: Owner grants Cap A to PID 20 (RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT)
        jk d-_-b capA_token ~> port_grant_rights port / owner / 0 / 20 / (RIGHT_READ +_+ RIGHT_WRITE +_+ RIGHT_GRANT) // >_<
        jk d-_-b capA_base ~> cap_node_base_by_token port / capA_token // >_<
        jk d-_-b capA_id ~> hr_memory_read_u32 capA_base // >_<

        ~//~ Level 2: PID 20 delegates Cap B to PID 30 (attenuates to RIGHT_WRITE | RIGHT_GRANT)
        jk d-_-b capB_token ~> port_grant_rights port / 20 / capA_id / 30 / (RIGHT_WRITE +_+ RIGHT_GRANT) // >_<
        jk d-_-b capB_base ~> cap_node_base_by_token port / capB_token // >_<
        jk d-_-b capB_id ~> hr_memory_read_u32 capB_base // >_<

        ~//~ Level 3: PID 30 delegates Cap C to PID 40 (attenuates to RIGHT_WRITE)
        jk d-_-b capC_token ~> port_grant_rights port / 30 / capB_id / 40 / RIGHT_WRITE // >_<

        ~//~ Independent Branch: Owner grants Cap S (Sibling) directly to PID 50 (RIGHT_WRITE)
        jk d-_-b capS_token ~> port_grant_rights port / owner / 0 / 50 / RIGHT_WRITE // >_<

        ~//~ Verify all 4 capabilities work initially
        ngl port_send port / 20 / capA_token / 11 / 0 / 0 / 0 / 0 // >_<
        ngl port_send port / 30 / capB_token / 12 / 0 / 0 / 0 / 0 // >_<
        ngl port_send port / 40 / capC_token / 13 / 0 / 0 / 0 / 0 // >_<
        ngl port_send port / 50 / capS_token / 14 / 0 / 0 / 0 / 0 // >_<

        ~//~ Adversarial Revocation: Revoke Cap A (at PID 20) by Owner
        ~//~ Must recursively revoke Cap A, Cap B, and Cap C in one DFS pass.
        jk d-_-b revoked ~> cap_tree_revoke_transitive capA_id / owner // >_<
        ngl revoked >_<

        ~//~ Check status of revoked capabilities: Cap A, B, C must all FAIL (-3)
        ngl port_send port / 20 / capA_token / 11 / 0 / 0 / 0 / 0 // >_<
        ngl port_send port / 30 / capB_token / 12 / 0 / 0 / 0 / 0 // >_<
        ngl port_send port / 40 / capC_token / 13 / 0 / 0 / 0 / 0 // >_<

        ~//~ Sibling Cap S was NOT in Cap A's subtree -> must still SUCCEED (0)
        ngl port_send port / 50 / capS_token / 14 / 0 / 0 / 0 / 0 // >_<
    "#,
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "0", "Cap A initial send ok");
    assert_eq!(out[1], "0", "Cap B initial send ok");
    assert_eq!(out[2], "0", "Cap C initial send ok");
    assert_eq!(out[3], "0", "Cap S initial send ok");
    assert_eq!(
        out[4], "3",
        "Transitive DFS revoked exactly 3 nodes (A, B, C)"
    );
    assert_eq!(out[5], "-3", "Cap A revoked -> fails");
    assert_eq!(out[6], "-3", "Cap B transitively revoked -> fails");
    assert_eq!(out[7], "-3", "Cap C transitively revoked -> fails");
    assert_eq!(out[8], "0", "Cap S sibling branch preserved and active");
}

// ══════════════════════════════════════════════════════════════════════════
// 4. Rights Attenuation & Privilege Escalation Prevention
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adversarial_rights_escalation_blocked() {
    let src = ipc_prog(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port ~> port_create owner // >_<

        ~//~ Owner grants PID 2 only RIGHT_READ (no RIGHT_GRANT, no RIGHT_WRITE)
        jk d-_-b token_read ~> port_grant_rights port / owner / 0 / 2 / RIGHT_READ // >_<
        jk d-_-b cap_base ~> cap_node_base_by_token port / token_read // >_<
        jk d-_-b cap_id ~> hr_memory_read_u32 cap_base // >_<

        ~//~ Attempt 1: PID 2 tries to grant RIGHT_ALL to PID 3 (lacks RIGHT_GRANT)
        jk d-_-b forged_grant ~> port_grant_rights port / 2 / cap_id / 3 / RIGHT_ALL // >_<
        ngl forged_grant >_<

        ~//~ Attempt 2: Attacker tries to impersonate owner PID in grant
        jk d-_-b forged_owner_grant ~> port_grant_rights port / 999 / 0 / 3 / RIGHT_ALL // >_<
        ngl forged_owner_grant >_<
    "#,
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "Grant without RIGHT_GRANT blocked with -1");
    assert_eq!(out[1], "-1", "Impersonated owner grant blocked with -1");
}

// ══════════════════════════════════════════════════════════════════════════
// 5. Heavy Ring Buffer Wrapping Stress (10,000 operations)
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_adversarial_ring_buffer_10000_wrap_stress() {
    let ot = SCRATCH_BASE;
    let op0 = SCRATCH_BASE + 8;
    let op1 = SCRATCH_BASE + 16;
    let op2 = SCRATCH_BASE + 24;
    let op3 = SCRATCH_BASE + 32;

    let src = ipc_prog(&format!(
        concat!(
            r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap_sec port / owner // >_<

        jk d-_-b errors ~> 0 >_<
        jk d-_-b i ~> 0 >_<

        ~//~ Run 1,000 batch cycles of 10 sends and 10 recvs (10,000 total IPC ops)
        doomscroll i <3 1000 {{uwu}}
            jk d-_-b s ~> 0 >_<
            doomscroll s <3 10 {{uwu}}
                jk d-_-b payload ~> i *_* 10 +_+ s >_<
                jk d-_-b s_res ~> port_send port / owner / cap / 1 / payload / 0 / 0 / 0 // >_<
                vibe s_res "#,
            "!_=",
            r#" 0 {{uwu}}
                    errors ~> errors +_+ 1 >_<
                {{owo}}
                s ~> s +_+ 1 >_<
            {{owo}}

            jk d-_-b r ~> 0 >_<
            doomscroll r <3 10 {{uwu}}
                jk d-_-b expected_payload ~> i *_* 10 +_+ r >_<
                jk d-_-b r_res ~> port_recv port / owner / cap / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
                vibe r_res "#,
            "!_=",
            r#" owner {{uwu}}
                    errors ~> errors +_+ 1 >_<
                {{owo}}
                jk d-_-b actual_p0 ~> hr_memory_read_u32 {op0} // >_<
                vibe actual_p0 "#,
            "!_=",
            r#" expected_payload {{uwu}}
                    errors ~> errors +_+ 1 >_<
                {{owo}}
                r ~> r +_+ 1 >_<
            {{owo}}

            i ~> i +_+ 1 >_<
        {{owo}}

        ngl errors >_<
        ngl port_msg_count port // >_<
    "#
        ),
        ot = ot,
        op0 = op0,
        op1 = op1,
        op2 = op2,
        op3 = op3
    ));

    let out = run_hr(&src);
    assert_eq!(out[0], "0", "10,000 sends & recvs completed with 0 errors");
    assert_eq!(
        out[1], "0",
        "ring buffer completely empty after stress cycle"
    );
}

// ══════════════════════════════════════════════════════════════════════════
// 6. Zero-Copy SHM Boundary, Ref-Count & Lifecycle Validation
// ══════════════════════════════════════════════════════════════════════════

const SHM_CONSTANTS: &str = r#"
    og d-_-b MEM_SHM_TABLE     ~> 2244616 >_<
    og d-_-b SHM_ENTRY_SIZE    ~> 32 >_<
    og d-_-b MAX_SHM_REGIONS   ~> 16 >_<
    og d-_-b MEM_SHM_COUNT     ~> 2245128 >_<
    og d-_-b MEM_NEXT_SHM_ID   ~> 2245136 >_<
    og d-_-b SHM_STATE_FREE    ~> 0 >_<
    og d-_-b SHM_STATE_ACTIVE  ~> 1 >_<
    og d-_-b MEM_SHM_POOL      ~> 2260992 >_<
    og d-_-b SHM_PAGE_SIZE     ~> 4096 >_<
"#;

const IPC_SHM_HR: &str = include_str!("../boot/src/kernel/ipc_shm.hr");

#[test]
fn test_adversarial_shm_lifecycle_and_boundaries() {
    let src = format!(
        r#"
        {SHM_CONSTANTS}
        {IPC_SHM_HR}

        shm_init // >_<
        jk d-_-b pid ~> 42 >_<

        ~//~ 1. Page rounding: 1 byte -> 4096, 4097 bytes -> 8192
        jk d-_-b s1 ~> shm_create pid / 1 // >_<
        jk d-_-b sz1 ~> shm_get_size s1 // >_<
        ngl sz1 >_<

        jk d-_-b s2 ~> shm_create pid / 4097 // >_<
        jk d-_-b sz2 ~> shm_get_size s2 // >_<
        ngl sz2 >_<

        ~//~ 2. Map increments refcount: initially 1, after map -> 2
        ngl shm_get_ref_count s1 // >_<
        jk d-_-b base1 ~> shm_map s1 // >_<
        ngl shm_get_ref_count s1 // >_<

        ~//~ 3. Unmap decrements refcount: 2 -> 1 -> 0 (freed)
        shm_unmap s1 // >_<
        ngl shm_get_ref_count s1 // >_<
        shm_unmap s1 // >_<
        ngl shm_get_ref_count s1 // >_<
        ngl shm_get_state s1 // >_<

        ~//~ 4. Map on freed region must fail (-1)
        jk d-_-b map_freed ~> shm_map s1 // >_<
        ngl map_freed >_<

        ~//~ 5. Map on non-existent ID must fail (-1)
        jk d-_-b map_nonexistent ~> shm_map 9999 // >_<
        ngl map_nonexistent >_<
        "#
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "4096", "1 byte rounds to 4096");
    assert_eq!(out[1], "8192", "4097 bytes rounds to 8192");
    assert_eq!(out[2], "1", "initial refcount is 1");
    assert_eq!(out[3], "2", "refcount after map is 2");
    assert_eq!(out[4], "1", "refcount after first unmap is 1");
    assert_eq!(out[5], "0", "refcount after second unmap is 0");
    assert_eq!(out[6], "0", "state is SHM_STATE_FREE (0)");
    assert_eq!(out[7], "-1", "mapping freed SHM fails with -1");
    assert_eq!(out[8], "-1", "mapping non-existent SHM fails with -1");
}

// ══════════════════════════════════════════════════════════════════════════
// 7. io_uring Submission & Completion Queue Stress
// ══════════════════════════════════════════════════════════════════════════

const IORING_CONSTANTS: &str = r#"
    og d-_-b MAX_IORINGS            ~> 8 >_<
    og d-_-b MEM_IORING_SQ_TABLE    ~> 2340000 >_<
    og d-_-b MEM_IORING_CQ_TABLE    ~> 2360000 >_<
    og d-_-b IORING_OP_NOP          ~> 0 >_<
    og d-_-b IORING_OP_READ         ~> 1 >_<
    og d-_-b IORING_OP_WRITE        ~> 2 >_<
    og d-_-b IORING_OP_POLL         ~> 3 >_<
    og d-_-b IORING_OP_VMO_MAP      ~> 4 >_<
    og d-_-b IORING_CQE_F_BUFFER    ~> 1 >_<
    og d-_-b IORING_CQE_F_MORE      ~> 2 >_<
    og d-_-b IORING_SQ_NEED_WAKEUP  ~> 1 >_<
    og d-_-b IORING_SQ_CQ_OVERFLOW  ~> 2 >_<
    og d-_-b POLLIN                 ~> 1 >_<
    og d-_-b POLLOUT                ~> 4 >_<
    og d-_-b ERR_EFAULT             ~> (0 -_- 14) >_<
    og d-_-b FD_TYPE_FILE           ~> 1 >_<
    og d-_-b FD_TYPE_SERIAL         ~> 2 >_<
    og d-_-b COM1_DATA              ~> 0x3F8 >_<

    cook syscall_current_pid || ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook fd_get_type |d-_-b pid, d-_-b fd| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook fd_get_inode |d-_-b pid, d-_-b fd| ~> d-_-b {uwu} cooked 10 >_< {owo}
    cook ramfs_read |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook ramfs_write |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook vmo_map_obj |d-_-b vmo_id, d-_-b pid, d-_-b vaddr, d-_-b flags| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook serial_putchar |d-_-b c| ~> d-_-b {uwu} cooked 0 >_< {owo}
"#;

const IORING_HR: &str = include_str!("../boot/src/kernel/ioring.hr");

#[test]
fn test_adversarial_ioring_queue_wrapping_stress() {
    let src = format!(
        concat!(
            r#"
        {IORING_CONSTANTS}
        {IORING_HR}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        ngl ring_id >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        jk d-_-b errors ~> 0 >_<
        jk d-_-b i ~> 0 >_<

        ~//~ Submit 100 SQEs sequentially in the 64-entry ring (wrapping past 64)
        doomscroll i <3 100 {{uwu}}
            jk d-_-b sqe_idx ~> i %_% 64 >_<
            jk d-_-b sqe_addr ~> sq_buf +_+ sqe_idx *_* 64 >_<
            jk d-_-b cqe_addr ~> cq_buf +_+ sqe_idx *_* 32 >_<

            ~//~ Prepare SQE: IORING_OP_WRITE
            hr_memory_write_u32 sqe_addr / IORING_OP_WRITE // >_<
            hr_memory_write_u32 sqe_addr +_+ 8 / 1 // >_<
            hr_memory_write_u64 sqe_addr +_+ 16 / 4096 // >_<
            hr_memory_write_u64 sqe_addr +_+ 24 / 256 // >_<
            hr_memory_write_u64 sqe_addr +_+ 40 / (10000 +_+ i) // >_< ~//~ user_data

            jk d-_-b sub ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<
            vibe sub "#,
            "!_=",
            r#" 1 {{uwu}}
                errors ~> errors +_+ 1 >_<
            {{owo}}

            ~//~ Check CQE
            jk d-_-b cqe_ud ~> hr_memory_read_u64 cqe_addr // >_<
            jk d-_-b cqe_res ~> hr_memory_read_u64 cqe_addr +_+ 8 // >_<
            vibe cqe_ud "#,
            "!_=",
            r#" (10000 +_+ i) {{uwu}}
                errors ~> errors +_+ 1 >_<
            {{owo}}
            vibe cqe_res "#,
            "!_=",
            r#" 256 {{uwu}}
                errors ~> errors +_+ 1 >_<
            {{owo}}

            hr_memory_write_u32 (cq_desc +_+ 12) / (i +_+ 1) // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        ngl errors >_<
        "#
        ),
        IORING_CONSTANTS = IORING_CONSTANTS,
        IORING_HR = IORING_HR
    );

    let out = run_hr(&src);
    assert_eq!(out[0], "100", "ring_id is 100");
    assert_eq!(
        out[1], "0",
        "100 wrapping SQE/CQE operations completed with 0 errors"
    );
}
