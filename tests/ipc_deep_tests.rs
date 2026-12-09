//! Deep IPC tests — exercises the ACTUAL HR-Lang IPC code (ipc_port.hr)
//! through the interpreter.  Every test concatenates the required IPC
//! constants with the real `ipc_port.hr` source plus test-specific HR-Lang
//! code, runs it, and asserts on `ngl` output.
//!
//! The ipc_port.hr code uses `hr_memory_write_u32` / `hr_memory_read_u32`
//! builtins (declared via `booty_call` in ffi.hr).  These are now
//! registered in the default bridge with real byte-addressable storage.

use std::sync::Mutex;

use hr_lang::{
    interpreter::{env::Env, interpret_with_env},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

/// Global lock to serialize all tests — they share the simulated memory
/// through the bridge globals.
static TEST_LOCK: Mutex<()> = Mutex::new(());

// ── helpers ───────────────────────────────────────────────────────────────

fn run_hr(source: &str) -> Vec<String> {
    let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Clear simulated memory between tests
    rust_bridge::clear_simulated_memory();

    let tokens = tokenize(source).unwrap_or_else(|e| {
        panic!(
            "Lexer failed:\n{}\n\nSource (first 500 chars):\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; "),
            &source[..source.len().min(500)]
        )
    });
    let program = parse(tokens).unwrap_or_else(|e| {
        panic!(
            "Parser failed:\n{}\n\nSource (first 500 chars):\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; "),
            &source[..source.len().min(500)]
        )
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        panic!(
            "Interpreter failed:\n{}\n\nSource (first 500 chars):\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("; "),
            &source[..source.len().min(500)]
        )
    });
    env.get_output().to_vec()
}

/// IPC constants needed by ipc_port.hr that are NOT in constants.hr.
/// These mirror the canonical values from the kernel's memory map.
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
"#;

/// The actual IPC port implementation from the kernel.
const IPC_PORT_HR: &str = concat!(
    include_str!("../boot/src/kernel/cap_index.hr"),
    "\n",
    include_str!("../boot/src/kernel/ipc_port.hr")
);

/// Build a complete program: IPC constants + ipc_port.hr + test code.
fn ipc_program(test_code: &str) -> String {
    format!("{IPC_CONSTANTS}\n{IPC_PORT_HR}\n{test_code}")
}

// ── Scratch memory region for test temporaries ────────────────────────────
// We use addresses starting at 3000000 which is well outside all kernel
// memory regions, to store recv output values etc.
const SCRATCH_BASE: u64 = 3_000_000;

// ══════════════════════════════════════════════════════════════════════════
// 1. Port lifecycle: init → create → verify OPEN → destroy → verify CLOSED
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_port_lifecycle_create_and_state() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b pid ~> 42 >_<
        jk d-_-b port_id ~> port_create pid // >_<
        ngl port_id >_<
        ngl port_get_state port_id // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "first port_id should be 1");
    assert_eq!(out[1], "1", "state should be PORT_STATE_OPEN (1)");
}

#[test]
fn test_port_lifecycle_destroy_sets_closed() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b pid ~> 10 >_<
        jk d-_-b port_id ~> port_create pid // >_<
        ngl port_get_state port_id // >_<
        jk d-_-b result ~> port_destroy port_id / pid // >_<
        ngl result >_<
        ngl port_get_state port_id // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "state before destroy = OPEN");
    assert_eq!(out[1], "0", "destroy returns 0 on success");
    assert_eq!(out[2], "2", "state after destroy = CLOSED (2)");
}

#[test]
fn test_port_lifecycle_full_cycle() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b pid ~> 1 >_<
        jk d-_-b p1 ~> port_create pid // >_<
        jk d-_-b p2 ~> port_create pid // >_<
        ngl p1 >_<
        ngl p2 >_<
        ngl port_get_state p1 // >_<
        ngl port_get_state p2 // >_<
        port_destroy p1 / pid // >_<
        ngl port_get_state p1 // >_<
        ngl port_get_state p2 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "first port id");
    assert_eq!(out[1], "2", "second port id");
    assert_eq!(out[2], "1", "p1 open");
    assert_eq!(out[3], "1", "p2 open");
    assert_eq!(out[4], "2", "p1 closed after destroy");
    assert_eq!(out[5], "1", "p2 still open");
}

// ══════════════════════════════════════════════════════════════════════════
// 2. Max ports: create 32, verify 33rd returns -1
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_max_ports_32_then_fail() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b pid ~> 1 >_<
        jk d-_-b last_id ~> 0 >_<
        grind i <-- 0..32 {uwu}
            last_id ~> port_create pid // >_<
        {owo}
        ngl last_id >_<
        jk d-_-b overflow ~> port_create pid // >_<
        ngl overflow >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "32", "32nd port_id should be 32");
    assert_eq!(out[1], "-1", "33rd port_create must return -1");
}

// ══════════════════════════════════════════════════════════════════════════
// 3. Send/recv round-trip with all 4 payload registers
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_send_recv_all_payloads() {
    let scratch = SCRATCH_BASE;
    let src = ipc_program(&format!(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b sender ~> 2 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap port_id // >_<
        jk d-_-b send_cap ~> port_grant_rights port_id / owner / 0 / sender / RIGHT_ALL // >_<

        ~//~ Send with msg_type=42, payloads 100,200,300,400
        jk d-_-b send_result ~> port_send port_id / sender / send_cap / 42 / 100 / 200 / 300 / 400 // >_<
        ngl send_result >_<

        ~//~ Recv — output addresses for type, p0..p3
        jk d-_-b out_type ~> {scratch} >_<
        jk d-_-b out_p0 ~> {p1} >_<
        jk d-_-b out_p1 ~> {p2} >_<
        jk d-_-b out_p2 ~> {p3} >_<
        jk d-_-b out_p3 ~> {p4} >_<
        jk d-_-b recv_sender ~> port_recv port_id / owner / cap / out_type / out_p0 / out_p1 / out_p2 / out_p3 // >_<
        ngl recv_sender >_<
        ngl hr_memory_read_u32 out_type // >_<
        ngl hr_memory_read_u32 out_p0 // >_<
        ngl hr_memory_read_u32 out_p1 // >_<
        ngl hr_memory_read_u32 out_p2 // >_<
        ngl hr_memory_read_u32 out_p3 // >_<
    "#,
        scratch = scratch,
        p1 = scratch + 4,
        p2 = scratch + 8,
        p3 = scratch + 12,
        p4 = scratch + 16,
    ));
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "send returns 0");
    assert_eq!(out[1], "2", "recv returns sender_pid=2");
    assert_eq!(out[2], "42", "msg_type=42");
    assert_eq!(out[3], "100", "p0=100");
    assert_eq!(out[4], "200", "p1=200");
    assert_eq!(out[5], "300", "p2=300");
    assert_eq!(out[6], "400", "p3=400");
}

// ══════════════════════════════════════════════════════════════════════════
// 4. Multiple messages FIFO: send 3 messages, recv in order
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_fifo_3_messages() {
    let scratch = SCRATCH_BASE;
    let src = ipc_program(&format!(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap port_id // >_<
        jk d-_-b sc10 ~> port_grant_rights port_id / owner / 0 / 10 / RIGHT_ALL // >_<
        jk d-_-b sc20 ~> port_grant_rights port_id / owner / 0 / 20 / RIGHT_ALL // >_<
        jk d-_-b sc30 ~> port_grant_rights port_id / owner / 0 / 30 / RIGHT_ALL // >_<

        port_send port_id / 10 / sc10 / 1 / 111 / 0 / 0 / 0 // >_<
        port_send port_id / 20 / sc20 / 2 / 222 / 0 / 0 / 0 // >_<
        port_send port_id / 30 / sc30 / 3 / 333 / 0 / 0 / 0 // >_<

        jk d-_-b out_type ~> {ot} >_<
        jk d-_-b out_p0 ~> {op0} >_<
        jk d-_-b out_p1 ~> {op1} >_<
        jk d-_-b out_p2 ~> {op2} >_<
        jk d-_-b out_p3 ~> {op3} >_<

        ~//~ recv msg 1
        jk d-_-b s1 ~> port_recv port_id / owner / cap / out_type / out_p0 / out_p1 / out_p2 / out_p3 // >_<
        ngl s1 >_<
        ngl hr_memory_read_u32 out_type // >_<
        ngl hr_memory_read_u32 out_p0 // >_<

        ~//~ recv msg 2
        jk d-_-b s2 ~> port_recv port_id / owner / cap / out_type / out_p0 / out_p1 / out_p2 / out_p3 // >_<
        ngl s2 >_<
        ngl hr_memory_read_u32 out_type // >_<
        ngl hr_memory_read_u32 out_p0 // >_<

        ~//~ recv msg 3
        jk d-_-b s3 ~> port_recv port_id / owner / cap / out_type / out_p0 / out_p1 / out_p2 / out_p3 // >_<
        ngl s3 >_<
        ngl hr_memory_read_u32 out_type // >_<
        ngl hr_memory_read_u32 out_p0 // >_<
    "#,
        ot = scratch,
        op0 = scratch + 4,
        op1 = scratch + 8,
        op2 = scratch + 12,
        op3 = scratch + 16,
    ));
    let out = run_hr(&src);
    // msg 1: sender=10, type=1, p0=111
    assert_eq!(out[0], "10");
    assert_eq!(out[1], "1");
    assert_eq!(out[2], "111");
    // msg 2: sender=20, type=2, p0=222
    assert_eq!(out[3], "20");
    assert_eq!(out[4], "2");
    assert_eq!(out[5], "222");
    // msg 3: sender=30, type=3, p0=333
    assert_eq!(out[6], "30");
    assert_eq!(out[7], "3");
    assert_eq!(out[8], "333");
}

// ══════════════════════════════════════════════════════════════════════════
// 5. Capability validation: owner always passes, wrong token fails, correct succeeds
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_cap_owner_always_passes() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        ~//~ Owner with token 0 or real cap passes; forged random token 9999 is denied
        fr d-_-b own_cap ~> port_get_cap port_id // >_<
        ngl port_check_cap port_id / owner / 0 // >_<
        ngl port_check_cap port_id / owner / own_cap // >_<
        ngl port_check_cap port_id / owner / 9999 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "owner passes with token 0");
    assert_eq!(out[1], "1", "owner passes with authentic capability token");
    assert_eq!(out[2], "0", "owner with forged random token is rejected");
}

#[test]
fn test_cap_wrong_token_fails() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        ~//~ Non-owner with wrong token
        ngl port_check_cap port_id / 2 / 0 // >_<
        ngl port_check_cap port_id / 2 / 9999 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "non-owner wrong token 0");
    assert_eq!(out[1], "0", "non-owner wrong token 9999");
}

#[test]
fn test_cap_correct_token_succeeds() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap port_id // >_<
        jk d-_-b granted ~> port_grant_rights port_id / owner / 0 / 2 / RIGHT_ALL // >_<

        ~//~ Non-owner with raw stored_cap is denied (0), while explicitly granted cap passes (1)
        ngl port_check_cap port_id / 2 / cap // >_<
        ngl port_check_cap port_id / 2 / granted // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "non-owner with ungranted stored_cap denied");
    assert_eq!(out[1], "1", "non-owner with granted cap passes");
}

// ══════════════════════════════════════════════════════════════════════════
// 6. Port destroy permission: non-owner can't destroy
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_destroy_non_owner_fails() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        ~//~ Non-owner tries to destroy
        jk d-_-b result ~> port_destroy port_id / 2 // >_<
        ngl result >_<
        ~//~ Port should still be open
        ngl port_get_state port_id // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "non-owner destroy returns -1");
    assert_eq!(out[1], "1", "port still OPEN after failed destroy");
}

// ══════════════════════════════════════════════════════════════════════════
// 7. Send to destroyed port: returns -1
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_send_to_destroyed_port() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap port_id // >_<

        port_destroy port_id / owner // >_<
        jk d-_-b result ~> port_send port_id / 2 / cap / 1 / 0 / 0 / 0 / 0 // >_<
        ngl result >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "send to destroyed port returns -1");
}

// ══════════════════════════════════════════════════════════════════════════
// 8. Recv from empty port: returns -2
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_recv_from_empty_port() {
    let scratch = SCRATCH_BASE;
    let src = ipc_program(&format!(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap port_id // >_<

        jk d-_-b result ~> port_recv port_id / owner / cap / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
        ngl result >_<
    "#,
        ot = scratch,
        op0 = scratch + 4,
        op1 = scratch + 8,
        op2 = scratch + 12,
        op3 = scratch + 16,
    ));
    let out = run_hr(&src);
    assert_eq!(out[0], "-2", "recv from empty port returns -2");
}

// ══════════════════════════════════════════════════════════════════════════
// 9. Port grant: owner grants cap, grantee can send
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_port_grant_allows_send() {
    let scratch = SCRATCH_BASE;
    let src = ipc_program(&format!(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b grantee ~> 2 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        ~//~ Owner grants cap to grantee
        jk d-_-b granted_cap ~> port_grant_rights port_id / owner / 0 / grantee / RIGHT_ALL // >_<
        ngl granted_cap >_<

        ~//~ Grantee sends with granted token
        jk d-_-b send_result ~> port_send port_id / grantee / granted_cap / 7 / 42 / 0 / 0 / 0 // >_<
        ngl send_result >_<

        ~//~ Owner recvs
        jk d-_-b recv_sender ~> port_recv port_id / owner / (port_get_cap port_id //) / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
        ngl recv_sender >_<
        ngl hr_memory_read_u32 {op0} // >_<
    "#,
        ot = scratch,
        op0 = scratch + 4,
        op1 = scratch + 8,
        op2 = scratch + 12,
        op3 = scratch + 16,
    ));
    let out = run_hr(&src);
    let granted_cap: i64 = out[0].parse().unwrap();
    assert!(granted_cap > 0, "granted cap ({granted_cap}) should be > 0");
    assert_eq!(out[1], "0", "grantee send succeeds");
    assert_eq!(out[2], "2", "recv returns grantee as sender");
    assert_eq!(out[3], "42", "payload p0 = 42");
}

#[test]
fn test_port_grant_non_owner_fails() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<

        jk d-_-b result ~> port_grant port_id / 999 // >_<
        ngl result >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "grant by non-owner returns -1");
}

// ══════════════════════════════════════════════════════════════════════════
// 10. Port find: find existing port, find nonexistent returns -1
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_port_find_existing() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b pid ~> 1 >_<
        jk d-_-b p1 ~> port_create pid // >_<
        jk d-_-b p2 ~> port_create pid // >_<
        jk d-_-b p3 ~> port_create pid // >_<

        ~//~ find p2 (should be at index 1)
        ngl port_find p2 // >_<
        ~//~ find p3 (should be at index 2)
        ngl port_find p3 // >_<
        ~//~ find p1 (should be at index 0)
        ngl port_find p1 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "2", "p2 is 2");
    assert_eq!(out[1], "3", "p3 is 3");
    assert_eq!(out[2], "1", "p1 is 1");
}

#[test]
fn test_port_find_nonexistent() {
    let src = ipc_program(
        r#"
        port_init // >_<
        ngl port_find 9999 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "-1", "find nonexistent port returns -1");
}

// ══════════════════════════════════════════════════════════════════════════
// 11. Message count: send N messages, verify port_msg_count returns N
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_msg_count_after_sends() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b cap ~> port_grant_rights port_id / owner / 0 / 2 / RIGHT_ALL // >_<
        jk d-_-b cap3 ~> port_grant_rights port_id / owner / 0 / 3 / RIGHT_ALL // >_<
        jk d-_-b cap4 ~> port_grant_rights port_id / owner / 0 / 4 / RIGHT_ALL // >_<
        jk d-_-b cap5 ~> port_grant_rights port_id / owner / 0 / 5 / RIGHT_ALL // >_<
        jk d-_-b cap6 ~> port_grant_rights port_id / owner / 0 / 6 / RIGHT_ALL // >_<

        ngl port_msg_count port_id // >_<

        port_send port_id / 2 / cap / 1 / 0 / 0 / 0 / 0 // >_<
        ngl port_msg_count port_id // >_<

        port_send port_id / 3 / cap3 / 2 / 0 / 0 / 0 / 0 // >_<
        port_send port_id / 4 / cap4 / 3 / 0 / 0 / 0 / 0 // >_<
        ngl port_msg_count port_id // >_<

        port_send port_id / 5 / cap5 / 14 / 0 / 0 / 0 / 0 // >_<
        port_send port_id / 6 / cap6 / 15 / 0 / 0 / 0 / 0 // >_<
        ngl port_msg_count port_id // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "0", "initially 0 messages");
    assert_eq!(out[1], "1", "1 message after 1 send");
    assert_eq!(out[2], "3", "3 messages after 3 sends");
    assert_eq!(out[3], "5", "5 messages after 5 sends");
}

#[test]
fn test_msg_count_decreases_after_recv() {
    let scratch = SCRATCH_BASE;
    let src = ipc_program(&format!(
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b port_id ~> port_create owner // >_<
        jk d-_-b cap ~> port_get_cap port_id // >_<
        jk d-_-b sc2 ~> port_grant_rights port_id / owner / 0 / 2 / RIGHT_ALL // >_<
        jk d-_-b sc3 ~> port_grant_rights port_id / owner / 0 / 3 / RIGHT_ALL // >_<
        jk d-_-b sc4 ~> port_grant_rights port_id / owner / 0 / 4 / RIGHT_ALL // >_<

        port_send port_id / 2 / sc2 / 1 / 0 / 0 / 0 / 0 // >_<
        port_send port_id / 3 / sc3 / 2 / 0 / 0 / 0 / 0 // >_<
        port_send port_id / 4 / sc4 / 3 / 0 / 0 / 0 / 0 // >_<
        ngl port_msg_count port_id // >_<

        port_recv port_id / owner / cap / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
        ngl port_msg_count port_id // >_<

        port_recv port_id / owner / cap / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
        port_recv port_id / owner / cap / {ot} / {op0} / {op1} / {op2} / {op3} // >_<
        ngl port_msg_count port_id // >_<
    "#,
        ot = scratch,
        op0 = scratch + 4,
        op1 = scratch + 8,
        op2 = scratch + 12,
        op3 = scratch + 16,
    ));
    let out = run_hr(&src);
    assert_eq!(out[0], "3", "3 messages sent");
    assert_eq!(out[1], "2", "2 after 1 recv");
    assert_eq!(out[2], "0", "0 after draining all");
}

// ══════════════════════════════════════════════════════════════════════════
// 12. Sequential port IDs
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_port_ids_are_sequential() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b pid ~> 1 >_<
        ngl port_create pid // >_<
        ngl port_create pid // >_<
        ngl port_create pid // >_<
        ngl port_create pid // >_<
        ngl port_create pid // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out, vec!["1", "2", "3", "4", "5"]);
}

// ══════════════════════════════════════════════════════════════════════════
// 13. Port owner getter
// ══════════════════════════════════════════════════════════════════════════

#[test]
fn test_port_get_owner() {
    let src = ipc_program(
        r#"
        port_init // >_<
        jk d-_-b p1 ~> port_create 42 // >_<
        jk d-_-b p2 ~> port_create 99 // >_<
        ngl port_get_owner p1 // >_<
        ngl port_get_owner p2 // >_<
    "#,
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "42", "port 1 owner is 42");
    assert_eq!(out[1], "99", "port 2 owner is 99");
}

#[path = "submodules/ipc_deep_tests_p2.rs"]
mod ipc_deep_tests_p2;
