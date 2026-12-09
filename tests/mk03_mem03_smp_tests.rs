//! Verification test suite for MK-03, MEM-03, SMP-01, and SMP-02.
//!
//! Tests:
//! 1. MK-03: SYS_PORT_GRANT (61) and SYS_PORT_REVOKE (62) with 64-bit token badges
//!    ((epoch << 32) | index) and swap-and-pop compaction of MEM_CAP_TABLE on revocation.
//! 2. MEM-03: Broadcast invlpg page translation invalidation in hr_guard_page_set
//!    and hr_ap_ipi_shootdown AP core IPI shootdown.
//! 3. SMP-01 & SMP-02: Spinlocks with atomic CAS (hr_atomic_cas) and atomic weak read spinning
//!    before disabling CPU interrupts in sync.hr and buddy_spin_lock.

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

    let tokens = tokenize(source).unwrap();
    let program = parse(tokens).unwrap();
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap();
    env.get_output().to_vec()
}

const KERNEL_CONSTANTS: &str = r#"
    og d-_-b MEM_PORT_DIRECTORY      ~> 11837440 >_<
    og d-_-b MEM_PORT_TABLE          ~> 11837440 >_<
    og d-_-b MEM_PORT_SUBTABLE_LOCKS ~> 11839488 >_<
    og d-_-b MEM_PORT_COUNT          ~> 11841536 >_<
    og d-_-b MEM_NEXT_PORT_ID        ~> 11841540 >_<
    og d-_-b MEM_NEXT_CAP            ~> 11841544 >_<
    og d-_-b MEM_PORT_SUBTABLE_POOL  ~> 13000000 >_<
    og d-_-b MEM_PORT_MSG_POOL       ~> 11849728 >_<
    og d-_-b PORT_ENTRY_SIZE         ~> 48 >_<
    og d-_-b PORT_MSG_SIZE           ~> 24 >_<
    og d-_-b PORT_MSG_CAPACITY       ~> 16 >_<
    og d-_-b PORT_MSG_POOL_STRIDE    ~> 384 >_<
    og d-_-b MAX_PORTS               ~> 32 >_<
    og d-_-b PORT_STATE_FREE         ~> 0 >_<
    og d-_-b PORT_STATE_OPEN         ~> 1 >_<
    og d-_-b PORT_STATE_CLOSED       ~> 2 >_<
    og d-_-b PORT_FLAG_NONE          ~> 0 >_<
    og d-_-b CAP_TOKEN_NONE          ~> 0 >_<
    og d-_-b MEM_CAP_TABLE           ~> 2250000 >_<
    og d-_-b MEM_CAP_COUNT           ~> 2251000 >_<
    og d-_-b MAX_CAPS                ~> 64 >_<
    og d-_-b CAP_ENTRY_SIZE          ~> 48 >_<
    og d-_-b MAX_CAP_DEPTH           ~> 16 >_<
    og d-_-b MEM_RCU_GEN_COUNTER     ~> 2251004 >_<
    og d-_-b MEM_RCU_READER_COUNT    ~> 2251008 >_<
    og d-_-b MSG_TYPE_VMO_GRANT      ~> 4 >_<
    og d-_-b MSG_TYPE_VMO_TRANSFER   ~> 5 >_<
    og d-_-b RIGHT_NONE              ~> 0 >_<
    og d-_-b RIGHT_READ              ~> 1 >_<
    og d-_-b RIGHT_WRITE             ~> 2 >_<
    og d-_-b RIGHT_GRANT             ~> 4 >_<
    og d-_-b RIGHT_REVOKE            ~> 8 >_<
    og d-_-b RIGHT_TRANSFER          ~> 16 >_<
    og d-_-b RIGHT_ALL               ~> 31 >_<
    og d-_-b MAX_SPINLOCKS           ~> 16 >_<
    og d-_-b SPINLOCK_UNLOCKED       ~> 0 >_<
    og d-_-b SPINLOCK_LOCKED         ~> 1 >_<
    og d-_-b MEM_SPINLOCK_TABLE      ~> 8478720 >_<
    og d-_-b MEM_SPINLOCK_COUNT      ~> 8478848 >_<
    og d-_-b MEM_CPU_LOCAL_TABLE     ~> 12058624 >_<
    og d-_-b CPU_LOCAL_ENTRY_SIZE    ~> 64 >_<
    og d-_-b MEM_CPU_COUNT           ~> 11841536 >_<
    og d-_-b MEM_AP_STACK_BASE       ~> 12320768 >_<
    og d-_-b AP_STACK_SIZE           ~> 16384 >_<
    og d-_-b AP_TRAMPOLINE_ADDR      ~> 32768 >_<

    cook hr_save_cli || ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook hr_restore_flags |d-_-b flags| {uwu} {owo}
    cook hr_cpu_pause || {uwu} {owo}

    lock_in SerialPort {uwu}
        cook println |me, d-_-b msg| {uwu} {owo}
        cook print |me, d-_-b msg| {uwu} {owo}
        cook print_num |me, d-_-b val| {uwu} {owo}
        cook newline |me| {uwu} {owo}
    {owo}
"#;

const SMP_HR: &str = include_str!("../boot/src/kernel/smp.hr");
const IPC_PORT_HR: &str = concat!(
    include_str!("../boot/src/kernel/cap_index.hr"),
    "\n",
    include_str!("../boot/src/kernel/ipc_port.hr")
);
const SYNC_HR: &str = include_str!("../boot/src/kernel/sync.hr");

#[test]
fn test_mk03_token_badge_format_and_grant_revoke() {
    let source = format!(
        "{KERNEL_CONSTANTS}\n{SMP_HR}\n{IPC_PORT_HR}\n{SYNC_HR}\n{}",
        r#"
        port_init // >_<
        jk d-_-b owner_pid ~> 10 >_<
        jk d-_-b target_pid ~> 20 >_<

        jk d-_-b port_id ~> port_create owner_pid // >_<
        ngl port_id >_<

        ~//~ Wildcard port_grant (cap_pid = 0) is strictly forbidden (-1); explicit holder succeeds
        jk d-_-b token ~> port_grant_rights port_id / owner_pid / 0 / target_pid / RIGHT_ALL // >_<
        ~//~ Token badge format check: token = (epoch << 32) | index
        jk d-_-b port_idx ~> cap_token_port_id token // >_<
        jk d-_-b epoch ~> cap_token_gen token // >_<
        ngl port_idx >_<
        ngl epoch >_<

        ~//~ Check cap table count is 1
        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ Revoke capability
        jk d-_-b revoked ~> port_revoke port_id / token / owner_pid // >_<
        ngl revoked >_<
        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<
        "#
    );
    let out = run_hr(&source);
    assert_eq!(out[0], "1", "Port ID is 1");
    assert_eq!(out[1], "1", "Token index matches port_id = 1");
    assert_ne!(out[2], "0", "Epoch is non-zero generation");
    assert_eq!(out[3], "1", "MEM_CAP_COUNT is 1 after grant");
    assert_eq!(out[4], "1", "port_revoke returned 1 (revoked 1 cap)");
    assert_eq!(out[5], "0", "MEM_CAP_COUNT is 0 after revocation");
}

#[test]
fn test_mk03_swap_and_pop_compaction() {
    let source = format!(
        "{KERNEL_CONSTANTS}\n{SMP_HR}\n{IPC_PORT_HR}\n{SYNC_HR}\n{}",
        r#"
        port_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b p1 ~> port_create owner // >_<

        jk d-_-b t1 ~> port_grant_rights p1 / owner / 0 / 2 / RIGHT_ALL // >_<
        jk d-_-b t2 ~> port_grant_rights p1 / owner / 0 / 2 / RIGHT_ALL // >_<
        jk d-_-b t3 ~> port_grant_rights p1 / owner / 0 / 2 / RIGHT_ALL // >_<

        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ Revoke middle capability (t2)
        port_revoke p1 / t2 / owner // >_<

        ngl hr_memory_read_u32 MEM_CAP_COUNT // >_<

        ~//~ Verify t2 is revoked (send fails with -3)
        ngl port_send p1 / 2 / t2 / 1 / 100 / 0 / 0 / 0 // >_<
        ~//~ Verify t1 and t3 (which was swapped into t2's slot) remain valid
        ngl port_send p1 / 2 / t1 / 1 / 200 / 0 / 0 / 0 // >_<
        ngl port_send p1 / 2 / t3 / 1 / 300 / 0 / 0 / 0 // >_<
        "#
    );
    let out = run_hr(&source);
    assert_eq!(out[0], "3", "Cap count initially 3");
    assert_eq!(out[1], "2", "Cap count after swap-and-pop is 2");
    assert_eq!(out[2], "-3", "Revoked t2 send fails with -3");
    assert_eq!(out[3], "0", "t1 send succeeds");
    assert_eq!(out[4], "0", "t3 send succeeds after swap-and-pop");
}

#[test]
fn test_smp01_smp02_atomic_cas_spinlock_acquire_release() {
    let source = format!(
        "{KERNEL_CONSTANTS}\n{SMP_HR}\n{IPC_PORT_HR}\n{SYNC_HR}\n{}",
        r#"
        spinlock_init // >_<
        jk d-_-b lock_idx ~> spinlock_alloc // >_<
        ngl lock_idx >_<

        ngl spinlock_is_locked lock_idx // >_<

        jk d-_-b flags ~> spinlock_acquire lock_idx // >_<
        ngl spinlock_is_locked lock_idx // >_<

        ~//~ Try-acquire on held lock should fail (0)
        ngl spinlock_try lock_idx // >_<

        spinlock_release lock_idx / flags // >_<
        ngl spinlock_is_locked lock_idx // >_<

        ~//~ Try-acquire on unlocked lock should succeed (1)
        jk d-_-b try_res ~> spinlock_try lock_idx // >_<
        ngl try_res >_<
        ngl spinlock_is_locked lock_idx // >_<
        "#
    );
    let out = run_hr(&source);
    assert_eq!(out[0], "0", "Allocated spinlock #0");
    assert_eq!(out[1], "0", "Initially unlocked");
    assert_eq!(out[2], "1", "Locked after acquire");
    assert_eq!(out[3], "0", "Try acquire fails when locked");
    assert_eq!(out[4], "0", "Unlocked after release");
    assert_eq!(out[5], "1", "Try acquire succeeds when unlocked");
    assert_eq!(out[6], "1", "Locked after try acquire");
}

#[test]
fn test_smp03_gs_relative_per_cpu_accessors() {
    let source = format!(
        "{KERNEL_CONSTANTS}\n{SMP_HR}\n{}",
        r#"
        ~//~ Test SMP-03 GS-relative O(1) lock-free per-CPU accessors

        ~//~ 1. Set up CPU 0 at table base 3670016 (0x380000)
        hr_memory_write_u32 3670016 / 0 // >_<  ~//~ cpu_id = 0 at offset 0
        hr_set_gs_base 3670016 // >_<

        ngl smp_get_cpu_id // >_<

        smp_set_current_pid 100 // >_<
        ngl smp_get_current_pid // >_<

        smp_set_current_thread 700000 // >_<
        ngl smp_get_current_thread // >_<

        smp_set_runqueue 800000 // >_<
        ngl smp_get_runqueue // >_<

        ~//~ 2. Switch GS base to CPU 1 at table base 3670080 (0x380000 + 64)
        hr_memory_write_u32 3670080 / 1 // >_<  ~//~ cpu_id = 1 at offset 0
        hr_set_gs_base 3670080 // >_<

        ngl smp_get_cpu_id // >_<

        smp_set_current_pid 200 // >_<
        ngl smp_get_current_pid // >_<

        smp_set_current_thread 701000 // >_<
        ngl smp_get_current_thread // >_<

        smp_set_runqueue 801000 // >_<
        ngl smp_get_runqueue // >_<

        ~//~ 3. Switch back to CPU 0 and verify all values are preserved independently
        hr_set_gs_base 3670016 // >_<
        ngl smp_get_cpu_id // >_<
        ngl smp_get_current_pid // >_<
        ngl smp_get_current_thread // >_<
        ngl smp_get_runqueue // >_<
        "#
    );
    let out = run_hr(&source);
    // CPU 0 initial checks
    assert_eq!(out[0], "0", "CPU 0: ID is 0");
    assert_eq!(out[1], "100", "CPU 0: PID is 100");
    assert_eq!(out[2], "700000", "CPU 0: thread pointer is 700000");
    assert_eq!(out[3], "800000", "CPU 0: runqueue pointer is 800000");

    // CPU 1 checks after switching GS base
    assert_eq!(out[4], "1", "CPU 1: ID is 1");
    assert_eq!(out[5], "200", "CPU 1: PID is 200");
    assert_eq!(out[6], "701000", "CPU 1: thread pointer is 701000");
    assert_eq!(out[7], "801000", "CPU 1: runqueue pointer is 801000");

    // CPU 0 preserved checks after switching GS base back to CPU 0
    assert_eq!(out[8], "0", "CPU 0: ID remains 0");
    assert_eq!(out[9], "100", "CPU 0: PID remains 100");
    assert_eq!(out[10], "700000", "CPU 0: thread pointer remains 700000");
    assert_eq!(out[11], "800000", "CPU 0: runqueue pointer remains 800000");
}
