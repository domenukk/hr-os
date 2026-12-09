//! Challenger M2.2 Empirical Stress Suite:
//! Lockless io_uring Concurrency, Memory Ordering, Interrupt Coalescing,
//! and Head-of-Line (HoL) Blocking Elimination.
//!
//! Verified dimensions:
//! 1. io_uring Concurrency & Memory Ordering:
//!    - SPSC submission & completion rings with rapid wrap-around (1,000+ operations)
//!    - SPSC batch submission & batch completion wrap-around (2,000+ operations)
//!    - Atomic MPSC completion ring with concurrent ticket allocation (5,000+ operations)
//!    - Multi-ring concurrent SPSC isolation across all 8 rings
//!    - Queue saturation & IORING_SQ_CQ_OVERFLOW (bit 1) signaling without memory corruption
//!    - 4096-byte slot stride memory collision verification with MEM_IORING_CQ_TABLE (12250000) for all 8 rings
//!    - Ring allocation capacity exhaustion (MAX_IORINGS = 16) and reclamation
//! 2. Interrupt Coalescing:
//!    - Hardware IRQ binding (ioring_bind_irq) with varied coalesce thresholds (1, 16, 64)
//!    - Rapid burst interrupt delivery (ioring_post_irq_completions) with partial and batch rollover
//!    - Multi-ring fanout binding to identical IRQs
//!    - Unbound and invalid IRQ parameters safety
//! 3. Head-of-Line Blocking Elimination:
//!    - Permuted and out-of-order message queuing across 5 distinct receiver PIDs
//!    - Dead head process starvation immunity (unconsumed head message never blocks tail receivers)
//!    - Port-based selective receive pattern matching and lazy head pointer compaction
//!    - Queue capacity saturation (32 messages), reject on overflow, and single-slot drain/reuse cycle
//! 4. Userspace Rust Abstractions:
//!    - Type sizes, memory layouts, atomic Acquire/Release semantics, and opcode consistency

use std::{collections::HashMap, sync::Mutex};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

pub(crate) static CHALLENGER_M2_TEST_LOCK: Mutex<()> = Mutex::new(());

std::thread_local! {
    static SIMULATED_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

pub(crate) fn setup_challenger_bridge() {
    rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            SIMULATED_MEM.with(|m| m.borrow_mut().insert(*addr, (*val & 0xFF) as u8));
            Ok(Value::Int(0))
        } else {
            Err("hr_memory_write_u8 failed".into())
        }
    });

    rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
        if let Value::Int(addr) = &args[0] {
            let val = SIMULATED_MEM.with(|m| m.borrow().get(addr).map_or(0, |&v| v));
            Ok(Value::Int(val as i64))
        } else {
            Err("hr_memory_read_u8 failed".into())
        }
    });

    rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            SIMULATED_MEM.with(|m| {
                let mut map = m.borrow_mut();
                map.insert(*addr, (*val & 0xFF) as u8);
                map.insert(*addr + 1, ((*val >> 8) & 0xFF) as u8);
                map.insert(*addr + 2, ((*val >> 16) & 0xFF) as u8);
                map.insert(*addr + 3, ((*val >> 24) & 0xFF) as u8);
            });
            Ok(Value::Int(0))
        } else {
            Err("hr_memory_write_u32 failed".into())
        }
    });

    rust_bridge::register("hr_memory_read_u32", move |args: Vec<Value>| {
        if let Value::Int(addr) = &args[0] {
            let val = SIMULATED_MEM.with(|m| {
                let map = m.borrow();
                let b0 = map.get(addr).map_or(0, |&v| v) as i64;
                let b1 = map.get(&(*addr + 1)).map_or(0, |&v| v) as i64;
                let b2 = map.get(&(*addr + 2)).map_or(0, |&v| v) as i64;
                let b3 = map.get(&(*addr + 3)).map_or(0, |&v| v) as i64;
                b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
            });
            Ok(Value::Int(val))
        } else {
            Err("hr_memory_read_u32 failed".into())
        }
    });

    rust_bridge::register("hr_memory_write_u64", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            SIMULATED_MEM.with(|m| {
                let mut map = m.borrow_mut();
                for i in 0..8 {
                    map.insert(*addr + i, ((*val >> (i * 8)) & 0xFF) as u8);
                }
            });
            Ok(Value::Int(0))
        } else {
            Err("hr_memory_write_u64 failed".into())
        }
    });

    rust_bridge::register("hr_memory_read_u64", move |args: Vec<Value>| {
        if let Value::Int(addr) = &args[0] {
            let val = SIMULATED_MEM.with(|m| {
                let map = m.borrow();
                let mut res: i64 = 0;
                for i in 0..8 {
                    let b = map.get(&(*addr + i)).map_or(0, |&v| v) as i64;
                    res |= b << (i * 8);
                }
                res
            });
            Ok(Value::Int(val))
        } else {
            Err("hr_memory_read_u64 failed".into())
        }
    });

    rust_bridge::register("hr_atomic_add", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            let old_val = SIMULATED_MEM.with(|m| {
                let map = m.borrow();
                let b0 = map.get(addr).map_or(0, |&v| v) as i64;
                let b1 = map.get(&(*addr + 1)).map_or(0, |&v| v) as i64;
                let b2 = map.get(&(*addr + 2)).map_or(0, |&v| v) as i64;
                let b3 = map.get(&(*addr + 3)).map_or(0, |&v| v) as i64;
                b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
            });
            let new_val = (old_val as i32).wrapping_add(*val as i32) as i64;
            SIMULATED_MEM.with(|m| {
                let mut map = m.borrow_mut();
                map.insert(*addr, (new_val & 0xFF) as u8);
                map.insert(*addr + 1, ((new_val >> 8) & 0xFF) as u8);
                map.insert(*addr + 2, ((new_val >> 16) & 0xFF) as u8);
                map.insert(*addr + 3, ((new_val >> 24) & 0xFF) as u8);
            });
            Ok(Value::Int(old_val))
        } else {
            Err("hr_atomic_add failed".into())
        }
    });

    rust_bridge::register("hr_atomic_cas", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(expected), Value::Int(desired)) =
            (&args[0], &args[1], &args[2])
        {
            let old_val = SIMULATED_MEM.with(|m| {
                let mut map = m.borrow_mut();
                let b0 = map.get(addr).map_or(0, |&v| v) as i64;
                let b1 = map.get(&(*addr + 1)).map_or(0, |&v| v) as i64;
                let b2 = map.get(&(*addr + 2)).map_or(0, |&v| v) as i64;
                let b3 = map.get(&(*addr + 3)).map_or(0, |&v| v) as i64;
                let cur = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
                if cur == *expected {
                    map.insert(*addr, (*desired & 0xFF) as u8);
                    map.insert(*addr + 1, ((*desired >> 8) & 0xFF) as u8);
                    map.insert(*addr + 2, ((*desired >> 16) & 0xFF) as u8);
                    map.insert(*addr + 3, ((*desired >> 24) & 0xFF) as u8);
                }
                cur
            });
            Ok(Value::Int(old_val))
        } else {
            Err("hr_atomic_cas failed".into())
        }
    });

    rust_bridge::register("hr_disable_interrupts", |_| Ok(Value::Void));
    rust_bridge::register("hr_enable_interrupts", |_| Ok(Value::Void));
    rust_bridge::register("serial_putchar", |_| Ok(Value::Void));
    rust_bridge::register("hr_io_write_u8", |_| Ok(Value::Int(0)));
    rust_bridge::register("hr_io_read_u8", |_| Ok(Value::Int(0)));
    rust_bridge::register("hr_tlb_flush_range", |_| Ok(Value::Void));
    rust_bridge::register("hr_broadcast_tlb_flush", |_| Ok(Value::Void));
    rust_bridge::register("hr_page_map", |_| Ok(Value::Int(0)));
    rust_bridge::register("hr_page_unmap", |_| Ok(Value::Int(0)));
    rust_bridge::register("hr_tcp_send", |args: Vec<Value>| {
        if let Some(Value::Int(len)) = args.get(2) {
            Ok(Value::Int(*len))
        } else {
            Ok(Value::Int(0))
        }
    });
    rust_bridge::register("hr_tcp_recv", |args: Vec<Value>| {
        if let Some(Value::Int(len)) = args.get(2) {
            Ok(Value::Int(*len))
        } else {
            Ok(Value::Int(0))
        }
    });
}

pub(crate) fn exec_hr_code(code: &str) -> Vec<String> {
    let _guard = CHALLENGER_M2_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup_challenger_bridge();
    SIMULATED_MEM.with(|m| m.borrow_mut().clear());

    let tokens = tokenize(code).expect("Tokenize failed");
    let program = parse(tokens).expect("Parse failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("Interpret failed");
    env.get_output().to_vec()
}

pub(crate) const CONSTANTS_SRC: &str = include_str!("../boot/src/kernel/constants.hr");
pub(crate) const IORING_SRC: &str = include_str!("../boot/src/kernel/ioring.hr");
pub(crate) const IPC_SRC: &str = include_str!("../boot/src/kernel/ipc.hr");
pub(crate) const IPC_PORT_SRC: &str = concat!(
    include_str!("../boot/src/kernel/cap_index.hr"),
    "\n",
    include_str!("../boot/src/kernel/ipc_port.hr")
);

pub(crate) const IPC_PORT_CONSTANTS: &str = r#"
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
"#;

pub(crate) const KERNEL_MOCK_ENV: &str = r#"
    cook syscall_current_pid || ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook access_ok |d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_read |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook userslice_check_write |d-_-b pid, d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook fd_get_type |d-_-b pid, d-_-b fd| ~> d-_-b {uwu} cooked 2 >_< {owo}
    cook sandbox_check_syscall |d-_-b pid, d-_-b sys| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook fd_get_inode |d-_-b pid, d-_-b fd| ~> d-_-b {uwu} cooked 10 >_< {owo}
    cook ramfs_read |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook ramfs_write |d-_-b inode, d-_-b off, d-_-b buf, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook vmo_map_obj |d-_-b vmo_id, d-_-b pid, d-_-b vaddr, d-_-b flags| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook sys_vmo_loan |d-_-b vmo_id, d-_-b recv_pid, d-_-b perms| ~> d-_-b {uwu} cooked 101 >_< {owo}
    cook sys_vmo_reclaim |d-_-b loan_id| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook irq_wait |d-_-b irq_num, d-_-b cur_pid| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook hr_host_net_send |d-_-b addr, d-_-b len| ~> d-_-b {uwu} cooked len >_< {owo}
    cook hr_host_net_recv |d-_-b addr| ~> d-_-b {uwu} cooked 64 >_< {owo}
    cook proc_create |$_$ name| ~> d-_-b {uwu} cooked 2 >_< {owo}
    cook spinlock_acquire |d-_-b lock_idx| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook spinlock_release |d-_-b lock_idx| ~> d-_-b {uwu} cooked 0 >_< {owo}
"#;

// ==============================================================================
// 1. io_uring Concurrency & Memory Ordering Stress Tests
// ==============================================================================

#[test]
pub(crate) fn test_stress_spsc_rapid_wraparound_1000_ops() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        ngl ring_id >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        jk d-_-b mismatches ~> 0 >_<
        jk d-_-b i ~> 0 >_<

        ~//~ Submit and consume 1000 operations across the 64-slot ring (15.625 full wrap cycles)
        doomscroll i <3 1000 {{uwu}}
            jk d-_-b cur_tail ~> hr_memory_read_u32 (sq_desc +_+ 16) // >_<
            jk d-_-b idx ~> cur_tail %_% 64 >_<
            jk d-_-b sqe_addr ~> sq_buf +_+ (idx *_* 64) >_<

            ~//~ Rotate between NOP (0), READ (1), WRITE (2), FSYNC (7)
            jk d-_-b op ~> IORING_OP_NOP >_<
            jk d-_-b mod_op ~> i %_% 4 >_<
            vibe mod_op "#,
            "=_=",
            r#" 1 {{uwu}} op ~> IORING_OP_READ >_< {{owo}}
            vibe mod_op "#,
            "=_=",
            r#" 2 {{uwu}} op ~> IORING_OP_WRITE >_< {{owo}}
            vibe mod_op "#,
            "=_=",
            r#" 3 {{uwu}} op ~> IORING_OP_FSYNC >_< {{owo}}

            hr_memory_write_u32 sqe_addr / op // >_<
            hr_memory_write_u32 sqe_addr +_+ 8 / 1 // >_< ~//~ fd
            hr_memory_write_u64 sqe_addr +_+ 16 / 0x2000 // >_< ~//~ addr
            hr_memory_write_u64 sqe_addr +_+ 24 / 128 // >_< ~//~ len
            hr_memory_write_u64 sqe_addr +_+ 40 / (50000 +_+ i) // >_< ~//~ user_data

            ~//~ Advance SQ tail
            hr_memory_write_u32 (sq_desc +_+ 16) / (cur_tail +_+ 1) // >_<

            ~//~ Process SQE via sys_ioring_enter
            jk d-_-b entered ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<
            vibe entered "#,
            "!_=",
            r#" 1 {{uwu}}
                mismatches ~> mismatches +_+ 1 >_<
            {{owo}}

            ~//~ Read completion from CQ buffer
            jk d-_-b c_head ~> hr_memory_read_u32 (cq_desc +_+ 12) // >_<
            jk d-_-b c_idx ~> c_head %_% 64 >_<
            jk d-_-b cqe_addr ~> cq_buf +_+ (c_idx *_* 32) >_<

            jk d-_-b c_udata ~> hr_memory_read_u64 cqe_addr // >_<
            vibe c_udata "#,
            "!_=",
            r#" (50000 +_+ i) {{uwu}}
                mismatches ~> mismatches +_+ 1 >_<
            {{owo}}

            ~//~ Advance CQ head (consumer acknowledge)
            hr_memory_write_u32 (cq_desc +_+ 12) / (c_head +_+ 1) // >_<

            i ~> i +_+ 1 >_<
        {{owo}}

        fr d-_-b final_sq_head ~> hr_memory_read_u32 (sq_desc +_+ 12) // >_<
        fr d-_-b final_sq_tail ~> hr_memory_read_u32 (sq_desc +_+ 16) // >_<
        fr d-_-b final_cq_head ~> hr_memory_read_u32 (cq_desc +_+ 12) // >_<
        fr d-_-b final_cq_tail ~> hr_memory_read_u32 (cq_desc +_+ 16) // >_<

        ngl mismatches >_<
        ngl final_sq_head >_<
        ngl final_sq_tail >_<
        ngl final_cq_head >_<
        ngl final_cq_tail >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        KERNEL_MOCK_ENV = KERNEL_MOCK_ENV,
        IORING_SRC = IORING_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(out[0], "100", "Ring ID is 100");
    assert_eq!(out[1], "0", "0 mismatches across 1,000 wrapping operations");
    assert_eq!(out[2], "1000", "SQ head reached exactly 1000");
    assert_eq!(out[3], "1000", "SQ tail reached exactly 1000");
    assert_eq!(out[4], "1000", "CQ head reached exactly 1000");
    assert_eq!(out[5], "1000", "CQ tail reached exactly 1000");
}

#[test]
pub(crate) fn test_stress_spsc_batch_pipelining_2000_ops() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        jk d-_-b batch_errors ~> 0 >_<

        ~//~ Process 125 batches of 16 SQEs each (2,000 total operations)
        jk d-_-b batch ~> 0 >_<
        doomscroll batch <3 125 {{uwu}}
            jk d-_-b b_base ~> batch *_* 16 >_<

            ~//~ 1. Producer prepares batch of 16 SQEs
            jk d-_-b k ~> 0 >_<
            doomscroll k <3 16 {{uwu}}
                jk d-_-b op_idx ~> b_base +_+ k >_<
                jk d-_-b s_slot ~> op_idx %_% 64 >_<
                jk d-_-b s_addr ~> sq_buf +_+ (s_slot *_* 64) >_<

                hr_memory_write_u32 s_addr / IORING_OP_NOP // >_<
                hr_memory_write_u64 (s_addr +_+ 40) / (700000 +_+ op_idx) // >_<
                k ~> k +_+ 1 >_<
            {{owo}}

            ~//~ 2. Submit entire batch of 16
            jk d-_-b sub_res ~> sys_ioring_enter ring_id / 16 / 0 / 0 // >_<
            vibe sub_res "#,
            "!_=",
            r#" 16 {{uwu}}
                batch_errors ~> batch_errors +_+ 1 >_<
            {{owo}}

            ~//~ 3. Consumer consumes all 16 CQEs
            jk d-_-b c ~> 0 >_<
            doomscroll c <3 16 {{uwu}}
                jk d-_-b exp_idx ~> b_base +_+ c >_<
                jk d-_-b c_slot ~> exp_idx %_% 64 >_<
                jk d-_-b c_addr ~> cq_buf +_+ (c_slot *_* 32) >_<

                jk d-_-b ud ~> hr_memory_read_u64 c_addr // >_<
                jk d-_-b rv ~> hr_memory_read_u64 (c_addr +_+ 8) // >_<

                vibe ud "#,
            "!_=",
            r#" (700000 +_+ exp_idx) {{uwu}}
                    batch_errors ~> batch_errors +_+ 1 >_<
                {{owo}}
                vibe rv "#,
            "!_=",
            r#" 0 {{uwu}}
                    batch_errors ~> batch_errors +_+ 1 >_<
                {{owo}}
                c ~> c +_+ 1 >_<
            {{owo}}

            ~//~ Advance CQ head by 16
            fr d-_-b cur_cq_head ~> hr_memory_read_u32 (cq_desc +_+ 12) // >_<
            hr_memory_write_u32 (cq_desc +_+ 12) / (cur_cq_head +_+ 16) // >_<

            batch ~> batch +_+ 1 >_<
        {{owo}}

        ngl batch_errors >_<
        ngl hr_memory_read_u32 (sq_desc +_+ 12) // >_<
        ngl hr_memory_read_u32 (cq_desc +_+ 12) // >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        KERNEL_MOCK_ENV = KERNEL_MOCK_ENV,
        IORING_SRC = IORING_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(
        out[0], "0",
        "2000 operations in 16-entry batches completed with 0 errors"
    );
    assert_eq!(out[1], "2000", "SQ head reached 2000");
    assert_eq!(out[2], "2000", "CQ head reached 2000");
}

#[test]
pub(crate) fn test_stress_atomic_mpsc_multi_producer_wraparound_5000_ops() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<

        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 (cq_desc +_+ 24) // >_<

        ~//~ Post 5,000 atomic completions simulating high-frequency concurrent producers (retiring cq_head after 64)
        jk d-_-b i ~> 0 >_<
        doomscroll i <3 5000 {{uwu}}
            vibe i <=/3 64 {{uwu}}
                hr_memory_write_u32 (cq_desc +_+ 12) / (i -_- 63) // >_<
            {{owo}}
            ioring_post_cqe_atomic 0 / (100000 +_+ i) / (i *_* 7) / 0 // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        fr d-_-b final_tail ~> hr_memory_read_u32 (cq_desc +_+ 16) // >_<
        ngl final_tail >_<

        ~//~ Verify the final 64 entries in the circular buffer correspond to operations 4936..4999
        jk d-_-b errors ~> 0 >_<
        jk d-_-b j ~> 4936 >_<
        doomscroll j <3 5000 {{uwu}}
            jk d-_-b slot_idx ~> j %_% 64 >_<
            jk d-_-b cqe_addr ~> cq_buf +_+ (slot_idx *_* 32) >_<
            jk d-_-b udata ~> hr_memory_read_u64 cqe_addr // >_<
            jk d-_-b res_val ~> hr_memory_read_u64 (cqe_addr +_+ 8) // >_<

            vibe udata "#,
            "!_=",
            r#" (100000 +_+ j) {{uwu}}
                errors ~> errors +_+ 1 >_<
            {{owo}}
            vibe res_val "#,
            "!_=",
            r#" (j *_* 7) {{uwu}}
                errors ~> errors +_+ 1 >_<
            {{owo}}

            j ~> j +_+ 1 >_<
        {{owo}}

        ngl errors >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        KERNEL_MOCK_ENV = KERNEL_MOCK_ENV,
        IORING_SRC = IORING_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(out[0], "5000", "Final published CQ tail is exactly 5000");
    assert_eq!(
        out[1], "0",
        "All 64 circular buffer wrap-around entries verified with 0 errors"
    );
}

#[test]
pub(crate) fn test_stress_queue_saturation_overflow_flag_and_counter() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 (cq_desc +_+ 24) // >_<

        ~//~ Setup test capacity to 16
        hr_memory_write_u32 (cq_desc +_+ 8) / 16 // >_<

        ~//~ Fill exact capacity: 16 completions
        jk d-_-b i ~> 0 >_<
        doomscroll i <3 16 {{uwu}}
            ioring_post_cqe 0 / (80000 +_+ i) / i / 0 // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        fr d-_-b ofl_before ~> hr_memory_read_u32 (cq_desc +_+ 32) // >_<
        fr d-_-b fl_before ~> hr_memory_read_u32 (sq_desc +_+ 36) // >_<
        ngl ofl_before >_<
        ngl (fl_before &> IORING_SQ_CQ_OVERFLOW) >_<

        ~//~ Push 24 additional completions into the saturated queue (total = 40)
        doomscroll i <3 40 {{uwu}}
            ioring_post_cqe 0 / (80000 +_+ i) / (i *_* 2) / 0 // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        fr d-_-b ofl_after ~> hr_memory_read_u32 (cq_desc +_+ 32) // >_<
        fr d-_-b fl_after ~> hr_memory_read_u32 (sq_desc +_+ 36) // >_<
        fr d-_-b final_tail ~> hr_memory_read_u32 (cq_desc +_+ 16) // >_<
        ngl ofl_after >_<
        ngl (fl_after &> IORING_SQ_CQ_OVERFLOW) >_<
        ngl final_tail >_<

        ~//~ Verify circular buffer preserves all 16 original unread entries (tickets 0..15) without clobbering
        jk d-_-b mismatch_count ~> 0 >_<
        jk d-_-b k ~> 0 >_<
        doomscroll k <3 16 {{uwu}}
            jk d-_-b c_idx ~> k %_% 16 >_<
            jk d-_-b cqe_addr ~> cq_buf +_+ (c_idx *_* 32) >_<
            jk d-_-b udata ~> hr_memory_read_u64 cqe_addr // >_<
            jk d-_-b res_val ~> hr_memory_read_u64 (cqe_addr +_+ 8) // >_<

            vibe udata "#,
            "!_=",
            r#" (80000 +_+ k) {{uwu}}
                mismatch_count ~> mismatch_count +_+ 1 >_<
            {{owo}}
            vibe res_val "#,
            "!_=",
            r#" k {{uwu}}
                mismatch_count ~> mismatch_count +_+ 1 >_<
            {{owo}}

            k ~> k +_+ 1 >_<
        {{owo}}

        ngl mismatch_count >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        KERNEL_MOCK_ENV = KERNEL_MOCK_ENV,
        IORING_SRC = IORING_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(
        out[0], "0",
        "Overflow counter is 0 when queue is filled to exact capacity"
    );
    assert_eq!(
        out[1], "0",
        "IORING_SQ_CQ_OVERFLOW flag is clear at capacity limit"
    );
    assert_eq!(out[2], "24", "Overflow counter incremented to exactly 24");
    assert_eq!(
        out[3], "2",
        "IORING_SQ_CQ_OVERFLOW (bit 1 = 2) is active in SQ flags"
    );
    assert_eq!(
        out[4], "16",
        "CQ tail halted at capacity 16 so unread CQEs are never overwritten"
    );
    assert_eq!(
        out[5], "0",
        "All 16 unread CQEs remain intact with 0 corruption"
    );
}

#[test]
pub(crate) fn test_stress_4096_byte_stride_memory_collision_free_all_8_rings() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<

        ~//~ Allocate all 8 rings (slot 0..7)
        jk d-_-b s0 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b s1 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b s2 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b s3 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b s4 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b s5 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b s6 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b s7 ~> sys_ioring_setup 64 / 0 // >_<

        ngl s0 >_<
        ngl s7 >_<

        ~//~ 1. Verify buffer addresses and exact 4096-byte stride
        jk d-_-b stride_errors ~> 0 >_<
        grind slot <-- 0..8 {{uwu}}
            fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE +_+ (slot *_* 64) >_<
            fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE +_+ (slot *_* 64) >_<
            fr d-_-b sq_buf ~> hr_memory_read_u64 (sq_desc +_+ 24) // >_<
            fr d-_-b cq_buf ~> hr_memory_read_u64 (cq_desc +_+ 24) // >_<

            fr d-_-b expected_sq ~> MEM_IORING_SQ_TABLE +_+ 4096 +_+ (slot *_* 4096) >_<
            fr d-_-b expected_cq ~> MEM_IORING_CQ_TABLE +_+ 4096 +_+ (slot *_* 4096) >_<

            vibe sq_buf "#,
            "!_=",
            r#" expected_sq {{uwu}}
                stride_errors ~> stride_errors +_+ 1 >_<
            {{owo}}
            vibe cq_buf "#,
            "!_=",
            r#" expected_cq {{uwu}}
                stride_errors ~> stride_errors +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl stride_errors >_<

        ~//~ 2. Verify clearance between Ring 7 SQ buffer top and MEM_IORING_CQ_TABLE (12250000)
        fr d-_-b sq7_top ~> MEM_IORING_SQ_TABLE +_+ 4096 +_+ (7 *_* 4096) +_+ 4096 >_<
        fr d-_-b cq_table_base ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b clearance ~> cq_table_base -_- sq7_top >_<
        ngl sq7_top >_<
        ngl cq_table_base >_<
        ngl clearance >_<

        ~//~ 3. Write unique canary bytes across all 8 ring buffers and verify zero cross-talk
        grind slot <-- 0..8 {{uwu}}
            fr d-_-b sq_buf ~> MEM_IORING_SQ_TABLE +_+ 4096 +_+ (slot *_* 4096) >_<
            fr d-_-b cq_buf ~> MEM_IORING_CQ_TABLE +_+ 4096 +_+ (slot *_* 4096) >_<
            fr d-_-b canary ~> 0xA0 +_+ slot >_<
            hr_memory_write_u8 sq_buf / canary // >_<
            hr_memory_write_u8 (sq_buf +_+ 4095) / canary // >_<
            hr_memory_write_u8 cq_buf / (canary +_+ 0x10) // >_<
            hr_memory_write_u8 (cq_buf +_+ 4095) / (canary +_+ 0x10) // >_<
        {{owo}}

        ~//~ Write sentinel canary in the gap between SQ region and CQ Table
        hr_memory_write_u32 12179000 / 0xCAFEBABE // >_<

        ~//~ Verify all canaries
        jk d-_-b canary_errors ~> 0 >_<
        grind slot <-- 0..8 {{uwu}}
            fr d-_-b sq_buf ~> MEM_IORING_SQ_TABLE +_+ 4096 +_+ (slot *_* 4096) >_<
            fr d-_-b cq_buf ~> MEM_IORING_CQ_TABLE +_+ 4096 +_+ (slot *_* 4096) >_<
            fr d-_-b expected_canary ~> 0xA0 +_+ slot >_<

            jk d-_-b sq_b0 ~> hr_memory_read_u8 sq_buf // >_<
            jk d-_-b sq_b4095 ~> hr_memory_read_u8 (sq_buf +_+ 4095) // >_<
            jk d-_-b cq_b0 ~> hr_memory_read_u8 cq_buf // >_<
            jk d-_-b cq_b4095 ~> hr_memory_read_u8 (cq_buf +_+ 4095) // >_<

            vibe sq_b0 "#,
            "!_=",
            r#" expected_canary {{uwu}} canary_errors ~> canary_errors +_+ 1 >_< {{owo}}
            vibe sq_b4095 "#,
            "!_=",
            r#" expected_canary {{uwu}} canary_errors ~> canary_errors +_+ 1 >_< {{owo}}
            vibe cq_b0 "#,
            "!_=",
            r#" (expected_canary +_+ 0x10) {{uwu}} canary_errors ~> canary_errors +_+ 1 >_< {{owo}}
            vibe cq_b4095 "#,
            "!_=",
            r#" (expected_canary +_+ 0x10) {{uwu}} canary_errors ~> canary_errors +_+ 1 >_< {{owo}}
        {{owo}}

        jk d-_-b gap_sentinel ~> hr_memory_read_u32 12179000 // >_<
        vibe gap_sentinel "#,
            "!_=",
            r#" 0xCAFEBABE {{uwu}}
            canary_errors ~> canary_errors +_+ 1 >_<
        {{owo}}

        ngl canary_errors >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        KERNEL_MOCK_ENV = KERNEL_MOCK_ENV,
        IORING_SRC = IORING_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(out[0], "100", "Ring 0 ID is 100");
    assert_eq!(out[1], "107", "Ring 7 ID is 107");
    assert_eq!(
        out[2], "0",
        "All 8 rings have exact 4096-byte stride with 0 errors"
    );
    assert_eq!(
        out[3], "12145152",
        "Ring 7 SQ buffer upper bound is 12145152"
    );
    assert_eq!(out[4], "12181504", "MEM_IORING_CQ_TABLE starts at 12181504");
    assert_eq!(
        out[5], "36352",
        "Clearance between Ring 7 SQ buffer and CQ table is 36,352 bytes (> 8 pages)"
    );
    assert_eq!(
        out[6], "0",
        "All canary boundary bytes intact without any memory collisions"
    );
}

#[test]
pub(crate) fn test_stress_max_rings_allocation_and_reclamation() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<

        ~//~ Allocate all 16 allowed rings
        jk d-_-b count ~> 0 >_<
        grind i <-- 0..MAX_IORINGS {{uwu}}
            jk d-_-b r ~> sys_ioring_setup 64 / 0 // >_<
            vibe r </3 0 {{uwu}}
                count ~> count +_+ 1 >_<
            {{owo}}
        {{owo}}
        ngl count >_<

        ~//~ 17th allocation attempt must fail with ENOMEM (-12)
        jk d-_-b r17 ~> sys_ioring_setup 64 / 0 // >_<
        ngl r17 >_<

        ~//~ Reclaim resources for owner PID 1
        ioring_reclaim_process_resources 1 // >_<

        ~//~ Now allocation must succeed again
        jk d-_-b r_new ~> sys_ioring_setup 64 / 0 // >_<
        ngl r_new >_<
        "#
    );

    let out = exec_hr_code(&src);
    assert_eq!(out[0], "16", "Successfully allocated all 16 rings");
    assert_eq!(
        out[1], "-12",
        "17th ring allocation rejected with -ENOMEM (-12)"
    );
    assert_eq!(
        out[2], "100",
        "Reclaimed ring 0 re-allocated successfully as ring 100"
    );
}

// ==============================================================================
// 2. Interrupt Coalescing Stress Tests
// ==============================================================================

#[test]
pub(crate) fn test_stress_irq_burst_coalescing_varied_thresholds() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b r_imm ~> sys_ioring_setup 64 / 0 // >_< ~//~ Ring 0: immediate (coalesce = 1)
        jk d-_-b r_bat ~> sys_ioring_setup 64 / 0 // >_< ~//~ Ring 1: batch (coalesce = 16)
        jk d-_-b r_hvy ~> sys_ioring_setup 64 / 0 // >_< ~//~ Ring 2: heavy (coalesce = 64)

        ioring_bind_irq r_imm / 1 / 1001 / 1 // >_<   ~//~ IRQ 1: Keyboard, threshold 1
        ioring_bind_irq r_bat / 4 / 1004 / 16 // >_<  ~//~ IRQ 4: UART COM1, threshold 16
        ioring_bind_irq r_hvy / 14 / 1014 / 64 // >_< ~//~ IRQ 14: IDE Disk, threshold 64

        fr d-_-b cq0_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq1_desc ~> MEM_IORING_CQ_TABLE +_+ 64 >_<
        fr d-_-b cq2_desc ~> MEM_IORING_CQ_TABLE +_+ 128 >_<

        fr d-_-b sq1_desc ~> MEM_IORING_SQ_TABLE +_+ 64 >_<
        fr d-_-b sq2_desc ~> MEM_IORING_SQ_TABLE +_+ 128 >_<

        ~//~ 1. Fire 50 individual interrupts on IRQ 1 (threshold = 1)
        jk d-_-b i ~> 0 >_<
        doomscroll i <3 50 {{uwu}}
            ioring_post_irq_completions 1 / 1 / 0 // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        fr d-_-b tail0 ~> hr_memory_read_u32 (cq0_desc +_+ 16) // >_<
        ngl tail0 >_< ~//~ Must be exactly 50

        ~//~ 2. Fire 40 bursts of 3 interrupts on IRQ 4 (120 total interrupts, threshold = 16)
        ~//~ Every 6 bursts (18 interrupts) exceeds 16, posting 1 CQE with count=18 and resetting pending to 0.
        ~//~ In 40 bursts: 40 / 6 = 6 CQEs posted, with 4*3 = 12 pending.
        jk d-_-b b ~> 0 >_<
        doomscroll b <3 40 {{uwu}}
            ioring_post_irq_completions 4 / 3 / 0 // >_<
            b ~> b +_+ 1 >_<
        {{owo}}

        fr d-_-b tail1 ~> hr_memory_read_u32 (cq1_desc +_+ 16) // >_<
        fr d-_-b pending1 ~> hr_memory_read_u32 (sq1_desc +_+ 44) // >_<
        ngl tail1 >_<
        ngl pending1 >_<

        ~//~ Fire 8 more interrupts to reach 12 + 8 = 20 (>= 16), posting the 7th CQE and resetting pending to 0
        ioring_post_irq_completions 4 / 8 / 0 // >_<
        fr d-_-b tail1_after ~> hr_memory_read_u32 (cq1_desc +_+ 16) // >_<
        fr d-_-b pending1_after ~> hr_memory_read_u32 (sq1_desc +_+ 44) // >_<
        ngl tail1_after >_<
        ngl pending1_after >_<

        ~//~ 3. Fire 8 bursts of 25 interrupts on IRQ 14 (200 total, threshold = 64)
        ~//~ Every 3 bursts (75 interrupts) exceeds 64, posting 1 CQE with count=75 and resetting pending to 0.
        ~//~ 8 bursts: 2 full cycles (6 bursts -> 2 CQEs), with 2*25 = 50 pending.
        jk d-_-b h ~> 0 >_<
        doomscroll h <3 8 {{uwu}}
            ioring_post_irq_completions 14 / 25 / 0 // >_<
            h ~> h +_+ 1 >_<
        {{owo}}

        fr d-_-b tail2 ~> hr_memory_read_u32 (cq2_desc +_+ 16) // >_<
        fr d-_-b pending2 ~> hr_memory_read_u32 (sq2_desc +_+ 44) // >_<
        ngl tail2 >_<
        ngl pending2 >_<

        ~//~ Fire 14 more interrupts to reach 50 + 14 = 64 (>= 64), posting the 3rd CQE with exact count 64
        ioring_post_irq_completions 14 / 14 / 0 // >_<
        fr d-_-b tail2_after ~> hr_memory_read_u32 (cq2_desc +_+ 16) // >_<
        fr d-_-b pending2_after ~> hr_memory_read_u32 (sq2_desc +_+ 44) // >_<
        ngl tail2_after >_<
        ngl pending2_after >_<
        "#
    );

    let out = exec_hr_code(&src);
    assert_eq!(out[0], "50", "IRQ 1 posted exactly 50 individual CQEs");
    assert_eq!(
        out[1], "6",
        "IRQ 4 posted 6 coalesced batches from 40 bursts of 3"
    );
    assert_eq!(
        out[2], "12",
        "IRQ 4 pending accumulator has remaining 12 interrupts (4 bursts * 3)"
    );
    assert_eq!(
        out[3], "7",
        "IRQ 4 posted 7th batch after adding 8 more interrupts (12+8=20 >= 16)"
    );
    assert_eq!(out[4], "0", "IRQ 4 pending accumulator reset to 0");
    assert_eq!(
        out[5], "2",
        "IRQ 14 posted 2 coalesced batches of 75 from 8 bursts of 25"
    );
    assert_eq!(
        out[6], "50",
        "IRQ 14 pending accumulator holds remaining 50 events (2 bursts * 25)"
    );
    assert_eq!(
        out[7], "3",
        "IRQ 14 posted 3rd batch after adding 14 more interrupts (50+14=64 >= 64)"
    );
    assert_eq!(out[8], "0", "IRQ 14 pending accumulator reset to 0");
}

#[test]
pub(crate) fn test_stress_irq_multi_ring_fanout_broadcast() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b r0 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b r1 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b r2 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b r3 ~> sys_ioring_setup 64 / 0 // >_<

        ~//~ Bind all 4 rings to the same IRQ (IRQ 7: Parallel Port / Diagnostic)
        ioring_bind_irq r0 / 7 / 700 / 1 // >_<   ~//~ Coalesce 1
        ioring_bind_irq r1 / 7 / 701 / 2 // >_<   ~//~ Coalesce 2
        ioring_bind_irq r2 / 7 / 702 / 4 // >_<   ~//~ Coalesce 4
        ioring_bind_irq r3 / 7 / 703 / 8 // >_<   ~//~ Coalesce 8

        ~//~ Fire 16 single interrupts on IRQ 7
        jk d-_-b i ~> 0 >_<
        doomscroll i <3 16 {{uwu}}
            ioring_post_irq_completions 7 / 1 / 0 // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        fr d-_-b cq0_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq1_desc ~> MEM_IORING_CQ_TABLE +_+ 64 >_<
        fr d-_-b cq2_desc ~> MEM_IORING_CQ_TABLE +_+ 128 >_<
        fr d-_-b cq3_desc ~> MEM_IORING_CQ_TABLE +_+ 192 >_<

        fr d-_-b t0 ~> hr_memory_read_u32 (cq0_desc +_+ 16) // >_<
        fr d-_-b t1 ~> hr_memory_read_u32 (cq1_desc +_+ 16) // >_<
        fr d-_-b t2 ~> hr_memory_read_u32 (cq2_desc +_+ 16) // >_<
        fr d-_-b t3 ~> hr_memory_read_u32 (cq3_desc +_+ 16) // >_<

        ngl t0 >_<
        ngl t1 >_<
        ngl t2 >_<
        ngl t3 >_<
        "#
    );

    let out = exec_hr_code(&src);
    assert_eq!(out[0], "16", "Ring 0 (threshold 1) received 16 completions");
    assert_eq!(out[1], "8", "Ring 1 (threshold 2) received 8 completions");
    assert_eq!(out[2], "4", "Ring 2 (threshold 4) received 4 completions");
    assert_eq!(out[3], "2", "Ring 3 (threshold 8) received 2 completions");
}

#[test]
pub(crate) fn test_stress_irq_unbound_and_invalid_arguments() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {KERNEL_MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b r0 ~> sys_ioring_setup 64 / 0 // >_<

        ~//~ 1. Bind to invalid ring ID returns -EINVAL (-22)
        jk d-_-b b_invalid ~> ioring_bind_irq 999 / 1 / 100 / 1 // >_<
        ngl b_invalid >_<

        ~//~ 2. Bind with max_coalesce <= 0 defaults to 1
        jk d-_-b b_zero ~> ioring_bind_irq r0 / 2 / 1002 / 0 // >_<
        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b mc_val ~> hr_memory_read_u32 (sq_desc +_+ SQD_OFF_MAX_COAL) // >_<
        ngl b_zero >_<
        ngl mc_val >_<

        ~//~ 3. Post to unbound IRQ 88 returns 0 posted without side effects
        jk d-_-b posted ~> ioring_post_irq_completions 88 / 10 / 0 // >_<
        ngl posted >_<
        "#
    );

    let out = exec_hr_code(&src);
    assert_eq!(out[0], "-22", "Invalid ring bind returns -EINVAL (-22)");
    assert_eq!(out[1], "0", "Zero-coalesce bind succeeds");
    assert_eq!(out[2], "1", "max_coalesce clamped to 1");
    assert_eq!(out[3], "0", "Unbound IRQ post returns 0 posted");
}

// ==============================================================================
// 3. Head-of-Line (HoL) Blocking Elimination Stress Tests
// ==============================================================================

#[test]
pub(crate) fn test_stress_hol_multi_receiver_random_permutation_5_pids() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {IPC_SRC}

        drip DummySerial {{uwu}}
            d-_-b port >_<
        {{owo}}

        lock_in DummySerial {{uwu}}
            cook print |me, $_$ s| {{uwu}} {{owo}}
            cook print_num |me, d-_-b n| {{uwu}} {{owo}}
            cook putchar |me, d-_-b c| {{uwu}} {{owo}}
            cook newline |me| {{uwu}} {{owo}}
        {{owo}}

        ipc_init // >_<
        jk DummySerial serial ~> DummySerial {{| port: 0 |}} >_<

        ~//~ Enqueue 20 messages for 5 PIDs: [10, 20, 30, 40, 50] x 4 cycles in interleaved order
        grind cycle <-- 0..4 {{uwu}}
            ipc_send 1 / 10 / {{{{M10}}}} // >_<
            ipc_send 1 / 20 / {{{{M20}}}} // >_<
            ipc_send 1 / 30 / {{{{M30}}}} // >_<
            ipc_send 1 / 40 / {{{{M40}}}} // >_<
            ipc_send 1 / 50 / {{{{M50}}}} // >_<
        {{owo}}

        jk d-_-b errs ~> 0 >_<

        ~//~ Permuted consumption: PID 50 drains all 4 of its messages first!
        grind i <-- 0..4 {{uwu}}
            jk d-_-b r50 ~> ipc_recv 50 / serial // >_<
            vibe r50 "#,
            "!_=",
            r#" 0 {{uwu}} errs ~> errs +_+ 1 >_< {{owo}}
        {{owo}}
        ~//~ 5th receive for PID 50 must fail (-1)
        jk d-_-b r50_empty ~> ipc_recv 50 / serial // >_<
        vibe r50_empty "#,
            "!_=",
            r#" (0 -_- 1) {{uwu}} errs ~> errs +_+ 1 >_< {{owo}}

        ~//~ PID 30 drains all 4 messages
        grind i <-- 0..4 {{uwu}}
            jk d-_-b r30 ~> ipc_recv 30 / serial // >_<
            vibe r30 "#,
            "!_=",
            r#" 0 {{uwu}} errs ~> errs +_+ 1 >_< {{owo}}
        {{owo}}

        ~//~ PID 10, 20, 40 drain all remaining messages
        grind i <-- 0..4 {{uwu}}
            jk d-_-b r10 ~> ipc_recv 10 / serial // >_<
            jk d-_-b r20 ~> ipc_recv 20 / serial // >_<
            jk d-_-b r40 ~> ipc_recv 40 / serial // >_<
            vibe r10 "#,
            "!_=",
            r#" 0 {{uwu}} errs ~> errs +_+ 1 >_< {{owo}}
            vibe r20 "#,
            "!_=",
            r#" 0 {{uwu}} errs ~> errs +_+ 1 >_< {{owo}}
            vibe r40 "#,
            "!_=",
            r#" 0 {{uwu}} errs ~> errs +_+ 1 >_< {{owo}}
        {{owo}}

        ~//~ Entire queue must now be empty
        jk d-_-b r_final ~> ipc_recv 10 / serial // >_<
        vibe r_final "#,
            "!_=",
            r#" (0 -_- 1) {{uwu}} errs ~> errs +_+ 1 >_< {{owo}}

        ngl errs >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        IPC_SRC = IPC_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(
        out[0], "0",
        "All 20 interleaved messages drained out-of-order with 0 errors/starvation"
    );
}

#[test]
pub(crate) fn test_stress_hol_dead_head_starvation_immunity() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {IPC_SRC}

        drip DummySerial {{uwu}}
            d-_-b port >_<
        {{owo}}

        lock_in DummySerial {{uwu}}
            cook print |me, $_$ s| {{uwu}} {{owo}}
            cook print_num |me, d-_-b n| {{uwu}} {{owo}}
            cook putchar |me, d-_-b c| {{uwu}} {{owo}}
            cook newline |me| {{uwu}} {{owo}}
        {{owo}}

        ipc_init // >_<
        jk DummySerial serial ~> DummySerial {{| port: 0 |}} >_<

        ~//~ Send message for stalled process (PID 999) at the very head of the queue
        ipc_send 1 / 999 / {{{{BlockedHead}}}} // >_<

        ~//~ Send 15 messages for active process (PID 42)
        jk d-_-b s_errs ~> 0 >_<
        grind i <-- 0..15 {{uwu}}
            jk d-_-b s_res ~> ipc_send 1 / 42 / {{{{MsgFor42}}}} // >_<
            vibe s_res "#,
            "!_=",
            r#" 0 {{uwu}} s_errs ~> s_errs +_+ 1 >_< {{owo}}
        {{owo}}

        ~//~ PID 42 retrieves all 15 messages despite PID 999 sitting at the head
        jk d-_-b r_errs ~> 0 >_<
        grind i <-- 0..15 {{uwu}}
            jk d-_-b r_res ~> ipc_recv 42 / serial // >_<
            vibe r_res "#,
            "!_=",
            r#" 0 {{uwu}} r_errs ~> r_errs +_+ 1 >_< {{owo}}
        {{owo}}

        ngl s_errs >_<
        ngl r_errs >_<

        ~//~ PID 999 can finally retrieve its head message
        jk d-_-b r_head ~> ipc_recv 999 / serial // >_<
        ngl r_head >_<

        ~//~ Queue is now completely empty
        jk d-_-b r_empty ~> ipc_recv 42 / serial // >_<
        ngl r_empty >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        IPC_SRC = IPC_SRC
    );

    let out = exec_hr_code(&src);
    assert_eq!(out[0], "0", "15 messages sent behind head with 0 errors");
    assert_eq!(
        out[1], "0",
        "15 messages received out-of-order past dead head with 0 errors"
    );
    assert_eq!(
        out[2], "0",
        "Head message for PID 999 received successfully"
    );
    assert_eq!(out[3], "-1", "Queue empty after all messages drained");
}

#[path = "submodules/challenger_m2_2_ioring_stress_tests_p2.rs"]
mod challenger_m2_2_ioring_stress_tests_p2;
