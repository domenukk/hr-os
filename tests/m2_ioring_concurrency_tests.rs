//! Milestone 2: io_uring Concurrency Engine, Atomic MPSC Posting & IRQ Coalescing Tests.

use std::{collections::HashMap, sync::Mutex};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

static IORING_TEST_LOCK: Mutex<()> = Mutex::new(());

std::thread_local! {
    static SIMULATED_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

fn setup_bridge() {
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
            let new_val = old_val + val;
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

fn execute_hr(code: &str) -> Vec<String> {
    let _guard = IORING_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    setup_bridge();
    SIMULATED_MEM.with(|m| m.borrow_mut().clear());

    let tokens = tokenize(code).expect("Tokenize failed");
    let program = parse(tokens).expect("Parse failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("Interpret failed");
    env.get_output().to_vec()
}

const CONSTANTS_SRC: &str = include_str!("../boot/src/kernel/constants.hr");
const IORING_SRC: &str = include_str!("../boot/src/kernel/ioring.hr");

const MOCK_ENV: &str = r#"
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
"#;

#[test]
fn test_m2_ioring_stride_and_descriptor_layout() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<

        jk d-_-b r0 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b r1 ~> sys_ioring_setup 128 / 0 // >_<
        ngl r0 >_<
        ngl r1 >_<

        ~//~ Verify Ring 0 layout: base slot 0
        fr d-_-b sq0_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b cq0_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b sq0_buf ~> hr_memory_read_u64 (sq0_desc +_+ 24) // >_<
        fr d-_-b cq0_buf ~> hr_memory_read_u64 (cq0_desc +_+ 24) // >_<
        ngl sq0_buf >_<
        ngl cq0_buf >_<

        ~//~ Verify Ring 1 layout: slot 1 with 4096-byte stride
        fr d-_-b sq1_desc ~> MEM_IORING_SQ_TABLE +_+ 64 >_<
        fr d-_-b cq1_desc ~> MEM_IORING_CQ_TABLE +_+ 64 >_<
        fr d-_-b sq1_buf ~> hr_memory_read_u64 (sq1_desc +_+ 24) // >_<
        fr d-_-b cq1_buf ~> hr_memory_read_u64 (cq1_desc +_+ 24) // >_<
        ngl sq1_buf >_<
        ngl cq1_buf >_<

        ~//~ Verify stride difference between rings is exactly 4096
        ngl (sq1_buf -_- sq0_buf) >_<
        ngl (cq1_buf -_- cq0_buf) >_<
        "#
    );

    let out = execute_hr(&src);
    assert_eq!(out[0], "100", "Ring 0 ID is 100");
    assert_eq!(out[1], "101", "Ring 1 ID is 101");
    let sq0_buf: i64 = out[2].parse().unwrap();
    let cq0_buf: i64 = out[3].parse().unwrap();
    let sq1_buf: i64 = out[4].parse().unwrap();
    let cq1_buf: i64 = out[5].parse().unwrap();
    assert_eq!(
        sq1_buf - sq0_buf,
        4096,
        "SQ buffer allocation stride is 4096 bytes"
    );
    assert_eq!(
        cq1_buf - cq0_buf,
        4096,
        "CQ buffer allocation stride is 4096 bytes"
    );
    assert_eq!(out[6], "4096", "Verified SQ delta");
    assert_eq!(out[7], "4096", "Verified CQ delta");
}

#[test]
fn test_m2_ioring_expanded_opcodes_execution() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        ngl ring_id >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 (sq_desc +_+ 24) // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 (cq_desc +_+ 24) // >_<

        ~//~ 1. IORING_OP_NOP (0) at SQE 0
        fr d-_-b sqe0 ~> sq_buf >_<
        hr_memory_write_u32 sqe0 / IORING_OP_NOP // >_<
        hr_memory_write_u64 (sqe0 +_+ 40) / 1001 // >_<

        ~//~ 2. IORING_OP_READ (1) at SQE 1
        fr d-_-b sqe1 ~> sq_buf +_+ 64 >_<
        hr_memory_write_u32 sqe1 / IORING_OP_READ // >_<
        hr_memory_write_u32 (sqe1 +_+ 8) / 3 // >_< ~//~ fd
        hr_memory_write_u64 (sqe1 +_+ 16) / 0x1000 // >_<
        hr_memory_write_u64 (sqe1 +_+ 24) / 512 // >_<
        hr_memory_write_u64 (sqe1 +_+ 40) / 1002 // >_<

        ~//~ 3. IORING_OP_VMO_LOAN (5) at SQE 2
        fr d-_-b sqe2 ~> sq_buf +_+ 128 >_<
        hr_memory_write_u32 sqe2 / IORING_OP_VMO_LOAN // >_<
        hr_memory_write_u32 (sqe2 +_+ 8) / 1 // >_< ~//~ vmo_id
        hr_memory_write_u64 (sqe2 +_+ 16) / 2 // >_< ~//~ receiver_pid
        hr_memory_write_u64 (sqe2 +_+ 24) / 1 // >_< ~//~ perms
        hr_memory_write_u64 (sqe2 +_+ 40) / 1003 // >_<

        ~//~ 4. IORING_OP_VMO_RECLAIM (6) at SQE 3
        fr d-_-b sqe3 ~> sq_buf +_+ 192 >_<
        hr_memory_write_u32 sqe3 / IORING_OP_VMO_RECLAIM // >_<
        hr_memory_write_u32 (sqe3 +_+ 8) / 101 // >_< ~//~ loan_id
        hr_memory_write_u64 (sqe3 +_+ 40) / 1004 // >_<

        ~//~ 5. IORING_OP_IRQ_WAIT (12) at SQE 4
        fr d-_-b sqe4 ~> sq_buf +_+ 256 >_<
        hr_memory_write_u32 sqe4 / IORING_OP_IRQ_WAIT // >_<
        hr_memory_write_u32 (sqe4 +_+ 8) / 4 // >_< ~//~ irq 4 (COM1)
        hr_memory_write_u64 (sqe4 +_+ 40) / 1005 // >_<

        ~//~ Submit all 5 SQEs in batch
        sys_ioring_enter ring_id / 5 / 0 / 0 // >_<

        jk d-_-b res0 ~> hr_memory_read_u64 (cq_buf +_+ 8) // >_<
        ngl res0 >_<

        jk d-_-b res1 ~> hr_memory_read_u64 (cq_buf +_+ 32 +_+ 8) // >_<
        ngl res1 >_<

        jk d-_-b res2 ~> hr_memory_read_u64 (cq_buf +_+ 64 +_+ 8) // >_<
        ngl res2 >_<

        jk d-_-b res3 ~> hr_memory_read_u64 (cq_buf +_+ 96 +_+ 8) // >_<
        ngl res3 >_<

        jk d-_-b res4 ~> hr_memory_read_u64 (cq_buf +_+ 128 +_+ 8) // >_<
        ngl res4 >_<
        "#
    );

    let out = execute_hr(&src);
    assert_eq!(out[0], "100", "Ring ID is 100");
    assert_eq!(out[1], "0", "NOP completion res is 0");
    assert_eq!(out[2], "512", "READ completion res is 512");
    assert_eq!(out[3], "101", "VMO_LOAN completion res is 101 (loan_id)");
    assert_eq!(out[4], "0", "VMO_RECLAIM completion res is 0");
    assert_eq!(out[5], "0", "IRQ_WAIT completion res is 0");
}

#[test]
fn test_m2_ioring_atomic_mpsc_cqe_posting() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<

        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 (cq_desc +_+ 24) // >_<

        ~//~ Post 30 completions sequentially via atomic MPSC primitive
        jk d-_-b i ~> 0 >_<
        doomscroll i <3 30 {{uwu}}
            ioring_post_cqe_atomic 0 / (20000 +_+ i) / (i *_* 10) / 0 // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        ~//~ Verify published tail is 30
        fr d-_-b tail ~> hr_memory_read_u32 (cq_desc +_+ 16) // >_<
        ngl tail >_<

        ~//~ Verify sample CQEs
        jk d-_-b v0 ~> hr_memory_read_u64 (cq_buf +_+ 0) // >_<
        jk d-_-b v1 ~> hr_memory_read_u64 (cq_buf +_+ 8) // >_<
        jk d-_-b v29_0 ~> hr_memory_read_u64 (cq_buf +_+ (29 *_* 32)) // >_<
        jk d-_-b v29_1 ~> hr_memory_read_u64 (cq_buf +_+ (29 *_* 32) +_+ 8) // >_<
        ngl v0 >_<
        ngl v1 >_<
        ngl v29_0 >_<
        ngl v29_1 >_<
        "#
    );

    let out = execute_hr(&src);
    assert_eq!(out[0], "30", "CQ tail advanced to 30 via atomic post");
    assert_eq!(out[1], "20000", "CQE 0 user_data matches 20000");
    assert_eq!(out[2], "0", "CQE 0 res matches 0");
    assert_eq!(out[3], "20029", "CQE 29 user_data matches 20029");
    assert_eq!(out[4], "290", "CQE 29 res matches 290");
}

#[test]
fn test_m2_ioring_irq_binding_and_coalesced_delivery() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b ring0 ~> sys_ioring_setup 64 / 0 // >_<
        jk d-_-b ring1 ~> sys_ioring_setup 64 / 0 // >_<

        ~//~ Bind IRQ 1 (Keyboard) to Ring 0 and IRQ 4 (UART) to Ring 1
        jk d-_-b b_kb ~> ioring_bind_irq ring0 / 1 / 1 / 1 // >_<
        jk d-_-b b_com ~> ioring_bind_irq ring1 / 4 / 4 / 8 // >_<
        ngl b_kb >_<
        ngl b_com >_<

        fr d-_-b cq0_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq0_buf ~> hr_memory_read_u64 (cq0_desc +_+ 24) // >_<

        fr d-_-b cq1_desc ~> MEM_IORING_CQ_TABLE +_+ 64 >_<
        fr d-_-b cq1_buf ~> hr_memory_read_u64 (cq1_desc +_+ 24) // >_<

        ~//~ Simulate single hardware interrupt completion on IRQ 1 (Keyboard event)
        ioring_post_irq_completions 1 / 1 / 0 // >_<
        
        ~//~ Simulate coalesced batch hardware interrupt on IRQ 4 (UART packet batch of 8)
        ioring_post_irq_completions 4 / 8 / IORING_CQE_F_BUFFER // >_<

        fr d-_-b tail0 ~> hr_memory_read_u32 (cq0_desc +_+ 16) // >_<
        fr d-_-b tail1 ~> hr_memory_read_u32 (cq1_desc +_+ 16) // >_<
        ngl tail0 >_<
        ngl tail1 >_<

        ~//~ Verify Event 1: Keyboard IRQ on Ring 0
        jk d-_-b ev1_ud ~> hr_memory_read_u64 cq0_buf // >_<
        jk d-_-b ev1_res ~> hr_memory_read_u64 (cq0_buf +_+ 8) // >_<
        ngl ev1_ud >_<
        ngl ev1_res >_<

        ~//~ Verify Event 2: UART Coalesced IRQ on Ring 1
        jk d-_-b ev2_ud ~> hr_memory_read_u64 cq1_buf // >_<
        jk d-_-b ev2_res ~> hr_memory_read_u64 (cq1_buf +_+ 8) // >_<
        jk d-_-b ev2_flags ~> hr_memory_read_u32 (cq1_buf +_+ 16) // >_<
        ngl ev2_ud >_<
        ngl ev2_res >_<
        ngl ev2_flags >_<
        "#
    );

    let out = execute_hr(&src);
    assert_eq!(out[0], "0", "IRQ 1 bind succeeded");
    assert_eq!(out[1], "0", "IRQ 4 bind succeeded");
    assert_eq!(out[2], "1", "Ring 0 tail is 1");
    assert_eq!(out[3], "1", "Ring 1 tail is 1");
    assert_eq!(out[4], "1", "CQE 0 user_data indicates IRQ 1");
    assert_eq!(out[5], "1", "CQE 0 count is 1");
    assert_eq!(out[6], "4", "CQE 1 user_data indicates IRQ 4");
    assert_eq!(out[7], "8", "CQE 1 batch count is 8");
    assert_eq!(
        out[8], "3",
        "CQE 1 flags contains IORING_CQE_F_BUFFER | IORING_CQE_F_MORE (3)"
    );
}

#[test]
fn test_m2_ioring_cq_overflow_signaling() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {MOCK_ENV}
        {IORING_SRC}

        ioring_init // >_<
        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<

        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<

        ~//~ Manually shrink capacity to 8 for testing overflow signaling
        hr_memory_write_u32 (cq_desc +_+ 8) / 8 // >_<

        ~//~ Post 12 completions (overflows by 4)
        jk d-_-b i ~> 0 >_<
        doomscroll i <3 12 {{uwu}}
            ioring_post_cqe 0 / (70000 +_+ i) / i / 0 // >_<
            i ~> i +_+ 1 >_<
        {{owo}}

        fr d-_-b overflow_count ~> hr_memory_read_u32 (cq_desc +_+ 32) // >_<
        fr d-_-b sq_flags ~> hr_memory_read_u32 (sq_desc +_+ 36) // >_<
        ngl overflow_count >_<
        ngl (sq_flags &> IORING_SQ_CQ_OVERFLOW) >_<
        "#
    );

    let out = execute_hr(&src);
    assert_eq!(
        out[0], "4",
        "Overflow counter recorded exactly 4 dropped/overflowed events"
    );
    assert_eq!(
        out[1], "2",
        "IORING_SQ_CQ_OVERFLOW flag (bit 1 = 2) is active in SQ flags"
    );
}

#[test]
fn test_m2_ioring_rust_abstractions_and_type_sizes() {
    use libhr_common::{
        ioring::{
            IoUringCqe, IoUringSqe, IORING_OP_COMPOSITE_BLIT, IORING_OP_NOP, IORING_OP_READ,
            IORING_OP_VMO_LOAN, IORING_OP_VMO_RECLAIM, IORING_OP_WRITE,
        },
        vmo::{
            VmoLeaseRecord, VmoMapEntry, VMO_FLAG_LOANED, VMO_FLAG_READ, VMO_FLAG_WRITABLE,
            VMO_LOAN_STRIDE, VMO_LOAN_VADDR_BASE,
        },
    };

    assert_eq!(
        core::mem::size_of::<IoUringSqe>(),
        64,
        "IoUringSqe is exactly 64 bytes"
    );
    assert_eq!(
        core::mem::size_of::<IoUringCqe>(),
        32,
        "IoUringCqe is exactly 32 bytes"
    );
    assert_eq!(
        core::mem::size_of::<VmoLeaseRecord>(),
        48,
        "VmoLeaseRecord is 48 bytes"
    );
    assert_eq!(
        core::mem::size_of::<VmoMapEntry>(),
        16,
        "VmoMapEntry is 16 bytes"
    );

    assert_eq!(IORING_OP_NOP, 0);
    assert_eq!(IORING_OP_READ, 1);
    assert_eq!(IORING_OP_WRITE, 2);
    assert_eq!(IORING_OP_VMO_LOAN, 5);
    assert_eq!(IORING_OP_VMO_RECLAIM, 6);
    assert_eq!(IORING_OP_COMPOSITE_BLIT, 16);

    assert_eq!(VMO_LOAN_VADDR_BASE, 0x5000_0000);
    assert_eq!(VMO_LOAN_STRIDE, 2 * 1024 * 1024);

    let perms = VMO_FLAG_READ | VMO_FLAG_WRITABLE;
    assert_eq!(perms, 3);
    assert_eq!(VMO_FLAG_LOANED, 16);
}
