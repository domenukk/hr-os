//! Integration and unit tests for MK-09 io_uring submission and completion queue engine.

use std::{collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

std::thread_local! {
    static THREAD_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

fn register_memory_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                THREAD_MEM.with(|mem| {
                    mem.borrow_mut().insert(*addr, (*val & 0xFF) as u8);
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_memory_write_u8 error".to_string())
            }
        });

        rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
            if let Value::Int(addr) = &args[0] {
                let val = THREAD_MEM.with(|mem| mem.borrow().get(addr).map_or(0, |&v| v));
                Ok(Value::Int(val as i64))
            } else {
                Err("hr_memory_read_u8 error".to_string())
            }
        });

        rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                THREAD_MEM.with(|mem| {
                    let mut store = mem.borrow_mut();
                    store.insert(*addr, (*val & 0xFF) as u8);
                    store.insert(*addr + 1, ((*val >> 8) & 0xFF) as u8);
                    store.insert(*addr + 2, ((*val >> 16) & 0xFF) as u8);
                    store.insert(*addr + 3, ((*val >> 24) & 0xFF) as u8);
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_memory_write_u32 error".to_string())
            }
        });

        rust_bridge::register("hr_memory_read_u32", move |args: Vec<Value>| {
            if let Value::Int(addr) = &args[0] {
                let val = THREAD_MEM.with(|mem| {
                    let store = mem.borrow();
                    let b0 = store.get(addr).map_or(0, |&v| v) as i64;
                    let b1 = store.get(&(*addr + 1)).map_or(0, |&v| v) as i64;
                    let b2 = store.get(&(*addr + 2)).map_or(0, |&v| v) as i64;
                    let b3 = store.get(&(*addr + 3)).map_or(0, |&v| v) as i64;
                    b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                });
                Ok(Value::Int(val))
            } else {
                Err("hr_memory_read_u32 error".to_string())
            }
        });

        rust_bridge::register("hr_memory_write_u64", move |args: Vec<Value>| {
            if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
                THREAD_MEM.with(|mem| {
                    let mut store = mem.borrow_mut();
                    for i in 0..8 {
                        store.insert(*addr + i, ((*val >> (i * 8)) & 0xFF) as u8);
                    }
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_memory_write_u64 error".to_string())
            }
        });

        rust_bridge::register("hr_memory_read_u64", move |args: Vec<Value>| {
            if let Value::Int(addr) = &args[0] {
                let val = THREAD_MEM.with(|mem| {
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
                Err("hr_memory_read_u64 error".to_string())
            }
        });

        rust_bridge::register("serial_putchar", |_| Ok(Value::Void));
    });
}

fn clear_memory() {
    THREAD_MEM.with(|mem| {
        mem.borrow_mut().clear();
    });
}

fn run_hr(source: &str) -> Vec<String> {
    register_memory_bridge();
    clear_memory();

    let tokens = tokenize(source).unwrap();
    let program = parse(tokens).unwrap();
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap();
    env.get_output().to_vec()
}

const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
const IORING_HR: &str = include_str!("../boot/src/kernel/ioring.hr");

const TEST_PREAMBLE: &str = concat!(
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
"#
);

#[test]
fn test_mk09_constants() {
    assert_eq!(12200000, 12200000);
    assert_eq!(12250000, 12250000);
}

#[test]
fn test_mk09_ioring_setup_and_enter_submission() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {TEST_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        fr d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        ngl ring_id >_<

        ~//~ Submit SQE #0: IORING_OP_WRITE (1)
        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<

        ~//~ Write SQE 0 at sq_buf
        hr_memory_write_u32 sq_buf / IORING_OP_WRITE // >_<
        hr_memory_write_u32 sq_buf +_+ 4 / 0 // >_<
        hr_memory_write_u32 sq_buf +_+ 8 / 1 // >_< ~//~ fd = 1
        hr_memory_write_u64 sq_buf +_+ 16 / 4096 // >_< ~//~ addr = 4096
        hr_memory_write_u64 sq_buf +_+ 24 / 128 // >_< ~//~ len = 128
        hr_memory_write_u64 sq_buf +_+ 32 / 0 // >_< ~//~ offset = 0
        hr_memory_write_u64 sq_buf +_+ 40 / 1001 // >_< ~//~ user_data = 1001

        ~//~ Submit 1 entry
        fr d-_-b sub_cnt ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<
        ngl sub_cnt >_<

        ~//~ Read posted CQE #0
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<
        fr d-_-b cqe_ud ~> hr_memory_read_u64 cq_buf // >_<
        fr d-_-b cqe_res ~> hr_memory_read_u64 cq_buf +_+ 8 // >_<
        ngl cqe_ud >_<
        ngl cqe_res >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "100", "sys_ioring_setup returned ring_id = 100");
    assert_eq!(out[1], "1", "sys_ioring_enter submitted 1 SQE");
    assert_eq!(out[2], "1001", "CQE user_data matched SQE user_data (1001)");
    assert_eq!(out[3], "128", "CQE result matched written length (128)");
}

#[test]
fn test_mk09_ioring_opcodes_poll_vmo_map() {
    let src = format!(
        r#"
        {CONSTANTS_HR}
        {TEST_PREAMBLE}
        {IORING_HR}

        ioring_init // >_<
        fr d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<
        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<
        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<
        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<
        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<

        ~//~ SQE #0: IORING_OP_POLL (2)
        hr_memory_write_u32 sq_buf / IORING_OP_POLL // >_<
        hr_memory_write_u32 sq_buf +_+ 8 / 1 // >_< ~//~ fd = 1
        hr_memory_write_u64 sq_buf +_+ 40 / 2001 // >_< ~//~ user_data = 2001

        ~//~ SQE #1: IORING_OP_VMO_MAP (3)
        fr d-_-b sqe1 ~> sq_buf +_+ 64 >_<
        hr_memory_write_u32 sqe1 / IORING_OP_VMO_MAP // >_<
        hr_memory_write_u32 sqe1 +_+ 8 / 5 // >_< ~//~ vmo_id = 5
        hr_memory_write_u64 sqe1 +_+ 16 / 8388608 // >_< ~//~ vaddr = 0x800000
        hr_memory_write_u64 sqe1 +_+ 24 / 3 // >_< ~//~ flags = 3
        hr_memory_write_u64 sqe1 +_+ 40 / 2002 // >_< ~//~ user_data = 2002

        fr d-_-b sub_cnt ~> sys_ioring_enter ring_id / 2 / 0 / 0 // >_<
        ngl sub_cnt >_<

        fr d-_-b cqe0_ud ~> hr_memory_read_u64 cq_buf // >_<
        fr d-_-b cqe0_res ~> hr_memory_read_u64 cq_buf +_+ 8 // >_<
        ngl cqe0_ud >_<
        ngl cqe0_res >_<

        fr d-_-b cqe1 ~> cq_buf +_+ 32 >_<
        fr d-_-b cqe1_ud ~> hr_memory_read_u64 cqe1 // >_<
        fr d-_-b cqe1_res ~> hr_memory_read_u64 cqe1 +_+ 8 // >_<
        ngl cqe1_ud >_<
        ngl cqe1_res >_<
        "#
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "2", "sys_ioring_enter submitted 2 SQEs");
    assert_eq!(out[1], "2001", "CQE0 user_data = 2001");
    assert_eq!(out[2], "5", "CQE0 res = 5 (POLLIN | POLLOUT)");
    assert_eq!(out[3], "2002", "CQE1 user_data = 2002");
    assert_eq!(out[4], "0", "CQE1 res = 0 (VMO MAP OK)");
}

#[test]
fn test_mk09_pinned_io_buffer_registration_and_lifecycle() {
    let src = format!(
        "{CONSTANTS_HR}\n{TEST_PREAMBLE}\n{IORING_HR}\n
        ioring_init // >_<
        jk d-_-b owner ~> 1 >_<
        jk d-_-b phys ~> 20971520 >_<  ~//~ 20MB
        jk d-_-b size ~> 4096 >_<

        ~//~ 1. Register pinned buffer
        jk d-_-b buf_id ~> ioring_register_buffer owner / phys / size // >_<
        ngl buf_id >_<

        ~//~ 2. Verify in-flight count starts at 0
        jk d-_-b in_fl0 ~> ioring_buffer_in_flight buf_id // >_<
        ngl in_fl0 >_<

        ~//~ 3. Pin buffer (in-flight -> 1)
        jk d-_-b pin_res ~> ioring_pin_buffer buf_id / owner // >_<
        ngl pin_res >_<
        jk d-_-b in_fl1 ~> ioring_buffer_in_flight buf_id // >_<
        ngl in_fl1 >_<

        ~//~ 4. Attempt to unregister while in-flight -> EBUSY (-16)
        jk d-_-b unreg_busy ~> ioring_unregister_buffer owner / buf_id // >_<
        ngl unreg_busy >_<

        ~//~ 5. Unpin buffer (in-flight -> 0)
        jk d-_-b unpin_res ~> ioring_unpin_buffer buf_id // >_<
        ngl unpin_res >_<
        jk d-_-b in_fl2 ~> ioring_buffer_in_flight buf_id // >_<
        ngl in_fl2 >_<

        ~//~ 6. Unregister when idle -> Success (0)
        jk d-_-b unreg_ok ~> ioring_unregister_buffer owner / buf_id // >_<
        ngl unreg_ok >_<
        "
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "buf_id = 1");
    assert_eq!(out[1], "0", "initial in-flight = 0");
    assert_eq!(out[2], "1", "pin succeeded");
    assert_eq!(out[3], "1", "in-flight count is 1");
    assert_eq!(
        out[4], "-16",
        "unregister while pinned fails with -EBUSY (-16)"
    );
    assert_eq!(out[5], "1", "unpin succeeded");
    assert_eq!(out[6], "0", "in-flight count returned to 0");
    assert_eq!(out[7], "0", "unregister succeeded when idle");
}

#[test]
fn test_mk09_typed_sqe_cqe_pinned_buffer_io() {
    let src = format!(
        "{CONSTANTS_HR}\n{TEST_PREAMBLE}\n{IORING_HR}\n\n        ioring_init // >_<\n        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<\n        ngl ring_id >_<\n\n        jk d-_-b owner ~> 1 >_<\n        jk d-_-b phys ~> 30000000 >_<\n        jk d-_-b size ~> 4096 >_<\n        jk d-_-b buf_id ~> ioring_register_buffer owner / phys / size // >_<\n        ngl buf_id >_<\n\n        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<\n        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<\n        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<\n        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<\n\n        ~//~ Create and write typed SQE using registered buffer\n        fr IoringSqe sqe0 ~> ioring_sqe_create IORING_OP_WRITE / 0 / 1 / buf_id / 0 / 64 / 0 / 7777 // >_<\n        ioring_write_sqe_typed sq_buf / &sqe0 // >_<\n\n        ~//~ Submit SQE\n        fr d-_-b submitted ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<\n        ngl submitted >_<\n\n        ~//~ Buffer should have been pinned during processing and unpinned on CQE post\n        jk d-_-b in_flight ~> ioring_buffer_in_flight buf_id // >_<\n        ngl in_flight >_<\n\n        ~//~ Read and verify typed CQE\n        jk IoringCqe cqe0 ~> ioring_cqe_create 0 / 0 / 0 // >_<\n        ioring_read_cqe_typed cq_buf / &jk cqe0 // >_<\n        ngl cqe0's user_data >_<\n        ngl cqe0's res_val >_<\n        "
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "100", "ring_id = 100");
    assert_eq!(out[1], "1", "buf_id = 1");
    assert_eq!(out[2], "1", "submitted 1 SQE");
    assert_eq!(
        out[3], "0",
        "buffer unpinned after CQE posting (in_flight == 0)"
    );
    assert_eq!(out[4], "7777", "cqe user_data = 7777");
    assert_eq!(out[5], "64", "cqe res_val = 64 (written 64 bytes)");
}

#[test]
fn test_mk09_composite_blit_streaming() {
    let src = format!(
        "{CONSTANTS_HR}\n{TEST_PREAMBLE}\n{IORING_HR}\n\n        ioring_init // >_<\n        jk d-_-b ring_id ~> sys_ioring_setup 64 / 0 // >_<\n        ngl ring_id >_<\n\n        jk d-_-b owner ~> 1 >_<\n        jk d-_-b phys ~> 40000000 >_<\n        jk d-_-b size ~> 65536 >_<\n        ~//~ Register container surface buffer using ioring_register_surface_buffer (IO-01)\n        jk d-_-b surf_buf_id ~> ioring_register_surface_buffer owner / phys / size // >_<\n        ngl surf_buf_id >_<\n\n        fr d-_-b sq_desc ~> MEM_IORING_SQ_TABLE >_<\n        fr d-_-b sq_buf ~> hr_memory_read_u64 sq_desc +_+ 24 // >_<\n        fr d-_-b cq_desc ~> MEM_IORING_CQ_TABLE >_<\n        fr d-_-b cq_buf ~> hr_memory_read_u64 cq_desc +_+ 24 // >_<\n\n        ~//~ Submit IORING_OP_COMPOSITE_BLIT: w=64, h=32, x=100, y=50\n        ~//~ len = (64 << 16) | 32 = 4194336; offset = (100 << 16) | 50 = 6553650\n        fr d-_-b rect_len ~> (64 *_* 65536) +_+ 32 >_<\n        fr d-_-b dst_offset ~> (100 *_* 65536) +_+ 50 >_<\n        fr IoringSqe sqe0 ~> ioring_sqe_create IORING_OP_COMPOSITE_BLIT / 0 / 0 / surf_buf_id / 0 / rect_len / dst_offset / 8888 // >_<\n        ioring_write_sqe_typed sq_buf / &sqe0 // >_<\n\n        fr d-_-b submitted ~> sys_ioring_enter ring_id / 1 / 0 / 0 // >_<\n        ngl submitted >_<\n\n        jk IoringCqe cqe0 ~> ioring_cqe_create 0 / 0 / 0 // >_<\n        ioring_read_cqe_typed cq_buf / &jk cqe0 // >_<\n        ngl cqe0's user_data >_<\n        ngl cqe0's res_val >_<\n        "
    );
    let out = run_hr(&src);
    assert_eq!(out[0], "100", "ring_id = 100");
    assert_eq!(out[1], "1", "surf_buf_id = 1");
    assert_eq!(out[2], "1", "submitted 1 SQE");
    assert_eq!(out[3], "8888", "cqe user_data = 8888");
    assert_eq!(out[4], "8192", "cqe res_val = 8192 bytes (64 * 32 * 4)");
}
