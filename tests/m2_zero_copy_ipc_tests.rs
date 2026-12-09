//! Milestone 2: Zero-Copy VMO IPC, Loaning/Reclamation & HoL Elimination Tests.

use std::{collections::HashMap, sync::Mutex};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

static IPC_TEST_LOCK: Mutex<()> = Mutex::new(());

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

    rust_bridge::register("hr_disable_interrupts", |_| Ok(Value::Void));
    rust_bridge::register("hr_enable_interrupts", |_| Ok(Value::Void));
    rust_bridge::register("hr_tlb_flush_range", |_| Ok(Value::Void));
    rust_bridge::register("hr_broadcast_tlb_flush", |_| Ok(Value::Void));
    rust_bridge::register("hr_page_map", |_| Ok(Value::Int(0)));
    rust_bridge::register("hr_page_unmap", |_| Ok(Value::Int(0)));
    rust_bridge::register("serial_putchar", |_| Ok(Value::Void));
}

fn execute_hr(code: &str) -> Vec<String> {
    let _guard = IPC_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    setup_bridge();
    SIMULATED_MEM.with(|m| m.borrow_mut().clear());

    let tokens = tokenize(code).expect("Tokenize failed");
    let program = parse(tokens).expect("Parse failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("Interpret failed");
    env.get_output().to_vec()
}

const CONSTANTS_SRC: &str = include_str!("../boot/src/kernel/constants.hr");
const IPC_SRC: &str = include_str!("../boot/src/kernel/ipc.hr");

const VMO_MOCK_ENV: &str = r#"
    cook syscall_current_pid || ~> d-_-b {uwu} cooked 1 >_< {owo}
    cook proc_get_pml4_slot |d-_-b pid| ~> d-_-b {uwu} cooked (pid %_% 16) >_< {owo}
    cook buddy_alloc_pages |d-_-b count, d-_-b metadata| ~> d-_-b {uwu} cooked 0x2000000 >_< {owo}
    cook buddy_free_pages |d-_-b paddr, d-_-b count, d-_-b metadata| ~> d-_-b {uwu} cooked 0 >_< {owo}
"#;

#[test]
fn test_m2_hol_blocking_eliminated_in_ipc_recv() {
    let src = format!(
        r#"
        {CONSTANTS_SRC}
        {IPC_SRC}

        drip SerialPort {{uwu}}
            d-_-b data_port >_<
            d-_-b lsr_port >_<
        {{owo}}

        lock_in SerialPort {{uwu}}
            cook print |me, $_$ s| {{uwu}} {{owo}}
            cook print_num |me, d-_-b n| {{uwu}} {{owo}}
            cook putchar |me, d-_-b c| {{uwu}} {{owo}}
            cook newline |me| {{uwu}} {{owo}}
        {{owo}}

        ipc_init // >_<
        jk SerialPort serial ~> SerialPort {{| data_port: 0, lsr_port: 0 |}} >_<

        ~//~ Send message 1 from PID 10 to PID 20
        ipc_send 10 / 20 / {{{{Hello 20}}}} // >_<

        ~//~ Send message 2 from PID 10 to PID 30
        ipc_send 10 / 30 / {{{{Hello 30}}}} // >_<

        ~//~ Receiver PID 30 calls ipc_recv: must succeed out-of-order without being blocked by PID 20's message!
        jk d-_-b r30 ~> ipc_recv 30 / serial // >_<
        ngl r30 >_<

        ~//~ Receiver PID 20 calls ipc_recv: receives its message
        jk d-_-b r20 ~> ipc_recv 20 / serial // >_<
        ngl r20 >_<

        ~//~ Queue should now be empty: another recv returns error (-1)
        jk d-_-b r_empty ~> ipc_recv 20 / serial // >_<
        ngl r_empty >_<
        "#
    );

    let out = execute_hr(&src);
    assert_eq!(
        out[0], "0",
        "PID 30 out-of-order receive succeeded (HoL eliminated)"
    );
    assert_eq!(out[1], "0", "PID 20 receive succeeded");
    assert_eq!(out[2], "-1", "Queue empty after both messages consumed");
}

#[test]
fn test_m2_vmo_loan_and_reclaim_lifecycle() {
    let src = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {VMO_MOCK_ENV}
        
        ~//~ Inlined VMO operations from syscall.hr for verification
        cook vmo_create_obj |d-_-b owner_pid, d-_-b size_bytes, d-_-b flags| ~> d-_-b {{uwu}}
            jk d-_-b slot ~> (0 -_- 1) >_<
            grind i <-- 0..MAX_VMOS {{uwu}}
                fr d-_-b b ~> MEM_VMO_TABLE +_+ i *_* VMO_ENTRY_SIZE >_<
                fr d-_-b id ~> hr_memory_read_u32 b // >_<
                vibe id "#,
            "=_=",
            r#" 0 {{uwu}}
                    slot ~> i >_<
                    dip >_<
                {{owo}}
            {{owo}}
            vibe slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 12) >_< {{owo}}
            fr d-_-b vmo_id ~> slot +_+ 1 >_<
            fr d-_-b entry ~> MEM_VMO_TABLE +_+ slot *_* VMO_ENTRY_SIZE >_<
            hr_memory_write_u32 entry / vmo_id // >_<
            hr_memory_write_u32 (entry +_+ 4) / owner_pid // >_<
            hr_memory_write_u64 (entry +_+ 8) / size_bytes // >_<
            hr_memory_write_u64 (entry +_+ 16) / 0x2000000 // >_<
            hr_memory_write_u32 (entry +_+ 24) / flags // >_<
            hr_memory_write_u32 (entry +_+ 28) / 1 // >_<
            cooked vmo_id >_<
        {{owo}}

        cook vmo_find_entry |d-_-b vmo_id| ~> d-_-b {{uwu}}
            vibe vmo_id <=3 0 {{uwu}} cooked 0 >_< {{owo}}
            vibe vmo_id </3 MAX_VMOS {{uwu}} cooked 0 >_< {{owo}}
            fr d-_-b base ~> MEM_VMO_TABLE +_+ (vmo_id -_- 1) *_* VMO_ENTRY_SIZE >_<
            fr d-_-b id ~> hr_memory_read_u32 base // >_<
            vibe id "#,
            "=_=",
            r#" vmo_id {{uwu}} cooked base >_< {{owo}}
            cooked 0 >_<
        {{owo}}

        cook sys_vmo_loan |d-_-b vmo_handle, d-_-b receiver_pid, d-_-b perms| ~> d-_-b {{uwu}}
            fr d-_-b sender_pid ~> syscall_current_pid // >_<
            fr d-_-b entry_base ~> vmo_find_entry vmo_handle // >_<
            vibe entry_base "#,
            "=_=",
            r#" 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            fr d-_-b owner ~> hr_memory_read_u32 (entry_base +_+ 4) // >_<
            vibe owner "#,
            "!_=",
            r#" sender_pid {{uwu}} cooked (0 -_- 1) >_< {{owo}}
            fr d-_-b vflags ~> hr_memory_read_u32 (entry_base +_+ 24) // >_<
            vibe (vflags &> VMO_FLAG_LOANED) "#,
            "!_=",
            r#" 0 {{uwu}} cooked (0 -_- 16) >_< {{owo}}

            jk d-_-b slot ~> (0 -_- 1) >_<
            grind li <-- 0..MAX_VMO_LOANS {{uwu}}
                fr d-_-b l_base ~> MEM_VMO_LOAN_TABLE +_+ li *_* VMO_LOAN_ENTRY_SIZE >_<
                fr d-_-b l_st ~> hr_memory_read_u32 (l_base +_+ 36) // >_<
                vibe l_st "#,
            "=_=",
            r#" 0 {{uwu}}
                    slot ~> li >_<
                    dip >_<
                {{owo}}
            {{owo}}
            vibe slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 12) >_< {{owo}}

            jk d-_-b next_lid ~> hr_memory_read_u32 MEM_NEXT_LOAN_ID // >_<
            vibe next_lid "#,
            "=_=",
            r#" 0 {{uwu}} next_lid ~> 1 >_< {{owo}}
            hr_memory_write_u32 MEM_NEXT_LOAN_ID / (next_lid +_+ 1) // >_<
            fr d-_-b loan_id ~> next_lid >_<

            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE +_+ slot *_* VMO_LOAN_ENTRY_SIZE >_<
            hr_memory_write_u32 (loan_entry +_+ 0) / loan_id // >_<
            hr_memory_write_u32 (loan_entry +_+ 4) / vmo_handle // >_<
            hr_memory_write_u32 (loan_entry +_+ 8) / sender_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 12) / receiver_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 32) / perms // >_<
            hr_memory_write_u32 (loan_entry +_+ 36) / 1 // >_< ~//~ state = active
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags |> VMO_FLAG_LOANED) // >_<

            cooked loan_id >_<
        {{owo}}

        cook sys_vmo_reclaim |d-_-b loan_id| ~> d-_-b {{uwu}}
            fr d-_-b caller_pid ~> syscall_current_pid // >_<
            jk d-_-b loan_slot ~> (0 -_- 1) >_<
            grind li <-- 0..MAX_VMO_LOANS {{uwu}}
                fr d-_-b l_base ~> MEM_VMO_LOAN_TABLE +_+ li *_* VMO_LOAN_ENTRY_SIZE >_<
                fr d-_-b l_st ~> hr_memory_read_u32 (l_base +_+ 36) // >_<
                vibe l_st "#,
            "=_=",
            r#" 1 {{uwu}}
                    fr d-_-b lid ~> hr_memory_read_u32 l_base // >_<
                    vibe lid "#,
            "=_=",
            r#" loan_id {{uwu}}
                        loan_slot ~> li >_<
                        dip >_<
                    {{owo}}
                {{owo}}
            {{owo}}
            vibe loan_slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 22) >_< {{owo}}

            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE +_+ loan_slot *_* VMO_LOAN_ENTRY_SIZE >_<
            fr d-_-b vmo_id ~> hr_memory_read_u32 (loan_entry +_+ 4) // >_<
            fr d-_-b sender_pid ~> hr_memory_read_u32 (loan_entry +_+ 8) // >_<

            vibe caller_pid "#,
            "!_=",
            r#" sender_pid {{uwu}}
                vibe caller_pid "#,
            "!_=",
            r#" 0 {{uwu}} cooked (0 -_- 1) >_< {{owo}}
            {{owo}}

            fr d-_-b entry_base ~> vmo_find_entry vmo_id // >_<
            fr d-_-b vflags ~> hr_memory_read_u32 (entry_base +_+ 24) // >_<

            hr_memory_write_u32 (loan_entry +_+ 36) / 0 // >_<
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags &> (0 -_- 1 -_- VMO_FLAG_LOANED)) // >_<
            cooked 0 >_<
        {{owo}}

        ~//~ 1. Create VMO: 4096 bytes, READ | WRITE (3)
        jk d-_-b vmo ~> vmo_create_obj 1 / 4096 / 3 // >_<
        ngl vmo >_<

        ~//~ 2. Loan to PID 2 (read-only)
        jk d-_-b lid ~> sys_vmo_loan vmo / 2 / VMO_FLAG_READABLE // >_<
        ngl lid >_<

        ~//~ 3. Re-loan should fail with EBUSY (-16)
        jk d-_-b lid2 ~> sys_vmo_loan vmo / 3 / VMO_FLAG_READABLE // >_<
        ngl lid2 >_<

        ~//~ 4. Reclaim loan
        jk d-_-b rec_res ~> sys_vmo_reclaim lid // >_<
        ngl rec_res >_<

        ~//~ 5. Reclaim again should fail with EINVAL (-22)
        jk d-_-b rec_again ~> sys_vmo_reclaim lid // >_<
        ngl rec_again >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        VMO_MOCK_ENV = VMO_MOCK_ENV
    );

    let out = execute_hr(&src);
    assert_eq!(out[0], "1", "VMO created with ID 1");
    assert_eq!(out[1], "1", "First loan allocated loan_id = 1");
    assert_eq!(out[2], "-16", "Double loan rejected with -EBUSY (-16)");
    assert_eq!(out[3], "0", "Reclaim succeeded with 0");
    assert_eq!(out[4], "-22", "Double reclaim rejected with -EINVAL (-22)");
}
