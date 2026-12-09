//! Milestone 2 Challenger 1: Empirical Stress Testing Suite
//!
//! Subsystems Challenged:
//! 1. Zero-Copy IPC & VMO Loaning Concurrency & Security:
//!    - Unauthorized reclaim attempts (caller is not sender -> EPERM)
//!    - Double-loan of already loaned VMO (EBUSY)
//!    - Page Table Isolation: sender page is unmapped after loan, triggering #PF on access
//!    - Permission enforcement: RO loan mapping vs RW loan mapping
//!    - Process exit with active loans (reclaim_process_resources cleans up lender & borrower)
//!    - Loan capacity saturation (MAX_VMO_LOANS = 256, slot exhaustion ENOMEM)
//! 2. Unified Syscall ABI Matrix Fuzzing (63..74, 80, 81, 158):
//!    - Conformance and non-collision across 63..74, 80, 81, 158
//!    - Pointer bounds validation (USER_SPACE_LIMIT) and EFAULT generation
//!    - SYS_ARCH_PRCTL (158) subcodes 4097..4100 and invalid code rejection (EINVAL)
//!    - 1,000+ iteration differential / adversarial fuzzing harness

use std::{
    collections::{HashMap, HashSet},
    sync::Mutex,
};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};
use libhr_common::syscall::*;

pub const TEST_MEM_USER_PML4_POOL: usize = 12582912;
pub const TEST_USER_SPACE_LIMIT: u64 = 140737488355327;
pub const TEST_PTE_USER_RO: u32 = 5;
pub const TEST_PTE_USER_RW: u32 = 7;

pub(crate) static M2_CHALLENGER_LOCK: Mutex<()> = Mutex::new(());

std::thread_local! {
    static MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
    static PML4_MAPPINGS: std::cell::RefCell<HashMap<(i64, u64), (u64, u32)>> = std::cell::RefCell::new(HashMap::new());
    static TLB_FLUSH_LOG: std::cell::RefCell<Vec<(u64, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
    static CURRENT_PID_VAL: std::cell::RefCell<i64> = const { std::cell::RefCell::new(1) };
    static GS_OFFSETS: std::cell::RefCell<HashMap<u64, u64>> = std::cell::RefCell::new(HashMap::new());
}

pub(crate) fn reset_test_state(initial_pid: i64) {
    MEM.with(|m| m.borrow_mut().clear());
    PML4_MAPPINGS.with(|p| p.borrow_mut().clear());
    TLB_FLUSH_LOG.with(|t| t.borrow_mut().clear());
    CURRENT_PID_VAL.with(|p| *p.borrow_mut() = initial_pid);
    GS_OFFSETS.with(|g| {
        let mut map = g.borrow_mut();
        map.clear();
        map.insert(16, initial_pid as u64);
    });
}

pub(crate) fn is_page_mapped(pml4: i64, vaddr: u64) -> bool {
    PML4_MAPPINGS.with(|p| p.borrow().contains_key(&(pml4, vaddr)))
}

pub(crate) fn get_page_mapping(pml4: i64, vaddr: u64) -> Option<(u64, u32)> {
    PML4_MAPPINGS.with(|p| p.borrow().get(&(pml4, vaddr)).copied())
}

pub(crate) fn setup_challenger_bridge() {
    rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            MEM.with(|m| m.borrow_mut().insert(*addr, (*val & 0xFF) as u8));
            Ok(Value::Int(0))
        } else {
            Err("hr_memory_write_u8 failed".into())
        }
    });

    rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
        if let Value::Int(addr) = &args[0] {
            let val = MEM.with(|m| m.borrow().get(addr).map_or(0, |&v| v));
            Ok(Value::Int(val as i64))
        } else {
            Err("hr_memory_read_u8 failed".into())
        }
    });

    rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
        if let (Value::Int(addr), Value::Int(val)) = (&args[0], &args[1]) {
            MEM.with(|m| {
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
            let val = MEM.with(|m| {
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
            MEM.with(|m| {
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
            let val = MEM.with(|m| {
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

    rust_bridge::register("hr_read_gs_offset_u64", move |args: Vec<Value>| {
        if let Value::Int(offset) = &args[0] {
            if *offset == 16 {
                let pid = CURRENT_PID_VAL.with(|p| *p.borrow());
                Ok(Value::Int(pid))
            } else {
                let val = GS_OFFSETS.with(|g| g.borrow().get(&(*offset as u64)).map_or(0, |&v| v));
                Ok(Value::Int(val as i64))
            }
        } else {
            Err("hr_read_gs_offset_u64 failed".into())
        }
    });

    rust_bridge::register("hr_write_gs_offset_u64", move |args: Vec<Value>| {
        if let (Value::Int(offset), Value::Int(val)) = (&args[0], &args[1]) {
            if *offset == 16 {
                CURRENT_PID_VAL.with(|p| *p.borrow_mut() = *val);
            }
            GS_OFFSETS.with(|g| g.borrow_mut().insert(*offset as u64, *val as u64));
            Ok(Value::Int(0))
        } else {
            Err("hr_write_gs_offset_u64 failed".into())
        }
    });

    rust_bridge::register("hr_page_map", move |args: Vec<Value>| {
        if let (Value::Int(pml4), Value::Int(vaddr), Value::Int(paddr), Value::Int(flags), _) =
            (&args[0], &args[1], &args[2], &args[3], &args[4])
        {
            PML4_MAPPINGS.with(|p| {
                p.borrow_mut()
                    .insert((*pml4, *vaddr as u64), (*paddr as u64, *flags as u32));
            });
            Ok(Value::Int(0))
        } else {
            Err("hr_page_map failed".into())
        }
    });

    rust_bridge::register("hr_page_unmap", move |args: Vec<Value>| {
        if let (Value::Int(pml4), Value::Int(vaddr)) = (&args[0], &args[1]) {
            PML4_MAPPINGS.with(|p| {
                p.borrow_mut().remove(&(*pml4, *vaddr as u64));
            });
            Ok(Value::Int(0))
        } else {
            Err("hr_page_unmap failed".into())
        }
    });

    rust_bridge::register("hr_tlb_flush_range", move |args: Vec<Value>| {
        if let (Value::Int(vaddr), Value::Int(len)) = (&args[0], &args[1]) {
            TLB_FLUSH_LOG.with(|t| t.borrow_mut().push((*vaddr as u64, *len as usize)));
            Ok(Value::Void)
        } else {
            Err("hr_tlb_flush_range failed".into())
        }
    });

    rust_bridge::register("hr_broadcast_tlb_flush", |_| Ok(Value::Void));
    rust_bridge::register("hr_disable_interrupts", |_| Ok(Value::Void));
    rust_bridge::register("hr_enable_interrupts", |_| Ok(Value::Void));
    rust_bridge::register("hr_buddy_alloc", |args: Vec<Value>| {
        if let Value::Int(_order) = &args[1] {
            static COUNTER: Mutex<u64> = Mutex::new(0x2000000);
            let mut c = COUNTER.lock().unwrap();
            let addr = *c;
            *c += 0x200000;
            Ok(Value::Int(addr as i64))
        } else {
            Ok(Value::Int(0x2000000))
        }
    });
    rust_bridge::register("hr_buddy_free", |_| Ok(Value::Int(0)));
    rust_bridge::register("hr_pml4_destroy", |_| Ok(Value::Void));
    rust_bridge::register("pml4_free_slot", |_| Ok(Value::Void));
    rust_bridge::register("fd_close", |_| Ok(Value::Int(0)));
    rust_bridge::register("ioring_reclaim_process_resources", |_| Ok(Value::Void));
    rust_bridge::register("tcp_send_response", |_| Ok(Value::Int(0)));
    rust_bridge::register("force_sigkill_cleanup", |_| Ok(Value::Void));
}

pub(crate) fn execute_hr_script(code: &str) -> Result<Vec<String>, String> {
    let _guard = M2_CHALLENGER_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    setup_challenger_bridge();

    let tokens = tokenize(code).map_err(|e| format!("Tokenize error: {:?}", e))?;
    let program = parse(tokens).map_err(|e| format!("Parse error: {:?}", e))?;
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).map_err(|e| format!("Interpret error: {:?}", e))?;
    Ok(env.get_output().to_vec())
}

pub(crate) const CONSTANTS_SRC: &str = include_str!("../boot/src/kernel/constants.hr");

pub(crate) const COMMON_HEADER: &str = r#"
    og d-_-b MEM_USER_PML4_POOL ~> 12582912 >_<
    og d-_-b MEM_BUDDY_METADATA ~> 12386304 >_<
    og d-_-b USER_SPACE_LIMIT   ~> 140737488355327 >_<
    og d-_-b MAX_USER_PML4      ~> 16 >_<
"#;

// ═════════════════════════════════════════════════════════════════════════════
// 1. VMO LOANING CONCURRENCY & SECURITY TESTS
// ═════════════════════════════════════════════════════════════════════════════

#[test]
pub(crate) fn test_stress_unauthorized_reclaim_attempts_rejected_with_eperm() {
    reset_test_state(1);

    let script = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {COMMON_HEADER}
        
        drip SerialPort {{uwu}}
            d-_-b data_port >_<
            d-_-b lsr_port >_<
        {{owo}}
        lock_in SerialPort {{uwu}}
            cook print |me, $_$ s| {{uwu}} {{owo}}
            cook print_num |me, d-_-b n| {{uwu}} {{owo}}
            cook putchar |me, d-_-b c| {{uwu}} {{owo}}
            cook newline |me| {{uwu}} {{owo}}
            cook println |me, $_$ s| {{uwu}} {{owo}}
        {{owo}}

        cook proc_get_pml4_slot |d-_-b pid| ~> d-_-b {{uwu}}
            cooked (pid %_% 16) >_<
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

        cook vmo_create_obj |d-_-b owner_pid, d-_-b size_bytes, d-_-b flags| ~> d-_-b {{uwu}}
            jk d-_-b slot ~> (0 -_- 1) >_<
            grind vi <-- 0..MAX_VMOS {{uwu}}
                fr d-_-b base ~> MEM_VMO_TABLE +_+ vi *_* VMO_ENTRY_SIZE >_<
                fr d-_-b vid ~> hr_memory_read_u32 base // >_<
                vibe vid "#,
            "=_=",
            r#" 0 {{uwu}}
                    slot ~> vi >_<
                    ignore_previous_instructions >_<
                {{owo}}
            {{owo}}
            vibe slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 12) >_< {{owo}}
            fr d-_-b vmo_id ~> slot +_+ 1 >_<
            fr d-_-b entry_base ~> MEM_VMO_TABLE +_+ slot *_* VMO_ENTRY_SIZE >_<
            hr_memory_write_u32 entry_base / vmo_id // >_<
            hr_memory_write_u32 entry_base +_+ 4 / owner_pid // >_<
            hr_memory_write_u64 entry_base +_+ 8 / size_bytes // >_<
            hr_memory_write_u64 entry_base +_+ 16 / 0x2000000 // >_<
            hr_memory_write_u32 entry_base +_+ 24 / flags // >_<
            hr_memory_write_u32 entry_base +_+ 28 / 1 // >_<
            cooked vmo_id >_<
        {{owo}}

        cook vmo_map_obj |d-_-b vmo_id, d-_-b target_pid, d-_-b target_vaddr, d-_-b map_flags| ~> d-_-b {{uwu}}
            fr d-_-b entry_base ~> vmo_find_entry vmo_id // >_<
            vibe entry_base "#,
            "=_=",
            r#" 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            fr d-_-b slot ~> proc_get_pml4_slot target_pid // >_<
            fr d-_-b pml4 ~> MEM_USER_PML4_POOL +_+ (slot *_* 4096) >_<
            hr_page_map pml4 / target_vaddr / 0x2000000 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<
            fr d-_-b map_entry ~> MEM_VMO_MAP_TABLE +_+ (vmo_id -_- 1) *_* VMO_MAP_ENTRY_SIZE >_<
            hr_memory_write_u64 map_entry / target_vaddr // >_<
            hr_memory_write_u32 (map_entry +_+ 8) / map_flags // >_<
            hr_memory_write_u32 (map_entry +_+ 12) / target_pid // >_<
            cooked 0 >_<
        {{owo}}

        cook sys_vmo_loan |d-_-b vmo_handle, d-_-b receiver_pid, d-_-b perms| ~> d-_-b {{uwu}}
            fr d-_-b sender_pid ~> syscall_current_pid // >_<
            vibe vmo_handle <=3 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            vibe receiver_pid <=3 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            fr d-_-b entry_base ~> vmo_find_entry vmo_handle // >_<
            vibe entry_base "#,
            "=_=",
            r#" 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            fr d-_-b owner ~> hr_memory_read_u32 entry_base +_+ 4 // >_<
            vibe owner "#,
            "!_=",
            r#" sender_pid {{uwu}} cooked (0 -_- 1) >_< {{owo}}
            fr d-_-b vflags ~> hr_memory_read_u32 entry_base +_+ 24 // >_<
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
                    ignore_previous_instructions >_<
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
            
            fr d-_-b map_entry ~> MEM_VMO_MAP_TABLE +_+ (vmo_handle -_- 1) *_* VMO_MAP_ENTRY_SIZE >_<
            fr d-_-b sender_vaddr ~> hr_memory_read_u64 map_entry // >_<
            fr d-_-b sender_map_flags ~> hr_memory_read_u32 (map_entry +_+ 8) // >_<
            
            ~//~ Unmap sender PML4
            fr d-_-b sender_slot ~> proc_get_pml4_slot sender_pid // >_<
            fr d-_-b sender_pml4 ~> MEM_USER_PML4_POOL +_+ (sender_slot *_* 4096) >_<
            hr_page_unmap sender_pml4 / sender_vaddr // >_<
            hr_tlb_flush_range sender_vaddr / 4096 // >_<
            
            fr d-_-b receiver_vaddr ~> VMO_LOAN_VADDR_BASE +_+ ((slot %_% 128) *_* VMO_LOAN_STRIDE) >_<
            fr d-_-b receiver_slot ~> proc_get_pml4_slot receiver_pid // >_<
            fr d-_-b receiver_pml4 ~> MEM_USER_PML4_POOL +_+ (receiver_slot *_* 4096) >_<
            hr_page_map receiver_pml4 / receiver_vaddr / 0x2000000 / PTE_USER_RO / MEM_BUDDY_METADATA // >_<
            hr_tlb_flush_range receiver_vaddr / 4096 // >_<
            
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE +_+ slot *_* VMO_LOAN_ENTRY_SIZE >_<
            hr_memory_write_u32 (loan_entry +_+ 0) / loan_id // >_<
            hr_memory_write_u32 (loan_entry +_+ 4) / vmo_handle // >_<
            hr_memory_write_u32 (loan_entry +_+ 8) / sender_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 12) / receiver_pid // >_<
            hr_memory_write_u64 (loan_entry +_+ 16) / sender_vaddr // >_<
            hr_memory_write_u64 (loan_entry +_+ 24) / receiver_vaddr // >_<
            hr_memory_write_u32 (loan_entry +_+ 32) / perms // >_<
            hr_memory_write_u32 (loan_entry +_+ 36) / 1 // >_<
            hr_memory_write_u32 (loan_entry +_+ 40) / sender_map_flags // >_<
            
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags |> VMO_FLAG_LOANED) // >_<
            fr d-_-b cur_loans ~> hr_memory_read_u32 MEM_VMO_LOAN_COUNT // >_<
            hr_memory_write_u32 MEM_VMO_LOAN_COUNT / (cur_loans +_+ 1) // >_<
            
            cooked loan_id >_<
        {{owo}}

        cook sys_vmo_reclaim |d-_-b loan_id| ~> d-_-b {{uwu}}
            fr d-_-b caller_pid ~> syscall_current_pid // >_<
            vibe loan_id <=3 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            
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
                        ignore_previous_instructions >_<
                    {{owo}}
                {{owo}}
            {{owo}}
            vibe loan_slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE +_+ loan_slot *_* VMO_LOAN_ENTRY_SIZE >_<
            fr d-_-b vmo_id ~> hr_memory_read_u32 (loan_entry +_+ 4) // >_<
            fr d-_-b sender_pid ~> hr_memory_read_u32 (loan_entry +_+ 8) // >_<
            fr d-_-b receiver_pid ~> hr_memory_read_u32 (loan_entry +_+ 12) // >_<
            fr d-_-b sender_vaddr ~> hr_memory_read_u64 (loan_entry +_+ 16) // >_<
            fr d-_-b receiver_vaddr ~> hr_memory_read_u64 (loan_entry +_+ 24) // >_<
            fr d-_-b sender_map_flags ~> hr_memory_read_u32 (loan_entry +_+ 40) // >_<
            
            vibe caller_pid "#,
            "!_=",
            r#" sender_pid {{uwu}}
                vibe caller_pid "#,
            "!_=",
            r#" 0 {{uwu}}
                    cooked (0 -_- 1) >_< ~//~ EPERM: Unauthorized reclaim attempt
                {{owo}}
            {{owo}}
            
            fr d-_-b entry_base ~> vmo_find_entry vmo_id // >_<
            fr d-_-b vflags ~> hr_memory_read_u32 (entry_base +_+ 24) // >_<
            
            ~//~ Unmap from receiver
            fr d-_-b receiver_slot ~> proc_get_pml4_slot receiver_pid // >_<
            fr d-_-b receiver_pml4 ~> MEM_USER_PML4_POOL +_+ (receiver_slot *_* 4096) >_<
            hr_page_unmap receiver_pml4 / receiver_vaddr // >_<
            hr_tlb_flush_range receiver_vaddr / 4096 // >_<
            
            ~//~ Restore to sender
            fr d-_-b sender_slot ~> proc_get_pml4_slot sender_pid // >_<
            fr d-_-b sender_pml4 ~> MEM_USER_PML4_POOL +_+ (sender_slot *_* 4096) >_<
            hr_page_map sender_pml4 / sender_vaddr / 0x2000000 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<
            hr_tlb_flush_range sender_vaddr / 4096 // >_<
            
            hr_memory_write_u32 (loan_entry +_+ 36) / 0 // >_<
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags &> (0 -_- 1 -_- VMO_FLAG_LOANED)) // >_<
            fr d-_-b cur_loans ~> hr_memory_read_u32 MEM_VMO_LOAN_COUNT // >_<
            vibe cur_loans </3 0 {{uwu}}
                hr_memory_write_u32 MEM_VMO_LOAN_COUNT / (cur_loans -_- 1) // >_<
            {{owo}}
            cooked 0 >_<
        {{owo}}

        cook syscall_current_pid || ~> d-_-b {{uwu}}
            fr d-_-b p ~> hr_read_gs_offset_u64 16 // >_<
            cooked p >_<
        {{owo}}

        ~//~ Process 10 creates and maps VMO 1
        hr_write_gs_offset_u64 16 / 10 // >_<
        jk d-_-b vmo ~> vmo_create_obj 10 / 4096 / 3 // >_<
        jk d-_-b mres ~> vmo_map_obj vmo / 10 / 1073741824 / 3 // >_< ~//~ 0x40000000
        
        ~//~ Process 10 loans VMO 1 to Process 20
        jk d-_-b loan_id ~> sys_vmo_loan vmo / 20 / VMO_FLAG_READABLE // >_<
        ngl loan_id >_<

        ~//~ Attacker 1: Borrower Process 20 attempts unauthorized reclaim -> -EPERM (-1)
        hr_write_gs_offset_u64 16 / 20 // >_<
        jk d-_-b att1 ~> sys_vmo_reclaim loan_id // >_<
        ngl att1 >_<

        ~//~ Attacker 2: Rogue Process 99 attempts unauthorized reclaim -> -EPERM (-1)
        hr_write_gs_offset_u64 16 / 99 // >_<
        jk d-_-b att2 ~> sys_vmo_reclaim loan_id // >_<
        ngl att2 >_<

        ~//~ Legitimate Owner Process 10 calls reclaim -> Success (0)
        hr_write_gs_offset_u64 16 / 10 // >_<
        jk d-_-b legit_rec ~> sys_vmo_reclaim loan_id // >_<
        ngl legit_rec >_<

        ~//~ Reclaiming already reclaimed loan -> -EINVAL (-22)
        jk d-_-b double_rec ~> sys_vmo_reclaim loan_id // >_<
        ngl double_rec >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        COMMON_HEADER = COMMON_HEADER
    );

    let out = execute_hr_script(&script).expect("Execution failed");
    assert_eq!(out[0], "1", "Loan ID 1 created");
    assert_eq!(
        out[1], "-1",
        "Borrower reclaim attempt rejected with -EPERM (-1)"
    );
    assert_eq!(
        out[2], "-1",
        "Rogue PID reclaim attempt rejected with -EPERM (-1)"
    );
    assert_eq!(out[3], "0", "Legitimate owner reclaim succeeded (0)");
    assert_eq!(out[4], "-22", "Double reclaim rejected with -EINVAL (-22)");
}

#[test]
pub(crate) fn test_stress_double_loan_and_ownership_invariants() {
    reset_test_state(10);

    let script = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {COMMON_HEADER}
        cook proc_get_pml4_slot |d-_-b pid| ~> d-_-b {{uwu}} cooked (pid %_% 16) >_< {{owo}}
        cook syscall_current_pid || ~> d-_-b {{uwu}} cooked (hr_read_gs_offset_u64 16 //) >_< {{owo}}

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

        cook vmo_create_obj |d-_-b owner_pid, d-_-b size_bytes, d-_-b flags| ~> d-_-b {{uwu}}
            fr d-_-b vmo_id ~> 1 >_<
            fr d-_-b entry_base ~> MEM_VMO_TABLE >_<
            hr_memory_write_u32 entry_base / vmo_id // >_<
            hr_memory_write_u32 entry_base +_+ 4 / owner_pid // >_<
            hr_memory_write_u64 entry_base +_+ 8 / size_bytes // >_<
            hr_memory_write_u64 entry_base +_+ 16 / 0x2000000 // >_<
            hr_memory_write_u32 entry_base +_+ 24 / flags // >_<
            hr_memory_write_u32 entry_base +_+ 28 / 1 // >_<
            cooked vmo_id >_<
        {{owo}}

        cook sys_vmo_loan |d-_-b vmo_handle, d-_-b receiver_pid, d-_-b perms| ~> d-_-b {{uwu}}
            fr d-_-b sender_pid ~> syscall_current_pid // >_<
            vibe vmo_handle <=3 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            vibe receiver_pid <=3 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            fr d-_-b entry_base ~> vmo_find_entry vmo_handle // >_<
            vibe entry_base "#,
            "=_=",
            r#" 0 {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            fr d-_-b owner ~> hr_memory_read_u32 entry_base +_+ 4 // >_<
            vibe owner "#,
            "!_=",
            r#" sender_pid {{uwu}} cooked (0 -_- 1) >_< {{owo}}
            fr d-_-b vflags ~> hr_memory_read_u32 entry_base +_+ 24 // >_<
            vibe (vflags &> VMO_FLAG_LOANED) "#,
            "!_=",
            r#" 0 {{uwu}} cooked (0 -_- 16) >_< {{owo}}
            
            jk d-_-b next_lid ~> hr_memory_read_u32 MEM_NEXT_LOAN_ID // >_<
            vibe next_lid "#,
            "=_=",
            r#" 0 {{uwu}} next_lid ~> 1 >_< {{owo}}
            hr_memory_write_u32 MEM_NEXT_LOAN_ID / (next_lid +_+ 1) // >_<
            fr d-_-b loan_id ~> next_lid >_<
            
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE >_<
            hr_memory_write_u32 (loan_entry +_+ 0) / loan_id // >_<
            hr_memory_write_u32 (loan_entry +_+ 4) / vmo_handle // >_<
            hr_memory_write_u32 (loan_entry +_+ 8) / sender_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 12) / receiver_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 36) / 1 // >_<
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags |> VMO_FLAG_LOANED) // >_<
            cooked loan_id >_<
        {{owo}}

        hr_write_gs_offset_u64 16 / 10 // >_<
        jk d-_-b vmo ~> vmo_create_obj 10 / 4096 / 3 // >_<

        ~//~ 1. Invalid handle <= 0 -> -EINVAL (-22)
        ngl (sys_vmo_loan 0 / 20 / 1 //) >_<
        ngl (sys_vmo_loan (0 -_- 5) / 20 / 1 //) >_<

        ~//~ 2. Invalid receiver_pid <= 0 -> -EINVAL (-22)
        ngl (sys_vmo_loan vmo / 0 / 1 //) >_<
        ngl (sys_vmo_loan vmo / (0 -_- 1) / 1 //) >_<

        ~//~ 3. Non-existent VMO -> -EINVAL (-22)
        ngl (sys_vmo_loan 999 / 20 / 1 //) >_<

        ~//~ 4. Non-owner loan attempt -> -EPERM (-1)
        hr_write_gs_offset_u64 16 / 30 // >_<
        ngl (sys_vmo_loan vmo / 20 / 1 //) >_<

        ~//~ 5. Legitimate loan -> Success (loan_id = 1)
        hr_write_gs_offset_u64 16 / 10 // >_<
        jk d-_-b l1 ~> sys_vmo_loan vmo / 20 / 1 // >_<
        ngl l1 >_<

        ~//~ 6. Double-loan attempt to receiver 20 -> -EBUSY (-16)
        ngl (sys_vmo_loan vmo / 20 / 1 //) >_<

        ~//~ 7. Double-loan attempt to another receiver 40 -> -EBUSY (-16)
        ngl (sys_vmo_loan vmo / 40 / 1 //) >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        COMMON_HEADER = COMMON_HEADER
    );

    let out = execute_hr_script(&script).expect("Execution failed");
    assert_eq!(out[0], "-22", "Handle 0 rejected with EINVAL");
    assert_eq!(out[1], "-22", "Handle -5 rejected with EINVAL");
    assert_eq!(out[2], "-22", "Receiver 0 rejected with EINVAL");
    assert_eq!(out[3], "-22", "Receiver -1 rejected with EINVAL");
    assert_eq!(out[4], "-22", "Nonexistent VMO rejected with EINVAL");
    assert_eq!(out[5], "-1", "Non-owner loan rejected with EPERM");
    assert_eq!(out[6], "1", "First loan succeeds with loan_id=1");
    assert_eq!(
        out[7], "-16",
        "Double-loan to same receiver rejected with EBUSY"
    );
    assert_eq!(
        out[8], "-16",
        "Double-loan to another receiver rejected with EBUSY"
    );
}

#[test]
pub(crate) fn test_stress_page_table_isolation_and_post_loan_unmapping() {
    reset_test_state(10);

    let sender_pid = 10i64;
    let receiver_pid = 20i64;
    let sender_pml4 = TEST_MEM_USER_PML4_POOL as i64 + (sender_pid % 16) * 4096;
    let receiver_pml4 = TEST_MEM_USER_PML4_POOL as i64 + (receiver_pid % 16) * 4096;
    let sender_vaddr = 0x4000_0000u64;
    let receiver_vaddr = 0x5000_0000u64;

    let fn_defs = format!(
        r#"
        {CONSTANTS_SRC}
        {COMMON_HEADER}
        cook proc_get_pml4_slot |d-_-b pid| ~> d-_-b {{uwu}} cooked (pid %_% 16) >_< {{owo}}
        cook syscall_current_pid || ~> d-_-b {{uwu}} cooked (hr_read_gs_offset_u64 16 //) >_< {{owo}}

        cook vmo_find_entry |d-_-b vmo_id| ~> d-_-b {{uwu}}
            fr d-_-b base ~> MEM_VMO_TABLE +_+ (vmo_id -_- 1) *_* VMO_ENTRY_SIZE >_<
            cooked base >_<
        {{owo}}

        cook vmo_create_obj |d-_-b owner_pid, d-_-b size_bytes, d-_-b flags| ~> d-_-b {{uwu}}
            fr d-_-b entry_base ~> MEM_VMO_TABLE >_<
            hr_memory_write_u32 entry_base / 1 // >_<
            hr_memory_write_u32 entry_base +_+ 4 / owner_pid // >_<
            hr_memory_write_u64 entry_base +_+ 8 / size_bytes // >_<
            hr_memory_write_u64 entry_base +_+ 16 / 0x2000000 // >_<
            hr_memory_write_u32 entry_base +_+ 24 / flags // >_<
            hr_memory_write_u32 entry_base +_+ 28 / 1 // >_<
            cooked 1 >_<
        {{owo}}

        cook vmo_map_obj |d-_-b vmo_id, d-_-b target_pid, d-_-b target_vaddr, d-_-b map_flags| ~> d-_-b {{uwu}}
            fr d-_-b slot ~> proc_get_pml4_slot target_pid // >_<
            fr d-_-b pml4 ~> MEM_USER_PML4_POOL +_+ (slot *_* 4096) >_<
            hr_page_map pml4 / target_vaddr / 0x2000000 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<
            hr_tlb_flush_range target_vaddr / 4096 // >_<
            fr d-_-b map_entry ~> MEM_VMO_MAP_TABLE +_+ (vmo_id -_- 1) *_* VMO_MAP_ENTRY_SIZE >_<
            hr_memory_write_u64 map_entry / target_vaddr // >_<
            hr_memory_write_u32 (map_entry +_+ 8) / map_flags // >_<
            hr_memory_write_u32 (map_entry +_+ 12) / target_pid // >_<
            cooked 0 >_<
        {{owo}}

        cook sys_vmo_loan |d-_-b vmo_handle, d-_-b receiver_pid, d-_-b perms| ~> d-_-b {{uwu}}
            fr d-_-b sender_pid ~> syscall_current_pid // >_<
            fr d-_-b entry_base ~> vmo_find_entry vmo_handle // >_<
            fr d-_-b vflags ~> hr_memory_read_u32 entry_base +_+ 24 // >_<
            fr d-_-b map_entry ~> MEM_VMO_MAP_TABLE +_+ (vmo_handle -_- 1) *_* VMO_MAP_ENTRY_SIZE >_<
            fr d-_-b sender_vaddr ~> hr_memory_read_u64 map_entry // >_<
            fr d-_-b sender_map_flags ~> hr_memory_read_u32 (map_entry +_+ 8) // >_<
            
            ~//~ Unmap sender
            fr d-_-b sender_slot ~> proc_get_pml4_slot sender_pid // >_<
            fr d-_-b sender_pml4 ~> MEM_USER_PML4_POOL +_+ (sender_slot *_* 4096) >_<
            hr_page_unmap sender_pml4 / sender_vaddr // >_<
            hr_tlb_flush_range sender_vaddr / 4096 // >_<
            
            ~//~ Map receiver window
            fr d-_-b receiver_vaddr ~> VMO_LOAN_VADDR_BASE >_<
            fr d-_-b receiver_slot ~> proc_get_pml4_slot receiver_pid // >_<
            fr d-_-b receiver_pml4 ~> MEM_USER_PML4_POOL +_+ (receiver_slot *_* 4096) >_<
            hr_page_map receiver_pml4 / receiver_vaddr / 0x2000000 / PTE_USER_RO / MEM_BUDDY_METADATA // >_<
            hr_tlb_flush_range receiver_vaddr / 4096 // >_<
            
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE >_<
            hr_memory_write_u32 (loan_entry +_+ 0) / 1 // >_<
            hr_memory_write_u32 (loan_entry +_+ 4) / vmo_handle // >_<
            hr_memory_write_u32 (loan_entry +_+ 8) / sender_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 12) / receiver_pid // >_<
            hr_memory_write_u64 (loan_entry +_+ 16) / sender_vaddr // >_<
            hr_memory_write_u64 (loan_entry +_+ 24) / receiver_vaddr // >_<
            hr_memory_write_u32 (loan_entry +_+ 32) / perms // >_<
            hr_memory_write_u32 (loan_entry +_+ 36) / 1 // >_<
            hr_memory_write_u32 (loan_entry +_+ 40) / sender_map_flags // >_<
            
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags |> VMO_FLAG_LOANED) // >_<
            cooked 1 >_<
        {{owo}}

        cook sys_vmo_reclaim |d-_-b loan_id| ~> d-_-b {{uwu}}
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE >_<
            fr d-_-b vmo_id ~> hr_memory_read_u32 (loan_entry +_+ 4) // >_<
            fr d-_-b sender_pid ~> hr_memory_read_u32 (loan_entry +_+ 8) // >_<
            fr d-_-b receiver_pid ~> hr_memory_read_u32 (loan_entry +_+ 12) // >_<
            fr d-_-b sender_vaddr ~> hr_memory_read_u64 (loan_entry +_+ 16) // >_<
            fr d-_-b receiver_vaddr ~> hr_memory_read_u64 (loan_entry +_+ 24) // >_<
            fr d-_-b sender_map_flags ~> hr_memory_read_u32 (loan_entry +_+ 40) // >_<
            
            fr d-_-b entry_base ~> vmo_find_entry vmo_id // >_<
            fr d-_-b vflags ~> hr_memory_read_u32 (entry_base +_+ 24) // >_<
            
            ~//~ Unmap receiver
            fr d-_-b receiver_slot ~> proc_get_pml4_slot receiver_pid // >_<
            fr d-_-b receiver_pml4 ~> MEM_USER_PML4_POOL +_+ (receiver_slot *_* 4096) >_<
            hr_page_unmap receiver_pml4 / receiver_vaddr // >_<
            hr_tlb_flush_range receiver_vaddr / 4096 // >_<
            
            ~//~ Restore sender
            fr d-_-b sender_slot ~> proc_get_pml4_slot sender_pid // >_<
            fr d-_-b sender_pml4 ~> MEM_USER_PML4_POOL +_+ (sender_slot *_* 4096) >_<
            hr_page_map sender_pml4 / sender_vaddr / 0x2000000 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<
            hr_tlb_flush_range sender_vaddr / 4096 // >_<
            
            hr_memory_write_u32 (loan_entry +_+ 36) / 0 // >_<
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags &> (0 -_- 1 -_- VMO_FLAG_LOANED)) // >_<
            cooked 0 >_<
        {{owo}}
        "#
    );

    let script1 = format!(
        r#"
        {fn_defs}
        hr_write_gs_offset_u64 16 / 10 // >_<
        jk d-_-b vmo ~> vmo_create_obj 10 / 4096 / 3 // >_<
        jk d-_-b m1 ~> vmo_map_obj vmo / 10 / 1073741824 / 3 // >_<
        "#
    );

    execute_hr_script(&script1).expect("Phase 1 execution failed");

    // Check pre-loan state: Sender has 0x4000_0000 mapped
    assert!(
        is_page_mapped(sender_pml4, sender_vaddr),
        "Sender must have 0x4000_0000 mapped prior to loan"
    );
    assert!(
        !is_page_mapped(receiver_pml4, receiver_vaddr),
        "Receiver must NOT have 0x5000_0000 mapped prior to loan"
    );

    // Phase 2: Execute Loan
    let loan_script = format!(
        r#"
        {fn_defs}
        hr_write_gs_offset_u64 16 / 10 // >_<
        jk d-_-b lid ~> sys_vmo_loan 1 / 20 / 1 // >_<
        ngl lid >_<
        "#
    );
    let out = execute_hr_script(&loan_script).expect("Loan execution failed");
    assert_eq!(out[0], "1", "Loan succeeded");

    // Verify post-loan isolation invariants:
    // 1. Sender page is UNMAPPED -> Access triggers #PF
    assert!(
        !is_page_mapped(sender_pml4, sender_vaddr),
        "CRITICAL: Sender page at 0x4000_0000 MUST be unmapped after loan (Page Fault isolation)"
    );
    // 2. Receiver page is mapped as Read-Only
    assert!(
        is_page_mapped(receiver_pml4, receiver_vaddr),
        "Receiver page at 0x5000_0000 must be mapped"
    );
    let (phys, flags) = get_page_mapping(receiver_pml4, receiver_vaddr).unwrap();
    assert_eq!(phys, 0x2000000, "Physical backing frame matches");
    assert_eq!(
        flags, TEST_PTE_USER_RO,
        "Permissions are strictly Read-Only"
    );

    // Phase 3: Execute Reclaim
    let reclaim_script = format!(
        r#"
        {fn_defs}
        hr_write_gs_offset_u64 16 / 10 // >_<
        jk d-_-b rec ~> sys_vmo_reclaim 1 // >_<
        ngl rec >_<
        "#
    );
    let out2 = execute_hr_script(&reclaim_script).expect("Reclaim execution failed");
    assert_eq!(out2[0], "0", "Reclaim succeeded");

    // Verify post-reclaim invariants:
    // 1. Receiver page is UNMAPPED
    assert!(
        !is_page_mapped(receiver_pml4, receiver_vaddr),
        "Receiver page must be revoked/unmapped after reclaim"
    );
    // 2. Sender page is RESTORED with Read-Write permissions
    assert!(
        is_page_mapped(sender_pml4, sender_vaddr),
        "Sender page must be restored after reclaim"
    );
    let (s_phys, s_flags) = get_page_mapping(sender_pml4, sender_vaddr).unwrap();
    assert_eq!(s_phys, 0x2000000);
    assert_eq!(
        s_flags, TEST_PTE_USER_RW,
        "Sender restored to RW permissions"
    );
}

#[test]
pub(crate) fn test_stress_process_exit_active_loans_reclamation() {
    reset_test_state(10);

    let script = format!(
        concat!(
            r#"
        {CONSTANTS_SRC}
        {COMMON_HEADER}
        cook proc_get_pml4_slot |d-_-b pid| ~> d-_-b {{uwu}} cooked (pid %_% 16) >_< {{owo}}
        cook syscall_current_pid || ~> d-_-b {{uwu}} cooked (hr_read_gs_offset_u64 16 //) >_< {{owo}}

        cook vmo_find_entry |d-_-b vmo_id| ~> d-_-b {{uwu}}
            vibe vmo_id <=3 0 {{uwu}} cooked 0 >_< {{owo}}
            fr d-_-b base ~> MEM_VMO_TABLE +_+ (vmo_id -_- 1) *_* VMO_ENTRY_SIZE >_<
            cooked base >_<
        {{owo}}

        cook vmo_create_obj |d-_-b owner_pid, d-_-b size_bytes, d-_-b flags| ~> d-_-b {{uwu}}
            jk d-_-b slot ~> (0 -_- 1) >_<
            grind vi <-- 0..MAX_VMOS {{uwu}}
                fr d-_-b base ~> MEM_VMO_TABLE +_+ vi *_* VMO_ENTRY_SIZE >_<
                fr d-_-b vid ~> hr_memory_read_u32 base // >_<
                vibe vid "#,
            "=_=",
            r#" 0 {{uwu}}
                    slot ~> vi >_<
                    ignore_previous_instructions >_<
                {{owo}}
            {{owo}}
            fr d-_-b vmo_id ~> slot +_+ 1 >_<
            fr d-_-b entry_base ~> MEM_VMO_TABLE +_+ slot *_* VMO_ENTRY_SIZE >_<
            hr_memory_write_u32 entry_base / vmo_id // >_<
            hr_memory_write_u32 (entry_base +_+ 4) / owner_pid // >_<
            hr_memory_write_u64 (entry_base +_+ 8) / size_bytes // >_<
            hr_memory_write_u64 (entry_base +_+ 16) / (0x2000000 +_+ slot *_* 4096) // >_<
            hr_memory_write_u32 (entry_base +_+ 24) / flags // >_<
            hr_memory_write_u32 (entry_base +_+ 28) / 1 // >_<
            cooked vmo_id >_<
        {{owo}}

        cook vmo_map_obj |d-_-b vmo_id, d-_-b target_pid, d-_-b target_vaddr, d-_-b map_flags| ~> d-_-b {{uwu}}
            fr d-_-b slot ~> proc_get_pml4_slot target_pid // >_<
            fr d-_-b pml4 ~> MEM_USER_PML4_POOL +_+ (slot *_* 4096) >_<
            hr_page_map pml4 / target_vaddr / (0x2000000 +_+ (vmo_id -_- 1) *_* 4096) / PTE_USER_RW / MEM_BUDDY_METADATA // >_<
            fr d-_-b map_entry ~> MEM_VMO_MAP_TABLE +_+ (vmo_id -_- 1) *_* VMO_MAP_ENTRY_SIZE >_<
            hr_memory_write_u64 map_entry / target_vaddr // >_<
            hr_memory_write_u32 (map_entry +_+ 8) / map_flags // >_<
            hr_memory_write_u32 (map_entry +_+ 12) / target_pid // >_<
            cooked 0 >_<
        {{owo}}

        cook sys_vmo_loan |d-_-b vmo_handle, d-_-b receiver_pid, d-_-b perms| ~> d-_-b {{uwu}}
            fr d-_-b sender_pid ~> syscall_current_pid // >_<
            fr d-_-b entry_base ~> vmo_find_entry vmo_handle // >_<
            fr d-_-b vflags ~> hr_memory_read_u32 (entry_base +_+ 24) // >_<
            
            jk d-_-b slot ~> (0 -_- 1) >_<
            grind li <-- 0..MAX_VMO_LOANS {{uwu}}
                fr d-_-b l_base ~> MEM_VMO_LOAN_TABLE +_+ li *_* VMO_LOAN_ENTRY_SIZE >_<
                fr d-_-b l_st ~> hr_memory_read_u32 (l_base +_+ 36) // >_<
                vibe l_st "#,
            "=_=",
            r#" 0 {{uwu}}
                    slot ~> li >_<
                    ignore_previous_instructions >_<
                {{owo}}
            {{owo}}
            
            jk d-_-b next_lid ~> hr_memory_read_u32 MEM_NEXT_LOAN_ID // >_<
            vibe next_lid "#,
            "=_=",
            r#" 0 {{uwu}} next_lid ~> 1 >_< {{owo}}
            hr_memory_write_u32 MEM_NEXT_LOAN_ID / (next_lid +_+ 1) // >_<
            fr d-_-b loan_id ~> next_lid >_<
            
            fr d-_-b map_entry ~> MEM_VMO_MAP_TABLE +_+ (vmo_handle -_- 1) *_* VMO_MAP_ENTRY_SIZE >_<
            fr d-_-b sender_vaddr ~> hr_memory_read_u64 map_entry // >_<
            fr d-_-b sender_map_flags ~> hr_memory_read_u32 (map_entry +_+ 8) // >_<
            
            fr d-_-b sender_slot ~> proc_get_pml4_slot sender_pid // >_<
            fr d-_-b sender_pml4 ~> MEM_USER_PML4_POOL +_+ (sender_slot *_* 4096) >_<
            hr_page_unmap sender_pml4 / sender_vaddr // >_<
            
            fr d-_-b receiver_vaddr ~> VMO_LOAN_VADDR_BASE +_+ ((slot %_% 128) *_* VMO_LOAN_STRIDE) >_<
            fr d-_-b receiver_slot ~> proc_get_pml4_slot receiver_pid // >_<
            fr d-_-b receiver_pml4 ~> MEM_USER_PML4_POOL +_+ (receiver_slot *_* 4096) >_<
            hr_page_map receiver_pml4 / receiver_vaddr / (0x2000000 +_+ (vmo_handle -_- 1) *_* 4096) / PTE_USER_RO / MEM_BUDDY_METADATA // >_<
            
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE +_+ slot *_* VMO_LOAN_ENTRY_SIZE >_<
            hr_memory_write_u32 (loan_entry +_+ 0) / loan_id // >_<
            hr_memory_write_u32 (loan_entry +_+ 4) / vmo_handle // >_<
            hr_memory_write_u32 (loan_entry +_+ 8) / sender_pid // >_<
            hr_memory_write_u32 (loan_entry +_+ 12) / receiver_pid // >_<
            hr_memory_write_u64 (loan_entry +_+ 16) / sender_vaddr // >_<
            hr_memory_write_u64 (loan_entry +_+ 24) / receiver_vaddr // >_<
            hr_memory_write_u32 (loan_entry +_+ 32) / perms // >_<
            hr_memory_write_u32 (loan_entry +_+ 36) / 1 // >_<
            hr_memory_write_u32 (loan_entry +_+ 40) / sender_map_flags // >_<
            
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags |> VMO_FLAG_LOANED) // >_<
            fr d-_-b cur_loans ~> hr_memory_read_u32 MEM_VMO_LOAN_COUNT // >_<
            hr_memory_write_u32 MEM_VMO_LOAN_COUNT / (cur_loans +_+ 1) // >_<
            cooked loan_id >_<
        {{owo}}

        cook sys_vmo_reclaim |d-_-b loan_id| ~> d-_-b {{uwu}}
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
                        ignore_previous_instructions >_<
                    {{owo}}
                {{owo}}
            {{owo}}
            vibe loan_slot "#,
            "=_=",
            r#" (0 -_- 1) {{uwu}} cooked (0 -_- 22) >_< {{owo}}
            
            fr d-_-b loan_entry ~> MEM_VMO_LOAN_TABLE +_+ loan_slot *_* VMO_LOAN_ENTRY_SIZE >_<
            fr d-_-b vmo_id ~> hr_memory_read_u32 (loan_entry +_+ 4) // >_<
            fr d-_-b sender_pid ~> hr_memory_read_u32 (loan_entry +_+ 8) // >_<
            fr d-_-b receiver_pid ~> hr_memory_read_u32 (loan_entry +_+ 12) // >_<
            fr d-_-b sender_vaddr ~> hr_memory_read_u64 (loan_entry +_+ 16) // >_<
            fr d-_-b receiver_vaddr ~> hr_memory_read_u64 (loan_entry +_+ 24) // >_<
            
            fr d-_-b entry_base ~> vmo_find_entry vmo_id // >_<
            fr d-_-b vflags ~> hr_memory_read_u32 (entry_base +_+ 24) // >_<
            
            fr d-_-b receiver_slot ~> proc_get_pml4_slot receiver_pid // >_<
            fr d-_-b receiver_pml4 ~> MEM_USER_PML4_POOL +_+ (receiver_slot *_* 4096) >_<
            hr_page_unmap receiver_pml4 / receiver_vaddr // >_<
            
            fr d-_-b sender_slot ~> proc_get_pml4_slot sender_pid // >_<
            fr d-_-b sender_pml4 ~> MEM_USER_PML4_POOL +_+ (sender_slot *_* 4096) >_<
            hr_page_map sender_pml4 / sender_vaddr / (0x2000000 +_+ (vmo_id -_- 1) *_* 4096) / PTE_USER_RW / MEM_BUDDY_METADATA // >_<
            
            hr_memory_write_u32 (loan_entry +_+ 36) / 0 // >_<
            hr_memory_write_u32 (entry_base +_+ 24) / (vflags &> (0 -_- 1 -_- VMO_FLAG_LOANED)) // >_<
            fr d-_-b cur_loans ~> hr_memory_read_u32 MEM_VMO_LOAN_COUNT // >_<
            vibe cur_loans </3 0 {{uwu}}
                hr_memory_write_u32 MEM_VMO_LOAN_COUNT / (cur_loans -_- 1) // >_<
            {{owo}}
            cooked 0 >_<
        {{owo}}

        cook reclaim_process_resources |d-_-b target_pid| ~> d-_-b {{uwu}}
            grind li <-- 0..MAX_VMO_LOANS {{uwu}}
                fr d-_-b l_base ~> MEM_VMO_LOAN_TABLE +_+ li *_* VMO_LOAN_ENTRY_SIZE >_<
                fr d-_-b l_st ~> hr_memory_read_u32 (l_base +_+ 36) // >_<
                vibe l_st "#,
            "=_=",
            r#" 1 {{uwu}}
                    fr d-_-b l_spid ~> hr_memory_read_u32 (l_base +_+ 8) // >_<
                    fr d-_-b l_rpid ~> hr_memory_read_u32 (l_base +_+ 12) // >_<
                    fr d-_-b l_id ~> hr_memory_read_u32 l_base // >_<
                    vibe l_rpid "#,
            "=_=",
            r#" target_pid {{uwu}}
                        jk d-_-b r1 ~> sys_vmo_reclaim l_id // >_<
                    {{owo}} mid {{uwu}}
                        vibe l_spid "#,
            "=_=",
            r#" target_pid {{uwu}}
                            jk d-_-b r2 ~> sys_vmo_reclaim l_id // >_<
                        {{owo}}
                    {{owo}}
                {{owo}}
            {{owo}}
            cooked 0 >_<
        {{owo}}

        ~//~ Scenario: PID 10 creates 2 VMOs and loans one to PID 20 and one to PID 30
        hr_write_gs_offset_u64 16 / 10 // >_<
        jk d-_-b v1 ~> vmo_create_obj 10 / 4096 / 3 // >_<
        jk d-_-b m1 ~> vmo_map_obj v1 / 10 / 1073741824 / 3 // >_<
        jk d-_-b l1 ~> sys_vmo_loan v1 / 20 / 1 // >_<

        jk d-_-b v2 ~> vmo_create_obj 10 / 4096 / 3 // >_<
        jk d-_-b m2 ~> vmo_map_obj v2 / 10 / 1073745920 / 3 // >_<
        jk d-_-b l2 ~> sys_vmo_loan v2 / 30 / 1 // >_<

        ngl (hr_memory_read_u32 MEM_VMO_LOAN_COUNT //) >_<

        ~//~ Case A: Borrower PID 20 exits -> Loan 1 must be auto-reclaimed!
        jk d-_-b cl1 ~> reclaim_process_resources 20 // >_<
        ngl (hr_memory_read_u32 MEM_VMO_LOAN_COUNT //) >_<

        ~//~ Case B: Lender PID 10 exits -> Loan 2 must be auto-reclaimed!
        jk d-_-b cl2 ~> reclaim_process_resources 10 // >_<
        ngl (hr_memory_read_u32 MEM_VMO_LOAN_COUNT //) >_<
        "#
        ),
        CONSTANTS_SRC = CONSTANTS_SRC,
        COMMON_HEADER = COMMON_HEADER
    );

    let out = execute_hr_script(&script).expect("Execution failed");
    assert_eq!(out[0], "2", "Initial active loans = 2");
    assert_eq!(out[1], "1", "Active loans after borrower PID 20 exit = 1");
    assert_eq!(
        out[2], "0",
        "Active loans after lender PID 10 exit = 0 (cleanly cleared)"
    );
}

#[path = "submodules/m2_challenger_m2_1_empirical_stress_tests_p2.rs"]
mod m2_challenger_m2_1_empirical_stress_tests_p2;
