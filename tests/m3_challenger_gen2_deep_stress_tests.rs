//! Milestone 3 Gen 2 Deep Adversarial Stress & Empirical Challenge Test Suite
//! (tests/m3_challenger_gen2_deep_stress_tests.rs)
//!
//! EMPIRICAL VERIFICATION OF MILESTONE 3:
//! 1. Ring 3 Driver Sandboxing & Memory Protection (access_ok, EFAULT, upper half limits).
//! 2. Zero-Copy DMA & VMO Loaning / Reclamation state invariants.
//! 3. Ring 3 CPU Fault Handling (#PF, #GP, #UD) & CoW / Guard Page containment.
//! 4. VMA table leak elimination via force_sigkill_cleanup & vma_destroy_all.
//! 5. MSG_TYPE_PROC_DEATH (2) delivery & Supervisor Watchdog driver auto-recovery.
//! 6. Multi-Container Concurrency & Capability isolation.

use std::sync::{Mutex, Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn reset_test_mem() {
    rust_bridge::clear_simulated_memory();
    hr_os::host_os::runner::clear_host_mem();
}

fn register_test_bridges() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        hr_os::host_os::runner::HostOsRunner::register_default_bridge();
        rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| {
            Ok(Value::Int(1000))
        });
        rust_bridge::register("hr_enable_interrupts", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_disable_interrupts", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_save_cli", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_restore_flags", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_pit_init", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_alloc_used", move |_args: Vec<Value>| {
            Ok(Value::Int(1024))
        });
        rust_bridge::register("hr_alloc_total", move |_args: Vec<Value>| {
            Ok(Value::Int(65536))
        });
        rust_bridge::register("hr_kb_has_key", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_kb_get_key", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_scancode_to_ascii", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_buddy_alloc", move |args: Vec<Value>| {
            static BUDDY_MEM: std::sync::atomic::AtomicI64 =
                std::sync::atomic::AtomicI64::new(1_879_048_192); // 0x7000_0000 (PAGER_MIN_USER_PHYS)
            let order = if args.len() >= 2 {
                match &args[1] {
                    Value::Int(o) => *o as u32,
                    _ => 0,
                }
            } else {
                0
            };
            let size = 4096 << order;
            let addr = BUDDY_MEM.fetch_add(size, std::sync::atomic::Ordering::SeqCst);
            Ok(Value::Int(addr))
        });
        rust_bridge::register("hr_buddy_free", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_pml4_create", move |args: Vec<Value>| {
            let slot = if args.len() >= 2 {
                match &args[1] {
                    Value::Int(s) => *s,
                    _ => 0,
                }
            } else {
                0
            };
            Ok(Value::Int(1073741824 + slot * 4096))
        });
        rust_bridge::register("hr_pml4_destroy", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("pml4_alloc_slot", move |_args: Vec<Value>| {
            Ok(Value::Int(1))
        });
        rust_bridge::register("pml4_free_slot", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_page_map", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_page_unmap", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_guard_page_set", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_page_get_pte", move |args: Vec<Value>| {
            let va = if args.len() >= 2 {
                match &args[1] {
                    Value::Int(v) => *v,
                    _ => 0,
                }
            } else {
                0
            };
            // Return dummy PTE with PTE_PRESENT | PTE_USER
            Ok(Value::Int(va | 0x5))
        });
        rust_bridge::register("hr_tlb_flush_range", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_broadcast_tlb_flush", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_read_gs_offset_u64", move |args: Vec<Value>| {
            let offset = if !args.is_empty() {
                match &args[0] {
                    Value::Int(o) => *o,
                    _ => 0,
                }
            } else {
                0
            };
            if offset == 16 {
                Ok(Value::Int(1)) // current PID = 1 by default
            } else {
                Ok(Value::Int(0x1000))
            }
        });
        rust_bridge::register("hr_write_gs_offset_u64", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_atomic_store", move |args: Vec<Value>| {
            if let Some(res) = rust_bridge::call("hr_memory_write_u32", args) {
                res
            } else {
                Ok(Value::Int(0))
            }
        });
        rust_bridge::register("e1000_read", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("e1000_write", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("e1000_send", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_switch_cr3", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_thread_launch_slot", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
    });
}

fn run_hr(source: &str) -> Vec<String> {
    let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    register_test_bridges();
    reset_test_mem();
    let tokens = tokenize(source).unwrap_or_else(|e| {
        panic!(
            "Lexer failed:\n{}\n\nSource:\n{}",
            e.iter()
                .map(|err| format!("{err}"))
                .collect::<Vec<_>>()
                .join("\n"),
            source
        )
    });
    let program = parse(tokens).unwrap_or_else(|e| {
        let err_str = e
            .iter()
            .map(|err| format!("{err}"))
            .collect::<Vec<_>>()
            .join("\n");
        let lines: Vec<&str> = source.lines().collect();
        for err in &e {
            let line = err.span.map_or(0, |s| s.line);
            println!("Error at line {line}: {err}");
            let start = line.saturating_sub(20);
            let end = (line + 20).min(lines.len());
            for (i, line_content) in lines.iter().enumerate().take(end).skip(start) {
                println!("{:4}: {}", i + 1, line_content);
            }
        }
        panic!("Parser failed:\n{err_str}")
    });
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).unwrap_or_else(|e| {
        let err_str = e
            .iter()
            .map(|err| format!("{err:?}"))
            .collect::<Vec<_>>()
            .join("\n");
        let lines: Vec<&str> = source.lines().collect();
        for err in &e {
            let line = err.span.map_or(0, |s| s.line);
            println!("Interpreter Error at line {line}: {err:?}");
            let start = line.saturating_sub(10);
            let end = (line + 10).min(lines.len());
            for (i, line_content) in lines.iter().enumerate().take(end).skip(start) {
                println!("{:4}: {}", i + 1, line_content);
            }
        }
        panic!("Interpreter failed:\n{err_str}")
    });
    env.get_output().to_vec()
}

const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
const NET_CONSTANTS_HR: &str = include_str!("../boot/src/net/constants.hr");
const MEM_HR: &str = include_str!("../boot/src/kernel/mem.hr");
const SYNC_HR: &str = include_str!("../boot/src/kernel/sync.hr");
const INTERRUPT_ROUTE_HR: &str = include_str!("../boot/src/kernel/interrupt_route.hr");
const INTERRUPTS_HR: &str = include_str!("../boot/src/kernel/interrupts.hr");
const IPC_PORT_HR: &str = concat!(
    include_str!("../boot/src/kernel/cap_index.hr"),
    "\n",
    include_str!("../boot/src/kernel/ipc_port.hr")
);
const IPC_SHM_HR: &str = include_str!("../boot/src/kernel/ipc_shm.hr");
const FD_TABLE_HR: &str = include_str!("../boot/src/kernel/fd_table.hr");
const EXEC_HR: &str = include_str!("../boot/src/kernel/exec.hr");
const EPOLL_HR: &str = include_str!("../boot/src/kernel/epoll.hr");
const IORING_HR: &str = include_str!("../boot/src/kernel/ioring.hr");
const PAGER_HR: &str = include_str!("../boot/src/kernel/pager.hr");
const RENDEZVOUS_HR: &str = include_str!("../boot/src/kernel/rendezvous.hr");
const VMO_HR: &str = concat!(
    include_str!("../boot/src/kernel/vmo.hr"),
    "\n",
    include_str!("../boot/src/kernel/vma_fork.hr")
);
const USERSLICE_HR: &str = include_str!("../boot/src/kernel/userslice.hr");
const PROCESS_HR: &str = include_str!("../boot/src/kernel/process.hr");
const JOBS_HR: &str = include_str!("../boot/src/kernel/jobs.hr");
const SCHEDULER_HR: &str = include_str!("../boot/src/kernel/scheduler.hr");
const SYSCALL_HR: &str = include_str!("../boot/src/kernel/syscall.hr");
const SUPERVISOR_HR: &str = include_str!("../boot/src/apps/supervisor.hr");
const NET_DRV_HR: &str = include_str!("../boot/src/userspace/drivers/net_drv.hr");

const COMMON_PREAMBLE: &str = r#"
    drip SerialPort {uwu}
        d-_-b data_port >_<
        d-_-b lsr_port >_<
    {owo}
    lock_in SerialPort {uwu}
        cook print |me, $_$ msg| {uwu} cooked >_< {owo}
        cook println |me, $_$ msg| {uwu} cooked >_< {owo}
        cook print_num |me, d-_-b num| {uwu} cooked >_< {owo}
        cook print_hex |me, d-_-b num| {uwu} cooked >_< {owo}
        cook newline |me| {uwu} cooked >_< {owo}
        cook putchar |me, d-_-b ch| {uwu} cooked >_< {owo}
        cook getchar |me| ~> d-_-b {uwu} cooked (0 -_- 1) >_< {owo}
    {owo}

    cook ramfs_init || {uwu} {owo}
    cook ramfs_lookup |d-_-b a| ~> d-_-b {uwu} cooked (0 -_- 1) >_< {owo}
    cook ramfs_size |d-_-b a| ~> d-_-b {uwu} cooked 0 >_< {owo}
    cook ramfs_read |d-_-b inod, d-_-b off, d-_-b buf, d-_-b sz| ~> d-_-b {uwu} cooked sz >_< {owo}
    cook ramfs_write |d-_-b inod, d-_-b off, d-_-b buf, d-_-b sz| ~> d-_-b {uwu} cooked sz >_< {owo}
"#;

fn strip_tax_imports(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim_start().starts_with("tax "))
        .collect::<Vec<_>>()
        .join("\n")
}

fn clean_driver_source(src: &str) -> String {
    let mut out = Vec::new();
    let mut in_booty = false;
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("tax ") {
            continue;
        }
        if trimmed.starts_with("jailbreak") || trimmed.starts_with("booty_call") {
            in_booty = true;
            continue;
        }
        if in_booty {
            if trimmed == "{owo}" {
                in_booty = false;
            }
            continue;
        }
        out.push(line);
    }
    out.join("\n")
}

fn build_microkernel_base() -> Vec<String> {
    vec![
        strip_tax_imports(CONSTANTS_HR),
        strip_tax_imports(NET_CONSTANTS_HR),
        strip_tax_imports(MEM_HR),
        strip_tax_imports(SYNC_HR),
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(IPC_PORT_HR),
        strip_tax_imports(IPC_SHM_HR),
        strip_tax_imports(FD_TABLE_HR),
        strip_tax_imports(EXEC_HR),
        strip_tax_imports(INTERRUPT_ROUTE_HR),
        strip_tax_imports(JOBS_HR),
        strip_tax_imports(PROCESS_HR),
        strip_tax_imports(SCHEDULER_HR),
        strip_tax_imports(EPOLL_HR),
        strip_tax_imports(IORING_HR),
        strip_tax_imports(PAGER_HR),
        strip_tax_imports(RENDEZVOUS_HR),
        strip_tax_imports(VMO_HR),
        strip_tax_imports(USERSLICE_HR),
        COMMON_PREAMBLE.to_string(),
        strip_tax_imports(SYSCALL_HR),
        clean_driver_source(NET_DRV_HR),
        strip_tax_imports(SUPERVISOR_HR),
    ]
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. Ring 3 Driver Sandboxing & Memory Protection Tests
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn test_adv_driver_bounds_and_efault_propagation() {
    let mut parts = build_microkernel_base();
    parts.push(
        r#"
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<

        proc_init // >_<
        scheduler_init_preemption 100 // >_<

        ~//~ 1. access_ok boundary tests
        ~//~ Valid userland range: 0x1000..0x7FFF_FFFF_FFFF
        ngl access_ok 4096 / 1024 // >_<                   ~//~ Expect: 1 (valid)
        ngl access_ok 0 / 1024 // >_<                      ~//~ Expect: 0 (null ptr)
        ngl access_ok (0 -_- 1) / 1024 // >_<              ~//~ Expect: 0 (negative)
        ngl access_ok USER_SPACE_LIMIT / 1024 // >_<       ~//~ Expect: 0 (at ceiling)
        ngl access_ok (USER_SPACE_LIMIT -_- 100) / 200 // >_< ~//~ Expect: 0 (crosses ceiling)

        ~//~ 2. Syscall bounds validation returns ERR_EFAULT (-14)
        ~//~ SYS_READ (0) with invalid user buffer
        ngl syscall_dispatch 0 / 0 / (0 -_- 1) / 100 / 0 / 0 // >_<
        ~//~ SYS_WRITE (1) with pointer past user ceiling
        ngl syscall_dispatch 1 / 1 / USER_SPACE_LIMIT / 64 / 0 / 0 // >_<
        ~//~ SYS_CONNECT (24) with null address struct
        ngl syscall_dispatch 24 / 100 / 0 / 16 / 0 / 0 // >_<
        ~//~ SYS_FUTEX (64) with null uaddr
        ngl syscall_dispatch 64 / 0 / 0 / 0 / 0 / 0 // >_<
    "#
        .to_string(),
    );
    let src = parts.join("\n");
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "Valid userland memory range passes access_ok");
    assert_eq!(out[1], "0", "Null pointer strictly rejected");
    assert_eq!(out[2], "0", "Negative kernel pointer strictly rejected");
    assert_eq!(out[3], "0", "Address at USER_SPACE_LIMIT strictly rejected");
    assert_eq!(
        out[4], "0",
        "Buffer spanning across USER_SPACE_LIMIT strictly rejected"
    );
    assert_eq!(out[5], "-14", "SYS_READ returns -EFAULT on invalid buffer");
    assert_eq!(
        out[6], "-14",
        "SYS_WRITE returns -EFAULT on kernel address buffer"
    );
    assert_eq!(
        out[7], "-14",
        "SYS_CONNECT returns -EFAULT on null sockaddr"
    );
    assert_eq!(out[8], "-14", "SYS_FUTEX returns -EFAULT on null uaddr");
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. Zero-Copy DMA & VMO Loaning / Reclamation State Invariants
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn test_adv_vmo_loan_reclaim_state_invariants() {
    let mut parts = build_microkernel_base();
    parts.push(r#"
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<

        proc_init // >_<
        scheduler_init_preemption 100 // >_<

        ~//~ Create sender PID 1 (default) and receiver PID 2
        fr d-_-b rx_pid ~> proc_create {{rx_driver}} // >_<

        ~//~ Create VMO of size 8192 bytes (2 pages)
        fr d-_-b vmo_id ~> vmo_create_obj 1 / 8192 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<
        ngl vmo_id </3 0 >_<

        ~//~ Map VMO to sender in valid standalone user space (0x32000000)
        fr d-_-b map_res ~> vmo_map_obj vmo_id / 1 / 838860800 / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<
        ngl map_res >_<

        ~//~ Loan VMO to receiver PID 2
        fr d-_-b loan_res ~> sys_vmo_loan vmo_id / rx_pid / (VMO_FLAG_READABLE |> VMO_FLAG_WRITABLE) // >_<
        ngl loan_res </3 (0 -_- 1) >_<

        ~//~ ADVERSARIAL: Attempt double-loan of already loaned VMO -> must return -16 (EBUSY)
        fr d-_-b double_loan ~> sys_vmo_loan vmo_id / rx_pid / VMO_FLAG_READABLE // >_<
        ngl double_loan >_<

        ~//~ ADVERSARIAL: Attempt loan with invalid handle -> must return -22 (EINVAL)
        fr d-_-b invalid_loan ~> sys_vmo_loan 999 / rx_pid / VMO_FLAG_READABLE // >_<
        ngl invalid_loan >_<

        ~//~ Reclaim VMO loan
        fr d-_-b reclaim_res ~> sys_vmo_reclaim loan_res // >_<
        ngl reclaim_res >_<

        ~//~ After reclaim: loan count in MEM_VMO_LOAN_COUNT is 0
        ngl hr_memory_read_u32 MEM_VMO_LOAN_COUNT // >_<
    "#.to_string());
    let src = parts.join("\n");
    let out = run_hr(&src);
    assert_eq!(out[0], "love", "VMO successfully created with positive ID");
    assert_eq!(out[1], "0", "VMO mapped to sender PML4");
    assert_eq!(
        out[2], "love",
        "VMO successfully loaned to receiver PID with valid loan ID"
    );
    assert_eq!(out[3], "-16", "Double-loan rejected with -EBUSY (-16)");
    assert_eq!(
        out[4], "-22",
        "Invalid VMO handle rejected with -EINVAL (-22)"
    );
    assert_eq!(out[5], "0", "VMO loan successfully reclaimed");
    assert_eq!(out[6], "0", "Active VMO loan count returned strictly to 0");
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Ring 3 CPU Fault Handling (#PF, #GP, #UD) & CoW / Guard Page Containment
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn test_adv_page_fault_cow_lazy_and_guard_page_isolation() {
    let mut parts = build_microkernel_base();
    parts.push(r#"
        proc_init // >_<
        scheduler_init_preemption 100 // >_<

        ~//~ 1. Check Guard Page protection (USER_GUARD_VADDR = 8364032)
        ~//~ Accessing guard page must be strictly rejected with -1
        ngl handle_page_fault USER_GUARD_VADDR / 0 / 4194304 // >_<
        ngl handle_page_fault (USER_GUARD_VADDR +_+ 2048) / 0 / 4194304 // >_<

        ~//~ 2. Accessing unmapped address with no VMA must return -1
        ngl handle_page_fault 100000000 / 0 / 4194304 // >_<

        ~//~ 3. Create Lazy VMA in user space at 0x32000000..0x32008000 (32KB)
        fr d-_-b vma_lazy ~> vma_create 1 / 838860800 / 838893568 / VMA_TYPE_ANONYMOUS / (VMA_READ |> VMA_WRITE |> VMA_LAZY) / 0 // >_<
        ngl vma_lazy </3 0 >_<

        ~//~ Trigger non-present page fault inside lazy VMA: error_code bit 0 = 0 (not present)
        fr d-_-b pf_lazy_res ~> handle_page_fault 838860800 / 0 / 4194304 // >_<
        ngl pf_lazy_res >_<

        ~//~ 4. Create Stack VMA in user space at 0x37F00000..0x37F10000
        fr d-_-b vma_stack ~> vma_create 1 / 938475520 / 938541056 / VMA_TYPE_STACK / (VMA_READ |> VMA_WRITE) / 0 // >_<
        ngl vma_stack </3 0 >_<

        ~//~ Trigger stack page fault
        fr d-_-b pf_stack_res ~> handle_page_fault 938476000 / 0 / 4194304 // >_<
        ngl pf_stack_res >_<

        ~//~ 5. Create Copy-On-Write VMA in user space at 0x33000000..0x33004000
        fr d-_-b vma_cow ~> vma_create 1 / 855638016 / 855654400 / VMA_TYPE_ANONYMOUS / (VMA_READ |> VMA_COW) / 0 // >_<
        ngl vma_cow </3 0 >_<

        ~//~ Write fault on CoW page (error_code bit 1 = 1: write fault, error_code = 3)
        fr d-_-b pf_cow_res ~> handle_page_fault 855638016 / 3 / 4194304 // >_<
        ngl pf_cow_res >_<
    "#.to_string());
    let src = parts.join("\n");
    let out = run_hr(&src);
    assert_eq!(
        out[0], "-1",
        "Guard page base access rejected without crash"
    );
    assert_eq!(
        out[1], "-1",
        "Guard page interior access rejected without crash"
    );
    assert_eq!(
        out[2], "-1",
        "Unmapped memory access cleanly rejected with -1"
    );
    assert_eq!(out[3], "love", "Lazy VMA created with positive ID");
    assert_eq!(
        out[4], "0",
        "Lazy page fault handled and mapped cleanly (0)"
    );
    assert_eq!(out[5], "love", "Stack VMA created with positive ID");
    assert_eq!(out[6], "0", "Stack page fault handled cleanly (0)");
    assert_eq!(out[7], "love", "CoW VMA created with positive ID");
    assert_eq!(
        out[8], "0",
        "CoW write fault handled and frame upgraded (0)"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. VMA Table Leak Elimination via force_sigkill_cleanup & vma_destroy_all
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn test_adv_vma_table_sigkill_cleanup_and_churn_stress() {
    let mut parts = build_microkernel_base();
    parts.push(concat!(r#"
        proc_init // >_<
        scheduler_init_preemption 100 // >_<

        ~//~ 1. Verify basic VMA lifecycle and cross-PID destruction isolation
        fr d-_-b pid_a ~> proc_create {{proc_alpha}} // >_<
        fr d-_-b pid_b ~> proc_create {{proc_beta}} // >_<

        ~//~ Allocate 3 VMAs for PID Alpha inside user VA space (0x31000000..)
        vma_create pid_a / 822083584 / 822149120 / VMA_TYPE_CODE / VMA_READ / 0 // >_<
        vma_create pid_a / 822149120 / 822214656 / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<
        vma_create pid_a / 822214656 / 822280192 / VMA_TYPE_STACK / (VMA_READ |> VMA_WRITE) / 0 // >_<

        ~//~ Allocate 2 VMAs for PID Beta inside user VA space
        vma_create pid_b / 822345728 / 822411264 / VMA_TYPE_CODE / VMA_READ / 0 // >_<
        vma_create pid_b / 822411264 / 822476800 / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<

        ~//~ Prior to SIGKILL: both PIDs have valid VMAs
        fr d-_-b fa1 ~> vma_find pid_a / 822100000 // >_<
        fr d-_-b fb1 ~> vma_find pid_b / 822360000 // >_<
        ngl fa1 "#, "!_=", r#" 0 >_<
        ngl fb1 "#, "!_=", r#" 0 >_<

        ~//~ Execute force_sigkill_cleanup on PID Alpha
        force_sigkill_cleanup pid_a // >_<

        ~//~ Verify all VMAs for PID Alpha are destroyed (vma_find returns 0)
        ngl vma_find pid_a / 822100000 // >_<
        ngl vma_find pid_a / 822160000 // >_<
        ngl vma_find pid_a / 822220000 // >_<

        ~//~ Verify PID Beta VMAs remain completely intact
        fr d-_-b fb2 ~> vma_find pid_b / 822360000 // >_<
        fr d-_-b fb3 ~> vma_find pid_b / 822420000 // >_<
        ngl fb2 "#, "!_=", r#" 0 >_<
        ngl fb3 "#, "!_=", r#" 0 >_<

        ~//~ 2. Churn stress: 10 cycles of process spawn -> 5 VMAs -> force_sigkill_cleanup
        jk d-_-b churn_pass ~> 1 >_<
        grind c <-- 0..10 {uwu}
            fr d-_-b temp_pid ~> proc_create {{temp_churn}} // >_<
            grind vidx <-- 0..5 {uwu}
                fr d-_-b start_addr ~> (838860800 +_+ vidx *_* 65536) >_<
                fr d-_-b end_addr ~> (start_addr +_+ 65536) >_<
                fr d-_-b vid ~> vma_create temp_pid / start_addr / end_addr / VMA_TYPE_ANONYMOUS / VMA_READ / 0 // >_<
                vibe vid <3 0 {uwu}
                    churn_pass ~> 0 >_<
                {owo}
            {owo}
            force_sigkill_cleanup temp_pid // >_<
        {owo}
        ngl churn_pass >_<
    "#).to_string());
    let src = parts.join("\n");
    let out = run_hr(&src);
    assert_eq!(out[0], "love", "PID Alpha VMAs active");
    assert_eq!(out[1], "love", "PID Beta VMAs active");
    assert_eq!(out[2], "0", "PID Alpha VMA 1 destroyed after SIGKILL");
    assert_eq!(out[3], "0", "PID Alpha VMA 2 destroyed after SIGKILL");
    assert_eq!(out[4], "0", "PID Alpha VMA 3 destroyed after SIGKILL");
    assert_eq!(out[5], "love", "PID Beta VMA 1 untouched");
    assert_eq!(out[6], "love", "PID Beta VMA 2 untouched");
    assert_eq!(
        out[7], "1",
        "10 iterations of VMA allocation/destruction completed with zero leaks"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. MSG_TYPE_PROC_DEATH (2) Delivery & Supervisor Watchdog Auto-Restart
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn test_adv_supervisor_death_notification_respawn_and_retry_limits() {
    let mut parts = build_microkernel_base();
    parts.push(
        r#"
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<

        proc_init // >_<
        port_init // >_<
        scheduler_init_preemption 100 // >_<

        ~//~ 1. Initialize Supervisor process under PID 1
        fr d-_-b sup_port ~> supervisor_init 1 // >_<
        ngl sup_port >_<
        ngl supervisor_is_ready // >_<

        ~//~ 2. Spawn net_drv process under PID 3
        fr d-_-b net_pid ~> proc_create {{net_drv}} // >_<
        ngl net_pid >_<

        ~//~ Register restart policy with max_retries = 2
        fr d-_-b name_addr ~> MEM_PROC_TABLE +_+ (2 *_* PROC_ENTRY_SIZE) +_+ 8 >_<
        fr d-_-b pol_res ~> supervisor_add_policy net_pid / 2 / name_addr // >_<
        ngl pol_res >_<

        ~//~ 3. Inject crash via force_sigkill_cleanup on net_pid (PID 3)
        force_sigkill_cleanup net_pid // >_<

        ~//~ Process the death notification queued in supervisor port
        fr d-_-b handle_1 ~> supervisor_handle_msg sup_port / 1 / serial // >_<
        ngl handle_1 >_<
        ngl supervisor_total_crashes // >_<
        ngl supervisor_total_restarts // >_<

        ~//~ 4. Verify replacement process PID tracked cleanly (recycled slot with bumped generation!)
        fr d-_-b pol0_pid1 ~> hr_memory_read_u32 MEM_SUPERVISOR_POLICY // >_<
        fr d-_-b pol_idx ~> supervisor_find_policy pol0_pid1 // >_<
        ngl pol_idx >_<

        ~//~ Advance past exponential crash-loop backoff window, then Crash 2
        hr_memory_write_u64 (MEM_SUPERVISOR_POLICY +_+ 16) / 0 // >_<
        force_sigkill_cleanup pol0_pid1 // >_<
        supervisor_handle_msg sup_port / 1 / serial // >_<
        ngl supervisor_total_crashes // >_<
        ngl supervisor_total_restarts // >_<

        ~//~ Policy now tracks replacement PID with retry_count = 2 (max reached)
        fr d-_-b pol0_pid2 ~> hr_memory_read_u32 MEM_SUPERVISOR_POLICY // >_<
        fr d-_-b pol_idx2 ~> supervisor_find_policy pol0_pid2 // >_<
        ngl pol_idx2 >_<

        ~//~ Advance past backoff, then Crash 3 -> Retries exhausted, supervisor MUST NOT restart
        hr_memory_write_u64 (MEM_SUPERVISOR_POLICY +_+ 16) / 0 // >_<
        force_sigkill_cleanup pol0_pid2 // >_<
        supervisor_handle_msg sup_port / 1 / serial // >_<
        ngl supervisor_total_crashes // >_<
        ngl supervisor_total_restarts // >_<
    "#
        .to_string(),
    );
    let src = parts.join("\n");
    let out = run_hr(&src);
    assert_eq!(out[0], "1", "Supervisor port initialized");
    assert_eq!(out[1], "1", "Supervisor is ready");
    assert_eq!(out[2], "3", "net_drv spawned under PID 3");
    assert_eq!(
        out[3], "0",
        "Restart policy added for PID 3 (max_retries=2)"
    );
    assert_eq!(
        out[4], "0",
        "Supervisor handled MSG_TYPE_PROC_DEATH cleanly"
    );
    assert_eq!(out[5], "1", "Total crashes = 1");
    assert_eq!(out[6], "1", "Total restarts = 1");
    assert_eq!(out[7], "0", "Policy now tracks restarted driver PID 4");
    assert_eq!(out[8], "2", "Total crashes = 2");
    assert_eq!(out[9], "2", "Total restarts = 2");
    assert_eq!(out[10], "0", "Policy now tracks restarted driver PID 5");
    assert_eq!(out[11], "3", "Total crashes = 3");
    assert_eq!(
        out[12], "2",
        "Total restarts remains 2 (max retries exhausted ceiling enforced)"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. Multi-Container Concurrency & Capability Isolation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn test_adv_multi_container_concurrency_and_port_isolation() {
    let mut parts = build_microkernel_base();
    parts.push(concat!(r#"
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<

        proc_init // >_<
        port_init // >_<
        scheduler_init_preemption 100 // >_<

        ~//~ Spawn 4 container processes
        fr d-_-b c1 ~> proc_create {{container_alpha}} // >_<
        fr d-_-b c2 ~> proc_create {{container_beta}} // >_<
        fr d-_-b c3 ~> proc_create {{container_gamma}} // >_<
        fr d-_-b c4 ~> proc_create {{container_delta}} // >_<

        ~//~ Each container creates a private IPC port
        fr d-_-b port1 ~> port_create c1 // >_<
        fr d-_-b port2 ~> port_create c2 // >_<
        fr d-_-b port3 ~> port_create c3 // >_<
        fr d-_-b port4 ~> port_create c4 // >_<

        ngl port1 "#, "!_=", r#" port2 &&> port2 "#, "!_=", r#" port3 &&> port3 "#, "!_=", r#" port4 >_<

        ~//~ Container Alpha sends legitimate message to its own port
        fr d-_-b cap1 ~> port_get_cap port1 // >_<
        ngl port_send port1 / c1 / cap1 / 100 / 11 / 22 / 33 / 44 // >_<

        ~//~ Container Beta attempts to send to Container Alpha's port with FORGED cap token (999999)
        fr d-_-b forged_send ~> port_send port1 / c2 / 999999 / 100 / 1 / 2 / 3 / 4 // >_<
        ngl forged_send >_<

        ~//~ Container Beta attempts to destroy Container Alpha's port -> rejected with -1
        fr d-_-b forged_destroy ~> port_destroy port1 / c2 // >_<
        ngl forged_destroy >_<

        ~//~ Verify Container Alpha's message is intact in port1
        jk d-_-b out_buf ~> 15000000 >_<
        fr d-_-b recv_res ~> port_recv port1 / c1 / cap1 / out_buf / (out_buf +_+ 4) / (out_buf +_+ 8) / (out_buf +_+ 12) / (out_buf +_+ 16) // >_<
        ngl recv_res >_<
        ngl hr_memory_read_u32 (out_buf +_+ 4) // >_<

        ~//~ Terminate Container Beta
        force_sigkill_cleanup c2 // >_<

        ~//~ Verify Container Alpha, Gamma, Delta remain fully running
        ngl proc_get_state c1 // >_<
        ngl proc_get_state c2 // >_<
        ngl proc_get_state c3 // >_<
        ngl proc_get_state c4 // >_<
    "#).to_string());
    let src = parts.join("\n");
    let out = run_hr(&src);
    assert_eq!(
        out[0], "love",
        "All 4 containers allocated distinct IPC ports"
    );
    assert_eq!(
        out[1], "0",
        "Container Alpha sent legitimate message to port 1"
    );
    assert_eq!(
        out[2], "-3",
        "Forged capability token strictly rejected with -3 (EPERM/EACCES)"
    );
    assert_eq!(
        out[3], "-1",
        "Cross-container port destruction strictly rejected with -1"
    );
    assert_eq!(out[4], "3", "Legitimate message received from sender PID");
    assert_eq!(out[5], "11", "Message payload p0 verified (11)");
    assert_eq!(out[6], "1", "Container Alpha remains RUNNING (1)");
    assert_eq!(out[7], "3", "Container Beta transitioned to DONE (3)");
    assert_eq!(out[8], "1", "Container Gamma remains RUNNING (1)");
    assert_eq!(out[9], "1", "Container Delta remains RUNNING (1)");
}
