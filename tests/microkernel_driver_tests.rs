//! Microkernel Driver Process & Interrupt Architecture Test Suite
//! (tests/microkernel_driver_tests.rs)
//!
//! Verifies:
//! 1. True microkernel process isolation (drivers running in Ring 3 userspace PIDs).
//! 2. Zero-polling interrupt architecture (SYS_IRQ_ATTACH, SYS_IRQ_WAIT, SYS_IRQ_ACK).
//! 3. Hardware IRQ delivery waking blocked driver processes immediately.
//! 4. Capability-based IPC port communication between drivers and user servers.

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

fn host_mem_read_u32(addr: i64) -> u32 {
    match rust_bridge::call("hr_memory_read_u32", vec![Value::Int(addr)]) {
        Some(Ok(Value::Int(v))) => v as u32,
        _ => 0,
    }
}

fn host_mem_write_u32(addr: i64, val: u32) {
    rust_bridge::call(
        "hr_memory_write_u32",
        vec![Value::Int(addr), Value::Int(val as i64)],
    )
    .expect("hr_memory_write_u32 registered")
    .expect("hr_memory_write_u32 failed");
}

fn host_mem_read_u64(addr: i64) -> u64 {
    match rust_bridge::call("hr_memory_read_u64", vec![Value::Int(addr)]) {
        Some(Ok(Value::Int(v))) => v as u64,
        _ => 0,
    }
}

fn host_mem_write_u64(addr: i64, val: u64) {
    rust_bridge::call(
        "hr_memory_write_u64",
        vec![Value::Int(addr), Value::Int(val as i64)],
    )
    .expect("hr_memory_write_u64 registered")
    .expect("hr_memory_write_u64 failed");
}

fn emulate_virtual_nvme_controller() {
    const NVME_TEST_BAR0: i64 = 9_300_000;
    const NVME_TEST_ASQ: i64 = 9_306_112;
    const NVME_TEST_ACQ: i64 = 9_310_208;
    const NVME_TEST_IOSQ: i64 = 9_314_304;
    const NVME_TEST_IOCQ: i64 = 9_318_400;
    const NVME_TEST_DISK_BASE: i64 = 24_000_000;
    const NVME_REG_CC: i64 = 20;
    const NVME_REG_CSTS: i64 = 28;
    const NVME_REG_SQ0TDBL: i64 = 4096;
    const NVME_REG_SQ1TDBL: i64 = 4104;
    const CTRL_OFF_SQ0_HEAD: i64 = 4192;
    const CTRL_OFF_CQ0_TAIL: i64 = 4196;
    const CTRL_OFF_SQ1_HEAD: i64 = 4200;
    const CTRL_OFF_CQ1_TAIL: i64 = 4204;
    const CTRL_OFF_CQ1_PHASE_INIT: i64 = 4208;
    const CTRL_OFF_CQ1_PHASE: i64 = 4212;

    let cc = host_mem_read_u32(NVME_TEST_BAR0 + NVME_REG_CC);
    if (cc & 1) == 0 {
        host_mem_write_u32(NVME_TEST_BAR0 + NVME_REG_CSTS, 0);
        return;
    }
    host_mem_write_u32(NVME_TEST_BAR0 + NVME_REG_CSTS, 1);
    if host_mem_read_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ1_PHASE_INIT) == 0 {
        host_mem_write_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ1_PHASE_INIT, 1);
        host_mem_write_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ1_PHASE, 1);
    }

    let sq0_tdbl = host_mem_read_u32(NVME_TEST_BAR0 + NVME_REG_SQ0TDBL) & 31;
    let mut sq0_head = host_mem_read_u32(NVME_TEST_BAR0 + CTRL_OFF_SQ0_HEAD) & 31;
    while sq0_head != sq0_tdbl {
        let asqe = NVME_TEST_ASQ + (sq0_head as i64) * 64;
        let acid = (host_mem_read_u32(asqe) >> 16) & 0xffff;
        let next_sq0 = (sq0_head + 1) & 31;
        host_mem_write_u32(NVME_TEST_BAR0 + CTRL_OFF_SQ0_HEAD, next_sq0);
        let cq0_tail = host_mem_read_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ0_TAIL) & 31;
        let acqe = NVME_TEST_ACQ + (cq0_tail as i64) * 16;
        host_mem_write_u32(acqe + 8, next_sq0);
        host_mem_write_u32(acqe + 12, acid | (1 << 16));
        host_mem_write_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ0_TAIL, (cq0_tail + 1) & 31);
        sq0_head = next_sq0;
    }

    let sq1_tdbl = host_mem_read_u32(NVME_TEST_BAR0 + NVME_REG_SQ1TDBL) & 31;
    let mut sq1_head = host_mem_read_u32(NVME_TEST_BAR0 + CTRL_OFF_SQ1_HEAD) & 31;
    while sq1_head != sq1_tdbl {
        let sqe_addr = NVME_TEST_IOSQ + (sq1_head as i64) * 64;
        let cdw0 = host_mem_read_u32(sqe_addr);
        let opcode = cdw0 & 0xff;
        let cid = (cdw0 >> 16) & 0xffff;
        let prp1 = host_mem_read_u64(sqe_addr + 24) as i64;
        let lba = host_mem_read_u32(sqe_addr + 40) as i64;
        let num_blocks = ((host_mem_read_u32(sqe_addr + 48) & 0xffff) + 1) as i64;
        let disk_addr = NVME_TEST_DISK_BASE + ((lba & 1023) * 512);
        let total_bytes = num_blocks * 512;

        if opcode == 1 {
            let mut off = 0;
            while off < total_bytes {
                let w64 = host_mem_read_u64(prp1 + off);
                host_mem_write_u64(disk_addr + off, w64);
                off += 8;
            }
        } else if opcode == 2 {
            let mut off = 0;
            while off < total_bytes {
                let r64 = host_mem_read_u64(disk_addr + off);
                host_mem_write_u64(prp1 + off, r64);
                off += 8;
            }
        }

        let next_sq1_head = (sq1_head + 1) & 31;
        host_mem_write_u32(NVME_TEST_BAR0 + CTRL_OFF_SQ1_HEAD, next_sq1_head);

        let cq1_tail = host_mem_read_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ1_TAIL) & 31;
        let ctrl_phase = host_mem_read_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ1_PHASE) & 1;
        let cqe_addr = NVME_TEST_IOCQ + (cq1_tail as i64) * 16;
        let pre_dw3 = host_mem_read_u32(cqe_addr + 12);
        if ((pre_dw3 >> 17) & 0x7fff) == 0 {
            host_mem_write_u32(cqe_addr, 0);
            host_mem_write_u32(cqe_addr + 4, 0);
            host_mem_write_u32(cqe_addr + 8, next_sq1_head | (1 << 16));
            host_mem_write_u32(cqe_addr + 12, cid | (ctrl_phase << 16));
        }
        let next_cq1_tail = (cq1_tail + 1) & 31;
        host_mem_write_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ1_TAIL, next_cq1_tail);
        if next_cq1_tail == 0 {
            host_mem_write_u32(NVME_TEST_BAR0 + CTRL_OFF_CQ1_PHASE, 1 - ctrl_phase);
        }
        sq1_head = next_sq1_head;
    }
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

        static DRV_PTES: std::sync::Mutex<Option<std::collections::HashMap<(i64, i64), i64>>> =
            std::sync::Mutex::new(None);
        rust_bridge::register("hr_page_map", move |args: Vec<Value>| {
            if let [Value::Int(pml4), Value::Int(va), Value::Int(pa), Value::Int(fl), ..] =
                args.as_slice()
            {
                let pte = (*pa & 0x000F_FFFF_FFFF_F000) | (*fl & !0x000F_FFFF_FFFF_F000) | 1;
                DRV_PTES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert_with(std::collections::HashMap::new)
                    .insert((*pml4, *va & !4095), pte);
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_page_get_pte", move |args: Vec<Value>| {
            if let [Value::Int(pml4), Value::Int(va)] = args.as_slice() {
                if let Some(&pte) = DRV_PTES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert_with(std::collections::HashMap::new)
                    .get(&(*pml4, *va & !4095))
                {
                    return Ok(Value::Int(pte));
                }
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_page_unmap", move |args: Vec<Value>| {
            if let [Value::Int(pml4), Value::Int(va)] = args.as_slice() {
                DRV_PTES
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_or_insert_with(std::collections::HashMap::new)
                    .remove(&(*pml4, *va & !4095));
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_tlb_flush_range", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_broadcast_tlb_flush", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });

        static TEST_FB_W: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(800);
        static TEST_FB_H: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(600);
        static TEST_FB_P: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(3200);
        rust_bridge::register("hr_fb_set_mode", move |args: Vec<Value>| {
            if args.len() < 4 {
                return Ok(Value::Int(-1));
            }
            let (w, h, p, bpp) = match (&args[0], &args[1], &args[2], &args[3]) {
                (Value::Int(w), Value::Int(h), Value::Int(p), Value::Int(bpp)) => {
                    (*w, *h, *p, *bpp)
                }
                _ => return Ok(Value::Int(-1)),
            };
            if !(320..=1920).contains(&w) || !(200..=1080).contains(&h) || (bpp != 24 && bpp != 32)
            {
                return Ok(Value::Int(-1));
            }
            let min_pitch = w * (bpp / 8);
            let resolved_pitch = if p == 0 {
                min_pitch
            } else if p >= min_pitch {
                p
            } else {
                return Ok(Value::Int(-1));
            };
            TEST_FB_W.store(w, std::sync::atomic::Ordering::SeqCst);
            TEST_FB_H.store(h, std::sync::atomic::Ordering::SeqCst);
            TEST_FB_P.store(resolved_pitch, std::sync::atomic::Ordering::SeqCst);
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_fb_width", move |_args: Vec<Value>| {
            Ok(Value::Int(
                TEST_FB_W.load(std::sync::atomic::Ordering::SeqCst),
            ))
        });
        rust_bridge::register("hr_fb_height", move |_args: Vec<Value>| {
            Ok(Value::Int(
                TEST_FB_H.load(std::sync::atomic::Ordering::SeqCst),
            ))
        });
        rust_bridge::register("hr_fb_pitch", move |_args: Vec<Value>| {
            Ok(Value::Int(
                TEST_FB_P.load(std::sync::atomic::Ordering::SeqCst),
            ))
        });
        rust_bridge::register("hr_cpu_pause", move |_args: Vec<Value>| {
            emulate_virtual_nvme_controller();
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_thread_launch_slot", move |args: Vec<Value>| {
            if args.len() < 4 {
                return Ok(Value::Int(0));
            }
            let (slot, rip, rsp, rdi) = match (&args[0], &args[1], &args[2], &args[3]) {
                (Value::Int(s), Value::Int(r), Value::Int(sp), Value::Int(di)) => {
                    (*s, *r as u64, *sp, *di as u64)
                }
                _ => return Ok(Value::Int(0)),
            };
            if rip == 0 || slot <= 0 {
                return Ok(Value::Int(0));
            }
            let tf_base = 12_700_000 + slot * 768;
            let total_run = host_mem_read_u64(tf_base + 744);
            host_mem_write_u64(tf_base + 744, total_run + 1);
            host_mem_write_u64(tf_base + 64, rip + 4);
            if rsp > 0 {
                host_mem_write_u64(rsp, rdi + 100);
            }
            Ok(Value::Int(0))
        });
    });
}

fn run_hr(source: &str) -> Vec<String> {
    let _guard = TEST_LOCK.lock().unwrap();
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
const EPOLL_HR: &str = include_str!("../boot/src/kernel/epoll.hr");
const IORING_HR: &str = include_str!("../boot/src/kernel/ioring.hr");
const PROCESS_HR: &str = include_str!("../boot/src/kernel/process.hr");
const SCHEDULER_HR: &str = include_str!("../boot/src/kernel/scheduler.hr");
const FD_TABLE_HR: &str = include_str!("../boot/src/kernel/fd_table.hr");
const USERSLICE_HR: &str = include_str!("../boot/src/kernel/userslice.hr");
const EXEC_HR: &str = include_str!("../boot/src/kernel/exec.hr");
const VMO_HR: &str = concat!(
    include_str!("../boot/src/kernel/vmo.hr"),
    "\n",
    include_str!("../boot/src/kernel/vma_fork.hr")
);
const PAGER_HR: &str = include_str!("../boot/src/kernel/pager.hr");
const RENDEZVOUS_HR: &str = include_str!("../boot/src/kernel/rendezvous.hr");
const JOBS_HR: &str = include_str!("../boot/src/kernel/jobs.hr");
const SYSCALL_HR: &str = include_str!("../boot/src/kernel/syscall.hr");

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
    cook hr_buddy_alloc |d-_-b meta, d-_-b order| ~> d-_-b {uwu} cooked 1879048192 >_< {owo}
    cook hr_tlb_flush_range |d-_-b va, d-_-b sz| {uwu} {owo}
    cook hr_broadcast_tlb_flush || {uwu} {owo}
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
        if trimmed.starts_with("jailbreak") {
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

fn kernel_core_parts(extra: &[String]) -> String {
    let mut parts = vec![
        strip_tax_imports(CONSTANTS_HR),
        strip_tax_imports(NET_CONSTANTS_HR),
        strip_tax_imports(MEM_HR),
        strip_tax_imports(SYNC_HR),
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(IPC_PORT_HR),
        strip_tax_imports(FD_TABLE_HR),
        strip_tax_imports(USERSLICE_HR),
        strip_tax_imports(EXEC_HR),
        strip_tax_imports(INTERRUPT_ROUTE_HR),
        strip_tax_imports(PROCESS_HR),
        strip_tax_imports(SCHEDULER_HR),
        strip_tax_imports(EPOLL_HR),
        strip_tax_imports(IORING_HR),
        strip_tax_imports(VMO_HR),
        strip_tax_imports(PAGER_HR),
        strip_tax_imports(RENDEZVOUS_HR),
        strip_tax_imports(JOBS_HR),
        COMMON_PREAMBLE.to_string(),
        strip_tax_imports(SYSCALL_HR),
    ];
    parts.extend_from_slice(extra);
    parts.join("\n")
}

#[test]
fn test_microkernel_sys_irq_attach_and_delivery() {
    let src = kernel_core_parts(&[r#"
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<

        port_init // >_<
        irq_route_init // >_<
        proc_init // >_<
        scheduler_init_preemption 100 // >_<

        ~//~ Spawn Userspace Driver Process (PID 3) and grant explicit IRQ ACL
        fr d-_-b drv_pid ~> proc_create {{driver_net}} // >_<
        proc_grant_irq_priv drv_pid // >_<
        ngl drv_pid >_<

        ~//~ Driver process creates an IPC port and attaches to NIC IRQ 11
        fr d-_-b drv_port ~> port_create drv_pid // >_<
        ngl drv_port >_<

        fr d-_-b att_res ~> syscall_dispatch 75 / 11 / drv_port / 0 / 0 / 0 // >_<
        ngl att_res >_<

        ~//~ Before interrupt: pending count is 0
        fr d-_-b pre_cnt ~> irq_get_count 11 // >_<
        ngl pre_cnt >_<

        ~//~ Hardware interrupt fires from NIC (IRQ 11)
        fr d-_-b del_res ~> irq_deliver 11 // >_<
        ngl del_res >_<

        ~//~ After interrupt: pending count is 1
        fr d-_-b post_cnt ~> irq_get_count 11 // >_<
        ngl post_cnt >_<

        ~//~ Driver process calls SYS_IRQ_WAIT (76) to consume the interrupt event
        fr d-_-b wait_res ~> syscall_dispatch 76 / 11 / 0 / 0 / 0 / 0 // >_<
        ngl wait_res >_<

        ~//~ Driver acknowledges interrupt via SYS_IRQ_ACK (77)
        fr d-_-b ack_res ~> syscall_dispatch 77 / 11 / 0 / 0 / 0 / 0 // >_<
        ngl ack_res >_<
        "#
    .to_string()]);

    let out = run_hr(&src);
    assert_eq!(out, vec!["3", "1", "0", "0", "0", "1", "0", "0"]);
}

#[test]
fn test_microkernel_userspace_driver_isolation() {
    let src = kernel_core_parts(&[concat!(
        r#"
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<

        proc_init // >_<
        scheduler_init_preemption 100 // >_<
        fr d-_-b pid_net ~> proc_create {{net_drv}} // >_<
        fr d-_-b pid_blk ~> proc_create {{blk_drv}} // >_<
        fr d-_-b pid_hid ~> proc_create {{hid_drv}} // >_<
        fr d-_-b pid_gpu ~> proc_create {{gpu_drv}} // >_<

        ngl pid_net >_<
        ngl pid_blk >_<
        ngl pid_hid >_<
        ngl pid_gpu >_<

        ~//~ Verify each driver has its own unique PID
        ngl (pid_net "#,
        "!_=",
        r#" pid_blk) &&> (pid_blk "#,
        "!_=",
        r#" pid_hid) &&> (pid_hid "#,
        "!_=",
        r#" pid_gpu) >_<

        ~//~ Verify each driver process is in Ring 3 userspace state (PROC_STATE_RUNNING = 1)
        fr d-_-b st_net ~> proc_get_state pid_net // >_<
        fr d-_-b st_blk ~> proc_get_state pid_blk // >_<
        ngl st_net >_<
        ngl st_blk >_<
        "#
    )
    .to_string()]);

    let out = run_hr(&src);
    assert_eq!(out, vec!["3", "4", "5", "6", "love", "1", "1"]);
}

const HID_DRV_HR: &str = include_str!("../boot/src/userspace/drivers/hid_drv.hr");
const GPU_DRV_HR: &str = include_str!("../boot/src/userspace/drivers/gpu_drv.hr");

#[test]
fn test_microkernel_hid_driver_event_dispatch() {
    let src = kernel_core_parts(&[
        clean_driver_source(HID_DRV_HR),
        r#"
        port_init // >_<
        irq_route_init // >_<
        proc_init // >_<

        fr d-_-b drv_pid ~> proc_create {{hid_drv}} // >_<
        proc_grant_irq_priv drv_pid // >_<
        fr d-_-b drv_port ~> hid_drv_init drv_pid // >_<

        ~//~ Create subscriber client port (e.g. GUI compositor) & grant write right to hid_drv
        fr d-_-b client_pid ~> proc_create {{gui_compositor}} // >_<
        fr d-_-b client_port ~> port_create client_pid // >_<
        fr d-_-b client_cap ~> port_get_cap client_port // >_<
        fr d-_-b sub_cap ~> port_grant_rights client_port / client_pid / 0 / drv_pid / 2 // >_<

        ~//~ Subscribe client port to HID events
        fr d-_-b sub_res ~> hid_drv_subscribe client_port / sub_cap // >_<
        ngl sub_res >_<

        ~//~ Simulate keyboard scancode press (Key 'A' = 0x1E = 30)
        hr_write_gs_offset_u64 16 / drv_pid // >_<
        hr_io_write_u8 96 / 30 // >_<
        hid_drv_handle_keyboard_irq // >_<

        ~//~ Subscriber receives the dispatched InputEvent
        og d-_-b RECV_BUF ~> 8990000 >_<
        fr d-_-b sender ~> port_recv client_port / client_pid / client_cap / RECV_BUF / (RECV_BUF +_+ 4) / (RECV_BUF +_+ 8) / (RECV_BUF +_+ 12) / (RECV_BUF +_+ 16) // >_<

        fr d-_-b msg_type ~> hr_memory_read_u32 RECV_BUF // >_<
        fr d-_-b ev_type ~> hr_memory_read_u32 (RECV_BUF +_+ 4) // >_<
        fr d-_-b key_code ~> hr_memory_read_u32 (RECV_BUF +_+ 8) // >_<

        ngl msg_type >_<
        ngl ev_type >_<
        ngl key_code >_<
        "#.to_string()
    ]);

    let out = run_hr(&src);
    assert_eq!(out, vec!["0", "3", "1", "30"]);
}

#[test]
fn test_microkernel_gpu_driver_vmo_and_vblank() {
    let src = kernel_core_parts(&[
        clean_driver_source(GPU_DRV_HR),
        concat!(
            r#"
        port_init // >_<
        irq_route_init // >_<
        proc_init // >_<

        fr d-_-b drv_pid ~> proc_create {{gpu_drv}} // >_<
        proc_grant_irq_priv drv_pid // >_<
        fr d-_-b drv_port ~> gpu_drv_init drv_pid // >_<

        ~//~ Verify front and back buffer VMO IDs created
        fr d-_-b vmo_f ~> hr_memory_read_u32 (MEM_GPU_DRV_STATE +_+ 8) // >_<
        fr d-_-b vmo_b ~> hr_memory_read_u32 (MEM_GPU_DRV_STATE +_+ 12) // >_<
        ngl (vmo_f "#,
            "!_=",
            r#" 0) &&> (vmo_b "#,
            "!_=",
            r#" 0) >_<

        ~//~ Execute render command: fill rect
        gpu_drv_fill_rect 10 / 10 / 50 / 50 / 16711680 // >_<

        ~//~ Deliver VBLANK IRQ 16 and trigger page flip
        irq_deliver 16 // >_<
        fr d-_-b flip_res ~> gpu_drv_page_flip // >_<
        ngl flip_res >_<

        ~//~ Verify frames presented and vblank counts
        fr d-_-b frames ~> hr_memory_read_u32 (MEM_GPU_DRV_STATE +_+ 24) // >_<
        fr d-_-b vblanks ~> hr_memory_read_u32 (MEM_GPU_DRV_STATE +_+ 20) // >_<
        ngl frames >_<
        ngl vblanks >_<
        "#
        )
        .to_string(),
    ]);

    let out = run_hr(&src);
    assert_eq!(out, vec!["love", "0", "1", "1"]);
}

const USB_MSD_DRV_HR: &str = include_str!("../boot/src/userspace/drivers/usb_msd_drv.hr");

#[test]
fn test_microkernel_usb_msd_ipc_poll_and_gpu_state_isolation() {
    let src = kernel_core_parts(&[
        clean_driver_source(GPU_DRV_HR),
        clean_driver_source(USB_MSD_DRV_HR),
        concat!(r#"
        port_init // >_<
        irq_route_init // >_<
        proc_init // >_<

        ~//~ Initialize both GPU driver and USB Mass Storage daemon concurrently
        fr d-_-b gpu_pid ~> proc_create {{gpu_drv}} // >_<
        fr d-_-b usb_pid ~> proc_create {{usb_storage_srv}} // >_<
        fr d-_-b gpu_port ~> gpu_drv_init gpu_pid // >_<
        fr d-_-b usb_port ~> usb_msd_init usb_pid // >_<

        ~//~ Verify non-overlapping physical state addresses (MEM_GPU_DRV_STATE != MEM_USB_DRV_STATE)
        ngl (MEM_GPU_DRV_STATE "#, "!_=", r#" MEM_USB_DRV_STATE) >_<
        fr d-_-b gpu_saved_pid ~> hr_memory_read_u32 (MEM_GPU_DRV_STATE +_+ 4) // >_<
        fr d-_-b usb_saved_pid ~> hr_memory_read_u32 (MEM_USB_DRV_STATE +_+ 4) // >_<
        ngl (gpu_saved_pid "#, "=_=", r#" gpu_pid) &&> (usb_saved_pid "#, "=_=", r#" usb_pid) >_<

        ~//~ Spawn client process with its own reply IPC port and mutually attenuated write grants
        fr d-_-b cli_pid ~> proc_create {{explorer_cli}} // >_<
        fr d-_-b cli_port ~> port_create cli_pid // >_<
        proc_add_port cli_pid / cli_port // >_<
        fr d-_-b usb_cap ~> port_grant_rights usb_port / usb_pid / 0 / cli_pid / 2 // >_<
        port_grant_rights cli_port / cli_pid / 0 / usb_pid / 2 // >_<

        ~//~ Kernel address 9000000 is rejected (USB_RESP_ERROR = 351); mapped Ring-3 user VMA succeeds (350)
        fr d-_-b cli_slot ~> proc_alloc_pml4_slot cli_pid // >_<
        fr d-_-b cli_pml4 ~> MEM_USER_PML4_POOL +_+ (cli_slot *_* 4096) >_<
        hr_page_map cli_pml4 / USER_CODE_BASE / 1900019712 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<
        hr_page_map cli_pml4 / (USER_CODE_BASE +_+ 4096) / 1900023808 / PTE_USER_RW / MEM_BUDDY_METADATA // >_<
        vma_create cli_pid / USER_CODE_BASE / (USER_CODE_BASE +_+ 8192) / VMA_TYPE_DATA / (VMA_READ |> VMA_WRITE) / 0 // >_<
        hr_memory_write_u32 USER_CODE_BASE / 3735928559 // >_<
        port_send usb_port / cli_pid / usb_cap / USB_MSG_WRITE_SECTOR / 7 / USER_CODE_BASE / 0 / 0 // >_<

        ~//~ Pump USB Mass Storage microkernel service loop (usb_msd_poll)
        fr d-_-b poll_w ~> usb_msd_poll // >_<
        ngl poll_w >_<

        ~//~ Verify client received USB_RESP_OK (350) on its reply port
        fr d-_-b cli_cap ~> port_get_cap cli_port // >_<
        og d-_-b CLI_RECV_BUF ~> 9001000 >_<
        fr d-_-b srv_sender ~> port_recv cli_port / cli_pid / cli_cap / CLI_RECV_BUF / (CLI_RECV_BUF +_+ 4) / (CLI_RECV_BUF +_+ 8) / (CLI_RECV_BUF +_+ 12) / (CLI_RECV_BUF +_+ 16) // >_<
        ngl (srv_sender "#, "=_=", r#" usb_pid) >_<
        ngl (hr_memory_read_u32 CLI_RECV_BUF //) >_<

        ~//~ Send USB_MSG_READ_SECTOR (303) for LBA 7 into mapped Ring-3 buffer (USER_CODE_BASE + 4096)
        port_send usb_port / cli_pid / usb_cap / USB_MSG_READ_SECTOR / 7 / (USER_CODE_BASE +_+ 4096) / 0 / 0 // >_<
        fr d-_-b poll_r ~> usb_msd_poll // >_<
        ngl poll_r >_<
        ngl ((hr_memory_read_u32 (USER_CODE_BASE +_+ 4096) //) "#, "=_=", r#" 3735928559) >_<
        ngl ((hr_memory_read_u32 MEM_USB_CBW_BUF //) "#, "=_=", r#" USB_CBW_SIGNATURE) >_<
        ngl ((hr_memory_read_u32 MEM_USB_CSW_BUF //) "#, "=_=", r#" USB_CSW_SIGNATURE) >_<
        "#)
        .to_string(),
    ]);
    let out = run_hr(&src);
    assert_eq!(
        out,
        vec!["love", "love", "0", "love", "350", "0", "love", "love", "love"]
    );
}

const VIRTIO_RING_HR: &str = include_str!("../boot/src/drivers/virtio_ring.hr");
const VIRTIO_NET_HR: &str = include_str!("../boot/src/drivers/virtio_net.hr");

#[test]
fn test_s11_6_cap_revoke_clock_reclaim_vmo_and_virtio_net() {
    let parts = [
        strip_tax_imports(CONSTANTS_HR),
        strip_tax_imports(NET_CONSTANTS_HR),
        strip_tax_imports(MEM_HR),
        strip_tax_imports(SYNC_HR),
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(IPC_PORT_HR),
        strip_tax_imports(FD_TABLE_HR),
        strip_tax_imports(USERSLICE_HR),
        strip_tax_imports(EXEC_HR),
        strip_tax_imports(INTERRUPT_ROUTE_HR),
        strip_tax_imports(PROCESS_HR),
        strip_tax_imports(SCHEDULER_HR),
        strip_tax_imports(EPOLL_HR),
        strip_tax_imports(IORING_HR),
        strip_tax_imports(VMO_HR),
        strip_tax_imports(PAGER_HR),
        strip_tax_imports(RENDEZVOUS_HR),
        strip_tax_imports(JOBS_HR),
        strip_tax_imports(VIRTIO_RING_HR),
        strip_tax_imports(VIRTIO_NET_HR),
        COMMON_PREAMBLE.to_string(),
        strip_tax_imports(SYSCALL_HR),
        r#"
        port_init // >_<
        irq_route_init // >_<
        proc_init // >_<

        ~//~ 1. Verify cap_revoke_by_pid revokes ALL capabilities owned by a PID
        fr d-_-b srv_pid ~> proc_create {{srv}} // >_<
        fr d-_-b cli_pid ~> proc_create {{cli}} // >_<
        fr d-_-b p1 ~> port_create srv_pid // >_<
        fr d-_-b p2 ~> port_create srv_pid // >_<
        port_grant_badged p1 / srv_pid / cli_pid / RIGHT_ALL / 101 // >_<
        port_grant_badged p2 / srv_pid / cli_pid / RIGHT_ALL / 202 // >_<
        cap_revoke_by_pid cli_pid // >_<
        fr d-_-b flag0 ~> hr_memory_read_u32 (MEM_CAP_TABLE +_+ CAP_OFF_FLAGS) // >_<
        fr d-_-b flag1 ~> hr_memory_read_u32 (MEM_CAP_TABLE +_+ CAP_ENTRY_SIZE +_+ CAP_OFF_FLAGS) // >_<
        ngl flag0 >_<
        ngl flag1 >_<

        ~//~ 2. Verify mem_reclaim_scan_clock terminates cleanly when max_pages_to_free is reached
        hr_memory_write_u32 MEM_CLOCK_HAND_AGE / 0 // >_<
        hr_memory_write_u32 MEM_CLOCK_HAND_RECL / 0 // >_<
        hr_memory_write_u32 (MEM_PFNDB_BASE +_+ PFN_OFF_FLAGS) / PFN_INACTIVE // >_<
        hr_memory_write_u32 (MEM_PFNDB_BASE +_+ PFN_OFF_AGE) / RECLAIM_AGE_LIMIT // >_<
        hr_memory_write_u32 (MEM_PFNDB_BASE +_+ PFN_OFF_RMAP_HEAD) / RMAP_NONE // >_<
        fr d-_-b reclaimed ~> mem_reclaim_scan_clock 1 // >_<
        ngl reclaimed >_<

        ~//~ 3. Verify vmo_create_obj picks first free slot (vmo_id = 1) and zeroes allocated page
        hr_memory_write_u64 1879048192 / 3735928559 // >_<
        hr_memory_write_u64 (1879048192 +_+ 4088) / 3735928559 // >_<
        fr d-_-b vmo_id ~> vmo_create_obj srv_pid / 4096 / 3 // >_<
        ngl vmo_id >_<
        ngl (hr_memory_read_u64 1879048192 //) >_<
        ngl (hr_memory_read_u64 (1879048192 +_+ 4088) //) >_<

        ~//~ 4. Verify virtio_net_send_packet and virtio_net_receive_packet accept positive-length packets
        virtio_net_init 268435456 // >_<
        hr_memory_write_u8 9100000 / 65 // >_<
        hr_memory_write_u8 9100001 / 66 // >_<
        hr_memory_write_u8 9100002 / 67 // >_<
        hr_memory_write_u8 9100003 / 68 // >_<
        fr d-_-b tx_len ~> virtio_net_send_packet 9100000 / 4 // >_<
        ngl tx_len >_<

        hr_memory_write_u8 (MEM_VIRTIO_NET_RX_BUFS +_+ VIRTIO_NET_HDR_SIZE) / 90 // >_<
        hr_memory_write_u8 (MEM_VIRTIO_NET_RX_BUFS +_+ VIRTIO_NET_HDR_SIZE +_+ 1) / 91 // >_<
        hr_memory_write_u32 (MEM_VIRTIO_NET_RX_USED +_+ 4) / 0 // >_<
        hr_memory_write_u32 (MEM_VIRTIO_NET_RX_USED +_+ 8) / 14 // >_<
        hr_memory_write_u16 (MEM_VIRTIO_NET_RX_USED +_+ 2) / 1 // >_<
        fr d-_-b rx_len ~> virtio_net_receive_packet 9100100 // >_<
        ngl rx_len >_<
        ngl (hr_memory_read_u8 9100100 //) >_<
        "#
        .to_string(),
    ];
    let src = parts.join("\n");

    let out = run_hr(&src);
    assert_eq!(out, vec!["0", "0", "1", "1", "0", "0", "4", "2", "90"]);
}

const ACPI_HR: &str = include_str!("../boot/src/kernel/acpi.hr");

#[test]
fn test_s15_1_acpi_madt_mcfg_and_dynamic_fb_mode() {
    let parts = [
        strip_tax_imports(CONSTANTS_HR),
        strip_tax_imports(ACPI_HR),
        r#"
        ~//~ 1. Verify acpi_checksum_valid on valid and corrupted byte ranges
        hr_memory_write_u8 9200000 / 10 // >_<
        hr_memory_write_u8 9200001 / 20 // >_<
        hr_memory_write_u8 9200002 / 30 // >_<
        hr_memory_write_u8 9200003 / 196 // >_<
        ngl (acpi_checksum_valid 9200000 / 4 //) >_<

        hr_memory_write_u8 9200003 / 197 // >_<
        ngl (acpi_checksum_valid 9200000 / 4 //) >_<

        ~//~ 2. Build synthetic MADT at 9201000: 4 enabled CPUs + IOAPIC 0xFEC00000 + LAPIC 0xFEE00000
        hr_memory_write_u32 9201000 / 1128878145 // >_<
        hr_memory_write_u32 9201004 / 88 // >_<
        hr_memory_write_u32 9201036 / 4276092928 // >_<

        ~//~ CPU 0..3 (APIC IDs 0, 2, 4, 6, flags=1)
        hr_memory_write_u8 9201044 / 0 // >_<
        hr_memory_write_u8 9201045 / 8 // >_<
        hr_memory_write_u8 9201046 / 0 // >_<
        hr_memory_write_u8 9201047 / 0 // >_<
        hr_memory_write_u32 9201048 / 1 // >_<
        hr_memory_write_u8 9201052 / 0 // >_<
        hr_memory_write_u8 9201053 / 8 // >_<
        hr_memory_write_u8 9201054 / 1 // >_<
        hr_memory_write_u8 9201055 / 2 // >_<
        hr_memory_write_u32 9201056 / 1 // >_<
        hr_memory_write_u8 9201060 / 0 // >_<
        hr_memory_write_u8 9201061 / 8 // >_<
        hr_memory_write_u8 9201062 / 2 // >_<
        hr_memory_write_u8 9201063 / 4 // >_<
        hr_memory_write_u32 9201064 / 1 // >_<
        hr_memory_write_u8 9201068 / 0 // >_<
        hr_memory_write_u8 9201069 / 8 // >_<
        hr_memory_write_u8 9201070 / 3 // >_<
        hr_memory_write_u8 9201071 / 6 // >_<
        hr_memory_write_u32 9201072 / 1 // >_<
        ~//~ IOAPIC entry (type=1, len=12, addr=0xFEC00000 = 4273995776)
        hr_memory_write_u8 9201076 / 1 // >_<
        hr_memory_write_u8 9201077 / 12 // >_<
        hr_memory_write_u8 9201078 / 1 // >_<
        hr_memory_write_u8 9201079 / 0 // >_<
        hr_memory_write_u32 9201080 / 4273995776 // >_<
        hr_memory_write_u32 9201084 / 0 // >_<
        fr d-_-b cpus ~> acpi_parse_madt 9201000 / MEM_ACPI_STATE // >_<
        ngl cpus >_<
        ngl (hr_memory_read_u32 (MEM_ACPI_STATE +_+ 0) //) >_<
        ngl (hr_memory_read_u32 (MEM_ACPI_STATE +_+ 4) //) >_<
        ngl (hr_memory_read_u32 (MEM_ACPI_STATE +_+ 8) //) >_<
        ngl (hr_memory_read_u8 (MEM_ACPI_STATE +_+ 24) //) >_<
        ngl (hr_memory_read_u8 (MEM_ACPI_STATE +_+ 27) //) >_<
        ~//~ 3. Build synthetic MCFG at 9202000: ECAM base 0xE0000000 = 3758096384
        hr_memory_write_u32 9202000 / 1195787085 // >_<
        hr_memory_write_u32 9202004 / 60 // >_<
        hr_memory_write_u64 9202044 / 3758096384 // >_<
        fr d-_-b ecam ~> acpi_parse_mcfg 9202000 / MEM_ACPI_STATE // >_<
        ngl ecam >_<
        ngl (hr_memory_read_u64 (MEM_ACPI_STATE +_+ 16) //) >_<
        ~//~ 4. Build ACPI 1.0 RSDP at 0xE0000 (917504) & 44-byte RSDT at 9200500 pointing to MADT + MCFG
        hr_memory_write_u32 917504 / 541348690 // >_<
        hr_memory_write_u32 917508 / 542266448 // >_<
        hr_memory_write_u8 917512 / 126 // >_<
        hr_memory_write_u8 917519 / 0 // >_<
        hr_memory_write_u32 917520 / 9200500 // >_<
        hr_memory_write_u32 9200500 / 1413763922 // >_<
        hr_memory_write_u32 9200504 / 44 // >_<
        hr_memory_write_u8 9200509 / 249 // >_<
        hr_memory_write_u32 9200536 / 9201000 // >_<
        hr_memory_write_u32 9200540 / 9202000 // >_<
        ngl (acpi_checksum_valid 9200500 / 44 //) >_<
        hr_memory_write_u32 (MEM_ACPI_STATE +_+ 8) / 0 // >_<
        hr_memory_write_u64 (MEM_ACPI_STATE +_+ 16) / 0 // >_<
        fr d-_-b rsdp ~> acpi_find_rsdp 917488 / 64 // >_<
        ngl rsdp >_<
        fr d-_-b tbls ~> acpi_parse_rsdt_xsdt rsdp / MEM_ACPI_STATE // >_<
        ngl tbls >_<
        ngl (hr_memory_read_u32 (MEM_ACPI_STATE +_+ 8) //) >_<
        ngl (hr_memory_read_u64 (MEM_ACPI_STATE +_+ 16) //) >_<
        ~//~ 5. Verify dynamic framebuffer mode configuration
        ngl (hr_fb_set_mode 1920 / 1080 / 7680 / 32 //) >_<
        ngl (hr_fb_width //) >_<
        ngl (hr_fb_height //) >_<
        ngl (hr_fb_pitch //) >_<
        "#
        .to_string(),
    ];
    let src = parts.join("\n");
    let out = run_hr(&src);
    assert_eq!(
        out,
        vec![
            "1",
            "0",
            "4",
            "4276092928",
            "4273995776",
            "4",
            "0",
            "6",
            "3758096384",
            "3758096384",
            "1",
            "917504",
            "2",
            "4",
            "3758096384",
            "0",
            "1920",
            "1080",
            "7680",
        ]
    );
}

const SMP_HR: &str = include_str!("../boot/src/kernel/smp.hr");

#[test]
fn test_s15_4_smp_ap_bringup_and_runqueue_load_balancing() {
    let parts = [
        strip_tax_imports(CONSTANTS_HR),
        strip_tax_imports(NET_CONSTANTS_HR),
        strip_tax_imports(MEM_HR),
        strip_tax_imports(SYNC_HR),
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(IPC_PORT_HR),
        strip_tax_imports(FD_TABLE_HR),
        strip_tax_imports(USERSLICE_HR),
        strip_tax_imports(EXEC_HR),
        strip_tax_imports(INTERRUPT_ROUTE_HR),
        strip_tax_imports(PROCESS_HR),
        strip_tax_imports(SMP_HR),
        strip_tax_imports(SCHEDULER_HR),
        COMMON_PREAMBLE.to_string(),
        r#"
        ~//~ 1. Configure 4 CPUs (BSP 0 + APs 1..3)
        hr_memory_write_u32 MEM_CPU_COUNT / 4 // >_<
        hr_memory_write_u32 (MEM_CPU_LOCAL_TABLE +_+ 0) / 0 // >_<
        hr_memory_write_u32 (MEM_CPU_LOCAL_TABLE +_+ 8) / 1 // >_<
        hr_memory_write_u32 (MEM_CPU_LOCAL_TABLE +_+ 12) / 1 // >_<
        ngl (smp_ap_entry 0 //) >_<
        ngl (smp_ap_entry 16 //) >_<
        fr d-_-b ap1_base ~> MEM_CPU_LOCAL_TABLE +_+ (1 *_* CPU_LOCAL_ENTRY_SIZE) >_<
        fr d-_-b ap2_base ~> MEM_CPU_LOCAL_TABLE +_+ (2 *_* CPU_LOCAL_ENTRY_SIZE) >_<
        fr d-_-b ap3_base ~> MEM_CPU_LOCAL_TABLE +_+ (3 *_* CPU_LOCAL_ENTRY_SIZE) >_<
        hr_memory_write_u32 (ap1_base +_+ 44) / 1 // >_<
        hr_memory_write_u32 (ap2_base +_+ 44) / 1 // >_<
        hr_memory_write_u32 (ap3_base +_+ 44) / 1 // >_<
        fr d-_-b tf1_base ~> MEM_TRAPFRAME_TABLE +_+ TRAPFRAME_SIZE >_<
        hr_memory_write_u64 (tf1_base +_+ TF_OFF_RIP) / 4198400 // >_<
        hr_memory_write_u64 (tf1_base +_+ TF_OFF_RSP) / 8384512 // >_<
        hr_memory_write_u64 (tf1_base +_+ TF_OFF_RDI) / 42 // >_<
        ~//~ 2. Bring APs 1..3 online via smp_ap_entry, smp_boot_ap, and smp_boot_all_aps
        ngl (smp_ap_entry 1 //) >_<
        ngl (smp_ap_entry 2 //) >_<
        ngl (smp_ap_entry 3 //) >_<
        ngl (hr_memory_read_u32 (ap1_base +_+ 40) //) >_<
        ngl (hr_memory_read_u32 (ap2_base +_+ 40) //) >_<
        ngl (hr_memory_read_u32 (ap3_base +_+ 40) //) >_<
        ngl (hr_memory_read_u32 (ap1_base +_+ 16) //) >_<
        ngl (hr_memory_read_u64 (tf1_base +_+ TF_OFF_TOTAL_RUN) //) >_<
        ngl (hr_memory_read_u64 (tf1_base +_+ TF_OFF_RIP) //) >_<
        ngl (hr_memory_read_u64 8384512 //) >_<
        ngl (smp_boot_ap 0 / 0 //) >_<
        ngl (smp_boot_ap 1 / 2 //) >_<
        hr_memory_write_u32 (MEM_PERCPU_BASE +_+ (2 *_* CPU_LOCAL_ENTRY_SIZE) +_+ 4) / 4 // >_<
        hr_memory_write_u32 (MEM_PERCPU_BASE +_+ (3 *_* CPU_LOCAL_ENTRY_SIZE) +_+ 4) / 6 // >_<
        ngl (smp_boot_all_aps //) >_<
        ngl (hr_memory_read_u32 (ap1_base +_+ 12) //) >_<
        ngl (hr_memory_read_u32 (ap2_base +_+ 12) //) >_<
        ngl (hr_memory_read_u32 (ap3_base +_+ 12) //) >_<
        ~//~ 3. Set per-CPU runqueue loads: CPU 0 = 5, CPU 1 = 3, CPU 2 = 1, CPU 3 = 3
        hr_memory_write_u32 (MEM_CPU_LOCAL_TABLE +_+ 32) / 5 // >_<
        hr_memory_write_u32 (ap1_base +_+ 32) / 3 // >_<
        hr_memory_write_u32 (ap2_base +_+ 32) / 1 // >_<
        hr_memory_write_u32 (ap3_base +_+ 32) / 3 // >_<
        fr d-_-b mig1 ~> smp_balance_runqueues // >_<
        ngl mig1 >_<
        ngl (hr_memory_read_u32 (MEM_CPU_LOCAL_TABLE +_+ 32) //) >_<
        ngl (hr_memory_read_u32 (ap2_base +_+ 32) //) >_<
        fr d-_-b mig2 ~> scheduler_rebalance_smp // >_<
        ngl mig2 >_<
        ngl (hr_memory_read_u32 (MEM_CPU_LOCAL_TABLE +_+ 32) //) >_<
        ngl (hr_memory_read_u32 (ap2_base +_+ 32) //) >_<
        ngl (smp_balance_runqueues //) >_<
        "#
        .to_string(),
    ];
    let src = parts.join("\n");
    let out = run_hr(&src);
    assert_eq!(
        out,
        vec![
            "-1", "-1", "1", "1", "1", "1", "1", "1", "1", "3", "4198412", "142", "-1", "1", "3",
            "1", "1", "1", "2", "4", "2", "2", "3", "3", "-1",
        ]
    );
}

const NVME_HR: &str = include_str!("../boot/src/drivers/nvme.hr");
const XHCI_HR: &str = include_str!("../boot/src/drivers/xhci.hr");
const VIRTIO_SND_HR: &str = include_str!("../boot/src/drivers/virtio_snd.hr");
const PCI_HR: &str = include_str!("../boot/src/drivers/pci.hr");

#[test]
fn test_s15_9_nvme_pcie_queues_and_xhci_usb3_hid_driver() {
    let parts = [
        strip_tax_imports(CONSTANTS_HR),
        strip_tax_imports(NET_CONSTANTS_HR),
        strip_tax_imports(MEM_HR),
        strip_tax_imports(PCI_HR),
        strip_tax_imports(VIRTIO_RING_HR),
        strip_tax_imports(VIRTIO_SND_HR),
        strip_tax_imports(NVME_HR),
        strip_tax_imports(XHCI_HR),
        COMMON_PREAMBLE.to_string(),
        r#"
        ~//~ 0. Probe PCI Class 0x010802 (NVMe) and 0x0C0330 (xHCI) via ECAM
        jk SerialPort serial ~> SerialPort {| data_port: 1016, lsr_port: 1021 |} >_<
        pci_mcfg_init 0 // >_<
        fr d-_-b nvme_ecam ~> pci_get_ecam_addr 0 / 4 / 0 / 0 // >_<
        hr_memory_write_u32 (nvme_ecam +_+ 8) / 17302017 // >_<
        hr_memory_write_u32 (nvme_ecam +_+ 16) / 9300000 // >_<
        fr d-_-b xhci_ecam ~> pci_get_ecam_addr 0 / 5 / 0 / 0 // >_<
        hr_memory_write_u32 (xhci_ecam +_+ 8) / 201535489 // >_<
        hr_memory_write_u32 (xhci_ecam +_+ 16) / 9400000 // >_<
        fr d-_-b disc_nvme_bar0 ~> pci_find_nvme serial // >_<
        fr d-_-b disc_xhci_bar0 ~> pci_find_xhci serial // >_<
        ngl disc_nvme_bar0 >_<
        ngl disc_xhci_bar0 >_<
        ~//~ 1. Reject I/O submission before nvme_init (-1), unaligned queues (-22), and initialize 4K-aligned NVMe 1.4 queues
        ngl (nvme_read_sector 9305000 / 42 / 9306000 //) >_<
        ngl (nvme_init disc_nvme_bar0 / 9306112 / 9310208 / 9314304 / 9318400 / 9305000 //) >_<
        ngl (hr_memory_read_u32 (9300000 +_+ NVME_REG_CC) //) >_<
        ngl (hr_memory_read_u32 (9300000 +_+ NVME_REG_CSTS) //) >_<
        ngl (hr_memory_read_u32 (9300000 +_+ NVME_REG_AQA) //) >_<
        ngl (hr_memory_read_u64 (9300000 +_+ NVME_REG_ASQ) //) >_<
        ngl (hr_memory_read_u64 (9300000 +_+ NVME_REG_ACQ) //) >_<
        ~//~ 3. Populate 0xCAFEBABE_DEADBEEF in write_buf (9330688) and submit NVMe Write Sector (LBA 42, opcode 1)
        hr_memory_write_u32 (9330688 +_+ 0) / 3735928559 // >_<
        hr_memory_write_u32 (9330688 +_+ 4) / 3405691582 // >_<
        hr_memory_write_u32 (9330688 +_+ 508) / 305419896 // >_<
        ngl (nvme_write_sector 9305000 / 42 / 9330688 //) >_<
        ngl (hr_memory_read_u32 (9314304 +_+ 0) //) >_<
        ngl (hr_memory_read_u32 (9314304 +_+ 4) //) >_<
        ngl (hr_memory_read_u64 (9314304 +_+ 24) //) >_<
        ngl (hr_memory_read_u32 (9314304 +_+ 40) //) >_<
        ngl (hr_memory_read_u32 (9314304 +_+ 48) //) >_<
        ngl (hr_memory_read_u32 (9300000 +_+ NVME_REG_SQ1TDBL) //) >_<
        ngl (hr_memory_read_u32 (9318400 +_+ 12) //) >_<
        ngl (hr_memory_read_u32 (9300000 +_+ NVME_REG_CQ1HDBL) //) >_<
        ~//~ 4. Submit NVMe Read Sector (LBA 42, opcode 2) into zeroed read_buf (9326592) and verify DMA payload + CQE
        ngl (nvme_read_sector 9305000 / 42 / 9326592 //) >_<
        ngl (hr_memory_read_u32 (9314368 +_+ 0) //) >_<
        ngl (hr_memory_read_u32 (9314368 +_+ 4) //) >_<
        ngl (hr_memory_read_u64 (9314368 +_+ 24) //) >_<
        ngl (hr_memory_read_u32 (9314368 +_+ 40) //) >_<
        ngl (hr_memory_read_u32 (9314368 +_+ 48) //) >_<
        ngl (hr_memory_read_u32 (9300000 +_+ NVME_REG_SQ1TDBL) //) >_<
        ngl (hr_memory_read_u32 (9318416 +_+ 12) //) >_<
        ngl (hr_memory_read_u32 (9300000 +_+ NVME_REG_CQ1HDBL) //) >_<
        ngl (hr_memory_read_u32 (9326592 +_+ 0) //) >_<
        ngl (hr_memory_read_u32 (9326592 +_+ 4) //) >_<
        ngl (hr_memory_read_u32 (9326592 +_+ 508) //) >_<
        ngl (hr_memory_read_u32 (9305000 +_+ NVME_OFF_SECTORS_READ) //) >_<
        ngl (hr_memory_read_u32 (9305000 +_+ NVME_OFF_SECTORS_WRITTEN) //) >_<
        ~//~ 4b & 4c. Verify CQE error status rejection (-2) and CQE phase polling timeout (-3)
        hr_memory_write_u32 (9318432 +_+ 12) / 196608 // >_<
        ngl (nvme_read_sector 9305000 / 42 / 9326592 //) >_<
        hr_memory_write_u32 (9318432 +_+ 12) / 0 // >_<
        hr_memory_write_u32 (9300000 +_+ NVME_REG_CC) / 0 // >_<
        ngl (nvme_read_sector 9305000 / 42 / 9326592 //) >_<
        hr_memory_write_u32 (9300000 +_+ NVME_REG_CC) / NVME_CC_ENABLE_DEFAULT // >_<
        ~//~ 5 & 6. Initialize 4K-aligned xHCI USB 3.0 Host Controller and enable USB device slot 1
        ngl (xhci_init 9400000 / 9404416 / 9408512 / 9412608 / 9420800 //) >_<
        ngl (hr_memory_read_u32 (9400032 +_+ XHCI_OP_USBCMD) //) >_<
        ngl (hr_memory_read_u32 (9400032 +_+ XHCI_OP_USBSTS) //) >_<
        ngl (hr_memory_read_u64 (9400032 +_+ XHCI_OP_CRCR) //) >_<
        ngl (hr_memory_read_u64 (9400032 +_+ XHCI_OP_DCBAAP) //) >_<
        ngl (hr_memory_read_u32 (9400032 +_+ XHCI_OP_CONFIG) //) >_<
        ngl (xhci_enable_slot 9420800 //) >_<
        ngl (hr_memory_read_u32 (9408512 +_+ 12) //) >_<
        ngl (hr_memory_read_u32 (9420800 +_+ XHCI_OFF_CMD_ENQ_IDX) //) >_<
        ngl (hr_memory_read_u32 (9420800 +_+ XHCI_OFF_ACTIVE_SLOTS) //) >_<
        ~//~ 7. Poll empty xHCI Event Ring (returns 0), then populate HID report TRB (cycle=1)
        ngl (xhci_poll_hid_event 9420800 / 9424896 //) >_<
        hr_memory_write_u32 (9412608 +_+ 0) / 262146 // >_<
        hr_memory_write_u32 (9412608 +_+ 4) / 7680 // >_<
        hr_memory_write_u32 (9412608 +_+ 12) / 32769 // >_<
        ngl (xhci_poll_hid_event 9420800 / 9424896 //) >_<
        ngl (hr_memory_read_u32 (9424896 +_+ 0) //) >_<
        ngl (hr_memory_read_u32 (9424896 +_+ 4) //) >_<
        ngl (hr_memory_read_u32 (9412608 +_+ 12) //) >_<
        ngl (hr_memory_read_u32 (9420800 +_+ XHCI_OFF_EVT_DEQ_IDX) //) >_<
        ngl (hr_memory_read_u32 (9420800 +_+ XHCI_OFF_HID_POLLED) //) >_<
        ngl (xhci_poll_hid_event 9420800 / 9424896 //) >_<
        ~//~ 8. Initialize VirtIO-SND and synthesize 440 Hz PCM S16LE tone (2 ms = 96 frames, vol = 128)
        ngl (virtio_snd_init 3000000 / 2 //) >_<
        ngl (virtio_snd_pcm_write_tone 0 / 440 / 2 / 128 //) >_<
        ngl (hr_memory_read_u16 11899000 //) >_<
        ngl (hr_memory_read_u16 11899216 //) >_<
        ngl (hr_memory_read_u32 (MEM_VIRTIO_SND_STATE +_+ 24) //) >_<
        ngl (hr_memory_read_u32 (MEM_VIRTIO_SND_STATE +_+ 28) //) >_<
        ~//~ 9. PCIe MSI (0x05 at 0x40) & MSI-X (0x11 at 0x60) Capability Traversal & LAPIC Routing
        hr_memory_write_u32 (nvme_ecam +_+ 4) / 1048576 // >_<
        hr_memory_write_u32 (nvme_ecam +_+ 52) / 64 // >_<
        hr_memory_write_u32 (nvme_ecam +_+ 64) / 8413189 // >_<
        hr_memory_write_u32 (nvme_ecam +_+ 20) / 9406000 // >_<
        hr_memory_write_u32 (nvme_ecam +_+ 96) / 196625 // >_<
        hr_memory_write_u32 (nvme_ecam +_+ 100) / 1 // >_<
        ngl (pci_enable_msi 0 / 4 / 0 / 69 / 2 //) >_<
        ngl (hr_memory_read_u32 (nvme_ecam +_+ 68) //) >_<
        ngl (hr_memory_read_u32 (nvme_ecam +_+ 76) //) >_<
        ngl (((hr_memory_read_u32 (nvme_ecam +_+ 64) //) <>> 16) &> 65535) >_<
        ngl (pci_enable_msix 0 / 4 / 0 / 9406000 / 0 / 70 / 3 //) >_<
        ngl (hr_memory_read_u32 (9406000 +_+ 0) //) >_<
        ngl (hr_memory_read_u32 (9406000 +_+ 8) //) >_<
        ngl (((hr_memory_read_u32 (nvme_ecam +_+ 96) //) <>> 16) &> 65535) >_<
        "#
        .to_string(),
    ];
    let src = parts.join("\n");
    let out = run_hr(&src);
    let expected: Vec<&str> = [
        "9300000 9400000 -1 0 4587521 1 2031647 9306112 9310208",
        "1 65537 1 9330688 42 0 1 65537 1",
        "2 131074 1 9326592 42 0 2 65538 2 3735928559 3405691582 305419896 1 1",
        "-2 -3 0 5 0 9408513 9404416 32 1 9217 1 1",
        "0 1 262146 7680 32769 1 1 0",
        "1 96 10240 55296 96 440",
        "64 4276101120 69 129 96 4276105216 70 32771",
    ]
    .iter()
    .flat_map(|s| s.split_whitespace())
    .collect();
    assert_eq!(out, expected);
}

#[path = "submodules/h3_memory_map_verifier.rs"]
mod h3_memory_map_verifier;

#[test]
fn test_h3_pfndb_refcount_net_rx_zero_physical_collisions_and_bulk_init() {
    h3_memory_map_verifier::assert_all_hr_regions_zero_overlaps();
    let mem_hr = include_str!("../boot/src/kernel/mem.hr");
    assert!(
        mem_hr.contains("hr_memset MEM_PFNDB_BASE")
            && mem_hr.contains("hr_memcpy (MEM_PFNDB_BASE +_+ pfn_filled) / MEM_PFNDB_BASE")
            && mem_hr.contains("hr_memset MEM_RMAP_POOL"),
        "pfndb_init must initialize PFNDB and RMAP via bulk hr_memset/hr_memcpy"
    );
}

const USERMODE_HR: &str = include_str!("../boot/src/kernel/usermode.hr");

#[path = "submodules/microkernel_driver_tests_p2.rs"]
mod microkernel_driver_tests_p2;

#[path = "submodules/microkernel_r4_security_tests.rs"]
mod microkernel_r4_security_tests;
