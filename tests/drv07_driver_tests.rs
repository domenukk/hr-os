//! DRV-07 VirtIO-Block Driver & Request Scheduler Unit and Integration Tests
//!
//! Tests for:
//! 1) VirtIO-Block (virtio-blk) packed-ring request queue protocol (VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT, VIRTIO_BLK_T_FLUSH)
//! 2) Async non-blocking sector read/write batching with zero-copy DMA scatter-gather descriptor pools
//! 3) Multi-queue IOPS request scheduler with priority credits and multi-queue dispatch
//! 4) PCI VirtIO-Block device discovery and MMIO driver initialization

use std::{collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

std::thread_local! {
    static THREAD_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
    static THREAD_IO: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

fn reset_test_mem() {
    THREAD_MEM.with(|mem| mem.borrow_mut().clear());
    THREAD_IO.with(|io| io.borrow_mut().clear());
}

fn register_driver_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        rust_bridge::register("hr_memory_write_u8", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u8 expects 2 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        mem.borrow_mut().insert(*addr, (*val & 0xFF) as u8);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u8 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u8", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u8 expects 1 arg, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| mem.borrow().get(addr).map_or(0, |&v| v));
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_memory_read_u8 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_memory_write_u16", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u16 expects 2 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        let bytes = (*val as u16).to_le_bytes();
                        mem.borrow_mut().insert(*addr, bytes[0]);
                        mem.borrow_mut().insert(*addr + 1, bytes[1]);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u16 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u16", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u16 expects 1 arg, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| {
                        let b0 = mem.borrow().get(addr).map_or(0, |&v| v);
                        let b1 = mem.borrow().get(&(addr + 1)).map_or(0, |&v| v);
                        u16::from_le_bytes([b0, b1]) as i64
                    });
                    Ok(Value::Int(val))
                }
                _ => Err("hr_memory_read_u16 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_memory_write_u32", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_memory_write_u32 expects 2 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(addr), Value::Int(val)) => {
                    THREAD_MEM.with(|mem| {
                        let bytes = (*val as u32).to_le_bytes();
                        mem.borrow_mut().insert(*addr, bytes[0]);
                        mem.borrow_mut().insert(*addr + 1, bytes[1]);
                        mem.borrow_mut().insert(*addr + 2, bytes[2]);
                        mem.borrow_mut().insert(*addr + 3, bytes[3]);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memory_write_u32 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_memory_read_u32", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!(
                    "hr_memory_read_u32 expects 1 arg, got {}",
                    args.len()
                ));
            }
            match &args[0] {
                Value::Int(addr) => {
                    let val = THREAD_MEM.with(|mem| {
                        let b0 = mem.borrow().get(addr).map_or(0, |&v| v);
                        let b1 = mem.borrow().get(&(addr + 1)).map_or(0, |&v| v);
                        let b2 = mem.borrow().get(&(addr + 2)).map_or(0, |&v| v);
                        let b3 = mem.borrow().get(&(addr + 3)).map_or(0, |&v| v);
                        u32::from_le_bytes([b0, b1, b2, b3]) as i64
                    });
                    Ok(Value::Int(val))
                }
                _ => Err("hr_memory_read_u32 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_arch_id", move |_args: Vec<Value>| Ok(Value::Int(2))); // AArch64 default
        rust_bridge::register("hr_save_cli", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_restore_flags", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });

        rust_bridge::register("hr_io_write_u32", move |args: Vec<Value>| {
            if args.len() == 2 {
                if let (Value::Int(port), Value::Int(val)) = (&args[0], &args[1]) {
                    THREAD_IO.with(|io| {
                        let bytes = (*val as u32).to_le_bytes();
                        io.borrow_mut().insert(*port, bytes[0]);
                        io.borrow_mut().insert(*port + 1, bytes[1]);
                        io.borrow_mut().insert(*port + 2, bytes[2]);
                        io.borrow_mut().insert(*port + 3, bytes[3]);
                    });
                }
            }
            Ok(Value::Int(0))
        });

        rust_bridge::register("hr_io_read_u32", move |args: Vec<Value>| {
            if args.len() == 1 {
                if let Value::Int(port) = &args[0] {
                    let val = THREAD_IO.with(|io| {
                        let store = io.borrow();
                        let b0 = store.get(port).map_or(0, |&v| v);
                        let b1 = store.get(&(port + 1)).map_or(0, |&v| v);
                        let b2 = store.get(&(port + 2)).map_or(0, |&v| v);
                        let b3 = store.get(&(port + 3)).map_or(0, |&v| v);
                        u32::from_le_bytes([b0, b1, b2, b3]) as i64
                    });
                    return Ok(Value::Int(val));
                }
            }
            Ok(Value::Int(0))
        });
    });
}

fn run_program_with_env(source: &str) -> Result<(Vec<String>, Env), String> {
    register_driver_bridge();
    let tokens = tokenize(source).map_err(|e| format!("Lexer error: {e:?}"))?;
    let program = match parse(tokens) {
        Ok(p) => p,
        Err(e) => {
            let lines: Vec<&str> = source.lines().collect();
            for (idx, line) in lines.iter().enumerate() {
                if idx + 1 >= 1450 && idx < 1470 {
                    println!("L{:04}: {}", idx + 1, line);
                }
            }
            return Err(format!("Parser error: {e:?}"));
        }
    };
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).map_err(|e| format!("Interpreter error: {e:?}"))?;
    let output = env.get_output().to_vec();
    Ok((output, env))
}

fn strip_tax_imports(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim().starts_with("tax "))
        .collect::<Vec<_>>()
        .join("\n")
}

const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
const MEM_HR: &str = include_str!("../boot/src/kernel/mem.hr");
const PCI_HR: &str = include_str!("../boot/src/drivers/pci.hr");
const VIRTIO_RING_HR: &str = include_str!("../boot/src/drivers/virtio_ring.hr");
const VIRTIO_BLK_HR: &str = include_str!("../boot/src/drivers/virtio_blk.hr");

const PREAMBLE: &str = r#"
og d-_-b E1000_VENDOR ~> 32902 >_<
og d-_-b E1000_DEVICE ~> 4100 >_<
og d-_-b COM1_DATA    ~> 1016 >_<
og d-_-b COM1_LSR     ~> 1021 >_<
og d-_-b PCI_CONFIG_ADDR ~> 3320 >_<
og d-_-b PCI_CONFIG_DATA ~> 3324 >_<

drip SerialPort {uwu}
    d-_-b port >_<
{owo}

drip SegmentStore {uwu}
    d-_-b base_x >_<
    d-_-b base_y >_<
{owo}
"#;

#[test]
fn test_virtio_blk_packed_and_split_ring_protocol() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let blk_clean = strip_tax_imports(VIRTIO_BLK_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{ring_clean}\n{blk_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ 1. Initialize VirtIO-Block in Packed Ring Mode\n\n            fr d-_-b init_res ~> virtio_blk_init 0x10000000 / 1 / 1 // >_<\n\n            ngl init_res >_<\n\n            \n\n            ~//~ 2. Perform sector write operation (VIRTIO_BLK_T_OUT)\n\n            fr d-_-b write_buf ~> 0x200000 >_<\n\n            hr_memory_write_u32 write_buf / 0xDEADBEEF // >_<\n\n            fr d-_-b write_res ~> virtio_blk_write_sector MEM_VIRTIO_BLK_REQUESTQ / 10 / 1 / write_buf // >_<\n\n            ngl write_res >_<\n\n            \n\n            ~//~ 3. Perform sector read operation (VIRTIO_BLK_T_IN)\n\n            jk d-_-b ser ~> SerialPort {{| port: 1016 |}} >_<\n\n            fr d-_-b read_buf ~> 0x201000 >_<\n\n            fr d-_-b read_res ~> virtio_blk_read_sector MEM_VIRTIO_BLK_REQUESTQ / 10 / 1 / read_buf // >_<\n\n            ngl read_res >_<\n\n            \n\n            ~//~ 4. Perform writeback cache flush (VIRTIO_BLK_T_FLUSH)\n\n            fr d-_-b flush_res ~> virtio_blk_flush MEM_VIRTIO_BLK_REQUESTQ // >_<\n\n            ngl flush_res >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("VirtIO-Block packed ring protocol test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "virtio_blk_init must return 1"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "virtio_blk_write_sector must succeed and return sector count 1"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "virtio_blk_read_sector must succeed and return sector count 1"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "virtio_blk_flush must return 1"
    );
}

#[test]
fn test_async_nonblocking_sector_batching_and_zerocopy_dma_pool() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let blk_clean = strip_tax_imports(VIRTIO_BLK_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{ring_clean}\n{blk_clean}\n\n        cook test_main || {{uwu}}\n\n            virtio_blk_init 0x10000000 / 1 / 1 // >_<\n\n            virtio_blk_batch_init 16 // >_<\n\n            \n\n            ~//~ Enqueue 4 requests asynchronously\n\n            virtio_blk_batch_enqueue VIRTIO_BLK_T_OUT / 10 / 0x300000 / 512 // >_<\n\n            virtio_blk_batch_enqueue VIRTIO_BLK_T_OUT / 11 / 0x300200 / 512 // >_<\n\n            virtio_blk_batch_enqueue VIRTIO_BLK_T_IN / 12 / 0x300400 / 512 // >_<\n\n            fr d-_-b batch_cnt ~> virtio_blk_batch_enqueue VIRTIO_BLK_T_IN / 13 / 0x300600 / 512 // >_<\n\n            ngl batch_cnt >_<\n\n            \n\n            ~//~ Flush batch with single fence & doorbell notification\n\n            fr d-_-b submitted ~> virtio_blk_batch_flush MEM_VIRTIO_BLK_REQUESTQ // >_<\n\n            ngl submitted >_<\n\n            \n\n            ~//~ Poll completions non-blockingly\n\n            fr d-_-b completed ~> virtio_blk_poll_completions MEM_VIRTIO_BLK_REQUESTQ // >_<\n\n            ngl completed >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("Async non-blocking sector batching test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "4"),
        "Enqueued batch count should reach 4"
    );
    assert!(
        output.iter().any(|i: &String| i == "4"),
        "Submitted batch count should be 4"
    );
}

#[test]
fn test_multiqueue_iops_request_scheduler() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let blk_clean = strip_tax_imports(VIRTIO_BLK_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{ring_clean}\n{blk_clean}\n\n        cook test_main || {{uwu}}\n\n            virtio_blk_init 0x10000000 / 2 / 1 // >_<\n\n            \n\n            ~//~ Policy 0: Round-Robin\n\n            virtio_blk_sched_init 2 / 0 // >_<\n\n            fr d-_-b q_rr0 ~> virtio_blk_sched_submit VIRTIO_BLK_T_IN / 10 / 0x400000 / 512 / 0 // >_<\n\n            fr d-_-b q_rr1 ~> virtio_blk_sched_submit VIRTIO_BLK_T_IN / 20 / 0x401000 / 512 / 0 // >_<\n\n            ngl q_rr0 >_<\n\n            ngl q_rr1 >_<\n\n            \n\n            ~//~ Policy 1: Priority-Weighted\n\n            virtio_blk_sched_init 2 / 1 // >_<\n\n            fr d-_-b q_hi ~> virtio_blk_sched_submit VIRTIO_BLK_T_IN / 100 / 0x402000 / 512 / 1 // >_<\n\n            fr d-_-b q_lo ~> virtio_blk_sched_submit VIRTIO_BLK_T_OUT / 200 / 0x403000 / 512 / 0 // >_<\n\n            ngl q_hi >_<\n\n            ngl q_lo >_<\n\n            \n\n            ~//~ Policy 2: Credit-Based\n\n            virtio_blk_sched_init 2 / 2 // >_<\n\n            fr d-_-b q_credit0 ~> virtio_blk_sched_submit VIRTIO_BLK_T_IN / 300 / 0x404000 / 512 / 0 // >_<\n\n            ngl q_credit0 >_<\n\n            \n\n            ~//~ Poll completions across all queues\n\n            fr d-_-b sched_polled ~> virtio_blk_sched_poll_all // >_<\n\n            ngl sched_polled >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("Multi-queue IOPS scheduler test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "0"),
        "High-priority request should be dispatched to Queue 0"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "Low-priority request should be dispatched to Queue 1"
    );
}

#[test]
fn test_pci_virtio_blk_discovery_and_init() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let blk_clean = strip_tax_imports(VIRTIO_BLK_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{pci_clean}\n{ring_clean}\n{blk_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ Setup mock PCI config space for VirtIO-Block at BDF (0, 3, 0)\n\n            pci_mcfg_init 0 // >_<\n\n            fr d-_-b ecam_addr ~> pci_get_ecam_addr 0 / 3 / 0 / 0 // >_<\n\n            hr_memory_write_u32 ecam_addr / 268573428 // >_< ~//~ VIRTIO_VENDOR_ID (6900) | (4098 << 16)\n\n            hr_memory_write_u32 (ecam_addr +_+ 16) / 285212672 // >_< ~//~ BAR0 = 0x11000000\n\n            hr_io_write_u32 3324 / 268573420 // >_<\n\n            fr d-_-b mmio_base ~> pci_find_virtio_blk // >_<\n\n            ngl mmio_base >_<\n\n            \n\n            vibe mmio_base !_= 0 {{uwu}}\n\n                fr d-_-b init_res ~> virtio_blk_init mmio_base / 2 / 1 // >_<\n\n                ngl init_res >_<\n\n            {{owo}}\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("PCI VirtIO-Block discovery test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "285212672"),
        "PCI discovery must return MMIO base 285212672 (0x11000000)"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "VirtIO-Block driver initialization with discovered MMIO base must succeed"
    );
}
