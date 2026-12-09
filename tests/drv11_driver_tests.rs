//! DRV-11 VirtIO-RNG Hardware Cryptographic Entropy Subsystem & Zero-Copy DMA Pool Tests
//!
//! Tests for:
//! 1) VirtIO-RNG device initialization and non-blocking entropy request submission (virtio_rng_read_entropy)
//! 2) Integration of zero-copy DMA buffer recycle pools (dma_pool_alloc, dma_pool_free) for hardware entropy retrieval
//! 3) Hardware entropy accumulation pool (MEM_ENTROPY_POOL at 10736000, 256 bytes) and ChaCha20/HMAC-SHA256 CSPRNG seeding
//! 4) PCI VirtIO-RNG device discovery and MMIO driver binding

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
                        let store = mem.borrow();
                        let b0 = store.get(addr).map_or(0, |&v| v);
                        let b1 = store.get(&(addr + 1)).map_or(0, |&v| v);
                        let b2 = store.get(&(addr + 2)).map_or(0, |&v| v);
                        let b3 = store.get(&(addr + 3)).map_or(0, |&v| v);
                        u32::from_le_bytes([b0, b1, b2, b3]) as i64
                    });
                    Ok(Value::Int(val))
                }
                _ => Err("hr_memory_read_u32 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_arch_id", move |_args: Vec<Value>| Ok(Value::Int(2)));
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
const VIRTIO_RNG_HR: &str = include_str!("../boot/src/drivers/virtio_rng.hr");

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
fn test_virtio_rng_init_and_request_submission() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let rng_clean = strip_tax_imports(VIRTIO_RNG_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{ring_clean}\n{rng_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ 1. Initialize VirtIO-RNG device & DMA pool\n\n            fr d-_-b init_res ~> virtio_rng_init MEM_VIRTIO_RNG_REQUESTQ / 0 / 16 / 0x110000 / 0x110500 / 0x110A00 / 0x10000000 // >_<\n\n            ngl init_res >_<\n\n            \n\n            ~//~ Check pool capacity before allocation\n\n            fr d-_-b avail_before ~> dma_pool_available MEM_VIRTIO_RNG_DMA_POOL // >_<\n\n            ngl avail_before >_<\n\n            \n\n            ~//~ 2. Submit entropy request\n\n            fr d-_-b req_head ~> virtio_rng_submit_request MEM_VIRTIO_RNG_REQUESTQ / MEM_VIRTIO_RNG_DMA_POOL / 32 // >_<\n\n            vibe req_head !_= (0 -_- 1) {{uwu}}\n\n                ngl 100 >_<\n\n            {{owo}}\n\n            \n\n            ~//~ Check pool capacity after allocation\n\n            fr d-_-b avail_after ~> dma_pool_available MEM_VIRTIO_RNG_DMA_POOL // >_<\n\n            ngl avail_after >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("VirtIO-RNG init and submit test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "virtio_rng_init must return 1"
    );
    assert!(
        output.iter().any(|i: &String| i == "16"),
        "dma_pool_available should be 16 before allocation"
    );
    assert!(
        output.iter().any(|i: &String| i == "100"),
        "entropy request submission should succeed"
    );
    assert!(
        output.iter().any(|i: &String| i == "15"),
        "dma_pool_available should drop to 15 after submission"
    );
}

#[test]
fn test_virtio_rng_nonblocking_entropy_read_and_dma_recycle() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let rng_clean = strip_tax_imports(VIRTIO_RNG_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{ring_clean}\n{rng_clean}\n\n        cook test_main || {{uwu}}\n\n            virtio_rng_init MEM_VIRTIO_RNG_REQUESTQ / 0 / 16 / 0x110000 / 0x110500 / 0x110A00 / 0x10000000 // >_<\n\n            \n\n            ~//~ 1. Non-blocking read when no response is ready yet\n\n            fr d-_-b out_buf ~> 0x200000 >_<\n\n            fr d-_-b res_pending ~> virtio_rng_read_entropy MEM_VIRTIO_RNG_REQUESTQ / MEM_VIRTIO_RNG_DMA_POOL / out_buf / 16 // >_<\n\n            ngl res_pending >_<\n\n            \n\n            ~//~ 2. Simulate hardware RNG filling buffer and updating VirtQueue used ring\n\n            ~//~ Write pseudo-random hardware entropy into allocated DMA buffer (MEM_VIRTIO_RNG_BUFS + 15 * 64)\n\n            fr d-_-b dma_buf ~> MEM_VIRTIO_RNG_BUFS +_+ (15 *_* 64) >_<\n\n            hr_memory_write_u8 dma_buf / 0xA5 // >_<\n\n            hr_memory_write_u8 (dma_buf +_+ 1) / 0x5A // >_<\n\n            hr_memory_write_u8 (dma_buf +_+ 2) / 0x7E // >_<\n\n            hr_memory_write_u8 (dma_buf +_+ 3) / 0x99 // >_<\n\n            \n\n            ~//~ Update used ring head and entry at 0x110A00\n\n            hr_memory_write_u16 0x110A02 / 1 // >_< ~//~ used idx = 1\n\n            hr_memory_write_u32 0x110A04 / 0 // >_< ~//~ used desc_id = 0\n\n            hr_memory_write_u32 0x110A08 / 16 // >_< ~//~ used len = 16\n\n            \n\n            ~//~ 3. Non-blocking read again (should pop completed hardware entropy)\n\n            fr d-_-b res_read ~> virtio_rng_read_entropy MEM_VIRTIO_RNG_REQUESTQ / MEM_VIRTIO_RNG_DMA_POOL / out_buf / 16 // >_<\n\n            ngl res_read >_<\n\n            \n\n            ~//~ Verify hardware entropy byte retrieved in out_buf\n\n            fr d-_-b b0 ~> hr_memory_read_u8 out_buf // >_<\n\n            ngl b0 >_<\n\n            \n\n            ~//~ Verify DMA pool buffer recycled back to 16\n\n            fr d-_-b avail_recycled ~> dma_pool_available MEM_VIRTIO_RNG_DMA_POOL // >_<\n\n            ngl avail_recycled >_<\n\n            \n\n            ~//~ Total retrieved bytes counter\n\n            fr d-_-b total_retrieved ~> virtio_rng_get_retrieved_bytes // >_<\n\n            ngl total_retrieved >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("VirtIO-RNG non-blocking read test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "0"),
        "Pending read returns 0 initially"
    );
    assert!(
        output.iter().any(|i: &String| i == "16"),
        "Completed read returns 16 entropy bytes"
    );
    assert!(
        output.iter().any(|i: &String| i == "165"),
        "First entropy byte in out_buf must match 0xA5 (165)"
    );
    assert!(
        output.iter().any(|i: &String| i == "16"),
        "DMA pool buffer must be recycled back to capacity 16"
    );
}

#[test]
fn test_entropy_pool_accumulation_and_csprng_seeding() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ 1. Initialize entropy pool\n\n            entropy_pool_init // >_<\n\n            \n\n            ~//~ 2. Accumulate raw hardware entropy into MEM_ENTROPY_POOL\n\n            fr d-_-b raw_buf ~> 0x300000 >_<\n\n            hr_memory_write_u8 raw_buf / 0xDE // >_<\n\n            hr_memory_write_u8 (raw_buf +_+ 1) / 0xAD // >_<\n\n            hr_memory_write_u8 (raw_buf +_+ 2) / 0xBE // >_<\n\n            hr_memory_write_u8 (raw_buf +_+ 3) / 0xEF // >_<\n\n            \n\n            fr d-_-b total_acc ~> entropy_pool_accumulate raw_buf / 4 // >_<\n\n            ngl total_acc >_<\n\n            \n\n            ~//~ 3. Seed ChaCha20 / HMAC-SHA256 CSPRNG from pool\n\n            fr d-_-b seed_res ~> csprng_seed_from_pool // >_<\n\n            ngl seed_res >_<\n\n            \n\n            ~//~ 4. Generate CSPRNG pseudo-random bytes into out_buf\n\n            fr d-_-b csprng_out ~> 0x301000 >_<\n\n            fr d-_-b gen_len ~> csprng_generate csprng_out / 8 // >_<\n\n            ngl gen_len >_<\n\n            \n\n            ~//~ Verify generated CSPRNG byte output\n\n            fr d-_-b rnd0 ~> hr_memory_read_u8 csprng_out // >_<\n\n            ngl rnd0 >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("Entropy pool accumulation and CSPRNG test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "4"),
        "Accumulated entropy count should be 4"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "csprng_seed_from_pool should return 1"
    );
    assert!(
        output.iter().any(|i: &String| i == "8"),
        "csprng_generate should generate requested 8 bytes"
    );
}

#[test]
fn test_pci_virtio_rng_device_discovery() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let pci_clean = strip_tax_imports(PCI_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{pci_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ Setup mock PCI config space for VirtIO-RNG at BDF (0, 0, 0)\n\n            pci_mcfg_init 0 // >_<\n\n            fr d-_-b ecam_addr ~> pci_get_ecam_addr 0 / 0 / 0 / 0 // >_<\n\n            hr_memory_write_u32 ecam_addr / 268704500 // >_< ~//~ VIRTIO_VENDOR_ID (6900) | (VIRTIO_RNG_DEVICE_ID 4100 << 16)\n\n            hr_memory_write_u32 (ecam_addr +_+ 16) / 285278208 // >_< ~//~ BAR0 = 0x11010000\n\n            hr_io_write_u32 3324 / 268704500 // >_<\n\n            \n\n            fr d-_-b mmio_base ~> pci_find_virtio_rng // >_<\n\n            ngl mmio_base >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code)
        .expect("PCI VirtIO-RNG discovery test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "285278208"),
        "PCI discovery must return MMIO base 285278208 (0x11010000)"
    );
}
