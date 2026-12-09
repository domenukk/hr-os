//! DRV-03 Driver Subsystem Tests
//!
//! Tests for:
//! 1) ACPI MCFG multi-bus ECAM discovery & dynamic BAR size probing (pci.hr)
//! 2) Interrupt Event Descriptors (IED) & non-blocking UART ring buffering (interrupts.hr, serial.hr)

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
                        let mut store = mem.borrow_mut();
                        store.insert(*addr, (*val & 0xFF) as u8);
                        store.insert(*addr + 1, ((*val >> 8) & 0xFF) as u8);
                        store.insert(*addr + 2, ((*val >> 16) & 0xFF) as u8);
                        store.insert(*addr + 3, ((*val >> 24) & 0xFF) as u8);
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
                        let b0 = store.get(addr).map_or(0, |&v| v) as u32;
                        let b1 = store.get(&(*addr + 1)).map_or(0, |&v| v) as u32;
                        let b2 = store.get(&(*addr + 2)).map_or(0, |&v| v) as u32;
                        let b3 = store.get(&(*addr + 3)).map_or(0, |&v| v) as u32;
                        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                    });
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_memory_read_u32 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_io_write_u8", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!("hr_io_write_u8 expects 2 args, got {}", args.len()));
            }
            match (&args[0], &args[1]) {
                (Value::Int(port), Value::Int(val)) => {
                    THREAD_IO.with(|io| {
                        io.borrow_mut().insert(*port, (*val & 0xFF) as u8);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_io_write_u8 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_io_read_u8", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!("hr_io_read_u8 expects 1 arg, got {}", args.len()));
            }
            match &args[0] {
                Value::Int(port) => {
                    let val = THREAD_IO.with(|io| io.borrow().get(port).map_or(0, |&v| v));
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_io_read_u8 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_io_write_u32", move |args: Vec<Value>| {
            if args.len() != 2 {
                return Err(format!(
                    "hr_io_write_u32 expects 2 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1]) {
                (Value::Int(port), Value::Int(val)) => {
                    THREAD_IO.with(|io| {
                        let mut store = io.borrow_mut();
                        store.insert(*port, (*val & 0xFF) as u8);
                        store.insert(*port + 1, ((*val >> 8) & 0xFF) as u8);
                        store.insert(*port + 2, ((*val >> 16) & 0xFF) as u8);
                        store.insert(*port + 3, ((*val >> 24) & 0xFF) as u8);
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_io_write_u32 expects (int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_io_read_u32", move |args: Vec<Value>| {
            if args.len() != 1 {
                return Err(format!("hr_io_read_u32 expects 1 arg, got {}", args.len()));
            }
            match &args[0] {
                Value::Int(port) => {
                    let val = THREAD_IO.with(|io| {
                        let store = io.borrow();
                        let b0 = store.get(port).map_or(0, |&v| v) as u32;
                        let b1 = store.get(&(*port + 1)).map_or(0, |&v| v) as u32;
                        let b2 = store.get(&(*port + 2)).map_or(0, |&v| v) as u32;
                        let b3 = store.get(&(*port + 3)).map_or(0, |&v| v) as u32;
                        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                    });
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_io_read_u32 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_arch_id", move |_args: Vec<Value>| Ok(Value::Int(2))); // Default aarch64
        rust_bridge::register("hr_save_cli", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_restore_flags", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_enable_interrupts", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_disable_interrupts", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_pit_init", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_kb_has_key", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_kb_get_key", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_scancode_to_ascii", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_alloc_used", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_alloc_total", move |_args: Vec<Value>| Ok(Value::Int(0)));
    });
}

fn run_program_with_env(source: &str) -> Result<(Vec<String>, Env), String> {
    register_driver_bridge();
    let tokens = tokenize(source).map_err(|e| format!("Lexer error: {e:?}"))?;
    let program = parse(tokens).map_err(|e| format!("Parser error: {e:?}"))?;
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
const INTERRUPTS_HR: &str = include_str!("../boot/src/kernel/interrupts.hr");
const PCI_HR: &str = include_str!("../boot/src/drivers/pci.hr");
const SERIAL_HR: &str = include_str!("../boot/src/drivers/serial.hr");

const PREAMBLE: &str = r#"
og d-_-b E1000_VENDOR ~> 32902 >_<
og d-_-b E1000_DEVICE ~> 4100 >_<
og d-_-b COM1_DATA    ~> 1016 >_<
og d-_-b COM1_IER     ~> 1017 >_<
og d-_-b COM1_FIFO    ~> 1018 >_<
og d-_-b COM1_LCR     ~> 1019 >_<
og d-_-b COM1_MCR     ~> 1020 >_<
og d-_-b COM1_LSR     ~> 1021 >_<
og d-_-b PCI_CONFIG_ADDR ~> 3320 >_<
og d-_-b PCI_CONFIG_DATA ~> 3324 >_<

drip SegmentStore {uwu}
    d-_-b base_x >_<
    d-_-b base_y >_<
{owo}

cook virtio_console_putchar_port |d-_-b p, d-_-b c| ~> d-_-b {uwu} cooked 0 >_< {owo}
cook virtio_console_getchar_port |d-_-b p| ~> d-_-b {uwu} jk d-_-b neg ~> 0 -_- 1 >_< cooked neg >_< {owo}

drip SerialPort {uwu}
    d-_-b data_port >_<
    d-_-b lsr_port >_<
{owo}
"#;

#[test]
fn test_ied_registration_and_trigger() {
    reset_test_mem();
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let code = format!(
        "{PREAMBLE}\n{interrupts_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            fr d-_-b ied_id ~> ied_register 36 / (IED_FLAG_ACTIVE |> IED_FLAG_RING) / 10730000 / 1024 // >_<\n\n            vibe ied_id <3 0 {{uwu}} ngl 9999 >_< cooked >_< {{owo}}\n\n            \n\n            ~//~ Trigger 3 events\n\n            ied_trigger 36 / 65 // >_<\n\n            ied_trigger 36 / 66 // >_<\n\n            ied_trigger 36 / 67 // >_<\n\n            \n\n            fr d-_-b pending ~> ied_poll ied_id // >_<\n\n            ngl pending >_<\n\n            \n\n            fr d-_-b b0 ~> ied_pop_ring ied_id // >_<\n\n            fr d-_-b b1 ~> ied_pop_ring ied_id // >_<\n\n            fr d-_-b b2 ~> ied_pop_ring ied_id // >_<\n\n            vibe (b0 =_= 65) &&> (b1 =_= 66) &&> (b2 =_= 67) {{uwu}}\n\n                ngl 7777 >_<\n\n            {{owo}}\n\n            \n\n            fr d-_-b b_empty ~> ied_pop_ring ied_id // >_<\n\n            ngl b_empty >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) = run_program_with_env(&code).expect("IED test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "3"),
        "IED should track pending count"
    );
    assert!(
        output.iter().any(|i: &String| i == "7777"),
        "IED ring buffer pop should match pushed order"
    );
    assert!(
        output.iter().any(|i: &String| i == "-1"),
        "IED ring buffer pop when empty should return -1"
    );
}

#[test]
fn test_pci_mcfg_discovery_and_ecam_calc() {
    reset_test_mem();
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let code = format!(
        "{PREAMBLE}\n{interrupts_clean}\n{pci_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ Test default fallback initialization\n\n            pci_mcfg_init 0 // >_<\n\n            fr d-_-b ecam0 ~> pci_get_ecam_addr 0 / 0 / 0 / 0 // >_<\n\n            ngl ecam0 >_<\n\n            \n\n            fr d-_-b ecam_b1 ~> pci_get_ecam_addr 1 / 2 / 0 / 16 // >_<\n\n            ~//~ base + (1 << 20) + (2 << 15) + 16 = 1056964608 + 1048576 + 65536 + 16 = 1058078736\n\n            ngl ecam_b1 >_<\n\n            \n\n            ~//~ Test MCFG table header parsing (0x4746434D = 1195786573)\n\n            fr d-_-b mcfg_tbl ~> 20000000 >_<\n\n            hr_memory_write_u32 mcfg_tbl / 1195786573 // >_<\n\n            hr_memory_write_u32 mcfg_tbl +_+ 4 / 52 // >_<\n\n            hr_memory_write_u32 mcfg_tbl +_+ 36 / 3758096384 // >_<\n\n            hr_memory_write_u8 mcfg_tbl +_+ 46 / 0 // >_<\n\n            hr_memory_write_u8 mcfg_tbl +_+ 47 / 63 // >_<\n\n            \n\n            fr d-_-b res ~> pci_mcfg_init mcfg_tbl // >_<\n\n            ngl res >_<\n\n            \n\n            fr d-_-b ecam_mcfg ~> pci_get_ecam_addr 0 / 0 / 0 / 0 // >_<\n\n            ngl ecam_mcfg >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) =
        run_program_with_env(&code).expect("PCI MCFG test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "1056964608"),
        "Default ECAM base must match fallback"
    );
    assert!(
        output.iter().any(|i: &String| i == "1058078736"),
        "ECAM address calculation with bus/dev offset must be precise"
    );
    assert!(
        output.iter().any(|i: &String| i == "1"),
        "ACPI MCFG header parsing must return success"
    );
    assert!(
        output.iter().any(|i: &String| i == "3758096384"),
        "Discovered ECAM base address must be active"
    );
}

#[test]
fn test_pci_dynamic_bar_size_probing() {
    reset_test_mem();
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let code = format!(
        "{PREAMBLE}\n{interrupts_clean}\n{pci_clean}\n\n        cook test_main || {{uwu}}\n\n            ~//~ Mock PCI Config Space for Memory BAR0 at bus 0, dev 1, func 0\n\n            ~//~ BAR0 is at offset 16 (ECAM addr = 1056964608 + 32768 + 16 = 1056997392)\n\n            fr d-_-b bar0_addr ~> 1056997392 >_<\n\n            hr_memory_write_u32 bar0_addr / 268435456 // >_<\n\n            \n\n            ~//~ Test probing BAR size when unmapped/unsupported\n\n            fr d-_-b size ~> pci_probe_bar_size 0 / 1 / 0 / 0 // >_<\n\n            ngl size >_<\n\n            \n\n            ~//~ Dynamic BAR allocation test\n\n            fr d-_-b bar_alloc ~> pci_allocate_bar 0 / 1 / 0 / 0 / 536870912 // >_<\n\n            ngl bar_alloc >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) =
        run_program_with_env(&code).expect("PCI BAR test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "0"),
        "BAR size probing handling unmapped BAR must return 0"
    );
}

#[test]
fn test_serial_non_blocking_ring_buffer() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let serial_clean = strip_tax_imports(SERIAL_HR);
    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{interrupts_clean}\n{serial_clean}\n\n        cook test_main || {{uwu}}\n\n            fr SerialPort s ~> serial_create // >_<\n\n            hr_memory_write_u32 PL011_FR / PL011_FR_RXFE // >_<\n\n            ~//~ Test non-blocking getchar when empty\n\n            fr d-_-b ch_empty ~> s's getchar // >_<\n\n            ngl ch_empty >_<\n\n            \n\n            ~//~ Push character into IED ring buffer directly to simulate interrupt arrival\n\n            ied_trigger 33 / 72 // >_<\n\n            ied_trigger 33 / 73 // >_<\n\n            \n\n            fr d-_-b c1 ~> s's getchar // >_<\n\n            fr d-_-b c2 ~> s's getchar // >_<\n\n            vibe (c1 =_= 72) &&> (c2 =_= 73) {{uwu}}\n\n                ngl 8888 >_<\n\n            {{owo}}\n\n            \n\n            ~//~ Test non-blocking putchar (should non-blockingly write/enqueue without spinning)\n\n            s's putchar 88 // >_<\n\n            ngl 9999 >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (output, _) =
        run_program_with_env(&code).expect("Serial driver test should execute successfully");
    assert!(
        output.iter().any(|i: &String| i == "-1"),
        "Serial getchar when empty must be non-blocking (-1)"
    );
    assert!(
        output.iter().any(|i: &String| i == "8888"),
        "Serial getchar must receive data pushed via IED"
    );
    assert!(
        output.iter().any(|i: &String| i == "9999"),
        "Serial putchar must be non-blocking without spinning"
    );
}
