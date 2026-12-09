//! DRV-12 VirtIO-Console Multi-Port Virtual TTY Hardware Acceleration & Dynamic Channel Multiplexing Tests
//!
//! Tests for:
//! 1) VirtIO-Console multi-port virtual TTY driver with control queue negotiation (VIRTIO_CONSOLE_DEVICE_READY, VIRTIO_CONSOLE_PORT_ADD, VIRTIO_CONSOLE_PORT_OPEN)
//! 2) Dynamic multi-port channel multiplexing (Port 0: Primary System Console, Port 1: Async Debug/Telemetry, Port 2: User Shell PTY)
//! 3) Non-blocking ring-buffered read/write channels (MEM_VIRTIO_CONSOLE_RING_BUF at 11920000) with Interrupt Event Descriptor (IED) fiber waking triggers
//! 4) PCI device discovery and serial driver binding integration

use std::{cell::RefCell, collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

thread_local! {
    static THREAD_MEM: RefCell<HashMap<i64, u8>> = RefCell::new(HashMap::new());
    static THREAD_TICKS: RefCell<i64> = const { RefCell::new(100) };
}

fn reset_test_mem() {
    THREAD_MEM.with(|mem| mem.borrow_mut().clear());
    THREAD_TICKS.with(|t| *t.borrow_mut() = 100);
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
                        let mut store = mem.borrow_mut();
                        store.insert(*addr, bytes[0]);
                        store.insert(*addr + 1, bytes[1]);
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
                        let store = mem.borrow();
                        let b0 = store.get(addr).map_or(0, |&v| v) as u16;
                        let b1 = store.get(&(addr + 1)).map_or(0, |&v| v) as u16;
                        b0 | (b1 << 8)
                    });
                    Ok(Value::Int(val as i64))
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
                        let mut store = mem.borrow_mut();
                        store.insert(*addr, bytes[0]);
                        store.insert(*addr + 1, bytes[1]);
                        store.insert(*addr + 2, bytes[2]);
                        store.insert(*addr + 3, bytes[3]);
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
                        let b1 = store.get(&(addr + 1)).map_or(0, |&v| v) as u32;
                        let b2 = store.get(&(addr + 2)).map_or(0, |&v| v) as u32;
                        let b3 = store.get(&(addr + 3)).map_or(0, |&v| v) as u32;
                        b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)
                    });
                    Ok(Value::Int(val as i64))
                }
                _ => Err("hr_memory_read_u32 expects int".to_string()),
            }
        });

        rust_bridge::register("hr_arch_id", move |_args: Vec<Value>| Ok(Value::Int(0)));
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
        rust_bridge::register("hr_get_ticks", move |_args: Vec<Value>| {
            let t = THREAD_TICKS.with(|t| {
                let mut ticks = t.borrow_mut();
                *ticks += 10;
                *ticks
            });
            Ok(Value::Int(t))
        });
        rust_bridge::register("hr_kb_has_key", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_kb_get_key", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_scancode_to_ascii", move |args: Vec<Value>| {
            if let Some(Value::Int(sc)) = args.first() {
                Ok(Value::Int(*sc))
            } else {
                Ok(Value::Int(-1))
            }
        });
        rust_bridge::register("hr_alloc_used", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_alloc_total", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_io_read_u8", move |_args: Vec<Value>| Ok(Value::Int(32)));
        rust_bridge::register("hr_io_write_u8", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_io_read_u32", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_io_write_u32", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
    });
}

fn eval_hr_code(code: &str) -> (Value, Env) {
    register_driver_bridge();
    let tokens = match tokenize(code) {
        Ok(t) => t,
        Err(e) => {
            let lines: Vec<&str> = code.lines().collect();
            for (idx, l) in lines.iter().enumerate() {
                if idx + 1 >= 1845 && idx < 1860 {
                    eprintln!("{:4}: {}", idx + 1, l);
                }
            }
            panic!("Lex error: {:?}", e);
        }
    };
    let ast = match parse(tokens) {
        Ok(a) => a,
        Err(e) => {
            let lines: Vec<&str> = code.lines().collect();
            for (idx, l) in lines.iter().enumerate() {
                if idx + 1 >= 2920 && idx < 2940 {
                    eprintln!("{:4}: {}", idx + 1, l);
                }
            }
            panic!("Parse error: {:?}", e);
        }
    };
    let mut env = Env::new();
    let res = interpret_with_env(&ast, &mut env).unwrap();
    (res, env)
}

fn strip_tax_imports(src: &str) -> String {
    src.lines()
        .filter(|line| !line.trim().starts_with("tax "))
        .collect::<Vec<_>>()
        .join("\n")
}

const CONSTANTS_HR: &str = include_str!("../boot/src/kernel/constants.hr");
const MEM_HR: &str = include_str!("../boot/src/kernel/mem.hr");
const INTERRUPTS_HR: &str = include_str!("../boot/src/kernel/interrupts.hr");
const VIRTIO_RING_HR: &str = include_str!("../boot/src/drivers/virtio_ring.hr");
const PCI_HR: &str = include_str!("../boot/src/drivers/pci.hr");
const SERIAL_HR: &str = include_str!("../boot/src/drivers/serial.hr");
const VIRTIO_CONSOLE_HR: &str = include_str!("../boot/src/drivers/virtio_console.hr");

const PREAMBLE: &str = r#"
og d-_-b E1000_VENDOR ~> 32902 >_<
og d-_-b E1000_DEVICE ~> 4100 >_<
og d-_-b COM1_DATA    ~> 1016 >_<
og d-_-b COM1_LSR     ~> 1021 >_<
og d-_-b PCI_CONFIG_ADDR ~> 3320 >_<
og d-_-b PCI_CONFIG_DATA ~> 3324 >_<

drip SerialPort {uwu}
    d-_-b data_port >_<
    d-_-b lsr_port >_<
{owo}

drip SegmentStore {uwu}
    d-_-b base_x >_<
    d-_-b base_y >_<
{owo}
"#;

#[test]
fn test_virtio_console_init_and_control_negotiation() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let virtio_ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let serial_clean = strip_tax_imports(SERIAL_HR);
    let virtio_console_clean = strip_tax_imports(VIRTIO_CONSOLE_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{virtio_ring_clean}\n{pci_clean}\n{serial_clean}\n{virtio_console_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            fr d-_-b ok ~> virtio_console_init 268435456 / 3 / 0 // >_<\n\n            \n\n            fr d-_-b status ~> hr_memory_read_u32 (MEM_VIRTIO_CONSOLE_STATE +_+ CONSOLE_OFF_STATUS) // >_<\n\n            fr d-_-b features ~> hr_memory_read_u32 (MEM_VIRTIO_CONSOLE_STATE +_+ CONSOLE_OFF_FEATURES) // >_<\n\n            fr d-_-b ctrl_cnt ~> hr_memory_read_u32 (MEM_VIRTIO_CONSOLE_STATE +_+ CONSOLE_OFF_CTRL_EVENTS) // >_<\n\n            fr d-_-b open_mask ~> hr_memory_read_u32 (MEM_VIRTIO_CONSOLE_STATE +_+ CONSOLE_OFF_PORTS_OPEN_MASK) // >_<\n\n            \n\n            ~//~ Check first control event (DEVICE_READY): port 0, event 0, val 1\n\n            fr d-_-b evt0_port ~> hr_memory_read_u32 MEM_VIRTIO_CONSOLE_CONTROL_BUF // >_<\n\n            fr d-_-b evt0_type ~> hr_memory_read_u16 (MEM_VIRTIO_CONSOLE_CONTROL_BUF +_+ 4) // >_<\n\n            fr d-_-b evt0_val  ~> hr_memory_read_u16 (MEM_VIRTIO_CONSOLE_CONTROL_BUF +_+ 6) // >_<\n\n            \n\n            cooked (ok *_* 10000000) +_+ (status *_* 1000000) +_+ (features *_* 100000) +_+ (ctrl_cnt *_* 1000) +_+ (open_mask *_* 10) +_+ evt0_val >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(n, 11308071, "VirtIO-Console init status=1, features=3, ctrl_events=8, open_mask=7 (ports 0,1,2 open), device_ready=1"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_virtio_console_multi_port_channel_multiplexing() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let virtio_ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let serial_clean = strip_tax_imports(SERIAL_HR);
    let virtio_console_clean = strip_tax_imports(VIRTIO_CONSOLE_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{virtio_ring_clean}\n{pci_clean}\n{serial_clean}\n{virtio_console_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            virtio_console_init 268435456 / 3 / 0 // >_<\n\n            \n\n            ~//~ Store test buffer payloads in memory\n\n            hr_memory_write_u8 11929000 / 83 // >_< ~//~ 'S'\n\n            hr_memory_write_u8 11929001 / 89 // >_<\n\n            hr_memory_write_u8 11929002 / 83 // >_<\n\n            hr_memory_write_u8 11929003 / 95 // >_<\n\n            hr_memory_write_u8 11929004 / 79 // >_<\n\n            hr_memory_write_u8 11929005 / 75 // >_<\n\n            \n\n            hr_memory_write_u8 11929010 / 68 // >_< ~//~ 'D'\n\n            hr_memory_write_u8 11929011 / 66 // >_<\n\n            hr_memory_write_u8 11929012 / 71 // >_<\n\n            \n\n            hr_memory_write_u8 11929020 / 80 // >_< ~//~ 'P'\n\n            hr_memory_write_u8 11929021 / 84 // >_<\n\n            hr_memory_write_u8 11929022 / 89 // >_<\n\n            \n\n            fr d-_-b w0 ~> virtio_console_write_system_log 11929000 / 6 // >_<\n\n            fr d-_-b w1 ~> virtio_console_write_debug_telemetry 11929010 / 3 // >_<\n\n            fr d-_-b w2 ~> virtio_console_write_shell_pty 11929020 / 3 // >_<\n\n            \n\n            fr d-_-b b0 ~> hr_memory_read_u8 MEM_VIRTIO_CONSOLE_PORT0_TX // >_<\n\n            fr d-_-b b1 ~> hr_memory_read_u8 MEM_VIRTIO_CONSOLE_PORT1_TX // >_<\n\n            fr d-_-b b2 ~> hr_memory_read_u8 MEM_VIRTIO_CONSOLE_PORT2_TX // >_<\n\n            \n\n            fr d-_-b tot_tx ~> hr_memory_read_u32 (MEM_VIRTIO_CONSOLE_STATE +_+ CONSOLE_OFF_TX_BYTES) // >_<\n\n            \n\n            cooked (w0 *_* 10000000) +_+ (w1 *_* 1000000) +_+ (w2 *_* 100000) +_+ (b0 *_* 1000) +_+ (b1 *_* 10) +_+ tot_tx >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(n, 63383692, "Multiplexed writes: 6 bytes to Port0 ('S'), 3 bytes to Port1 ('D'), 3 bytes to Port2 ('P'), total 12 bytes"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_virtio_console_nonblocking_ring_and_ied_fiber_wake() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let virtio_ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let serial_clean = strip_tax_imports(SERIAL_HR);
    let virtio_console_clean = strip_tax_imports(VIRTIO_CONSOLE_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{virtio_ring_clean}\n{pci_clean}\n{serial_clean}\n{virtio_console_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            virtio_console_init 268435456 / 3 / 0 // >_<\n\n            \n\n            ~//~ Register fiber waker for User Shell PTY (Port 2, Vector 39)\n\n            virtio_console_register_fiber 2 / 88 // >_<\n\n            \n\n            ~//~ Push incoming bytes to Shell PTY RX ring\n\n            virtio_console_push_rx_byte 2 / 104 // >_< ~//~ 'h'\n\n            virtio_console_push_rx_byte 2 / 105 // >_< ~//~ 'i'\n\n            \n\n            ~//~ Check fiber waking trigger status\n\n            fr d-_-b woken ~> ied_poll_fiber_wake 88 // >_<\n\n            \n\n            ~//~ Read bytes from User Shell PTY\n\n            fr d-_-b out_buf ~> 11929900 >_<\n\n            fr d-_-b read_cnt ~> virtio_console_read_shell_pty out_buf / 10 // >_<\n\n            fr d-_-b char1 ~> hr_memory_read_u8 out_buf // >_<\n\n            fr d-_-b char2 ~> hr_memory_read_u8 (out_buf +_+ 1) // >_<\n\n            \n\n            cooked (read_cnt *_* 1000000) +_+ (char1 *_* 1000) +_+ (char2 *_* 10) +_+ woken >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(
            n, 2105051,
            "Non-blocking RX ring: 2 bytes read ('h'=104, 'i'=105), fiber woken=1"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_pci_discovery_and_serial_virtio_console_binding() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let virtio_ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let serial_clean = strip_tax_imports(SERIAL_HR);
    let virtio_console_clean = strip_tax_imports(VIRTIO_CONSOLE_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{virtio_ring_clean}\n{pci_clean}\n{serial_clean}\n{virtio_console_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            virtio_console_init 268435456 / 3 / 0 // >_<\n\n            \n\n            ~//~ Create SerialPort and bind it to VirtIO Console Port 0\n\n            jk SerialPort serial ~> serial_create // >_<\n\n            serial_bind_virtio_console 0 // >_<\n\n            \n\n            ~//~ Output char through serial handle\n\n            serial's putchar 89 // >_< ~//~ 'Y'\n\n            \n\n            ~//~ Verify char arrived in VirtIO Console Port 0 TX ring\n\n            fr d-_-b tx_byte ~> hr_memory_read_u8 MEM_VIRTIO_CONSOLE_PORT0_TX // >_<\n\n            \n\n            ~//~ Push RX byte to VirtIO Console Port 0 and read via serial's getchar()\n\n            virtio_console_push_rx_byte 0 / 122 // >_< ~//~ 'z'\n\n            fr d-_-b rx_byte ~> serial's getchar // >_<\n\n            \n\n            cooked (tx_byte *_* 1000) +_+ rx_byte >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(
            n, 89122,
            "Serial bound to VirtIO console: TX 'Y'=89, RX 'z'=122"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_virtio_console_oop_interface() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let virtio_ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let pci_clean = strip_tax_imports(PCI_HR);
    let serial_clean = strip_tax_imports(SERIAL_HR);
    let virtio_console_clean = strip_tax_imports(VIRTIO_CONSOLE_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{virtio_ring_clean}\n{pci_clean}\n{serial_clean}\n{virtio_console_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            fr d-_-b vcon ~> virtio_console_create // >_<\n\n            fr d-_-b init_ok ~> vcon's init 268435456 // >_<\n\n            \n\n            fr d-_-b _w1 ~> hr_memory_write_u8 11929100 / 76 // >_<\n\n            fr d-_-b _w2 ~> hr_memory_write_u8 11929101 / 79 // >_<\n\n            fr d-_-b _w3 ~> hr_memory_write_u8 11929102 / 71 // >_<\n\n            \n\n            fr d-_-b _w4 ~> hr_memory_write_u8 11929110 / 68 // >_<\n\n            fr d-_-b _w5 ~> hr_memory_write_u8 11929111 / (68 +_+ 1) // >_<\n\n            fr d-_-b _w6 ~> hr_memory_write_u8 11929112 / 66 // >_<\n\n            \n\n            fr d-_-b _w7 ~> hr_memory_write_u8 11929120 / 108 // >_<\n\n            fr d-_-b _w8 ~> hr_memory_write_u8 11929121 / 115 // >_<\n\n            \n\n            fr d-_-b _l1 ~> vcon's send_log 11929100 / 3 // >_<\n\n            fr d-_-b _l2 ~> vcon's send_debug 11929110 / 3 // >_<\n\n            fr d-_-b _l3 ~> vcon's send_shell 11929120 / 2 // >_<\n\n            \n\n            fr d-_-b _p1 ~> virtio_console_push_rx_byte 2 / 111 // >_<\n\n            fr d-_-b _p2 ~> virtio_console_push_rx_byte 2 / 107 // >_<\n\n            \n\n            fr d-_-b buf ~> 11929950 >_<\n\n            fr d-_-b nread ~> vcon's read_shell buf / 5 // >_<\n\n            fr d-_-b b1 ~> hr_memory_read_u8 buf // >_<\n\n            fr d-_-b b2 ~> hr_memory_read_u8 (buf +_+ 1) // >_<\n\n            \n\n            cooked (init_ok *_* 1000000) +_+ (nread *_* 100000) +_+ (b1 *_* 1000) +_+ (b2 *_* 10) >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(
            n, 1312070,
            "OOP VirtioConsole: init_ok=1, nread=2, 'o'=111, 'k'=107"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}
