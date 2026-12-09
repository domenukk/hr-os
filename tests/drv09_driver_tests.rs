//! DRV-09 Universal Input Event Subsystem & Multi-Touch/Pointer Routing Infrastructure Tests
//!
//! Tests for:
//! 1) Dynamic input event multiplexing and ring buffering for HID and VirtIO input devices with per-event timestamping
//! 2) Pointer acceleration curves for low and high-speed motion
//! 3) Non-blocking fiber waking triggers on input interrupt delivery to eliminate polling latency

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
        rust_bridge::register("hr_io_read_u8", move |_args: Vec<Value>| Ok(Value::Int(0)));
        rust_bridge::register("hr_io_write_u8", move |_args: Vec<Value>| Ok(Value::Int(0)));

        rust_bridge::register("hr_mouse_init", move |_args: Vec<Value>| Ok(Value::Int(1)));
        rust_bridge::register("hr_mouse_has_event", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_mouse_x", move |_args: Vec<Value>| Ok(Value::Int(400)));
        rust_bridge::register("hr_mouse_y", move |_args: Vec<Value>| Ok(Value::Int(300)));
        rust_bridge::register("hr_mouse_buttons", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
        rust_bridge::register("hr_mouse_consume", move |_args: Vec<Value>| {
            Ok(Value::Int(0))
        });
    });
}

fn eval_hr_code(code: &str) -> (Value, Env) {
    register_driver_bridge();
    let tokens = tokenize(code).unwrap();
    let ast = parse(tokens).unwrap();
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
const KEYBOARD_HR: &str = include_str!("../boot/src/drivers/keyboard.hr");
const MOUSE_HR: &str = include_str!("../boot/src/drivers/mouse.hr");
const VIRTIO_INPUT_HR: &str = include_str!("../boot/src/drivers/virtio_input.hr");

const PREAMBLE: &str = r#"
og d-_-b KB_DATA   ~> 96 >_<
og d-_-b KB_STATUS ~> 100 >_<
og d-_-b SC_W      ~> 17 >_<
og d-_-b SC_S      ~> 31 >_<
og d-_-b SC_A      ~> 30 >_<
og d-_-b SC_D      ~> 32 >_<
og d-_-b SC_UP     ~> 72 >_<
og d-_-b SC_DOWN   ~> 80 >_<
og d-_-b SC_LEFT   ~> 75 >_<
og d-_-b SC_RIGHT  ~> 77 >_<
og d-_-b DIR_UP    ~> 1 >_<
og d-_-b DIR_DOWN  ~> 2 >_<
og d-_-b DIR_LEFT  ~> 3 >_<
og d-_-b DIR_RIGHT ~> 4 >_<

drip Keyboard {uwu}
    d-_-b data_port >_<
    d-_-b status_port >_<
{owo}
"#;

#[test]
fn test_keyboard_timestamped_ring_buffer_and_fiber_wake() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let keyboard_clean = strip_tax_imports(KEYBOARD_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{keyboard_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            keyboard_init_buffer // >_<\n\n            keyboard_register_fiber_wake 42 // >_<\n\n            \n\n            ~//~ Dispatch keyboard IRQ events\n\n            keyboard_irq_handler 30 // >_<\n\n            keyboard_irq_handler 158 // >_< ~//~ 30 | 128 = key release\n\n            \n\n            ~//~ Check fiber wake trigger status\n\n            fr d-_-b woken ~> ied_poll_fiber_wake 42 // >_<\n\n            \n\n            ~//~ Pop timestamped scancode events\n\n            fr d-_-b out1 ~> 11879500 >_<\n\n            fr d-_-b out2 ~> 11879600 >_<\n\n            fr d-_-b popped1 ~> keyboard_pop_event out1 // >_<\n\n            fr d-_-b popped2 ~> keyboard_pop_event out2 // >_<\n\n            \n\n            fr d-_-b sc1 ~> hr_memory_read_u32 out1 // >_<\n\n            fr d-_-b st1 ~> hr_memory_read_u32 (out1 +_+ 4) // >_<\n\n            fr d-_-b ts1 ~> hr_memory_read_u32 (out1 +_+ 8) // >_<\n\n            \n\n            fr d-_-b sc2 ~> hr_memory_read_u32 out2 // >_<\n\n            fr d-_-b st2 ~> hr_memory_read_u32 (out2 +_+ 4) // >_<\n\n            fr d-_-b ts2 ~> hr_memory_read_u32 (out2 +_+ 8) // >_<\n\n            \n\n            cooked (popped1 *_* 1000000) +_+ (sc1 *_* 10000) +_+ (st1 *_* 1000) +_+ (sc2 *_* 10) +_+ woken >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(n, 1302581, "Keyboard ring pop must match scancodes 30 (press), 158 (release), and fiber wake flag 1"),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_mouse_pointer_acceleration_and_ring_buffering() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let keyboard_clean = strip_tax_imports(KEYBOARD_HR);
    let mouse_clean = strip_tax_imports(MOUSE_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{keyboard_clean}\n{mouse_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            mouse_init_acceleration 5 / 3 // >_< ~//~ Threshold 5, Factor 3x\n\n            mouse_register_fiber_wake 99 // >_<\n\n            \n\n            ~//~ Push motion below threshold (dx=3 -> unaccelerated 3)\n\n            mouse_irq_handler 3 / (0 -_- 2) / 1 // >_<\n\n            \n\n            ~//~ Push motion above threshold (dx=10 -> accelerated 30)\n\n            mouse_irq_handler 10 / (0 -_- 8) / 1 // >_<\n\n            \n\n            ~//~ Check fiber wake status\n\n            fr d-_-b woken ~> ied_poll_fiber_wake 99 // >_<\n\n            \n\n            ~//~ Pop accelerated mouse events\n\n            fr d-_-b out1 ~> 11879700 >_<\n\n            fr d-_-b out2 ~> 11879800 >_<\n\n            fr d-_-b popped1 ~> mouse_pop_event out1 // >_<\n\n            fr d-_-b popped2 ~> mouse_pop_event out2 // >_<\n\n            \n\n            fr d-_-b accel_dx1 ~> hr_memory_read_u32 out1 // >_<\n\n            fr d-_-b accel_dx2 ~> hr_memory_read_u32 out2 // >_<\n\n            fr d-_-b raw_dx2 ~> hr_memory_read_u32 (out2 +_+ 16) // >_<\n\n            \n\n            cooked (popped1 *_* 100000) +_+ (accel_dx1 *_* 10000) +_+ (accel_dx2 *_* 100) +_+ (raw_dx2 *_* 10) +_+ woken >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(
            n, 133101,
            "Mouse unaccelerated dx=3, accelerated dx=30 (raw 10), fiber woken=1"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_virtio_input_queue_and_event_ring_buffer() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let virtio_ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let virtio_input_clean = strip_tax_imports(VIRTIO_INPUT_HR);

    let code = format!(
        "{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{virtio_ring_clean}\n{virtio_input_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            virtio_input_init 11700000 / 0 / 16 / 11701000 / 11702000 / 11703000 / 50 // >_<\n\n            virtio_input_register_fiber 7 // >_<\n\n            \n\n            ~//~ Push VirtIO key event (EV_KEY=1, KEY_A=30, value=1, ts=500)\n\n            virtio_input_push_event 1 / 30 / 1 / 500 // >_<\n\n            \n\n            fr d-_-b woken ~> ied_poll_fiber_wake 7 // >_<\n\n            \n\n            fr d-_-b out_addr ~> 11879900 >_<\n\n            fr d-_-b popped ~> virtio_input_pop_event out_addr // >_<\n\n            \n\n            fr d-_-b ev_type ~> hr_memory_read_u32 out_addr // >_<\n\n            fr d-_-b ev_code ~> hr_memory_read_u32 (out_addr +_+ 4) // >_<\n\n            fr d-_-b ev_val  ~> hr_memory_read_u32 (out_addr +_+ 8) // >_<\n\n            fr d-_-b ev_ts   ~> hr_memory_read_u32 (out_addr +_+ 12) // >_<\n\n            \n\n            cooked (popped *_* 1000000) +_+ (ev_type *_* 100000) +_+ (ev_code *_* 1000) +_+ (ev_ts *_* 1) +_+ woken >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(
            n, 1130501,
            "VirtIO input event pop must match type 1, code 30, ts 500, fiber woken=1"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}

#[test]
fn test_universal_input_event_multiplexing() {
    reset_test_mem();
    let constants_clean = strip_tax_imports(CONSTANTS_HR);
    let mem_clean = strip_tax_imports(MEM_HR);
    let interrupts_clean = strip_tax_imports(INTERRUPTS_HR);
    let keyboard_clean = strip_tax_imports(KEYBOARD_HR);
    let mouse_clean = strip_tax_imports(MOUSE_HR);
    let virtio_ring_clean = strip_tax_imports(VIRTIO_RING_HR);
    let virtio_input_clean = strip_tax_imports(VIRTIO_INPUT_HR);

    let code = format!(
        "{PREAMBLE}\n{constants_clean}\n{mem_clean}\n{interrupts_clean}\n{keyboard_clean}\n{mouse_clean}\n{virtio_ring_clean}\n{virtio_input_clean}\n\n        cook test_main || {{uwu}}\n\n            ied_init // >_<\n\n            input_mux_init // >_<\n\n            input_mux_register_fiber 123 // >_<\n\n            keyboard_init_buffer // >_<\n\n            mouse_init_acceleration 5 / 2 // >_<\n\n            \n\n            ~//~ Push events from PS/2 Keyboard (dev_id=1)\n\n            keyboard_push_event 45 / 1 / 100 // >_<\n\n            \n\n            ~//~ Push events from PS/2 Mouse (dev_id=2)\n\n            mouse_push_event 4 / (0 -_- 4) / 1 / 110 // >_<\n\n            \n\n            ~//~ Push events from VirtIO Input (dev_id=3)\n\n            input_mux_push_event 3 / 1 / 88 / 1 / 120 // >_<\n\n            \n\n            ~//~ Pop MUX events in FIFO order\n\n            fr d-_-b m1 ~> 11879100 >_<\n\n            fr d-_-b m2 ~> 11879200 >_<\n\n            fr d-_-b m3 ~> 11879300 >_<\n\n            \n\n            input_mux_pop_event m1 // >_<\n\n            input_mux_pop_event m2 // >_<\n\n            input_mux_pop_event m3 // >_<\n\n            \n\n            fr d-_-b dev1 ~> hr_memory_read_u32 m1 // >_<\n\n            fr d-_-b dev2 ~> hr_memory_read_u32 m2 // >_<\n\n            fr d-_-b dev3 ~> hr_memory_read_u32 m3 // >_<\n\n            fr d-_-b code3 ~> hr_memory_read_u32 (m3 +_+ 8) // >_<\n\n            \n\n            cooked (dev1 *_* 1000000) +_+ (dev2 *_* 100000) +_+ (dev3 *_* 10000) +_+ code3 >_<\n\n        {{owo}}\n\n        test_main // >_<\n"
    );

    let (res, _) = eval_hr_code(&code);
    match res {
        Value::Int(n) => assert_eq!(
            n, 1230088,
            "Input MUX FIFO order must yield dev1=1, dev2=2, dev3=3, code3=88"
        ),
        _ => panic!("Expected Value::Int, got {:?}", res),
    }
}
