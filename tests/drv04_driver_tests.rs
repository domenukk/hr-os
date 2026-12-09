//! DRV-04 VirtIO 1.1 Non-Blocking Multi-Queue Async Polling & Interrupt Steering Subsystem Unit and Integration Tests
//!
//! Tests for:
//! 1) Interrupt Event Descriptors (IED) with per-queue MSI-X vector routing for VirtIO ring queues (interrupts.hr, virtio_ring.hr)
//! 2) Adaptive polling / interrupt switching based on queue pressure/packet rate (virtio_ring.hr, virtio_net.hr)
//! 3) Zero-copy VirtQueue DMA buffer recycle pools (virtio_ring.hr, virtio_net.hr)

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

        rust_bridge::register("hr_arch_id", move |_args: Vec<Value>| {
            Ok(Value::Int(0)) // x86_64
        });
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

const INTERRUPTS_HR: &str = include_str!("../boot/src/kernel/interrupts.hr");
const VIRTIO_RING_HR: &str = include_str!("../boot/src/drivers/virtio_ring.hr");
const VIRTIO_NET_HR: &str = include_str!("../boot/src/drivers/virtio_net.hr");

#[test]
fn test_virtio_ring_msix_ied_vector_routing() {
    reset_test_mem();
    let combined_src = format!(
        "{}\n{}\n{}",
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(VIRTIO_RING_HR),
        concat!(
            r#"
            cook test_msix_ied_routing || ~> d-_-b {uwu}
                ied_init // >_<
                fr d-_-b ied_id ~> ied_register 44 / 1 / 0 / 0 // >_<
                vibe ied_id <3 0 {uwu}
                    cooked (0 -_- 1) >_<
                {owo}

                fr d-_-b route_res ~> ied_route_msix_vector 3 / 44 / 1 // >_<
                vibe route_res "#,
            "!_=",
            r#" ied_id {uwu}
                    cooked (0 -_- 2) >_<
                {owo}

                fr d-_-b mapped_vec ~> ied_get_msix_route 3 // >_<
                vibe mapped_vec "#,
            "!_=",
            r#" 44 {uwu}
                    cooked (0 -_- 3) >_<
                {owo}

                virtqueue_init_split 11700000 / 0 / 16 / 11704000 / 11708000 / 11710000 / 0 // >_<
                virtqueue_bind_msix_ied 11700000 / 3 / ied_id // >_<

                fr d-_-b trig_res ~> virtqueue_trigger_interrupt 11700000 / 42 // >_<
                vibe trig_res "#,
            "!_=",
            r#" 0 {uwu}
                    cooked (0 -_- 4) >_<
                {owo}

                fr d-_-b pending_cnt ~> ied_poll ied_id // >_<
                vibe pending_cnt "#,
            "!_=",
            r#" 1 {uwu}
                    cooked (0 -_- 5) >_<
                {owo}

                cooked 100 >_<
            {owo}

            test_msix_ied_routing // >_<
        "#
        )
    );

    let (val, _) = eval_hr_code(&combined_src);
    if let Value::Int(n) = val {
        assert_eq!(n, 100);
    } else {
        panic!("Expected Value::Int(100), got {:?}", val);
    }
}

#[test]
fn test_virtqueue_adaptive_polling_and_interrupt_switching() {
    reset_test_mem();
    let combined_src = format!(
        "{}\n{}\n{}",
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(VIRTIO_RING_HR),
        concat!(
            r#"
            cook test_adaptive_polling || ~> d-_-b {uwu}
                virtqueue_init_split 11700000 / 0 / 16 / 11704000 / 11708000 / 11710000 / 0 // >_<
                virtqueue_set_adaptive_threshold 11700000 / 4 // >_<

                ~//~ Initial mode should be 0 (Interrupt mode)
                fr d-_-b mode0 ~> hr_memory_read_u32 (11700000 +_+ 52) // >_<
                vibe mode0 "#,
            "!_=",
            r#" 0 {uwu}
                    cooked (0 -_- 1) >_<
                {owo}

                ~//~ Process 2 packets: under threshold (4), mode remains 0
                fr d-_-b m1 ~> virtqueue_update_adaptive_mode 11700000 / 2 // >_<
                vibe m1 "#,
            "!_=",
            r#" 0 {uwu}
                    cooked (0 -_- 2) >_<
                {owo}

                ~//~ Process 3 more packets (total 5 >= 4 threshold): mode switches to 1 (Polling)
                fr d-_-b m2 ~> virtqueue_update_adaptive_mode 11700000 / 3 // >_<
                vibe m2 "#,
            "!_=",
            r#" 1 {uwu}
                    cooked (0 -_- 3) >_<
                {owo}

                ~//~ Verify NO_INTERRUPT flag set in avail ring (avail_base = 11708000)
                fr d-_-b avail_flags ~> hr_memory_read_u16 11708000 // >_<
                vibe (avail_flags &> 1) "#,
            "!_=",
            r#" 1 {uwu}
                    cooked (0 -_- 4) >_<
                {owo}

                ~//~ Process 0 packets in poll mode: switches back to 0 (Interrupt)
                fr d-_-b m3 ~> virtqueue_update_adaptive_mode 11700000 / 0 // >_<
                vibe m3 "#,
            "!_=",
            r#" 0 {uwu}
                    cooked (0 -_- 5) >_<
                {owo}

                ~//~ Verify NO_INTERRUPT flag cleared
                fr d-_-b avail_flags_cleared ~> hr_memory_read_u16 11708000 // >_<
                vibe (avail_flags_cleared &> 1) "#,
            "!_=",
            r#" 0 {uwu}
                    cooked (0 -_- 6) >_<
                {owo}

                cooked 200 >_<
            {owo}

            test_adaptive_polling // >_<
        "#
        )
    );

    let (val, _) = eval_hr_code(&combined_src);
    if let Value::Int(n) = val {
        assert_eq!(n, 200);
    } else {
        panic!("Expected Value::Int(200), got {:?}", val);
    }
}

#[test]
fn test_zero_copy_dma_buffer_recycle_pool() {
    reset_test_mem();
    let combined_src = format!(
        "{}\n{}\n{}\n{}",
        strip_tax_imports(INTERRUPTS_HR),
        strip_tax_imports(VIRTIO_RING_HR),
        strip_tax_imports(VIRTIO_NET_HR),
        concat!(
            r#"
            cook dma_translate_phys |d-_-b addr, d-_-b hi| ~> d-_-b {uwu}
                cooked addr >_<
            {owo}

            cook test_dma_recycle_pool || ~> d-_-b {uwu}
                dma_pool_init 11860000 / 11720000 / 2048 / 16 // >_<

                fr d-_-b avail0 ~> dma_pool_available 11860000 // >_<
                vibe avail0 "#,
            "!_=",
            r#" 16 {uwu}
                    cooked (0 -_- 1) >_<
                {owo}

                fr d-_-b buf1 ~> dma_pool_alloc 11860000 // >_<
                vibe buf1 "#,
            "!_=",
            r#" 11750720 {uwu}
                    cooked (0 -_- 2) >_<
                {owo}

                fr d-_-b avail1 ~> dma_pool_available 11860000 // >_<
                vibe avail1 "#,
            "!_=",
            r#" 15 {uwu}
                    cooked (0 -_- 3) >_<
                {owo}

                fr d-_-b free_res ~> dma_pool_free 11860000 / buf1 // >_<
                vibe free_res "#,
            "!_=",
            r#" 0 {uwu}
                    cooked (0 -_- 4) >_<
                {owo}

                fr d-_-b avail2 ~> dma_pool_available 11860000 // >_<
                vibe avail2 "#,
            "!_=",
            r#" 16 {uwu}
                    cooked (0 -_- 5) >_<
                {owo}

                ~//~ Initialize virtio-net recycle pools & bind queue MSI-X
                virtio_net_init 1000 // >_<
                virtio_net_init_recycle_pools // >_<
                virtio_net_bind_queue_msix 0 / 2 / 1 // >_<
                virtio_net_enable_adaptive_polling 8 // >_<

                fr d-_-b net_rx_avail ~> dma_pool_available MEM_VIRTIO_NET_RX_POOL // >_<
                vibe net_rx_avail "#,
            "!_=",
            r#" 64 {uwu}
                    cooked (0 -_- 6) >_<
                {owo}

                cooked 300 >_<
            {owo}

            test_dma_recycle_pool // >_<
        "#
        )
    );

    let (val, _) = eval_hr_code(&combined_src);
    if let Value::Int(n) = val {
        assert_eq!(n, 300);
    } else {
        panic!("Expected Value::Int(300), got {:?}", val);
    }
}
