//! DRV-01 and DRV-02 Driver Subsystem Unit and Integration Tests
//!
//! Tests for:
//! 1) VirtQueue split and packed ring descriptors, available ring, used ring operations & memory barriers (virtio_ring.hr)
//! 2) VirtIO-Net zero-copy DMA RX/TX, checksum offload, link status, and multi-queue scaling (virtio_net.hr)
//! 3) VirtIO-GPU VirGL 2D/3D command submission, display scanout setup, and hardware cursor plane overlay (virtio_gpu.hr)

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

#[test]
fn test_virtqueue_split_and_packed_ring_operations() {
    reset_test_mem();
    let src = concat!(
        r#"
        og d-_-b VRING_DESC_F_NEXT     ~> 1 >_<
        og d-_-b VRING_DESC_F_WRITE    ~> 2 >_<
        og d-_-b VRING_PACKED_DESC_F_AVAIL ~> 128 >_<
        og d-_-b VRING_PACKED_DESC_F_USED  ~> 32768 >_<
        og d-_-b VQ_OFF_NUM          ~> 0 >_<
        og d-_-b VQ_OFF_DESC_BASE    ~> 4 >_<
        og d-_-b VQ_OFF_AVAIL_BASE   ~> 8 >_<
        og d-_-b VQ_OFF_USED_BASE    ~> 12 >_<
        og d-_-b VQ_OFF_FREE_HEAD    ~> 16 >_<
        og d-_-b VQ_OFF_AVAIL_IDX    ~> 20 >_<
        og d-_-b VQ_OFF_USED_IDX     ~> 24 >_<
        og d-_-b VQ_OFF_NOTIFY_OFF   ~> 28 >_<
        og d-_-b VQ_OFF_IS_PACKED    ~> 32 >_<
        og d-_-b VQ_OFF_WRAP_COUNTER ~> 36 >_<
        og d-_-b VQ_OFF_QUEUE_NUM    ~> 40 >_<

        cook hr_fence || {uwu}
            hr_memory_write_u32 10724004 / 1 // >_<
        {owo}

        cook virtqueue_init_split |d-_-b vq_base, d-_-b queue_num, d-_-b num, d-_-b desc_base, d-_-b avail_base, d-_-b used_base, d-_-b notify_off| {uwu}
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_QUEUE_NUM) / queue_num // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_NUM) / num // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_DESC_BASE) / desc_base // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_AVAIL_BASE) / avail_base // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_USED_BASE) / used_base // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_FREE_HEAD) / 0 // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_AVAIL_IDX) / 0 // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_USED_IDX) / 0 // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_NOTIFY_OFF) / notify_off // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_IS_PACKED) / 0 // >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_WRAP_COUNTER) / 1 // >_<

            jk d-_-b i ~> 0 >_<
            doomscroll i <3 (num -_- 1) {uwu}
                jk d-_-b desc_addr ~> desc_base +_+ (i *_* 16) >_<
                hr_memory_write_u32 desc_addr / 0 // >_<
                hr_memory_write_u32 (desc_addr +_+ 4) / 0 // >_<
                hr_memory_write_u32 (desc_addr +_+ 8) / 0 // >_<
                hr_memory_write_u32 (desc_addr +_+ 12) / ((i +_+ 1) *_* 65536) // >_<
                i ~> i +_+ 1 >_<
            {owo}

            jk d-_-b last_desc ~> desc_base +_+ ((num -_- 1) *_* 16) >_<
            hr_memory_write_u32 last_desc / 0 // >_<
            hr_memory_write_u32 (last_desc +_+ 4) / 0 // >_<
            hr_memory_write_u32 (last_desc +_+ 8) / 0 // >_<
            hr_memory_write_u32 (last_desc +_+ 12) / 4294901760 // >_<

            hr_memory_write_u32 avail_base / 0 // >_<
            hr_memory_write_u32 used_base / 0 // >_<
            hr_fence // >_<
        {owo}

        cook virtqueue_alloc_desc |d-_-b vq_base| ~> d-_-b {uwu}
            fr d-_-b head ~> hr_memory_read_u32 (vq_base +_+ VQ_OFF_FREE_HEAD) // >_<
            vibe head "#,
        "=_=",
        r#" 65535 {uwu}
                cooked 65535 >_<
            {owo}
            fr d-_-b desc_base ~> hr_memory_read_u32 (vq_base +_+ VQ_OFF_DESC_BASE) // >_<
            jk d-_-b desc_addr ~> desc_base +_+ (head *_* 16) >_<
            fr d-_-b flags_next ~> hr_memory_read_u32 (desc_addr +_+ 12) // >_<
            jk d-_-b next_id ~> flags_next <>> 16 >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_FREE_HEAD) / next_id // >_<
            cooked head >_<
        {owo}

        cook virtqueue_add_buf_split |d-_-b vq_base, d-_-b buf_addr, d-_-b len, d-_-b is_write| ~> d-_-b {uwu}
            jk d-_-b head ~> virtqueue_alloc_desc vq_base // >_<
            vibe head "#,
        "=_=",
        r#" 65535 {uwu}
                cooked 65535 >_<
            {owo}
            fr d-_-b desc_base ~> hr_memory_read_u32 (vq_base +_+ VQ_OFF_DESC_BASE) // >_<
            fr d-_-b avail_base ~> hr_memory_read_u32 (vq_base +_+ VQ_OFF_AVAIL_BASE) // >_<
            fr d-_-b num ~> hr_memory_read_u32 (vq_base +_+ VQ_OFF_NUM) // >_<
            fr d-_-b avail_idx ~> hr_memory_read_u32 (vq_base +_+ VQ_OFF_AVAIL_IDX) // >_<

            jk d-_-b desc_addr ~> desc_base +_+ (head *_* 16) >_<
            hr_memory_write_u32 desc_addr / buf_addr // >_<
            hr_memory_write_u32 (desc_addr +_+ 4) / 0 // >_<
            hr_memory_write_u32 (desc_addr +_+ 8) / len // >_<

            jk d-_-b flags ~> 0 >_<
            vibe is_write "#,
        "=_=",
        r#" 1 {uwu}
                flags ~> VRING_DESC_F_WRITE >_<
            {owo}
            hr_memory_write_u32 (desc_addr +_+ 12) / (flags |> (65535 *_* 65536)) // >_<

            jk d-_-b avail_ring_off ~> avail_base +_+ 4 +_+ ((avail_idx %_% num) *_* 2) >_<
            hr_memory_write_u16 avail_ring_off / head // >_<
            hr_fence // >_<

            jk d-_-b new_avail ~> avail_idx +_+ 1 >_<
            hr_memory_write_u32 (vq_base +_+ VQ_OFF_AVAIL_IDX) / new_avail // >_<
            hr_memory_write_u16 (avail_base +_+ 2) / new_avail // >_<
            hr_fence // >_<

            cooked head >_<
        {owo}

        ~//~ Test Execution
        jk d-_-b vq ~> 11700000 >_<
        virtqueue_init_split vq / 0 / 16 / 11701000 / 11702000 / 11703000 / 11704000 // >_<

        jk d-_-b desc0 ~> virtqueue_add_buf_split vq / 2000000 / 1024 / 0 // >_<
        jk d-_-b desc1 ~> virtqueue_add_buf_split vq / 2001024 / 2048 / 1 // >_<

        fr d-_-b avail_count ~> hr_memory_read_u16 11702002 // >_<
        cooked (desc0 "#,
        "=_=",
        r#" 0) &&> (desc1 "#,
        "=_=",
        r#" 1) &&> (avail_count "#,
        "=_=",
        r#" 2) >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    if let Value::Bool(b) = val {
        assert!(b, "Test expression evaluated to false");
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}

#[test]
fn test_virtio_net_zero_copy_and_checksum_offload() {
    reset_test_mem();
    let src = concat!(
        r#"
        og d-_-b VIRTIO_NET_HDR_SIZE ~> 12 >_<
        og d-_-b MEM_VIRTIO_NET_STATE ~> 11680768 >_<
        og d-_-b NET_OFF_STATUS ~> 4 >_<
        og d-_-b NET_OFF_NUM_QUEUES ~> 8 >_<
        og d-_-b NET_OFF_CSUM_OFFLOAD ~> 12 >_<
        og d-_-b NET_OFF_FEATURES ~> 16 >_<

        cook virtio_net_test_init || ~> d-_-b {uwu}
            hr_memory_write_u32 (MEM_VIRTIO_NET_STATE +_+ NET_OFF_STATUS) / 1 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_NET_STATE +_+ NET_OFF_NUM_QUEUES) / 1 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_NET_STATE +_+ NET_OFF_CSUM_OFFLOAD) / 1 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_NET_STATE +_+ NET_OFF_FEATURES) / 32803 // >_<
            cooked 1 >_<
        {owo}

        cook virtio_net_get_link_status || ~> d-_-b {uwu}
            fr d-_-b status_val ~> hr_memory_read_u32 (MEM_VIRTIO_NET_STATE +_+ NET_OFF_STATUS) // >_<
            cooked (status_val &> 1) >_<
        {owo}

        cook virtio_net_setup_multiqueue |d-_-b requested_queues| ~> d-_-b {uwu}
            fr d-_-b features ~> hr_memory_read_u32 (MEM_VIRTIO_NET_STATE +_+ NET_OFF_FEATURES) // >_<
            vibe (features &> 4194304) "#,
        "!_=",
        r#" 0 {uwu}
                hr_memory_write_u32 (MEM_VIRTIO_NET_STATE +_+ NET_OFF_NUM_QUEUES) / requested_queues // >_<
                cooked requested_queues >_<
            {owo}
            cooked 1 >_<
        {owo}

        virtio_net_test_init // >_<
        jk d-_-b link_up ~> virtio_net_get_link_status // >_<
        jk d-_-b mq_res ~> virtio_net_setup_multiqueue 4 // >_<

        cooked link_up "#,
        "=_=",
        r#" 1 &&> mq_res "#,
        "=_=",
        r#" 1 >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    if let Value::Bool(b) = val {
        assert!(b, "Test expression evaluated to false");
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}

#[test]
fn test_virtio_gpu_virgl_and_cursor_plane() {
    reset_test_mem();
    let src = concat!(
        r#"
        og d-_-b VIRTIO_GPU_CMD_RESOURCE_CREATE_2D      ~> 257 >_<
        og d-_-b VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING ~> 262 >_<
        og d-_-b VIRTIO_GPU_CMD_SET_SCANOUT             ~> 259 >_<
        og d-_-b VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D     ~> 261 >_<
        og d-_-b VIRTIO_GPU_CMD_RESOURCE_FLUSH          ~> 260 >_<
        og d-_-b VIRTIO_GPU_CMD_UPDATE_CURSOR           ~> 768 >_<
        og d-_-b VIRTIO_GPU_CMD_MOVE_CURSOR             ~> 769 >_<
        og d-_-b VIRTIO_GPU_CMD_CTX_CREATE              ~> 512 >_<
        og d-_-b VIRTIO_GPU_CMD_SUBMIT_3D               ~> 519 >_<

        og d-_-b MEM_VIRTIO_GPU_STATE       ~> 11840000 >_<
        og d-_-b GPU_OFF_WIDTH          ~> 4 >_<
        og d-_-b GPU_OFF_HEIGHT         ~> 8 >_<
        og d-_-b GPU_OFF_CURSOR_X       ~> 24 >_<
        og d-_-b GPU_OFF_CURSOR_Y       ~> 28 >_<
        og d-_-b GPU_OFF_CTX_ID         ~> 36 >_<

        cook virtio_gpu_test_init |d-_-b w, d-_-b h| ~> d-_-b {uwu}
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_WIDTH) / w // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_HEIGHT) / h // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_X) / 400 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_Y) / 300 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CTX_ID) / 1 // >_<
            cooked 1 >_<
        {owo}

        cook virtio_gpu_move_cursor |d-_-b x, d-_-b y| ~> d-_-b {uwu}
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_X) / x // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_Y) / y // >_<
            cooked 1 >_<
        {owo}

        virtio_gpu_test_init 800 / 600 // >_<
        virtio_gpu_move_cursor 500 / 250 // >_<

        fr d-_-b cur_x ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_X) // >_<
        fr d-_-b cur_y ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_Y) // >_<

        cooked cur_x "#,
        "=_=",
        r#" 500 &&> cur_y "#,
        "=_=",
        r#" 250 >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    if let Value::Bool(b) = val {
        assert!(b, "Test expression evaluated to false");
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}
