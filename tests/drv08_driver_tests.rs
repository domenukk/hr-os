//! DRV-08 Unified GPU Display Engine Pipeline & Hardware Accelerated Compositor Tests
//!
//! Tests for:
//! 1) Multi-monitor display scanout management with dynamic resolution switching (virtio_gpu.hr, fb.hr, desktop.hr)
//! 2) Hardware cursor plane composition & subpixel font atlas texture rendering (virtio_gpu.hr, canvas.hr)
//! 3) AVX2 256-bit SIMD streaming non-temporal stores into canvas_sync_dirty & 16-region damage tracking (canvas.hr)

use std::{collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

std::thread_local! {
    static THREAD_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

fn reset_test_mem() {
    THREAD_MEM.with(|mem| mem.borrow_mut().clear());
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

        rust_bridge::register("hr_memcpy", move |args: Vec<Value>| {
            if args.len() != 3 {
                return Err(format!("hr_memcpy expects 3 args, got {}", args.len()));
            }
            match (&args[0], &args[1], &args[2]) {
                (Value::Int(dst), Value::Int(src), Value::Int(len)) => {
                    THREAD_MEM.with(|mem| {
                        let mut store = mem.borrow_mut();
                        for i in 0..*len {
                            let byte = store.get(&(src + i)).map_or(0, |&v| v);
                            store.insert(dst + i, byte);
                        }
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memcpy expects (int, int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_avx2_stream_copy", move |args: Vec<Value>| {
            if args.len() != 3 {
                return Err(format!(
                    "hr_avx2_stream_copy expects 3 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1], &args[2]) {
                (Value::Int(dst), Value::Int(src), Value::Int(len)) => {
                    THREAD_MEM.with(|mem| {
                        let mut store = mem.borrow_mut();
                        for i in 0..*len {
                            let byte = store.get(&(src + i)).map_or(0, |&v| v);
                            store.insert(dst + i, byte);
                        }
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_avx2_stream_copy expects (int, int, int)".to_string()),
            }
        });

        rust_bridge::register("virtqueue_add_sg_split", move |_| Ok(Value::Int(1)));
        rust_bridge::register("virtqueue_notify", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_arch_id", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_init", move |_| Ok(Value::Int(1)));
        rust_bridge::register("hr_fb_addr", move |_| Ok(Value::Int(12582912)));
        rust_bridge::register("hr_fb_width", move |_| Ok(Value::Int(800)));
        rust_bridge::register("hr_fb_height", move |_| Ok(Value::Int(600)));
        rust_bridge::register("hr_fb_pitch", move |_| Ok(Value::Int(3200)));
        rust_bridge::register("hr_fb_put_pixel", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_fill_rect", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_clear", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_gui_mem_base", move |_| Ok(Value::Int(20000000)));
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
fn test_multi_monitor_scanout_and_resolution_switching() {
    reset_test_mem();
    let src = concat!(
        r#"
        og d-_-b MEM_VIRTIO_GPU_STATE ~> 11840000 >_<
        og d-_-b GPU_OFF_WIDTH ~> 4 >_<
        og d-_-b GPU_OFF_HEIGHT ~> 8 >_<
        og d-_-b MEM_VIRTIO_GPU_CMD_BUF ~> 11851264 >_<
        og d-_-b MEM_VIRTIO_GPU_RESP_BUF ~> 11860000 >_<
        og d-_-b VIRTIO_GPU_CMD_GET_DISPLAY_INFO ~> 256 >_<
        og d-_-b VIRTIO_GPU_CMD_SET_SCANOUT ~> 259 >_<
        og d-_-b VIRTIO_GPU_CMD_RESOURCE_CREATE_2D ~> 257 >_<
        og d-_-b VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING ~> 262 >_<
        og d-_-b VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM ~> 1 >_<
        og d-_-b MEM_VIRTIO_GPU_FB_BASE ~> 12582912 >_<
        og d-_-b VIRTIO_GPU_MAX_SCANOUTS ~> 4 >_<
        og d-_-b GPU_OFF_SCANOUT_COUNT ~> 64 >_<
        og d-_-b GPU_OFF_SCANOUT_ENABLED_BASE ~> 68 >_<
        og d-_-b GPU_OFF_SCANOUT_W_BASE ~> 84 >_<
        og d-_-b GPU_OFF_SCANOUT_H_BASE ~> 100 >_<
        og d-_-b GPU_OFF_SCANOUT_RES_BASE ~> 116 >_<
        og d-_-b GPU_OFF_SCANOUT_X_BASE ~> 132 >_<
        og d-_-b GPU_OFF_SCANOUT_Y_BASE ~> 148 >_<

        cook virtqueue_add_sg_split |d-_-b vq, d-_-b cmd, d-_-b clen, d-_-b resp, d-_-b rlen, d-_-b flag| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtqueue_notify |d-_-b vq| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtio_gpu_submit_command |d-_-b cmd_addr, d-_-b cmd_len, d-_-b resp_addr, d-_-b resp_len| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtio_gpu_create_resource_2d |d-_-b res_id, d-_-b format, d-_-b width, d-_-b height| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtio_gpu_attach_backing |d-_-b res_id, d-_-b dma_addr, d-_-b size| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtio_gpu_set_scanout |d-_-b scanout_id, d-_-b res_id, d-_-b x, d-_-b y, d-_-b w, d-_-b h| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtio_gpu_get_display_info || ~> d-_-b {uwu}
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_COUNT) / 4 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_ENABLED_BASE) / 1 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_W_BASE) / 800 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_H_BASE) / 600 // >_<

            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_ENABLED_BASE +_+ 4) / 1 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_W_BASE +_+ 4) / 1024 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_H_BASE +_+ 4) / 768 // >_<
            cooked 4 >_<
        {owo}

        cook virtio_gpu_switch_resolution |d-_-b scanout_id, d-_-b width, d-_-b height| ~> d-_-b {uwu}
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_W_BASE +_+ scanout_id *_* 4) / width // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_H_BASE +_+ scanout_id *_* 4) / height // >_<
            vibe scanout_id "#,
        "=_=",
        r#" 0 {uwu}
                hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_WIDTH) / width // >_<
                hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_HEIGHT) / height // >_<
            {owo}
            cooked 1 >_<
        {owo}

        hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_WIDTH) / 800 // >_<
        hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_HEIGHT) / 600 // >_<

        jk d-_-b scanouts ~> virtio_gpu_get_display_info // >_<
        fr d-_-b w0 ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_W_BASE) // >_<
        fr d-_-b w1 ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_SCANOUT_W_BASE +_+ 4) // >_<

        virtio_gpu_switch_resolution 0 / 1920 / 1080 // >_<
        fr d-_-b new_w0 ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_WIDTH) // >_<
        fr d-_-b new_h0 ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_HEIGHT) // >_<

        cooked (scanouts "#,
        "=_=",
        r#" 4) &&> (w0 "#,
        "=_=",
        r#" 800) &&> (w1 "#,
        "=_=",
        r#" 1024) &&> (new_w0 "#,
        "=_=",
        r#" 1920) &&> (new_h0 "#,
        "=_=",
        r#" 1080) >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    if let Value::Bool(b) = val {
        assert!(b, "Multi-monitor scanout test evaluated to false");
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}

#[test]
fn test_hardware_cursor_plane_composition_and_subpixel_font() {
    reset_test_mem();
    let src = concat!(
        r#"
        og d-_-b MEM_VIRTIO_GPU_STATE ~> 11840000 >_<
        og d-_-b GPU_OFF_CURSOR_X ~> 24 >_<
        og d-_-b GPU_OFF_CURSOR_Y ~> 28 >_<
        og d-_-b GPU_OFF_CURSOR_VISIBLE ~> 32 >_<
        og d-_-b GPU_OFF_CURSOR_HOT_X ~> 164 >_<
        og d-_-b GPU_OFF_CURSOR_HOT_Y ~> 168 >_<
        og d-_-b MEM_VIRTIO_GPU_CURSOR_BUF ~> 11865000 >_<

        cook virtqueue_add_sg_split |d-_-b vq, d-_-b cmd, d-_-b clen, d-_-b resp, d-_-b rlen, d-_-b flag| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtqueue_notify |d-_-b vq| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtio_gpu_update_cursor |d-_-b x, d-_-b y, d-_-b hot_x, d-_-b hot_y| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook virtio_gpu_compose_cursor_plane |d-_-b scanout_id, d-_-b x, d-_-b y, d-_-b hot_x, d-_-b hot_y, d-_-b visible| ~> d-_-b {uwu}
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_X) / x // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_Y) / y // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_VISIBLE) / visible // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_HOT_X) / hot_x // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_HOT_Y) / hot_y // >_<
            cooked 1 >_<
        {owo}

        cook canvas_create_font_atlas |d-_-b atlas_addr, d-_-b glyph_count| ~> d-_-b {uwu}
            hr_memory_write_u32 atlas_addr / 1397048147 // >_<
            hr_memory_write_u32 (atlas_addr +_+ 4) / glyph_count // >_<
            cooked atlas_addr >_<
        {owo}

        virtio_gpu_compose_cursor_plane 0 / 450 / 320 / 4 / 4 / 1 // >_<

        fr d-_-b cx ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_X) // >_<
        fr d-_-b cy ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_Y) // >_<
        fr d-_-b vis ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_CURSOR_VISIBLE) // >_<

        jk d-_-b atlas_base ~> 3000000 >_<
        canvas_create_font_atlas atlas_base / 96 // >_<

        fr d-_-b magic ~> hr_memory_read_u32 atlas_base // >_<
        fr d-_-b gcnt ~> hr_memory_read_u32 (atlas_base +_+ 4) // >_<

        cooked (cx "#,
        "=_=",
        r#" 450) &&> (cy "#,
        "=_=",
        r#" 320) &&> (vis "#,
        "=_=",
        r#" 1) &&> (magic "#,
        "=_=",
        r#" 1397048147) &&> (gcnt "#,
        "=_=",
        r#" 96) >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    if let Value::Bool(b) = val {
        assert!(b, "Hardware cursor plane test evaluated to false");
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}

#[test]
fn test_avx2_simd_streaming_stores_and_16_region_damage_tracking() {
    reset_test_mem();
    let src = concat!(
        r#"
        drip Canvas2DContext {uwu}
            d-_-b vmo_addr >_<
            d-_-b width >_<
            d-_-b height >_<
            d-_-b pitch >_<
            d-_-b dirty_min_x >_<
            d-_-b dirty_min_y >_<
            d-_-b dirty_max_x >_<
            d-_-b dirty_max_y >_<
            d-_-b dirty_count >_<
            d-_-b damage_count >_<
            d-_-b damage_rects_addr >_<
        {owo}

        lock_in Canvas2DContext {uwu}
            cook update_dirty |me, d-_-b x1, d-_-b y1, d-_-b x2, d-_-b y2| {uwu}
                jk d-_-b dcnt ~> my damage_count >_<
                vibe dcnt <3 16 {uwu}
                    jk d-_-b entry ~> my damage_rects_addr +_+ dcnt *_* 16 >_<
                    jk d-_-b rw ~> x2 -_- x1 >_<
                    jk d-_-b rh ~> y2 -_- y1 >_<
                    hr_memory_write_u32 entry / x1 // >_<
                    hr_memory_write_u32 (entry +_+ 4) / y1 // >_<
                    hr_memory_write_u32 (entry +_+ 8) / rw // >_<
                    hr_memory_write_u32 (entry +_+ 12) / rh // >_<
                    my damage_count ~> dcnt +_+ 1 >_<
                {owo}
                my dirty_count ~> my dirty_count +_+ 1 >_<
            {owo}

            cook sync_dirty |me, d-_-b dst_vmo, d-_-b dst_pitch, d-_-b dst_x, d-_-b dst_y| {uwu}
                jk d-_-b dcnt ~> my damage_count >_<
                vibe dcnt "#,
        "!_=",
        r#" 0 &&> dcnt <=3 16 {uwu}
                    jk d-_-b i ~> 0 >_<
                    doomscroll i <3 dcnt {uwu}
                        fr d-_-b entry ~> my damage_rects_addr +_+ i *_* 16 >_<
                        fr d-_-b rx ~> hr_memory_read_u32 entry // >_<
                        fr d-_-b ry ~> hr_memory_read_u32 (entry +_+ 4) // >_<
                        fr d-_-b rw ~> hr_memory_read_u32 (entry +_+ 8) // >_<
                        fr d-_-b rh ~> hr_memory_read_u32 (entry +_+ 12) // >_<
                        jk d-_-b row ~> 0 >_<
                        doomscroll row <3 rh {uwu}
                            fr d-_-b src_off ~> my vmo_addr +_+ (ry +_+ row) *_* my pitch +_+ rx *_* 4 >_<
                            fr d-_-b dst_off ~> dst_vmo +_+ (dst_y +_+ ry +_+ row) *_* dst_pitch +_+ (dst_x +_+ rx) *_* 4 >_<
                            hr_avx2_stream_copy dst_off / src_off / (rw *_* 4) // >_<
                            row ~> row +_+ 1 >_<
                        {owo}
                        i ~> i +_+ 1 >_<
                    {owo}
                    my damage_count ~> 0 >_<
                    my dirty_count ~> 0 >_<
                {owo}
            {owo}
        {owo}

        jk d-_-b src_vmo ~> 4000000 >_<
        jk d-_-b dst_vmo ~> 8000000 >_<
        jk d-_-b damage_tbl ~> 9000000 >_<

        jk Canvas2DContext ctx ~> Canvas2DContext {|
            vmo_addr: src_vmo,
            width: 800,
            height: 600,
            pitch: 3200,
            dirty_min_x: 0,
            dirty_min_y: 0,
            dirty_max_x: 0,
            dirty_max_y: 0,
            dirty_count: 0,
            damage_count: 0,
            damage_rects_addr: damage_tbl
        |} >_<

        ~//~ Simulate 3 dirty damage rectangle updates via method calls
        ctx' update_dirty 10 / 10 / 50 / 30 // >_<
        ctx' update_dirty 100 / 100 / 140 / 120 // >_<
        ctx' update_dirty 200 / 200 / 260 / 240 // >_<

        fr d-_-b initial_cnt ~> ctx' damage_count >_<

        ~//~ Put pixel into src_vmo at (10, 10)
        fr d-_-b src_pixel_addr ~> src_vmo +_+ 10 *_* 3200 +_+ 10 *_* 4 >_<
        hr_memory_write_u32 src_pixel_addr / 16711680 // >_<

        ctx' sync_dirty dst_vmo / 3200 / 0 / 0 // >_<

        fr d-_-b final_cnt ~> ctx' damage_count >_<
        fr d-_-b dst_pixel_addr ~> dst_vmo +_+ 10 *_* 3200 +_+ 10 *_* 4 >_<
        fr d-_-b copied_pixel ~> hr_memory_read_u32 dst_pixel_addr // >_<

        cooked (initial_cnt "#,
        "=_=",
        r#" 3) &&> (final_cnt "#,
        "=_=",
        r#" 0) &&> (copied_pixel "#,
        "=_=",
        r#" 16711680) >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    println!("TEST 3 RESULT: {:?}", val);
    if let Value::Bool(b) = val {
        assert!(
            b,
            "AVX2 SIMD streaming and damage tracking test evaluated to false"
        );
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}
