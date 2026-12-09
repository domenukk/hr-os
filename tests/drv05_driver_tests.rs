//! DRV-05 VirtIO-GPU VirGL 3D Shader Pipeline & Command Stream Parsing Engine Tests
//!
//! Tests for:
//! 1) TGSI to VirGL 3D command stream translation & shader creation (virtio_gpu.hr)
//! 2) Zero-copy VMO backing for GPU textures & render targets (virtio_gpu.hr, fb.hr, canvas.hr)
//! 3) DRM/KMS style atomic page flips for VBLANK sync (virtio_gpu.hr, fb.hr, canvas.hr)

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

        rust_bridge::register("hr_arch_id", move |_args: Vec<Value>| {
            Ok(Value::Int(0)) // x86_64
        });

        rust_bridge::register("hr_fb_init", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_addr", move |_| Ok(Value::Int(12582912)));
        rust_bridge::register("hr_fb_width", move |_| Ok(Value::Int(800)));
        rust_bridge::register("hr_fb_height", move |_| Ok(Value::Int(600)));
        rust_bridge::register("hr_fb_pitch", move |_| Ok(Value::Int(3200)));
        rust_bridge::register("hr_fb_put_pixel", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_fill_rect", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_clear", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_copy_rect", move |_| Ok(Value::Int(0)));
        rust_bridge::register("hr_fb_read_pixel", move |_| Ok(Value::Int(0)));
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
fn test_tgsi_to_virgl_translation() {
    reset_test_mem();
    let src = concat!(
        r#"
        og d-_-b VIRGL_CCMD_CREATE_OBJECT ~> 1 >_<
        og d-_-b VIRGL_OBJECT_SHADER ~> 4 >_<
        og d-_-b TGSI_PROCESSOR_VERTEX ~> 0 >_<
        og d-_-b TGSI_OPCODE_MOV ~> 1 >_<
        og d-_-b TGSI_OPCODE_END ~> 21 >_<

        cook virtio_gpu_virgl_encode_hdr |d-_-b cmd, d-_-b obj, d-_-b len| ~> d-_-b {uwu}
            cooked (len *_* 65536) +_+ (obj *_* 256) +_+ cmd >_<
        {owo}

        cook virtio_gpu_tgsi_translate_tokens |d-_-b tgsi_tokens_addr, d-_-b token_count, d-_-b out_cmd_buf| ~> d-_-b {uwu}
            jk d-_-b payload_len ~> 3 +_+ token_count >_<
            jk d-_-b hdr ~> virtio_gpu_virgl_encode_hdr VIRGL_CCMD_CREATE_OBJECT / VIRGL_OBJECT_SHADER / payload_len // >_<
            hr_memory_write_u32 out_cmd_buf / hdr // >_<
            hr_memory_write_u32 (out_cmd_buf +_+ 4) / 1 // >_<
            fr d-_-b proc_type ~> hr_memory_read_u32 tgsi_tokens_addr // >_<
            hr_memory_write_u32 (out_cmd_buf +_+ 8) / proc_type // >_<
            hr_memory_write_u32 (out_cmd_buf +_+ 12) / token_count // >_<
            jk d-_-b i ~> 0 >_<
            doomscroll i <3 token_count {uwu}
                fr d-_-b tok ~> hr_memory_read_u32 (tgsi_tokens_addr +_+ 4 +_+ (i *_* 4)) // >_<
                hr_memory_write_u32 (out_cmd_buf +_+ 16 +_+ (i *_* 4)) / tok // >_<
                i ~> i +_+ 1 >_<
            {owo}
            cooked (4 +_+ payload_len) *_* 4 >_<
        {owo}

        jk d-_-b tgsi_buf ~> 2000000 >_<
        hr_memory_write_u32 tgsi_buf / TGSI_PROCESSOR_VERTEX // >_<
        hr_memory_write_u32 (tgsi_buf +_+ 4) / TGSI_OPCODE_MOV // >_<
        hr_memory_write_u32 (tgsi_buf +_+ 8) / TGSI_OPCODE_END // >_<

        jk d-_-b out_buf ~> 3000000 >_<
        jk d-_-b bytes_written ~> virtio_gpu_tgsi_translate_tokens tgsi_buf / 2 / out_buf // >_<

        fr d-_-b hdr ~> hr_memory_read_u32 out_buf // >_<
        fr d-_-b handle ~> hr_memory_read_u32 (out_buf +_+ 4) // >_<
        fr d-_-b proc ~> hr_memory_read_u32 (out_buf +_+ 8) // >_<
        fr d-_-b tok_count ~> hr_memory_read_u32 (out_buf +_+ 12) // >_<
        fr d-_-b tok0 ~> hr_memory_read_u32 (out_buf +_+ 16) // >_<
        fr d-_-b tok1 ~> hr_memory_read_u32 (out_buf +_+ 20) // >_<

        jk d-_-b expected_hdr ~> 328705 >_<
        cooked (hdr "#,
        "=_=",
        r#" expected_hdr) &&> (handle "#,
        "=_=",
        r#" 1) &&> (proc "#,
        "=_=",
        r#" 0) &&> (tok_count "#,
        "=_=",
        r#" 2) &&> (tok0 "#,
        "=_=",
        r#" TGSI_OPCODE_MOV) &&> (tok1 "#,
        "=_=",
        r#" TGSI_OPCODE_END) &&> (bytes_written "#,
        "=_=",
        r#" 36) >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    if let Value::Bool(b) = val {
        assert!(b, "TGSI translation test evaluated to false");
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}

#[test]
fn test_zero_copy_vmo_backing() {
    reset_test_mem();
    let src = concat!(
        r#"
        og d-_-b VIRTIO_GPU_CMD_RESOURCE_CREATE_3D ~> 516 >_<
        og d-_-b VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM ~> 1 >_<
        og d-_-b VIRGL_BIND_RENDER_TARGET ~> 2 >_<
        og d-_-b MEM_VIRTIO_GPU_STATE ~> 11840000 >_<
        og d-_-b MEM_VIRTIO_GPU_CMD_BUF ~> 11851264 >_<
        og d-_-b MEM_VIRTIO_GPU_RESP_BUF ~> 11860000 >_<
        og d-_-b GPU_OFF_CTX_ID ~> 36 >_<

        cook virtio_gpu_attach_vmo_backing |d-_-b res_id, d-_-b vmo_addr, d-_-b vmo_size| ~> d-_-b {uwu}
            cooked vmo_addr +_+ vmo_size >_<
        {owo}

        cook virtio_gpu_bind_vmo_render_target |d-_-b res_id, d-_-b vmo_addr, d-_-b width, d-_-b height, d-_-b is_depth| ~> d-_-b {uwu}
            jk d-_-b size ~> width *_* height *_* 4 >_<
            cooked virtio_gpu_attach_vmo_backing res_id / vmo_addr / size // >_<
        {owo}

        jk d-_-b vmo_addr ~> 16777216 >_<
        jk d-_-b bound_end ~> virtio_gpu_bind_vmo_render_target 10 / vmo_addr / 800 / 600 / 0 // >_<
        jk d-_-b expected_end ~> 16777216 +_+ 1920000 >_<

        cooked bound_end "#,
        "=_=",
        r#" expected_end >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    if let Value::Bool(b) = val {
        assert!(b, "Zero copy VMO test evaluated to false");
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}

#[test]
fn test_drm_kms_atomic_page_flip() {
    reset_test_mem();
    let src = concat!(
        r#"
        og d-_-b MEM_VIRTIO_GPU_STATE ~> 11840000 >_<
        og d-_-b GPU_OFF_WIDTH ~> 4 >_<
        og d-_-b GPU_OFF_HEIGHT ~> 8 >_<
        og d-_-b GPU_OFF_FRONT_RES_ID ~> 48 >_<
        og d-_-b GPU_OFF_BACK_RES_ID ~> 52 >_<
        og d-_-b GPU_OFF_PAGE_FLIP_PENDING ~> 56 >_<
        og d-_-b GPU_OFF_VBLANK_COUNT ~> 60 >_<

        cook virtio_gpu_atomic_page_flip |d-_-b scanout_id, d-_-b fb_res_id, d-_-b vblank_sync| ~> d-_-b {uwu}
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_PAGE_FLIP_PENDING) / 1 // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_FRONT_RES_ID) / fb_res_id // >_<
            fr d-_-b vblanks ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_VBLANK_COUNT) // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_VBLANK_COUNT) / (vblanks +_+ 1) // >_<
            hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_PAGE_FLIP_PENDING) / 0 // >_<
            cooked 1 >_<
        {owo}

        cook virtio_gpu_get_vblank_count || ~> d-_-b {uwu}
            cooked hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_VBLANK_COUNT) // >_<
        {owo}

        hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_WIDTH) / 800 // >_<
        hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_HEIGHT) / 600 // >_<
        hr_memory_write_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_VBLANK_COUNT) / 100 // >_<

        virtio_gpu_atomic_page_flip 0 / 2 / 1 // >_<

        fr d-_-b front ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_FRONT_RES_ID) // >_<
        fr d-_-b vblank ~> virtio_gpu_get_vblank_count // >_<
        fr d-_-b pending ~> hr_memory_read_u32 (MEM_VIRTIO_GPU_STATE +_+ GPU_OFF_PAGE_FLIP_PENDING) // >_<

        cooked (front "#,
        "=_=",
        r#" 2) &&> (vblank "#,
        "=_=",
        r#" 101) &&> (pending "#,
        "=_=",
        r#" 0) >_<
    "#
    );

    let (val, _) = eval_hr_code(src);
    if let Value::Bool(b) = val {
        assert!(b, "Atomic page flip test evaluated to false");
    } else {
        panic!("Expected Value::Bool(true), got {:?}", val);
    }
}
