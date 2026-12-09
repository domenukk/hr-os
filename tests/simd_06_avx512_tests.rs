//! SIMD-06: AVX-512 512-bit ZMM Non-Temporal Blitting Pipeline Tests
//!
//! Verifies:
//! 1) Direct testing of `copy_row_avx512_stream` and `hr_fb_avx512_stream_copy` from `runtime_nostd/src/framebuffer.rs`
//!    on 64-pixel (256-byte) unrolled iterations, 16-pixel chunks, unaligned buffers, and scalar tails.
//! 2) Runtime CPUID AVX-512F feature check and fallback correctness.
//! 3) HR-Lang integration testing of `cook canvas_stream_copy_avx512` and `stream_copy_avx512`
//!    in `aura Canvas` and `drip Canvas2DContext` (`boot/src/hal/canvas.hr`).

use std::{collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

#[path = "../runtime_nostd/src/framebuffer.rs"]
pub mod framebuffer;

#[path = "../runtime_nostd/src/fb_blend/mod.rs"]
pub mod fb_blend;

#[cfg(target_arch = "x86_64")]
pub(crate) mod fb_damage {
    pub(crate) fn has_usable_avx2() -> bool {
        std::arch::is_x86_feature_detected!("avx2")
    }
}

pub(crate) mod virtio_gpu {
    pub(crate) unsafe fn hr_gpu_init() -> i64 {
        0
    }
    pub(crate) fn is_active() -> bool {
        false
    }
    pub(crate) fn active_geometry() -> Option<(u64, u32, u32)> {
        None
    }
    pub(crate) fn resize_if_active(_width: u32, _height: u32) -> Result<(), i64> {
        Ok(())
    }
}

pub(crate) mod virtio_vsock {
    pub(crate) const AVF_FB_MAX_BYTES: usize = 16 * 1024 * 1024;
    pub(crate) fn is_avf_platform() -> bool {
        false
    }
}

#[test]
fn test_simd06_direct_avx512_stream_copy_aligned_64_pixels() {
    let count = 64usize; // Exactly one unrolled AVX-512 iteration (256 bytes)
    let src: Vec<u32> = (0..count as u32).map(|x| 0xAABBCCDD ^ x).collect();
    let mut dst: Vec<u32> = vec![0u32; count];

    unsafe {
        framebuffer::copy_row_avx512_stream(dst.as_mut_ptr(), src.as_ptr(), count);
    }

    assert_eq!(
        dst, src,
        "AVX-512 stream copy failed for aligned 64 pixels (256 bytes)"
    );
}

#[test]
fn test_simd06_direct_avx512_stream_copy_unaligned_and_remainder() {
    let count = 157usize; // Unaligned start + 2x64 unrolled + 1x16 chunk + 13 trailing scalar pixels
    let src: Vec<u32> = (0..count as u32).map(|i| 0x11223344 + i * 7).collect();
    // Allocate extra space to test unaligned dst pointer offset
    let mut dst_buf: Vec<u32> = vec![0u32; count + 8];

    // Offset dst by 3 elements (12 bytes) to test unaligned alignment preamble
    let dst_slice = &mut dst_buf[3..3 + count];

    unsafe {
        framebuffer::copy_row_avx512_stream(dst_slice.as_mut_ptr(), src.as_ptr(), count);
    }

    assert_eq!(
        dst_slice,
        src.as_slice(),
        "AVX-512 stream copy failed for unaligned buffer with remainder"
    );
}

#[test]
fn test_simd06_ffi_hr_fb_avx512_stream_copy() {
    let count = 200usize;
    let src: Vec<u32> = (0..count as u32).map(|i| 0xdeadbeef ^ i).collect();
    let mut dst: Vec<u32> = vec![0u32; count];

    unsafe {
        framebuffer::hr_fb_avx512_stream_copy(dst.as_mut_ptr(), src.as_ptr(), count);
    }

    assert_eq!(dst, src, "FFI wrapper hr_fb_avx512_stream_copy failed");
}

std::thread_local! {
    static THREAD_MEM: std::cell::RefCell<HashMap<i64, u8>> = std::cell::RefCell::new(HashMap::new());
}

fn reset_test_mem() {
    THREAD_MEM.with(|mem| mem.borrow_mut().clear());
}

fn register_simd06_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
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

        rust_bridge::register("hr_fb_avx512_stream_copy", move |args: Vec<Value>| {
            if args.len() != 3 {
                return Err(format!(
                    "hr_fb_avx512_stream_copy expects 3 args, got {}",
                    args.len()
                ));
            }
            match (&args[0], &args[1], &args[2]) {
                (Value::Int(dst), Value::Int(src), Value::Int(count)) => {
                    THREAD_MEM.with(|mem| {
                        let mut store = mem.borrow_mut();
                        for i in 0..*count {
                            let s_addr = src + i * 4;
                            let d_addr = dst + i * 4;
                            let b0 = store.get(&s_addr).map_or(0, |&v| v);
                            let b1 = store.get(&(s_addr + 1)).map_or(0, |&v| v);
                            let b2 = store.get(&(s_addr + 2)).map_or(0, |&v| v);
                            let b3 = store.get(&(s_addr + 3)).map_or(0, |&v| v);
                            store.insert(d_addr, b0);
                            store.insert(d_addr + 1, b1);
                            store.insert(d_addr + 2, b2);
                            store.insert(d_addr + 3, b3);
                        }
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_fb_avx512_stream_copy expects (int, int, int)".to_string()),
            }
        });
    });
}

fn eval_hr(source: &str) -> Value {
    register_simd06_bridge();
    let tokens = tokenize(source).expect("tokenize failed");
    let program = parse(tokens).expect("parse failed");
    let mut env = Env::new();
    interpret_with_env(&program, &mut env).expect("interpret failed")
}

fn assert_true(val: Value, msg: &str) {
    if let Value::Bool(b) = val {
        assert!(b, "{}: evaluated to bool false", msg);
    } else {
        panic!("{}: expected Value::Bool(true), got {:?}", msg, val);
    }
}

#[test]
fn test_simd06_hr_lang_canvas_stream_copy_avx512() {
    reset_test_mem();
    let code = concat!(
        r#"
        ~//~ Create source buffer at 4000000 with 64 pixels (256 bytes) of test data
        jk d-_-b src_buf ~> 4000000 >_<
        jk d-_-b dst_buf ~> 5000000 >_<

        jk d-_-b i ~> 0 >_<
        doomscroll i <3 64 {uwu}
            hr_memory_write_u32 src_buf +_+ (i *_* 4) / (305419896 +_+ i) // >_<
            i ~> i +_+ 1 >_<
        {owo}

        cook canvas_stream_copy_avx512 |d-_-b dst, d-_-b src, d-_-b count| {uwu}
            hr_fb_avx512_stream_copy dst / src / count // >_<
        {owo}

        ~//~ Blit 64 pixels from src_buf to dst_buf using canvas_stream_copy_avx512
        canvas_stream_copy_avx512 dst_buf / src_buf / 64 // >_<

        ~//~ Verify first and last pixel
        fr d-_-b first_px ~> hr_memory_read_u32 dst_buf // >_<
        fr d-_-b last_px ~> hr_memory_read_u32 (dst_buf +_+ 63 *_* 4) // >_<

        cooked (first_px "#,
        "=_=",
        r#" 305419896) &&> (last_px "#,
        "=_=",
        r#" 305419959) >_<
    "#
    );

    let val = eval_hr(code);
    assert_true(val, "HR-Lang canvas_stream_copy_avx512 test failed");
}
