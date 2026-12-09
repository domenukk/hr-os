//! Verification tests for SIMD-07 (Subpixel Anti-Aliased Glyph Rasterization)
//! and FS-03 (ExFAT Write-Ahead Logging WAL Journaling Engine).

use std::{cell::RefCell, collections::HashMap, sync::Once};

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge,
};

thread_local! {
    static THREAD_MEM: RefCell<HashMap<i64, u8>> = RefCell::new(HashMap::new());
    static BLK_WRITES: RefCell<Vec<(i64, i64)>> = const { RefCell::new(Vec::new()) };
}

fn reset_test_mem() {
    THREAD_MEM.with(|mem| mem.borrow_mut().clear());
    BLK_WRITES.with(|writes| writes.borrow_mut().clear());
}

fn register_simd07_fs03_bridge() {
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
                            let b = store.get(&(src + i)).map_or(0, |&v| v);
                            store.insert(dst + i, b);
                        }
                    });
                    Ok(Value::Int(0))
                }
                _ => Err("hr_memcpy expects (int, int, int)".to_string()),
            }
        });

        rust_bridge::register("hr_fb_draw_aa_glyph_avx2", move |args: Vec<Value>| {
            if args.len() != 6 {
                return Err(format!(
                    "hr_fb_draw_aa_glyph_avx2 expects 6 args, got {}",
                    args.len()
                ));
            }
            if let (
                Value::Int(dst),
                Value::Int(alpha_ptr),
                Value::Int(width),
                Value::Int(height),
                Value::Int(pitch),
                Value::Int(fg_color),
            ) = (&args[0], &args[1], &args[2], &args[3], &args[4], &args[5])
            {
                let w = *width as usize;
                let h = *height as usize;
                let pitch_bytes = if *pitch <= 0 {
                    w * 4
                } else if (*pitch as usize) >= w * 4 {
                    *pitch as usize
                } else {
                    (*pitch as usize) * 4
                };
                let fg = *fg_color as u32;

                THREAD_MEM.with(|mem| {
                    let mut store = mem.borrow_mut();
                    for row in 0..h {
                        for col in 0..w {
                            let a_addr = alpha_ptr + (row * w + col) as i64;
                            let a = store.get(&a_addr).map_or(0, |&v| v);
                            let d_addr = dst + (row * pitch_bytes + col * 4) as i64;

                            if a == 255 {
                                let bytes = fg.to_le_bytes();
                                store.insert(d_addr, bytes[0]);
                                store.insert(d_addr + 1, bytes[1]);
                                store.insert(d_addr + 2, bytes[2]);
                                store.insert(d_addr + 3, bytes[3]);
                            } else if a > 0 {
                                let d0 = store.get(&d_addr).map_or(0, |&v| v) as u32;
                                let d1 = store.get(&(d_addr + 1)).map_or(0, |&v| v) as u32;
                                let d2 = store.get(&(d_addr + 2)).map_or(0, |&v| v) as u32;
                                let d3 = store.get(&(d_addr + 3)).map_or(0, |&v| v) as u32;
                                let d_val = d0 | (d1 << 8) | (d2 << 16) | (d3 << 24);

                                let a32 = a as u32;
                                let inv_a = 255 - a32;
                                let fg_r = (fg >> 16) & 0xFF;
                                let fg_g = (fg >> 8) & 0xFF;
                                let fg_b = fg & 0xFF;
                                let fg_a = (fg >> 24) & 0xFF;

                                let dst_r = (d_val >> 16) & 0xFF;
                                let dst_g = (d_val >> 8) & 0xFF;
                                let dst_b = d_val & 0xFF;
                                let dst_a = (d_val >> 24) & 0xFF;

                                let r = (fg_r * a32 + dst_r * inv_a) / 255;
                                let g = (fg_g * a32 + dst_g * inv_a) / 255;
                                let b = (fg_b * a32 + dst_b * inv_a) / 255;
                                let out_a = if fg_a == 0 {
                                    255
                                } else {
                                    (fg_a * a32 + dst_a * inv_a) / 255
                                };

                                let out_val = (out_a << 24) | (r << 16) | (g << 8) | b;
                                let bytes = out_val.to_le_bytes();
                                store.insert(d_addr, bytes[0]);
                                store.insert(d_addr + 1, bytes[1]);
                                store.insert(d_addr + 2, bytes[2]);
                                store.insert(d_addr + 3, bytes[3]);
                            }
                        }
                    }
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_fb_draw_aa_glyph_avx2 invalid args".to_string())
            }
        });

        rust_bridge::register("blk_read_sector", move |_| Ok(Value::Int(0)));
        rust_bridge::register("blk_write_sector", move |args: Vec<Value>| {
            if !args.is_empty() {
                if let Value::Int(lba) = &args[0] {
                    BLK_WRITES.with(|w| w.borrow_mut().push((*lba, 1)));
                }
            }
            Ok(Value::Int(0))
        });
        rust_bridge::register("blk_read_sectors", move |_| Ok(Value::Int(0)));
        rust_bridge::register("blk_write_sectors", move |args: Vec<Value>| {
            if args.len() >= 3 {
                if let (Value::Int(lba), Value::Int(cnt)) = (&args[0], &args[2]) {
                    BLK_WRITES.with(|w| w.borrow_mut().push((*lba, *cnt)));
                }
            }
            Ok(Value::Int(0))
        });
    });
}

fn eval_hr(source: &str) -> Value {
    register_simd07_fs03_bridge();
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

const EXFAT_SOURCE: &str = concat!(
    include_str!("../boot/src/userspace/fs/exfat_read.hr"),
    "\n",
    include_str!("../boot/src/userspace/fs/exfat_write.hr"),
    "\n",
    include_str!("../boot/src/userspace/fs/exfat_wal.hr")
);

#[test]
fn test_simd07_subpixel_aa_glyph_avx2() {
    reset_test_mem();
    let code = concat!(
        r#"
        og d-_-b FB_DST ~> 1000000 >_<
        og d-_-b ALPHA_BUF ~> 2000000 >_<

        ~//~ Set destination framebuffer background to white (0xFFFFFFFF = 4294967295)
        jk d-_-b i ~> 0 >_<
        doomscroll i <3 16 {uwu}
            hr_memory_write_u32 FB_DST +_+ i *_* 4 / 4294967295 // >_<
            i ~> i +_+ 1 >_<
        {owo}

        ~//~ Set 8-bit alpha mask coverage: pixel 0=0 (transparent), pixel 1=128 (50% AA), pixel 2=255 (opaque)
        hr_memory_write_u8 ALPHA_BUF / 0 // >_<
        hr_memory_write_u8 ALPHA_BUF +_+ 1 / 128 // >_<
        hr_memory_write_u8 ALPHA_BUF +_+ 2 / 255 // >_<

        ~//~ Foreground color = Black with 255 alpha (0xFF000000 = 4278190080)
        fr d-_-b fg ~> 4278190080 >_<

        ~//~ Render 3x1 glyph using hr_fb_draw_aa_glyph_avx2
        hr_fb_draw_aa_glyph_avx2 FB_DST / ALPHA_BUF / 3 / 1 / 12 / fg // >_<

        ~//~ Read back 3 pixels
        fr d-_-b px0 ~> hr_memory_read_u32 FB_DST // >_<
        fr d-_-b px1 ~> hr_memory_read_u32 FB_DST +_+ 4 // >_<
        fr d-_-b px2 ~> hr_memory_read_u32 FB_DST +_+ 8 // >_<

        fr d-_-b r1 ~> (px1 /_/ 65536) &> 255 >_<

        ~//~ Pixel 0 should remain white (4294967295)
        ~//~ Pixel 2 should become black (4278190080)
        ~//~ Pixel 1 red channel should be approx 127
        cooked (px0 "#,
        "=_=",
        r#" 4294967295) &&> (px2 "#,
        "=_=",
        r#" 4278190080) &&> (r1 <3 255) &&> (r1 </3 0) >_<
    "#
    );
    let val = eval_hr(code);
    assert_true(val, "SIMD-07 subpixel AA glyph rendering test failed");
}

#[test]
fn test_fs03_exfat_wal_journal_lifecycle() {
    reset_test_mem();
    let code = format!(
        concat!(
            r#"
        {EXFAT_SOURCE}

        ~//~ 1. Begin transaction
        fr d-_-b tx1 ~> exfat_journal_begin // >_<

        fr d-_-b magic ~> hr_memory_read_u32 MEM_EXFAT_WAL // >_<
        fr d-_-b state1 ~> hr_memory_read_u32 MEM_EXFAT_WAL +_+ 4 // >_<
        fr d-_-b tx_read ~> hr_memory_read_u32 MEM_EXFAT_WAL +_+ 8 // >_<
        fr d-_-b entry_count1 ~> hr_memory_read_u32 MEM_EXFAT_WAL +_+ 12 // >_<

        ~//~ 2. Write 2 sector entries to journal
        fr d-_-b buf ~> 3000000 >_<
        hr_memory_write_u32 buf / 0xDEADBEEF // >_<
        fr d-_-b w1 ~> exfat_journal_write 100 / buf / 1 // >_<
        fr d-_-b w2 ~> exfat_journal_write 200 / buf / 2 // >_<

        fr d-_-b entry_count2 ~> hr_memory_read_u32 MEM_EXFAT_WAL +_+ 12 // >_<

        ~//~ 3. Commit transaction
        fr d-_-b commit_res ~> exfat_journal_commit // >_<

        fr d-_-b state2 ~> hr_memory_read_u32 MEM_EXFAT_WAL +_+ 4 // >_<
        fr d-_-b entry_count3 ~> hr_memory_read_u32 MEM_EXFAT_WAL +_+ 12 // >_<

        cooked (magic "#,
            "=_=",
            r#" 0x57414C31) &&> (state1 "#,
            "=_=",
            r#" 1) &&> (tx_read "#,
            "=_=",
            r#" tx1) &&> (entry_count1 "#,
            "=_=",
            r#" 0) &&> (w1 "#,
            "=_=",
            r#" 0) &&> (w2 "#,
            "=_=",
            r#" 0) &&> (entry_count2 "#,
            "=_=",
            r#" 2) &&> (commit_res "#,
            "=_=",
            r#" 0) &&> (state2 "#,
            "=_=",
            r#" 0) &&> (entry_count3 "#,
            "=_=",
            r#" 0) >_<
        "#
        ),
        EXFAT_SOURCE = EXFAT_SOURCE
    );
    let val = eval_hr(&code);
    assert_true(val, "FS-03 ExFAT WAL journal lifecycle test failed");
}

#[test]
fn test_fs03_exfat_wal_journal_recover() {
    reset_test_mem();
    let code = format!(
        concat!(
            r#"
        {EXFAT_SOURCE}

        ~//~ 1. Uncommitted interrupted WAL (state=LOGGING) MUST be safely rolled back (0 replayed)
        fr d-_-b buf ~> 3000000 >_<
        hr_memory_write_u32 buf / 0xCAFEBABE // >_<
        fr d-_-b tx1 ~> exfat_journal_begin // >_<
        fr d-_-b wu ~> exfat_journal_write 50 / buf / 1 // >_<
        fr d-_-b replayed_uncommitted ~> exfat_journal_recover // >_<
        fr d-_-b state_uncommitted ~> hr_memory_read_u32 MEM_EXFAT_WAL +_+ 4 // >_<

        ~//~ 2. Properly CRC32-sealed COMMITTED WAL transaction MUST replay both entries cleanly
        fr d-_-b tx2 ~> exfat_journal_begin // >_<
        fr d-_-b w1 ~> exfat_journal_write 50 / buf / 1 // >_<
        fr d-_-b w2 ~> exfat_journal_write 80 / buf / 2 // >_<
        fr d-_-b total_bytes ~> hr_memory_read_u32 (MEM_EXFAT_WAL +_+ 16) // >_<
        fr d-_-b seal_rc ~> exfat_journal_seal // >_<

        fr d-_-b replayed ~> exfat_journal_recover // >_<
        fr d-_-b state_after ~> hr_memory_read_u32 MEM_EXFAT_WAL +_+ 4 // >_<

        cooked (replayed_uncommitted "#,
            "=_=",
            r#" 0) &&> (state_uncommitted "#,
            "=_=",
            r#" 0) &&> (tx2 </3 0) &&> (w1 "#,
            "=_=",
            r#" 0) &&> (w2 "#,
            "=_=",
            r#" 0) &&> (seal_rc "#,
            "=_=",
            r#" 0) &&> (total_bytes </3 EXFAT_WAL_HEADER_SIZE) &&> (replayed "#,
            "=_=",
            r#" 2) &&> (state_after "#,
            "=_=",
            r#" 0) >_<
        "#
        ),
        EXFAT_SOURCE = EXFAT_SOURCE
    );
    let val = eval_hr(&code);
    assert_true(val, "FS-03 ExFAT WAL recovery test failed");
}
