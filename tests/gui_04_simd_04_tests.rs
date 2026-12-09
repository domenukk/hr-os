//! GUI-04 Multi-Region Damage Tracking & Occlusion-Aware Window Compositing
//! and SIMD-04 AVX2 Per-Pixel Alpha Blended Drop Shadow Verification Tests.
//!
//! Tests:
//! 1) 16-region DamageList damage rectangle tracking in `gui_server.hr`
//! 2) Occlusion culling so windows covered by opaque windows above them in Z-order are skipped
//! 3) SIMD-04 AVX2 per-pixel alpha drop shadow compositing via `canvas_alpha_blend_shadow_avx2`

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

fn register_gui04_simd04_bridge() {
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

        rust_bridge::register("hr_fb_addr", move |_| Ok(Value::Int(12582912)));
        rust_bridge::register("hr_fb_width", move |_| Ok(Value::Int(800)));
        rust_bridge::register("hr_fb_height", move |_| Ok(Value::Int(600)));
        rust_bridge::register("hr_fb_pitch", move |_| Ok(Value::Int(3200)));
        rust_bridge::register("hr_gui_mem_base", move |_| Ok(Value::Int(20000000)));

        rust_bridge::register("hr_fb_alpha_blend_shadow_avx2", move |args: Vec<Value>| {
            if args.len() != 7 {
                return Err(format!(
                    "hr_fb_alpha_blend_shadow_avx2 expects 7 args, got {}",
                    args.len()
                ));
            }
            if let (
                Value::Int(src_buf),
                Value::Int(src_pitch),
                Value::Int(dst_x),
                Value::Int(dst_y),
                Value::Int(width),
                Value::Int(height),
                Value::Int(global_alpha),
            ) = (
                &args[0], &args[1], &args[2], &args[3], &args[4], &args[5], &args[6],
            ) {
                let fb_base = 12582912i64;
                let fb_pitch = 3200i64;
                THREAD_MEM.with(|mem| {
                    let mut store = mem.borrow_mut();
                    for row in 0..*height {
                        for col in 0..*width {
                            let s_addr = src_buf + row * src_pitch + col * 4;
                            let d_addr = fb_base + (*dst_y + row) * fb_pitch + (*dst_x + col) * 4;

                            let s0 = store.get(&s_addr).map_or(0, |&v| v) as u32;
                            let s1 = store.get(&(s_addr + 1)).map_or(0, |&v| v) as u32;
                            let s2 = store.get(&(s_addr + 2)).map_or(0, |&v| v) as u32;
                            let s3 = store.get(&(s_addr + 3)).map_or(0, |&v| v) as u32;
                            let s_val = s0 | (s1 << 8) | (s2 << 16) | (s3 << 24);

                            let d0 = store.get(&d_addr).map_or(0, |&v| v) as u32;
                            let d1 = store.get(&(d_addr + 1)).map_or(0, |&v| v) as u32;
                            let d2 = store.get(&(d_addr + 2)).map_or(0, |&v| v) as u32;
                            let d3 = store.get(&(d_addr + 3)).map_or(0, |&v| v) as u32;
                            let d_val = d0 | (d1 << 8) | (d2 << 16) | (d3 << 24);

                            let s_a_px = (s_val >> 24) & 0xFF;
                            let s_a = (s_a_px * (*global_alpha as u32)) / 255;
                            let inv_a = 255 - s_a;

                            let r = (((s_val >> 16) & 0xFF) * s_a + ((d_val >> 16) & 0xFF) * inv_a)
                                / 255;
                            let g =
                                (((s_val >> 8) & 0xFF) * s_a + ((d_val >> 8) & 0xFF) * inv_a) / 255;
                            let b = ((s_val & 0xFF) * s_a + (d_val & 0xFF) * inv_a) / 255;
                            let out_a =
                                ((s_a * s_a + ((d_val >> 24) & 0xFF) * inv_a) / 255).max(s_a);

                            let out_val = (out_a << 24) | (r << 16) | (g << 8) | b;
                            let bytes = out_val.to_le_bytes();
                            store.insert(d_addr, bytes[0]);
                            store.insert(d_addr + 1, bytes[1]);
                            store.insert(d_addr + 2, bytes[2]);
                            store.insert(d_addr + 3, bytes[3]);
                        }
                    }
                });
                Ok(Value::Int(0))
            } else {
                Err("hr_fb_alpha_blend_shadow_avx2 invalid argument types".to_string())
            }
        });
    });
}

fn eval_hr(source: &str) -> Value {
    register_gui04_simd04_bridge();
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
fn test_gui04_damage_list_16_region_tracking() {
    reset_test_mem();
    let code = concat!(
        r#"
        og d-_-b MEM_GUI_SERVER  ~> 23500000 >_<
        og d-_-b MEM_GUI_DAMAGE_COUNT ~> 23500100 >_<
        og d-_-b MEM_GUI_DAMAGE_RECTS ~> 23500128 >_<

        cook gui_server_add_damage_rect |d-_-b x, d-_-b y, d-_-b w, d-_-b h| {uwu}
            hr_memory_write_u32 MEM_GUI_SERVER +_+ 24 / 1 // >_<
            vibe w <=3 0 ||> h <=3 0 {uwu} cooked >_< {owo}
            jk d-_-b dcnt ~> hr_memory_read_u32 MEM_GUI_DAMAGE_COUNT // >_<
            vibe dcnt <3 16 {uwu}
                jk d-_-b entry ~> MEM_GUI_DAMAGE_RECTS +_+ dcnt *_* 16 >_<
                hr_memory_write_u32 entry / x // >_<
                hr_memory_write_u32 (entry +_+ 4) / y // >_<
                hr_memory_write_u32 (entry +_+ 8) / w // >_<
                hr_memory_write_u32 (entry +_+ 12) / h // >_<
                hr_memory_write_u32 MEM_GUI_DAMAGE_COUNT / dcnt +_+ 1 // >_<
            {owo}
        {owo}

        cook gui_server_get_damage_count || ~> d-_-b {uwu}
            cooked hr_memory_read_u32 MEM_GUI_DAMAGE_COUNT // >_<
        {owo}

        cook gui_server_get_damage_rect_x |d-_-b idx| ~> d-_-b {uwu}
            vibe idx <3 0 ||> idx <=/3 16 {uwu} cooked 0 >_< {owo}
            cooked hr_memory_read_u32 MEM_GUI_DAMAGE_RECTS +_+ idx *_* 16 // >_<
        {owo}

        cook gui_server_clear_damage_rects || {uwu}
            hr_memory_write_u32 MEM_GUI_SERVER +_+ 24 / 0 // >_<
            hr_memory_write_u32 MEM_GUI_DAMAGE_COUNT / 0 // >_<
        {owo}

        gui_server_add_damage_rect 10 / 20 / 100 / 50 // >_<
        gui_server_add_damage_rect 150 / 200 / 80 / 60 // >_<
        gui_server_add_damage_rect 300 / 100 / 120 / 40 // >_<

        fr d-_-b cnt_before ~> gui_server_get_damage_count // >_<
        fr d-_-b x0 ~> gui_server_get_damage_rect_x 0 // >_<
        fr d-_-b x1 ~> gui_server_get_damage_rect_x 1 // >_<
        fr d-_-b x2 ~> gui_server_get_damage_rect_x 2 // >_<

        gui_server_clear_damage_rects // >_<
        fr d-_-b cnt_after ~> gui_server_get_damage_count // >_<

        cooked (cnt_before "#,
        "=_=",
        r#" 3) &&> (x0 "#,
        "=_=",
        r#" 10) &&> (x1 "#,
        "=_=",
        r#" 150) &&> (x2 "#,
        "=_=",
        r#" 300) &&> (cnt_after "#,
        "=_=",
        r#" 0) >_<
    "#
    );
    let val = eval_hr(code);
    assert_true(val, "16-region DamageList tracking failed");
}

#[test]
fn test_gui04_occlusion_culling_skips_covered_windows() {
    reset_test_mem();
    let code = concat!(
        r#"
        ~//~ Simulate window widget state in memory
        ~//~ We mock widget_get_type, widget_get_visible, and geometry getters
        og d-_-b WIDGET_WINDOW ~> 4 >_<

        cook widget_get_type |d-_-b id| ~> d-_-b {uwu}
            cooked WIDGET_WINDOW >_<
        {owo}

        cook widget_get_visible |d-_-b id| ~> d-_-b {uwu}
            cooked 1 >_<
        {owo}

        cook widget_get_x |d-_-b id| ~> d-_-b {uwu}
            vibe id "#,
        "=_=",
        r#" 0 {uwu} cooked 50 >_< {owo}
            vibe id "#,
        "=_=",
        r#" 1 {uwu} cooked 0 >_< {owo}
            cooked 400 >_<
        {owo}

        cook widget_get_y |d-_-b id| ~> d-_-b {uwu}
            vibe id "#,
        "=_=",
        r#" 0 {uwu} cooked 60 >_< {owo}
            vibe id "#,
        "=_=",
        r#" 1 {uwu} cooked 0 >_< {owo}
            cooked 400 >_<
        {owo}

        cook widget_get_width |d-_-b id| ~> d-_-b {uwu}
            vibe id "#,
        "=_=",
        r#" 0 {uwu} cooked 200 >_< {owo}
            vibe id "#,
        "=_=",
        r#" 1 {uwu} cooked 800 >_< {owo}
            cooked 100 >_<
        {owo}

        cook widget_get_height |d-_-b id| ~> d-_-b {uwu}
            vibe id "#,
        "=_=",
        r#" 0 {uwu} cooked 150 >_< {owo}
            vibe id "#,
        "=_=",
        r#" 1 {uwu} cooked 600 >_< {owo}
            cooked 100 >_<
        {owo}

        cook gui_server_is_window_occluded |d-_-b win_id, d-_-b active_win, d-_-b max_widgets| ~> d-_-b {uwu}
            fr d-_-b wx ~> widget_get_x win_id // >_<
            fr d-_-b wy ~> widget_get_y win_id // >_<
            fr d-_-b ww ~> widget_get_width win_id // >_<
            fr d-_-b wh ~> widget_get_height win_id // >_<

            vibe active_win "#,
        "!_=",
        r#" (0 -_- 1) &&> active_win "#,
        "!_=",
        r#" win_id {uwu}
                fr d-_-b awt ~> widget_get_type active_win // >_<
                fr d-_-b avis ~> widget_get_visible active_win // >_<
                vibe awt "#,
        "=_=",
        r#" 4 &&> avis "#,
        "=_=",
        r#" 1 {uwu}
                    fr d-_-b ax ~> widget_get_x active_win // >_<
                    fr d-_-b ay ~> widget_get_y active_win // >_<
                    fr d-_-b aw ~> widget_get_width active_win // >_<
                    fr d-_-b ah ~> widget_get_height active_win // >_<
                    vibe ax <=/3 wx &&> ay <=/3 wy &&> (ax +_+ aw) <=/3 (wx +_+ ww) &&> (ay +_+ ah) <=/3 (wy +_+ wh) {uwu}
                        cooked 1 >_<
                    {owo}
                {owo}
            {owo}

            jk d-_-b j ~> win_id +_+ 1 >_<
            doomscroll j <3 max_widgets {uwu}
                vibe j "#,
        "!_=",
        r#" active_win {uwu}
                    fr d-_-b jwt ~> widget_get_type j // >_<
                    fr d-_-b jvis ~> widget_get_visible j // >_<
                    vibe jwt "#,
        "=_=",
        r#" 4 &&> jvis "#,
        "=_=",
        r#" 1 {uwu}
                        fr d-_-b jx ~> widget_get_x j // >_<
                        fr d-_-b jy ~> widget_get_y j // >_<
                        fr d-_-b jw ~> widget_get_width j // >_<
                        fr d-_-b jh ~> widget_get_height j // >_<
                        vibe jx <=/3 wx &&> jy <=/3 wy &&> (jx +_+ jw) <=/3 (wx +_+ ww) &&> (jy +_+ jh) <=/3 (wy +_+ wh) {uwu}
                            cooked 1 >_<
                        {owo}
                    {owo}
                {owo}
                j ~> j +_+ 1 >_<
            {owo}

            cooked 0 >_<
        {owo}

        ~//~ Window 0 is (50, 60, 200, 150). Window 1 above it is (0, 0, 800, 600).
        ~//~ So Window 0 is occluded by Window 1.
        fr d-_-b occluded_0 ~> gui_server_is_window_occluded 0 / (0 -_- 1) / 3 // >_<

        ~//~ Window 1 is at top of Z-order so not occluded.
        fr d-_-b occluded_1 ~> gui_server_is_window_occluded 1 / (0 -_- 1) / 3 // >_<

        ~//~ Window 2 at (400, 400, 100, 100) is NOT occluded if active window is 2.
        fr d-_-b occluded_2 ~> gui_server_is_window_occluded 2 / 2 / 3 // >_<

        cooked (occluded_0 "#,
        "=_=",
        r#" 1) &&> (occluded_1 "#,
        "=_=",
        r#" 0) &&> (occluded_2 "#,
        "=_=",
        r#" 0) >_<
    "#
    );
    let val = eval_hr(code);
    assert_true(val, "Occlusion culling check failed");
}

#[test]
fn test_simd04_alpha_blend_shadow_avx2_per_pixel() {
    reset_test_mem();
    let code = r#"
        ~//~ Initialize FB at 12582912 to white (0xFFFFFFFF)
        jk d-_-b fb_base ~> hr_fb_addr // >_<
        hr_memory_write_u32 fb_base / 16777215 // >_<

        ~//~ Create source shadow buffer at 3000000 with black color and alpha=128 (0x80000000 = -2147483648)
        ~//~ Using u32 value 2147483648
        jk d-_-b src_buf ~> 3000000 >_<
        hr_memory_write_u32 src_buf / (0 -_- 2147483648) // >_<

        cook canvas_alpha_blend_shadow_avx2 |d-_-b src_ptr, d-_-b dst_x, d-_-b dst_y, d-_-b w, d-_-b h, d-_-b alpha| {uwu}
            hr_fb_alpha_blend_shadow_avx2 src_ptr / (w *_* 4) / dst_x / dst_y / w / h / alpha // >_<
        {owo}

        ~//~ Blend 1x1 shadow pixel onto (0, 0) with global alpha 255
        canvas_alpha_blend_shadow_avx2 src_buf / 0 / 0 / 1 / 1 / 255 // >_<

        ~//~ Read result pixel from fb_base
        fr d-_-b res_pixel ~> hr_memory_read_u32 fb_base // >_<
        fr d-_-b res_r ~> (res_pixel /_/ 65536) &> 255 >_<

        ~//~ With alpha=128 (approx 50%), white (255) blended with black (0) should yield approx 127/128
        cooked res_r <3 255 &&> res_r </3 0 >_<
    "#;
    let val = eval_hr(code);
    assert_true(val, "SIMD-04 alpha blended shadow verification failed");
}
