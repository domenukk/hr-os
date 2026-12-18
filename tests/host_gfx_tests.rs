//! 🖥️ HOST-03 Host Window Graphics & Input Driver Tests
//!
//! Comprehensive tests for:
//! 1) HostGfxDriver initialization, dimension query, and pixel memory operations
//! 2) Dirty rectangle presentation, damage list tracking, and VBLANK synchronization
//! 3) Window surface compositing with multi-channel alpha blending
//! 4) Keyboard, mouse, and scroll event injection and polling
//! 5) HR-Lang HostGfxDriver execution via the interpreter

use std::sync::{Mutex, Once};

static HOST_GFX_TEST_LOCK: Mutex<()> = Mutex::new(());

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge::{self, clear_simulated_memory, sim_read_bytes, sim_write_bytes},
};
use hr_os::host_os::gfx::{
    DirtyRect, HostGfxDriver, DEFAULT_HOST_FB_ADDR, DEFAULT_HOST_HEIGHT, DEFAULT_HOST_PITCH,
    DEFAULT_HOST_WIDTH, HOST_EVENT_KEY_DOWN, HOST_EVENT_MOUSE_DOWN, HOST_EVENT_SCROLL,
};

fn setup_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        hr_os::host_os::gfx::register_host_gfx_bridge();
        rust_bridge::register("hr_gui_mem_base", |_| Ok(Value::Int(12582912)));
        rust_bridge::register("hr_fb_init", |_| Ok(Value::Int(1)));
        rust_bridge::register("hr_fb_addr", |_| Ok(Value::Int(DEFAULT_HOST_FB_ADDR)));
        rust_bridge::register("hr_fb_width", |_| Ok(Value::Int(DEFAULT_HOST_WIDTH as i64)));
        rust_bridge::register("hr_fb_height", |_| {
            Ok(Value::Int(DEFAULT_HOST_HEIGHT as i64))
        });
        rust_bridge::register("hr_fb_pitch", |_| Ok(Value::Int(DEFAULT_HOST_PITCH as i64)));
    });
}

#[test]
fn test_host_gfx_initialization() {
    let mut driver = HostGfxDriver::new(800, 600);
    assert_eq!(driver.width, 800);
    assert_eq!(driver.height, 600);
    assert_eq!(driver.pitch, 3200);
    assert_eq!(driver.bpp, 32);
    assert_eq!(driver.backbuffer.len(), 800 * 600);
    assert_eq!(driver.frontbuffer.len(), 800 * 600);
    assert_eq!(driver.vblank_counter, 0);

    let fb_addr = driver.init(1024, 768);
    assert_eq!(fb_addr, DEFAULT_HOST_FB_ADDR);
    assert_eq!(driver.width, 1024);
    assert_eq!(driver.height, 768);
    assert_eq!(driver.pitch, 4096);
    assert_eq!(driver.backbuffer.len(), 1024 * 768);
    assert!(driver.is_active);
}

#[test]
fn test_host_gfx_put_and_read_pixel() {
    let mut driver = HostGfxDriver::new(800, 600);
    driver.init(800, 600);

    driver.write_pixel(100, 150, 0x00FF00AA);
    driver.write_pixel(0, 0, 0x00112233);
    driver.write_pixel(799, 599, 0x00AABBCC);

    // Out of bounds writes should be safely ignored
    driver.write_pixel(-1, -1, 0x00FFFFFF);
    driver.write_pixel(800, 600, 0x00FFFFFF);

    assert_eq!(driver.read_back_pixel(100, 150), 0x00FF00AA);
    assert_eq!(driver.read_back_pixel(0, 0), 0x00112233);
    assert_eq!(driver.read_back_pixel(799, 599), 0x00AABBCC);

    // Flip to frontbuffer
    driver.flip();
    assert_eq!(driver.read_pixel(100, 150), 0x00FF00AA);
    assert_eq!(driver.read_pixel(0, 0), 0x00112233);
    assert_eq!(driver.read_pixel(799, 599), 0x00AABBCC);
    assert_eq!(driver.vblank_counter, 1);
}

#[test]
fn test_host_gfx_present_rect_dirty_tracking() {
    let _guard = HOST_GFX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_simulated_memory();
    let mut driver = HostGfxDriver::new(800, 600);
    driver.init(800, 600);

    let src_addr: i64 = 14000000;
    // Write test pattern into simulated memory
    for y in 0..50 {
        for x in 0..50 {
            let p_addr = src_addr + (y as i64 * 3200) + (x as i64 * 4);
            sim_write_bytes(p_addr, 0x0055AAFF, 4);
        }
    }

    let res = driver.present_rect(src_addr, 0, 0, 50, 50);
    assert_eq!(res, 1);
    assert_eq!(driver.dirty_rects.len(), 1);
    assert_eq!(
        driver.dirty_rects[0],
        DirtyRect {
            x: 0,
            y: 0,
            w: 50,
            h: 50
        }
    );
    assert_eq!(driver.read_pixel(25, 25), 0x0055AAFF);
    assert_eq!(driver.vblank_counter, 1);
}

#[test]
fn test_host_gfx_present_buffer_fast_path() {
    let mut driver = HostGfxDriver::new(800, 600);
    driver.init(800, 600);

    let mut pixels = vec![0x00EEDDCC; 100 * 100];
    pixels[50 * 100 + 50] = 0x00123456;

    let res = driver.present_buffer(&pixels, 10, 20, 100, 100, 100);
    assert_eq!(res, 1);
    assert_eq!(driver.read_pixel(10, 20), 0x00EEDDCC);
    assert_eq!(driver.read_pixel(60, 70), 0x00123456);
    assert_eq!(driver.vblank_counter, 1);
}

#[test]
fn test_host_gfx_composite_surface_alpha_blending() {
    let mut driver = HostGfxDriver::new(800, 600);
    driver.init(800, 600);

    // Fill background with red (0x00FF0000)
    driver.clear(0x00FF0000);

    // Semi-transparent blue surface (0x000000FF at 50% alpha = 128)
    let blue_surface = vec![0x000000FF; 20 * 20];
    driver.composite_surface(10, 10, 20, 20, &blue_surface, 128);

    let blended = driver.read_back_pixel(15, 15);
    let r = (blended >> 16) & 0xFF;
    let g = (blended >> 8) & 0xFF;
    let b = blended & 0xFF;

    // With 50% blend of (255, 0, 0) and (0, 0, 255), R ~ 127, B ~ 128
    assert!((120..=135).contains(&r), "Expected R ~ 127, got {r}");
    assert_eq!(g, 0);
    assert!((120..=135).contains(&b), "Expected B ~ 128, got {b}");
}

#[test]
fn test_host_gfx_event_injection_and_polling() {
    let _guard = HOST_GFX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    clear_simulated_memory();
    let mut driver = HostGfxDriver::new(800, 600);
    driver.init(800, 600);

    assert!(!driver.has_event());

    // 1. Inject Keyboard event
    driver.inject_key(28, true); // ENTER key down
    assert!(driver.has_event());

    let out_addr: i64 = 18000000;
    let polled = driver.poll_input(out_addr);
    assert_eq!(polled, 1);

    let ev_type = sim_read_bytes(out_addr, 4) as u32;
    let p1 = sim_read_bytes(out_addr + 4, 4) as u32;
    let p2 = sim_read_bytes(out_addr + 8, 4) as u32;
    assert_eq!(ev_type, HOST_EVENT_KEY_DOWN);
    assert_eq!(p1, 28);
    assert_eq!(p2, 1);

    // 2. Inject Mouse event
    driver.inject_mouse(150, 200, 1); // Left click at (150, 200)
    assert!(driver.has_event());

    let polled_mouse = driver.poll_input(out_addr);
    assert_eq!(polled_mouse, 1);

    let ev_type_m = sim_read_bytes(out_addr, 4) as u32;
    let mx = sim_read_bytes(out_addr + 4, 4) as u32;
    let my = sim_read_bytes(out_addr + 8, 4) as u32;
    let mbtn = sim_read_bytes(out_addr + 12, 4) as u32;
    assert_eq!(ev_type_m, HOST_EVENT_MOUSE_DOWN);
    assert_eq!(mx, 150);
    assert_eq!(my, 200);
    assert_eq!(mbtn, 1);

    // 3. Inject Scroll event
    driver.inject_scroll(0, -3);
    assert!(driver.has_event());

    let polled_scroll = driver.poll_input(out_addr);
    assert_eq!(polled_scroll, 1);
    let ev_type_s = sim_read_bytes(out_addr, 4) as u32;
    assert_eq!(ev_type_s, HOST_EVENT_SCROLL);

    // Queue should now be empty
    assert!(!driver.has_event());
    assert_eq!(driver.poll_input(out_addr), 0);
}

#[test]
fn test_host_gfx_hr_lang_driver_execution() {
    let _guard = HOST_GFX_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    setup_bridge();
    clear_simulated_memory();

    let host_gfx_src =
        std::fs::read_to_string("boot/src/drivers/host_gfx.hr").expect("read host_gfx.hr");
    let test_code = r#"
    jk drv ~> host_gfx_create // >_<
    drv's init 800 / 600 // >_<

    ~//~ Put pixels
    drv's put_pixel 50 / 60 / 16711680 // >_<
    fr d-_-b p ~> drv's read_pixel 50 / 60 // >_<

    ~//~ Inject and poll event
    drv's inject_key 1 / 1 // >_<
    jk d-_-b ev_out ~> 18000000 >_<
    fr d-_-b has_ev ~> drv's poll_input ev_out // >_<

    ~//~ Present and flip
    jk d-_-b fb ~> drv's fb_addr >_<
    drv's present_full fb // >_<
    fr d-_-b vb ~> drv's flip_page // >_<

    cooked has_ev +_+ vb >_<
"#;
    let hr_code = format!("{host_gfx_src}\n{test_code}");

    let tokens = tokenize(&hr_code).expect("Tokenize failed");
    let program = parse(tokens).expect("Parse failed");
    let mut env = Env::new();
    let result = interpret_with_env(&program, &mut env).expect("Interpreter failed");

    if let Value::Int(val) = result {
        assert!(val >= 2, "Expected result >= 2, got {val}");
    } else {
        panic!("Expected Int return, got {:?}", result);
    }
}
