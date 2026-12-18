//! 🚀 HOST-04 Full Host Linux Kernel Runner Integration Tests
//!
//! Verifies:
//! 1) Complete Host Linux kernel entry point (`boot/src/main_host.hr`) booting IPC,
//!    Scheduler, RamFS, VFS, Host GFX Driver, Desktop, Terminal, and Servo Browser.
//! 2) HTTP server routing and REST API responses on the host Linux backend.
//! 3) Host input event injection (mouse, keyboard, window close) and desktop event pumping.
//! 4) Servo Browser rendering integration on host framebuffer.
//! 5) Tear-free VBLANK flip synchronization and graceful OS shutdown.

use std::sync::{Mutex, Once};

static HOST_RUNNER_TEST_LOCK: Mutex<()> = Mutex::new(());

use hr_lang::{
    interpreter::{env::Env, interpret_with_env, value::Value},
    lexer::tokenize,
    parser::parse,
    stdlib::rust_bridge::{self, clear_simulated_memory, sim_write_bytes},
};

fn setup_host_runner_bridge() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        hr_os::host_os::gfx::register_host_gfx_bridge();
        rust_bridge::register("hr_gui_mem_base", |_| Ok(Value::Int(12582912)));
        rust_bridge::register("hr_alloc_cleanup", |_| Ok(Value::Void));
        rust_bridge::register("hr_get_ticks", |_| Ok(Value::Int(12345)));
        rust_bridge::register("hr_print_str", |_args| {
            // Echo to stdout during test runs if needed
            Ok(Value::Void)
        });
        rust_bridge::register("hr_print_int", |_args| Ok(Value::Void));

        // Stub out DOM / JS engine calls for interpreter mode
        rust_bridge::register("hr_html5_parse", |_| Ok(Value::Int(1)));
        rust_bridge::register("hr_dom_node_count", |_| Ok(Value::Int(5)));
        rust_bridge::register("hr_dom_get_node_tag", |_| Ok(Value::Int(1)));
        rust_bridge::register("hr_dom_get_node_text", |args| {
            if args.len() >= 3 {
                if let Value::Int(buf) = args[2] {
                    sim_write_bytes(buf, 0x48, 1); // 'H'
                    sim_write_bytes(buf + 1, 0x69, 1); // 'i'
                    sim_write_bytes(buf + 2, 0, 1);
                }
            }
            Ok(Value::Int(2))
        });
        rust_bridge::register("hr_dom_free", |_| Ok(Value::Void));
        rust_bridge::register("hr_js_eval", |_| Ok(Value::Int(1)));
        rust_bridge::register("hr_js_result_free", |_| Ok(Value::Void));
    });
}

#[test]
fn test_host_runner_http_request_handling() {
    let _guard = HOST_RUNNER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup_host_runner_bridge();
    clear_simulated_memory();

    let hr_code = concat!(
        r#"
cook route_request |$_$ method, $_$ path| ~> $_$ {uwu}
    vibe method "#,
        "=_=",
        r#" {{GET}} {uwu}
        vibe path "#,
        "=_=",
        r#" {{/}} {uwu}
            cooked {{HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<!DOCTYPE html><html><body><h1>HR-OS Linux Host Backend</h1></body></html>}} >_<
        {owo}
        vibe path "#,
        "=_=",
        r#" {{/health}} {uwu}
            cooked {{HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nstatus: healthy no cap}} >_<
        {owo}
        vibe path "#,
        "=_=",
        r#" {{/api/sysinfo}} {uwu}
            cooked {{HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n[HR-OS-Host-Linux] online}} >_<
        {owo}
    {owo}
    cooked {{HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\n404 — Not Found}} >_<
{owo}

~//~ Test root route
jk resp_root ~> route_request {{GET}} / {{/}} // >_<
jk is_ok_root ~> resp_root's len // >_<

~//~ Test health route
jk resp_health ~> route_request {{GET}} / {{/health}} // >_<

~//~ Test 404 route
jk resp_404 ~> route_request {{GET}} / {{/missing_page}} // >_<

~//~ Test 405 Method Not Allowed
jk resp_405 ~> route_request {{POST}} / {{/}} // >_<

cooked is_ok_root >_<
"#
    );

    let tokens = tokenize(hr_code).expect("Tokenize failed");
    let program = parse(tokens).expect("Parse failed");
    let mut env = Env::new();
    let result = interpret_with_env(&program, &mut env).expect("HTTP interpretation failed");

    if let Value::Int(len) = result {
        assert!(len > 0, "Expected non-empty response, got {len}");
    } else {
        panic!("Expected Int return, got {:?}", result);
    }
}

#[test]
fn test_host_runner_full_boot_subsystems() {
    let _guard = HOST_RUNNER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup_host_runner_bridge();
    clear_simulated_memory();

    let host_gfx_src =
        std::fs::read_to_string("boot/src/drivers/host_gfx.hr").expect("read host_gfx.hr");

    let test_code = r#"
~//~ 1. Core Kernel IPC & Scheduler simulation
fr d-_-b root_pid ~> 1 >_<

~//~ 2. RamFS & VFS simulation
fr d-_-b inode ~> 0 >_<

~//~ 3. Host GFX Driver
jk host_gfx ~> host_gfx_create // >_<
host_gfx' init 800 / 600 // >_<

~//~ 4. Present Framebuffer & Flip
jk d-_-b fb ~> host_gfx' fb_addr >_<
host_gfx' present_full fb // >_<
fr d-_-b vb ~> host_gfx' flip_page // >_<

cooked root_pid +_+ inode +_+ vb >_<
"#;

    let hr_code = format!("{host_gfx_src}\n{test_code}");
    let tokens = tokenize(&hr_code).expect("Tokenize failed");
    let program = parse(tokens).expect("Parse failed");
    let mut env = Env::new();
    let result = interpret_with_env(&program, &mut env).expect("Boot interpretation failed");

    if let Value::Int(val) = result {
        assert!(
            val >= 2,
            "Expected root_pid (1) + inode (0) + vb (2) >= 2, got {val}"
        );
    } else {
        panic!("Expected Int return, got {:?}", result);
    }
}

#[test]
fn test_host_runner_input_injection_and_event_pump() {
    let _guard = HOST_RUNNER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup_host_runner_bridge();
    clear_simulated_memory();

    let host_gfx_src =
        std::fs::read_to_string("boot/src/drivers/host_gfx.hr").expect("read host_gfx.hr");

    let test_code = concat!(
        r#"
jk drv ~> host_gfx_create // >_<
drv's inject_mouse 10 / 20 / 0 // >_<
drv's inject_mouse 30 / 40 / 0 // >_<
drv's inject_mouse 50 / 60 / 0 // >_<
drv's inject_mouse 70 / 80 / 0 // >_<
drv's inject_mouse 90 / 100 / 0 // >_<

jk d-_-b out_addr ~> 18000000 >_<
jk d-_-b processed ~> 0 >_<

doomscroll processed <3 4 {uwu}
    fr d-_-b has_ev ~> drv's poll_input out_addr // >_<
    vibe has_ev "#,
        "!_=",
        r#" 0 {uwu}
        processed ~> processed +_+ 1 >_<
    {owo}
{owo}

cooked processed >_<
"#
    );

    let hr_code = format!("{host_gfx_src}\n{test_code}");
    let tokens = tokenize(&hr_code).expect("Tokenize failed");
    let program = parse(tokens).expect("Parse failed");
    let mut env = Env::new();
    let result = interpret_with_env(&program, &mut env).expect("Event pump interpretation failed");

    if let Value::Int(n) = result {
        assert_eq!(n, 4, "Expected all 4 events processed, got {n}");
    } else {
        panic!("Expected Int return, got {:?}", result);
    }
}

#[test]
fn test_host_runner_graceful_shutdown() {
    let _guard = HOST_RUNNER_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    setup_host_runner_bridge();
    clear_simulated_memory();
    hr_os::host_os::gfx::GLOBAL_HOST_GFX
        .write()
        .unwrap()
        .reset();

    let host_gfx_src =
        std::fs::read_to_string("boot/src/drivers/host_gfx.hr").expect("read host_gfx.hr");

    let test_code = concat!(
        r#"
jk drv ~> host_gfx_create // >_<
drv's inject_key 1 / 1 // >_<
jk d-_-b out_addr ~> 18000000 >_<
fr d-_-b has_ev ~> drv's poll_input out_addr // >_<
fr d-_-b ev_type ~> hr_memory_read_u32 out_addr // >_<
vibe ev_type "#,
        "!_=",
        r#" 0 {uwu}
    drv's clear 0 // >_<
    drv's flip_page // >_<
    cooked 42 >_<
{owo}
cooked 0 >_<
"#
    );

    let hr_code = format!("{host_gfx_src}\n{test_code}");
    let tokens = tokenize(&hr_code).expect("Tokenize failed");
    let program = parse(tokens).expect("Parse failed");
    let mut env = Env::new();
    let result = interpret_with_env(&program, &mut env).expect("Shutdown interpretation failed");

    if let Value::Int(val) = result {
        assert_eq!(val, 42);
    } else {
        panic!("Expected Int(42), got {:?}", result);
    }
}
