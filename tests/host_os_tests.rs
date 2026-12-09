//! HOST-01 Host Linux Runner & Pluggable HAL Tests
//!
//! Tests for:
//! 1) `HostPlatform` and `HostConsole` satisfying `Platform`, `Console`, and `HalTimer` kinks.
//! 2) `HostOsRunner` executing `boot/src/main_host.hr` and custom kernel bundles on Linux host.
//! 3) Simulated flat physical memory management (u8, u16, u32, u64, memcpy).
//! 4) Monotonic timer tick progression and timing FFI.
//! 5) CLI subcommands `host-run` and `test-host`.

use std::sync::Mutex;

use hr_os::host_os::{
    cmd_host_run, cmd_test_host, HostConsoleState, HostMemory, HostOsConfig, HostOsRunner,
};

static TEST_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_load_source_bundled() {
    let mut visited = rustc_hash::FxHashSet::default();
    let res =
        hr_os::host_os::runner::load_source_bundled_for_test("boot/src/main_host.hr", &mut visited);
    assert!(res.is_ok(), "Failed: {:?}", res.err());
    let src = res.unwrap();
    assert!(src.contains("HostPlatform"));
    assert!(src.contains("HostConsole"));
}

#[test]
fn test_host_memory_basic_operations() {
    let _lock = TEST_LOCK.lock().unwrap();
    let mut mem = HostMemory::new(1024 * 1024);

    // Byte operations
    mem.write_u8(0x1000, 0xAB);
    assert_eq!(mem.read_u8(0x1000), 0xAB);

    // 16-bit operations (little endian)
    mem.write_u16(0x1002, 0x1234);
    assert_eq!(mem.read_u16(0x1002), 0x1234);
    assert_eq!(mem.read_u8(0x1002), 0x34);
    assert_eq!(mem.read_u8(0x1003), 0x12);

    // 32-bit operations
    mem.write_u32(0x2000, 0xDEADBEEF);
    assert_eq!(mem.read_u32(0x2000), 0xDEADBEEF);

    // 64-bit operations
    mem.write_u64(0x3000, 0x0123456789ABCDEF);
    assert_eq!(mem.read_u64(0x3000), 0x0123456789ABCDEF);

    // Memcpy
    mem.memcpy(0x4000, 0x3000, 8);
    assert_eq!(mem.read_u64(0x4000), 0x0123456789ABCDEF);
}

#[test]
fn test_host_console_state() {
    let mut console = HostConsoleState::new(false, false);
    console.write_str("Hello Host OS!\n");
    console.write_byte(b'4');
    console.write_byte(b'2');

    assert_eq!(console.get_output_string(), "Hello Host OS!\n42");
    console.clear();
    assert_eq!(console.get_output_string(), "");
}

#[test]
fn test_host_runner_executes_main_host() {
    let _lock = TEST_LOCK.lock().unwrap();
    HostOsRunner::reset();
    HostOsRunner::set_custom_ticks(4242);

    let config = HostOsConfig::new("boot/src/main_host.hr")
        .with_interactive(false)
        .with_echo(false);

    let mut runner = HostOsRunner::new(config);
    let result = runner.run();
    assert!(result.is_ok(), "Host runner failed: {:?}", result.err());

    let stats = result.unwrap();
    assert_eq!(stats.exit_code, 0);
    assert!(stats
        .output
        .contains("[HR-OS Host] 🚀 Booting HR-OS natively on Linux host..."));
    assert!(stats.output.contains("Platform ID: 1"));
    assert!(stats.output.contains("Monotonic ticks: 4242"));
    assert!(stats
        .output
        .contains("Kernel Host Runner initialized successfully."));
}

#[test]
fn test_host_runner_hal_kinks_satisfaction() {
    let _lock = TEST_LOCK.lock().unwrap();
    HostOsRunner::reset();
    HostOsRunner::set_custom_ticks(999);

    let test_hr_code = r#"
tax hal's traits >_<
tax hal's console_host >_<
tax hal's platform_host >_<

cook test_hal_contracts || ~> d-_-b {uwu}
    fr HostConsole console ~> host_console_create // >_<
    fr HostPlatform platform ~> host_platform_create // >_<
    fr HostTimer timer ~> host_timer_create // >_<
    fr HostInput input ~> host_input_create // >_<

    ~//~ Verify HalConsole methods
    console's write_str {{TEST_CONSOLE_OK:}} // >_<
    console's write_num 1337 // >_<
    console's write_newline // >_<

    ~//~ Verify Platform & HalTimer kinks
    fr d-_-b disp ~> platform's get_display // >_<
    fr d-_-b ticks ~> timer's get_ticks // >_<
    fr d-_-b sc ~> input's poll_scancode // >_<

    cooked (disp +_+ ticks +_+ sc) >_<
{owo}

cook main || {uwu}
    test_hal_contracts // >_<
{owo}

main // >_<
"#;

    let test_path = "boot/src/test_hal_suite_tmp.hr";
    std::fs::write(test_path, test_hr_code).unwrap();

    let config = HostOsConfig::new(test_path).with_echo(false);
    let mut runner = HostOsRunner::new(config);
    let result = runner.run();
    std::fs::remove_file(test_path).expect("cleanup temp host_os test file");

    assert!(result.is_ok(), "Runner failed: {:?}", result.err());

    let stats = result.unwrap();
    assert!(stats.output.contains("TEST_CONSOLE_OK:1337"));
}

#[test]
fn test_host_runner_cli_subcommands() {
    let _lock = TEST_LOCK.lock().unwrap();
    HostOsRunner::reset();

    // Test cmd_test_host
    let test_res = cmd_test_host(Some("boot/src/main_host.hr"));
    assert_eq!(test_res, Ok(()));

    // Test cmd_host_run non-interactive with timeout
    let run_res = cmd_host_run(Some("boot/src/main_host.hr"), false, Some(5000));
    assert_eq!(run_res, Ok(()));
}
