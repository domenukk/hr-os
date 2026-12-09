//! UART serial logging, panic halting, GUI scratch memory, and `aarch64` stubs.

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use core::arch::asm;

#[cfg(all(target_arch = "x86_64", not(test)))]
use super::{read_port_u8, write_port_u8};

#[cfg(test)]
pub(crate) static TEST_SERIAL_LOCK: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
#[cfg(test)]
pub(crate) static mut TEST_SERIAL_BUF: [u8; 256] = [0; 256];
#[cfg(test)]
pub(crate) static TEST_SERIAL_LEN: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

#[cfg(target_arch = "x86_64")]
pub(crate) unsafe fn write_serial(c: u8) {
    #[cfg(not(test))]
    {
        while (read_port_u8(0x3FD) & 0x20) == 0 {
            core::hint::spin_loop();
        }
        write_port_u8(0x3F8, c);
    }
    #[cfg(test)]
    {
        let idx = TEST_SERIAL_LEN.load(core::sync::atomic::Ordering::Relaxed);
        if idx < 256 {
            TEST_SERIAL_BUF[idx] = c;
            TEST_SERIAL_LEN.store(idx + 1, core::sync::atomic::Ordering::Relaxed);
        }
    }
}

#[cfg(target_arch = "aarch64")]
pub(crate) const PL011_UARTDR_ADDR: usize = 0x0900_0000;
#[cfg(target_arch = "aarch64")]
pub(crate) const PL011_UARTFR_ADDR: usize = 0x0900_0018;
#[cfg(target_arch = "aarch64")]
pub(crate) const PL011_FR_RXFE: u32 = 1 << 4;
#[cfg(all(target_arch = "aarch64", not(test)))]
const PL011_FR_TXFF: u32 = 1 << 5;

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn pl011_write_byte(_c: u8) {
    #[cfg(all(target_os = "none", not(test)))]
    if crate::virtio_vsock::is_avf_platform() {
        crate::virtio_vsock::uart0_write_byte(_c);
        crate::virtio_vsock::push_console_tx_byte(_c);
        return;
    }
    #[cfg(not(test))]
    {
        let uart_fr = PL011_UARTFR_ADDR as *const u32;
        let uart_dr = PL011_UARTDR_ADDR as *mut u32;
        while (core::ptr::read_volatile(uart_fr) & PL011_FR_TXFF) != 0 {
            core::hint::spin_loop();
        }
        core::ptr::write_volatile(uart_dr, u32::from(_c));
    }
}

#[cfg(target_arch = "aarch64")]
pub(crate) unsafe fn write_serial(c: u8) {
    #[cfg(not(test))]
    pl011_write_byte(c);
    #[cfg(test)]
    {
        let idx = TEST_SERIAL_LEN.load(core::sync::atomic::Ordering::Relaxed);
        if idx < 256 {
            TEST_SERIAL_BUF[idx] = c;
            TEST_SERIAL_LEN.store(idx + 1, core::sync::atomic::Ordering::Relaxed);
        }
        pl011_write_byte(c);
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn serial_putchar(_c: u8) {
    #[cfg(not(test))]
    {
        while (read_port_u8(0x3FD) & 0x20) == 0 {
            core::hint::spin_loop();
        }
        write_port_u8(0x3F8, _c);
    }
}

#[cfg(target_arch = "aarch64")]
pub(crate) fn serial_putchar(c: u8) {
    unsafe {
        pl011_write_byte(c);
    }
}

pub(crate) fn print_num_serial(n: i64) {
    if n < 0 {
        serial_putchar(b'-');
    }
    let mut u = n.unsigned_abs();
    if u == 0 {
        serial_putchar(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 0;
    while u > 0 {
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
        i += 1;
    }
    while i > 0 {
        i -= 1;
        serial_putchar(buf[i]);
    }
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_print_str(s: *const u8) {
    if s.is_null() {
        return;
    }
    let mut i = 0;
    while *s.add(i) != 0 {
        write_serial(*s.add(i));
        i += 1;
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_print_int(val: i64) {
    if val == 0 {
        write_serial(b'0');
        return;
    }
    if val == i64::MIN {
        let s = b"-9223372036854775808";
        for &b in s {
            write_serial(b);
        }
        return;
    }
    let mut v = val;
    if v < 0 {
        write_serial(b'-');
        v = -v;
    }
    let mut buf = [0u8; 20];
    let mut idx = 0;
    while v > 0 {
        buf[idx] = b'0' + (v % 10) as u8;
        v /= 10;
        idx += 1;
    }
    while idx > 0 {
        idx -= 1;
        write_serial(buf[idx]);
    }
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_print_err_str(s: *const u8) {
    hr_print_str(s);
    write_serial(b'\n');
}

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_eprint_str(s: *const u8) {
    hr_print_err_str(s);
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_print_err_i64(val: i64) {
    hr_print_int(val);
    write_serial(b'\n');
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_eprint_int(val: i64) {
    hr_print_err_i64(val);
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_put_bool(val: i64) {
    let bytes: &[u8] = if val != 0 { b"love" } else { b"nah" };
    for &b in bytes {
        write_serial(b);
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_print_bool(val: i64) {
    hr_put_bool(val);
    write_serial(b'\n');
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_eprint_bool(val: i64) {
    hr_put_bool(val);
    write_serial(b'\n');
}

/// # Safety
/// Input pointer arguments must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_put_str(s: *const u8) {
    hr_print_str(s);
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_put_int(val: i64) {
    hr_print_int(val);
}

unsafe fn write_serial_bytes(bytes: &[u8]) {
    for &b in bytes {
        write_serial(b);
    }
}

/// # Safety
/// When `tag == 2`, `payload` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_print_option(tag: i64, payload: i64) {
    if tag == 0 {
        write_serial_bytes(b"nope\n");
    } else if tag == 2 {
        write_serial_bytes(b"bet(");
        hr_print_str(payload as usize as *const u8);
        write_serial_bytes(b")\n");
    } else {
        write_serial_bytes(b"bet(");
        hr_print_int(payload);
        write_serial_bytes(b")\n");
    }
}

/// # Safety
/// When `tag == 0` or `tag == 2`, `payload` must be null or point to a valid NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_print_result(tag: i64, payload: i64) {
    if tag == 2 {
        write_serial_bytes(b"nice(");
        let ptr = payload as usize as *const u8;
        if ptr.is_null() {
            write_serial_bytes(b"(null)");
        } else {
            hr_print_str(ptr);
        }
        write_serial_bytes(b")\n");
    } else if tag != 0 {
        write_serial_bytes(b"nice(");
        hr_print_int(payload);
        write_serial_bytes(b")\n");
    } else {
        write_serial_bytes(b"dang(");
        let ptr = payload as usize as *const u8;
        if ptr.is_null() {
            write_serial_bytes(b"(null)");
        } else {
            hr_print_str(ptr);
        }
        write_serial_bytes(b")\n");
    }
}

/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_oob_panic(index: i64, len: i64) -> ! {
    let msg = b"OOB: index ";
    for &b in msg {
        write_serial(b);
    }
    hr_print_int(index);
    let msg2 = b" but length is ";
    for &b in msg2 {
        write_serial(b);
    }
    hr_print_int(len);
    write_serial(b'\n');
    halt_loop()
}

pub(crate) fn halt_loop() -> ! {
    loop {
        unsafe {
            #[cfg(target_arch = "x86_64")]
            asm!("hlt", options(nomem, nostack, preserves_flags));
            #[cfg(target_arch = "aarch64")]
            asm!("wfe", options(nomem, nostack, preserves_flags));
        }
    }
}

/// Requests an orderly platform power-off (ACPI S5 `PM1a_CNT` on `x86_64`, ARM PSCI `SYSTEM_OFF`
/// on `aarch64`), falling back to a low-power masked halt loop if the platform stays powered.
///
/// # Safety
/// Must be called in supervisor mode (`CPL=0` / `EL1`).
#[no_mangle]
pub unsafe extern "C" fn hr_system_poweroff() -> ! {
    #[cfg(all(target_arch = "x86_64", not(test)))]
    {
        const QEMU_ACPI_PM1A_PORT: u16 = 0x0604;
        const BOCHS_ACPI_PM1A_PORT: u16 = 0xB004;
        const VBOX_ACPI_PM1A_PORT: u16 = 0x4004;
        const QEMU_SLP_TYPA_EN: u16 = 0x2000;
        const VBOX_SLP_TYPA_EN: u16 = 0x3400;
        asm!("cli", options(nomem, nostack, preserves_flags));
        asm!(
            "out dx, ax",
            in("dx") QEMU_ACPI_PM1A_PORT,
            in("ax") QEMU_SLP_TYPA_EN,
            options(nomem, nostack, preserves_flags)
        );
        asm!(
            "out dx, ax",
            in("dx") BOCHS_ACPI_PM1A_PORT,
            in("ax") QEMU_SLP_TYPA_EN,
            options(nomem, nostack, preserves_flags)
        );
        asm!(
            "out dx, ax",
            in("dx") VBOX_ACPI_PM1A_PORT,
            in("ax") VBOX_SLP_TYPA_EN,
            options(nomem, nostack, preserves_flags)
        );
    }
    #[cfg(all(target_arch = "aarch64", target_os = "none", not(test)))]
    {
        const PSCI_0_2_FN_SYSTEM_OFF: u64 = 0x8400_0008;
        asm!("msr daifset, #0xf", options(nomem, nostack));
        asm!(
            "hvc #0",
            in("x0") PSCI_0_2_FN_SYSTEM_OFF,
            in("x1") 0u64,
            in("x2") 0u64,
            in("x3") 0u64,
            options(nomem, nostack)
        );
    }
    halt_loop()
}

// ─── GUI Scratch Memory Buffer ──────────────────────────────────────────────

const GUI_MEM_SIZE: usize = 256 * 1024;
static mut GUI_MEM: [u8; GUI_MEM_SIZE] = [0u8; GUI_MEM_SIZE];

/// # Safety
/// Input pointer arguments must be non-null (unless documented nullable) and point to readable memory or a NUL-terminated C string.
#[no_mangle]
pub unsafe extern "C" fn hr_gui_mem_base() -> i64 {
    core::ptr::addr_of!(GUI_MEM) as *const u8 as i64
}

// ─── aarch64 Stubs ──────────────────────────────────────────────────────────

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_init() -> i64 {
    i64::from(crate::virtio_vsock::is_avf_platform())
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_x() -> i64 {
    if crate::virtio_vsock::is_avf_platform() {
        return crate::virtio_vsock::hid::mouse_x();
    }
    400
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_y() -> i64 {
    if crate::virtio_vsock::is_avf_platform() {
        return crate::virtio_vsock::hid::mouse_y();
    }
    300
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_buttons() -> i64 {
    if crate::virtio_vsock::is_avf_platform() {
        return crate::virtio_vsock::hid::mouse_buttons();
    }
    0
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_has_event() -> i64 {
    if crate::virtio_vsock::is_avf_platform() {
        return i64::from(crate::virtio_vsock::hid::mouse_has_event());
    }
    0
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_consume() -> i64 {
    if crate::virtio_vsock::is_avf_platform() {
        return crate::virtio_vsock::hid::mouse_consume();
    }
    0
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_kb_has_key() -> i64 {
    if crate::virtio_vsock::is_avf_platform() {
        return i64::from(crate::virtio_vsock::hid::kb_has_key());
    }
    0
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_kb_get_key() -> i64 {
    if crate::virtio_vsock::is_avf_platform() {
        return crate::virtio_vsock::hid::kb_get_key();
    }
    -1
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_kb_clear() {
    if crate::virtio_vsock::is_avf_platform() {
        crate::virtio_vsock::hid::kb_clear();
    }
}

/// # Safety
/// Installs `VBAR_EL1` and unmasks EL1 IRQs; must be invoked at EL1.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_idt_init() {
    #[cfg(target_os = "none")]
    crate::interrupts_aarch64::init_vbar_and_enable_irqs();
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_enable_interrupts() {
    asm!("msr daifclr, #2", options(nomem, nostack, preserves_flags));
}

/// # Safety
/// Masks EL1 IRQs via `DAIFSet`; must be invoked at EL1.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_disable_interrupts() {
    asm!("msr daifset, #2", options(nomem, nostack, preserves_flags));
}

/// # Safety
/// Configures QEMU `virt` GICv2 and the ARM Generic Virtual Timer (PPI 27) at `freq_hz` (100 Hz
/// default); must be invoked at EL1 with Device MMIO mapped.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_pit_init(_freq_hz: i64) {
    #[cfg(target_os = "none")]
    crate::interrupts_aarch64::init_gicv2_and_virt_timer(_freq_hz);
}

/// # Safety
/// Returns the monotonic 100 Hz AArch64 OS tick count (`aarch64_irq_ticks()` with `CNTFRQ_EL0`
/// fallback while timer IRQs are masked or not yet armed).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_get_ticks() -> i64 {
    crate::interrupts_aarch64::read_monotonic_os_ticks()
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_scancode_to_ascii(sc: i64) -> i64 {
    const MAP: [u8; 58] = [
        0, 27, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8', b'9', b'0', b'-', b'=', 8, b'\t',
        b'q', b'w', b'e', b'r', b't', b'y', b'u', b'i', b'o', b'p', b'[', b']', b'\n', 0, b'a',
        b's', b'd', b'f', b'g', b'h', b'j', b'k', b'l', b';', b'\'', b'`', 0, b'\\', b'z', b'x',
        b'c', b'v', b'b', b'n', b'm', b',', b'.', b'/', 0, b'*', 0, b' ',
    ];
    let sc_u = sc as usize;
    if sc_u < MAP.len() {
        MAP[sc_u] as i64
    } else {
        0
    }
}

#[cfg(target_arch = "aarch64")]
static AARCH64_KERNEL_SP_EL1: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_set_tss_rsp0(rsp0: i64) {
    let val = rsp0 as u64;
    AARCH64_KERNEL_SP_EL1.store(val, core::sync::atomic::Ordering::Release);
    crate::cpu_local::sync_cpu_local_rsp0(val);
}

/// # Safety
/// Returns the active EL1 supervisor exception stack top (`SP_EL1`).
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub unsafe extern "C" fn hr_get_tss_rsp0() -> i64 {
    AARCH64_KERNEL_SP_EL1.load(core::sync::atomic::Ordering::Acquire) as i64
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
#[cfg_attr(target_os = "none", linkage = "weak")]
pub unsafe extern "C" fn hr_servo_render_page(
    _html_ptr: *const u8,
    _html_len: usize,
    _fb_ptr: *mut u8,
    _fb_width: i64,
    _fb_height: i64,
    _fb_pitch: i64,
) -> i64 {
    0
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
#[cfg_attr(target_os = "none", linkage = "weak")]
pub unsafe extern "C" fn _servo_start(
    _fb_addr: u64,
    _fb_width: u64,
    _fb_height: u64,
    _fb_pitch: u64,
) -> ! {
    halt_loop()
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(not(target_arch = "x86_64"))]
#[no_mangle]
pub unsafe extern "C" fn hr_save_cli() -> u64 {
    #[cfg(target_arch = "aarch64")]
    {
        let daif: u64;
        asm!("mrs {}, daif", out(reg) daif, options(nomem, nostack));
        asm!("msr daifset, #0xf", options(nomem, nostack));
        daif
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        0
    }
}

/// # Safety
/// Caller must invoke in supervisor/kernel context upholding HR-OS FFI invariants.
#[cfg(not(target_arch = "x86_64"))]
#[no_mangle]
pub unsafe extern "C" fn hr_restore_flags(_flags: u64) {
    #[cfg(target_arch = "aarch64")]
    {
        asm!("msr daif, {}", in(reg) _flags, options(nomem, nostack));
    }
}
