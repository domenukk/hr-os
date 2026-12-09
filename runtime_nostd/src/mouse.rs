//! PS/2 Mouse driver for HR-OS graphics stack.
//!
//! Handles:
//! - PS/2 auxiliary port initialization via controller commands
//! - IntelliMouse (ID 3) and IntelliMouse Explorer (ID 4) 4-byte wheel negotiation with 3-byte fallback
//! - IRQ 12 (IDT entry 44) for mouse interrupts
//! - 3-byte / 4-byte packet protocol parsing (buttons, dx, dy, and signed Z-axis wheel delta)
//! - Ring buffer for mouse events and atomic wheel accumulator consumed by HR-lang / Ring-3 code

use core::arch::{asm, naked_asm};
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicUsize, Ordering};

// ─── PS/2 Controller Ports & Protocol Constants ─────────────────────────────

const PS2_DATA_PORT: u16 = 0x60;
const PS2_STATUS_PORT: u16 = 0x64;
const PS2_COMMAND_PORT: u16 = 0x64;
const PS2_IO_WAIT_PORT: u16 = 0x80;
const PIC2_DATA_PORT: u16 = 0xA1;
const PIC2_IRQ12_MASK_BIT: u8 = 0x10;

const PS2_STATUS_OUTPUT_FULL: u8 = 0x01;
const PS2_STATUS_INPUT_FULL: u8 = 0x02;
const PS2_TIMEOUT_ITERS: u32 = 100_000;
const PS2_MAX_DRAIN_BYTES: usize = 16;

const PS2_CMD_READ_CONFIG: u8 = 0x20;
const PS2_CMD_WRITE_CONFIG: u8 = 0x60;
const PS2_CMD_ENABLE_AUX: u8 = 0xA8;
const PS2_CMD_ENABLE_KB: u8 = 0xAE;
const PS2_CMD_WRITE_AUX: u8 = 0xD4;
const PS2_CONFIG_ENABLE_IRQS: u8 = 0x03;
const PS2_CONFIG_DISABLE_CLOCKS_MASK: u8 = 0x30;

const PS2_CMD_GET_DEVICE_ID: u8 = 0xF2;
const PS2_CMD_SET_SAMPLE_RATE: u8 = 0xF3;
const PS2_CMD_ENABLE_REPORTING: u8 = 0xF4;
const PS2_CMD_SET_DEFAULTS: u8 = 0xF6;
const PS2_ACK: u8 = 0xFA;

const PS2_DEV_ID_STANDARD: u8 = 0;
const PS2_DEV_ID_INTELLIMOUSE: u8 = 3;
const PS2_DEV_ID_INTELLIMOUSE_EXPLORER: u8 = 4;
const PS2_INTELLIMOUSE_SEQ: [u8; 3] = [200, 100, 80];

const PS2_PACKET_LEN_STANDARD: usize = 3;
const PS2_PACKET_LEN_WHEEL: usize = 4;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_PACKET_MAX_LEN: usize = 4;

#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_SYNC_BIT: u8 = 0x08;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_BUTTONS_MASK: u8 = 0x07;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_SIGN_X_BIT: u8 = 0x10;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_SIGN_Y_BIT: u8 = 0x20;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_OVERFLOW_MASK: u8 = 0xC0;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_SIGN_EXTEND_DELTA: i32 = 256;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_EXPLORER_Z_MASK: u8 = 0x0F;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const PS2_EXPLORER_Z_SIGN_SHIFT: u8 = 4;

// ─── Mouse Event ─────────────────────────────────────────────────────────────

/// Packed mouse event: buttons in low 8 bits, dx in bits 8-23, dy in bits 24-39.
/// We encode as a single i64 for easy FFI:
///   bits 0-7:   buttons (bit0=left, bit1=right, bit2=middle)
///   bits 8-23:  dx (signed 16-bit)
///   bits 24-39: dy (signed 16-bit)
#[derive(Clone, Copy)]
struct MouseEvent {
    buttons: u8,
    dx: i16,
    dy: i16,
}

// ─── Ring Buffer ─────────────────────────────────────────────────────────────

const MOUSE_RING_SIZE: usize = 256;

static mut MOUSE_RING: [MouseEvent; MOUSE_RING_SIZE] = [MouseEvent {
    buttons: 0,
    dx: 0,
    dy: 0,
}; MOUSE_RING_SIZE];
static mut MOUSE_WRITE_IDX: usize = 0;
static mut MOUSE_READ_IDX: usize = 0;

// Packet assembly state (3 bytes standard PS/2, 4 bytes IntelliMouse / Explorer)
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
static mut MOUSE_PACKET: [u8; PS2_PACKET_MAX_LEN] = [0; PS2_PACKET_MAX_LEN];
static mut MOUSE_PACKET_IDX: usize = 0;
static MOUSE_PACKET_LEN: AtomicUsize = AtomicUsize::new(PS2_PACKET_LEN_STANDARD);
static MOUSE_DEVICE_ID: AtomicU8 = AtomicU8::new(PS2_DEV_ID_STANDARD);
static MOUSE_WHEEL_DELTA: AtomicI32 = AtomicI32::new(0);

// Tracked absolute position (clamped to screen)
static mut MOUSE_X: i32 = 400; // Start at center of 800px screen
static mut MOUSE_Y: i32 = 300; // Start at center of 600px screen
static mut MOUSE_BUTTONS: u8 = 0;

#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const SCREEN_WIDTH: i32 = 800;
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
const SCREEN_HEIGHT: i32 = 600;

#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
#[inline]
unsafe fn current_screen_bounds() -> (i32, i32) {
    let live_w = crate::framebuffer::hr_fb_width();
    let live_h = crate::framebuffer::hr_fb_height();
    let w = if (1..=i64::from(i32::MAX)).contains(&live_w) {
        live_w as i32
    } else {
        SCREEN_WIDTH
    };
    let h = if (1..=i64::from(i32::MAX)).contains(&live_h) {
        live_h as i32
    } else {
        SCREEN_HEIGHT
    };
    (w, h)
}

#[inline(always)]
unsafe fn outb(port: u16, val: u8) {
    asm!(
        "out dx, al",
        in("dx") port,
        in("al") val,
        options(nomem, nostack, preserves_flags)
    );
}

#[inline(always)]
unsafe fn inb(port: u16) -> u8 {
    let result: u8;
    asm!(
        "in al, dx",
        in("dx") port,
        out("al") result,
        options(nomem, nostack, preserves_flags)
    );
    result
}

#[inline(always)]
unsafe fn io_wait() {
    outb(PS2_IO_WAIT_PORT, 0);
}

/// Wait for PS/2 controller input buffer to be empty (bit 1 clear).
unsafe fn ps2_wait_write() {
    let mut timeout = PS2_TIMEOUT_ITERS;
    while timeout > 0 {
        if inb(PS2_STATUS_PORT) & PS2_STATUS_INPUT_FULL == 0 {
            return;
        }
        timeout -= 1;
    }
}

/// Wait for PS/2 controller output buffer to be full (bit 0 set).
unsafe fn ps2_wait_read() -> bool {
    let mut timeout = PS2_TIMEOUT_ITERS;
    while timeout > 0 {
        if inb(PS2_STATUS_PORT) & PS2_STATUS_OUTPUT_FULL != 0 {
            return true;
        }
        timeout -= 1;
    }
    false
}

/// Send a command byte to the PS/2 controller.
unsafe fn ps2_command(cmd: u8) {
    ps2_wait_write();
    outb(PS2_COMMAND_PORT, cmd);
}

/// Write a byte to the PS/2 data port.
unsafe fn ps2_write_data(data: u8) {
    ps2_wait_write();
    outb(PS2_DATA_PORT, data);
}

/// Read a byte from the PS/2 data port if available before timeout.
unsafe fn ps2_read_data() -> Option<u8> {
    if ps2_wait_read() {
        Some(inb(PS2_DATA_PORT))
    } else {
        None
    }
}

/// Send a command to the mouse (via auxiliary port) and return whether it acknowledged (`0xFA`).
unsafe fn mouse_write_ack(cmd: u8) -> bool {
    ps2_command(PS2_CMD_WRITE_AUX);
    ps2_write_data(cmd);
    ps2_read_data() == Some(PS2_ACK)
}

/// Run the PS/2 IntelliMouse sample-rate magic knock (`200, 100, 80`) and query the device ID.
unsafe fn probe_intellimouse_device_id() -> u8 {
    for &rate in &PS2_INTELLIMOUSE_SEQ {
        if !mouse_write_ack(PS2_CMD_SET_SAMPLE_RATE) || !mouse_write_ack(rate) {
            return PS2_DEV_ID_STANDARD;
        }
    }
    if !mouse_write_ack(PS2_CMD_GET_DEVICE_ID) {
        return PS2_DEV_ID_STANDARD;
    }
    match ps2_read_data() {
        Some(id) => id,
        None => PS2_DEV_ID_STANDARD,
    }
}

#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
#[inline]
const fn decode_wheel_delta(z_byte: u8, device_id: u8) -> i32 {
    match device_id {
        PS2_DEV_ID_INTELLIMOUSE => (z_byte as i8) as i32,
        PS2_DEV_ID_INTELLIMOUSE_EXPLORER => {
            let raw = (z_byte & PS2_EXPLORER_Z_MASK) as i8;
            ((raw << PS2_EXPLORER_Z_SIGN_SHIFT) >> PS2_EXPLORER_Z_SIGN_SHIFT) as i32
        }
        _ => 0,
    }
}

// ─── ISR ─────────────────────────────────────────────────────────────────────

/// Mouse ISR (IDT entry 44, IRQ 12) routed through the `swapgs`/`SMAP`-hardened IRQ stub.
///
/// # Safety
/// Must only be invoked by hardware interrupt gate `IDT[44]`.
#[unsafe(naked)]
pub unsafe extern "C" fn isr_mouse() {
    naked_asm!(
        "jmp {stub}",
        stub = sym crate::interrupts::isr_irq12,
    );
}

/// Process a single byte received from the PS/2 mouse / aux port.
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
pub(crate) unsafe fn mouse_process_byte(byte: u8) {
    let packet_len = MOUSE_PACKET_LEN
        .load(Ordering::Acquire)
        .clamp(PS2_PACKET_LEN_STANDARD, PS2_PACKET_MAX_LEN);
    let idx = core::ptr::read_volatile(&raw const MOUSE_PACKET_IDX);

    if idx >= packet_len {
        core::ptr::write_volatile(&raw mut MOUSE_PACKET_IDX, 0);
        return;
    }

    // Byte 0 must have bit 3 set (the "always 1" bit in PS/2 mouse protocol)
    if idx == 0 && (byte & PS2_SYNC_BIT) == 0 {
        // Out of sync — discard and wait for valid first byte
        return;
    }

    MOUSE_PACKET[idx] = byte;
    let next_idx = idx + 1;

    if next_idx >= packet_len {
        // Complete packet — parse it
        let status = MOUSE_PACKET[0];
        let buttons = status & PS2_BUTTONS_MASK; // bits 0-2: left, right, middle

        // dx: raw value in byte 1, sign bit in byte 0 bit 4
        let mut dx = i32::from(MOUSE_PACKET[1]);
        if (status & PS2_SIGN_X_BIT) != 0 {
            dx -= PS2_SIGN_EXTEND_DELTA; // sign extend
        }

        // dy: raw value in byte 2, sign bit in byte 0 bit 5
        let mut dy = i32::from(MOUSE_PACKET[2]);
        if (status & PS2_SIGN_Y_BIT) != 0 {
            dy -= PS2_SIGN_EXTEND_DELTA; // sign extend
        }

        // Check overflow bits — discard motion and wheel delta if overflow is flagged
        if (status & PS2_OVERFLOW_MASK) == 0 {
            // Update absolute position (PS/2 dy is inverted: positive = up)
            let new_x = core::ptr::read_volatile(&raw const MOUSE_X) + dx;
            let new_y = core::ptr::read_volatile(&raw const MOUSE_Y) - dy; // invert Y

            // Clamp to live framebuffer geometry (falls back to 800x600 prior to hr_fb_init)
            let (max_w, max_h) = current_screen_bounds();
            let clamped_x = new_x.clamp(0, max_w - 1);
            let clamped_y = new_y.clamp(0, max_h - 1);

            core::ptr::write_volatile(&raw mut MOUSE_X, clamped_x);
            core::ptr::write_volatile(&raw mut MOUSE_Y, clamped_y);
            core::ptr::write_volatile(&raw mut MOUSE_BUTTONS, buttons);

            // Push event to ring buffer
            let write_idx = core::ptr::read_volatile(&raw const MOUSE_WRITE_IDX);
            let next_write = (write_idx + 1) % MOUSE_RING_SIZE;
            let read_idx = core::ptr::read_volatile(&raw const MOUSE_READ_IDX);

            if next_write != read_idx {
                MOUSE_RING[write_idx] = MouseEvent {
                    buttons,
                    dx: dx as i16,
                    dy: dy as i16,
                };
                core::ptr::write_volatile(&raw mut MOUSE_WRITE_IDX, next_write);
            }

            if packet_len == PS2_PACKET_LEN_WHEEL {
                let dz = decode_wheel_delta(
                    MOUSE_PACKET[PS2_PACKET_LEN_STANDARD],
                    MOUSE_DEVICE_ID.load(Ordering::Acquire),
                );
                if dz != 0 {
                    MOUSE_WHEEL_DELTA.fetch_add(dz, Ordering::AcqRel);
                }
            }
        }

        core::ptr::write_volatile(&raw mut MOUSE_PACKET_IDX, 0);
    } else {
        core::ptr::write_volatile(&raw mut MOUSE_PACKET_IDX, next_idx);
    }
}

// ─── Public FFI API ──────────────────────────────────────────────────────────

/// Initialize the PS/2 mouse. Must be called after IDT + PIC setup.
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_init() -> i64 {
    asm!("cli", options(nomem, nostack));

    // Drain any stale ACK bytes in the 8042 output buffer before reading config
    let mut pre_drain = 0usize;
    while (inb(PS2_STATUS_PORT) & PS2_STATUS_OUTPUT_FULL) != 0 && pre_drain < PS2_MAX_DRAIN_BYTES {
        let _stale_byte = inb(PS2_DATA_PORT);
        pre_drain += 1;
    }

    // Enable primary keyboard and auxiliary mouse devices
    ps2_command(PS2_CMD_ENABLE_KB);
    io_wait();
    ps2_command(PS2_CMD_ENABLE_AUX);
    io_wait();

    // Enable IRQ1 & IRQ12 by reading controller config, setting bits 0|1 (0x03), clearing bits 4|5 (!0x30)
    ps2_command(PS2_CMD_READ_CONFIG);
    let config = match ps2_read_data() {
        Some(cfg_byte) => cfg_byte,
        None => 0,
    };
    let new_config = (config | PS2_CONFIG_ENABLE_IRQS) & !PS2_CONFIG_DISABLE_CLOCKS_MASK;
    ps2_command(PS2_CMD_WRITE_CONFIG);
    ps2_write_data(new_config);
    io_wait();

    // Send "set defaults" to mouse, then negotiate IntelliMouse 4-byte wheel mode before enabling reporting.
    let defaults_acked = mouse_write_ack(PS2_CMD_SET_DEFAULTS);
    let dev_id = if defaults_acked {
        probe_intellimouse_device_id()
    } else {
        PS2_DEV_ID_STANDARD
    };
    let (packet_len, active_dev_id) = match dev_id {
        PS2_DEV_ID_INTELLIMOUSE | PS2_DEV_ID_INTELLIMOUSE_EXPLORER => {
            (PS2_PACKET_LEN_WHEEL, dev_id)
        }
        _ => (PS2_PACKET_LEN_STANDARD, PS2_DEV_ID_STANDARD),
    };
    MOUSE_PACKET_LEN.store(packet_len, Ordering::Release);
    MOUSE_DEVICE_ID.store(active_dev_id, Ordering::Release);

    // Enable data reporting; fall back to standard 3-byte packets if the command is not ACKed.
    if !mouse_write_ack(PS2_CMD_ENABLE_REPORTING) {
        MOUSE_PACKET_LEN.store(PS2_PACKET_LEN_STANDARD, Ordering::Release);
        MOUSE_DEVICE_ID.store(PS2_DEV_ID_STANDARD, Ordering::Release);
    }

    // Reset packet and wheel state
    core::ptr::write_volatile(&raw mut MOUSE_PACKET_IDX, 0);
    core::ptr::write_volatile(&raw mut MOUSE_READ_IDX, 0);
    core::ptr::write_volatile(&raw mut MOUSE_WRITE_IDX, 0);
    MOUSE_WHEEL_DELTA.store(0, Ordering::Release);

    // Drain any remaining bytes in the 8042 output buffer
    let mut drain_count = 0usize;
    while (inb(PS2_STATUS_PORT) & PS2_STATUS_OUTPUT_FULL) != 0 && drain_count < PS2_MAX_DRAIN_BYTES
    {
        let _drained_byte = inb(PS2_DATA_PORT);
        drain_count += 1;
    }

    // Enable IRQ12 on the slave PIC (unmask IRQ 12 = bit 4 on slave)
    let mask = inb(PIC2_DATA_PORT);
    outb(PIC2_DATA_PORT, mask & !PIC2_IRQ12_MASK_BIT);
    io_wait();

    crate::interrupts::hr_kb_clear();

    asm!("sti", options(nomem, nostack));

    1
}

/// Check if a mouse event is available. Returns 1 if yes, 0 if no.
///
/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_has_event() -> i64 {
    let read_idx = core::ptr::read_volatile(&raw const MOUSE_READ_IDX);
    let mut write_idx = core::ptr::read_volatile(&raw const MOUSE_WRITE_IDX);
    if read_idx == write_idx {
        crate::interrupts::drain_ps2_controller();
        write_idx = core::ptr::read_volatile(&raw const MOUSE_WRITE_IDX);
    }
    if read_idx != write_idx {
        1
    } else {
        0
    }
}

/// Get current absolute mouse X position.
///
/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_x() -> i64 {
    core::ptr::read_volatile(&raw const MOUSE_X) as i64
}

/// Get current absolute mouse Y position.
///
/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_y() -> i64 {
    core::ptr::read_volatile(&raw const MOUSE_Y) as i64
}

/// Get current mouse button state (bit 0=left, bit 1=right, bit 2=middle).
///
/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_buttons() -> i64 {
    core::ptr::read_volatile(&raw const MOUSE_BUTTONS) as i64
}

/// Consume one mouse event from the ring buffer.
/// Returns packed event data as i64: bits 0-7=buttons, 8-23=dx, 24-39=dy.
/// Returns 0 if no event is available.
///
/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_consume() -> i64 {
    let read_idx = core::ptr::read_volatile(&raw const MOUSE_READ_IDX);
    let write_idx = core::ptr::read_volatile(&raw const MOUSE_WRITE_IDX);
    if read_idx == write_idx {
        return 0;
    }
    let event = MOUSE_RING[read_idx];
    core::ptr::write_volatile(&raw mut MOUSE_READ_IDX, (read_idx + 1) % MOUSE_RING_SIZE);
    // Pack event data: buttons in low byte, dx in bits 8-23, dy in bits 24-39
    (event.buttons as i64) | ((event.dx as u16 as i64) << 8) | ((event.dy as u16 as i64) << 24)
}

/// Atomically drain and return accumulated PS/2 IntelliMouse scrollwheel notches.
///
/// Positive values indicate scrolling down (matching Servo `WheelDelta.y`); negative values
/// indicate scrolling up. Returns `0` when no scrollwheel movement is pending.
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_mouse_consume_wheel() -> i32 {
    if MOUSE_WHEEL_DELTA.load(Ordering::Acquire) == 0 {
        crate::interrupts::drain_ps2_controller();
    }
    MOUSE_WHEEL_DELTA.swap(0, Ordering::AcqRel)
}

/// Configure active PS/2 mouse packet mode (`0` = 3-byte standard, `3` = IntelliMouse, `4` = Explorer)
/// and clear accumulated wheel state for unit tests.
#[cfg(test)]
pub(crate) fn set_mouse_packet_mode_for_test(device_id: u8) {
    let (packet_len, active_id) = match device_id {
        PS2_DEV_ID_INTELLIMOUSE | PS2_DEV_ID_INTELLIMOUSE_EXPLORER => {
            (PS2_PACKET_LEN_WHEEL, device_id)
        }
        _ => (PS2_PACKET_LEN_STANDARD, PS2_DEV_ID_STANDARD),
    };
    MOUSE_PACKET_LEN.store(packet_len, Ordering::Release);
    MOUSE_DEVICE_ID.store(active_id, Ordering::Release);
    MOUSE_WHEEL_DELTA.store(0, Ordering::Release);
    // SAFETY: Serialized by `MouseTestGuard` in unit tests.
    unsafe {
        core::ptr::write_volatile(&raw mut MOUSE_PACKET_IDX, 0);
    }
}

#[cfg(test)]
pub(crate) struct MouseTestGuard;

#[cfg(test)]
static MOUSE_TEST_LOCK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
impl MouseTestGuard {
    pub(crate) fn acquire(device_id: u8) -> Self {
        while MOUSE_TEST_LOCK.compare_exchange_weak(
            false,
            true,
            Ordering::Acquire,
            Ordering::Relaxed,
        ) != Ok(false)
        {
            core::hint::spin_loop();
        }
        set_mouse_packet_mode_for_test(device_id);
        // SAFETY: Serialized by `MOUSE_TEST_LOCK`.
        unsafe {
            core::ptr::write_volatile(&raw mut MOUSE_X, 400);
            core::ptr::write_volatile(&raw mut MOUSE_Y, 300);
            core::ptr::write_volatile(&raw mut MOUSE_BUTTONS, 0);
            core::ptr::write_volatile(&raw mut MOUSE_READ_IDX, 0);
            core::ptr::write_volatile(&raw mut MOUSE_WRITE_IDX, 0);
        }
        Self
    }
}

#[cfg(test)]
impl Drop for MouseTestGuard {
    fn drop(&mut self) {
        set_mouse_packet_mode_for_test(PS2_DEV_ID_STANDARD);
        MOUSE_TEST_LOCK.store(false, Ordering::Release);
    }
}

/// Get the ISR function pointer for the mouse interrupt (used by IDT setup).
pub fn get_isr_mouse() -> u64 {
    isr_mouse as *const () as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ps2_mouse_packet_sync_and_movement_clamping() {
        let _guard = MouseTestGuard::acquire(PS2_DEV_ID_STANDARD);
        unsafe {
            // Out-of-sync first byte (bit 3 clear) must be discarded.
            mouse_process_byte(0x00);
            assert_eq!(core::ptr::read_volatile(&raw const MOUSE_PACKET_IDX), 0);

            // Valid 3-byte packet: bit 3 set + left button (0x09), dx=+12, dy=+10 (screen Y -= 10).
            mouse_process_byte(0x09);
            mouse_process_byte(12);
            mouse_process_byte(10);
            assert_eq!(hr_mouse_x(), 412);
            assert_eq!(hr_mouse_y(), 290);
            assert_eq!(hr_mouse_buttons(), 1);
            assert_eq!(hr_mouse_has_event(), 1);
            assert_eq!(hr_mouse_consume_wheel(), 0);
            let packed = hr_mouse_consume();
            assert_eq!(packed & 0xFF, 1);
            assert_eq!(((packed >> 8) & 0xFFFF) as i16, 12);
            assert_eq!(((packed >> 24) & 0xFFFF) as i16, 10);
        }
    }

    #[test]
    fn test_ps2_intellimouse_4byte_wheel_accumulation_and_drain() {
        let _guard = MouseTestGuard::acquire(PS2_DEV_ID_INTELLIMOUSE);
        unsafe {
            // Packet 1: scroll down (+2 notches = 0x02), dx=+4, dy=-3 (status bit 5 set -> 0x28).
            mouse_process_byte(0x28);
            mouse_process_byte(4);
            mouse_process_byte(0xFD);
            assert_eq!(hr_mouse_has_event(), 0);
            mouse_process_byte(0x02);
            assert_eq!(hr_mouse_has_event(), 1);
            assert_eq!(hr_mouse_x(), 404);
            assert_eq!(hr_mouse_y(), 303);

            // Packet 2: scroll down (+1 notch = 0x01), dx=0, dy=0.
            mouse_process_byte(0x08);
            mouse_process_byte(0);
            mouse_process_byte(0);
            mouse_process_byte(0x01);

            // Packet 3: scroll up (-5 notches = 0xFB), net delta = +2 + 1 - 5 = -2.
            mouse_process_byte(0x08);
            mouse_process_byte(0);
            mouse_process_byte(0);
            mouse_process_byte(0xFB);

            assert_eq!(hr_mouse_consume_wheel(), -2);
            // Second drain must observe 0 (atomic swap-to-zero).
            assert_eq!(hr_mouse_consume_wheel(), 0);

            // Positive single scroll-down notch after drain.
            mouse_process_byte(0x08);
            mouse_process_byte(0);
            mouse_process_byte(0);
            mouse_process_byte(0x01);
            assert_eq!(hr_mouse_consume_wheel(), 1);
            assert_eq!(hr_mouse_consume_wheel(), 0);
        }
    }

    #[test]
    fn test_ps2_intellimouse_explorer_4bit_signed_wheel_with_upper_button_bits() {
        let _guard = MouseTestGuard::acquire(PS2_DEV_ID_INTELLIMOUSE_EXPLORER);
        unsafe {
            // Byte 3 = 0x1F: button 4 bit set (0x10) + 4-bit signed Z = -1 (0x0F).
            mouse_process_byte(0x08);
            mouse_process_byte(0);
            mouse_process_byte(0);
            mouse_process_byte(0x1F);
            assert_eq!(hr_mouse_consume_wheel(), -1);
            assert_eq!(hr_mouse_consume_wheel(), 0);

            // Byte 3 = 0x11: button 4 bit set (0x10) + 4-bit signed Z = +1 (0x01).
            mouse_process_byte(0x08);
            mouse_process_byte(0);
            mouse_process_byte(0);
            mouse_process_byte(0x11);
            assert_eq!(hr_mouse_consume_wheel(), 1);

            // Byte 3 = 0x38: buttons 4+5 set (0x30) + 4-bit signed Z = -8 (0x08),
            // followed by 0x27: button 5 set (0x20) + 4-bit signed Z = +7 (0x07), net = -1.
            mouse_process_byte(0x08);
            mouse_process_byte(0);
            mouse_process_byte(0);
            mouse_process_byte(0x38);
            mouse_process_byte(0x08);
            mouse_process_byte(0);
            mouse_process_byte(0);
            mouse_process_byte(0x27);
            assert_eq!(hr_mouse_consume_wheel(), -1);
            assert_eq!(hr_mouse_consume_wheel(), 0);
        }
    }

    #[test]
    fn test_ps2_4byte_overflow_packet_discards_motion_and_wheel_delta() {
        let _guard = MouseTestGuard::acquire(PS2_DEV_ID_INTELLIMOUSE);
        unsafe {
            // X overflow (0x40) + sync bit (0x08) = 0x48, with non-zero dx/dy/dz.
            mouse_process_byte(0x48);
            mouse_process_byte(25);
            mouse_process_byte(25);
            mouse_process_byte(0x03);
            assert_eq!(hr_mouse_x(), 400);
            assert_eq!(hr_mouse_y(), 300);
            assert_eq!(hr_mouse_has_event(), 0);
            assert_eq!(hr_mouse_consume_wheel(), 0);

            // Y overflow (0x80) + sync bit (0x08) = 0x88, with negative dz.
            mouse_process_byte(0x88);
            mouse_process_byte(10);
            mouse_process_byte(10);
            mouse_process_byte(0xFE);
            assert_eq!(hr_mouse_has_event(), 0);
            assert_eq!(hr_mouse_consume_wheel(), 0);

            // Next valid 4-byte packet must still stay aligned at index 0 and apply cleanly.
            mouse_process_byte(0x08);
            mouse_process_byte(5);
            mouse_process_byte(0);
            mouse_process_byte(0x02);
            assert_eq!(hr_mouse_x(), 405);
            assert_eq!(hr_mouse_consume_wheel(), 2);
        }
    }
}
