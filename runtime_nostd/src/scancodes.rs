//! PS/2 Keyboard Scancode Translation and Ring Buffer for HR-OS.
//!
//! Provides:
//! - PS/2 Set 1 scancode to ASCII conversion with Shift modifier handling
//! - Keyboard ring buffer management and synchronization primitives

const KB_RING_SIZE: usize = 512;
const EXTENDED_SCANCODE_PREFIX: u8 = 0xE0;
const SCANCODE_LEFT_SHIFT_MAKE: u8 = 0x2A;
const SCANCODE_RIGHT_SHIFT_MAKE: u8 = 0x36;
const SCANCODE_LEFT_SHIFT_BREAK: u8 = 0xAA;
const SCANCODE_RIGHT_SHIFT_BREAK: u8 = 0xB6;

// Keyboard ring buffer static state
static mut KB_RING: [u8; KB_RING_SIZE] = [0; KB_RING_SIZE];
static mut KB_WRITE_IDX: usize = 0;
static mut KB_READ_IDX: usize = 0;
static mut SHIFT_HELD: bool = false;
static mut EXTENDED_PREFIX: bool = false;

/// Push a scancode byte into the keyboard ring buffer (called from ISR).
#[cfg(any(all(target_arch = "x86_64", target_os = "none"), test))]
#[inline]
pub(crate) unsafe fn keyboard_buffer_scancode(scancode: u8) {
    let write_idx = core::ptr::read_volatile(&raw const KB_WRITE_IDX);
    let next_write = (write_idx + 1) % KB_RING_SIZE;
    let read_idx = core::ptr::read_volatile(&raw const KB_READ_IDX);

    // Drop scancode if buffer is full (don't overwrite unread data)
    if next_write != read_idx {
        KB_RING[write_idx] = scancode;
        core::ptr::write_volatile(&raw mut KB_WRITE_IDX, next_write);
    }
}

/// Returns 1 if at least one scancode is available in the ring buffer, 0 otherwise.
///
/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_kb_has_key() -> i64 {
    let read_idx = core::ptr::read_volatile(&raw const KB_READ_IDX);
    let mut write_idx = core::ptr::read_volatile(&raw const KB_WRITE_IDX);
    if read_idx == write_idx {
        #[cfg(all(target_arch = "x86_64", not(test)))]
        crate::interrupts::drain_ps2_controller();
        write_idx = core::ptr::read_volatile(&raw const KB_WRITE_IDX);
    }
    if read_idx != write_idx {
        1
    } else {
        0
    }
}

/// Returns the next scancode from the ring buffer, or -1 if the buffer is empty.
///
/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_kb_get_key() -> i64 {
    let read_idx = core::ptr::read_volatile(&raw const KB_READ_IDX);
    let write_idx = core::ptr::read_volatile(&raw const KB_WRITE_IDX);
    if read_idx == write_idx {
        return -1;
    }
    let scancode = KB_RING[read_idx];
    core::ptr::write_volatile(&raw mut KB_READ_IDX, (read_idx + 1) % KB_RING_SIZE);
    if scancode == EXTENDED_SCANCODE_PREFIX {
        core::ptr::write_volatile(&raw mut EXTENDED_PREFIX, true);
        return scancode as i64;
    }
    let was_extended = core::ptr::read_volatile(&raw const EXTENDED_PREFIX);
    if was_extended {
        core::ptr::write_volatile(&raw mut EXTENDED_PREFIX, false);
    } else if scancode == SCANCODE_LEFT_SHIFT_MAKE || scancode == SCANCODE_RIGHT_SHIFT_MAKE {
        core::ptr::write_volatile(&raw mut SHIFT_HELD, true);
    } else if scancode == SCANCODE_LEFT_SHIFT_BREAK || scancode == SCANCODE_RIGHT_SHIFT_BREAK {
        core::ptr::write_volatile(&raw mut SHIFT_HELD, false);
    }
    scancode as i64
}

/// Clear all pending keyboard scancodes from the ring buffer.
///
/// # Safety
/// Address and length arguments must refer to mapped memory regions valid for the requested kernel operation.
#[no_mangle]
pub unsafe extern "C" fn hr_kb_clear() {
    core::ptr::write_volatile(&raw mut KB_READ_IDX, 0);
    core::ptr::write_volatile(&raw mut KB_WRITE_IDX, 0);
    core::ptr::write_volatile(&raw mut SHIFT_HELD, false);
    core::ptr::write_volatile(&raw mut EXTENDED_PREFIX, false);
}

/// PS/2 Set 1 scancode to ASCII lookup table (indices 0..58).
const SCANCODE_MAP: [u8; 58] = [
    0,     // 0x00: (none)
    27,    // 0x01: Escape
    b'1',  // 0x02
    b'2',  // 0x03
    b'3',  // 0x04
    b'4',  // 0x05
    b'5',  // 0x06
    b'6',  // 0x07
    b'7',  // 0x08
    b'8',  // 0x09
    b'9',  // 0x0A
    b'0',  // 0x0B
    b'-',  // 0x0C
    b'=',  // 0x0D
    8,     // 0x0E: Backspace
    b'\t', // 0x0F: Tab
    b'q',  // 0x10
    b'w',  // 0x11
    b'e',  // 0x12
    b'r',  // 0x13
    b't',  // 0x14
    b'y',  // 0x15
    b'u',  // 0x16
    b'i',  // 0x17
    b'o',  // 0x18
    b'p',  // 0x19
    b'[',  // 0x1A
    b']',  // 0x1B
    b'\n', // 0x1C: Enter
    0,     // 0x1D: Left Ctrl
    b'a',  // 0x1E
    b's',  // 0x1F
    b'd',  // 0x20
    b'f',  // 0x21
    b'g',  // 0x22
    b'h',  // 0x23
    b'j',  // 0x24
    b'k',  // 0x25
    b'l',  // 0x26
    b';',  // 0x27
    b'\'', // 0x28
    b'`',  // 0x29
    0,     // 0x2A: Left Shift
    b'\\', // 0x2B
    b'z',  // 0x2C
    b'x',  // 0x2D
    b'c',  // 0x2E
    b'v',  // 0x2F
    b'b',  // 0x30
    b'n',  // 0x31
    b'm',  // 0x32
    b',',  // 0x33
    b'.',  // 0x34
    b'/',  // 0x35
    0,     // 0x36: Right Shift
    b'*',  // 0x37: Keypad *
    0,     // 0x38: Left Alt
    b' ',  // 0x39: Space
];

/// Convert a PS/2 scancode (set 1, make code) to an ASCII character.
/// Returns the ASCII value, or 0 if unmapped.
///
/// # Safety
/// Caller must uphold bare-metal kernel/runtime state and FFI calling-convention invariants.
#[no_mangle]
pub unsafe extern "C" fn hr_scancode_to_ascii(sc: i64) -> i64 {
    let sc_u = sc as usize;
    let base_ascii = if sc_u < SCANCODE_MAP.len() {
        SCANCODE_MAP[sc_u]
    } else {
        0
    };

    let shift = core::ptr::read_volatile(&raw const SHIFT_HELD);
    if shift {
        match sc_u {
            0x02 => b'!' as i64,
            0x03 => b'@' as i64,
            0x04 => b'#' as i64,
            0x05 => b'$' as i64,
            0x06 => b'%' as i64,
            0x07 => b'^' as i64,
            0x08 => b'&' as i64,
            0x09 => b'*' as i64,
            0x0A => b'(' as i64,
            0x0B => b')' as i64,
            0x0C => b'_' as i64,
            0x0D => b'+' as i64,
            0x1A => b'{' as i64,
            0x1B => b'}' as i64,
            0x27 => b':' as i64,
            0x28 => b'"' as i64,
            0x29 => b'~' as i64,
            0x2B => b'|' as i64,
            0x33 => b'<' as i64,
            0x34 => b'>' as i64,
            0x35 => b'?' as i64,
            _ => {
                if base_ascii.is_ascii_lowercase() {
                    (base_ascii - b'a' + b'A') as i64
                } else {
                    base_ascii as i64
                }
            }
        }
    } else {
        base_ascii as i64
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, Ordering};

    use super::{
        hr_kb_clear, hr_kb_get_key, hr_kb_has_key, hr_scancode_to_ascii, keyboard_buffer_scancode,
    };

    static SCANCODE_TEST_LOCK: AtomicBool = AtomicBool::new(false);

    struct ScancodeTestGuard;

    impl ScancodeTestGuard {
        fn acquire() -> Self {
            while SCANCODE_TEST_LOCK.load(Ordering::Relaxed)
                || SCANCODE_TEST_LOCK.swap(true, Ordering::Acquire)
            {
                core::hint::spin_loop();
            }
            Self
        }
    }

    impl Drop for ScancodeTestGuard {
        fn drop(&mut self) {
            SCANCODE_TEST_LOCK.store(false, Ordering::Release);
        }
    }

    unsafe fn push_and_pop_scancode(sc: u8) -> i64 {
        keyboard_buffer_scancode(sc);
        assert_eq!(hr_kb_has_key(), 1);
        hr_kb_get_key()
    }

    #[test]
    fn test_scancode_shifted_and_unshifted_ascii_letters_and_symbols() {
        let _guard = ScancodeTestGuard::acquire();
        unsafe {
            hr_kb_clear();
            assert_eq!(hr_kb_has_key(), 0);

            const LETTER_SCANCODES: [(u8, u8, u8); 26] = [
                (0x1E, b'a', b'A'),
                (0x30, b'b', b'B'),
                (0x2E, b'c', b'C'),
                (0x20, b'd', b'D'),
                (0x12, b'e', b'E'),
                (0x21, b'f', b'F'),
                (0x22, b'g', b'G'),
                (0x23, b'h', b'H'),
                (0x17, b'i', b'I'),
                (0x24, b'j', b'J'),
                (0x25, b'k', b'K'),
                (0x26, b'l', b'L'),
                (0x32, b'm', b'M'),
                (0x31, b'n', b'N'),
                (0x18, b'o', b'O'),
                (0x19, b'p', b'P'),
                (0x10, b'q', b'Q'),
                (0x13, b'r', b'R'),
                (0x1F, b's', b'S'),
                (0x14, b't', b'T'),
                (0x16, b'u', b'U'),
                (0x2F, b'v', b'V'),
                (0x11, b'w', b'W'),
                (0x2D, b'x', b'X'),
                (0x15, b'y', b'Y'),
                (0x2C, b'z', b'Z'),
            ];

            const SYMBOL_SCANCODES: [(u8, u8, u8); 21] = [
                (0x02, b'1', b'!'),
                (0x03, b'2', b'@'),
                (0x04, b'3', b'#'),
                (0x05, b'4', b'$'),
                (0x06, b'5', b'%'),
                (0x07, b'6', b'^'),
                (0x08, b'7', b'&'),
                (0x09, b'8', b'*'),
                (0x0A, b'9', b'('),
                (0x0B, b'0', b')'),
                (0x0C, b'-', b'_'),
                (0x0D, b'=', b'+'),
                (0x1A, b'[', b'{'),
                (0x1B, b']', b'}'),
                (0x27, b';', b':'),
                (0x28, b'\'', b'"'),
                (0x29, b'`', b'~'),
                (0x2B, b'\\', b'|'),
                (0x33, b',', b'<'),
                (0x34, b'.', b'>'),
                (0x35, b'/', b'?'),
            ];

            for &(make_shift, break_shift) in &[(0x2Au8, 0xAAu8), (0x36u8, 0xB6u8)] {
                assert_eq!(push_and_pop_scancode(make_shift), make_shift as i64);
                for &(sc, _, upper) in &LETTER_SCANCODES {
                    assert_eq!(hr_scancode_to_ascii(sc as i64), upper as i64);
                }
                for &(sc, _, shifted_sym) in &SYMBOL_SCANCODES {
                    assert_eq!(hr_scancode_to_ascii(sc as i64), shifted_sym as i64);
                }

                assert_eq!(push_and_pop_scancode(break_shift), break_shift as i64);
                for &(sc, lower, _) in &LETTER_SCANCODES {
                    assert_eq!(hr_scancode_to_ascii(sc as i64), lower as i64);
                }
                for &(sc, unshifted_sym, _) in &SYMBOL_SCANCODES {
                    assert_eq!(hr_scancode_to_ascii(sc as i64), unshifted_sym as i64);
                }
            }
        }
    }

    #[test]
    fn test_e0_extended_fake_shift_does_not_corrupt_shift_held() {
        let _guard = ScancodeTestGuard::acquire();
        unsafe {
            hr_kb_clear();

            // 1. Fake Left/Right Shift make (0xE0 0x2A, 0xE0 0x36) must NOT set SHIFT_HELD.
            assert_eq!(push_and_pop_scancode(0xE0), 0xE0);
            assert_eq!(push_and_pop_scancode(0x2A), 0x2A);
            assert_eq!(push_and_pop_scancode(0xE0), 0xE0);
            assert_eq!(push_and_pop_scancode(0x48), 0x48);
            assert_eq!(hr_scancode_to_ascii(0x1E), b'a' as i64);

            assert_eq!(push_and_pop_scancode(0xE0), 0xE0);
            assert_eq!(push_and_pop_scancode(0x36), 0x36);
            assert_eq!(hr_scancode_to_ascii(0x02), b'1' as i64);

            // 2. Fake Left/Right Shift break (0xE0 0xAA, 0xE0 0xB6) while real Shift (0x2A) is
            //    held must NOT clear SHIFT_HELD.
            assert_eq!(push_and_pop_scancode(0x2A), 0x2A);
            assert_eq!(hr_scancode_to_ascii(0x1E), b'A' as i64);

            assert_eq!(push_and_pop_scancode(0xE0), 0xE0);
            assert_eq!(push_and_pop_scancode(0xAA), 0xAA);
            assert_eq!(hr_scancode_to_ascii(0x1E), b'A' as i64);

            assert_eq!(push_and_pop_scancode(0xE0), 0xE0);
            assert_eq!(push_and_pop_scancode(0xB6), 0xB6);
            assert_eq!(hr_scancode_to_ascii(0x02), b'!' as i64);

            // Real Left Shift break (0xAA) clears SHIFT_HELD cleanly.
            assert_eq!(push_and_pop_scancode(0xAA), 0xAA);
            assert_eq!(hr_scancode_to_ascii(0x1E), b'a' as i64);
        }
    }
}
