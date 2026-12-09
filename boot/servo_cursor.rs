//! Dynamic CSS cursor rendering on the hardware linear framebuffer.
//!
//! Reads the active `servo::Cursor` (`#[repr(u8)]`) exported via `hr_servo_get_cursor`
//! from `WebViewDelegate::notify_cursor_changed` and renders crisp 16x19 pixel sprites
//! with per-cursor hotspots (`Arrow`, `Pointer` hand, `Text` I-beam, `Crosshair` drawing
//! reticle, `Move`, `EW`/`NS`/`NWSE`/`NESW` resize arrows, `ZoomIn` magnifier, `NotAllowed`).

use core::sync::atomic::{AtomicU8, Ordering};

pub const CURSOR_W: usize = 16;
pub const CURSOR_H: usize = 19;

// `servo::Cursor` `#[repr(u8)]` discriminants (`components/shared/embedder/lib.rs`).
const SERVO_CURSOR_NONE: u8 = 0;
const SERVO_CURSOR_DEFAULT: u8 = 1;
const SERVO_CURSOR_POINTER: u8 = 2;
const SERVO_CURSOR_CELL: u8 = 7;
const SERVO_CURSOR_CROSSHAIR: u8 = 8;
const SERVO_CURSOR_TEXT: u8 = 9;
const SERVO_CURSOR_VERTICAL_TEXT: u8 = 10;
const SERVO_CURSOR_MOVE: u8 = 13;
const SERVO_CURSOR_NO_DROP: u8 = 14;
const SERVO_CURSOR_NOT_ALLOWED: u8 = 15;
const SERVO_CURSOR_GRAB: u8 = 16;
const SERVO_CURSOR_GRABBING: u8 = 17;
const SERVO_CURSOR_E_RESIZE: u8 = 18;
const SERVO_CURSOR_N_RESIZE: u8 = 19;
const SERVO_CURSOR_NE_RESIZE: u8 = 20;
const SERVO_CURSOR_NW_RESIZE: u8 = 21;
const SERVO_CURSOR_S_RESIZE: u8 = 22;
const SERVO_CURSOR_SE_RESIZE: u8 = 23;
const SERVO_CURSOR_SW_RESIZE: u8 = 24;
const SERVO_CURSOR_W_RESIZE: u8 = 25;
const SERVO_CURSOR_EW_RESIZE: u8 = 26;
const SERVO_CURSOR_NS_RESIZE: u8 = 27;
const SERVO_CURSOR_NESW_RESIZE: u8 = 28;
const SERVO_CURSOR_NWSE_RESIZE: u8 = 29;
const SERVO_CURSOR_COL_RESIZE: u8 = 30;
const SERVO_CURSOR_ROW_RESIZE: u8 = 31;
const SERVO_CURSOR_ALL_SCROLL: u8 = 32;
const SERVO_CURSOR_ZOOM_IN: u8 = 33;
const SERVO_CURSOR_ZOOM_OUT: u8 = 34;

extern "C" {
    #[linkage = "weak"]
    fn hr_servo_get_cursor() -> u8;
}

static LAST_DRAWN_CURSOR: AtomicU8 = AtomicU8::new(SERVO_CURSOR_DEFAULT);

struct CursorGlyph {
    hotspot_x: i32,
    hotspot_y: i32,
    rows: [&'static [u8; CURSOR_W]; CURSOR_H],
}

/// '0' = Transparent, '1' = Black outline, '2' = White interior
const GLYPH_ARROW: CursorGlyph = CursorGlyph {
    hotspot_x: 0,
    hotspot_y: 0,
    rows: [
        b"1000000000000000",
        b"1100000000000000",
        b"1210000000000000",
        b"1221000000000000",
        b"1222100000000000",
        b"1222210000000000",
        b"1222221000000000",
        b"1222222100000000",
        b"1222222210000000",
        b"1222222221000000",
        b"1222221111100000",
        b"1221221000000000",
        b"1210122100000000",
        b"1100012210000000",
        b"1000001221000000",
        b"0000000122100000",
        b"0000000122100000",
        b"0000000011000000",
        b"0000000000000000",
    ],
};

const GLYPH_POINTER: CursorGlyph = CursorGlyph {
    hotspot_x: 5,
    hotspot_y: 0,
    rows: [
        b"0000110000000000",
        b"0001221000000000",
        b"0001221000000000",
        b"0001221000000000",
        b"0001221110000000",
        b"0001221221110000",
        b"0001221221221100",
        b"0111221221221210",
        b"1221222222221221",
        b"1222222222222221",
        b"0122222222222221",
        b"0012222222222221",
        b"0012222222222210",
        b"0001222222222210",
        b"0001222222222100",
        b"0000122222222100",
        b"0000111111111000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

const GLYPH_TEXT: CursorGlyph = CursorGlyph {
    hotspot_x: 4,
    hotspot_y: 9,
    rows: [
        b"0000000000000000",
        b"0111011100000000",
        b"0122122100000000",
        b"0011211000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0001210000000000",
        b"0011211000000000",
        b"0122122100000000",
        b"0111011100000000",
        b"0000000000000000",
    ],
};

const GLYPH_CROSSHAIR: CursorGlyph = CursorGlyph {
    hotspot_x: 7,
    hotspot_y: 7,
    rows: [
        b"0000001110000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001110000000",
        b"1111110001111110",
        b"1222210101222210",
        b"1111110001111110",
        b"0000001110000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001110000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

const GLYPH_MOVE: CursorGlyph = CursorGlyph {
    hotspot_x: 7,
    hotspot_y: 7,
    rows: [
        b"0000000100000000",
        b"0000001210000000",
        b"0000012221000000",
        b"0000111211100000",
        b"0001001210010000",
        b"0012101210121000",
        b"0122111211122100",
        b"1222222222222210",
        b"0122111211122100",
        b"0012101210121000",
        b"0001001210010000",
        b"0000111211100000",
        b"0000012221000000",
        b"0000001210000000",
        b"0000000100000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

const GLYPH_EW_RESIZE: CursorGlyph = CursorGlyph {
    hotspot_x: 7,
    hotspot_y: 7,
    rows: [
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0001000000010000",
        b"0012100000121000",
        b"0122111111122100",
        b"1222222222222210",
        b"0122111111122100",
        b"0012100000121000",
        b"0001000000010000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

const GLYPH_NS_RESIZE: CursorGlyph = CursorGlyph {
    hotspot_x: 7,
    hotspot_y: 7,
    rows: [
        b"0000000100000000",
        b"0000001210000000",
        b"0000012221000000",
        b"0000111211100000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000001210000000",
        b"0000111211100000",
        b"0000012221000000",
        b"0000001210000000",
        b"0000000100000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

const GLYPH_NWSE_RESIZE: CursorGlyph = CursorGlyph {
    hotspot_x: 6,
    hotspot_y: 6,
    rows: [
        b"0000000000000000",
        b"0111111000000000",
        b"0122221000000000",
        b"0122210000000000",
        b"0122221000000000",
        b"0121122100000000",
        b"0110012210000000",
        b"0000001221001100",
        b"0000000122112100",
        b"0000000012222100",
        b"0000000001222100",
        b"0000000012222100",
        b"0000000011111100",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

const GLYPH_NESW_RESIZE: CursorGlyph = CursorGlyph {
    hotspot_x: 6,
    hotspot_y: 6,
    rows: [
        b"0000000000000000",
        b"0000000011111100",
        b"0000000012222100",
        b"0000000001222100",
        b"0000000012222100",
        b"0000000122112100",
        b"0000001221001100",
        b"0110012210000000",
        b"0121122100000000",
        b"0122221000000000",
        b"0122210000000000",
        b"0122221000000000",
        b"0111111000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

const GLYPH_ZOOM: CursorGlyph = CursorGlyph {
    hotspot_x: 5,
    hotspot_y: 5,
    rows: [
        b"0001111100000000",
        b"0012222210000000",
        b"0121111121000000",
        b"1210010012100000",
        b"1210010012100000",
        b"1211111112100000",
        b"1210010012100000",
        b"1210010012100000",
        b"0121111121000000",
        b"0012222222100000",
        b"0001111112210000",
        b"0000000001221000",
        b"0000000000122100",
        b"0000000000011000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

const GLYPH_NOT_ALLOWED: CursorGlyph = CursorGlyph {
    hotspot_x: 7,
    hotspot_y: 7,
    rows: [
        b"0000111111000000",
        b"0011222222110000",
        b"0122111111221000",
        b"0121000001221000",
        b"1210000012122100",
        b"1210000121012100",
        b"1210001210012100",
        b"1210012100012100",
        b"1210121000012100",
        b"1221210000012100",
        b"0122100000121000",
        b"0122111111221000",
        b"0011222222110000",
        b"0000111111000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
        b"0000000000000000",
    ],
};

#[inline]
pub fn active_cursor_kind() -> u8 {
    if super::weak_fn_present(hr_servo_get_cursor as *const ()) {
        // SAFETY: Weak FFI getter reading an `AtomicU8` cursor discriminant.
        unsafe { hr_servo_get_cursor() }
    } else {
        SERVO_CURSOR_DEFAULT
    }
}

#[inline]
pub fn cursor_kind_changed() -> bool {
    active_cursor_kind() != LAST_DRAWN_CURSOR.load(Ordering::Acquire)
}

#[inline]
fn glyph_for_kind(kind: u8) -> Option<&'static CursorGlyph> {
    match kind {
        SERVO_CURSOR_NONE => None,
        SERVO_CURSOR_POINTER => Some(&GLYPH_POINTER),
        SERVO_CURSOR_TEXT | SERVO_CURSOR_VERTICAL_TEXT => Some(&GLYPH_TEXT),
        SERVO_CURSOR_CROSSHAIR | SERVO_CURSOR_CELL => Some(&GLYPH_CROSSHAIR),
        SERVO_CURSOR_MOVE | SERVO_CURSOR_GRAB | SERVO_CURSOR_GRABBING | SERVO_CURSOR_ALL_SCROLL => {
            Some(&GLYPH_MOVE)
        }
        SERVO_CURSOR_EW_RESIZE
        | SERVO_CURSOR_E_RESIZE
        | SERVO_CURSOR_W_RESIZE
        | SERVO_CURSOR_COL_RESIZE => Some(&GLYPH_EW_RESIZE),
        SERVO_CURSOR_NS_RESIZE
        | SERVO_CURSOR_N_RESIZE
        | SERVO_CURSOR_S_RESIZE
        | SERVO_CURSOR_ROW_RESIZE => Some(&GLYPH_NS_RESIZE),
        SERVO_CURSOR_NWSE_RESIZE | SERVO_CURSOR_NW_RESIZE | SERVO_CURSOR_SE_RESIZE => {
            Some(&GLYPH_NWSE_RESIZE)
        }
        SERVO_CURSOR_NESW_RESIZE | SERVO_CURSOR_NE_RESIZE | SERVO_CURSOR_SW_RESIZE => {
            Some(&GLYPH_NESW_RESIZE)
        }
        SERVO_CURSOR_ZOOM_IN | SERVO_CURSOR_ZOOM_OUT => Some(&GLYPH_ZOOM),
        SERVO_CURSOR_NOT_ALLOWED | SERVO_CURSOR_NO_DROP => Some(&GLYPH_NOT_ALLOWED),
        _ => Some(&GLYPH_ARROW),
    }
}

#[cfg(not(feature = "servo_user"))]
#[inline]
pub unsafe fn draw_cursor_to_vram(
    fb: *mut u8,
    mx: i32,
    my: i32,
    fb_w: usize,
    fb_h: usize,
    stride: usize,
) {
    let kind = active_cursor_kind();
    LAST_DRAWN_CURSOR.store(kind, Ordering::Release);
    let Some(glyph) = glyph_for_kind(kind) else {
        return;
    };
    if fb.is_null() {
        return;
    }
    let ox = mx - glyph.hotspot_x;
    let oy = my - glyph.hotspot_y;
    for row in 0..CURSOR_H {
        let y = oy + row as i32;
        if y < 0 || (y as usize) >= fb_h {
            continue;
        }
        let row_ptr = fb.add((y as usize) * stride) as *mut u32;
        for col in 0..CURSOR_W {
            let x = ox + col as i32;
            if x < 0 || (x as usize) >= fb_w {
                continue;
            }
            let pixel = glyph.rows[row][col];
            if pixel == b'1' {
                core::ptr::write_volatile(row_ptr.add(x as usize), 0xFF00_0000);
            } else if pixel == b'2' {
                core::ptr::write_volatile(row_ptr.add(x as usize), 0xFFFF_FFFF);
            }
        }
    }
}

#[cfg(not(feature = "servo_user"))]
#[inline]
pub unsafe fn restore_cursor_from_dram(
    fb: *mut u8,
    backbuf: *const u32,
    mx: i32,
    my: i32,
    fb_w: usize,
    fb_h: usize,
    stride: usize,
) {
    let kind = LAST_DRAWN_CURSOR.load(Ordering::Acquire);
    let Some(glyph) = glyph_for_kind(kind) else {
        return;
    };
    if fb.is_null() || backbuf.is_null() {
        return;
    }
    let ox = mx - glyph.hotspot_x;
    let oy = my - glyph.hotspot_y;
    for row in 0..CURSOR_H {
        let y = oy + row as i32;
        if y < 0 || (y as usize) >= fb_h {
            continue;
        }
        let row_ptr = fb.add((y as usize) * stride) as *mut u32;
        let dram_row_ptr = backbuf.add((y as usize) * fb_w);
        for col in 0..CURSOR_W {
            let x = ox + col as i32;
            if x < 0 || (x as usize) >= fb_w {
                continue;
            }
            if glyph.rows[row][col] != b'0' {
                core::ptr::write_volatile(
                    row_ptr.add(x as usize),
                    core::ptr::read_volatile(dram_row_ptr.add(x as usize)),
                );
            }
        }
    }
}

#[cfg(feature = "servo_user")]
pub struct SavedCursorPatch {
    kind: u8,
    pixels: [[u32; CURSOR_W]; CURSOR_H],
}

/// Saves overwritten pixels under `(mx, my)` and draws the active Servo cursor inside Ring-3
/// `DRAM_BACKBUFFER` for syscall-only presentation (`HROS_SYS_FB_PRESENT`).
#[cfg(feature = "servo_user")]
#[inline]
pub unsafe fn save_and_draw_cursor_in_dram(
    dram_buf: *mut u8,
    mx: i32,
    my: i32,
    fb_w: usize,
    fb_h: usize,
) -> SavedCursorPatch {
    let kind = active_cursor_kind();
    LAST_DRAWN_CURSOR.store(kind, Ordering::Release);
    let mut pixels = [[0u32; CURSOR_W]; CURSOR_H];
    let Some(glyph) = glyph_for_kind(kind) else {
        return SavedCursorPatch { kind, pixels };
    };
    if dram_buf.is_null() {
        return SavedCursorPatch { kind, pixels };
    }
    let ox = mx - glyph.hotspot_x;
    let oy = my - glyph.hotspot_y;
    let base = dram_buf as *mut u32;
    for (row, saved_row) in pixels.iter_mut().enumerate() {
        let y = oy + row as i32;
        if y < 0 || (y as usize) >= fb_h {
            continue;
        }
        let row_ptr = base.add((y as usize) * fb_w);
        for (col, slot) in saved_row.iter_mut().enumerate() {
            let x = ox + col as i32;
            if x < 0 || (x as usize) >= fb_w {
                continue;
            }
            let pixel = glyph.rows[row][col];
            if pixel != b'0' {
                *slot = core::ptr::read(row_ptr.add(x as usize));
                let color = if pixel == b'1' {
                    0xFF00_0000
                } else {
                    0xFFFF_FFFF
                };
                core::ptr::write(row_ptr.add(x as usize), color);
            }
        }
    }
    SavedCursorPatch { kind, pixels }
}

/// Restores clean pixels in Ring-3 `DRAM_BACKBUFFER` immediately after `HROS_SYS_FB_PRESENT`.
#[cfg(feature = "servo_user")]
#[inline]
pub unsafe fn restore_saved_cursor_in_dram(
    dram_buf: *mut u8,
    saved: &SavedCursorPatch,
    mx: i32,
    my: i32,
    fb_w: usize,
    fb_h: usize,
) {
    let Some(glyph) = glyph_for_kind(saved.kind) else {
        return;
    };
    if dram_buf.is_null() {
        return;
    }
    let ox = mx - glyph.hotspot_x;
    let oy = my - glyph.hotspot_y;
    let base = dram_buf as *mut u32;
    for (row, saved_row) in saved.pixels.iter().enumerate() {
        let y = oy + row as i32;
        if y < 0 || (y as usize) >= fb_h {
            continue;
        }
        let row_ptr = base.add((y as usize) * fb_w);
        for (col, &orig) in saved_row.iter().enumerate() {
            let x = ox + col as i32;
            if x < 0 || (x as usize) >= fb_w {
                continue;
            }
            if glyph.rows[row][col] != b'0' {
                core::ptr::write(row_ptr.add(x as usize), orig);
            }
        }
    }
}
