//! Dynamic linking stubs.
//!
//! Bare-metal has no dynamic linker, but Servo's surfman expects to load
//! `libEGL.so` via `dlopen`/`dlsym`. We return a non-null dummy handle
//! from `dlopen` and dispatch `dlsym` to our EGL stub implementations.

static DLERROR_MSG: &[u8] = b"dynamic symbol not found\0";
static DLERROR_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Top of the main-thread stack (`0xBF00_0000` in Ring 0, `RING3_ELF_STACK_TOP` in `servo_user`),
/// exposed directly as `__libc_stack_end` and via `dlsym(..., "__libc_stack_end")`.
pub const MAIN_THREAD_STACK_END: usize = crate::pthread::MAIN_STACK_TOP;
#[cfg_attr(not(test), export_name = "__libc_stack_end")]
pub static mut LIBC_STACK_END: usize = MAIN_THREAD_STACK_END;

/// Track which "library" was opened so dlsym can dispatch correctly.
/// We use a simple scheme: handle 1 = libEGL, handle 2 = other
const LIBEGL_HANDLE: usize = 1;
const OTHER_HANDLE: usize = 2;

/// Opens a pseudo dynamic library handle (`libEGL` -> `1`, `libharfbuzz` -> `NULL`, other -> `2`).
///
/// # Safety
/// `filename`, when non-null, must point to a NUL-terminated C byte string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dlopen(filename: *const u8, _flags: i32) -> *mut u8 {
    if !filename.is_null() {
        let name = cstr_bytes(filename);
        if contains(name, b"libEGL") {
            crate::serial_log(b"[DL] dlopen(libEGL) -> fake EGL handle");
            return LIBEGL_HANDLE as *mut u8;
        }
        if contains(name, b"libharfbuzz") {
            DLERROR_PENDING.store(true, core::sync::atomic::Ordering::Release);
            return core::ptr::null_mut();
        }
    }
    OTHER_HANDLE as *mut u8
}

#[repr(C, align(16))]
struct DummyHbStorage([u64; 4]);

static mut DUMMY_HB_STORAGE: DummyHbStorage = DummyHbStorage([0; 4]);

const HB_SHAPED_BUF_MAGIC: u64 = 0x4852_4842_5348_4150;
#[cfg(all(not(test), target_arch = "x86_64"))]
const HB_FIXED_16_16_SCALE: f64 = 65536.0;
const MAX_HB_THREAD_SLOTS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct HbGlyphInfo {
    codepoint: u32,
    mask: u32,
    cluster: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct HbGlyphPosition {
    x_advance: i32,
    y_advance: i32,
    x_offset: i32,
    y_offset: i32,
}

/// C-ABI representation of an optional glyph ID returned by `hros_servo_font_glyph_index`.
#[cfg(not(test))]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawOptGlyph {
    pub tag: u64,
    pub gid: u64,
}

#[derive(Clone, Copy)]
struct PendingHbShapeReq {
    font: *const u8,
    text_ptr: *const u8,
    text_len: usize,
    is_rtl: bool,
    active: bool,
}

const EMPTY_PENDING_HB_REQ: PendingHbShapeReq = PendingHbShapeReq {
    font: core::ptr::null(),
    text_ptr: core::ptr::null(),
    text_len: 0,
    is_rtl: false,
    active: false,
};

static mut PENDING_HB_REQS: [PendingHbShapeReq; MAX_HB_THREAD_SLOTS] =
    [EMPTY_PENDING_HB_REQ; MAX_HB_THREAD_SLOTS];

struct HbShapedBuffer {
    magic: u64,
    infos: alloc::vec::Vec<HbGlyphInfo>,
    positions: alloc::vec::Vec<HbGlyphPosition>,
}

#[cfg(all(not(test), target_arch = "x86_64"))]
extern "C" {
    fn hros_servo_font_glyph_index(font: *const u8, ch: u32) -> RawOptGlyph;
    fn hros_servo_font_glyph_h_advance(font: *const u8, gid: u32) -> f64;
}

/// Fallback zero-glyph stub aliased by `link_servo_elf.py` when native HarfRust/RustyBuzz shaping
/// is active and `Font::glyph_index` is inlined out of `libhros_servo.a`.
#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn hros_servo_font_glyph_index_stub(_font: *const u8, _ch: u32) -> RawOptGlyph {
    RawOptGlyph { tag: 0, gid: 0 }
}

/// Fallback zero-advance stub aliased by `link_servo_elf.py` when native HarfRust/RustyBuzz
/// shaping is active and `Font::glyph_h_advance` is inlined out of `libhros_servo.a`.
#[cfg(not(test))]
#[no_mangle]
pub extern "C" fn hros_servo_font_glyph_h_advance_stub(_font: *const u8, _gid: u32) -> f64 {
    0.0
}

#[inline]
unsafe fn current_hb_slot() -> usize {
    #[cfg(not(test))]
    {
        crate::pthread::CURRENT_SLOT & (MAX_HB_THREAD_SLOTS - 1)
    }
    #[cfg(test)]
    {
        0
    }
}

#[inline]
fn is_zero_width_unicode(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
        )
}

#[inline]
unsafe fn lookup_font_glyph(_font: *const u8, ch: char) -> Option<(u32, i32)> {
    #[cfg(all(not(test), target_arch = "x86_64"))]
    {
        if _font.is_null() {
            return None;
        }
        let opt = hros_servo_font_glyph_index(_font, ch as u32);
        if (opt.tag as u32) == 0 {
            return None;
        }
        let gid = opt.gid as u32;
        let adv_px = hros_servo_font_glyph_h_advance(_font, gid);
        let fixed_adv = if adv_px > 0.0 {
            (adv_px * HB_FIXED_16_16_SCALE + 0.5) as i32
        } else {
            0
        };
        Some((gid, fixed_adv))
    }
    #[cfg(not(all(not(test), target_arch = "x86_64")))]
    {
        if ch > '\u{FFFF}' {
            return None;
        }
        Some((ch as u32, 8 * 65536))
    }
}

#[inline]
unsafe fn fallback_notdef_advance(_font: *const u8) -> i32 {
    #[cfg(all(not(test), target_arch = "x86_64"))]
    {
        if _font.is_null() {
            return 0;
        }
        let adv_px = hros_servo_font_glyph_h_advance(_font, 0);
        if adv_px > 0.0 {
            (adv_px * HB_FIXED_16_16_SCALE + 0.5) as i32
        } else {
            0
        }
    }
    #[cfg(not(all(not(test), target_arch = "x86_64")))]
    {
        8 * 65536
    }
}

/// Resolves every UTF-8 scalar to a valid `(glyph_id, x_advance)` pair so HarfBuzz cluster
/// monotonicity holds from byte offset `0` (`ShapedText::with_shaped_glyph_data` requires the
/// initial cluster to match the first character in the text run).
#[inline]
unsafe fn shape_single_char_glyph(font: *const u8, ch: char) -> (u32, i32) {
    if is_zero_width_unicode(ch) {
        return (0, 0);
    }
    if let Some(pair) = lookup_font_glyph(font, ch) {
        return pair;
    }
    if ch != '\u{FFFD}' {
        if let Some(pair) = lookup_font_glyph(font, '\u{FFFD}') {
            return pair;
        }
    }
    (0, fallback_notdef_advance(font))
}

/// Allocates and shapes a UTF-8 glyph buffer from the thread's pending non-ASCII text run.
///
/// # Safety
/// Uses the per-thread `PENDING_HB_REQS` slot populated immediately prior by `can_do_fast_shaping`.
#[cfg_attr(
    not(test),
    export_name = "__wrap__RNvCs1fhjkY1Pec6_12harfbuzz_sys16hb_buffer_create"
)]
pub unsafe extern "C" fn c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys16hb_buffer_create(
) -> *mut u8 {
    let slot = current_hb_slot();
    let req = PENDING_HB_REQS[slot];
    PENDING_HB_REQS[slot] = EMPTY_PENDING_HB_REQ;

    let mut infos = alloc::vec::Vec::new();
    let mut positions = alloc::vec::Vec::new();

    if req.active && !req.text_ptr.is_null() && req.text_len > 0 {
        let bytes = core::slice::from_raw_parts(req.text_ptr, req.text_len);
        let mut idx = 0usize;
        while idx < bytes.len() {
            let rem = &bytes[idx..];
            let (ch, ch_len) = match core::str::from_utf8(rem) {
                Ok(valid) => match valid.chars().next() {
                    Some(c) => (c, c.len_utf8()),
                    None => break,
                },
                Err(err) => {
                    let valid_len = err.valid_up_to();
                    if valid_len > 0 {
                        match core::str::from_utf8(&rem[..valid_len]) {
                            Ok(valid) => match valid.chars().next() {
                                Some(c) => (c, c.len_utf8()),
                                None => ('\u{FFFD}', 1),
                            },
                            Err(inner_err) => {
                                let step = match inner_err.error_len() {
                                    Some(n) if n > 0 => n,
                                    _ => 1,
                                };
                                ('\u{FFFD}', step)
                            }
                        }
                    } else {
                        let step = match err.error_len() {
                            Some(n) if n > 0 => n,
                            _ => 1,
                        };
                        ('\u{FFFD}', step)
                    }
                }
            };
            let (gid, x_advance) = shape_single_char_glyph(req.font, ch);
            infos.push(HbGlyphInfo {
                codepoint: gid,
                mask: 0,
                cluster: idx as u32,
            });
            positions.push(HbGlyphPosition {
                x_advance,
                y_advance: 0,
                x_offset: 0,
                y_offset: 0,
            });
            idx += ch_len;
        }
        if req.is_rtl && infos.len() > 1 {
            infos.reverse();
            positions.reverse();
        }
    }

    alloc::boxed::Box::into_raw(alloc::boxed::Box::new(HbShapedBuffer {
        magic: HB_SHAPED_BUF_MAGIC,
        infos,
        positions,
    }))
    .cast::<u8>()
}

/// Frees a shaped HarfBuzz buffer allocated by `__wrap__...hb_buffer_create`.
///
/// # Safety
/// `buffer` must be null or a pointer returned by `__wrap__...hb_buffer_create`.
#[cfg_attr(
    not(test),
    export_name = "__wrap__RNvCs1fhjkY1Pec6_12harfbuzz_sys17hb_buffer_destroy"
)]
pub unsafe extern "C" fn c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys17hb_buffer_destroy(
    buffer: *mut u8,
) {
    if buffer.is_null() || buffer == (&raw mut DUMMY_HB_STORAGE).cast::<u8>() {
        return;
    }
    let shaped = buffer.cast::<HbShapedBuffer>();
    if (*shaped).magic == HB_SHAPED_BUF_MAGIC {
        drop(alloc::boxed::Box::from_raw(shaped));
    }
}

/// Returns a non-null aligned glyph-info slice for `buffer`.
///
/// # Safety
/// `buffer` must be null or valid; `length`, if non-null, must be writable.
#[cfg_attr(
    not(test),
    export_name = "__wrap__RNvCs1fhjkY1Pec6_12harfbuzz_sys25hb_buffer_get_glyph_infos"
)]
pub unsafe extern "C" fn c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys25hb_buffer_get_glyph_infos(
    buffer: *mut u8,
    length: *mut u32,
) -> *mut u8 {
    if !buffer.is_null() && buffer != (&raw mut DUMMY_HB_STORAGE).cast::<u8>() {
        let shaped = &mut *buffer.cast::<HbShapedBuffer>();
        if shaped.magic == HB_SHAPED_BUF_MAGIC {
            let count = shaped.infos.len() as u32;
            if !length.is_null() {
                *length = count;
            }
            if count > 0 {
                return shaped.infos.as_mut_ptr().cast::<u8>();
            }
        }
    }
    if !length.is_null() {
        *length = 0;
    }
    (&raw mut DUMMY_HB_STORAGE).cast::<u8>()
}

/// Returns a non-null aligned glyph-position slice for `buffer`.
///
/// # Safety
/// `buffer` must be null or valid; `length`, if non-null, must be writable.
#[cfg_attr(
    not(test),
    export_name = "__wrap__RNvCs1fhjkY1Pec6_12harfbuzz_sys29hb_buffer_get_glyph_positions"
)]
pub unsafe extern "C" fn c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys29hb_buffer_get_glyph_positions(
    buffer: *mut u8,
    length: *mut u32,
) -> *mut u8 {
    if !buffer.is_null() && buffer != (&raw mut DUMMY_HB_STORAGE).cast::<u8>() {
        let shaped = &mut *buffer.cast::<HbShapedBuffer>();
        if shaped.magic == HB_SHAPED_BUF_MAGIC {
            let count = shaped.positions.len() as u32;
            if !length.is_null() {
                *length = count;
            }
            if count > 0 {
                return shaped.positions.as_mut_ptr().cast::<u8>();
            }
        }
    }
    if !length.is_null() {
        *length = 0;
    }
    (&raw mut DUMMY_HB_STORAGE).cast::<u8>()
}

/// Returns a non-null dummy HarfBuzz face pointer so `Shaper::drop` invariants hold.
///
/// # Safety
/// Pointer arguments may be null; no dereference is performed.
#[cfg_attr(
    not(test),
    export_name = "__wrap__RNvCs1fhjkY1Pec6_12harfbuzz_sys25hb_face_create_for_tables"
)]
pub unsafe extern "C" fn c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys25hb_face_create_for_tables(
    _reference_table_func: *const u8,
    _user_data: *mut u8,
    _destroy: *const u8,
) -> *mut u8 {
    (&raw mut DUMMY_HB_STORAGE).cast::<u8>()
}

/// Enables FreeType `shape_text_fast` for LTR ASCII runs and queues full UTF-8 FreeType
/// shaping for non-ASCII Unicode runs (`•`, `−`, `□`, `✕`, accented text, and emojis).
///
/// # Safety
/// `text_ptr` must be valid for `text_len` bytes when `text_len > 0`; `options` may be null.
#[cfg_attr(
    not(test),
    export_name = "__wrap__RNvMs4_NtCscxunCzUJQRk_5fonts4fontNtB5_4Font19can_do_fast_shaping"
)]
pub unsafe extern "C" fn c_abi_wrap_r_nv_ms4_nt_cscxun_cz_ujq_rk_5fonts4font_nt_b5_4_font19can_do_fast_shaping(
    font: *const u8,
    text_ptr: *const u8,
    text_len: usize,
    options: *const u8,
) -> bool {
    let is_rtl = !options.is_null() && (*options.add(0x2a) & 0x10) != 0;
    if text_len == 0 || text_ptr.is_null() {
        return !is_rtl;
    }
    if !is_rtl && core::slice::from_raw_parts(text_ptr, text_len).is_ascii() {
        return true;
    }
    let slot = current_hb_slot();
    PENDING_HB_REQS[slot] = PendingHbShapeReq {
        font,
        text_ptr,
        text_len,
        is_rtl,
        active: true,
    };
    false
}

/// Marks `Font::can_do_fast_shaping`'s `OnceLock<bool>` as `COMPLETE` (`0`) with `true` (`1`)
/// so FreeType-backed `shape_text_fast` renders glyphs directly when HarfBuzz is unbundled.
///
/// # Safety
/// `once_lock` must point to a valid `OnceLock<bool>` (`AtomicU32` at `+0`, `bool` at `+4`).
#[cfg_attr(
    not(test),
    export_name = "__wrap__RINvMNtNtCs6O3Wn5OLnx_3std4sync9once_lockINtB3_8OnceLockbE10initializeNCINvB2_11get_or_initNCNvMs4_NtCscxunCzUJQRk_5fonts4fontNtB1z_4Font19can_do_fast_shaping0E0zEB1B_"
)]
pub unsafe extern "C" fn c_abi_wrap_ri_nv_m_nt_nt_cs6_o3_wn5_o_lnx_3std4sync9once_lock_i_nt_b3_8_once_lockb_e10initialize_nci_nv_b2_11get_or_init_nc_nv_ms4_nt_cscxun_cz_ujq_rk_5fonts4font_nt_b1z_4_font19can_do_fast_shaping0_e0z_eb1_b(
    once_lock: *mut u8,
) {
    if !once_lock.is_null() {
        *once_lock.add(4) = 1;
        let state = &*(once_lock as *const core::sync::atomic::AtomicU32);
        state.store(0, core::sync::atomic::Ordering::Release);
    }
}

/// Returns a non-null dummy HarfBuzz font pointer so `Shaper::drop` invariants hold.
///
/// # Safety
/// `_face` may be null; no dereference is performed.
#[cfg_attr(
    not(test),
    export_name = "__wrap__RNvCs1fhjkY1Pec6_12harfbuzz_sys14hb_font_create"
)]
pub unsafe extern "C" fn c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys14hb_font_create(
    _face: *mut u8,
) -> *mut u8 {
    (&raw mut DUMMY_HB_STORAGE).cast::<u8>()
}

/// Resolves a dynamically queried C symbol by raw byte comparison without UTF-8 UB,
/// returning `NULL` (and recording `dlerror`) for unrecognized symbols.
///
/// # Safety
/// `symbol`, when non-null, must point to a NUL-terminated C byte string.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dlsym(handle: *mut u8, symbol: *const u8) -> *mut u8 {
    if symbol.is_null() {
        DLERROR_PENDING.store(true, core::sync::atomic::Ordering::Release);
        return core::ptr::null_mut();
    }

    let name = cstr_bytes(symbol);
    if crate::is_serial_verbose() {
        crate::serial_write(b"[DL] dlsym: ");
        crate::serial_write_cstr(symbol);
        crate::serial_write(b"\r\n");
    }

    if handle as usize == LIBEGL_HANDLE {
        match core::str::from_utf8(name) {
            Ok(name_str) => {
                let ptr = crate::egl_stubs::lookup_egl_function(name_str);
                if !ptr.is_null() {
                    return ptr as *mut u8;
                }
            }
            Err(utf8_err) => {
                if crate::is_serial_verbose() {
                    let mut hex_buf = [0u8; 16];
                    crate::serial_write(b"[DL] dlsym non-UTF8 EGL symbol at offset 0x");
                    crate::serial_write(crate::format_hex(
                        utf8_err.valid_up_to() as u64,
                        &mut hex_buf,
                    ));
                    crate::serial_write(b"\r\n");
                }
            }
        }
    }

    if name == b"__pthread_get_minstack" {
        return crate::pthread::__pthread_get_minstack as *const () as *mut u8;
    }

    if name == b"__libc_stack_end" {
        return (&raw mut LIBC_STACK_END).cast::<u8>();
    }

    if name == b"getrandom" {
        return crate::file_io::getrandom as *const () as *mut u8;
    }

    match name {
        b"getenv" | b"secure_getenv" | b"__secure_getenv" => {
            return crate::env::hros_real_getenv as *const () as *mut u8;
        }
        b"setenv" => return crate::env::hros_real_setenv as *const () as *mut u8,
        b"unsetenv" => return crate::env::hros_real_unsetenv as *const () as *mut u8,
        b"putenv" => return crate::env::hros_real_putenv as *const () as *mut u8,
        b"clearenv" => return crate::env::hros_real_clearenv as *const () as *mut u8,
        _ => {}
    }

    if name.starts_with(b"hb_") {
        DLERROR_PENDING.store(true, core::sync::atomic::Ordering::Release);
        return core::ptr::null_mut();
    }

    let gl_ptr = crate::gl_stubs::lookup_gl_function_bytes(name);
    if !gl_ptr.is_null() {
        return gl_ptr as *mut u8;
    }

    DLERROR_PENDING.store(true, core::sync::atomic::Ordering::Release);
    core::ptr::null_mut()
}

/// Legacy zero-returning stub symbol retained for explicit GL/EGL fallback linking.
///
/// # Safety
/// Safe C-ABI no-op returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn stub_symbol() -> usize {
    0
}

/// # Safety
/// Safe C-ABI `dlclose` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dlclose(_handle: *mut u8) -> i32 {
    0
}

/// Returns and clears the pending dynamic-linker error message, or `NULL` if none occurred.
///
/// # Safety
/// Safe atomic `DLERROR_PENDING` swap returning a static NUL-terminated message or null.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dlerror() -> *const u8 {
    if DLERROR_PENDING.swap(false, core::sync::atomic::Ordering::AcqRel) {
        DLERROR_MSG.as_ptr()
    } else {
        core::ptr::null()
    }
}

/// # Safety
/// Safe C-ABI `dl_iterate_phdr` stub returning `0`.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dl_iterate_phdr(_callback: *const u8, _data: *mut u8) -> i32 {
    0
}

/// # Safety
/// Safe C-ABI `dladdr` stub returning `0` (not found).
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn dladdr(_addr: *const u8, _info: *mut u8) -> i32 {
    0
}

// =========================================================================
// Helpers
// =========================================================================

/// Get the bytes of a null-terminated C string (without the null terminator).
unsafe fn cstr_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    let mut len = 0;
    while *ptr.add(len) != 0 {
        len += 1;
        if len >= 1024 {
            break;
        }
    }
    core::slice::from_raw_parts(ptr, len)
}

/// Check if `haystack` contains `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_utf8_harfbuzz_shaper_preserves_multibyte_clusters() {
        let _guard = crate::test_mocks::lock_test();
        let sample = " (3H/5M) \u{2022} Dirty: \u{2212}\u{25A1}\u{2715}";
        unsafe {
            let fast = c_abi_wrap_r_nv_ms4_nt_cscxun_cz_ujq_rk_5fonts4font_nt_b5_4_font19can_do_fast_shaping(
                core::ptr::dangling::<u8>(),
                sample.as_ptr(),
                sample.len(),
                core::ptr::null(),
            );
            assert!(!fast);
            let buf = c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys16hb_buffer_create();
            assert!(!buf.is_null());
            let mut info_len = 0u32;
            let mut pos_len = 0u32;
            let infos = c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys25hb_buffer_get_glyph_infos(
                buf,
                &mut info_len,
            )
            .cast::<HbGlyphInfo>();
            let positions =
                c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys29hb_buffer_get_glyph_positions(
                    buf,
                    &mut pos_len,
                )
                .cast::<HbGlyphPosition>();
            let expected_chars: std::vec::Vec<(usize, char)> = sample.char_indices().collect();
            assert_eq!(info_len as usize, expected_chars.len());
            assert_eq!(pos_len as usize, expected_chars.len());
            for (i, &(byte_off, ch)) in expected_chars.iter().enumerate() {
                assert_eq!((*infos.add(i)).codepoint, ch as u32);
                assert_eq!((*infos.add(i)).cluster, byte_off as u32);
                assert!((*positions.add(i)).x_advance > 0);
            }
            c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys17hb_buffer_destroy(buf);
        }
    }

    #[test]
    fn test_utf8_harfbuzz_shaper_handles_leading_unmapped_and_zero_width_chars() {
        let _guard = crate::test_mocks::lock_test();
        let sample = "\u{200B}\u{1F980} Servo \u{FEFF}Engine";
        unsafe {
            let fast = c_abi_wrap_r_nv_ms4_nt_cscxun_cz_ujq_rk_5fonts4font_nt_b5_4_font19can_do_fast_shaping(
                core::ptr::dangling::<u8>(),
                sample.as_ptr(),
                sample.len(),
                core::ptr::null(),
            );
            assert!(!fast);
            let buf = c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys16hb_buffer_create();
            assert!(!buf.is_null());
            let mut info_len = 0u32;
            let mut pos_len = 0u32;
            let infos = c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys25hb_buffer_get_glyph_infos(
                buf,
                &mut info_len,
            )
            .cast::<HbGlyphInfo>();
            let positions =
                c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys29hb_buffer_get_glyph_positions(
                    buf,
                    &mut pos_len,
                )
                .cast::<HbGlyphPosition>();
            let expected_chars: std::vec::Vec<(usize, char)> = sample.char_indices().collect();
            assert_eq!(info_len as usize, expected_chars.len());
            assert_eq!(pos_len as usize, expected_chars.len());
            assert_eq!((*infos.add(0)).cluster, 0);
            assert_eq!((*infos.add(0)).codepoint, 0);
            assert_eq!((*positions.add(0)).x_advance, 0);
            assert_eq!((*infos.add(1)).cluster, 3);
            assert_eq!((*infos.add(1)).codepoint, '\u{FFFD}' as u32);
            assert!((*positions.add(1)).x_advance > 0);
            for (i, &(byte_off, _)) in expected_chars.iter().enumerate() {
                assert_eq!((*infos.add(i)).cluster, byte_off as u32);
            }
            c_abi_wrap_r_nv_cs1fhjk_y1_pec6_12harfbuzz_sys17hb_buffer_destroy(buf);
        }
    }

    #[test]
    fn test_dlsym_libc_stack_end_exposes_page_aligned_bsp_stack_top() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            let sym = c"__libc_stack_end".as_ptr().cast::<u8>();
            let ptr = dlsym(core::ptr::null_mut(), sym);
            assert!(!ptr.is_null());
            assert_ne!(ptr as usize, stub_symbol as *const () as usize);
            let stack_end = *(ptr.cast::<usize>());
            assert_eq!(stack_end, MAIN_THREAD_STACK_END);
            assert_eq!(stack_end, 0xBF00_0000);
            assert_eq!(stack_end & 4095, 0);
        }
    }

    #[test]
    fn test_dlsym_rejects_harfbuzz_probe_symbols_with_null() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            assert!(dlsym(core::ptr::null_mut(), c"hb_version".as_ptr().cast::<u8>()).is_null());
            assert!(dlsym(
                core::ptr::null_mut(),
                c"hb_buffer_get_glyph_infos".as_ptr().cast::<u8>(),
            )
            .is_null());
            assert!(dlopen(c"libharfbuzz.so.0".as_ptr().cast::<u8>(), 0).is_null());
        }
    }

    #[test]
    fn test_r6_dlsym_non_utf8_safety_unknown_null_and_known_gl_resolution() {
        let _guard = crate::test_mocks::lock_test();
        unsafe {
            let _cleared = dlerror();
            assert!(
                dlsym(
                    core::ptr::null_mut(),
                    c"completely_unknown_symbol_r6".as_ptr().cast::<u8>(),
                )
                .is_null(),
                "unrecognized symbol must return NULL instead of stub_symbol"
            );
            assert!(!dlerror().is_null());
            assert!(dlerror().is_null());

            // Non-UTF-8 symbol bytes must never trigger UTF-8 UB and must return NULL
            let non_utf8 = [0xFFu8, 0xFE, 0x80, 0x00];
            assert!(dlsym(core::ptr::null_mut(), non_utf8.as_ptr()).is_null());
            assert!(!dlerror().is_null());

            // Known symbols and GL/EGL symbols must still resolve cleanly
            assert!(!dlsym(core::ptr::null_mut(), c"getrandom".as_ptr().cast::<u8>()).is_null());
            assert!(!dlsym(
                core::ptr::null_mut(),
                c"__pthread_get_minstack".as_ptr().cast::<u8>(),
            )
            .is_null());
            assert!(!dlsym(core::ptr::null_mut(), c"glViewport".as_ptr().cast::<u8>()).is_null());
            assert!(!dlsym(
                core::ptr::null_mut(),
                c"eglGetDisplay".as_ptr().cast::<u8>()
            )
            .is_null());
            for env_sym in [
                c"getenv".as_ptr(),
                c"secure_getenv".as_ptr(),
                c"__secure_getenv".as_ptr(),
                c"setenv".as_ptr(),
                c"unsetenv".as_ptr(),
                c"putenv".as_ptr(),
                c"clearenv".as_ptr(),
            ] {
                let resolved = dlsym(usize::MAX as *mut u8, env_sym.cast::<u8>());
                assert!(!resolved.is_null());
            }
        }
    }
}
