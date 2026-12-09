//! FreeType mock implementation for HR-OS.
//!
//! Provides a functional FreeType interface with synthetic fixed-width
//! font metrics. This allows Servo's layout engine to compute correct
//! element dimensions so CSS backgrounds, borders, and text boxes render
//! properly. Actual glyph bitmaps are simple rectangles (no real font
//! outlines), but layout is correct.

// FreeType error codes
const FT_ERR_OK: i32 = 0;

// ── Synthetic font metrics ──────────────────────────────────────────────
// These values produce a ~16px fixed-width font at 96 DPI.
// FreeType uses 26.6 fixed-point: multiply pixels by 64.
const UNITS_PER_EM: i64 = 2048;
const ASCENDER: i64 = 1500; // ~11.7px at 16px size
const DESCENDER: i64 = -500; // ~3.9px at 16px size
const HEIGHT: i64 = 2048; // ~16px
const MAX_ADVANCE_WIDTH: i64 = 1024; // ~8px — fixed-width character
const GLYPH_WIDTH: u32 = 8; // pixels
const GLYPH_HEIGHT: u32 = 14; // pixels
const GLYPH_ADVANCE_X: i64 = 8 * 64; // 26.6 fixed point = 8px

// ── Fake FT_Face structure ──────────────────────────────────────────────
// FreeType's FT_FaceRec_ is a large struct. Servo accesses specific fields
// at known offsets. We create a synthetic face with the right values at
// the right offsets.
//
// Key FT_FaceRec_ offsets (64-bit Linux ABI):
//   +0x00: num_faces (FT_Long = i64)
//   +0x08: face_index (FT_Long)
//   +0x10: face_flags (FT_Long)
//   +0x18: style_flags (FT_Long)
//   +0x20: num_glyphs (FT_Long)
//   +0x28: family_name (*const c_char)
//   +0x30: style_name (*const c_char)
//   +0x38: num_fixed_sizes (FT_Int = i32)
//   +0x3C: (padding)
//   +0x40: available_sizes (*FT_Bitmap_Size)
//   +0x48: num_charmaps (FT_Int = i32)
//   +0x4C: (padding)
//   +0x50: charmaps (*FT_CharMap)
//   +0x58: generic (FT_Generic = 16 bytes)
//   +0x68: bbox (FT_BBox = 4x FT_Pos = 4x i64 = 32 bytes)
//   +0x88: units_per_EM (FT_UShort = u16)
//   +0x8A: ascender (FT_Short = i16)
//   +0x8C: descender (FT_Short = i16)
//   +0x8E: height (FT_Short = i16)
//   +0x90: max_advance_width (FT_Short = i16)
//   +0x92: max_advance_height (FT_Short = i16)
//   +0x94: underline_position (FT_Short = i16)
//   +0x96: underline_thickness (FT_Short = i16)
//   +0x98: glyph (FT_GlyphSlot = *mut FT_GlyphSlotRec)
//   +0xA0: size (FT_Size = *mut FT_SizeRec)

const FACE_SIZE: usize = 512; // big enough for all accessed fields
const GLYPH_SLOT_SIZE: usize = 512;
const SIZE_REC_SIZE: usize = 256;
const CHARMAP_SIZE: usize = 32;

// Maximum number of concurrent faces
const MAX_FACES: usize = 32;

// Static face storage
static mut FACES: [[u8; FACE_SIZE]; MAX_FACES] = [[0u8; FACE_SIZE]; MAX_FACES];
static mut GLYPH_SLOTS: [[u8; GLYPH_SLOT_SIZE]; MAX_FACES] = [[0u8; GLYPH_SLOT_SIZE]; MAX_FACES];
static mut SIZE_RECS: [[u8; SIZE_REC_SIZE]; MAX_FACES] = [[0u8; SIZE_REC_SIZE]; MAX_FACES];
static mut CHARMAPS: [[u8; CHARMAP_SIZE]; MAX_FACES] = [[0u8; CHARMAP_SIZE]; MAX_FACES];
static mut FACE_COUNT: usize = 0;
static mut LIBRARY_HANDLE: usize = 0xFACE0000;

// Glyph bitmap buffer (shared, single glyph at a time)
static mut GLYPH_BITMAP: [u8; 256] = [0u8; 256]; // 16x16 max

// Static strings for family/style names
static FAMILY_NAME: &[u8] = b"HR-Sans\0";
static STYLE_NAME: &[u8] = b"Regular\0";

/// Write i16 at offset in a byte array
unsafe fn write_i16(buf: &mut [u8], off: usize, val: i16) {
    let bytes = val.to_ne_bytes();
    buf[off] = bytes[0];
    buf[off + 1] = bytes[1];
}

/// Write u16 at offset
unsafe fn write_u16(buf: &mut [u8], off: usize, val: u16) {
    let bytes = val.to_ne_bytes();
    buf[off] = bytes[0];
    buf[off + 1] = bytes[1];
}

/// Write i32 at offset
unsafe fn write_i32(buf: &mut [u8], off: usize, val: i32) {
    let bytes = val.to_ne_bytes();
    buf[off..off + 4].copy_from_slice(&bytes);
}

/// Write i64 at offset
unsafe fn write_i64(buf: &mut [u8], off: usize, val: i64) {
    let bytes = val.to_ne_bytes();
    buf[off..off + 8].copy_from_slice(&bytes);
}

/// Write pointer at offset
unsafe fn write_ptr(buf: &mut [u8], off: usize, ptr: *const u8) {
    let bytes = (ptr as usize).to_ne_bytes();
    buf[off..off + 8].copy_from_slice(&bytes);
}

/// Initialize a face structure with valid font metrics
unsafe fn init_face(idx: usize) {
    let face = &mut FACES[idx];
    let glyph = &mut GLYPH_SLOTS[idx];
    let size = &mut SIZE_RECS[idx];
    let charmap = &mut CHARMAPS[idx];

    // Clear
    face.fill(0);
    glyph.fill(0);
    size.fill(0);
    charmap.fill(0);

    // FT_FaceRec fields
    write_i64(face, 0x00, 1); // num_faces
    write_i64(face, 0x08, 0); // face_index
                              // face_flags: FT_FACE_FLAG_SCALABLE(1) | HORIZONTAL(0x20) | FIXED_WIDTH(4) | SFNT(8)
    write_i64(face, 0x10, 1 | 4 | 8 | 0x20);
    write_i64(face, 0x18, 0); // style_flags
    write_i64(face, 0x20, 256); // num_glyphs
    write_ptr(face, 0x28, FAMILY_NAME.as_ptr()); // family_name
    write_ptr(face, 0x30, STYLE_NAME.as_ptr()); // style_name
    write_i32(face, 0x38, 0); // num_fixed_sizes
    write_i32(face, 0x48, 1); // num_charmaps
    write_ptr(face, 0x50, charmap.as_ptr()); // charmaps (pointer to pointer)

    // bbox: xMin=0, yMin=-DESCENDER, xMax=MAX_ADVANCE_WIDTH, yMax=ASCENDER
    write_i64(face, 0x68, 0); // bbox.xMin
    write_i64(face, 0x70, DESCENDER); // bbox.yMin
    write_i64(face, 0x78, MAX_ADVANCE_WIDTH); // bbox.xMax
    write_i64(face, 0x80, ASCENDER); // bbox.yMax

    write_u16(face, 0x88, UNITS_PER_EM as u16); // units_per_EM
    write_i16(face, 0x8A, ASCENDER as i16); // ascender
    write_i16(face, 0x8C, DESCENDER as i16); // descender
    write_i16(face, 0x8E, HEIGHT as i16); // height
    write_i16(face, 0x90, MAX_ADVANCE_WIDTH as i16); // max_advance_width
    write_i16(face, 0x92, HEIGHT as i16); // max_advance_height
    write_i16(face, 0x94, -200); // underline_position
    write_i16(face, 0x96, 100); // underline_thickness

    // glyph slot pointer at +0x98
    write_ptr(face, 0x98, glyph.as_ptr());
    // size pointer at +0xA0
    write_ptr(face, 0xA0, size.as_ptr());

    // FT_GlyphSlotRec key fields:
    // +0x00: library (pointer)
    // +0x08: face (pointer back to face)
    // +0x10: next (pointer, null)
    // +0x18: glyph_index (FT_UInt)
    // +0x20: generic (16 bytes)
    // +0x30: metrics (FT_Glyph_Metrics - 8x FT_Pos = 64 bytes)
    //   metrics.width     +0x30
    //   metrics.height    +0x38
    //   metrics.horiBearingX +0x40
    //   metrics.horiBearingY +0x48
    //   metrics.horiAdvance  +0x50
    //   metrics.vertBearingX +0x58
    //   metrics.vertBearingY +0x60
    //   metrics.vertAdvance  +0x68
    // +0x70: linearHoriAdvance (FT_Fixed = i64)
    // +0x78: linearVertAdvance (FT_Fixed)
    // +0x80: advance (FT_Vector: x=i64, y=i64)
    // +0x90: format (FT_Glyph_Format = u32)
    // +0x98: bitmap (FT_Bitmap):
    //   +0x98: rows (u32)
    //   +0x9C: width (u32)
    //   +0xA0: pitch (i32)
    //   +0xA4: (padding)
    //   +0xA8: buffer (*mut u8)
    //   +0xB0: num_grays (u16)
    //   +0xB2: pixel_mode (u8)
    //   +0xB3: palette_mode (u8)
    // +0xB8: bitmap_left (FT_Int = i32)
    // +0xBC: bitmap_top (FT_Int = i32)
    write_ptr(glyph, 0x08, face.as_ptr()); // face back-pointer
    init_glyph_metrics(glyph, GLYPH_WIDTH, GLYPH_HEIGHT);

    // FT_SizeRec key fields:
    // +0x00: face (pointer back to face)
    // +0x08: generic (16 bytes)
    // +0x18: metrics (FT_Size_Metrics):
    //   +0x18: x_ppem (FT_UShort = u16)
    //   +0x1A: y_ppem (FT_UShort)
    //   +0x1C: (padding to 8-byte align)
    //   +0x20: x_scale (FT_Fixed = i64)
    //   +0x28: y_scale (FT_Fixed)
    //   +0x30: ascender (FT_Pos = i64) in 26.6 fixed point
    //   +0x38: descender (FT_Pos)
    //   +0x40: height (FT_Pos)
    //   +0x48: max_advance (FT_Pos)
    write_ptr(size, 0x00, face.as_ptr());
    write_u16(size, 0x18, 16); // x_ppem
    write_u16(size, 0x1A, 16); // y_ppem
    write_i64(size, 0x20, 65536); // x_scale (1:1 in 16.16 fixed)
    write_i64(size, 0x28, 65536); // y_scale
    write_i64(size, 0x30, 12 * 64); // ascender in 26.6 = 12px
    write_i64(size, 0x38, -4 * 64_i64); // descender in 26.6 = -4px
    write_i64(size, 0x40, 16 * 64); // height in 26.6 = 16px
    write_i64(size, 0x48, 8 * 64); // max_advance in 26.6 = 8px

    // Initialize charmap (FT_ENCODING_UNICODE = 0x756e6963 = "unic")
    // FT_CharMapRec: face(ptr), encoding(u32), platform_id(u16), encoding_id(u16)
    write_ptr(charmap, 0x00, face.as_ptr());
    write_i32(charmap, 0x08, 0x756e6963_u32 as i32); // FT_ENCODING_UNICODE
    write_u16(charmap, 0x0C, 3); // OpenType cmap platform_id = 3 (Unicode BMP)
    write_u16(charmap, 0x0E, 1); // encoding_id = Unicode BMP
}

/// Set glyph metrics on a glyph slot
unsafe fn init_glyph_metrics(glyph: &mut [u8], width: u32, height: u32) {
    write_i64(glyph, 0x30, (width as i64) * 64); // metrics.width (26.6)
    write_i64(glyph, 0x38, (height as i64) * 64); // metrics.height (26.6)
    write_i64(glyph, 0x40, 0); // metrics.horiBearingX
    write_i64(glyph, 0x48, (height as i64) * 64); // metrics.horiBearingY (26.6)
    write_i64(glyph, 0x50, GLYPH_ADVANCE_X); // metrics.horiAdvance (26.6)
    write_i64(glyph, 0x58, 0); // metrics.vertBearingX
    write_i64(glyph, 0x60, 0); // metrics.vertBearingY
    write_i64(glyph, 0x68, (height as i64) * 64); // metrics.vertAdvance (26.6)
    write_i64(glyph, 0x70, (width as i64) * 65536); // linearHoriAdvance (16.16)
    write_i64(glyph, 0x78, (height as i64) * 65536); // linearVertAdvance (16.16)
    write_i64(glyph, 0x80, GLYPH_ADVANCE_X); // advance.x (26.6)
    write_i64(glyph, 0x88, 0); // advance.y
                               // format = FT_GLYPH_FORMAT_BITMAP = 0x62697473 = "bits"
    write_i32(glyph, 0x90, 0x62697473_u32 as i32);
    // bitmap
    write_i32(glyph, 0x98, height as i32); // bitmap.rows
    write_i32(glyph, 0x9C, width as i32); // bitmap.width
    write_i32(glyph, 0xA0, width as i32); // bitmap.pitch
    write_ptr(glyph, 0xA8, (&raw const GLYPH_BITMAP).cast()); // bitmap.buffer
    write_u16(glyph, 0xB0, 256); // bitmap.num_grays
    glyph[0xB2] = 2; // bitmap.pixel_mode = FT_PIXEL_MODE_GRAY
    write_i32(glyph, 0xB8, 0); // bitmap_left
    write_i32(glyph, 0xBC, height as i32); // bitmap_top

    // Fill bitmap with a semi-visible gray pattern
    for y in 0..height.min(16) {
        for x in 0..width.min(16) {
            let idx = (y * width.min(16) + x) as usize;
            if idx < crate::static_ref(&raw const GLYPH_BITMAP).len() {
                // Create a filled rectangle (medium gray)
                GLYPH_BITMAP[idx] = 180;
            }
        }
    }
}

// ═══════════════════════════════════════════════════════════════
// FreeType API Implementation
// ═══════════════════════════════════════════════════════════════

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Init_FreeType")]
pub unsafe extern "C" fn c_abi_ft_init_free_type(library: *mut usize) -> i32 {
    crate::serial_log(b"[FT-MOCK] FT_Init_FreeType -> OK\r\n");
    if !library.is_null() {
        *library = LIBRARY_HANDLE;
    }
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Done_FreeType")]
pub unsafe extern "C" fn c_abi_ft_done_free_type(_library: usize) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Done_Library")]
pub unsafe extern "C" fn c_abi_ft_done_library(_library: usize) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FT_New_Face")]
pub unsafe extern "C" fn c_abi_ft_new_face(
    _lib: usize,
    _path: *const u8,
    _idx: i64,
    face_out: *mut usize,
) -> i32 {
    if face_out.is_null() {
        return 1;
    }
    if FACE_COUNT >= MAX_FACES {
        crate::serial_log(b"[FT-MOCK] FT_New_Face: too many faces\r\n");
        *face_out = 0;
        return 1;
    }
    let idx = FACE_COUNT;
    FACE_COUNT += 1;
    init_face(idx);
    *face_out = FACES[idx].as_ptr() as usize;
    crate::serial_log(b"[FT-MOCK] FT_New_Face -> OK\r\n");
    FT_ERR_OK
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FT_New_Memory_Face")]
pub unsafe extern "C" fn c_abi_ft_new_memory_face(
    _lib: usize,
    _data: *const u8,
    _size: i64,
    _idx: i64,
    face_out: *mut usize,
) -> i32 {
    if face_out.is_null() {
        return 1;
    }
    if FACE_COUNT >= MAX_FACES {
        crate::serial_log(b"[FT-MOCK] FT_New_Memory_Face: too many faces\r\n");
        *face_out = 0;
        return 1;
    }
    let idx = FACE_COUNT;
    FACE_COUNT += 1;
    init_face(idx);
    *face_out = FACES[idx].as_ptr() as usize;
    crate::serial_log(b"[FT-MOCK] FT_New_Memory_Face -> OK\r\n");
    FT_ERR_OK
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FT_Open_Face")]
pub unsafe extern "C" fn c_abi_ft_open_face(
    _lib: usize,
    _args: *const u8,
    _idx: i64,
    face_out: *mut usize,
) -> i32 {
    c_abi_ft_new_face(_lib, core::ptr::null(), _idx, face_out)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Done_Face")]
pub unsafe extern "C" fn c_abi_ft_done_face(_face: usize) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Set_Char_Size")]
pub unsafe extern "C" fn c_abi_ft_set_char_size(
    _face: usize,
    _w: i64,
    _h: i64,
    _hdpi: u32,
    _vdpi: u32,
) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Set_Pixel_Sizes")]
pub unsafe extern "C" fn c_abi_ft_set_pixel_sizes(_face: usize, _w: u32, _h: u32) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Load_Glyph")]
pub unsafe extern "C" fn c_abi_ft_load_glyph(face: usize, glyph_index: u32, _flags: i32) -> i32 {
    // Find which face this is and update glyph slot metrics
    for idx in 0..MAX_FACES {
        if FACES[idx].as_ptr() as usize == face {
            let glyph = &mut GLYPH_SLOTS[idx];
            // Update glyph_index
            write_i32(glyph, 0x18, glyph_index as i32);
            // Ensure metrics are set
            init_glyph_metrics(glyph, GLYPH_WIDTH, GLYPH_HEIGHT);
            return FT_ERR_OK;
        }
    }
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Load_Char")]
pub unsafe extern "C" fn c_abi_ft_load_char(face: usize, code: u64, flags: i32) -> i32 {
    let index = c_abi_ft_get_char_index(face, code);
    c_abi_ft_load_glyph(face, index, flags)
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Render_Glyph")]
pub unsafe extern "C" fn c_abi_ft_render_glyph(_slot: usize, _mode: i32) -> i32 {
    // The bitmap is already set up in the glyph slot
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Get_Char_Index")]
pub unsafe extern "C" fn c_abi_ft_get_char_index(_face: usize, charcode: u64) -> u32 {
    // Map ASCII chars 1:1, everything else to glyph 1
    if (0x20..=0x7E).contains(&charcode) {
        charcode as u32
    } else if charcode == 0 {
        0
    } else {
        1
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Get_Kerning")]
pub unsafe extern "C" fn c_abi_ft_get_kerning(
    _face: usize,
    _l: u32,
    _r: u32,
    _mode: u32,
    vec: *mut u8,
) -> i32 {
    // No kerning — zero delta
    if !vec.is_null() {
        core::ptr::write_bytes(vec, 0, 16); // FT_Vector = 2x i64
    }
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Select_Charmap")]
pub unsafe extern "C" fn c_abi_ft_select_charmap(_face: usize, _encoding: i32) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Get_Sfnt_Table")]
pub unsafe extern "C" fn c_abi_ft_get_sfnt_table(_face: usize, _tag: i32) -> *mut u8 {
    core::ptr::null_mut()
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Get_MM_Var")]
pub unsafe extern "C" fn c_abi_ft_get_mm_var(_face: usize, _master: *mut usize) -> i32 {
    1 // Not a variable font
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Done_MM_Var")]
pub unsafe extern "C" fn c_abi_ft_done_mm_var(_lib: usize, _master: *mut u8) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "FT_Set_Var_Design_Coordinates")]
pub unsafe extern "C" fn c_abi_ft_set_var_design_coordinates(
    _face: usize,
    _cnt: u32,
    _coords: *const i64,
) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Get_Var_Design_Coordinates")]
pub unsafe extern "C" fn c_abi_ft_get_var_design_coordinates(
    _face: usize,
    _cnt: u32,
    _coords: *mut i64,
) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Add_Default_Modules")]
pub unsafe extern "C" fn c_abi_ft_add_default_modules(_lib: usize) {}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "FT_Property_Set")]
pub unsafe extern "C" fn c_abi_ft_property_set(
    _lib: usize,
    _mod: *const u8,
    _prop: *const u8,
    _val: *const u8,
) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Library_SetLcdFilter")]
pub unsafe extern "C" fn c_abi_ft_library_set_lcd_filter(_lib: usize, _filter: i32) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "FT_Library_SetLcdFilterWeights")]
pub unsafe extern "C" fn c_abi_ft_library_set_lcd_filter_weights(
    _lib: usize,
    _w: *const u8,
) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Library_Version")]
pub unsafe extern "C" fn c_abi_ft_library_version(
    _lib: usize,
    major: *mut i32,
    minor: *mut i32,
    patch: *mut i32,
) {
    if !major.is_null() {
        *major = 2;
    }
    if !minor.is_null() {
        *minor = 13;
    }
    if !patch.is_null() {
        *patch = 0;
    }
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_MulFix")]
pub unsafe extern "C" fn c_abi_ft_mul_fix(a: i64, b: i64) -> i64 {
    // FreeType's FT_MulFix: (a * b + 0x8000) >> 16
    ((a as i128 * b as i128 + 0x8000) >> 16) as i64
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Get_Sfnt_Name_Count")]
pub unsafe extern "C" fn c_abi_ft_get_sfnt_name_count(_face: usize) -> i32 {
    0
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Get_Sfnt_Name")]
pub unsafe extern "C" fn c_abi_ft_get_sfnt_name(_face: usize, _idx: u32, _name: *mut u8) -> i32 {
    1
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Get_First_Char")]
pub unsafe extern "C" fn c_abi_ft_get_first_char(_face: usize, gidx: *mut u32) -> u64 {
    if !gidx.is_null() {
        *gidx = 0x20;
    } // First printable char
    0x20 // space
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Get_Next_Char")]
pub unsafe extern "C" fn c_abi_ft_get_next_char(_face: usize, code: u64, gidx: *mut u32) -> u64 {
    let next = code + 1;
    if next <= 0x7E {
        if !gidx.is_null() {
            *gidx = next as u32;
        }
        next
    } else {
        if !gidx.is_null() {
            *gidx = 0;
        }
        0
    }
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Outline_Translate")]
pub unsafe extern "C" fn c_abi_ft_outline_translate(_outline: *mut u8, _x: i64, _y: i64) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FT_Outline_Transform")]
pub unsafe extern "C" fn c_abi_ft_outline_transform(_outline: *mut u8, _matrix: *const u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Bitmap_Init")]
pub unsafe extern "C" fn c_abi_ft_bitmap_init(_bitmap: *mut u8) {}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Bitmap_Done")]
pub unsafe extern "C" fn c_abi_ft_bitmap_done(_lib: usize, _bitmap: *mut u8) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FT_Bitmap_Convert")]
pub unsafe extern "C" fn c_abi_ft_bitmap_convert(
    _lib: usize,
    _src: *const u8,
    _dst: *mut u8,
    _align: i32,
) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_GlyphSlot_Embolden")]
pub unsafe extern "C" fn c_abi_ft_glyph_slot_embolden(_slot: usize) {}

/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FT_Outline_Get_CBox")]
pub unsafe extern "C" fn c_abi_ft_outline_get_c_box(_outline: *const u8, cbox: *mut u8) {
    if !cbox.is_null() {
        core::ptr::write_bytes(cbox, 0, 32); // 4x FT_Pos = 32 bytes
    }
}

/// hr_debug_ptr — debug helper called from Servo's paint_api
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_debug_ptr(_ptr: usize) {
    crate::serial_log(b"[DEBUG] hr_debug_ptr called\r\n");
}

/// hr_debug_log_u32 — debug helper for logging u32 values
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn hr_debug_log_u32(_val: u32) {
    crate::serial_log(b"[DEBUG] hr_debug_log_u32: ");
    let mut buf = [0u8; 10];
    let s = crate::format_u32(_val, &mut buf);
    crate::serial_write(s);
    crate::serial_log(b"\r\n");
}

// Additional stubs

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_New_Library")]
pub unsafe extern "C" fn c_abi_ft_new_library(_memory: *mut u8, lib: *mut usize) -> i32 {
    if !lib.is_null() {
        *lib = LIBRARY_HANDLE;
    }
    FT_ERR_OK
}

/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FT_Outline_Embolden")]
pub unsafe extern "C" fn c_abi_ft_outline_embolden(_outline: *mut u8, _strength: i64) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), export_name = "FT_Select_Size")]
pub unsafe extern "C" fn c_abi_ft_select_size(_face: usize, _strike_index: i32) -> i32 {
    FT_ERR_OK
}

/// # Safety
/// Any non-null pointer argument must reference valid, readable C-ABI memory (or a NUL-terminated string where required).
#[cfg_attr(not(test), export_name = "FT_Set_Transform")]
pub unsafe extern "C" fn c_abi_ft_set_transform(
    _face: usize,
    _matrix: *const u8,
    _delta: *const u8,
) {
}

/// nextafterf — IEEE 754 math stub for SWGL's draw_perspective
///
/// # Safety
/// Caller must uphold bare-metal C-ABI and runtime state invariants.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn nextafterf(x: f32, y: f32) -> f32 {
    if x == y {
        return y;
    }
    if x.is_nan() || y.is_nan() {
        return f32::NAN;
    }
    let bits = x.to_bits();
    let result_bits = if (y > x && x >= 0.0) || (y < x && x < 0.0) {
        bits + 1
    } else if bits == 0 {
        if y > 0.0 {
            1u32
        } else {
            0x80000001u32
        }
    } else {
        bits - 1
    };
    f32::from_bits(result_bits)
}
