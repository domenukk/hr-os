//! Pure-Rust `rustybuzz`-backed HarfBuzz C-ABI implementation for bare-metal HR-OS.
//!
//! Provides full OpenType GSUB/GPOS shaping (ligatures, kerning, combining marks, Arabic/Hebrew/
//! Indic complex script shaping, RTL reordering, OpenType features, variable font axes, and `BASE`
//! baseline queries) on both `x86_64` and `AArch64` without linking C++ HarfBuzz or relying on
//! mangled-symbol `--wrap` linker overrides.

use std::{
    collections::HashMap,
    os::raw::{c_char, c_int, c_uint, c_void},
    str::FromStr,
    sync::{Arc, Mutex, OnceLock},
};

use rustybuzz::{
    ttf_parser::Tag, BufferClusterLevel, Direction, Face as RbFace, Feature as RbFeature,
    Language as RbLanguage, Script as RbScript, ShapePlan, UnicodeBuffer, Variation as RbVariation,
};

/// Linker-visible marker proving `harfbuzz-sys` is backed by the native `rustybuzz` shaper.
#[no_mangle]
pub static HROS_RUSTYBUZZ_SHAPER_ACTIVE: u8 = 1;

pub type HbBool = c_int;
pub type HbCodepoint = u32;
pub type HbPosition = i32;
pub type HbTag = u32;
pub type HbScript = c_int;
pub type HbLanguage = *const c_void;

pub enum HbBuffer {}
pub enum HbFace {}
pub enum HbFont {}
pub enum HbFontFuncs {}
pub enum HbBlob {}

pub const HB_BUFFER_CLUSTER_LEVEL_MONOTONE_GRAPHEMES: c_int = 0;
pub const HB_BUFFER_CLUSTER_LEVEL_MONOTONE_CHARACTERS: c_int = 1;
pub const HB_BUFFER_CLUSTER_LEVEL_CHARACTERS: c_int = 2;

pub const HB_DIRECTION_LTR: c_int = 4;
pub const HB_DIRECTION_RTL: c_int = 5;
pub const HB_DIRECTION_TTB: c_int = 6;
pub const HB_DIRECTION_BTT: c_int = 7;

pub const HB_MEMORY_MODE_READONLY: c_int = 1;

pub const HB_OT_LAYOUT_BASELINE_TAG_ROMAN: HbTag = u32::from_be_bytes(*b"romn");
pub const HB_OT_LAYOUT_BASELINE_TAG_HANGING: HbTag = u32::from_be_bytes(*b"hang");
pub const HB_OT_LAYOUT_BASELINE_TAG_IDEO_EMBOX_BOTTOM_OR_LEFT: HbTag = u32::from_be_bytes(*b"ideo");

const SFNT_TRUETYPE_VERSION: u32 = 0x0001_0000;
const SFNT_CFF_VERSION: u32 = u32::from_be_bytes(*b"OTTO");
const TAG_CFF: u32 = u32::from_be_bytes(*b"CFF ");
const TAG_CFF2: u32 = u32::from_be_bytes(*b"CFF2");
const TAG_BASE: u32 = u32::from_be_bytes(*b"BASE");
const TAG_DFLT: u32 = u32::from_be_bytes(*b"DFLT");
const MAX_INTERNED_LANGUAGES: usize = 256;
const MAX_SINGLE_TABLE_BYTES: usize = 32 * 1024 * 1024;
const MAX_CACHED_SHAPE_PLANS: usize = 32;

/// Standard OpenType / TrueType / AAT / Variable Font tables assembled into the in-memory SFNT.
const OPENTYPE_SHAPING_TABLES: &[[u8; 4]] = &[
    *b"head", *b"hhea", *b"maxp", *b"hmtx", *b"cmap", *b"OS/2", *b"name", *b"post", *b"GSUB",
    *b"GPOS", *b"GDEF", *b"kern", *b"BASE", *b"CFF ", *b"CFF2", *b"loca", *b"glyf", *b"fvar",
    *b"avar", *b"gvar", *b"HVAR", *b"VVAR", *b"MVAR", *b"morx", *b"mort", *b"trak", *b"ankr",
    *b"feat", *b"kerx", *b"lcar", *b"opbd", *b"prop", *b"vhea", *b"vmtx", *b"VORG", *b"sbix",
    *b"CBDT", *b"CBLC", *b"COLR", *b"CPAL",
];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HbFeature {
    pub tag: HbTag,
    pub value: u32,
    pub start: c_uint,
    pub end: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HbVariation {
    pub tag: HbTag,
    pub value: f32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct HbGlyphInfo {
    pub codepoint: HbCodepoint,
    pub mask: u32,
    pub cluster: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct HbGlyphPosition {
    pub x_advance: HbPosition,
    pub y_advance: HbPosition,
    pub x_offset: HbPosition,
    pub y_offset: HbPosition,
}

pub type HbDestroyFunc = Option<unsafe extern "C" fn(*mut c_void)>;
pub type HbReferenceTableFunc =
    Option<unsafe extern "C" fn(*mut HbFace, HbTag, *mut c_void) -> *mut HbBlob>;

pub type HbFontGetNominalGlyphFunc = Option<
    unsafe extern "C" fn(
        *mut HbFont,
        *mut c_void,
        HbCodepoint,
        *mut HbCodepoint,
        *mut c_void,
    ) -> HbBool,
>;

pub type HbFontGetGlyphHAdvanceFunc =
    Option<unsafe extern "C" fn(*mut HbFont, *mut c_void, HbCodepoint, *mut c_void) -> HbPosition>;

pub use self::{
    HbBlob as hb_blob_t, HbBool as hb_bool_t, HbBuffer as hb_buffer_t,
    HbCodepoint as hb_codepoint_t, HbDestroyFunc as hb_destroy_func_t, HbFace as hb_face_t,
    HbFeature as hb_feature_t, HbFont as hb_font_t, HbFontFuncs as hb_font_funcs_t,
    HbFontGetGlyphHAdvanceFunc as hb_font_get_glyph_h_advance_func_t,
    HbFontGetNominalGlyphFunc as hb_font_get_nominal_glyph_func_t, HbGlyphInfo as hb_glyph_info_t,
    HbGlyphPosition as hb_glyph_position_t, HbLanguage as hb_language_t,
    HbPosition as hb_position_t, HbReferenceTableFunc as hb_reference_table_func_t,
    HbScript as hb_script_t, HbTag as hb_tag_t, HbVariation as hb_variation_t,
};

struct HbBlobInner {
    data: *const u8,
    length: usize,
    user_data: *mut c_void,
    destroy: HbDestroyFunc,
}

impl Drop for HbBlobInner {
    fn drop(&mut self) {
        if let Some(destroy_fn) = self.destroy {
            unsafe { destroy_fn(self.user_data) };
        }
    }
}

struct HbFaceInner {
    sfnt: Box<[u8]>,
    base_table: Option<Vec<u8>>,
    upem: i32,
    user_data: *mut c_void,
    destroy: HbDestroyFunc,
}

// SAFETY: `HbFaceInner` stores immutable SFNT bytes; `user_data` is only forwarded to `destroy`
// once on final `Arc` drop matching HarfBuzz's thread-safe face lifecycle contract.
unsafe impl Send for HbFaceInner {}
unsafe impl Sync for HbFaceInner {}

impl Drop for HbFaceInner {
    fn drop(&mut self) {
        if let Some(destroy_fn) = self.destroy {
            unsafe { destroy_fn(self.user_data) };
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct ShapePlanKey {
    direction_id: u8,
    script_tag: u32,
    language: Option<&'static str>,
    features: Vec<(u32, u32, usize, usize)>,
}

struct CachedFontShaper {
    rb_face: Option<RbFace<'static>>,
    plans: HashMap<ShapePlanKey, ShapePlan>,
    scratch_buf: Option<UnicodeBuffer>,
}

// SAFETY: `CachedFontShaper` is owned behind `HbFontInner.shaper_cache: Mutex<...>` and its
// `'static` `RbFace` borrows strictly from the immutable heap-pinned `HbFaceInner.sfnt: Box<[u8]>`
// held by `HbFontInner.face`, which is declared AFTER `shaper_cache` so drop order is guaranteed.
unsafe impl Send for CachedFontShaper {}

#[inline]
fn direction_cache_id(dir: Direction) -> u8 {
    match dir {
        Direction::LeftToRight => 0,
        Direction::RightToLeft => 1,
        Direction::TopToBottom => 2,
        Direction::BottomToTop => 3,
        Direction::Invalid => 4,
    }
}

unsafe fn build_cached_rb_face(
    sfnt: &[u8],
    x_ppem: u16,
    y_ppem: u16,
    variations: &[RbVariation],
) -> Option<RbFace<'static>> {
    if sfnt.is_empty() {
        return None;
    }
    let static_slice: &'static [u8] = std::slice::from_raw_parts(sfnt.as_ptr(), sfnt.len());
    let mut rb_face = RbFace::from_slice(static_slice, 0)?;
    if x_ppem > 0 || y_ppem > 0 {
        rb_face.set_pixels_per_em(Some((x_ppem, y_ppem)));
    }
    if !variations.is_empty() {
        rb_face.set_variations(variations);
    }
    Some(rb_face)
}

#[derive(Clone, Copy, Default)]
struct HbFontFuncsInner {
    nominal_glyph_func: HbFontGetNominalGlyphFunc,
    nominal_glyph_user_data: *mut c_void,
    glyph_h_advance_func: HbFontGetGlyphHAdvanceFunc,
    glyph_h_advance_user_data: *mut c_void,
}

struct HbFontInner {
    // Field order invariant: `shaper_cache` MUST precede `face` so `RbFace<'static>` drops
    // strictly before `Arc<HbFaceInner>` can deallocate `face.sfnt`.
    shaper_cache: Mutex<CachedFontShaper>,
    face: Arc<HbFaceInner>,
    x_scale: i32,
    y_scale: i32,
    x_ppem: u16,
    y_ppem: u16,
    variations: Vec<RbVariation>,
    funcs: HbFontFuncsInner,
    font_data: *mut c_void,
    font_data_destroy: HbDestroyFunc,
}

impl Drop for HbFontInner {
    fn drop(&mut self) {
        if let Some(destroy_fn) = self.font_data_destroy {
            unsafe { destroy_fn(self.font_data) };
        }
    }
}

struct HbBufferInner {
    text: String,
    direction: c_int,
    script_tag: u32,
    language: Option<&'static str>,
    cluster_level: BufferClusterLevel,
    infos: Vec<HbGlyphInfo>,
    positions: Vec<HbGlyphPosition>,
}

static LANGUAGE_INTERNER: OnceLock<Mutex<HashMap<String, &'static str>>> = OnceLock::new();

fn intern_language_tag(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    let map_mutex = LANGUAGE_INTERNER.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_mutex.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&existing) = map.get(&normalized) {
        return Some(existing);
    }
    if map.len() >= MAX_INTERNED_LANGUAGES {
        return None;
    }
    let leaked: &'static str = Box::leak(normalized.clone().into_boxed_str());
    map.insert(normalized, leaked);
    Some(leaked)
}

#[inline]
fn sfnt_table_checksum(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(4);
    for chunk in chunks.by_ref() {
        let word = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        sum = sum.wrapping_add(word);
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        let mut tail = [0u8; 4];
        tail[..rem.len()].copy_from_slice(rem);
        sum = sum.wrapping_add(u32::from_be_bytes(tail));
    }
    sum
}

fn assemble_sfnt_from_tables(mut tables: Vec<(u32, Vec<u8>)>) -> Vec<u8> {
    if tables.is_empty() {
        return Vec::new();
    }
    tables.sort_unstable_by_key(|(tag, _)| *tag);
    tables.dedup_by_key(|(tag, _)| *tag);

    let num_tables = tables.len().min(u16::MAX as usize) as u16;
    tables.truncate(num_tables as usize);

    let has_cff = tables
        .iter()
        .any(|(tag, _)| *tag == TAG_CFF || *tag == TAG_CFF2);
    let sfnt_version = if has_cff {
        SFNT_CFF_VERSION
    } else {
        SFNT_TRUETYPE_VERSION
    };

    let mut max_pow2 = 1u16;
    let mut entry_selector = 0u16;
    while max_pow2.saturating_mul(2) <= num_tables {
        max_pow2 *= 2;
        entry_selector += 1;
    }
    let search_range = max_pow2.saturating_mul(16);
    let range_shift = num_tables.saturating_mul(16).saturating_sub(search_range);

    let header_len = 12usize + (num_tables as usize) * 16;
    let total_payload: usize = tables.iter().map(|(_, b)| (b.len() + 3) & !3).sum();
    let mut out = Vec::with_capacity(header_len + total_payload);

    out.extend_from_slice(&sfnt_version.to_be_bytes());
    out.extend_from_slice(&num_tables.to_be_bytes());
    out.extend_from_slice(&search_range.to_be_bytes());
    out.extend_from_slice(&entry_selector.to_be_bytes());
    out.extend_from_slice(&range_shift.to_be_bytes());

    let mut cursor = header_len;
    for (tag, bytes) in &tables {
        let checksum = sfnt_table_checksum(bytes);
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend_from_slice(&checksum.to_be_bytes());
        out.extend_from_slice(&(cursor as u32).to_be_bytes());
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        cursor += (bytes.len() + 3) & !3;
    }

    for (_, bytes) in &tables {
        out.extend_from_slice(bytes);
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }
    out
}

#[inline]
fn em_scale(font_units: i32, scale: i32, upem: i32) -> i32 {
    if upem <= 0 {
        return font_units;
    }
    let numer = (font_units as i64).saturating_mul(scale as i64);
    let half = (upem as i64) / 2;
    let rounded = if numer >= 0 {
        numer.saturating_add(half)
    } else {
        numer.saturating_sub(half)
    };
    (rounded / (upem as i64)).clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

#[inline]
fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let slice = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_i16_be(data: &[u8], off: usize) -> Option<i16> {
    let slice = data.get(off..off.checked_add(2)?)?;
    Some(i16::from_be_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Parses an OpenType `BASE` table coordinate (in font units) for `(direction, script, baseline)`.
fn query_base_table_coord(
    base: &[u8],
    is_vertical: bool,
    script_tag: u32,
    baseline_tag: u32,
) -> Option<i16> {
    if base.len() < 8 {
        return None;
    }
    let axis_off_field = if is_vertical { 6 } else { 4 };
    let axis_off = read_u16_be(base, axis_off_field)? as usize;
    if axis_off == 0 || axis_off + 4 > base.len() {
        return None;
    }
    let tag_list_rel = read_u16_be(base, axis_off)? as usize;
    let script_list_rel = read_u16_be(base, axis_off + 2)? as usize;
    if tag_list_rel == 0 || script_list_rel == 0 {
        return None;
    }
    let tag_list_off = axis_off.checked_add(tag_list_rel)?;
    let script_list_off = axis_off.checked_add(script_list_rel)?;

    let tag_count = read_u16_be(base, tag_list_off)? as usize;
    let mut target_tag_idx: Option<usize> = None;
    for i in 0..tag_count {
        let tag = read_u32_be(base, tag_list_off + 2 + i * 4)?;
        if tag == baseline_tag {
            target_tag_idx = Some(i);
            break;
        }
    }
    let tag_idx = target_tag_idx?;

    let script_count = read_u16_be(base, script_list_off)? as usize;
    let mut chosen_script_rel: Option<usize> = None;
    let mut dflt_script_rel: Option<usize> = None;
    for i in 0..script_count {
        let rec = script_list_off + 2 + i * 6;
        let rec_tag = read_u32_be(base, rec)?;
        let rel = read_u16_be(base, rec + 4)? as usize;
        if rec_tag == script_tag {
            chosen_script_rel = Some(rel);
            break;
        }
        if rec_tag == TAG_DFLT {
            dflt_script_rel = Some(rel);
        }
    }
    let script_off = script_list_off.checked_add(chosen_script_rel.or(dflt_script_rel)?)?;
    let base_values_rel = read_u16_be(base, script_off)? as usize;
    if base_values_rel == 0 {
        return None;
    }
    let base_values_off = script_off.checked_add(base_values_rel)?;
    let coord_count = read_u16_be(base, base_values_off + 2)? as usize;
    if tag_idx >= coord_count {
        return None;
    }
    let coord_rel = read_u16_be(base, base_values_off + 4 + tag_idx * 2)? as usize;
    let coord_off = base_values_off.checked_add(coord_rel)?;
    let _coord_format = read_u16_be(base, coord_off)?;
    read_i16_be(base, coord_off + 2)
}

unsafe fn shape_via_font_funcs_fallback(font: &HbFontInner, buf: &mut HbBufferInner) {
    buf.infos.clear();
    buf.positions.clear();
    let font_ptr = (font as *const HbFontInner).cast_mut().cast::<hb_font_t>();
    for (byte_idx, ch) in buf.text.char_indices() {
        let mut gid: HbCodepoint = 0;
        if let Some(glyph_fn) = font.funcs.nominal_glyph_func {
            let found = glyph_fn(
                font_ptr,
                font.font_data,
                ch as HbCodepoint,
                &mut gid,
                font.funcs.nominal_glyph_user_data,
            );
            if found == 0 {
                gid = 0;
            }
        }
        let x_advance = if let Some(adv_fn) = font.funcs.glyph_h_advance_func {
            adv_fn(
                font_ptr,
                font.font_data,
                gid,
                font.funcs.glyph_h_advance_user_data,
            )
        } else {
            0
        };
        buf.infos.push(HbGlyphInfo {
            codepoint: gid,
            mask: 0,
            cluster: byte_idx as u32,
        });
        buf.positions.push(HbGlyphPosition {
            x_advance,
            y_advance: 0,
            x_offset: 0,
            y_offset: 0,
        });
    }
    if buf.direction == HB_DIRECTION_RTL {
        buf.infos.reverse();
        buf.positions.reverse();
    }
}

/// Create a HarfBuzz blob wrapping caller memory with optional destroy callback.
///
/// # Safety
/// `data` must be valid for `length` bytes until `destroy(user_data)` runs (when provided).
pub unsafe fn hb_blob_create(
    data: *const c_char,
    length: c_uint,
    _mode: c_int,
    user_data: *mut c_void,
    destroy: hb_destroy_func_t,
) -> *mut hb_blob_t {
    let inner = Box::new(HbBlobInner {
        data: data.cast::<u8>(),
        length: length as usize,
        user_data,
        destroy,
    });
    Box::into_raw(inner).cast::<hb_blob_t>()
}

/// Append UTF-8 codepoints to a HarfBuzz shaping buffer.
///
/// # Safety
/// `buffer` must be null or returned by [`hb_buffer_create`]; `text` must be valid for
/// `text_length` bytes (or NUL-terminated when `text_length < 0`).
pub unsafe fn hb_buffer_add_utf8(
    buffer: *mut hb_buffer_t,
    text: *const c_char,
    text_length: c_int,
    item_offset: c_uint,
    item_length: c_int,
) {
    if buffer.is_null() || text.is_null() {
        return;
    }
    let total_len = if text_length < 0 {
        let mut n = 0usize;
        while *text.add(n) != 0 {
            n += 1;
        }
        n
    } else {
        text_length as usize
    };
    let start = (item_offset as usize).min(total_len);
    let len = if item_length < 0 {
        total_len.saturating_sub(start)
    } else {
        (item_length as usize).min(total_len.saturating_sub(start))
    };
    if len == 0 {
        return;
    }
    let slice = std::slice::from_raw_parts(text.cast::<u8>().add(start), len);
    let buf = &mut *buffer.cast::<HbBufferInner>();
    buf.text.push_str(&String::from_utf8_lossy(slice));
}

/// Allocate a HarfBuzz shaping buffer.
///
/// # Safety
/// Returned pointer must be released via [`hb_buffer_destroy`].
pub unsafe fn hb_buffer_create() -> *mut hb_buffer_t {
    let buf = Box::new(HbBufferInner {
        text: String::new(),
        direction: HB_DIRECTION_LTR,
        script_tag: 0,
        language: None,
        cluster_level: BufferClusterLevel::MonotoneGraphemes,
        infos: Vec::new(),
        positions: Vec::new(),
    });
    Box::into_raw(buf).cast::<hb_buffer_t>()
}

/// Destroy a HarfBuzz buffer allocated by [`hb_buffer_create`].
///
/// # Safety
/// `buffer` must be null or a live pointer returned by [`hb_buffer_create`].
pub unsafe fn hb_buffer_destroy(buffer: *mut hb_buffer_t) {
    if !buffer.is_null() {
        drop(Box::from_raw(buffer.cast::<HbBufferInner>()));
    }
}

/// Query shaped glyph info records from `buffer`.
///
/// # Safety
/// `buffer` must be null or valid; `length` must be null or writable.
pub unsafe fn hb_buffer_get_glyph_infos(
    buffer: *mut hb_buffer_t,
    length: *mut c_uint,
) -> *mut hb_glyph_info_t {
    if buffer.is_null() {
        if !length.is_null() {
            *length = 0;
        }
        return std::ptr::null_mut();
    }
    let buf = &mut *buffer.cast::<HbBufferInner>();
    if !length.is_null() {
        *length = buf.infos.len() as c_uint;
    }
    buf.infos.as_mut_ptr()
}

/// Query shaped glyph position records from `buffer`.
///
/// # Safety
/// `buffer` must be null or valid; `length` must be null or writable.
pub unsafe fn hb_buffer_get_glyph_positions(
    buffer: *mut hb_buffer_t,
    length: *mut c_uint,
) -> *mut hb_glyph_position_t {
    if buffer.is_null() {
        if !length.is_null() {
            *length = 0;
        }
        return std::ptr::null_mut();
    }
    let buf = &mut *buffer.cast::<HbBufferInner>();
    if !length.is_null() {
        *length = buf.positions.len() as c_uint;
    }
    buf.positions.as_mut_ptr()
}

/// Return the number of items in `buffer` (shaped glyphs after [`hb_shape`], or characters prior).
///
/// # Safety
/// `buffer` must be null or a valid HarfBuzz buffer handle.
pub unsafe fn hb_buffer_get_length(buffer: *mut hb_buffer_t) -> c_uint {
    if buffer.is_null() {
        return 0;
    }
    let buf = &*buffer.cast::<HbBufferInner>();
    if !buf.infos.is_empty() {
        buf.infos.len() as c_uint
    } else {
        buf.text.chars().count() as c_uint
    }
}

/// Configure cluster level on `buffer`.
///
/// # Safety
/// `buffer` must be null or a valid HarfBuzz buffer handle.
pub unsafe fn hb_buffer_set_cluster_level(buffer: *mut hb_buffer_t, cluster_level: c_int) {
    if buffer.is_null() {
        return;
    }
    let buf = &mut *buffer.cast::<HbBufferInner>();
    buf.cluster_level = match cluster_level {
        HB_BUFFER_CLUSTER_LEVEL_MONOTONE_CHARACTERS => BufferClusterLevel::MonotoneCharacters,
        HB_BUFFER_CLUSTER_LEVEL_CHARACTERS => BufferClusterLevel::Characters,
        _ => BufferClusterLevel::MonotoneGraphemes,
    };
}

/// Configure text direction on `buffer`.
///
/// # Safety
/// `buffer` must be null or a valid HarfBuzz buffer handle.
pub unsafe fn hb_buffer_set_direction(buffer: *mut hb_buffer_t, direction: c_int) {
    if buffer.is_null() {
        return;
    }
    let buf = &mut *buffer.cast::<HbBufferInner>();
    buf.direction = direction;
}

/// Configure language tag on `buffer`.
///
/// # Safety
/// `buffer` must be null or valid; `language` must be null or returned by
/// [`hb_language_from_string`].
pub unsafe fn hb_buffer_set_language(buffer: *mut hb_buffer_t, language: hb_language_t) {
    if buffer.is_null() {
        return;
    }
    let buf = &mut *buffer.cast::<HbBufferInner>();
    if language.is_null() {
        buf.language = None;
    } else {
        let lang_ref = &*language.cast::<&'static str>();
        buf.language = Some(*lang_ref);
    }
}

/// Configure script tag on `buffer`.
///
/// # Safety
/// `buffer` must be null or a valid HarfBuzz buffer handle.
pub unsafe fn hb_buffer_set_script(buffer: *mut hb_buffer_t, script: hb_script_t) {
    if buffer.is_null() {
        return;
    }
    let buf = &mut *buffer.cast::<HbBufferInner>();
    buf.script_tag = script as u32;
}

/// Create a HarfBuzz face by querying OpenType tables via `reference_table_func` and assembling
/// an in-memory SFNT container for `rustybuzz`.
///
/// # Safety
/// `reference_table_func`, `user_data`, and `destroy` must obey HarfBuzz C API conventions.
pub unsafe fn hb_face_create_for_tables(
    reference_table_func: hb_reference_table_func_t,
    user_data: *mut c_void,
    destroy: hb_destroy_func_t,
) -> *mut hb_face_t {
    let mut collected_tables: Vec<(u32, Vec<u8>)> = Vec::new();
    let mut base_table: Option<Vec<u8>> = None;

    if let Some(ref_fn) = reference_table_func {
        for tag_bytes in OPENTYPE_SHAPING_TABLES {
            let tag = u32::from_be_bytes(*tag_bytes);
            let blob_ptr = ref_fn(std::ptr::null_mut(), tag, user_data);
            if blob_ptr.is_null() {
                continue;
            }
            let blob = Box::from_raw(blob_ptr.cast::<HbBlobInner>());
            if !blob.data.is_null() && blob.length > 0 && blob.length <= MAX_SINGLE_TABLE_BYTES {
                let bytes = std::slice::from_raw_parts(blob.data, blob.length).to_vec();
                if tag == TAG_BASE {
                    base_table = Some(bytes.clone());
                }
                collected_tables.push((tag, bytes));
            }
            drop(blob);
        }
    }

    let sfnt = assemble_sfnt_from_tables(collected_tables).into_boxed_slice();
    let upem = match RbFace::from_slice(&sfnt, 0) {
        Some(face) => face.units_per_em(),
        None => 0,
    };

    let arc = Arc::new(HbFaceInner {
        sfnt,
        base_table,
        upem,
        user_data,
        destroy,
    });
    Arc::into_raw(arc).cast_mut().cast::<hb_face_t>()
}

/// Destroy a HarfBuzz face handle created by [`hb_face_create_for_tables`].
///
/// # Safety
/// `face` must be null or a live pointer created by [`hb_face_create_for_tables`].
pub unsafe fn hb_face_destroy(face: *mut hb_face_t) {
    if !face.is_null() {
        drop(Arc::from_raw(face.cast_const().cast::<HbFaceInner>()));
    }
}

/// Create a HarfBuzz font sharing ownership of `face`.
///
/// # Safety
/// `face` must be a live pointer returned by [`hb_face_create_for_tables`].
pub unsafe fn hb_font_create(face: *mut hb_face_t) -> *mut hb_font_t {
    let arc_face = if face.is_null() {
        Arc::new(HbFaceInner {
            sfnt: Vec::new().into_boxed_slice(),
            base_table: None,
            upem: 0,
            user_data: std::ptr::null_mut(),
            destroy: None,
        })
    } else {
        let raw = face.cast_const().cast::<HbFaceInner>();
        Arc::increment_strong_count(raw);
        Arc::from_raw(raw)
    };
    let default_scale = if arc_face.upem > 0 {
        arc_face.upem
    } else {
        1000
    };
    let cached_rb_face = build_cached_rb_face(&arc_face.sfnt, 0, 0, &[]);
    let font = Box::new(HbFontInner {
        shaper_cache: Mutex::new(CachedFontShaper {
            rb_face: cached_rb_face,
            plans: HashMap::new(),
            scratch_buf: Some(UnicodeBuffer::new()),
        }),
        face: arc_face,
        x_scale: default_scale,
        y_scale: default_scale,
        x_ppem: 0,
        y_ppem: 0,
        variations: Vec::new(),
        funcs: HbFontFuncsInner::default(),
        font_data: std::ptr::null_mut(),
        font_data_destroy: None,
    });
    Box::into_raw(font).cast::<hb_font_t>()
}

/// Destroy a HarfBuzz font created by [`hb_font_create`].
///
/// # Safety
/// `font` must be null or a live pointer created by [`hb_font_create`].
pub unsafe fn hb_font_destroy(font: *mut hb_font_t) {
    if !font.is_null() {
        drop(Box::from_raw(font.cast::<HbFontInner>()));
    }
}

/// Allocate a HarfBuzz font-functions callback table.
///
/// # Safety
/// Caller owns the returned handle.
pub unsafe fn hb_font_funcs_create() -> *mut hb_font_funcs_t {
    Box::into_raw(Box::new(HbFontFuncsInner::default())).cast::<hb_font_funcs_t>()
}

/// Register horizontal advance callback on `ffuncs`.
///
/// # Safety
/// `ffuncs` must be null or created by [`hb_font_funcs_create`].
pub unsafe fn hb_font_funcs_set_glyph_h_advance_func(
    ffuncs: *mut hb_font_funcs_t,
    func: hb_font_get_glyph_h_advance_func_t,
    user_data: *mut c_void,
    _destroy: hb_destroy_func_t,
) {
    if ffuncs.is_null() {
        return;
    }
    let funcs = &mut *ffuncs.cast::<HbFontFuncsInner>();
    funcs.glyph_h_advance_func = func;
    funcs.glyph_h_advance_user_data = user_data;
}

/// Register nominal glyph lookup callback on `ffuncs`.
///
/// # Safety
/// `ffuncs` must be null or created by [`hb_font_funcs_create`].
pub unsafe fn hb_font_funcs_set_nominal_glyph_func(
    ffuncs: *mut hb_font_funcs_t,
    func: hb_font_get_nominal_glyph_func_t,
    user_data: *mut c_void,
    _destroy: hb_destroy_func_t,
) {
    if ffuncs.is_null() {
        return;
    }
    let funcs = &mut *ffuncs.cast::<HbFontFuncsInner>();
    funcs.nominal_glyph_func = func;
    funcs.nominal_glyph_user_data = user_data;
}

/// Bind `klass` font-functions table and `font_data` to `font`.
///
/// # Safety
/// `font` and `klass` must follow HarfBuzz C API conventions.
pub unsafe fn hb_font_set_funcs(
    font: *mut hb_font_t,
    klass: *mut hb_font_funcs_t,
    font_data: *mut c_void,
    destroy: hb_destroy_func_t,
) {
    if font.is_null() {
        return;
    }
    let f = &mut *font.cast::<HbFontInner>();
    if let Some(old_destroy) = f.font_data_destroy.take() {
        old_destroy(f.font_data);
    }
    if !klass.is_null() {
        f.funcs = *klass.cast::<HbFontFuncsInner>();
    }
    f.font_data = font_data;
    f.font_data_destroy = destroy;
}

/// Set pixels-per-em on `font`.
///
/// # Safety
/// `font` must be null or a valid HarfBuzz font handle.
pub unsafe fn hb_font_set_ppem(font: *mut hb_font_t, x_ppem: c_uint, y_ppem: c_uint) {
    if font.is_null() {
        return;
    }
    let f = &mut *font.cast::<HbFontInner>();
    let nx = x_ppem.min(u16::MAX as c_uint) as u16;
    let ny = y_ppem.min(u16::MAX as c_uint) as u16;
    if f.x_ppem == nx && f.y_ppem == ny {
        return;
    }
    f.x_ppem = nx;
    f.y_ppem = ny;
    let mut cache = f.shaper_cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref mut rb_face) = cache.rb_face {
        let ppem = if nx > 0 || ny > 0 {
            Some((nx, ny))
        } else {
            None
        };
        rb_face.set_pixels_per_em(ppem);
    }
    cache.plans.clear();
}

/// Set 16.16 fixed-point scale on `font`.
///
/// # Safety
/// `font` must be null or a valid HarfBuzz font handle.
pub unsafe fn hb_font_set_scale(font: *mut hb_font_t, x_scale: c_int, y_scale: c_int) {
    if font.is_null() {
        return;
    }
    let f = &mut *font.cast::<HbFontInner>();
    f.x_scale = x_scale;
    f.y_scale = y_scale;
}

/// Configure OpenType variable font axes on `font`.
///
/// # Safety
/// `variations` must be null when `variations_length == 0` or point to `variations_length` entries.
pub unsafe fn hb_font_set_variations(
    font: *mut hb_font_t,
    variations: *const hb_variation_t,
    variations_length: c_uint,
) {
    if font.is_null() {
        return;
    }
    let f = &mut *font.cast::<HbFontInner>();
    f.variations.clear();
    if !variations.is_null() && variations_length > 0 {
        let slice = std::slice::from_raw_parts(variations, variations_length as usize);
        for v in slice {
            f.variations.push(RbVariation {
                tag: Tag::from_bytes(&v.tag.to_be_bytes()),
                value: v.value,
            });
        }
    }
    let mut cache = f.shaper_cache.lock().unwrap_or_else(|e| e.into_inner());
    if f.variations.is_empty() {
        cache.rb_face = build_cached_rb_face(&f.face.sfnt, f.x_ppem, f.y_ppem, &[]);
    } else if let Some(ref mut rb_face) = cache.rb_face {
        rb_face.set_variations(&f.variations);
    }
    cache.plans.clear();
}

/// Parse and intern a BCP-47 language tag string.
///
/// # Safety
/// `str_ptr` must be null when `len == 0` or point to readable bytes.
pub unsafe fn hb_language_from_string(str_ptr: *const c_char, len: c_int) -> hb_language_t {
    if str_ptr.is_null() {
        return std::ptr::null();
    }
    let byte_len = if len < 0 {
        let mut n = 0usize;
        while *str_ptr.add(n) != 0 {
            n += 1;
        }
        n
    } else {
        len as usize
    };
    if byte_len == 0 {
        return std::ptr::null();
    }
    let slice = std::slice::from_raw_parts(str_ptr.cast::<u8>(), byte_len);
    let Ok(s) = std::str::from_utf8(slice) else {
        return std::ptr::null();
    };
    let Some(interned) = intern_language_tag(s) else {
        return std::ptr::null();
    };
    // Interned `&'static str` lives inside `LANGUAGE_INTERNER` map values; box one stable
    // pointer per interned key (bounded by `MAX_INTERNED_LANGUAGES`).
    static LANG_HANDLES: OnceLock<Mutex<HashMap<&'static str, usize>>> = OnceLock::new();
    let handles = LANG_HANDLES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = handles.lock().unwrap_or_else(|e| e.into_inner());
    let addr = *guard
        .entry(interned)
        .or_insert_with(|| Box::into_raw(Box::new(interned)) as usize);
    addr as hb_language_t
}

/// Query an OpenType `BASE` table baseline coordinate scaled to HarfBuzz 16.16 fixed-point.
///
/// # Safety
/// `font` may be null or valid; `baseline` must be null or writable.
pub unsafe fn hb_ot_layout_get_baseline(
    font: *mut hb_font_t,
    baseline_tag: hb_tag_t,
    direction: c_int,
    script_tag: hb_tag_t,
    _language_tag: hb_tag_t,
    baseline: *mut hb_position_t,
) -> hb_bool_t {
    if !baseline.is_null() {
        *baseline = 0;
    }
    if font.is_null() {
        return 0;
    }
    let f = &*font.cast::<HbFontInner>();
    let Some(base_bytes) = f.face.base_table.as_deref() else {
        return 0;
    };
    let is_vertical = direction == HB_DIRECTION_TTB || direction == HB_DIRECTION_BTT;
    let Some(raw_coord) = query_base_table_coord(base_bytes, is_vertical, script_tag, baseline_tag)
    else {
        return 0;
    };
    let scale = if is_vertical { f.x_scale } else { f.y_scale };
    if !baseline.is_null() {
        *baseline = em_scale(raw_coord as i32, scale, f.face.upem);
    }
    1
}

/// Convert an ISO 15924 4-byte tag to `hb_script_t`.
///
/// # Safety
/// Safe for any `hb_tag_t` integer value.
pub unsafe fn hb_script_from_iso15924_tag(tag: hb_tag_t) -> hb_script_t {
    tag as hb_script_t
}

/// Shape `buffer` with `font` using `rustybuzz` (full OpenType GSUB/GPOS/BiDi/variable-font
/// shaping), falling back to `hb_font_funcs` only when no SFNT face tables are available.
///
/// # Safety
/// `font`, `buffer`, and `features` must follow HarfBuzz C API pointer conventions.
pub unsafe fn hb_shape(
    font: *mut hb_font_t,
    buffer: *mut hb_buffer_t,
    features: *const hb_feature_t,
    num_features: c_uint,
) {
    if font.is_null() || buffer.is_null() {
        return;
    }
    let f = &*font.cast::<HbFontInner>();
    let buf = &mut *buffer.cast::<HbBufferInner>();
    buf.infos.clear();
    buf.positions.clear();

    if buf.text.is_empty() {
        return;
    }

    let mut rb_features: Vec<RbFeature> = Vec::new();
    let mut feat_key: Vec<(u32, u32, usize, usize)> = Vec::new();
    if !features.is_null() && num_features > 0 {
        let slice = std::slice::from_raw_parts(features, num_features as usize);
        rb_features.reserve(slice.len());
        feat_key.reserve(slice.len());
        for feat in slice {
            let start = feat.start as usize;
            let end = if feat.end == c_uint::MAX {
                usize::MAX
            } else {
                feat.end as usize
            };
            rb_features.push(RbFeature::new(
                Tag::from_bytes(&feat.tag.to_be_bytes()),
                feat.value,
                start..end,
            ));
            feat_key.push((feat.tag, feat.value, start, end));
        }
    }

    let mut cache = f.shaper_cache.lock().unwrap_or_else(|e| e.into_inner());
    if cache.rb_face.is_none() {
        drop(cache);
        shape_via_font_funcs_fallback(f, buf);
        return;
    }

    let mut rb_buf = cache.scratch_buf.take().unwrap_or_else(UnicodeBuffer::new);
    rb_buf.set_cluster_level(buf.cluster_level);
    rb_buf.set_direction(match buf.direction {
        HB_DIRECTION_RTL => Direction::RightToLeft,
        HB_DIRECTION_TTB => Direction::TopToBottom,
        HB_DIRECTION_BTT => Direction::BottomToTop,
        _ => Direction::LeftToRight,
    });
    if buf.script_tag != 0 {
        if let Some(script) =
            RbScript::from_iso15924_tag(Tag::from_bytes(&buf.script_tag.to_be_bytes()))
        {
            rb_buf.set_script(script);
        }
    }
    let parsed_lang = buf.language.and_then(|s| match RbLanguage::from_str(s) {
        Ok(lang) => Some(lang),
        Err(_parse_err) => None,
    });
    if let Some(ref lang) = parsed_lang {
        rb_buf.set_language(lang.clone());
    }
    rb_buf.push_str(&buf.text);
    rb_buf.guess_segment_properties();

    let resolved_dir = rb_buf.direction();
    let resolved_script = rb_buf.script();
    let plan_key = ShapePlanKey {
        direction_id: direction_cache_id(resolved_dir),
        script_tag: resolved_script.tag().0,
        language: buf.language,
        features: feat_key,
    };

    let CachedFontShaper {
        rb_face,
        plans,
        scratch_buf,
    } = &mut *cache;
    let Some(face_ref) = rb_face.as_ref() else {
        *scratch_buf = Some(rb_buf);
        drop(cache);
        shape_via_font_funcs_fallback(f, buf);
        return;
    };
    if !plans.contains_key(&plan_key) {
        if plans.len() >= MAX_CACHED_SHAPE_PLANS {
            plans.clear();
        }
        let plan = ShapePlan::new(
            face_ref,
            resolved_dir,
            Some(resolved_script),
            parsed_lang.as_ref(),
            &rb_features,
        );
        plans.insert(plan_key.clone(), plan);
    }
    let Some(plan) = plans.get(&plan_key) else {
        *scratch_buf = Some(rb_buf);
        return;
    };

    let glyph_buf = rustybuzz::shape_with_plan(face_ref, plan, rb_buf);
    let upem = face_ref.units_per_em();
    let infos = glyph_buf.glyph_infos();
    let positions = glyph_buf.glyph_positions();
    let count = infos.len().min(positions.len());

    buf.infos.reserve(count);
    buf.positions.reserve(count);
    for i in 0..count {
        let info = infos[i];
        let pos = positions[i];
        buf.infos.push(HbGlyphInfo {
            codepoint: info.glyph_id,
            mask: 0,
            cluster: info.cluster,
        });
        buf.positions.push(HbGlyphPosition {
            x_advance: em_scale(pos.x_advance, f.x_scale, upem),
            y_advance: em_scale(pos.y_advance, f.y_scale, upem),
            x_offset: em_scale(pos.x_offset, f.x_scale, upem),
            y_offset: em_scale(pos.y_offset, f.y_scale, upem),
        });
    }
    *scratch_buf = Some(glyph_buf.clear());
}

#[cfg(test)]
mod tests;
