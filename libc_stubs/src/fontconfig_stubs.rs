//! FontConfig bare-metal stubs for HR-OS.
//!
//! Provides all `Fc*` symbols needed by Servo's font system.
//! Instead of returning null/failure, these stubs return information about
//! the DejaVu fonts embedded in the exFAT disk image at /fonts/*.ttf.
//!
//! The key functions that Servo's font matching pipeline calls:
//! 1. FcConfigGetCurrent() → non-null config
//! 2. FcConfigGetFonts() → FcFontSet with our 3 fonts
//! 3. FcFontMatch() → pattern for the best-matching font
//! 4. FcPatternGetString(pattern, "file", ...) → font file path
//! 5. FcPatternGetString(pattern, "family", ...) → family name
//! 6. FcPatternGetString(pattern, "fontformat", ...) → "TrueType"

// ==========================================================================
// FontConfig result/boolean constants
// ==========================================================================

const FC_RESULT_MATCH: i32 = 0;
const FC_RESULT_NO_MATCH: i32 = 1;
const FC_TRUE: i32 = 1;

// ==========================================================================
// Font database — our 3 embedded DejaVu fonts
// ==========================================================================

/// A minimal pattern that stores family name, file path, and format as
/// null-terminated C strings, plus style/weight metadata.
#[repr(C)]
struct FcPatternImpl {
    /// Font family name (e.g. "DejaVu Sans\0")
    family: &'static [u8],
    /// File path on the exFAT disk (e.g. "/fonts/DejaVuSans.ttf\0")
    file: &'static [u8],
    /// Font format (always "TrueType\0")
    format: &'static [u8],
    /// Font style (e.g. "Regular\0")
    style: &'static [u8],
    /// Weight (400 = normal)
    weight: i32,
    /// Slant (0 = roman)
    slant: i32,
    /// Width (100 = normal)
    width: i32,
    /// Index within the font file
    index: i32,
}

/// Safety: these are read-only static data.
unsafe impl Sync for FcPatternImpl {}

static FONT_DEJAVU_SANS: FcPatternImpl = FcPatternImpl {
    family: b"DejaVu Sans\0",
    file: b"DejaVuSans.ttf\0",
    format: b"TrueType\0",
    style: b"Book\0",
    weight: 80, // FC_WEIGHT_BOOK
    slant: 0,
    width: 100,
    index: 0,
};

static FONT_DEJAVU_SERIF: FcPatternImpl = FcPatternImpl {
    family: b"DejaVu Serif\0",
    file: b"DejaVuSerif.ttf\0",
    format: b"TrueType\0",
    style: b"Book\0",
    weight: 80,
    slant: 0,
    width: 100,
    index: 0,
};

static FONT_DEJAVU_MONO: FcPatternImpl = FcPatternImpl {
    family: b"DejaVu Sans Mono\0",
    file: b"DejaVuSansMono.ttf\0",
    format: b"TrueType\0",
    style: b"Book\0",
    weight: 80,
    slant: 0,
    width: 100,
    index: 0,
};

/// Pointers to our 3 font patterns.
static FONT_PATTERNS: [&FcPatternImpl; 3] =
    [&FONT_DEJAVU_SANS, &FONT_DEJAVU_SERIF, &FONT_DEJAVU_MONO];

/// The FcFontSet struct matching fontconfig's layout:
/// ```c
/// typedef struct { int nfont; int sfont; FcPattern **fonts; } FcFontSet;
/// ```
#[repr(C)]
struct FcFontSet {
    nfont: i32,
    sfont: i32,
    fonts: *const *const FcPatternImpl,
}

unsafe impl Sync for FcFontSet {}

/// Wrapper to make raw pointer arrays Sync for statics.
struct SyncPtrArray([*const FcPatternImpl; 3]);
unsafe impl Sync for SyncPtrArray {}

/// Static array of pattern pointers for the FcFontSet.
static FONT_PTR_ARRAY: SyncPtrArray = SyncPtrArray([
    &FONT_DEJAVU_SANS as *const FcPatternImpl,
    &FONT_DEJAVU_SERIF as *const FcPatternImpl,
    &FONT_DEJAVU_MONO as *const FcPatternImpl,
]);

static FONT_SET: FcFontSet = FcFontSet {
    nfont: 3,
    sfont: 3,
    fonts: FONT_PTR_ARRAY.0.as_ptr(),
};

static SINGLE_FONT_SET_SANS: FcFontSet = FcFontSet {
    nfont: 1,
    sfont: 1,
    fonts: unsafe { FONT_PTR_ARRAY.0.as_ptr().add(0) },
};

static SINGLE_FONT_SET_SERIF: FcFontSet = FcFontSet {
    nfont: 1,
    sfont: 1,
    fonts: unsafe { FONT_PTR_ARRAY.0.as_ptr().add(1) },
};

static SINGLE_FONT_SET_MONO: FcFontSet = FcFontSet {
    nfont: 1,
    sfont: 1,
    fonts: unsafe { FONT_PTR_ARRAY.0.as_ptr().add(2) },
};

const MAX_FC_FAMILY_LEN: usize = 255;

/// Duplicates a NUL-terminated C string into bump-allocated storage so caller-owned
/// temporary `CString` buffers cannot dangle after `FcNameParse` / `FcPatternAddString`.
unsafe fn dup_cstr_bounded(src: *const u8) -> *const u8 {
    if src.is_null() {
        return core::ptr::null();
    }
    let mut len = 0usize;
    while len < MAX_FC_FAMILY_LEN && *src.add(len) != 0 {
        len += 1;
    }
    let dst = crate::memory::bump_alloc(len + 1, 1);
    if dst.is_null() {
        return core::ptr::null();
    }
    core::ptr::copy_nonoverlapping(src, dst, len);
    *dst.add(len) = 0;
    dst
}

// ==========================================================================
// Dummy config — just needs to be non-null
// ==========================================================================

static mut DUMMY_CONFIG: [u8; 16] = [0xFC; 16];

// ==========================================================================
// Configuration
// ==========================================================================

/// FcConfigGetCurrent — return a non-null dummy config.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcConfigGetCurrent")]
pub unsafe extern "C" fn c_abi_fc_config_get_current() -> *mut u8 {
    (&raw mut DUMMY_CONFIG).cast()
}

/// FcConfigGetFonts — return our static FcFontSet with 3 DejaVu fonts.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcConfigGetFonts")]
pub unsafe extern "C" fn c_abi_fc_config_get_fonts(_config: *mut u8, _set: i32) -> *mut u8 {
    &FONT_SET as *const FcFontSet as *mut u8
}

/// FcConfigSubstitute — succeed as no-op (substitution already "done").
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcConfigSubstitute")]
pub unsafe extern "C" fn c_abi_fc_config_substitute(
    _config: *mut u8,
    _p: *mut u8,
    _kind: i32,
) -> i32 {
    FC_TRUE
}

/// FcDefaultSubstitute — no-op.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcDefaultSubstitute")]
pub unsafe extern "C" fn c_abi_fc_default_substitute(_pattern: *mut u8) {
    // No-op
}

// ==========================================================================
// Font matching
// ==========================================================================

/// Try to match a requested family name to one of our fonts.
/// Returns the index into FONT_PATTERNS, or 0 (sans) as default.
unsafe fn match_family(pattern: *const u8) -> usize {
    if pattern.is_null() {
        return 0; // Default to sans
    }

    // Walk through the pattern looking for clues about family.
    // The pattern is an FcPatternImpl if it's one of ours, but if Servo
    // created it via FcPatternCreate + FcPatternAddString, we stored
    // the family string at offset 0 of a bump-allocated block.
    // We need to check if this is one of our known patterns first.
    for (idx, font) in FONT_PATTERNS.iter().enumerate() {
        if core::ptr::eq(pattern as *const FcPatternImpl, *font) {
            return idx;
        }
    }

    // Check the created pattern — read what was stored by FcPatternAddString.
    // We store family at offset 0 as a pointer.
    let stored_family_ptr = *(pattern as *const *const u8);
    if !stored_family_ptr.is_null() && (stored_family_ptr as usize) > 0x1000 {
        // Try to match against known families
        if cstr_contains_ci(stored_family_ptr, b"mono")
            || cstr_contains_ci(stored_family_ptr, b"courier")
            || cstr_contains_ci(stored_family_ptr, b"consol")
        {
            return 2; // DejaVu Sans Mono
        }
        if cstr_contains_ci(stored_family_ptr, b"serif")
            || cstr_contains_ci(stored_family_ptr, b"times")
            || cstr_contains_ci(stored_family_ptr, b"garamond")
        {
            // But not "sans-serif"!
            if !cstr_contains_ci(stored_family_ptr, b"sans") {
                return 1; // DejaVu Serif
            }
        }
    }

    0 // Default: DejaVu Sans (covers sans-serif and generic UI families)
}

/// Case-insensitive substring search in a null-terminated C string.
unsafe fn cstr_contains_ci(haystack: *const u8, needle: &[u8]) -> bool {
    if haystack.is_null() || needle.is_empty() {
        return false;
    }
    let mut h = 0usize;
    loop {
        let hc = *haystack.add(h);
        if hc == 0 {
            return false;
        }
        // Try matching needle at this position
        let mut matched = true;
        for (ni, &nc) in needle.iter().enumerate() {
            let hc2 = *haystack.add(h + ni);
            if hc2 == 0 {
                return false;
            }
            if to_lower(hc2) != to_lower(nc) {
                matched = false;
                break;
            }
        }
        if matched {
            return true;
        }
        h += 1;
    }
}

const fn to_lower(c: u8) -> u8 {
    if c >= b'A' && c <= b'Z' {
        c + 32
    } else {
        c
    }
}

/// FcFontMatch — find the best font matching a pattern.
/// Returns a pointer to one of our static FcPatternImpl structs.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcFontMatch")]
pub unsafe extern "C" fn c_abi_fc_font_match(
    _config: *mut u8,
    p: *mut u8,
    result: *mut i32,
) -> *mut u8 {
    let idx = match_family(p);
    let matched = FONT_PATTERNS[idx] as *const FcPatternImpl;

    if !result.is_null() {
        *result = FC_RESULT_MATCH;
    }
    matched as *mut u8
}

/// FcFontSetDestroy — no-op (our font set is static).
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcFontSetDestroy")]
pub unsafe extern "C" fn c_abi_fc_font_set_destroy(_fs: *mut u8) {
    // No-op: our font set is statically allocated.
}

/// FcFontSetList — list fonts matching a pattern from font sets.
/// Returns a pointer to our static font set.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcFontSetList")]
pub unsafe extern "C" fn c_abi_fc_font_set_list(
    _config: *mut u8,
    _sets: *mut *mut u8,
    _nsets: i32,
    p: *mut u8,
    _os: *mut u8,
) -> *mut u8 {
    if !p.is_null() {
        let is_known = FONT_PATTERNS
            .iter()
            .any(|&font| core::ptr::eq(p as *const FcPatternImpl, font));
        let stored_family = *(p as *const *const u8);
        if is_known || (!stored_family.is_null() && (stored_family as usize) > 0x1000) {
            let set_ref = match match_family(p) {
                2 => &SINGLE_FONT_SET_MONO,
                1 => &SINGLE_FONT_SET_SERIF,
                _ => &SINGLE_FONT_SET_SANS,
            };
            return set_ref as *const FcFontSet as *mut u8;
        }
    }
    &FONT_SET as *const FcFontSet as *mut u8
}

// ==========================================================================
// Name parsing
// ==========================================================================

/// FcNameParse — parse a pattern string.
/// Returns a bump-allocated pattern that owns a copied family string for later matching.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FcNameParse")]
pub unsafe extern "C" fn c_abi_fc_name_parse(name: *const u8) -> *mut u8 {
    let ptr = crate::memory::bump_alloc(core::mem::size_of::<FcPatternImpl>(), 8);
    if !ptr.is_null() {
        core::ptr::write_bytes(ptr, 0, core::mem::size_of::<FcPatternImpl>());
        *(ptr as *mut *const u8) = dup_cstr_bounded(name);
    }
    ptr
}

// ==========================================================================
// Object sets
// ==========================================================================

/// FcObjectSetCreate — create an empty object set.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcObjectSetCreate")]
pub unsafe extern "C" fn c_abi_fc_object_set_create() -> *mut u8 {
    let ptr = crate::memory::bump_alloc(16, 8);
    if !ptr.is_null() {
        core::ptr::write_bytes(ptr, 0, 16);
    }
    ptr
}

/// FcObjectSetAdd — add an object name to a set.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FcObjectSetAdd")]
pub unsafe extern "C" fn c_abi_fc_object_set_add(_os: *mut u8, _object: *const u8) -> i32 {
    FC_TRUE
}

/// FcObjectSetDestroy — no-op.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcObjectSetDestroy")]
pub unsafe extern "C" fn c_abi_fc_object_set_destroy(_os: *mut u8) {
    // No-op: bump allocator doesn't support deallocation.
}

// ==========================================================================
// Pattern creation / destruction
// ==========================================================================

/// FcPatternCreate — create a new empty pattern.
/// Returns a bump-allocated block sized for FcPatternImpl.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcPatternCreate")]
pub unsafe extern "C" fn c_abi_fc_pattern_create() -> *mut u8 {
    let sz = core::mem::size_of::<FcPatternImpl>();
    let ptr = crate::memory::bump_alloc(sz, 8);
    if !ptr.is_null() {
        core::ptr::write_bytes(ptr, 0, sz);
    }
    ptr
}

/// FcPatternDestroy — no-op.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "FcPatternDestroy")]
pub unsafe extern "C" fn c_abi_fc_pattern_destroy(_p: *mut u8) {
    // No-op: bump allocator doesn't support deallocation.
}

// ==========================================================================
// Pattern value access
// ==========================================================================

/// Well-known fontconfig property names.
const FC_FAMILY: &[u8] = b"family\0";
const FC_FILE: &[u8] = b"file\0";
const FC_FONTFORMAT: &[u8] = b"fontformat\0";
const FC_STYLE: &[u8] = b"style\0";
const FC_INDEX: &[u8] = b"index\0";
const FC_WEIGHT: &[u8] = b"weight\0";
const FC_SLANT: &[u8] = b"slant\0";
const FC_WIDTH: &[u8] = b"width\0";

/// Check if two null-terminated C strings match (case-insensitive).
unsafe fn cstr_eq_ci(a: *const u8, b: *const u8) -> bool {
    if a.is_null() || b.is_null() {
        return false;
    }
    let mut i = 0;
    loop {
        let ca = to_lower(*a.add(i));
        let cb = to_lower(*b.add(i));
        if ca != cb {
            return false;
        }
        if ca == 0 {
            return true;
        }
        i += 1;
    }
}

/// Try to interpret `p` as one of our known FcPatternImpl pointers.
unsafe fn as_known_pattern(p: *const u8) -> Option<&'static FcPatternImpl> {
    FONT_PATTERNS
        .iter()
        .find(|&font| core::ptr::eq(p as *const FcPatternImpl, *font))
        .map(|v| v as _)
}

/// FcPatternAddString — add a string value to a pattern.
/// We store the family name pointer at offset 0 of the pattern.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FcPatternAddString")]
pub unsafe extern "C" fn c_abi_fc_pattern_add_string(
    p: *mut u8,
    object: *const u8,
    s: *const u8,
) -> i32 {
    if !p.is_null() && !object.is_null() {
        // Copy "family" string into bump storage so dropped caller CStrings never dangle.
        if cstr_eq_ci(object, FC_FAMILY.as_ptr()) {
            *(p as *mut *const u8) = dup_cstr_bounded(s);
        }
    }
    FC_TRUE
}

/// FcPatternGetString — get a string value from a pattern.
/// This is the critical function: Servo calls it with "file", "family",
/// and "fontformat" to get font metadata.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FcPatternGetString")]
pub unsafe extern "C" fn c_abi_fc_pattern_get_string(
    p: *const u8,
    object: *const u8,
    n: i32,
    s: *mut *const u8,
) -> i32 {
    if p.is_null() || object.is_null() || s.is_null() {
        return FC_RESULT_NO_MATCH;
    }

    // Only return match for n == 0 (first value).
    // Servo iterates with incrementing n to enumerate all values for a key.
    // Our fonts have exactly one value per key, so n > 0 means "no more".
    if n > 0 {
        return FC_RESULT_NO_MATCH;
    }

    // Check if this is one of our known font patterns
    if let Some(font) = as_known_pattern(p) {
        if cstr_eq_ci(object, FC_FILE.as_ptr()) {
            *s = font.file.as_ptr();
            return FC_RESULT_MATCH;
        }
        if cstr_eq_ci(object, FC_FAMILY.as_ptr()) {
            *s = font.family.as_ptr();
            return FC_RESULT_MATCH;
        }
        if cstr_eq_ci(object, FC_FONTFORMAT.as_ptr()) {
            *s = font.format.as_ptr();
            return FC_RESULT_MATCH;
        }
        if cstr_eq_ci(object, FC_STYLE.as_ptr()) {
            *s = font.style.as_ptr();
            return FC_RESULT_MATCH;
        }
    }

    FC_RESULT_NO_MATCH
}

/// FcPatternGetInteger — get an integer value from a pattern.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "FcPatternGetInteger")]
pub unsafe extern "C" fn c_abi_fc_pattern_get_integer(
    p: *const u8,
    object: *const u8,
    n: i32,
    i: *mut i32,
) -> i32 {
    if p.is_null() || object.is_null() || i.is_null() || n > 0 {
        return FC_RESULT_NO_MATCH;
    }

    if let Some(font) = as_known_pattern(p) {
        if cstr_eq_ci(object, FC_INDEX.as_ptr()) {
            *i = font.index;
            return FC_RESULT_MATCH;
        }
        if cstr_eq_ci(object, FC_WEIGHT.as_ptr()) {
            *i = font.weight;
            return FC_RESULT_MATCH;
        }
        if cstr_eq_ci(object, FC_SLANT.as_ptr()) {
            *i = font.slant;
            return FC_RESULT_MATCH;
        }
        if cstr_eq_ci(object, FC_WIDTH.as_ptr()) {
            *i = font.width;
            return FC_RESULT_MATCH;
        }
    }

    FC_RESULT_NO_MATCH
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fc_pattern_copies_family_and_filters_font_set_list() {
        unsafe {
            let pat = c_abi_fc_pattern_create();
            assert!(!pat.is_null());
            let mut tmp = *b"DejaVu Sans Mono\0";
            assert_eq!(
                c_abi_fc_pattern_add_string(pat, FC_FAMILY.as_ptr(), tmp.as_ptr()),
                FC_TRUE
            );
            // Overwrite caller stack buffer to prove deep copy occurred.
            core::ptr::write_volatile(tmp.as_mut_ptr(), b'X');
            let mut res = 0i32;
            let matched = c_abi_fc_font_match(core::ptr::null_mut(), pat, &mut res);
            assert_eq!(res, FC_RESULT_MATCH);
            let mut file_ptr: *const u8 = core::ptr::null();
            assert_eq!(
                c_abi_fc_pattern_get_string(matched, FC_FILE.as_ptr(), 0, &mut file_ptr),
                FC_RESULT_MATCH
            );
            assert!(cstr_eq_ci(file_ptr, c"DejaVuSansMono.ttf".as_ptr().cast()));

            let list_ptr = c_abi_fc_font_set_list(
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
                pat,
                core::ptr::null_mut(),
            ) as *const FcFontSet;
            assert_eq!((*list_ptr).nfont, 1);
            let listed_pat = *(*list_ptr).fonts as *const u8;
            let mut listed_file: *const u8 = core::ptr::null();
            assert_eq!(
                c_abi_fc_pattern_get_string(listed_pat, FC_FILE.as_ptr(), 0, &mut listed_file),
                FC_RESULT_MATCH
            );
            assert!(cstr_eq_ci(
                listed_file,
                c"DejaVuSansMono.ttf".as_ptr().cast()
            ));

            // Empty pattern returns full 3-font set for system enumeration.
            let empty_pat = c_abi_fc_pattern_create();
            let all_ptr = c_abi_fc_font_set_list(
                core::ptr::null_mut(),
                core::ptr::null_mut(),
                0,
                empty_pat,
                core::ptr::null_mut(),
            ) as *const FcFontSet;
            assert_eq!((*all_ptr).nfont, 3);
        }
    }
}
