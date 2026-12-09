//! Pure-Rust OpenType/TrueType/TTC/WOFF/WOFF2 structural font sanitizer for bare-metal HR-OS.
//!
//! Validates untrusted `@font-face` binaries structurally before passing them to FreeType and
//! `rustybuzz`, rejecting truncated headers, integer-overflowing table offsets, excessive table
//! counts, invalid `unitsPerEm`, and malformed `maxp`/`hhea`/`head` metrics.

use std::fmt;

/// Maximum accepted untrusted font payload size (`32 MiB`).
pub const MAX_FONT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum OpenType table directory entries per face.
const MAX_SFNT_TABLES: usize = 64;
/// Maximum faces inside a TrueType Collection (`ttcf`).
const MAX_TTC_FACES: usize = 32;
/// Minimum required byte size for OpenType `head` table.
const MIN_HEAD_TABLE_LEN: usize = 54;
/// Minimum required byte size for OpenType `hhea` table.
const MIN_HHEA_TABLE_LEN: usize = 36;
/// Minimum required byte size for OpenType `maxp` table (CFF v0.5 is 6 bytes, TrueType v1.0 is 32).
const MIN_MAXP_TABLE_LEN: usize = 6;
/// Valid OpenType `unitsPerEm` bounds per OpenType specification (`head` table).
const MIN_UNITS_PER_EM: u16 = 16;
const MAX_UNITS_PER_EM: u16 = 16384;
/// Standard OpenType `head.magicNumber` (`0x5F0F3CF5`).
const HEAD_MAGIC_NUMBER: u32 = 0x5F0F_3CF5;

const SFNT_TRUETYPE_MAGIC: [u8; 4] = [0x00, 0x01, 0x00, 0x00];
const SFNT_OTTO_MAGIC: [u8; 4] = *b"OTTO";
const SFNT_TRUE_MAGIC: [u8; 4] = *b"true";
const SFNT_TYP1_MAGIC: [u8; 4] = *b"typ1";
const TTC_MAGIC: [u8; 4] = *b"ttcf";
const WOFF1_MAGIC: [u8; 4] = *b"wOFF";
const WOFF2_MAGIC: [u8; 4] = *b"wOF2";

const TAG_HEAD: [u8; 4] = *b"head";
const TAG_HHEA: [u8; 4] = *b"hhea";
const TAG_MAXP: [u8; 4] = *b"maxp";

/// Typed structural font sanitization errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    EmptyInput,
    PayloadTooLarge(usize),
    TruncatedHeader,
    UnsupportedMagic([u8; 4]),
    InvalidTableCount(u16),
    TableOutOfBounds {
        tag: [u8; 4],
        offset: usize,
        length: usize,
    },
    DuplicateTable([u8; 4]),
    MissingRequiredTable([u8; 4]),
    InvalidHeadTable,
    InvalidHheaTable,
    InvalidMaxpTable,
    InvalidCollectionHeader,
    InvalidWoffHeader,
}

const INVALID_SFNT_TAG_STR: &str = "????";

#[inline]
fn format_sfnt_tag(tag: &[u8; 4]) -> &str {
    match std::str::from_utf8(tag) {
        Ok(s) => s,
        Err(_utf8_err) => INVALID_SFNT_TAG_STR,
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "empty font payload"),
            Self::PayloadTooLarge(n) => write!(f, "font payload exceeds limit ({n} bytes)"),
            Self::TruncatedHeader => write!(f, "truncated font header"),
            Self::UnsupportedMagic(m) => write!(f, "unsupported font signature {:02x?}", m),
            Self::InvalidTableCount(c) => write!(f, "invalid SFNT table count {c}"),
            Self::TableOutOfBounds {
                tag,
                offset,
                length,
            } => write!(
                f,
                "table {:?} out of bounds (offset={offset}, length={length})",
                format_sfnt_tag(tag)
            ),
            Self::DuplicateTable(tag) => {
                write!(f, "duplicate SFNT table {:?}", format_sfnt_tag(tag))
            }
            Self::MissingRequiredTable(tag) => {
                write!(f, "missing required SFNT table {:?}", format_sfnt_tag(tag))
            }
            Self::InvalidHeadTable => write!(f, "invalid OpenType head table"),
            Self::InvalidHheaTable => write!(f, "invalid OpenType hhea table"),
            Self::InvalidMaxpTable => write!(f, "invalid OpenType maxp table"),
            Self::InvalidCollectionHeader => write!(f, "invalid TrueType collection header"),
            Self::InvalidWoffHeader => write!(f, "invalid WOFF/WOFF2 container header"),
        }
    }
}

impl std::error::Error for Error {}

#[inline]
fn read_fourcc(data: &[u8], off: usize) -> Option<[u8; 4]> {
    let slice = data.get(off..off.checked_add(4)?)?;
    Some([slice[0], slice[1], slice[2], slice[3]])
}

#[inline]
fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let slice = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(read_fourcc(data, off)?))
}

#[inline]
fn is_sfnt_magic(magic: [u8; 4]) -> bool {
    matches!(
        magic,
        SFNT_TRUETYPE_MAGIC | SFNT_OTTO_MAGIC | SFNT_TRUE_MAGIC | SFNT_TYP1_MAGIC
    )
}

fn validate_head_table(table: &[u8]) -> Result<(), Error> {
    if table.len() < MIN_HEAD_TABLE_LEN {
        return Err(Error::InvalidHeadTable);
    }
    let magic = read_u32_be(table, 12).ok_or(Error::InvalidHeadTable)?;
    if magic != HEAD_MAGIC_NUMBER {
        return Err(Error::InvalidHeadTable);
    }
    let upem = read_u16_be(table, 18).ok_or(Error::InvalidHeadTable)?;
    if !(MIN_UNITS_PER_EM..=MAX_UNITS_PER_EM).contains(&upem) {
        return Err(Error::InvalidHeadTable);
    }
    let index_to_loc_format = read_u16_be(table, 50).ok_or(Error::InvalidHeadTable)?;
    if index_to_loc_format > 1 {
        return Err(Error::InvalidHeadTable);
    }
    Ok(())
}

fn validate_hhea_table(table: &[u8]) -> Result<(), Error> {
    if table.len() < MIN_HHEA_TABLE_LEN {
        return Err(Error::InvalidHheaTable);
    }
    let num_h_metrics = read_u16_be(table, 34).ok_or(Error::InvalidHheaTable)?;
    if num_h_metrics == 0 {
        return Err(Error::InvalidHheaTable);
    }
    Ok(())
}

fn validate_maxp_table(table: &[u8]) -> Result<(), Error> {
    if table.len() < MIN_MAXP_TABLE_LEN {
        return Err(Error::InvalidMaxpTable);
    }
    let num_glyphs = read_u16_be(table, 4).ok_or(Error::InvalidMaxpTable)?;
    if num_glyphs == 0 {
        return Err(Error::InvalidMaxpTable);
    }
    Ok(())
}

fn validate_sfnt_face(data: &[u8], face_offset: usize) -> Result<(), Error> {
    if face_offset
        .checked_add(12)
        .is_none_or(|end| end > data.len())
    {
        return Err(Error::TruncatedHeader);
    }
    let magic = read_fourcc(data, face_offset).ok_or(Error::TruncatedHeader)?;
    if !is_sfnt_magic(magic) {
        return Err(Error::UnsupportedMagic(magic));
    }
    let num_tables = read_u16_be(data, face_offset + 4).ok_or(Error::TruncatedHeader)?;
    if num_tables == 0 || (num_tables as usize) > MAX_SFNT_TABLES {
        return Err(Error::InvalidTableCount(num_tables));
    }
    let dir_bytes = (num_tables as usize)
        .checked_mul(16)
        .ok_or(Error::TruncatedHeader)?;
    let dir_start = face_offset + 12;
    let dir_end = dir_start
        .checked_add(dir_bytes)
        .ok_or(Error::TruncatedHeader)?;
    if dir_end > data.len() {
        return Err(Error::TruncatedHeader);
    }

    let mut seen_tags: Vec<[u8; 4]> = Vec::with_capacity(num_tables as usize);
    let mut head_slice: Option<&[u8]> = None;
    let mut hhea_slice: Option<&[u8]> = None;
    let mut maxp_slice: Option<&[u8]> = None;

    for i in 0..(num_tables as usize) {
        let rec = dir_start + i * 16;
        let tag = read_fourcc(data, rec).ok_or(Error::TruncatedHeader)?;
        if seen_tags.contains(&tag) {
            return Err(Error::DuplicateTable(tag));
        }
        seen_tags.push(tag);

        let offset = read_u32_be(data, rec + 8).ok_or(Error::TruncatedHeader)? as usize;
        let length = read_u32_be(data, rec + 12).ok_or(Error::TruncatedHeader)? as usize;
        let end = offset.checked_add(length).ok_or(Error::TableOutOfBounds {
            tag,
            offset,
            length,
        })?;
        if end > data.len() {
            return Err(Error::TableOutOfBounds {
                tag,
                offset,
                length,
            });
        }
        let table = &data[offset..end];
        if tag == TAG_HEAD {
            head_slice = Some(table);
        } else if tag == TAG_HHEA {
            hhea_slice = Some(table);
        } else if tag == TAG_MAXP {
            maxp_slice = Some(table);
        }
    }

    validate_head_table(head_slice.ok_or(Error::MissingRequiredTable(TAG_HEAD))?)?;
    validate_hhea_table(hhea_slice.ok_or(Error::MissingRequiredTable(TAG_HHEA))?)?;
    validate_maxp_table(maxp_slice.ok_or(Error::MissingRequiredTable(TAG_MAXP))?)?;
    Ok(())
}

fn validate_ttc_collection(data: &[u8]) -> Result<(), Error> {
    if data.len() < 12 {
        return Err(Error::InvalidCollectionHeader);
    }
    let num_fonts = read_u32_be(data, 8).ok_or(Error::InvalidCollectionHeader)? as usize;
    if num_fonts == 0 || num_fonts > MAX_TTC_FACES {
        return Err(Error::InvalidCollectionHeader);
    }
    let table_end = 12usize
        .checked_add(num_fonts.saturating_mul(4))
        .ok_or(Error::InvalidCollectionHeader)?;
    if table_end > data.len() {
        return Err(Error::InvalidCollectionHeader);
    }
    for i in 0..num_fonts {
        let face_off =
            read_u32_be(data, 12 + i * 4).ok_or(Error::InvalidCollectionHeader)? as usize;
        validate_sfnt_face(data, face_off)?;
    }
    Ok(())
}

fn validate_woff1(data: &[u8]) -> Result<(), Error> {
    if data.len() < 44 {
        return Err(Error::InvalidWoffHeader);
    }
    let flavor = read_fourcc(data, 4).ok_or(Error::InvalidWoffHeader)?;
    if !is_sfnt_magic(flavor) {
        return Err(Error::UnsupportedMagic(flavor));
    }
    let declared_len = read_u32_be(data, 8).ok_or(Error::InvalidWoffHeader)? as usize;
    if declared_len != data.len() {
        return Err(Error::InvalidWoffHeader);
    }
    let num_tables = read_u16_be(data, 12).ok_or(Error::InvalidWoffHeader)?;
    if num_tables == 0 || (num_tables as usize) > MAX_SFNT_TABLES {
        return Err(Error::InvalidTableCount(num_tables));
    }
    let total_sfnt = read_u32_be(data, 16).ok_or(Error::InvalidWoffHeader)? as usize;
    if total_sfnt == 0 || total_sfnt > MAX_FONT_BYTES {
        return Err(Error::InvalidWoffHeader);
    }
    let dir_end = 44usize
        .checked_add((num_tables as usize).saturating_mul(20))
        .ok_or(Error::InvalidWoffHeader)?;
    if dir_end > data.len() {
        return Err(Error::InvalidWoffHeader);
    }
    for i in 0..(num_tables as usize) {
        let rec = 44 + i * 20;
        let tag = read_fourcc(data, rec).ok_or(Error::InvalidWoffHeader)?;
        let offset = read_u32_be(data, rec + 4).ok_or(Error::InvalidWoffHeader)? as usize;
        let comp_len = read_u32_be(data, rec + 8).ok_or(Error::InvalidWoffHeader)? as usize;
        let orig_len = read_u32_be(data, rec + 12).ok_or(Error::InvalidWoffHeader)? as usize;
        if comp_len > orig_len || orig_len > MAX_FONT_BYTES {
            return Err(Error::InvalidWoffHeader);
        }
        let end = offset
            .checked_add(comp_len)
            .ok_or(Error::TableOutOfBounds {
                tag,
                offset,
                length: comp_len,
            })?;
        if end > data.len() {
            return Err(Error::TableOutOfBounds {
                tag,
                offset,
                length: comp_len,
            });
        }
    }
    Ok(())
}

fn validate_woff2(data: &[u8]) -> Result<(), Error> {
    if data.len() < 48 {
        return Err(Error::InvalidWoffHeader);
    }
    let flavor = read_fourcc(data, 4).ok_or(Error::InvalidWoffHeader)?;
    if !is_sfnt_magic(flavor) && flavor != TTC_MAGIC {
        return Err(Error::UnsupportedMagic(flavor));
    }
    let declared_len = read_u32_be(data, 8).ok_or(Error::InvalidWoffHeader)? as usize;
    if declared_len != data.len() {
        return Err(Error::InvalidWoffHeader);
    }
    let num_tables = read_u16_be(data, 12).ok_or(Error::InvalidWoffHeader)?;
    if num_tables == 0 || (num_tables as usize) > MAX_SFNT_TABLES {
        return Err(Error::InvalidTableCount(num_tables));
    }
    let total_sfnt = read_u32_be(data, 16).ok_or(Error::InvalidWoffHeader)? as usize;
    let total_compressed = read_u32_be(data, 20).ok_or(Error::InvalidWoffHeader)? as usize;
    if total_sfnt == 0 || total_sfnt > MAX_FONT_BYTES || total_compressed > data.len() {
        return Err(Error::InvalidWoffHeader);
    }
    Ok(())
}

/// Validates an untrusted OpenType/TrueType/TTC/WOFF/WOFF2 font payload structurally.
pub fn process(data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.is_empty() {
        return Err(Error::EmptyInput);
    }
    if data.len() > MAX_FONT_BYTES {
        return Err(Error::PayloadTooLarge(data.len()));
    }
    if data.len() < 4 {
        return Err(Error::TruncatedHeader);
    }
    let magic = read_fourcc(data, 0).ok_or(Error::TruncatedHeader)?;
    if is_sfnt_magic(magic) {
        validate_sfnt_face(data, 0)?;
    } else if magic == TTC_MAGIC {
        validate_ttc_collection(data)?;
    } else if magic == WOFF1_MAGIC {
        validate_woff1(data)?;
    } else if magic == WOFF2_MAGIC {
        validate_woff2(data)?;
    } else {
        return Err(Error::UnsupportedMagic(magic));
    }
    Ok(data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_valid_sfnt(upem: u16, num_glyphs: u16) -> Vec<u8> {
        let mut head = vec![0u8; MIN_HEAD_TABLE_LEN];
        head[12..16].copy_from_slice(&HEAD_MAGIC_NUMBER.to_be_bytes());
        head[18..20].copy_from_slice(&upem.to_be_bytes());
        head[50..52].copy_from_slice(&0u16.to_be_bytes());

        let mut hhea = vec![0u8; MIN_HHEA_TABLE_LEN];
        hhea[34..36].copy_from_slice(&1u16.to_be_bytes());

        let mut maxp = vec![0u8; MIN_MAXP_TABLE_LEN];
        maxp[4..6].copy_from_slice(&num_glyphs.to_be_bytes());

        let tables: [([u8; 4], &[u8]); 3] =
            [(TAG_HEAD, &head), (TAG_HHEA, &hhea), (TAG_MAXP, &maxp)];
        let header_len = 12 + tables.len() * 16;
        let mut out = Vec::new();
        out.extend_from_slice(&SFNT_TRUETYPE_MAGIC);
        out.extend_from_slice(&(tables.len() as u16).to_be_bytes());
        out.extend_from_slice(&[0u8; 6]);

        let mut cur_off = header_len;
        for (tag, bytes) in tables {
            out.extend_from_slice(&tag);
            out.extend_from_slice(&0u32.to_be_bytes());
            out.extend_from_slice(&(cur_off as u32).to_be_bytes());
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            cur_off += (bytes.len() + 3) & !3;
        }
        for (_, bytes) in tables {
            out.extend_from_slice(bytes);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        }
        out
    }

    #[test]
    fn accepts_valid_minimal_sfnt_and_system_dejavu() {
        let minimal = build_minimal_valid_sfnt(2048, 128);
        assert_eq!(process(&minimal).unwrap(), minimal);

        let dejavu_path = std::path::Path::new("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf");
        if dejavu_path.is_file() {
            let bytes = std::fs::read(dejavu_path).expect("failed to read DejaVuSans.ttf");
            let sanitized =
                process(&bytes).expect("DejaVuSans.ttf must pass structural validation");
            assert_eq!(sanitized.len(), bytes.len());
        }
    }

    #[test]
    fn rejects_empty_garbage_truncated_and_invalid_tables() {
        assert_eq!(process(&[]), Err(Error::EmptyInput));
        assert_eq!(
            process(b"NOPE12345678"),
            Err(Error::UnsupportedMagic(*b"NOPE"))
        );

        let bad_upem = build_minimal_valid_sfnt(0, 128);
        assert_eq!(process(&bad_upem), Err(Error::InvalidHeadTable));

        let zero_glyphs = build_minimal_valid_sfnt(2048, 0);
        assert_eq!(process(&zero_glyphs), Err(Error::InvalidMaxpTable));

        let mut truncated = build_minimal_valid_sfnt(2048, 128);
        truncated.truncate(truncated.len() - 4);
        assert!(matches!(
            process(&truncated),
            Err(Error::TableOutOfBounds { .. })
        ));
    }
}
