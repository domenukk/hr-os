//! zlib bare-metal stubs for HR-OS.
//!
//! Provides deflate/inflate symbols needed by Servo's compression pipeline.
//! Inflate (decompression) is implemented using miniz_oxide's streaming
//! decompressor. Deflate (compression) stubs return Z_STREAM_ERROR since
//! compression is not needed for booting.

use miniz_oxide::inflate::{
    core::{decompress, inflate_flags, DecompressorOxide},
    TINFLStatus,
};

// ==========================================================================
// zlib constants
// ==========================================================================

pub const Z_OK: i32 = 0;
pub const Z_STREAM_END: i32 = 1;
pub const Z_STREAM_ERROR: i32 = -2;
pub const Z_DATA_ERROR: i32 = -3;
pub const Z_BUF_ERROR: i32 = -5;

pub const Z_NO_FLUSH: i32 = 0;
pub const Z_FINISH: i32 = 4;

/// Size of the output dictionary buffer (32 KB as required by DEFLATE).
const LZ_DICT_SIZE: usize = miniz_oxide::inflate::core::TINFL_LZ_DICT_SIZE;

// ==========================================================================
// z_stream C struct layout (64-bit)
// ==========================================================================

/// Mirrors the C `z_stream` struct. We access fields via raw pointer offsets.
/// Layout (x86-64, LP64):
///   offset  0: next_in   (*mut u8)
///   offset  8: avail_in  (u32)
///   offset 16: total_in  (u64)
///   offset 24: next_out  (*mut u8)
///   offset 32: avail_out (u32)
///   offset 40: total_out (u64)
///   offset 48: msg       (*const u8)
///   offset 56: state     (*mut u8) — we store our InflateState here
///   offset 64: zalloc
///   offset 72: zfree
///   offset 80: opaque
///   offset 88: data_type (i32)
///   offset 92: adler     (u64)
///  offset 100: reserved  (u64)
#[inline(always)]
unsafe fn strm_next_in(strm: *mut u8) -> *mut u8 {
    *(strm as *const *mut u8)
}
#[inline(always)]
unsafe fn strm_set_next_in(strm: *mut u8, val: *mut u8) {
    *(strm as *mut *mut u8) = val;
}
#[inline(always)]
unsafe fn strm_avail_in(strm: *mut u8) -> u32 {
    *(strm.add(8) as *const u32)
}
#[inline(always)]
unsafe fn strm_set_avail_in(strm: *mut u8, val: u32) {
    *(strm.add(8) as *mut u32) = val;
}
#[inline(always)]
unsafe fn strm_set_total_in(strm: *mut u8, val: u64) {
    *(strm.add(16) as *mut u64) = val;
}
#[inline(always)]
unsafe fn strm_total_in(strm: *mut u8) -> u64 {
    *(strm.add(16) as *const u64)
}
#[inline(always)]
unsafe fn strm_next_out(strm: *mut u8) -> *mut u8 {
    *(strm.add(24) as *const *mut u8)
}
#[inline(always)]
unsafe fn strm_set_next_out(strm: *mut u8, val: *mut u8) {
    *(strm.add(24) as *mut *mut u8) = val;
}
#[inline(always)]
unsafe fn strm_avail_out(strm: *mut u8) -> u32 {
    *(strm.add(32) as *const u32)
}
#[inline(always)]
unsafe fn strm_set_avail_out(strm: *mut u8, val: u32) {
    *(strm.add(32) as *mut u32) = val;
}
#[inline(always)]
unsafe fn strm_set_total_out(strm: *mut u8, val: u64) {
    *(strm.add(40) as *mut u64) = val;
}
#[inline(always)]
unsafe fn strm_total_out(strm: *mut u8) -> u64 {
    *(strm.add(40) as *const u64)
}
#[inline(always)]
unsafe fn strm_state(strm: *mut u8) -> *mut u8 {
    *(strm.add(56) as *const *mut u8)
}
#[inline(always)]
unsafe fn strm_set_state(strm: *mut u8, val: *mut u8) {
    *(strm.add(56) as *mut *mut u8) = val;
}

// ==========================================================================
// Our per-stream inflate state (heap-allocated via bump_alloc)
// ==========================================================================

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum WrapperMode {
    Raw,
    Zlib,
    Gzip,
    AutoDetect,
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum GzipPhase {
    NotGzip,
    AutoProbe,
    FixedHeader,
    ExtraLen,
    ExtraBody,
    ZeroName,
    ZeroComment,
    HeaderCrc,
    DeflateBody,
    Trailer,
}

const GZIP_FLG_FHCRC: u8 = 0x02;
const GZIP_FLG_FEXTRA: u8 = 0x04;
const GZIP_FLG_FNAME: u8 = 0x08;
const GZIP_FLG_FCOMMENT: u8 = 0x10;
const GZIP_FLG_RESERVED: u8 = 0xE0;

const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;

const fn build_crc32_slice8_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32_IEEE_POLY & mask);
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut lane = 1usize;
    while lane < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[lane - 1][j];
            tables[lane][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        lane += 1;
    }
    tables
}

static CRC32_SLICE8: [[u32; 256]; 8] = build_crc32_slice8_tables();

/// Slicing-by-8 IEEE 802.3 CRC-32 accumulator update over inverted running state `crc`.
#[inline]
pub fn crc32_slice8_update(mut crc: u32, bytes: &[u8]) -> u32 {
    let mut i = 0usize;
    while i + 8 <= bytes.len() {
        let w0 = u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) ^ crc;
        let w1 = u32::from_le_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]]);
        crc = CRC32_SLICE8[7][(w0 & 0xFF) as usize]
            ^ CRC32_SLICE8[6][((w0 >> 8) & 0xFF) as usize]
            ^ CRC32_SLICE8[5][((w0 >> 16) & 0xFF) as usize]
            ^ CRC32_SLICE8[4][(w0 >> 24) as usize]
            ^ CRC32_SLICE8[3][(w1 & 0xFF) as usize]
            ^ CRC32_SLICE8[2][((w1 >> 8) & 0xFF) as usize]
            ^ CRC32_SLICE8[1][((w1 >> 16) & 0xFF) as usize]
            ^ CRC32_SLICE8[0][(w1 >> 24) as usize];
        i += 8;
    }
    while i < bytes.len() {
        let idx = ((crc ^ u32::from(bytes[i])) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_SLICE8[0][idx];
        i += 1;
    }
    crc
}

/// Computes IEEE 802.3 CRC-32 over `data` using slicing-by-8 lookup tables.
#[inline]
pub fn crc32_ieee_fast(data: &[u8]) -> u32 {
    !crc32_slice8_update(!0u32, data)
}

#[inline]
fn crc32_update(crc: u32, bytes: &[u8]) -> u32 {
    crc32_slice8_update(crc, bytes)
}

/// Internal inflate state stored in `z_stream.state` (allocated via `bump_alloc`, freed in `inflateEnd`).
#[repr(C)]
struct InflateState {
    decomp: DecompressorOxide,
    dict: [u8; LZ_DICT_SIZE],
    dict_ofs: usize,
    pending_ofs: usize,
    pending_len: usize,
    flags: u32,
    init_mode: WrapperMode,
    gz_phase: GzipPhase,
    gz_flg: u8,
    gz_pos: u8,
    gz_extra_rem: u16,
    gz_scratch: [u8; 10],
    gz_hdr_crc_inv: u32,
    gz_crc_inv: u32,
    gz_isize: u32,
    decomp_done: bool,
    finished: bool,
}

fn next_gzip_header_phase(flg: u8, after: GzipPhase) -> GzipPhase {
    if matches!(after, GzipPhase::FixedHeader) && (flg & GZIP_FLG_FEXTRA) != 0 {
        return GzipPhase::ExtraLen;
    }
    if matches!(after, GzipPhase::FixedHeader | GzipPhase::ExtraBody) && (flg & GZIP_FLG_FNAME) != 0
    {
        return GzipPhase::ZeroName;
    }
    if matches!(
        after,
        GzipPhase::FixedHeader | GzipPhase::ExtraBody | GzipPhase::ZeroName
    ) && (flg & GZIP_FLG_FCOMMENT) != 0
    {
        return GzipPhase::ZeroComment;
    }
    if !matches!(after, GzipPhase::HeaderCrc) && (flg & GZIP_FLG_FHCRC) != 0 {
        return GzipPhase::HeaderCrc;
    }
    GzipPhase::DeflateBody
}

fn reset_wrapper_state(state: &mut InflateState, mode: WrapperMode) {
    state.init_mode = mode;
    state.gz_flg = 0;
    state.gz_pos = 0;
    state.gz_extra_rem = 0;
    state.gz_scratch = [0u8; 10];
    state.gz_hdr_crc_inv = !0u32;
    state.gz_crc_inv = !0u32;
    state.gz_isize = 0;
    let base = inflate_flags::TINFL_FLAG_HAS_MORE_INPUT;
    match mode {
        WrapperMode::Raw => {
            state.flags = base;
            state.gz_phase = GzipPhase::NotGzip;
        }
        WrapperMode::Zlib => {
            state.flags = base
                | inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
                | inflate_flags::TINFL_FLAG_COMPUTE_ADLER32;
            state.gz_phase = GzipPhase::NotGzip;
        }
        WrapperMode::Gzip => {
            state.flags = base;
            state.gz_phase = GzipPhase::FixedHeader;
        }
        WrapperMode::AutoDetect => {
            state.flags = base;
            state.gz_phase = GzipPhase::AutoProbe;
        }
    }
}

fn classify_window_bits(window_bits: i32) -> Option<WrapperMode> {
    match window_bits {
        -15..=-8 => Some(WrapperMode::Raw),
        0 | 8..=15 => Some(WrapperMode::Zlib),
        16..=31 => Some(WrapperMode::Gzip),
        32..=47 => Some(WrapperMode::AutoDetect),
        _ => None,
    }
}

/// Advances the RFC 1952 gzip header parser over `input`, returning `Ok(consumed)` or `Err(Z_DATA_ERROR)`.
fn consume_gzip_header(state: &mut InflateState, input: &[u8]) -> Result<usize, i32> {
    let mut pos = 0usize;
    while pos < input.len() {
        match state.gz_phase {
            GzipPhase::NotGzip | GzipPhase::DeflateBody | GzipPhase::Trailer => break,
            GzipPhase::AutoProbe => {
                if input[pos] == 0x1f {
                    state.gz_scratch[0] = 0x1f;
                    state.gz_pos = 1;
                    state.gz_phase = GzipPhase::FixedHeader;
                    pos += 1;
                } else {
                    state.flags = inflate_flags::TINFL_FLAG_HAS_MORE_INPUT
                        | inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER
                        | inflate_flags::TINFL_FLAG_COMPUTE_ADLER32;
                    state.gz_phase = GzipPhase::NotGzip;
                    break;
                }
            }
            GzipPhase::FixedHeader => {
                let idx = state.gz_pos as usize;
                state.gz_scratch[idx] = input[pos];
                pos += 1;
                state.gz_pos += 1;
                if state.gz_pos == 10 {
                    let hdr = &state.gz_scratch;
                    if hdr[0] != 0x1f
                        || hdr[1] != 0x8b
                        || hdr[2] != 0x08
                        || (hdr[3] & GZIP_FLG_RESERVED) != 0
                    {
                        return Err(Z_DATA_ERROR);
                    }
                    state.gz_hdr_crc_inv = crc32_update(state.gz_hdr_crc_inv, &state.gz_scratch);
                    state.gz_flg = state.gz_scratch[3];
                    state.gz_pos = 0;
                    state.gz_phase = next_gzip_header_phase(state.gz_flg, GzipPhase::FixedHeader);
                }
            }
            GzipPhase::ExtraLen => {
                state.gz_scratch[state.gz_pos as usize] = input[pos];
                pos += 1;
                state.gz_pos += 1;
                if state.gz_pos == 2 {
                    state.gz_hdr_crc_inv =
                        crc32_update(state.gz_hdr_crc_inv, &state.gz_scratch[..2]);
                    state.gz_extra_rem =
                        u16::from_le_bytes([state.gz_scratch[0], state.gz_scratch[1]]);
                    state.gz_pos = 0;
                    state.gz_phase = if state.gz_extra_rem == 0 {
                        next_gzip_header_phase(state.gz_flg, GzipPhase::ExtraBody)
                    } else {
                        GzipPhase::ExtraBody
                    };
                }
            }
            GzipPhase::ExtraBody => {
                let skip = (input.len() - pos).min(state.gz_extra_rem as usize);
                state.gz_hdr_crc_inv = crc32_update(state.gz_hdr_crc_inv, &input[pos..pos + skip]);
                pos += skip;
                state.gz_extra_rem -= skip as u16;
                if state.gz_extra_rem == 0 {
                    state.gz_phase = next_gzip_header_phase(state.gz_flg, GzipPhase::ExtraBody);
                }
            }
            GzipPhase::ZeroName => {
                let b = input[pos];
                state.gz_hdr_crc_inv = crc32_update(state.gz_hdr_crc_inv, &[b]);
                pos += 1;
                if b == 0 {
                    state.gz_phase = next_gzip_header_phase(state.gz_flg, GzipPhase::ZeroName);
                }
            }
            GzipPhase::ZeroComment => {
                let b = input[pos];
                state.gz_hdr_crc_inv = crc32_update(state.gz_hdr_crc_inv, &[b]);
                pos += 1;
                if b == 0 {
                    state.gz_phase = next_gzip_header_phase(state.gz_flg, GzipPhase::ZeroComment);
                }
            }
            GzipPhase::HeaderCrc => {
                state.gz_scratch[state.gz_pos as usize] = input[pos];
                pos += 1;
                state.gz_pos += 1;
                if state.gz_pos == 2 {
                    // RFC 1952 §2.3.1.2: verify low 16 bits of header CRC32 (`FHCRC`).
                    let expected_crc16 =
                        u16::from_le_bytes([state.gz_scratch[0], state.gz_scratch[1]]);
                    let actual_crc16 = ((!state.gz_hdr_crc_inv) & 0xFFFF) as u16;
                    if expected_crc16 != actual_crc16 {
                        return Err(Z_DATA_ERROR);
                    }
                    state.gz_pos = 0;
                    state.gz_phase = GzipPhase::DeflateBody;
                }
            }
        }
    }
    Ok(pos)
}

/// Consumes and verifies the 8-byte RFC 1952 gzip trailer (`CRC32_LE || ISIZE_LE`).
fn consume_gzip_trailer(state: &mut InflateState, input: &[u8]) -> Result<(usize, bool), i32> {
    let need = (8usize).saturating_sub(state.gz_pos as usize);
    let take = need.min(input.len());
    let start = state.gz_pos as usize;
    state.gz_scratch[start..start + take].copy_from_slice(&input[..take]);
    state.gz_pos += take as u8;
    if state.gz_pos < 8 {
        return Ok((take, false));
    }
    let expected_crc = u32::from_le_bytes([
        state.gz_scratch[0],
        state.gz_scratch[1],
        state.gz_scratch[2],
        state.gz_scratch[3],
    ]);
    let expected_isize = u32::from_le_bytes([
        state.gz_scratch[4],
        state.gz_scratch[5],
        state.gz_scratch[6],
        state.gz_scratch[7],
    ]);
    let actual_crc = !state.gz_crc_inv;
    if actual_crc != expected_crc || state.gz_isize != expected_isize {
        return Err(Z_DATA_ERROR);
    }
    Ok((take, true))
}

// ==========================================================================
// Deflate (compression) — stubs (not implemented)
// ==========================================================================

/// deflate — compress data. Returns Z_STREAM_ERROR (no compression support).
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn deflate(_strm: *mut u8, _flush: i32) -> i32 {
    Z_STREAM_ERROR
}

/// deflateEnd — clean up a deflate stream.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), export_name = "deflateEnd")]
pub unsafe extern "C" fn c_abi_deflate_end(_strm: *mut u8) -> i32 {
    Z_OK
}

/// deflateInit2_ — initialize a deflate stream with parameters.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "deflateInit2_")]
pub unsafe extern "C" fn c_abi_deflate_init2(
    _strm: *mut u8,
    _level: i32,
    _method: i32,
    _window_bits: i32,
    _mem_level: i32,
    _strategy: i32,
    _version: *const u8,
    _stream_size: i32,
) -> i32 {
    crate::serial_log(b"deflateInit2_ (stub) -> Z_STREAM_ERROR");
    Z_STREAM_ERROR
}

// ==========================================================================
// Inflate (decompression) — real implementation via miniz_oxide
// ==========================================================================

unsafe fn inflate_init_common(strm: *mut u8, window_bits: i32) -> i32 {
    if strm.is_null() {
        return Z_STREAM_ERROR;
    }
    let Some(mode) = classify_window_bits(window_bits) else {
        return Z_STREAM_ERROR;
    };

    let state_size = core::mem::size_of::<InflateState>();
    let state_align = core::mem::align_of::<InflateState>();
    let ptr = crate::memory::bump_alloc(state_size, state_align.max(16));
    if ptr.is_null() {
        crate::serial_log(b"[zlib] inflate init: OOM for InflateState");
        return Z_STREAM_ERROR;
    }

    let state = ptr as *mut InflateState;
    core::ptr::write_bytes(state, 0, 1);
    core::ptr::write(&mut (*state).decomp, DecompressorOxide::new());
    (*state).dict_ofs = 0;
    (*state).pending_ofs = 0;
    (*state).pending_len = 0;
    (*state).decomp_done = false;
    (*state).finished = false;
    reset_wrapper_state(&mut *state, mode);

    strm_set_state(strm, ptr);
    strm_set_total_in(strm, 0);
    strm_set_total_out(strm, 0);

    crate::serial_log(b"[zlib] inflateInit OK");
    Z_OK
}

/// inflateInit_ — initialize an inflate stream (default window bits = 15).
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "inflateInit_")]
pub unsafe extern "C" fn c_abi_inflate_init(
    strm: *mut u8,
    _version: *const u8,
    _stream_size: i32,
) -> i32 {
    inflate_init_common(strm, 15)
}

/// inflateInit2_ — initialize an inflate stream with window bits.
///
/// # Safety
/// Non-null input and output pointers must reference valid, appropriately sized C-ABI memory.
#[cfg_attr(not(test), export_name = "inflateInit2_")]
pub unsafe extern "C" fn c_abi_inflate_init2(
    strm: *mut u8,
    window_bits: i32,
    _version: *const u8,
    _stream_size: i32,
) -> i32 {
    inflate_init_common(strm, window_bits)
}

/// inflate — decompress data using streaming miniz_oxide decompressor.
///
/// Reads from strm->next_in/avail_in, writes to strm->next_out/avail_out.
/// Returns Z_OK, Z_STREAM_END, Z_BUF_ERROR, Z_DATA_ERROR, or Z_STREAM_ERROR.
///
/// # Safety
/// Any non-null mutable pointer argument must reference valid, writable C-ABI memory for the requested operation.
#[cfg_attr(not(test), no_mangle)]
pub unsafe extern "C" fn inflate(strm: *mut u8, flush: i32) -> i32 {
    if strm.is_null() {
        return Z_STREAM_ERROR;
    }
    let state_ptr = strm_state(strm);
    if state_ptr.is_null() {
        return Z_STREAM_ERROR;
    }
    let state = &mut *(state_ptr as *mut InflateState);

    if state.finished {
        return Z_STREAM_END;
    }

    let avail_in = strm_avail_in(strm) as usize;
    let avail_out = strm_avail_out(strm) as usize;
    let next_in = strm_next_in(strm);
    let next_out = strm_next_out(strm);

    if next_in.is_null() && avail_in > 0 {
        return Z_STREAM_ERROR;
    }
    if next_out.is_null() && avail_out > 0 {
        return Z_STREAM_ERROR;
    }

    // Build input slice
    let in_buf = if avail_in > 0 && !next_in.is_null() {
        core::slice::from_raw_parts(next_in, avail_in)
    } else {
        &[]
    };

    // Determine decompress flags for this call
    let mut flags = state.flags;
    if flush == Z_FINISH {
        // No more input after this
        flags &= !inflate_flags::TINFL_FLAG_HAS_MORE_INPUT;
    }

    // Track how much input/output we've consumed/produced this call
    let mut total_in_consumed: usize = 0;
    let mut total_out_produced: usize = 0;

    // Parse RFC 1952 gzip header (or auto-detect zlib vs gzip) before feeding DEFLATE bytes.
    if !matches!(
        state.gz_phase,
        GzipPhase::NotGzip | GzipPhase::DeflateBody | GzipPhase::Trailer
    ) {
        match consume_gzip_header(state, in_buf) {
            Ok(consumed) => total_in_consumed += consumed,
            Err(err) => return err,
        }
        // Recompute flags in case AutoProbe switched to Zlib mode.
        flags = state.flags;
        if flush == Z_FINISH {
            flags &= !inflate_flags::TINFL_FLAG_HAS_MORE_INPUT;
        }
        if !matches!(state.gz_phase, GzipPhase::NotGzip | GzipPhase::DeflateBody) {
            strm_set_next_in(strm, next_in.add(total_in_consumed));
            strm_set_avail_in(strm, (avail_in - total_in_consumed) as u32);
            strm_set_total_in(strm, strm_total_in(strm) + total_in_consumed as u64);
            return if flush == Z_FINISH {
                Z_DATA_ERROR
            } else if total_in_consumed == 0 {
                Z_BUF_ERROR
            } else {
                Z_OK
            };
        }
    }

    let mut status = if state.decomp_done && !matches!(state.gz_phase, GzipPhase::Trailer) {
        TINFLStatus::Done
    } else {
        TINFLStatus::NeedsMoreInput
    };

    // Decompress loop: first drain any pending dictionary bytes, then decompress further
    while total_out_produced < avail_out {
        if state.pending_len > 0 {
            let drain_len = state.pending_len.min(avail_out - total_out_produced);
            core::ptr::copy_nonoverlapping(
                state.dict.as_ptr().add(state.pending_ofs),
                next_out.add(total_out_produced),
                drain_len,
            );
            state.pending_ofs += drain_len;
            state.pending_len -= drain_len;
            total_out_produced += drain_len;

            if state.pending_len > 0 {
                status = TINFLStatus::HasMoreOutput;
                break;
            }
            if state.decomp_done {
                break;
            }
            continue;
        }

        if state.decomp_done {
            break;
        }

        let in_remaining = &in_buf[total_in_consumed..];
        let (tinfl_status, in_consumed, out_produced) = decompress(
            &mut state.decomp,
            in_remaining,
            &mut state.dict,
            state.dict_ofs,
            flags,
        );

        status = tinfl_status;
        if out_produced > 0 && matches!(state.gz_phase, GzipPhase::DeflateBody) {
            state.gz_crc_inv = crc32_update(
                state.gz_crc_inv,
                &state.dict[state.dict_ofs..state.dict_ofs + out_produced],
            );
            state.gz_isize = state.gz_isize.wrapping_add(out_produced as u32);
        }

        let copy_len = out_produced.min(avail_out - total_out_produced);
        if copy_len > 0 {
            core::ptr::copy_nonoverlapping(
                state.dict.as_ptr().add(state.dict_ofs),
                next_out.add(total_out_produced),
                copy_len,
            );
        }
        if out_produced > copy_len {
            state.pending_ofs = state.dict_ofs + copy_len;
            state.pending_len = out_produced - copy_len;
        }

        total_in_consumed += in_consumed;
        total_out_produced += copy_len;
        state.dict_ofs = (state.dict_ofs + out_produced) & (LZ_DICT_SIZE - 1);

        match status {
            TINFLStatus::Done => {
                state.decomp_done = true;
                if matches!(state.gz_phase, GzipPhase::DeflateBody) {
                    state.gz_phase = GzipPhase::Trailer;
                    state.gz_pos = 0;
                }
                if state.pending_len > 0 {
                    status = TINFLStatus::HasMoreOutput;
                }
                break;
            }
            TINFLStatus::NeedsMoreInput => break,
            TINFLStatus::HasMoreOutput => {
                if total_out_produced >= avail_out {
                    break;
                }
            }
            TINFLStatus::Failed
            | TINFLStatus::FailedCannotMakeProgress
            | TINFLStatus::Adler32Mismatch
            | TINFLStatus::BadParam
            | _ => break,
        }
    }

    if state.pending_len == 0 && state.decomp_done {
        if matches!(state.gz_phase, GzipPhase::Trailer) {
            match consume_gzip_trailer(state, &in_buf[total_in_consumed..]) {
                Ok((t_consumed, trailer_done)) => {
                    total_in_consumed += t_consumed;
                    if trailer_done {
                        state.finished = true;
                        status = TINFLStatus::Done;
                    } else if flush == Z_FINISH {
                        status = TINFLStatus::Failed;
                    } else {
                        status = TINFLStatus::NeedsMoreInput;
                    }
                }
                Err(z_err) => {
                    status = if z_err == Z_STREAM_ERROR {
                        TINFLStatus::BadParam
                    } else {
                        TINFLStatus::Failed
                    };
                }
            }
        } else {
            state.finished = true;
            status = TINFLStatus::Done;
        }
    }

    // Update z_stream fields
    strm_set_next_in(strm, next_in.add(total_in_consumed));
    strm_set_avail_in(strm, (avail_in - total_in_consumed) as u32);
    strm_set_total_in(strm, strm_total_in(strm) + total_in_consumed as u64);

    strm_set_next_out(strm, next_out.add(total_out_produced));
    strm_set_avail_out(strm, (avail_out - total_out_produced) as u32);
    strm_set_total_out(strm, strm_total_out(strm) + total_out_produced as u64);

    // Map miniz_oxide status to zlib return code
    match status {
        TINFLStatus::Done => Z_STREAM_END,
        TINFLStatus::NeedsMoreInput => {
            if total_in_consumed == 0 && total_out_produced == 0 {
                Z_BUF_ERROR
            } else {
                Z_OK
            }
        }
        TINFLStatus::HasMoreOutput => Z_OK,
        TINFLStatus::Failed
        | TINFLStatus::FailedCannotMakeProgress
        | TINFLStatus::Adler32Mismatch => Z_DATA_ERROR,
        TINFLStatus::BadParam => Z_STREAM_ERROR,
        _ => Z_DATA_ERROR,
    }
}

/// Frees the per-stream `InflateState` back to the segregated heap freelist and clears `z_stream.state`.
///
/// # Safety
/// `strm`, when non-null, must point to an initialized `z_stream`.
#[cfg_attr(not(test), export_name = "inflateEnd")]
pub unsafe extern "C" fn c_abi_inflate_end(strm: *mut u8) -> i32 {
    if !strm.is_null() {
        let state_ptr = strm_state(strm);
        if !state_ptr.is_null() {
            strm_set_state(strm, core::ptr::null_mut());
            crate::memory::free(state_ptr);
        }
    }
    Z_OK
}

/// Resets an inflate stream (including RFC 1952 gzip state) for reuse.
///
/// # Safety
/// `strm`, when non-null, must point to an initialized `z_stream`.
#[cfg_attr(not(test), export_name = "inflateReset")]
pub unsafe extern "C" fn c_abi_inflate_reset(strm: *mut u8) -> i32 {
    if strm.is_null() {
        return Z_STREAM_ERROR;
    }
    let state_ptr = strm_state(strm);
    if state_ptr.is_null() {
        return Z_STREAM_ERROR;
    }
    let state = &mut *(state_ptr as *mut InflateState);

    let mode = state.init_mode;
    state.decomp.init();
    state.dict_ofs = 0;
    state.pending_ofs = 0;
    state.pending_len = 0;
    state.decomp_done = false;
    state.finished = false;
    reset_wrapper_state(state, mode);

    strm_set_total_in(strm, 0);
    strm_set_total_out(strm, 0);

    Z_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zlib_inflate_small_avail_out_chunk_drain_loses_zero_bytes() {
        let _guard = crate::test_mocks::lock_test();
        // Build a raw DEFLATE stored block containing 512 deterministic bytes
        let mut expected = [0u8; 512];
        for (i, b) in expected.iter_mut().enumerate() {
            *b = ((i * 37 + 13) & 0xFF) as u8;
        }
        let len_u16 = expected.len() as u16;
        let nlen_u16 = !len_u16;
        let mut deflate_stream = [0u8; 5 + 512];
        deflate_stream[0] = 0x01; // BFINAL=1, BTYPE=00 (stored)
        deflate_stream[1..3].copy_from_slice(&len_u16.to_le_bytes());
        deflate_stream[3..5].copy_from_slice(&nlen_u16.to_le_bytes());
        deflate_stream[5..].copy_from_slice(&expected);

        unsafe {
            let mut zstream = [0u8; 128];
            let strm = zstream.as_mut_ptr();
            assert_eq!(c_abi_inflate_init2(strm, -15, core::ptr::null(), 112), Z_OK);

            strm_set_next_in(strm, deflate_stream.as_mut_ptr());
            strm_set_avail_in(strm, deflate_stream.len() as u32);

            let mut actual = [0u8; 512];
            let mut out_pos = 0usize;
            loop {
                // Feed tiny 7-byte avail_out chunks so out_produced >> avail_out!
                let chunk_cap = 7usize.min(actual.len() - out_pos).max(1);
                let mut chunk = [0u8; 7];
                strm_set_next_out(strm, chunk.as_mut_ptr());
                strm_set_avail_out(strm, chunk_cap as u32);

                let rc = inflate(strm, Z_NO_FLUSH);
                let written = chunk_cap - (strm_avail_out(strm) as usize);
                actual[out_pos..out_pos + written].copy_from_slice(&chunk[..written]);
                out_pos += written;

                if rc == Z_STREAM_END {
                    break;
                }
                assert_eq!(rc, Z_OK);
            }

            assert_eq!(out_pos, expected.len());
            assert_eq!(strm_total_out(strm), expected.len() as u64);
            assert_eq!(actual, expected);
            assert_eq!(c_abi_inflate_end(strm), Z_OK);
        }
    }
}
