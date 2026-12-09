//! `#![no_std]` BMP, PNG, data-URI, and HTTP-fetched image decoders (heap-buffered, zero 64 KiB
//! stack allocations, strict dimension & overflow bounds).

extern crate alloc;

extern "C" {
    pub fn hr_http_fetch(
        url_ptr: *const u8,
        url_len: usize,
        out_buf: *mut u8,
        out_buf_max: usize,
    ) -> usize;
    fn uncompress(dest: *mut u8, dest_len: *mut u64, source: *const u8, source_len: u64) -> i32;
}

unsafe fn put_pixel_surface(
    fb_ptr: *mut u8,
    fb_pitch: u32,
    fb_w: u32,
    fb_h: u32,
    x: u32,
    y: u32,
    color: u32,
) {
    if x >= fb_w || y >= fb_h || fb_ptr.is_null() {
        return;
    }
    let Some(offset) = (y as usize)
        .checked_mul(fb_pitch as usize)
        .and_then(|r| r.checked_add((x as usize).checked_mul(4)?))
    else {
        return;
    };
    let ptr = fb_ptr.add(offset) as *mut u32;
    core::ptr::write_volatile(ptr, color);
}

/// Maximum BMP image width or height accepted by `hr_image_decode_bmp`.
pub const MAX_BMP_DIMENSION: usize = 8192;
const BMP_FILE_HEADER_SIZE: usize = 14;
const BMP_MIN_DIB_HEADER_SIZE: u32 = 40;
const BMP_MIN_TOTAL_HEADER_SIZE: usize = 54;

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[no_mangle]
pub unsafe extern "C" fn hr_image_decode_bmp(
    src_ptr: *const u8,
    src_len: usize,
    out_w: *mut u32,
    out_h: *mut u32,
    out_rgba_ptr: *mut *mut u32,
) -> i32 {
    if src_ptr.is_null()
        || src_len < BMP_MIN_TOTAL_HEADER_SIZE
        || out_w.is_null()
        || out_h.is_null()
        || out_rgba_ptr.is_null()
    {
        return -1;
    }
    if *src_ptr != b'B' || *src_ptr.add(1) != b'M' {
        return -1;
    }
    let data_offset = core::ptr::read_unaligned(src_ptr.add(10) as *const u32) as usize;
    let header_size = core::ptr::read_unaligned(src_ptr.add(14) as *const u32);
    if header_size < BMP_MIN_DIB_HEADER_SIZE
        || data_offset < BMP_FILE_HEADER_SIZE
        || data_offset >= src_len
    {
        return -1;
    }
    let width = core::ptr::read_unaligned(src_ptr.add(18) as *const i32);
    let height = core::ptr::read_unaligned(src_ptr.add(22) as *const i32);
    let bpp = core::ptr::read_unaligned(src_ptr.add(28) as *const u16);
    let compression = core::ptr::read_unaligned(src_ptr.add(30) as *const u32);

    if width <= 0
        || height == 0
        || height == i32::MIN
        || (bpp != 24 && bpp != 32)
        || compression != 0
    {
        return -1;
    }
    let w = width as usize;
    let is_top_down = height < 0;
    let h = height.unsigned_abs() as usize;
    if w > MAX_BMP_DIMENSION || h > MAX_BMP_DIMENSION {
        return -1;
    }

    let bytes_per_pixel = (bpp / 8) as usize;
    let Some(row_raw_bytes) = w.checked_mul(bytes_per_pixel) else {
        return -1;
    };
    let Some(row_stride) = row_raw_bytes.checked_add(3).map(|v| v & !3) else {
        return -1;
    };
    let Some(last_row_end) = (h - 1)
        .checked_mul(row_stride)
        .and_then(|off| data_offset.checked_add(off))
        .and_then(|start| start.checked_add(row_raw_bytes))
    else {
        return -1;
    };
    if last_row_end > src_len {
        return -1;
    }

    let Some(total_pixels) = w.checked_mul(h) else {
        return -1;
    };
    let Ok(layout) = core::alloc::Layout::array::<u32>(total_pixels) else {
        return -1;
    };
    let out_buf = alloc::alloc::alloc(layout) as *mut u32;
    if out_buf.is_null() {
        return -1;
    }

    for y in 0..h {
        let src_row = if is_top_down { y } else { h - 1 - y };
        let row_start = data_offset + src_row * row_stride;
        for x in 0..w {
            let px_offset = row_start + x * bytes_per_pixel;
            let b = *src_ptr.add(px_offset);
            let g = *src_ptr.add(px_offset + 1);
            let r = *src_ptr.add(px_offset + 2);
            let a = if bpp == 32 {
                *src_ptr.add(px_offset + 3)
            } else {
                255
            };
            let argb = ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
            *out_buf.add(y * w + x) = argb;
        }
    }

    *out_w = w as u32;
    *out_h = h as u32;
    *out_rgba_ptr = out_buf;
    0
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_image_free(buf: *mut u32, w: u32, h: u32) {
    if buf.is_null() || w == 0 || h == 0 {
        return;
    }
    let Some(total_pixels) = (w as usize).checked_mul(h as usize) else {
        return;
    };
    let Ok(layout) = core::alloc::Layout::array::<u32>(total_pixels) else {
        return;
    };
    alloc::alloc::dealloc(buf as *mut u8, layout);
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_image_draw(
    fb_ptr: *mut u8,
    fb_pitch: u32,
    fb_w: u32,
    fb_h: u32,
    dst_x: u32,
    dst_y: u32,
    img_ptr: *const u32,
    img_w: u32,
    img_h: u32,
) {
    if img_ptr.is_null() || img_w == 0 || img_h == 0 || fb_ptr.is_null() {
        return;
    }
    for y in 0..img_h {
        let src_row = img_ptr.add((y as usize) * (img_w as usize));
        for x in 0..img_w {
            let px = *src_row.add(x as usize);
            let a = (px >> 24) & 0xFF;
            if a > 0 {
                let color = px & 0xFFFFFF;
                if let (Some(tx), Some(ty)) = (dst_x.checked_add(x), dst_y.checked_add(y)) {
                    put_pixel_surface(fb_ptr, fb_pitch, fb_w, fb_h, tx, ty, color);
                }
            }
        }
    }
}

const MAX_PNG_DIMENSION: u32 = 4096;
const MAX_PNG_BUFFER_BYTES: usize = 32 * 1024 * 1024;
const MAX_PNG_PLTE_BYTES: usize = 768;

struct ParsedPngHeaderAndChunks {
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    interlace: u8,
    plte_data: alloc::vec::Vec<u8>,
    idat_data: alloc::vec::Vec<u8>,
}

#[inline]
fn try_reserve_img_vec(
    vec: &mut alloc::vec::Vec<u8>,
    additional: usize,
    exact: bool,
) -> Option<()> {
    let res = if exact {
        vec.try_reserve_exact(additional)
    } else {
        vec.try_reserve(additional)
    };
    match res {
        Ok(()) => Some(()),
        Err(_oom) => None,
    }
}

fn try_alloc_zeroed_u8(len: usize) -> Option<alloc::vec::Vec<u8>> {
    let mut vec = alloc::vec::Vec::new();
    try_reserve_img_vec(&mut vec, len, true)?;
    vec.resize(len, 0u8);
    Some(vec)
}

fn parse_png_chunks(src: &[u8]) -> Option<ParsedPngHeaderAndChunks> {
    if src.len() < 8 || &src[0..8] != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let mut pos = 8usize;
    let mut saw_ihdr = false;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut bit_depth = 8u8;
    let mut color_type = 6u8;
    let mut interlace = 0u8;
    let mut idat_data = alloc::vec::Vec::new();
    let mut plte_data = alloc::vec::Vec::new();

    while let Some(hdr_end) = pos.checked_add(8) {
        if hdr_end > src.len() {
            break;
        }
        let chunk_len =
            u32::from_be_bytes([src[pos], src[pos + 1], src[pos + 2], src[pos + 3]]) as usize;
        let chunk_type = &src[pos + 4..hdr_end];
        let data_end = hdr_end.checked_add(chunk_len)?;
        let crc_end = data_end.checked_add(4)?;
        if crc_end > src.len() {
            break;
        }
        let chunk_data = &src[hdr_end..data_end];
        pos = crc_end;

        match chunk_type {
            b"IHDR" => {
                if chunk_len < 13 || saw_ihdr {
                    return None;
                }
                width = u32::from_be_bytes([
                    chunk_data[0],
                    chunk_data[1],
                    chunk_data[2],
                    chunk_data[3],
                ]);
                height = u32::from_be_bytes([
                    chunk_data[4],
                    chunk_data[5],
                    chunk_data[6],
                    chunk_data[7],
                ]);
                bit_depth = chunk_data[8];
                color_type = chunk_data[9];
                interlace = chunk_data[12];
                saw_ihdr = true;
            }
            b"PLTE" => {
                if plte_data
                    .len()
                    .checked_add(chunk_data.len())
                    .is_none_or(|n| n > MAX_PNG_PLTE_BYTES)
                {
                    return None;
                }
                try_reserve_img_vec(&mut plte_data, chunk_data.len(), false)?;
                plte_data.extend_from_slice(chunk_data);
            }
            b"IDAT" => {
                if idat_data
                    .len()
                    .checked_add(chunk_data.len())
                    .is_none_or(|n| n > MAX_PNG_BUFFER_BYTES)
                {
                    return None;
                }
                try_reserve_img_vec(&mut idat_data, chunk_data.len(), false)?;
                idat_data.extend_from_slice(chunk_data);
            }
            b"IEND" => break,
            _ => {}
        }
    }

    if !saw_ihdr || idat_data.is_empty() {
        return None;
    }
    Some(ParsedPngHeaderAndChunks {
        width,
        height,
        bit_depth,
        color_type,
        interlace,
        plte_data,
        idat_data,
    })
}

fn paeth_predictor(a: i32, b: i32, c: i32) -> i32 {
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a
    } else if pb <= pc {
        b
    } else {
        c
    }
}

unsafe fn inflate_png_scanlines(
    idat_data: &[u8],
    uncompressed_size: usize,
) -> Option<alloc::vec::Vec<u8>> {
    if uncompressed_size == 0 || uncompressed_size > MAX_PNG_BUFFER_BYTES {
        return None;
    }
    let mut decompressed = try_alloc_zeroed_u8(uncompressed_size)?;
    let mut dest_len = uncompressed_size as u64;
    let res = uncompress(
        decompressed.as_mut_ptr(),
        &mut dest_len,
        idat_data.as_ptr(),
        idat_data.len() as u64,
    );
    if res != 0 || (dest_len as usize) < uncompressed_size {
        return None;
    }
    Some(decompressed)
}

fn unfilter_png_row(
    filter_type: u8,
    bpp: usize,
    raw_row: &[u8],
    prior_row: &[u8],
    current_row: &mut [u8],
) -> bool {
    if filter_type > 4 {
        return false;
    }
    for x in 0..raw_row.len() {
        let left = if x >= bpp {
            current_row[x - bpp] as i32
        } else {
            0
        };
        let up = prior_row[x] as i32;
        let up_left = if x >= bpp {
            prior_row[x - bpp] as i32
        } else {
            0
        };
        let raw = raw_row[x] as i32;
        let recon = match filter_type {
            0 => raw,
            1 => raw + left,
            2 => raw + up,
            3 => raw + (left + up) / 2,
            4 => raw + paeth_predictor(left, up, up_left),
            _ => unreachable!(),
        };
        current_row[x] = (recon & 0xFF) as u8;
    }
    true
}

fn decode_png_row_argb(
    width: usize,
    color_type: u8,
    current_row: &[u8],
    plte_data: &[u8],
    out_row: &mut [u32],
) {
    for (px, dst) in out_row.iter_mut().enumerate().take(width) {
        *dst = match color_type {
            6 => {
                let r = current_row[px * 4] as u32;
                let g = current_row[px * 4 + 1] as u32;
                let b = current_row[px * 4 + 2] as u32;
                let a = current_row[px * 4 + 3] as u32;
                (a << 24) | (r << 16) | (g << 8) | b
            }
            2 => {
                let r = current_row[px * 3] as u32;
                let g = current_row[px * 3 + 1] as u32;
                let b = current_row[px * 3 + 2] as u32;
                0xFF00_0000 | (r << 16) | (g << 8) | b
            }
            3 => {
                let idx = current_row[px] as usize;
                if idx * 3 + 2 < plte_data.len() {
                    let r = plte_data[idx * 3] as u32;
                    let g = plte_data[idx * 3 + 1] as u32;
                    let b = plte_data[idx * 3 + 2] as u32;
                    0xFF00_0000 | (r << 16) | (g << 8) | b
                } else {
                    0xFF00_0000
                }
            }
            4 => {
                let gray = current_row[px * 2] as u32;
                let a = current_row[px * 2 + 1] as u32;
                (a << 24) | (gray << 16) | (gray << 8) | gray
            }
            0 => {
                let gray = current_row[px] as u32;
                0xFF00_0000 | (gray << 16) | (gray << 8) | gray
            }
            _ => 0xFF00_0000,
        };
    }
}

/// # Safety
/// Pointer arguments must be valid, aligned, and non-overlapping where required for the specified lengths.
#[no_mangle]
pub unsafe extern "C" fn hr_image_decode_png(
    src_ptr: *const u8,
    src_len: usize,
    out_w: *mut u32,
    out_h: *mut u32,
    out_rgba_ptr: *mut *mut u32,
) -> i32 {
    if src_ptr.is_null()
        || src_len < 8
        || out_w.is_null()
        || out_h.is_null()
        || out_rgba_ptr.is_null()
    {
        return -1;
    }
    let src = core::slice::from_raw_parts(src_ptr, src_len);
    let Some(parsed) = parse_png_chunks(src) else {
        return -1;
    };
    if parsed.width == 0
        || parsed.height == 0
        || parsed.width > MAX_PNG_DIMENSION
        || parsed.height > MAX_PNG_DIMENSION
        || parsed.bit_depth != 8
        || parsed.interlace != 0
    {
        return -1;
    }

    let bpp: usize = match parsed.color_type {
        0 | 3 => 1,
        4 => 2,
        2 => 3,
        6 => 4,
        _ => return -1,
    };
    let w_usize = parsed.width as usize;
    let h_usize = parsed.height as usize;
    let Some(row_bytes) = w_usize.checked_mul(bpp) else {
        return -1;
    };
    let Some(stride) = row_bytes.checked_add(1) else {
        return -1;
    };
    let Some(uncompressed_size) = stride.checked_mul(h_usize) else {
        return -1;
    };
    let Some(total_pixels) = w_usize.checked_mul(h_usize) else {
        return -1;
    };
    let Some(rgba_bytes) = total_pixels.checked_mul(4) else {
        return -1;
    };
    if uncompressed_size > MAX_PNG_BUFFER_BYTES || rgba_bytes > MAX_PNG_BUFFER_BYTES {
        return -1;
    }

    let Some(decompressed) = inflate_png_scanlines(&parsed.idat_data, uncompressed_size) else {
        return -1;
    };
    let Some(mut prior_row) = try_alloc_zeroed_u8(row_bytes) else {
        return -1;
    };
    let Some(mut current_row) = try_alloc_zeroed_u8(row_bytes) else {
        return -1;
    };
    let Ok(layout) = core::alloc::Layout::array::<u32>(total_pixels) else {
        return -1;
    };
    let out_buf = alloc::alloc::alloc(layout) as *mut u32;
    if out_buf.is_null() {
        return -1;
    }

    let out_slice = core::slice::from_raw_parts_mut(out_buf, total_pixels);
    for y in 0..h_usize {
        let row_start = y * stride;
        let filter_type = decompressed[row_start];
        let raw_row = &decompressed[row_start + 1..row_start + stride];
        if !unfilter_png_row(filter_type, bpp, raw_row, &prior_row, &mut current_row) {
            alloc::alloc::dealloc(out_buf as *mut u8, layout);
            return -1;
        }
        let dst_row = &mut out_slice[y * w_usize..(y + 1) * w_usize];
        decode_png_row_argb(
            w_usize,
            parsed.color_type,
            &current_row,
            &parsed.plte_data,
            dst_row,
        );
        prior_row.copy_from_slice(&current_row);
    }

    *out_w = parsed.width;
    *out_h = parsed.height;
    *out_rgba_ptr = out_buf;
    0
}

fn base64_decode(input: &[u8]) -> alloc::vec::Vec<u8> {
    let mut out = alloc::vec::Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;

    for &b in input {
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' | b' ' | b'\r' | b'\n' | b'\t' => continue,
            _ => continue,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    out
}

const HTTP_IMAGE_FETCH_BUF_BYTES: usize = 4 * 1024 * 1024;

unsafe fn fetch_and_decode_http_image(
    url_src: &[u8],
    out_w: &mut u32,
    out_h: &mut u32,
    out_rgba_ptr: &mut *mut u32,
) -> bool {
    if url_src.is_empty() {
        return false;
    }
    // Heap-allocate the 4 MiB HTTP payload buffer so kernel stacks never overflow guard pages!
    let Some(mut net_buf) = try_alloc_zeroed_u8(HTTP_IMAGE_FETCH_BUF_BYTES) else {
        return false;
    };
    let fetched = hr_http_fetch(
        url_src.as_ptr(),
        url_src.len(),
        net_buf.as_mut_ptr(),
        net_buf.len(),
    );
    let clamped_len = fetched.min(net_buf.len());
    if clamped_len == 0 {
        return false;
    }
    let data = &net_buf[..clamped_len];
    let img_payload = if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
        &data[pos + 4..]
    } else if let Some(pos) = data.windows(2).position(|w| w == b"\n\n") {
        &data[pos + 2..]
    } else {
        data
    };

    if img_payload.starts_with(b"\x89PNG") {
        let res = hr_image_decode_png(
            img_payload.as_ptr(),
            img_payload.len(),
            out_w,
            out_h,
            out_rgba_ptr,
        );
        res == 0 && !(*out_rgba_ptr).is_null()
    } else if img_payload.starts_with(b"BM") {
        let res = hr_image_decode_bmp(
            img_payload.as_ptr(),
            img_payload.len(),
            out_w,
            out_h,
            out_rgba_ptr,
        );
        res == 0 && !(*out_rgba_ptr).is_null()
    } else {
        false
    }
}

/// # Safety
/// Mutable pointer arguments must be non-null (unless documented nullable) and valid for writes across the requested length.
#[no_mangle]
pub unsafe extern "C" fn hr_render_named_image(
    fb_ptr: *mut u8,
    fb_pitch: u32,
    fb_w: u32,
    fb_h: u32,
    dst_x: u32,
    dst_y: u32,
    name_ptr: *const u8,
    name_len: usize,
    out_w: *mut u32,
    out_h: *mut u32,
) -> i32 {
    if name_ptr.is_null() || name_len == 0 {
        return -1;
    }
    let src = core::slice::from_raw_parts(name_ptr, name_len);

    let mut w: u32 = 0;
    let mut h: u32 = 0;
    let mut rgba_ptr: *mut u32 = core::ptr::null_mut();
    let mut decoded = false;

    if src.starts_with(b"data:image/") {
        if let Some(comma_pos) = src.iter().position(|&b| b == b',') {
            let raw_bytes = base64_decode(&src[comma_pos + 1..]);
            if !raw_bytes.is_empty() {
                let res = hr_image_decode_png(
                    raw_bytes.as_ptr(),
                    raw_bytes.len(),
                    &mut w,
                    &mut h,
                    &mut rgba_ptr,
                );
                decoded = res == 0 && !rgba_ptr.is_null();
            }
        }
    }

    if !decoded && src.starts_with(b"\x89PNG") {
        let res = hr_image_decode_png(src.as_ptr(), src.len(), &mut w, &mut h, &mut rgba_ptr);
        decoded = res == 0 && !rgba_ptr.is_null();
    }

    if !decoded && src.starts_with(b"BM") {
        let res = hr_image_decode_bmp(src.as_ptr(), src.len(), &mut w, &mut h, &mut rgba_ptr);
        decoded = res == 0 && !rgba_ptr.is_null();
    }

    if !decoded && (src.starts_with(b"http://") || src.starts_with(b"https://")) {
        decoded = fetch_and_decode_http_image(src, &mut w, &mut h, &mut rgba_ptr);
    }

    if !decoded || rgba_ptr.is_null() {
        return -1;
    }

    hr_image_draw(fb_ptr, fb_pitch, fb_w, fb_h, dst_x, dst_y, rgba_ptr, w, h);

    if !out_w.is_null() {
        *out_w = w;
    }
    if !out_h.is_null() {
        *out_h = h;
    }

    hr_image_free(rgba_ptr, w, h);
    0
}

#[cfg(test)]
mod tests {
    use crate::c_runtime::hr_str_char_code_at;

    #[test]
    fn test_hr_str_char_code_at_ascii_utf8_and_bounds() {
        unsafe {
            assert_eq!(hr_str_char_code_at(core::ptr::null(), 0), 0);
            let ascii = b"HR-OS\0";
            assert_eq!(hr_str_char_code_at(ascii.as_ptr(), -1), 0);
            assert_eq!(hr_str_char_code_at(ascii.as_ptr(), 0), i64::from(b'H'));
            assert_eq!(hr_str_char_code_at(ascii.as_ptr(), 4), i64::from(b'S'));
            assert_eq!(hr_str_char_code_at(ascii.as_ptr(), 5), 0);

            let utf8 = "A\u{03BB}\u{1F980}Z\0";
            assert_eq!(hr_str_char_code_at(utf8.as_ptr(), 0), i64::from(b'A'));
            assert_eq!(hr_str_char_code_at(utf8.as_ptr(), 1), 0x03BB);
            assert_eq!(hr_str_char_code_at(utf8.as_ptr(), 2), 0x1F980);
            assert_eq!(hr_str_char_code_at(utf8.as_ptr(), 3), i64::from(b'Z'));
            assert_eq!(hr_str_char_code_at(utf8.as_ptr(), 4), 0);
        }
    }

    static TEST_HTTP_FETCH_CALLS: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);
    static TEST_HTTP_RET_LEN: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    /// # Safety
    /// Test-only zlib stored-block decoder; pointers must reference valid test buffers.
    #[no_mangle]
    pub unsafe extern "C" fn uncompress(
        dest: *mut u8,
        dest_len: *mut u64,
        source: *const u8,
        source_len: u64,
    ) -> i32 {
        if dest.is_null() || dest_len.is_null() || source.is_null() || source_len < 11 {
            return -3;
        }
        let src = core::slice::from_raw_parts(source, source_len as usize);
        if (src[0] & 0x0F) != 8 || (src[2] & 0x06) != 0 {
            return -3;
        }
        let block_len = u16::from_le_bytes([src[3], src[4]]) as usize;
        let nlen = u16::from_le_bytes([src[5], src[6]]);
        if (block_len as u16) != !nlen || 7 + block_len + 4 > src.len() {
            return -3;
        }
        if block_len > (*dest_len as usize) {
            return -5;
        }
        core::ptr::copy_nonoverlapping(src.as_ptr().add(7), dest, block_len);
        *dest_len = block_len as u64;
        0
    }

    /// # Safety
    /// Test-only HTTP fetch stub; `out_buf` must be null or writable for `out_buf_max` bytes.
    #[no_mangle]
    pub unsafe extern "C" fn hr_http_fetch(
        _url_ptr: *const u8,
        _url_len: usize,
        out_buf: *mut u8,
        out_buf_max: usize,
    ) -> usize {
        TEST_HTTP_FETCH_CALLS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
        if !out_buf.is_null() && out_buf_max >= 4 {
            core::ptr::write_bytes(out_buf, b'X', 4);
        }
        TEST_HTTP_RET_LEN.load(core::sync::atomic::Ordering::SeqCst)
    }

    fn build_stored_zlib_png(width: u32, height: u32, raw_scanlines: &[u8]) -> alloc::vec::Vec<u8> {
        let mut png = alloc::vec::Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&width.to_be_bytes());
        png.extend_from_slice(&height.to_be_bytes());
        png.extend_from_slice(&[8, 0, 0, 0, 0]);
        png.extend_from_slice(&0u32.to_be_bytes());

        let mut z = alloc::vec![0x78, 0x01, 0x01];
        let len16 = raw_scanlines.len() as u16;
        z.extend_from_slice(&len16.to_le_bytes());
        z.extend_from_slice(&(!len16).to_le_bytes());
        z.extend_from_slice(raw_scanlines);
        z.extend_from_slice(&1u32.to_be_bytes());

        png.extend_from_slice(&(z.len() as u32).to_be_bytes());
        png.extend_from_slice(b"IDAT");
        png.extend_from_slice(&z);
        png.extend_from_slice(&0u32.to_be_bytes());

        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&0u32.to_be_bytes());
        png
    }

    unsafe fn call_decode_png(png: &[u8]) -> (i32, u32, u32, *mut u32) {
        let (mut w, mut h, mut rgba) = (0u32, 0u32, core::ptr::null_mut());
        let rc = super::hr_image_decode_png(png.as_ptr(), png.len(), &mut w, &mut h, &mut rgba);
        (rc, w, h, rgba)
    }

    unsafe fn call_render_named(fb: &mut [u8], name: &[u8]) -> i32 {
        let (mut w, mut h) = (0u32, 0u32);
        super::hr_render_named_image(
            fb.as_mut_ptr(),
            16,
            4,
            4,
            0,
            0,
            name.as_ptr(),
            name.len(),
            &mut w,
            &mut h,
        )
    }

    #[test]
    fn test_png_dimension_caps_and_named_image_no_rewrite_and_clamp() {
        use core::sync::atomic::Ordering::SeqCst;
        unsafe {
            let bad_png = build_stored_zlib_png(5000, 1, &alloc::vec![0u8; 1 + 5000]);
            let (rc_bad, w, h, rgba) = call_decode_png(&bad_png);
            if rc_bad == 0 && !rgba.is_null() {
                super::hr_image_free(rgba, w, h);
            }
            assert_eq!(rc_bad, -1, "PNG width > 4096 must be rejected");

            TEST_HTTP_FETCH_CALLS.store(0, SeqCst);
            TEST_HTTP_RET_LEN.store(0, SeqCst);
            let mut fb = [0u8; 64];
            assert_eq!(call_render_named(&mut fb, b"/logo.png"), -1);
            assert_eq!(TEST_HTTP_FETCH_CALLS.load(SeqCst), 0);

            TEST_HTTP_RET_LEN.store(999_999, SeqCst);
            assert_eq!(call_render_named(&mut fb, b"http://127.0.0.1/img.png"), -1);
            assert_eq!(TEST_HTTP_FETCH_CALLS.load(SeqCst), 1);

            let good_png = build_stored_zlib_png(2, 1, &[0, 0x20, 0x80]);
            let (rc_good, gw, gh, grgba) = call_decode_png(&good_png);
            assert_eq!((rc_good, gw, gh), (0, 2, 1));
            assert_eq!((*grgba, *grgba.add(1)), (0xFF20_2020, 0xFF80_8080));
            super::hr_image_free(grgba, gw, gh);

            let (rc_cap, _, _, _) = call_decode_png(&build_stored_zlib_png(4096, 4096, &[0, 0]));
            assert_eq!(rc_cap, -1);
        }
    }
}
