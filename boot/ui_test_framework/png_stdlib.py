"""Pure-stdlib 8-bit RGB/RGBA PNG encoder/decoder and Servo BGR thumbnail helper."""

from __future__ import annotations

import io
import struct
import sys
import zlib

sys.dont_write_bytecode = True


def png_encode_rgba_stdlib(width: int, height: int, rgba_rows: bytes) -> bytes:
    """Encodes raw RGBA scanlines (`width * height * 4` bytes) into a valid PNG using stdlib only."""
    if width <= 0 or height <= 0 or len(rgba_rows) != width * height * 4:
        raise ValueError("Invalid RGBA dimensions or buffer size")

    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    stride = width * 4
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw.extend(rgba_rows[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(bytes(raw), 6))
        + _chunk(b"IEND", b"")
    )


def png_decode_rgba_stdlib(data: bytes) -> tuple[int, int, bytearray]:
    """Decodes an 8-bit non-interlaced RGB/RGBA PNG into `(width, height, rgba_bytes)` via stdlib."""
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Not a PNG image")
    pos = 8
    width = height = bit_depth = color_type = 0
    seen_ihdr = False
    idat = bytearray()
    while pos + 8 <= len(data):
        clen, ctype = struct.unpack(">I4s", data[pos : pos + 8])
        if pos + 12 + clen > len(data):
            raise ValueError(f"Truncated PNG chunk {ctype!r}: need {clen} bytes")
        payload = data[pos + 8 : pos + 8 + clen]
        pos += 12 + clen
        if ctype == b"IHDR":
            if len(payload) < 13:
                raise ValueError("Truncated PNG IHDR chunk")
            width, height, bit_depth, color_type, _cm, _fm, interlace = struct.unpack(
                ">IIBBBBB", payload[:13]
            )
            if width == 0 or height == 0 or bit_depth != 8 or color_type not in (2, 6) or interlace != 0:
                raise ValueError(
                    f"Unsupported stdlib PNG format: {width}x{height} depth={bit_depth} type={color_type}"
                )
            seen_ihdr = True
        elif ctype == b"IDAT":
            idat.extend(payload)
        elif ctype == b"IEND":
            break
    if not seen_ihdr or width <= 0 or height <= 0:
        raise ValueError("Missing or invalid PNG IHDR chunk")
    bpp = 4 if color_type == 6 else 3
    stride = width * bpp
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error as exc:
        raise ValueError(f"Invalid PNG IDAT stream: {exc}") from exc
    expected_raw = height * (1 + stride)
    if len(raw) < expected_raw:
        raise ValueError(f"Truncated PNG scanline data: got {len(raw)} < {expected_raw}")
    prev = bytearray(stride)
    out = bytearray(width * height * 4)
    in_pos = 0
    for y in range(height):
        flt = raw[in_pos]
        if flt not in (0, 1, 2, 3, 4):
            raise ValueError(f"Unsupported PNG filter byte {flt} on row {y}")
        in_pos += 1
        row = bytearray(raw[in_pos : in_pos + stride])
        in_pos += stride
        for i in range(stride):
            a = row[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if flt == 1:
                row[i] = (row[i] + a) & 0xFF
            elif flt == 2:
                row[i] = (row[i] + b) & 0xFF
            elif flt == 3:
                row[i] = (row[i] + ((a + b) >> 1)) & 0xFF
            elif flt == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                pr = a if (pa <= pb and pa <= pc) else (b if pb <= pc else c)
                row[i] = (row[i] + pr) & 0xFF
        prev = row
        dst_row = y * width * 4
        if bpp == 4:
            out[dst_row : dst_row + width * 4] = row
        else:
            for x in range(width):
                s = x * 3
                d = dst_row + x * 4
                out[d] = row[s]
                out[d + 1] = row[s + 1]
                out[d + 2] = row[s + 2]
                out[d + 3] = 255
    return width, height, out


def _downscale_rgba_nearest(
    width: int, height: int, rgba: bytearray, max_dim: int
) -> tuple[int, int, bytearray]:
    """Aspect-preserving downscale so `max(out_w, out_h) <= max_dim` (no upscaling)."""
    if max_dim <= 0 or (width <= max_dim and height <= max_dim):
        return width, height, rgba
    if width >= height:
        out_w = max_dim
        out_h = max(1, (height * max_dim) // width)
    else:
        out_h = max_dim
        out_w = max(1, (width * max_dim) // height)
    scaled = bytearray(out_w * out_h * 4)
    for dy in range(out_h):
        sy = (dy * height) // out_h
        s_row = sy * width * 4
        d_row = dy * out_w * 4
        for dx in range(out_w):
            sx = (dx * width) // out_w
            s_off = s_row + sx * 4
            d_off = d_row + dx * 4
            scaled[d_off : d_off + 4] = rgba[s_off : s_off + 4]
    return out_w, out_h, scaled


def convert_thumb_png_bytes(idata: bytes, max_dim: int, use_servo_bgr: bool) -> bytes:
    """Normalizes image bytes into a thumbnail PNG (optionally swapping R/B for bare-metal Servo)."""
    try:
        from PIL import Image

        im = Image.open(io.BytesIO(idata)).convert("RGBA")
        im.thumbnail((max_dim, max_dim))
        if use_servo_bgr:
            r, g, b, a = im.split()
            im = Image.merge("RGBA", (b, g, r, a))
        out_png = io.BytesIO()
        im.save(out_png, format="PNG", optimize=True)
        return out_png.getvalue()
    except ImportError:
        w, h, rgba = png_decode_rgba_stdlib(idata)
        w, h, rgba = _downscale_rgba_nearest(w, h, rgba, max_dim)
        if use_servo_bgr:
            for i in range(0, len(rgba), 4):
                rgba[i], rgba[i + 2] = rgba[i + 2], rgba[i]
        return png_encode_rgba_stdlib(w, h, bytes(rgba))
