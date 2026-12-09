#!/usr/bin/env python3
"""Visual parity verifier for HR-OS Cobalt Desktop Shell and rendered web page screenshots."""

from __future__ import annotations

import argparse
import sys

sys.dont_write_bytecode = True

import numpy as np
from PIL import Image

COBALT_COLOR_TARGETS: tuple[tuple[str, tuple[tuple[int, int, int], ...], int], ...] = (
    ("Cobalt Active Blue (#0054e3 / #245edb)", ((0, 84, 227), (36, 94, 219)), 2000),
    ("Cobalt Start Green (#3c9a2e)", ((60, 154, 46),), 300),
    ("Cobalt Surface Beige (#ece9d8)", ((236, 233, 216),), 2000),
    ("Content Surface White (#ffffff)", ((255, 255, 255),), 5000),
)

WEBPAGE_COLOR_TARGETS: tuple[tuple[str, tuple[tuple[int, int, int], ...], int], ...] = (
    ("Page BG (#ffffff)", ((255, 255, 255),), 150000),
    ("Address Bar / Search Field (#ffffdc)", ((255, 255, 220),), 1000),
    ("UI Chrome / Buttons (#f0f0f0)", ((240, 240, 240),), 1000),
)


def _count_matching_pixels(
    pixels: np.ndarray, rgb_variants: tuple[tuple[int, int, int], ...], tol: int = 8
) -> int:
    mask = np.zeros(pixels.shape[0], dtype=bool)
    px_int = pixels.astype(np.int16)
    for rgb in rgb_variants:
        diff = np.abs(px_int - np.array(rgb, dtype=np.int16))
        mask |= np.max(diff, axis=1) <= tol
    return int(np.count_nonzero(mask))


def verify_parity(path: str, mode: str = "cobalt") -> bool:
    """Verify required Cobalt desktop or webpage color targets and reject blank/black voids."""
    print(f"=== Verifying Visual Parity ({mode}) for {path} ===")
    try:
        img = Image.open(path).convert("RGB")
    except OSError as exc:
        print(f"FAIL: Could not open image {path}: {exc}", file=sys.stderr)
        return False

    width, height = img.size
    total_px = width * height
    print(f"Dimensions: {width} x {height} ({total_px} total pixels)")
    if width < 640 or height < 400:
        print(f"FAIL: Screenshot dimensions too small ({width}x{height})", file=sys.stderr)
        return False

    arr = np.array(img)
    pixels = arr.reshape(-1, 3)
    targets = COBALT_COLOR_TARGETS if mode != "webpage" else WEBPAGE_COLOR_TARGETS
    tol = 8 if mode != "webpage" else 3

    all_passed = True
    for name, variants, min_required in targets:
        cnt = _count_matching_pixels(pixels, variants, tol=tol)
        pct = (cnt / total_px) * 100.0
        if cnt >= min_required:
            print(f"  PASS: {name:38s} -> {cnt:7d} px ({pct:5.2f}%) [>= {min_required}]")
        else:
            print(f"  FAIL: {name:38s} -> {cnt:7d} px ({pct:5.2f}%) [< {min_required}]")
            all_passed = False

    black_cnt = _count_matching_pixels(pixels, ((0, 0, 0),), tol=0)
    print(f"  INFO: Solid Black (0,0,0) -> {black_cnt:7d} px ({(black_cnt / total_px) * 100.0:5.2f}%)")
    if black_cnt > int(total_px * 0.45):
        print(f"  FAIL: Too much solid black ({black_cnt} px) — indicative of unrendered tiles.")
        all_passed = False

    if all_passed:
        print("\nVISUAL PARITY VERIFIED: All required color targets present.")
        return True
    print("\nVISUAL PARITY FAILED: One or more required visual elements are missing.")
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify HR-OS Cobalt desktop or rendered webpage visual color parity on a screenshot."
    )
    parser.add_argument("screenshot", help="Path to PNG/PPM screenshot image to verify.")
    parser.add_argument(
        "--mode",
        choices=("cobalt", "webpage"),
        default="cobalt",
        help="Color target profile to verify (default: cobalt).",
    )
    args = parser.parse_args(argv)
    return 0 if verify_parity(args.screenshot, mode=args.mode) else 1


if __name__ == "__main__":
    raise SystemExit(main())
