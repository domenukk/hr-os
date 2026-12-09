#!/usr/bin/env python3
"""Create an ExFAT disk image with HR source files, without sudo.

Uses mkfs.exfat for formatting with a deterministic VolumeSerialNumber
(0x48524F53), then writes files directly using the shared ExFAT writer
from boot/create_servo_disk.py (NameHash, SetChecksum, 0x81 Allocation
Bitmap, and GeneralSecondaryFlags = 0x01).
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
BOOT_DIR = os.path.join(PROJECT_ROOT, "boot")
if BOOT_DIR not in sys.path:
    sys.path.insert(0, BOOT_DIR)

from create_servo_disk import (
    EXFAT_VOLUME_SERIAL,
    compute_exfat_name_hash,
    compute_exfat_set_checksum,
    stamp_exfat_volume_serial,
    write_file_to_exfat,
)

DEFAULT_IMG_PATH = os.path.join(PROJECT_ROOT, "boot", "disk.img")
DEFAULT_SIZE_MB = 4

__all__ = [
    "DEFAULT_IMG_PATH",
    "DEFAULT_SIZE_MB",
    "compute_exfat_name_hash",
    "compute_exfat_set_checksum",
    "create_exfat_image",
    "write_file_to_exfat",
]


def create_exfat_image(
    img_path: str,
    files: list[str],
    size_mb: int = DEFAULT_SIZE_MB,
) -> None:
    """Create an ExFAT image and write files into it; fails loudly on missing explicit inputs."""
    if size_mb < 1:
        raise ValueError(f"--size-mb must be >= 1, got {size_mb}")
    missing = [fp for fp in files if not os.path.isfile(fp)]
    if missing:
        raise FileNotFoundError(f"Missing input file(s): {', '.join(missing)}")

    print("=== HR-OS ExFAT Disk Image Creator (no sudo) ===")
    print(f"Output: {img_path}")
    print(f"Size: {size_mb}MB")

    parent_dir = os.path.dirname(os.path.abspath(img_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    print("[1/3] Creating raw disk image...")
    with open(img_path, "wb") as f:
        f.truncate(size_mb * 1024 * 1024)

    print("[2/3] Formatting as ExFAT...")
    mkfs_bin = shutil.which("mkfs.exfat") or "/usr/sbin/mkfs.exfat"
    result = subprocess.run(
        [mkfs_bin, "-L", "HROS", img_path],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(f"mkfs.exfat failed: {result.stderr or result.stdout}")

    with open(img_path, "r+b") as img:
        stamp_exfat_volume_serial(img, EXFAT_VOLUME_SERIAL)

    print("[3/3] Writing files to ExFAT image...")
    with open(img_path, "r+b") as img:
        for filepath in files:
            basename = os.path.basename(filepath)
            with open(filepath, "rb") as src_f:
                data = src_f.read()
            print(f"  + {basename} ({len(data)} bytes)")
            write_file_to_exfat(img, basename, data)

    print("\n=== Done! ===")
    print(f"Disk image: {img_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create an fsck.exfat-clean ExFAT disk image for HR-OS without sudo."
    )
    parser.add_argument(
        "--size-mb",
        type=int,
        default=DEFAULT_SIZE_MB,
        help=f"Disk image size in MiB (default: {DEFAULT_SIZE_MB}).",
    )
    parser.add_argument(
        "output_img",
        nargs="?",
        default=DEFAULT_IMG_PATH,
        help="Output disk image path (default: boot/disk.img).",
    )
    parser.add_argument(
        "files",
        nargs="*",
        help="Explicit input files to copy into the ExFAT root (defaults to repo sample assets).",
    )
    args = parser.parse_args(argv)

    if args.files:
        input_files = list(args.files)
    else:
        input_files = []
        for rel_candidate in ("boot/examples/webserver.hr", "page.html", "logo.png"):
            cand_path = os.path.join(PROJECT_ROOT, rel_candidate)
            if os.path.isfile(cand_path):
                input_files.append(cand_path)

    try:
        create_exfat_image(args.output_img, input_files, size_mb=args.size_mb)
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
