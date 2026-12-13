#!/usr/bin/env python3
"""Create ExFAT and OVMF-bootable GPT/UEFI disk images for HR-OS.

Modes:
  1. Default raw ExFAT disk (`boot/servo_disk.img` / `boot/disk.img`): Servo ELF + desktop/app assets.
  2. `--gpt-uefi` OVMF-bootable GPT disk (`boot/hros_uefi.img`): Protective MBR + Primary/Backup GPT
     + real FAT32 ESP (`\\EFI\\BOOT\\BOOTX64.EFI` via GRUB EFI + `\\boot\\<kernel>`) + `fsck.exfat -n`-clean ExFAT.
"""

from __future__ import annotations

import argparse
import io
import os
import pathlib
import shutil
import struct
import subprocess
import sys

sys.dont_write_bytecode = True

import tempfile
import zlib
from typing import BinaryIO, Callable, TypedDict


class UefiVerifyResult(TypedDict, total=False):
    valid: bool
    error: str
    machine: int
    subsystem: int
    entry_rva: int
    gop_protocol_guid_present: bool
    kernel_handoff_entry: int


class GptVerifyResult(TypedDict, total=False):
    valid: bool
    error: str
    total_sectors: int
    protective_mbr_type: int
    esp_start_lba: int
    esp_end_lba: int
    exfat_start_lba: int
    exfat_end_lba: int
    header_crc32: int
    backup_header_crc32: int
    entries_crc32: int
    esp_name: str
    exfat_name: str
    exfat_oem: str
    esp_fs_type: str
    uefi_pe32plus_valid: bool
    uefi_subsystem: int
    uefi_machine: int
    uefi_entry_rva: int
    gop_protocol_guid_present: bool
    kernel_handoff_entry: int


SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
DISK_SIZE_MB = 1024
DEFAULT_GPT_UEFI_SIZE_MB = 64
UEFI_GPT_ESP_START_LBA = 2048
UEFI_GPT_ESP_SIZE_MB = 33
EXFAT_VOLUME_SERIAL = 0x48524F53

SYSTEM_FONT_DIRS = (
    "/usr/share/fonts/truetype/dejavu",
    "/usr/share/fonts/dejavu-sans-fonts",
    "/usr/share/fonts/dejavu-serif-fonts",
    "/usr/share/fonts/dejavu-sans-mono-fonts",
    "/usr/share/fonts/dejavu",
    "/usr/share/fonts/TTF",
    "/usr/share/fonts/truetype",
    "/Library/Fonts",
    "/opt/homebrew/share/fonts",
    "/usr/local/share/fonts",
)
FONT_NAMES = ("DejaVuSans.ttf", "DejaVuSerif.ttf", "DejaVuSansMono.ttf")

SECTOR_SIZE = 512
GPT_HEADER_SIGNATURE = b"EFI PART"
GPT_REVISION = 0x00010000
GPT_HEADER_SIZE = 92
GPT_ENTRY_SIZE = 128
GPT_NUM_ENTRIES = 128
ESP_START_LBA = 34
ESP_END_LBA = 65
EXFAT_START_LBA = 66
ESP_TYPE_GUID_LE = bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b")
BASIC_DATA_GUID_LE = bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7")
DISK_GUID_LE = bytes.fromhex("48524f530001475054006469736b0001")
ESP_PART_GUID_LE = bytes.fromhex("48524f53000245535000706172740001")
EXFAT_PART_GUID_LE = bytes.fromhex("48524f53000345584641706172740002")

PE_DOS_MAGIC = b"MZ"
PE_SIGNATURE = b"PE\x00\x00"
IMAGE_FILE_MACHINE_AMD64 = 0x8664
IMAGE_FILE_MACHINE_ARM64 = 0xAA64
PE32PLUS_MAGIC = 0x020B
IMAGE_SUBSYSTEM_EFI_APPLICATION = 10
EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID_LE = bytes.fromhex("dea94290dc23384a96fb7aded080516a")
KERNEL_ENTRY_PHYS_ADDR = 0x00100000
AARCH64_KERNEL_ENTRY_PHYS_ADDR = 0x42200000
GOP_HANDOFF_MAGIC = 0x36D76289
GOP_DEFAULT_FB_BASE = 0xFD000000
GOP_DEFAULT_WIDTH = 800
GOP_DEFAULT_HEIGHT = 600
GOP_DEFAULT_PITCH = 3200
GOP_DEFAULT_BPP = 32
EXFAT_DEFAULT_DOS_TIMESTAMP = ((2026 - 1980) << 25) | (1 << 21) | (1 << 16)

WASI_HELLO_WASM_BYTES = bytes.fromhex(
    "0061736d01000000010c0260047f7f7f7f017f60000002230116776173695f73"
    "6e617073686f745f70726576696577310866645f777269746500000302010105"
    "03010001071302066d656d6f72790200065f737461727400010a0f010d004101"
    "41004101412810001a0b0b28010041000b22080000001a00000048656c6c6f20"
    "66726f6d205741534d206f6e2048522d4f53210a"
)


def resolve_dejavu_font(font_name: str) -> pathlib.Path | None:
    """Locate a DejaVu TrueType font across HROS_FONT_DIR and standard OS font directories."""
    custom_dir = os.environ.get("HROS_FONT_DIR", "").strip()
    candidates = ([pathlib.Path(custom_dir)] if custom_dir else []) + [
        pathlib.Path(d) for d in SYSTEM_FONT_DIRS
    ]
    home = pathlib.Path.home()
    candidates.extend((home / "Library" / "Fonts", home / ".local" / "share" / "fonts"))
    for folder in candidates:
        cand = folder / font_name
        if cand.is_file():
            return cand
    return None


def _exfat_ror_sum(data: bytes | bytearray, bits: int, skip: tuple[int, ...] = ()) -> int:
    mask = (1 << bits) - 1
    top = bits - 1
    checksum = 0
    for idx, b in enumerate(data):
        if idx in skip:
            continue
        checksum = (((checksum & 1) << top) | ((checksum >> 1) & (mask >> 1))) + b
        checksum &= mask
    return checksum


def compute_exfat_name_hash(filename: str, upcase_map: dict[int, int] | None = None) -> int:
    """Compute the 16-bit ExFAT NameHash over up-cased UTF-16LE bytes."""
    buf = bytearray()
    for ch in filename:
        cp = ord(ch)
        up_cp = upcase_map.get(cp, ord(ch.upper()[0])) if upcase_map is not None else ord(ch.upper()[0])
        buf.extend(struct.pack("<H", up_cp & 0xFFFF))
    return _exfat_ror_sum(buf, 16)


def compute_exfat_set_checksum(entry_set: bytes | bytearray) -> int:
    """Compute the 16-bit ExFAT SetChecksum over [0x85, 0xC0, 0xC1...], skipping bytes 2..3."""
    return _exfat_ror_sum(entry_set, 16, skip=(2, 3))


def compute_exfat_boot_checksum(boot_11_sectors: bytes | bytearray) -> int:
    """Compute the 32-bit ExFAT Main/Backup Boot Region checksum (skipping offsets 106, 107, 112)."""
    return _exfat_ror_sum(boot_11_sectors, 32, skip=(106, 107, 112))


def compute_exfat_table_checksum(data: bytes | bytearray) -> int:
    """Compute the 32-bit ExFAT Up-case Table checksum stored in entry 0x82."""
    return _exfat_ror_sum(data, 32)


def stamp_exfat_volume_serial(img: BinaryIO, volume_serial: int = EXFAT_VOLUME_SERIAL) -> None:
    """Stamp a deterministic VolumeSerialNumber and refresh Main/Backup Boot Checksum sectors."""
    img.seek(0)
    boot0 = bytearray(img.read(12 * SECTOR_SIZE))
    if len(boot0) < 12 * SECTOR_SIZE or boot0[3:11] != b"EXFAT   ":
        raise ValueError("Cannot stamp serial on non-ExFAT image")
    bps = 1 << boot0[0x6C]
    if bps != SECTOR_SIZE:
        img.seek(0)
        boot0 = bytearray(img.read(12 * bps))
    struct.pack_into("<I", boot0, 0x64, volume_serial & 0xFFFFFFFF)
    csum = compute_exfat_boot_checksum(boot0[: 11 * bps])
    boot0[11 * bps : 12 * bps] = struct.pack("<I", csum) * (bps // 4)
    img.seek(0)
    img.write(bytes(boot0))
    img.seek(12 * bps)
    img.write(bytes(boot0))


def read_exfat_cluster_size(img: BinaryIO) -> int:
    """Read actual bytes-per-cluster from the ExFAT VBR (never assume 128 KiB)."""
    img.seek(0)
    vbr = img.read(SECTOR_SIZE)
    if len(vbr) < SECTOR_SIZE or vbr[3:11] != b"EXFAT   ":
        raise ValueError("Not an ExFAT volume")
    return (1 << vbr[0x6C]) * (1 << vbr[0x6D])


def _load_exfat_upcase_map(raw_upcase: bytes) -> dict[int, int]:
    mapping: dict[int, int] = {}
    words = [struct.unpack_from("<H", raw_upcase, off)[0] for off in range(0, len(raw_upcase) & ~1, 2)]
    cp = idx = 0
    while idx < len(words) and cp <= 0xFFFF:
        w = words[idx]
        if w == 0xFFFF and idx + 1 < len(words):
            cp += words[idx + 1]
            idx += 2
        else:
            if w != cp:
                mapping[cp] = w
            cp += 1
            idx += 1
    return mapping


def _follow_exfat_chain(
    img: BinaryIO, fat_base: int, first_cluster: int, cluster_count: int,
    no_fat_chain: bool, byte_len: int, bytes_per_cluster: int,
) -> list[int]:
    if first_cluster < 2:
        return []
    if no_fat_chain:
        count = max(1, (byte_len + bytes_per_cluster - 1) // bytes_per_cluster)
        return [first_cluster + i for i in range(count)]
    chain: list[int] = []
    cur = first_cluster
    while 2 <= cur < cluster_count + 2 and len(chain) <= cluster_count:
        chain.append(cur)
        img.seek(fat_base + cur * 4)
        nxt = struct.unpack("<I", img.read(4))[0]
        if nxt >= 0xFFFFFFF8 or nxt < 2:
            break
        cur = nxt
    return chain


def write_file_to_exfat(img: BinaryIO, filename: str, data: bytes) -> None:
    """Write a file into an ExFAT image updating FAT, 0x81 Bitmap, NameHash, and SetChecksum."""
    img.seek(0)
    vbr = img.read(SECTOR_SIZE)
    if vbr[3:11] != b"EXFAT   ":
        raise ValueError(f"Not an ExFAT image (OEM: {vbr[3:11]!r})")

    fat_offset, _, heap_offset, cluster_count, root_cluster = struct.unpack_from("<IIIII", vbr, 0x50)
    bps, spc = 1 << vbr[0x6C], 1 << vbr[0x6D]
    bpc, fat_base = bps * spc, fat_offset * bps

    def cl_off(cluster: int) -> int:
        return (heap_offset + (cluster - 2) * spc) * bps

    root_chain = _follow_exfat_chain(img, fat_base, root_cluster, cluster_count, False, 0, bpc)
    bitmap_clusters: list[int] = []
    upcase_map: dict[int, int] | None = None
    for rc in root_chain:
        img.seek(cl_off(rc))
        rc_bytes = img.read(bpc)
        for pos in range(0, bpc, 32):
            etype = rc_bytes[pos]
            if etype == 0x00:
                break
            if etype == 0x81 and not bitmap_clusters:
                bm_first, bm_len = struct.unpack_from("<IQ", rc_bytes, pos + 20)
                bitmap_clusters = _follow_exfat_chain(
                    img, fat_base, bm_first, cluster_count, (rc_bytes[pos + 1] & 0x02) != 0, bm_len, bpc
                )
            elif etype == 0x82 and upcase_map is None:
                uc_first, uc_len = struct.unpack_from("<IQ", rc_bytes, pos + 20)
                uc_chain = _follow_exfat_chain(
                    img, fat_base, uc_first, cluster_count, (rc_bytes[pos + 1] & 0x02) != 0, uc_len, bpc
                )
                uc_raw = bytearray()
                for ucc in uc_chain:
                    img.seek(cl_off(ucc))
                    uc_raw.extend(img.read(bpc))
                upcase_map = _load_exfat_upcase_map(bytes(uc_raw[:uc_len]))

    def mark_bitmap(cluster_idx: int) -> None:
        if not bitmap_clusters or cluster_idx < 2:
            return
        bit_idx = cluster_idx - 2
        bm_ord, bm_off = divmod(bit_idx >> 3, bpc)
        if bm_ord < len(bitmap_clusters):
            pos = cl_off(bitmap_clusters[bm_ord]) + bm_off
            img.seek(pos)
            cur_b = img.read(1)[0]
            img.seek(pos)
            img.write(bytes([cur_b | (1 << (bit_idx & 7))]))

    def is_free(cluster_idx: int) -> bool:
        img.seek(fat_base + cluster_idx * 4)
        if struct.unpack("<I", img.read(4))[0] != 0:
            return False
        if not bitmap_clusters:
            return True
        bit_idx = cluster_idx - 2
        bm_ord, bm_off = divmod(bit_idx >> 3, bpc)
        if bm_ord >= len(bitmap_clusters):
            return False
        img.seek(cl_off(bitmap_clusters[bm_ord]) + bm_off)
        return (img.read(1)[0] & (1 << (bit_idx & 7))) == 0

    clusters_needed = (len(data) + bpc - 1) // bpc if data else 0
    allocated: list[int] = []
    for c in range(2, cluster_count + 2):
        if len(allocated) >= clusters_needed:
            break
        if is_free(c):
            allocated.append(c)
    if len(allocated) < clusters_needed:
        raise RuntimeError(f"Disk full — need {clusters_needed} clusters for {filename}")

    for i, c in enumerate(allocated):
        img.seek(fat_base + c * 4)
        img.write(struct.pack("<I", allocated[i + 1] if i + 1 < len(allocated) else 0xFFFFFFFF))
        mark_bitmap(c)
        img.seek(cl_off(c))
        img.write(data[i * bpc : (i + 1) * bpc].ljust(bpc, b"\x00"))

    utf16_units = [ord(ch) for ch in filename]
    name_len = len(utf16_units)
    if name_len == 0 or name_len > 255:
        raise ValueError(f"Invalid ExFAT filename length: {name_len}")
    name_entries = (name_len + 14) // 15
    total_entries = 2 + name_entries
    entries_per_cluster = bpc // 32

    target_rc, free_slot, target_data = None, None, bytearray()
    for rc in root_chain:
        img.seek(cl_off(rc))
        rc_data = bytearray(img.read(bpc))
        for i in range(entries_per_cluster - total_entries + 1):
            if all(rc_data[(i + k) * 32] == 0x00 or (rc_data[(i + k) * 32] & 0x80) == 0 for k in range(total_entries)):
                target_rc, free_slot, target_data = rc, i, rc_data
                break
        if free_slot is not None:
            break

    if free_slot is None or target_rc is None:
        new_rc = next((c for c in range(2, cluster_count + 2) if is_free(c)), None)
        if new_rc is None:
            raise RuntimeError("No free cluster to expand ExFAT root directory")
        img.seek(fat_base + root_chain[-1] * 4)
        img.write(struct.pack("<I", new_rc))
        img.seek(fat_base + new_rc * 4)
        img.write(struct.pack("<I", 0xFFFFFFFF))
        mark_bitmap(new_rc)
        target_rc, free_slot, target_data = new_rc, 0, bytearray(bpc)
        img.seek(cl_off(new_rc))
        img.write(target_data)

    file_ent = bytearray(32)
    file_ent[0], file_ent[1] = 0x85, 1 + name_entries
    struct.pack_into("<H", file_ent, 4, 0x20)
    struct.pack_into("<III", file_ent, 8, EXFAT_DEFAULT_DOS_TIMESTAMP, EXFAT_DEFAULT_DOS_TIMESTAMP, EXFAT_DEFAULT_DOS_TIMESTAMP)

    stream_ent = bytearray(32)
    stream_ent[0], stream_ent[1], stream_ent[3] = 0xC0, 0x01, name_len
    struct.pack_into("<H", stream_ent, 4, compute_exfat_name_hash(filename, upcase_map))
    struct.pack_into("<Q", stream_ent, 8, len(data))
    struct.pack_into("<I", stream_ent, 20, allocated[0] if allocated else 0)
    struct.pack_into("<Q", stream_ent, 24, len(data))

    entry_set = bytearray(file_ent) + stream_ent
    for ne in range(name_entries):
        name_ent = bytearray(32)
        name_ent[0] = 0xC1
        char_start = ne * 15
        for ci in range(min(15, name_len - char_start)):
            struct.pack_into("<H", name_ent, 2 + ci * 2, utf16_units[char_start + ci])
        entry_set.extend(name_ent)
    struct.pack_into("<H", entry_set, 2, compute_exfat_set_checksum(entry_set))
    target_data[free_slot * 32 : free_slot * 32 + len(entry_set)] = entry_set
    img.seek(cl_off(target_rc))
    img.write(bytes(target_data))


def _format_exfat_file(
    disk_img_path: pathlib.Path, label: str = "SERVO", cluster_size: str = "",
    volume_serial: int = EXFAT_VOLUME_SERIAL,
) -> None:
    """Format `disk_img_path` with mkfs.exfat and stamp deterministic volume serial."""
    mkfs_bin = shutil.which("mkfs.exfat") or "/usr/sbin/mkfs.exfat"
    if not os.path.isfile(mkfs_bin):
        raise FileNotFoundError("mkfs.exfat not found (install exfatprogs)")
    mkfs_cmd = [mkfs_bin, "-L", label] + (["-c", cluster_size] if cluster_size else []) + [str(disk_img_path)]
    subprocess.run(mkfs_cmd, check=True)
    with open(disk_img_path, "r+b") as img:
        stamp_exfat_volume_serial(img, volume_serial)


def _stage_disk_files(
    staging_dir: pathlib.Path,
    fonts: list[pathlib.Path],
    *,
    include_servo_elf: bool = True,
    servo_elf_override: str | os.PathLike[str] | None = None,
    with_flm: bool = False,
    flm_model_dir: str | os.PathLike[str] | None = None,
) -> list[pathlib.Path]:
    """Populate the staging directory with HR-OS ExFAT assets and return sorted paths."""
    if include_servo_elf:
        servo_elf = (
            pathlib.Path(servo_elf_override)
            if servo_elf_override is not None
            else PROJECT_ROOT / "boot" / "servo_user.elf"
        )
        if not servo_elf.is_file():
            raise FileNotFoundError(f"{servo_elf} not found!")
        servo_dst = staging_dir / "servo"
        shutil.copyfile(servo_elf, servo_dst)
        print(f"  + servo ({servo_dst.stat().st_size} bytes from {servo_elf.name})")

    page_src_env = os.environ.get("PAGE_HTML", "boot/servo_test.html")
    page_src = pathlib.Path(page_src_env)
    if not page_src.is_absolute():
        page_src = PROJECT_ROOT / page_src
    fallback_page = PROJECT_ROOT / "page.html"
    if page_src.is_file():
        shutil.copyfile(page_src, staging_dir / "page.html")
        print(f"  + page.html (from {page_src_env})")
    elif fallback_page.is_file():
        shutil.copyfile(fallback_page, staging_dir / "page.html")
        print("  + page.html")

    test_pages_dir = PROJECT_ROOT / "boot" / "test_pages"
    if test_pages_dir.is_dir():
        for tp in sorted(test_pages_dir.iterdir()):
            if tp.is_file():
                shutil.copyfile(tp, staging_dir / tp.name)

    hrapp_toolchain = PROJECT_ROOT / "boot" / "hrapp_toolchain.py"
    if hrapp_toolchain.is_file():
        res = subprocess.run(
            [sys.executable, "-B", str(hrapp_toolchain), "build-samples"],
            cwd=PROJECT_ROOT, capture_output=True, text=True, check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(f"hrapp_toolchain.py build-samples failed (rc={res.returncode}): {(res.stderr or res.stdout).strip()}")
    exfat_apps_dir = PROJECT_ROOT / "boot" / "exfat_apps"
    if exfat_apps_dir.is_dir():
        for app_file in sorted(exfat_apps_dir.iterdir()):
            if app_file.is_file():
                shutil.copyfile(app_file, staging_dir / app_file.name)

    for font_path in fonts:
        shutil.copyfile(font_path, staging_dir / font_path.name)
    logo_path = PROJECT_ROOT / "logo.png"
    if logo_path.is_file():
        shutil.copyfile(logo_path, staging_dir / "logo.png")
    (staging_dir / "hello.wasm").write_bytes(WASI_HELLO_WASM_BYTES)
    desktop_shell_path = PROJECT_ROOT / "boot" / "desktop_shell.html"
    if desktop_shell_path.is_file():
        shutil.copyfile(desktop_shell_path, staging_dir / "desktop_shell.html")
    _boot_dir = str(pathlib.Path(__file__).resolve().parent)
    if _boot_dir not in sys.path:
        sys.path.insert(0, _boot_dir)
    from hr_lang_paths import resolve_hr_frontend_wasm

    hr_frontend_wasm = resolve_hr_frontend_wasm(PROJECT_ROOT)
    if hr_frontend_wasm.is_file():
        shutil.copyfile(hr_frontend_wasm, staging_dir / "hr_frontend.wasm")
    for doom_hr in (
        "doom_engine.hr",
        "doom_levels.hr",
        "doom_textures.hr",
        "doom_vfx.hr",
        "doom_sprites.hr",
        "doom_weapons.hr",
        "doom_renderer.hr",
    ):
        doom_src = PROJECT_ROOT / "boot" / "src" / "apps" / doom_hr
        if doom_src.is_file():
            shutil.copyfile(doom_src, staging_dir / doom_hr)
    if with_flm or os.environ.get("HROS_FLM", "").strip() == "1":
        hrapp_pkg = PROJECT_ROOT / "boot" / "flm_port" / "flm-chat.hrapp"
        if not hrapp_pkg.is_file():
            subprocess.run(
                [sys.executable, "-B", str(PROJECT_ROOT / "boot" / "flm_port" / "package_flm_chat.py")],
                cwd=PROJECT_ROOT, check=True,
            )
        shutil.copyfile(hrapp_pkg, staging_dir / "flm-chat.hrapp")
        model_src_raw = flm_model_dir or os.environ.get("HROS_FLM_MODEL_DIR", "").strip() or None
        if model_src_raw is not None:
            model_src = pathlib.Path(model_src_raw)
            if not model_src.is_dir():
                raise FileNotFoundError(f"FLM model directory not found: {model_src}")
            for entry in sorted(model_src.iterdir()):
                if entry.is_file():
                    shutil.copyfile(entry, staging_dir / entry.name)
    staged = sorted(p for p in staging_dir.iterdir() if p.is_file())
    import json as _json
    index_entries = [{"name": p.name, "size": p.stat().st_size} for p in staged]
    (staging_dir / ".hros_exfat_index.json").write_text(
        _json.dumps(index_entries, separators=(",", ":")), encoding="utf-8"
    )
    return sorted(p for p in staging_dir.iterdir() if p.is_file())


def _create_sparse_image(path: pathlib.Path, size_bytes: int) -> None:
    """Create or resize a disk image file to `size_bytes` portably without shelling out to `truncate`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = "r+b" if path.exists() else "wb"
    with open(path, mode) as img_file:
        img_file.truncate(size_bytes)


def build_exfat_disk_image(
    output_img: str = "boot/servo_disk.img",
    *,
    servo_elf_path: str | None = None,
    disk_size_mb: int = DISK_SIZE_MB,
    copy_to_default: bool = True,
    with_flm: bool = False,
    flm_model_dir: str | None = None,
) -> int:
    """Build the standalone Servo ExFAT disk image and optionally copy to boot/disk.img."""
    os.chdir(PROJECT_ROOT)
    disk_img_path = pathlib.Path(output_img)
    print(f"=== HR-OS Servo ExFAT Disk Image Creator ({output_img}, {disk_size_mb}MB) ===")
    servo_elf = (
        pathlib.Path(servo_elf_path)
        if servo_elf_path is not None
        else PROJECT_ROOT / "boot" / "servo_user.elf"
    )
    if not servo_elf.is_file():
        print(f"ERROR: {servo_elf} not found!", file=sys.stderr)
        return 1
    fonts = [f for fn in FONT_NAMES if (f := resolve_dejavu_font(fn)) is not None]
    with tempfile.TemporaryDirectory(prefix="servo_disk_staging_") as staging_str:
        staged_files = _stage_disk_files(
            pathlib.Path(staging_str),
            fonts,
            include_servo_elf=True,
            servo_elf_override=servo_elf,
            with_flm=with_flm,
            flm_model_dir=flm_model_dir,
        )
        disk_img_path.unlink(missing_ok=True)
        _create_sparse_image(disk_img_path, disk_size_mb * 1024 * 1024)
        _format_exfat_file(disk_img_path, label="SERVO", cluster_size=os.environ.get("CLUSTER_SIZE", ""))
        with open(disk_img_path, "r+b") as img:
            bpc = read_exfat_cluster_size(img)
            for filepath in staged_files:
                data = filepath.read_bytes()
                clusters = (len(data) + bpc - 1) // bpc if data else 0
                print(f"  + Writing {filepath.name} ({len(data):,} bytes, {clusters} clusters)")
                write_file_to_exfat(img, filepath.name, data)
        default_disk_img = SCRIPT_DIR / "disk.img"
        if copy_to_default and os.path.realpath(str(disk_img_path)) != os.path.realpath(str(default_disk_img)):
            shutil.copyfile(disk_img_path, default_disk_img)
        print(f"✓ Disk image created: {output_img} ({disk_img_path.stat().st_size} bytes)")
    return 0


def _build_exfat_upcase_table() -> bytes:
    out = bytearray()
    for cp in range(0x00, 0x80):
        out.extend(struct.pack("<H", cp - 0x20 if 0x61 <= cp <= 0x7A else cp))
    return bytes(out)


def _build_minimal_exfat_volume(
    exfat_files: dict[str, bytes] | None = None,
    partition_offset: int = EXFAT_START_LBA,
    min_clusters: int = 64,
) -> bytes:
    """Create a pure-Python, `fsck.exfat -n`-clean ExFAT volume image in memory."""
    files_to_write = exfat_files if exfat_files is not None else {"readme.txt": b"HR-OS ExFAT Root Volume\n"}
    bps_shift, spc_shift = 9, 3
    spc = 1 << spc_shift
    bpc = SECTOR_SIZE * spc
    max_single_cluster_bitmap_clusters = bpc * 8
    needed = sum((len(d) + bpc - 1) // bpc if d else 0 for d in files_to_write.values())
    cluster_count = max(min_clusters, needed + 32)
    if cluster_count > max_single_cluster_bitmap_clusters:
        raise ValueError(
            f"ExFAT minimal volume requires {cluster_count} clusters, exceeding single-cluster "
            f"bitmap capacity ({max_single_cluster_bitmap_clusters} clusters)"
        )
    fat_offset = 24
    fat_length = max(8, ((cluster_count + 2) * 4 + SECTOR_SIZE - 1) // SECTOR_SIZE)
    heap_offset = fat_offset + fat_length
    total_sectors = heap_offset + cluster_count * spc
    bitmap_cluster, upcase_cluster, root_cluster = 2, 3, 4

    vol = bytearray(total_sectors * SECTOR_SIZE)
    vbr = bytearray(SECTOR_SIZE)
    vbr[0:3], vbr[3:11] = b"\xEB\x76\x90", b"EXFAT   "
    struct.pack_into("<QQ", vbr, 0x40, partition_offset, total_sectors)
    struct.pack_into("<IIIIIIHH", vbr, 0x50, fat_offset, fat_length, heap_offset, cluster_count, root_cluster, EXFAT_VOLUME_SERIAL, 0x0100, 0x0000)
    vbr[0x6C:0x71] = bytes((bps_shift, spc_shift, 1, 0x80, 0xFF))
    vbr[510:512] = b"\x55\xAA"

    boot_region = bytearray(12 * SECTOR_SIZE)
    boot_region[0:SECTOR_SIZE] = vbr
    for s_idx in range(1, 9):
        boot_region[s_idx * SECTOR_SIZE + 510 : s_idx * SECTOR_SIZE + 512] = b"\x55\xAA"
    boot_csum = compute_exfat_boot_checksum(boot_region[: 11 * SECTOR_SIZE])
    boot_region[11 * SECTOR_SIZE : 12 * SECTOR_SIZE] = struct.pack("<I", boot_csum) * (SECTOR_SIZE // 4)
    vol[0 : 12 * SECTOR_SIZE] = boot_region
    vol[12 * SECTOR_SIZE : 24 * SECTOR_SIZE] = boot_region
    struct.pack_into("<IIIII", vol, fat_offset * SECTOR_SIZE, 0xFFFFFFF8, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF)

    def cl_off(cluster: int) -> int:
        return (heap_offset + (cluster - 2) * spc) * SECTOR_SIZE

    vol[cl_off(bitmap_cluster)] = 0x07
    upcase_bytes = _build_exfat_upcase_table()
    vol[cl_off(upcase_cluster) : cl_off(upcase_cluster) + len(upcase_bytes)] = upcase_bytes

    root_off = cl_off(root_cluster)
    lbl = "HROS"
    lbl_ent = bytearray(32)
    lbl_ent[0], lbl_ent[1] = 0x83, len(lbl)
    lbl_ent[2 : 2 + len(lbl) * 2] = lbl.encode("utf-16le")
    bm_ent = bytearray(32)
    bm_ent[0] = 0x81
    struct.pack_into("<IQ", bm_ent, 20, bitmap_cluster, (cluster_count + 7) // 8)
    uc_ent = bytearray(32)
    uc_ent[0] = 0x82
    struct.pack_into("<I", uc_ent, 4, compute_exfat_table_checksum(upcase_bytes))
    struct.pack_into("<IQ", uc_ent, 20, upcase_cluster, len(upcase_bytes))
    vol[root_off : root_off + 96] = lbl_ent + bm_ent + uc_ent

    bio = io.BytesIO(bytes(vol))
    for fname, content in files_to_write.items():
        write_file_to_exfat(bio, fname, content)
    return bio.getvalue()


def _encode_gpt_partition_entry(
    type_guid_le: bytes, part_guid_le: bytes, starting_lba: int, ending_lba: int, name: str, attributes: int = 0
) -> bytes:
    return struct.pack(
        "<16s16sQQQ72s", type_guid_le, part_guid_le, starting_lba, ending_lba, attributes,
        name.encode("utf-16le")[:72].ljust(72, b"\x00"),
    )


def _encode_gpt_header(
    my_lba: int, alternate_lba: int, first_usable_lba: int, last_usable_lba: int,
    disk_guid_le: bytes, partition_entry_lba: int, entries_crc32: int,
) -> tuple[bytes, int]:
    hdr_raw = struct.pack(
        "<8sIIIIQQQQ16sQIII", GPT_HEADER_SIGNATURE, GPT_REVISION, GPT_HEADER_SIZE, 0, 0,
        my_lba, alternate_lba, first_usable_lba, last_usable_lba, disk_guid_le,
        partition_entry_lba, GPT_NUM_ENTRIES, GPT_ENTRY_SIZE, entries_crc32,
    )
    crc = zlib.crc32(hdr_raw) & 0xFFFFFFFF
    hdr = bytearray(SECTOR_SIZE)
    hdr[:GPT_HEADER_SIZE] = hdr_raw
    struct.pack_into("<I", hdr, 16, crc)
    return bytes(hdr), crc


def _build_protective_mbr(total_sectors: int) -> bytes:
    mbr = bytearray(SECTOR_SIZE)
    mbr[447:454] = b"\x00\x02\x00\xEE\xFF\xFF\xFF"
    struct.pack_into("<II", mbr, 454, 1, min(total_sectors - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xAA"
    return bytes(mbr)


def _write_gpt_image_layout(
    out_f: BinaryIO,
    esp_start_lba: int,
    esp_end_lba: int,
    exfat_start_lba: int,
    exfat_end_lba: int,
    write_esp: Callable[[BinaryIO], None],
    write_exfat: Callable[[BinaryIO], None],
) -> None:
    """Write Protective MBR, Primary/Backup GPT headers+entries, ESP, and ExFAT payloads."""
    first_usable_lba = ESP_START_LBA
    last_usable_lba = exfat_end_lba
    total_sectors = last_usable_lba + 34
    backup_entries_lba = total_sectors - 33
    backup_header_lba = total_sectors - 1

    entries_buf = bytearray(GPT_NUM_ENTRIES * GPT_ENTRY_SIZE)
    entries_buf[0:GPT_ENTRY_SIZE] = _encode_gpt_partition_entry(
        ESP_TYPE_GUID_LE, ESP_PART_GUID_LE, esp_start_lba, esp_end_lba, "HR-OS EFI System"
    )
    entries_buf[GPT_ENTRY_SIZE : 2 * GPT_ENTRY_SIZE] = _encode_gpt_partition_entry(
        BASIC_DATA_GUID_LE, EXFAT_PART_GUID_LE, exfat_start_lba, exfat_end_lba, "HR-OS ExFAT Root"
    )
    entries_bytes = bytes(entries_buf)
    entries_crc32 = zlib.crc32(entries_bytes) & 0xFFFFFFFF

    primary_hdr, _ = _encode_gpt_header(1, backup_header_lba, first_usable_lba, last_usable_lba, DISK_GUID_LE, 2, entries_crc32)
    backup_hdr, _ = _encode_gpt_header(backup_header_lba, 1, first_usable_lba, last_usable_lba, DISK_GUID_LE, backup_entries_lba, entries_crc32)

    out_f.truncate(total_sectors * SECTOR_SIZE)
    out_f.seek(0)
    out_f.write(_build_protective_mbr(total_sectors))
    out_f.seek(SECTOR_SIZE)
    out_f.write(primary_hdr)
    out_f.seek(2 * SECTOR_SIZE)
    out_f.write(entries_bytes)
    out_f.seek(esp_start_lba * SECTOR_SIZE)
    write_esp(out_f)
    out_f.seek(exfat_start_lba * SECTOR_SIZE)
    write_exfat(out_f)
    out_f.seek(backup_entries_lba * SECTOR_SIZE)
    out_f.write(entries_bytes)
    out_f.seek(backup_header_lba * SECTOR_SIZE)
    out_f.write(backup_hdr)


def build_uefi_pe32plus_executable(arch: str = "x86_64") -> bytes:
    """Construct a valid 1,024-byte (2-sector) PE32+ UEFI Application (BOOTX64.EFI / BOOTAA64.EFI)."""
    pe = bytearray(2 * SECTOR_SIZE)
    is_arm64 = arch.lower() in ("aarch64", "arm64")
    machine = IMAGE_FILE_MACHINE_ARM64 if is_arm64 else IMAGE_FILE_MACHINE_AMD64
    kernel_entry = AARCH64_KERNEL_ENTRY_PHYS_ADDR if is_arm64 else KERNEL_ENTRY_PHYS_ADDR
    efi_name = "BOOTAA64.EFI" if is_arm64 else "BOOTX64.EFI"

    if is_arm64:
        code_stub = bytes.fromhex(
            "ff8301d1fd7b00a9f35301a9f55b02a9fd030091f30300aaf40301aa540600b4"
            "16ffff10d606409144070010851840a9c51a00a9851841a9c51a01a9"
            "802240f981070010030440f960003fd6953240f980050010e1031faae2c30091a3a240f960003fd6"
            "c00100b5e41b40f9840100b4840c40f9850c40f9860440f9c70440b9c80840b9c92040b929751e53"
            "c54200f8c70e00b9c81200b9c91600b905f881d2e51f00f9e0e30091c1020191e2030191e3230191"
            "e4430191a51e40f9a0003fd6e00313aae12340f9a37640f960003fd6"
            "e00316aae1031faae2031faa1044a8d200021fd6"
            "000080d2f55b42a9f35341a9fd7b40a9ff830191c0035fd61f2003d5"
        )
    else:
        code_stub = bytes.fromhex(
            "554889e553565741544883ec604889cf4889d64885f60f84d3000000"
            "4c8d25dd0f0000488d05e6000000488b0849890c24488b480849894c2408"
            "488b481049894c2410488b481849894c2418488b4e40488d15d9000000ff5108"
            "488b5e60488d0d9b00000031d24c8d45d8ff93400100004885c07539488b45d84885c07430"
            "488b4018488b4818488b5008448b4204448b4a08448b522041c1e202"
            "49894c2404458944240c45894c24104589542414"
            "48c745d0c00f0000488d4dd0498d5424404c8d45c84c8d4dc0488d45b84889442420ff5338"
            "4889f9488b55c8ff93e80000004c89e731f631d2b800001000ffe0"
            "31c04883c460415c5f5e5b5dc30f1f4000"
        )

    gop_handoff = struct.pack(
        "<IQIIIII", GOP_HANDOFF_MAGIC, GOP_DEFAULT_FB_BASE, GOP_DEFAULT_WIDTH,
        GOP_DEFAULT_HEIGHT, GOP_DEFAULT_PITCH, GOP_DEFAULT_BPP, kernel_entry,
    )
    banner_str = f"HR-OS UEFI GOP Bootloader ({efi_name})"
    banner_utf16 = f"{banner_str}\r\n\0".encode("utf-16le")
    banner = f"{banner_str}\0".encode("ascii")

    text_payload = bytearray(0x188 + len(banner))
    text_payload[0x000 : len(code_stub)] = code_stub
    text_payload[0x100 : 0x100 + len(EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID_LE)] = EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID_LE
    text_payload[0x110 : 0x110 + len(gop_handoff)] = gop_handoff
    text_payload[0x130 : 0x130 + len(banner_utf16)] = banner_utf16
    text_payload[0x188 : 0x188 + len(banner)] = banner

    pe[0:2] = PE_DOS_MAGIC
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = PE_SIGNATURE
    struct.pack_into("<HHIIIHH", pe, 0x84, machine, 3, 0, 0, 0, 240, 0x0206)
    struct.pack_into("<HBBIIIII", pe, 0x98, PE32PLUS_MAGIC, 14, 0, 0x200, 0x1000, 0, 0x1000, 0x1000)
    struct.pack_into("<QII", pe, 0x98 + 24, 0x0000000140000000, 0x1000, 0x200)
    struct.pack_into("<II", pe, 0x98 + 56, 0x4000, 0x200)
    struct.pack_into("<HH", pe, 0x98 + 68, IMAGE_SUBSYSTEM_EFI_APPLICATION, 0)
    struct.pack_into("<I", pe, 0x98 + 108, 16)

    for off, sname, vsize, vaddr, raw_sz, raw_ptr, chars in (
        (0x188, b".text\x00\x00\x00", len(text_payload), 0x1000, 512, 0x200, 0x60000020),
        (0x1B0, b".data\x00\x00\x00", 0x1000, 0x2000, 0, 0, 0xC0000080),
        (0x1D8, b".reloc\x00\x00", 8, 0x3000, 0, 0, 0x42000040),
    ):
        struct.pack_into("<8sIIIIIIHHI", pe, off, sname, vsize, vaddr, raw_sz, raw_ptr, 0, 0, 0, 0, chars)

    pe[0x200 : 0x200 + len(text_payload)] = text_payload
    return bytes(pe)


def verify_uefi_pe32plus_executable(pe_bytes: bytes) -> UefiVerifyResult:
    """Validate MS-DOS header, PE32+ signature, COFF Machine, EFI_APPLICATION subsystem, and sections."""
    if len(pe_bytes) < 2 * SECTOR_SIZE or pe_bytes[:2] != PE_DOS_MAGIC:
        return {"valid": False, "error": "Missing MZ DOS header"}
    e_lfanew = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if e_lfanew + 344 > len(pe_bytes) or pe_bytes[e_lfanew : e_lfanew + 4] != PE_SIGNATURE:
        return {"valid": False, "error": "Invalid PE signature or e_lfanew"}
    machine, num_sections, _ts, _sym, _nsym, opt_hdr_size, _chars = struct.unpack_from("<HHIIIHH", pe_bytes, e_lfanew + 4)
    if machine not in (IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64) or num_sections < 2 or opt_hdr_size < 112:
        return {"valid": False, "error": f"Invalid COFF header (machine={machine:#x})"}

    opt_off = e_lfanew + 24
    opt_magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
    entry_rva = struct.unpack_from("<I", pe_bytes, opt_off + 16)[0]
    subsystem = struct.unpack_from("<H", pe_bytes, opt_off + 68)[0]
    if opt_magic != PE32PLUS_MAGIC or subsystem != IMAGE_SUBSYSTEM_EFI_APPLICATION or entry_rva != 0x1000:
        return {"valid": False, "error": "Invalid PE32+ optional header"}

    sec_off = opt_off + opt_hdr_size
    sec_name, vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<8sIIII", pe_bytes, sec_off)
    if sec_name.rstrip(b"\x00") != b".text" or vaddr != 0x1000 or raw_ptr != 0x200 or raw_size < 256 or not (256 <= vsize <= raw_size):
        return {"valid": False, "error": "Invalid .text section header or VirtualSize"}

    has_data = any(
        pe_bytes[sec_off + i * 40 : sec_off + i * 40 + 8].rstrip(b"\x00") == b".data"
        and (struct.unpack_from("<I", pe_bytes, sec_off + i * 40 + 36)[0] & 0xA0000000) == 0x80000000
        for i in range(num_sections)
        if sec_off + i * 40 + 40 <= len(pe_bytes)
    )
    if not has_data:
        return {"valid": False, "error": "Missing W^X writable .data section"}

    text_sec = pe_bytes[raw_ptr : raw_ptr + vsize]
    if text_sec.startswith((bytes.fromhex("31c0c3"), bytes.fromhex("000080d2c0035fd6"))):
        return {"valid": False, "error": ".text starts with dummy return stub"}
    if EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID_LE not in text_sec:
        return {"valid": False, "error": "Missing EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID in .text"}

    if machine == IMAGE_FILE_MACHINE_AMD64:
        required_seqs = (
            bytes.fromhex("488b4e40"), bytes.fromhex("ff5108"), bytes.fromhex("488b5e60"),
            bytes.fromhex("ff9340010000"), bytes.fromhex("ff5338"), bytes.fromhex("ff93e8000000"),
            bytes.fromhex("b800001000ffe0"),
        )
        handoff_entry = KERNEL_ENTRY_PHYS_ADDR
    else:
        required_seqs = (
            bytes.fromhex("a51e40f9a0003fd6"), bytes.fromhex("a37640f960003fd6"),
            bytes.fromhex("e00316aae1031faae2031faa"), struct.pack("<II", 0xD2A84410, 0xD61F0200),
        )
        handoff_entry = AARCH64_KERNEL_ENTRY_PHYS_ADDR
    for seq in required_seqs:
        if seq not in text_sec:
            return {"valid": False, "error": f"Missing UEFI code sequence {seq.hex()}"}

    return {
        "valid": True, "machine": machine, "subsystem": subsystem, "entry_rva": entry_rva,
        "gop_protocol_guid_present": True, "kernel_handoff_entry": handoff_entry,
    }


def build_gpt_bootable_disk_image(
    output_path: str | os.PathLike[str] | None = None,
    exfat_image_bytes: bytes | dict[str, bytes] | None = None,
    exfat_files: dict[str, bytes] | None = None,
    *,
    esp_files: dict[str, bytes] | None = None,
) -> bytes:
    """Construct a compact in-memory Protective-MBR + GPT bootable disk image (ESP + ExFAT)."""
    if isinstance(exfat_image_bytes, dict):
        if esp_files is None:
            esp_files = exfat_image_bytes
        raw_exfat = _build_minimal_exfat_volume(exfat_files)
    elif exfat_image_bytes is None:
        raw_exfat = _build_minimal_exfat_volume(exfat_files)
    else:
        raw_exfat = bytes(exfat_image_bytes)
        if exfat_files:
            bio = io.BytesIO(raw_exfat)
            for fname, content in exfat_files.items():
                write_file_to_exfat(bio, fname, content)
            raw_exfat = bio.getvalue()
    if len(raw_exfat) % SECTOR_SIZE != 0:
        raw_exfat += b"\x00" * (SECTOR_SIZE - (len(raw_exfat) % SECTOR_SIZE))

    exfat_end_lba = EXFAT_START_LBA + max(1, len(raw_exfat) // SECTOR_SIZE) - 1
    uefi_pe = build_uefi_pe32plus_executable("x86_64")
    esp_buf = bytearray((ESP_END_LBA - ESP_START_LBA + 1) * SECTOR_SIZE)
    esp_buf[: len(uefi_pe)] = uefi_pe
    if esp_files:
        cursor = len(uefi_pe)
        for _, payload in sorted(esp_files.items()):
            chunk = payload[: max(0, len(esp_buf) - cursor)]
            esp_buf[cursor : cursor + len(chunk)] = chunk
            cursor += len(chunk)

    out_bio = io.BytesIO()
    _write_gpt_image_layout(
        out_bio, ESP_START_LBA, ESP_END_LBA, EXFAT_START_LBA, exfat_end_lba,
        lambda f: f.write(esp_buf), lambda f: f.write(raw_exfat),
    )
    result = out_bio.getvalue()
    if output_path is not None:
        out_p = pathlib.Path(output_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(result)
    return result


def _build_grub_efi_binary(tmp_path: pathlib.Path, kernel_name: str, arch: str) -> tuple[pathlib.Path, str]:
    """Build standalone GRUB UEFI executable (`BOOTX64.EFI`) with serial console."""
    is_arm64 = arch.lower() in ("aarch64", "arm64")
    if is_arm64:
        raise ValueError(
            "GRUB --gpt-uefi image creation is unsupported for aarch64 "
            "(GRUB arm64-efi does not provide the x86 multiboot module)"
        )
    efi_name = "BOOTX64.EFI"
    out_efi = tmp_path / efi_name
    grub_cfg = tmp_path / "grub.cfg"
    grub_cfg.write_text(
        "serial --unit=0 --speed=115200\n"
        "terminal_input serial console\n"
        "terminal_output serial console\n"
        "set timeout=0\n"
        "set default=0\n"
        'menuentry "HR-OS Microkernel" {\n'
        "    insmod efi_gop\n"
        f"    search --no-floppy --file --set=root /boot/{kernel_name}\n"
        f"    multiboot /boot/{kernel_name}\n"
        "    boot\n"
        "}\n",
        encoding="utf-8",
    )
    grub_fmt = "x86_64-efi"
    grub_bin = shutil.which("grub-mkstandalone")
    if grub_bin and pathlib.Path(f"/usr/lib/grub/{grub_fmt}").is_dir():
        modules = "part_gpt fat multiboot normal serial terminal configfile search search_fs_file efi_gop all_video"
        subprocess.run(
            [grub_bin, "-O", grub_fmt, "--fonts=", "--locales=", "--themes=", f"--modules={modules}",
             "-o", str(out_efi), f"boot/grub/grub.cfg={grub_cfg}"],
            check=True,
        )
        return out_efi, efi_name
    raise FileNotFoundError("grub-mkstandalone and /usr/lib/grub/x86_64-efi are required for --gpt-uefi x86_64")


def build_ovmf_uefi_gpt_disk_image(
    output_path: str | os.PathLike[str],
    kernel_path: str | os.PathLike[str] | None = None,
    size_mb: int = DEFAULT_GPT_UEFI_SIZE_MB,
    arch: str = "x86_64",
    exfat_files: dict[str, bytes] | None = None,
    include_servo_elf: bool = False,
) -> pathlib.Path:
    """Build an OVMF-bootable GPT disk image with a real FAT32 ESP and `fsck.exfat -n`-clean ExFAT root."""
    is_arm64 = arch.lower() in ("aarch64", "arm64")
    if kernel_path is None:
        kernel_file = PROJECT_ROOT / ("boot/kernel_aarch64.elf" if is_arm64 else "boot/kernel_full_mb.elf")
    else:
        kernel_file = pathlib.Path(kernel_path)
        if not kernel_file.is_absolute():
            kernel_file = (PROJECT_ROOT / kernel_file).resolve()
    if not kernel_file.is_file():
        raise FileNotFoundError(f"Kernel ELF not found for --gpt-uefi: {kernel_file}")
    has_mtools = all(shutil.which(tool) for tool in ("mformat", "mmd", "mcopy"))

    kernel_mb = (kernel_file.stat().st_size + (1024 * 1024) - 1) // (1024 * 1024)
    esp_mb = max(UEFI_GPT_ESP_SIZE_MB, kernel_mb + 12)
    out_path = pathlib.Path(output_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="hros_gpt_uefi_") as tmp_str:
        tmp_path = pathlib.Path(tmp_str)
        efi_bin, efi_name = _build_grub_efi_binary(tmp_path, kernel_file.name, arch)

        esp_img = tmp_path / "esp_fat32.img"
        if has_mtools:
            _create_sparse_image(esp_img, esp_mb * 1024 * 1024)
            subprocess.run(["mformat", "-i", str(esp_img), "-F", "-v", "HROS_EFI", "::"], check=True)
            for esp_dir in ("::/EFI", "::/EFI/BOOT", "::/boot"):
                subprocess.run(["mmd", "-i", str(esp_img), esp_dir], check=True)
            subprocess.run(["mcopy", "-i", str(esp_img), str(efi_bin), f"::/EFI/BOOT/{efi_name}"], check=True)
            subprocess.run(["mcopy", "-i", str(esp_img), str(kernel_file), f"::/boot/{kernel_file.name}"], check=True)
        else:
            import fat32_builder

            fat32_builder.write_fat32_esp_file(
                esp_img,
                esp_mb * 1024 * 1024,
                {
                    f"/EFI/BOOT/{efi_name}": efi_bin.read_bytes(),
                    f"/boot/{kernel_file.name}": kernel_file.read_bytes(),
                },
                volume_label="HROS_EFI",
            )

        esp_start_lba = UEFI_GPT_ESP_START_LBA
        esp_end_lba = esp_start_lba + (esp_img.stat().st_size // SECTOR_SIZE) - 1
        exfat_start_lba = esp_end_lba + 1

        staged_entries: list[tuple[str, bytes]] = []
        if exfat_files is not None:
            staged_entries = list(exfat_files.items())
        else:
            stage_dir = tmp_path / "exfat_stage"
            stage_dir.mkdir()
            fonts = [f for fn in FONT_NAMES if (f := resolve_dejavu_font(fn)) is not None]
            for fp in _stage_disk_files(stage_dir, fonts, include_servo_elf=include_servo_elf):
                staged_entries.append((fp.name, fp.read_bytes()))

        staged_bytes = sum(len(d) for _, d in staged_entries)
        min_exfat_mb = (staged_bytes + (1024 * 1024) - 1) // (1024 * 1024) + 6
        exfat_mb = max(4, size_mb - esp_mb - 2, min_exfat_mb)
        exfat_img = tmp_path / "exfat_root.img"
        mkfs_bin = shutil.which("mkfs.exfat") or "/usr/sbin/mkfs.exfat"
        if os.path.isfile(mkfs_bin):
            _create_sparse_image(exfat_img, exfat_mb * 1024 * 1024)
            _format_exfat_file(exfat_img, label="HROS")
            with open(exfat_img, "r+b") as eimg:
                for fname, payload in staged_entries:
                    write_file_to_exfat(eimg, fname, payload)
        else:
            exfat_img.write_bytes(
                _build_minimal_exfat_volume(
                    dict(staged_entries), partition_offset=exfat_start_lba,
                    min_clusters=max(64, (exfat_mb * 1024 * 1024) // 4096),
                )
            )

        exfat_sectors = (exfat_img.stat().st_size + SECTOR_SIZE - 1) // SECTOR_SIZE
        exfat_end_lba = exfat_start_lba + exfat_sectors - 1

        def copy_file_into(src_p: pathlib.Path, dst_f: BinaryIO) -> None:
            with open(src_p, "rb") as sf:
                shutil.copyfileobj(sf, dst_f)

        with open(out_path, "wb") as out_f:
            _write_gpt_image_layout(
                out_f, esp_start_lba, esp_end_lba, exfat_start_lba, exfat_end_lba,
                lambda f: copy_file_into(esp_img, f), lambda f: copy_file_into(exfat_img, f),
            )

    print(
        f"✓ Built OVMF GPT/UEFI image: {out_path} ({out_path.stat().st_size:,} bytes, "
        f"ESP={esp_start_lba}..{esp_end_lba}, ExFAT={exfat_start_lba}..{exfat_end_lba})"
    )
    return out_path


def _parse_gpt_header_sector(
    sector: bytes, expected_my_lba: int, expected_alt_lba: int, expected_entry_lba: int
) -> tuple[bool, str, int, int, int, bytes, int]:
    (sig, rev, hdr_size, hdr_crc, _res, my_lba, alt_lba, first_u, last_u,
     disk_guid, entry_lba, num_entries, entry_size, entries_crc) = struct.unpack_from("<8sIIIIQQQQ16sQIII", sector, 0)
    if (
        sig != GPT_HEADER_SIGNATURE or rev != GPT_REVISION or hdr_size != GPT_HEADER_SIZE
        or my_lba != expected_my_lba or alt_lba != expected_alt_lba or entry_lba != expected_entry_lba
        or num_entries != GPT_NUM_ENTRIES or entry_size != GPT_ENTRY_SIZE
    ):
        return False, "GPT header fields invalid", 0, 0, 0, b"", 0
    zeroed = bytearray(sector[:GPT_HEADER_SIZE])
    struct.pack_into("<I", zeroed, 16, 0)
    if (zlib.crc32(zeroed) & 0xFFFFFFFF) != hdr_crc:
        return False, "GPT header CRC32 mismatch", 0, 0, 0, b"", 0
    return True, "", hdr_crc, first_u, last_u, disk_guid, entries_crc


def verify_gpt_disk_image(image_bytes: bytes) -> GptVerifyResult:
    """Validate Protective MBR, Primary/Backup GPT headers & CRC32s, ESP (PE32+ or FAT32), and ExFAT VBR."""
    if len(image_bytes) < 100 * SECTOR_SIZE or len(image_bytes) % SECTOR_SIZE != 0:
        return {"valid": False, "error": "Image size too small or not sector-aligned"}
    total_sectors = len(image_bytes) // SECTOR_SIZE
    mbr = image_bytes[0:SECTOR_SIZE]
    mbr_type = mbr[450]
    mbr_first_lba, mbr_num_sectors = struct.unpack_from("<II", mbr, 454)
    if mbr[510:512] != b"\x55\xAA" or mbr_type != 0xEE or mbr_first_lba != 1 or mbr_num_sectors != min(total_sectors - 1, 0xFFFFFFFF):
        return {"valid": False, "error": "Invalid Protective MBR"}

    ok_p, err_p, pri_crc, pri_first, pri_last, pri_guid, pri_ecrc = _parse_gpt_header_sector(
        image_bytes[SECTOR_SIZE : 2 * SECTOR_SIZE], 1, total_sectors - 1, 2
    )
    if not ok_p:
        return {"valid": False, "error": f"Primary {err_p}"}
    bak_lba, bak_ent_lba = total_sectors - 1, total_sectors - 33
    ok_b, err_b, bak_crc, bak_first, bak_last, bak_guid, bak_ecrc = _parse_gpt_header_sector(
        image_bytes[bak_lba * SECTOR_SIZE : (bak_lba + 1) * SECTOR_SIZE], bak_lba, 1, bak_ent_lba
    )
    if not ok_b or (bak_first, bak_last, bak_guid, bak_ecrc) != (pri_first, pri_last, pri_guid, pri_ecrc):
        return {"valid": False, "error": f"Backup {err_b or 'GPT header mismatch'}"}

    entries_len = GPT_NUM_ENTRIES * GPT_ENTRY_SIZE
    pri_entries = image_bytes[2 * SECTOR_SIZE : 2 * SECTOR_SIZE + entries_len]
    bak_entries = image_bytes[bak_ent_lba * SECTOR_SIZE : bak_ent_lba * SECTOR_SIZE + entries_len]
    if pri_entries != bak_entries or (zlib.crc32(pri_entries) & 0xFFFFFFFF) != pri_ecrc:
        return {"valid": False, "error": "Partition entry array mismatch or CRC32 failure"}

    p0_type, _, p0_start, p0_end, _, p0_name = struct.unpack_from("<16s16sQQQ72s", pri_entries, 0)
    p1_type, _, p1_start, p1_end, _, p1_name = struct.unpack_from("<16s16sQQQ72s", pri_entries, GPT_ENTRY_SIZE)
    if p0_type != ESP_TYPE_GUID_LE or p0_start < pri_first or p0_end < p0_start:
        return {"valid": False, "error": "Partition 0 (ESP) metadata invalid"}
    if p1_type != BASIC_DATA_GUID_LE or p1_start <= p0_end or p1_end > pri_last:
        return {"valid": False, "error": "Partition 1 (ExFAT) metadata invalid"}

    exfat_vbr = image_bytes[p1_start * SECTOR_SIZE : (p1_start + 1) * SECTOR_SIZE]
    if exfat_vbr[3:11] != b"EXFAT   " or exfat_vbr[510:512] != b"\x55\xAA":
        return {"valid": False, "error": "Invalid ExFAT VBR at Partition 1"}

    esp_head = image_bytes[p0_start * SECTOR_SIZE : p0_start * SECTOR_SIZE + 2 * SECTOR_SIZE]
    res: GptVerifyResult = {
        "valid": True, "total_sectors": total_sectors, "protective_mbr_type": mbr_type,
        "esp_start_lba": p0_start, "esp_end_lba": p0_end, "exfat_start_lba": p1_start, "exfat_end_lba": p1_end,
        "header_crc32": pri_crc, "backup_header_crc32": bak_crc, "entries_crc32": pri_ecrc,
        "esp_name": p0_name.decode("utf-16le", errors="ignore").rstrip("\x00"),
        "exfat_name": p1_name.decode("utf-16le", errors="ignore").rstrip("\x00"),
        "exfat_oem": "EXFAT   ",
    }
    if esp_head[0x52:0x5A] == b"FAT32   " and esp_head[510:512] == b"\x55\xAA":
        res["esp_fs_type"] = "FAT32"
        return res

    pe_info = verify_uefi_pe32plus_executable(esp_head)
    if not pe_info.get("valid"):
        return {"valid": False, "error": pe_info.get("error", "Invalid ESP payload")}
    res.update({
        "esp_fs_type": "PE32+", "uefi_pe32plus_valid": True, "uefi_subsystem": pe_info["subsystem"],
        "uefi_machine": pe_info["machine"], "uefi_entry_rva": pe_info["entry_rva"],
        "gop_protocol_guid_present": pe_info["gop_protocol_guid_present"],
        "kernel_handoff_entry": pe_info["kernel_handoff_entry"],
    })
    return res


def parse_and_verify_gpt_image(image_bytes: bytes) -> GptVerifyResult:
    """Alias for verify_gpt_disk_image."""
    return verify_gpt_disk_image(image_bytes)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create an ExFAT or OVMF-bootable GPT/UEFI disk image for HR-OS.")
    parser.add_argument("--gpt-uefi", action="store_true", help="Build an OVMF-bootable GPT image (FAT32 ESP + ExFAT).")
    parser.add_argument("--kernel", default=None, help="Kernel ELF path for --gpt-uefi.")
    parser.add_argument("--size-mb", type=int, default=None, help="Disk size in MiB.")
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64", help="Target arch for --gpt-uefi.")
    parser.add_argument("--include-servo", action="store_true", help="Include boot/servo_user.elf in --gpt-uefi ExFAT.")
    parser.add_argument("--servo-elf", default=None, help="Override Servo ELF path staged as /servo.")
    parser.add_argument("--with-flm", action="store_true", help="Stage optional flm-chat.hrapp onto ExFAT.")
    parser.add_argument("--flm-model-dir", default=None, help="Optional local model directory staged onto ExFAT.")
    parser.add_argument("--no-copy-default", action="store_true", help="Do not overwrite boot/disk.img.")
    parser.add_argument("output_img", nargs="?", default=None, help="Output disk image path.")
    args = parser.parse_args(argv)
    if args.gpt_uefi:
        build_ovmf_uefi_gpt_disk_image(
            output_path=args.output_img or "boot/hros_uefi.img",
            kernel_path=args.kernel,
            size_mb=args.size_mb or DEFAULT_GPT_UEFI_SIZE_MB,
            arch=args.arch,
            include_servo_elf=args.include_servo,
        )
        return 0
    return build_exfat_disk_image(
        args.output_img or "boot/servo_disk.img",
        servo_elf_path=args.servo_elf,
        disk_size_mb=args.size_mb or DISK_SIZE_MB,
        copy_to_default=not args.no_copy_default,
        with_flm=args.with_flm,
        flm_model_dir=args.flm_model_dir,
    )


if __name__ == "__main__":
    sys.exit(main())
