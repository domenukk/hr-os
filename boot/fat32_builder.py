#!/usr/bin/env python3
"""Pure-Python FAT32 EFI System Partition (ESP) builder and reader.

Produces standard FAT32-compliant disk images (BPB, backup boot sector,
FSInfo + backup FSInfo, dual FATs, VFAT LFN + 8.3 directory entries, and
multi-cluster directories/files) that pass `fsck.vfat -n` cleanly without
requiring external `mtools` (`mformat`/`mmd`/`mcopy`) binaries.
"""

from __future__ import annotations

import pathlib
import struct
import sys

sys.dont_write_bytecode = True

SECTOR_SIZE = 512
RESERVED_SECTORS = 32
NUM_FATS = 2
BACKUP_BOOT_SECTOR = 6
FSINFO_SECTOR = 1
BACKUP_FSINFO_SECTOR = 7
ROOT_CLUSTER = 2
MIN_FAT32_CLUSTERS = 65_525
FAT32_EOC = 0x0FFF_FFFF
FAT32_MEDIA_ENTRY = 0x0FFF_FFF8
FAT32_DIRTY_CLEAN_ENTRY = 0x0FFF_FFFF
FAT32_VOLUME_SERIAL = 0x4852_4F53  # "HROS"

ATTR_READ_ONLY = 0x01
ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20
ATTR_LFN = 0x0F

FSINFO_LEAD_SIG = 0x4161_5252
FSINFO_STRUC_SIG = 0x6141_7272
FSINFO_TRAIL_SIG = 0xAA55_0000

DEFAULT_DOS_DATE = ((2026 - 1980) << 9) | (1 << 5) | 1
DEFAULT_DOS_TIME = 0

SHORT_NAME_VALID_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789$%'-_@~`!(){}^#&"
)
INVALID_FAT32_CHARS = frozenset('\\/:*?"<>|')
MAX_FAT32_LFN_CODE_UNITS = 255


def _validate_fat32_component(name: str) -> list[int]:
    if not name or name in (".", ".."):
        raise ValueError(f"Invalid FAT32 path component: {name!r}")
    if name.endswith(" ") or name.endswith("."):
        raise ValueError(f"FAT32 component cannot end with space or dot: {name!r}")
    for ch in name:
        if ord(ch) < 0x20 or ch in INVALID_FAT32_CHARS:
            raise ValueError(f"Illegal FAT32 character {ch!r} in component {name!r}")
    raw_utf16 = name.encode("utf-16-le")
    code_units = list(struct.unpack(f"<{len(raw_utf16) // 2}H", raw_utf16))
    if not (1 <= len(code_units) <= MAX_FAT32_LFN_CODE_UNITS):
        raise ValueError(
            f"FAT32 component exceeds {MAX_FAT32_LFN_CODE_UNITS} UTF-16 code units: {name!r}"
        )
    return code_units


def _lfn_checksum(short_name_11: bytes) -> int:
    chk = 0
    for b in short_name_11:
        chk = (((chk & 1) << 7) + (chk >> 1) + b) & 0xFF
    return chk


def _is_exact_83_name(name: str) -> bool:
    if not name or name in (".", "..") or name.startswith(".") or name.endswith("."):
        return False
    parts = name.split(".")
    if len(parts) > 2:
        return False
    stem = parts[0]
    ext = parts[1] if len(parts) == 2 else ""
    if not (1 <= len(stem) <= 8) or len(ext) > 3:
        return False
    return all(ch in SHORT_NAME_VALID_CHARS for ch in stem) and all(
        ch in SHORT_NAME_VALID_CHARS for ch in ext
    )


def _format_exact_83(name: str) -> bytes:
    parts = name.split(".")
    stem = parts[0].ljust(8, " ")
    ext = (parts[1] if len(parts) == 2 else "").ljust(3, " ")
    return (stem + ext).encode("ascii")


def _sanitize_83_component(raw: str) -> str:
    cleaned = []
    for ch in raw.upper():
        if ch in SHORT_NAME_VALID_CHARS:
            cleaned.append(ch)
        elif ch not in (" ", "."):
            cleaned.append("_")
    return "".join(cleaned)


def _make_short_name(name: str, used_short_names: set[bytes]) -> tuple[bytes, bool]:
    if _is_exact_83_name(name):
        short_11 = _format_exact_83(name)
        if short_11 not in used_short_names:
            used_short_names.add(short_11)
            return short_11, False

    stripped = name.lstrip(".")
    if "." in stripped:
        raw_stem, raw_ext = stripped.rsplit(".", 1)
    else:
        raw_stem, raw_ext = stripped, ""
    stem = _sanitize_83_component(raw_stem) or "FILE"
    ext = _sanitize_83_component(raw_ext)[:3].ljust(3, " ")

    for seq in range(1, 1000):
        suffix = f"~{seq}"
        prefix = stem[: 8 - len(suffix)]
        candidate = (prefix + suffix).ljust(8, " ") + ext
        cand_bytes = candidate.encode("ascii")
        if cand_bytes not in used_short_names:
            used_short_names.add(cand_bytes)
            return cand_bytes, True
    raise ValueError(f"Exhausted FAT32 8.3 short-name aliases for {name!r}")


def _encode_lfn_entries(name: str, short_11: bytes) -> bytes:
    code_units = _validate_fat32_component(name)
    checksum = _lfn_checksum(short_11)
    chunks = [code_units[i : i + 13] for i in range(0, len(code_units), 13)]
    out = bytearray()
    total = len(chunks)
    for idx in range(total - 1, -1, -1):
        seq = idx + 1
        if idx == total - 1:
            seq |= 0x40
        units = list(chunks[idx])
        if len(units) < 13:
            units.append(0x0000)
            while len(units) < 13:
                units.append(0xFFFF)
        entry = bytearray(32)
        entry[0] = seq
        struct.pack_into("<5H", entry, 1, *units[0:5])
        entry[11] = ATTR_LFN
        entry[12] = 0
        entry[13] = checksum
        struct.pack_into("<6H", entry, 14, *units[5:11])
        struct.pack_into("<H", entry, 26, 0)
        struct.pack_into("<2H", entry, 28, *units[11:13])
        out.extend(entry)
    return bytes(out)


def _encode_dir_entry(
    short_11: bytes, attr: int, first_cluster: int, file_size: int
) -> bytes:
    entry = bytearray(32)
    entry[0:11] = short_11
    entry[11] = attr
    entry[12] = 0
    entry[13] = 0
    struct.pack_into("<H", entry, 14, DEFAULT_DOS_TIME)
    struct.pack_into("<H", entry, 16, DEFAULT_DOS_DATE)
    struct.pack_into("<H", entry, 18, DEFAULT_DOS_DATE)
    struct.pack_into("<H", entry, 20, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", entry, 22, DEFAULT_DOS_TIME)
    struct.pack_into("<H", entry, 24, DEFAULT_DOS_DATE)
    struct.pack_into("<H", entry, 26, first_cluster & 0xFFFF)
    struct.pack_into("<I", entry, 28, file_size & 0xFFFF_FFFF)
    return bytes(entry)


def _compute_fat32_geometry(size_bytes: int) -> tuple[int, int, int, int]:
    if size_bytes <= 0 or size_bytes % SECTOR_SIZE != 0:
        raise ValueError("FAT32 image size must be a positive multiple of 512 bytes")
    total_sectors = size_bytes // SECTOR_SIZE
    best: tuple[int, int, int, int] | None = None
    spc = 1
    while spc <= 64:
        fat_sectors = 1
        seen: set[int] = set()
        resolved: tuple[int, int, int, int] | None = None
        for _ in range(32):
            data_sectors = total_sectors - RESERVED_SECTORS - NUM_FATS * fat_sectors
            if data_sectors <= 0:
                break
            num_clusters = data_sectors // spc
            needed = ((num_clusters + 2) * 4 + SECTOR_SIZE - 1) // SECTOR_SIZE
            if needed == fat_sectors:
                if num_clusters >= MIN_FAT32_CLUSTERS:
                    resolved = (total_sectors, spc, fat_sectors, num_clusters)
                break
            if needed in seen:
                # Resolve +/-1 sector fixed-point oscillation by picking the upper fat_sectors.
                chosen_fat = max(fat_sectors, needed)
                chosen_data = total_sectors - RESERVED_SECTORS - NUM_FATS * chosen_fat
                chosen_clusters = chosen_data // spc
                chosen_needed = ((chosen_clusters + 2) * 4 + SECTOR_SIZE - 1) // SECTOR_SIZE
                if chosen_clusters >= MIN_FAT32_CLUSTERS and chosen_needed <= chosen_fat:
                    resolved = (total_sectors, spc, chosen_fat, chosen_clusters)
                break
            seen.add(fat_sectors)
            fat_sectors = needed
        if resolved is not None:
            best = resolved
            if resolved[3] <= 524_288:
                return resolved
        elif best is not None:
            return best
        spc *= 2
    if best is not None:
        return best
    raise ValueError(
        f"FAT32 ESP requires at least {MIN_FAT32_CLUSTERS} clusters; got {size_bytes} bytes"
    )


class _DirNode:
    def __init__(self) -> None:
        self.subdirs: dict[str, _DirNode] = {}
        self.subdirs_ci: dict[str, str] = {}
        self.files: dict[str, bytes] = {}
        self.files_ci: dict[str, str] = {}
        self.first_cluster: int = 0


def build_fat32_esp_image(
    size_bytes: int,
    files: dict[str, bytes],
    volume_label: str = "HROS_EFI",
) -> bytes:
    """Build a FAT32 ESP image containing `files` (mapping POSIX paths like `/EFI/BOOT/BOOTX64.EFI`)."""
    total_sectors, spc, fat_sectors, num_clusters = _compute_fat32_geometry(size_bytes)
    cluster_size = spc * SECTOR_SIZE
    data_start_sector = RESERVED_SECTORS + NUM_FATS * fat_sectors

    root = _DirNode()
    for raw_path, payload in files.items():
        parts = [p for p in raw_path.strip("/").split("/") if p]
        if not parts:
            raise ValueError(f"Invalid empty FAT32 file path: {raw_path!r}")
        for part in parts:
            _validate_fat32_component(part)
        cur = root
        for part in parts[:-1]:
            key = part.casefold()
            if key in cur.files_ci:
                raise ValueError(f"Path collision between file and directory at {part!r}")
            canon = cur.subdirs_ci.get(key)
            if canon is None:
                cur.subdirs_ci[key] = part
                cur.subdirs[part] = _DirNode()
                canon = part
            cur = cur.subdirs[canon]
        leaf = parts[-1]
        leaf_key = leaf.casefold()
        if leaf_key in cur.subdirs_ci:
            raise ValueError(f"Path collision between directory and file at {leaf!r}")
        if leaf_key in cur.files_ci:
            raise ValueError(
                f"Case-insensitive duplicate FAT32 file {leaf!r} conflicts with {cur.files_ci[leaf_key]!r}"
            )
        cur.files_ci[leaf_key] = leaf
        cur.files[leaf] = payload

    img = bytearray(size_bytes)
    fat: list[int] = [0] * (num_clusters + 2)
    fat[0] = FAT32_MEDIA_ENTRY
    fat[1] = FAT32_DIRTY_CLEAN_ENTRY
    next_cluster = ROOT_CLUSTER

    def alloc_chain(count: int) -> list[int]:
        nonlocal next_cluster
        if count == 0:
            return []
        if next_cluster + count > num_clusters + 2:
            raise ValueError("FAT32 ESP image out of free clusters")
        chain = list(range(next_cluster, next_cluster + count))
        next_cluster += count
        for i, cl in enumerate(chain):
            fat[cl] = chain[i + 1] if i + 1 < len(chain) else FAT32_EOC
        return chain

    def write_clusters(chain: list[int], data: bytes) -> None:
        for i, cl in enumerate(chain):
            off = (data_start_sector + (cl - 2) * spc) * SECTOR_SIZE
            chunk = data[i * cluster_size : (i + 1) * cluster_size]
            img[off : off + len(chunk)] = chunk

    def write_file_payload(payload: bytes) -> int:
        if not payload:
            return 0
        cl_count = (len(payload) + cluster_size - 1) // cluster_size
        chain = alloc_chain(cl_count)
        write_clusters(chain, payload)
        return chain[0]

    label_11 = volume_label.upper()[:11].ljust(11, " ").encode("ascii")

    # Pre-assign the root directory first cluster at ROOT_CLUSTER (2).
    root.first_cluster = alloc_chain(1)[0]
    assert root.first_cluster == ROOT_CLUSTER

    def populate_dir(node: _DirNode, parent_cluster: int, is_root: bool) -> None:
        raw_dir = bytearray()
        used_short: set[bytes] = set()
        if is_root:
            raw_dir.extend(_encode_dir_entry(label_11, ATTR_VOLUME_ID, 0, 0))
        else:
            raw_dir.extend(_encode_dir_entry(b".          ", ATTR_DIRECTORY, node.first_cluster, 0))
            dotdot_cl = 0 if parent_cluster == ROOT_CLUSTER else parent_cluster
            raw_dir.extend(_encode_dir_entry(b"..         ", ATTR_DIRECTORY, dotdot_cl, 0))

        for dname, child in sorted(node.subdirs.items()):
            short_11, need_lfn = _make_short_name(dname, used_short)
            child.first_cluster = alloc_chain(1)[0]
            if need_lfn:
                raw_dir.extend(_encode_lfn_entries(dname, short_11))
            raw_dir.extend(_encode_dir_entry(short_11, ATTR_DIRECTORY, child.first_cluster, 0))

        for fname, payload in sorted(node.files.items()):
            short_11, need_lfn = _make_short_name(fname, used_short)
            first_cl = write_file_payload(payload)
            if need_lfn:
                raw_dir.extend(_encode_lfn_entries(fname, short_11))
            raw_dir.extend(_encode_dir_entry(short_11, ATTR_ARCHIVE, first_cl, len(payload)))

        # Write directory payload across its pre-allocated first cluster + any overflow clusters.
        extra_clusters_needed = max(0, ((len(raw_dir) + cluster_size - 1) // cluster_size) - 1)
        chain = [node.first_cluster]
        if extra_clusters_needed > 0:
            extra = alloc_chain(extra_clusters_needed)
            fat[node.first_cluster] = extra[0]
            chain.extend(extra)
        write_clusters(chain, bytes(raw_dir))

        for child in node.subdirs.values():
            populate_dir(child, node.first_cluster, is_root=False)

    populate_dir(root, parent_cluster=0, is_root=True)

    # Write FAT1 and FAT2.
    fat_bytes = bytearray(fat_sectors * SECTOR_SIZE)
    for idx, val in enumerate(fat):
        struct.pack_into("<I", fat_bytes, idx * 4, val)
    fat1_off = RESERVED_SECTORS * SECTOR_SIZE
    fat2_off = (RESERVED_SECTORS + fat_sectors) * SECTOR_SIZE
    img[fat1_off : fat1_off + len(fat_bytes)] = fat_bytes
    img[fat2_off : fat2_off + len(fat_bytes)] = fat_bytes

    # Write Boot Sector (LBA 0) and Backup Boot Sector (LBA 6).
    boot = bytearray(SECTOR_SIZE)
    boot[0:3] = b"\xEB\x58\x90"
    boot[3:11] = b"MSDOS5.0"
    struct.pack_into(
        "<HBHBHHBHHHII",
        boot,
        0x0B,
        SECTOR_SIZE,
        spc,
        RESERVED_SECTORS,
        NUM_FATS,
        0,
        0,
        0xF8,
        0,
        63,
        255,
        0,
        total_sectors,
    )
    struct.pack_into(
        "<IHHIHH12sBBBI11s8s",
        boot,
        0x24,
        fat_sectors,
        0,
        0,
        ROOT_CLUSTER,
        FSINFO_SECTOR,
        BACKUP_BOOT_SECTOR,
        b"\x00" * 12,
        0x80,
        0,
        0x29,
        FAT32_VOLUME_SERIAL,
        label_11,
        b"FAT32   ",
    )
    boot[510:512] = b"\x55\xAA"
    img[0:SECTOR_SIZE] = boot
    img[BACKUP_BOOT_SECTOR * SECTOR_SIZE : (BACKUP_BOOT_SECTOR + 1) * SECTOR_SIZE] = boot

    # Write FSInfo (LBA 1) and Backup FSInfo (LBA 7).
    allocated_clusters = next_cluster - ROOT_CLUSTER
    free_clusters = max(0, num_clusters - allocated_clusters)
    nxt_free = 0xFFFF_FFFF if free_clusters == 0 else next_cluster
    fsinfo = bytearray(SECTOR_SIZE)
    struct.pack_into("<I", fsinfo, 0x000, FSINFO_LEAD_SIG)
    struct.pack_into("<I", fsinfo, 0x1E4, FSINFO_STRUC_SIG)
    struct.pack_into("<I", fsinfo, 0x1E8, free_clusters)
    struct.pack_into("<I", fsinfo, 0x1EC, nxt_free)
    struct.pack_into("<I", fsinfo, 0x1FC, FSINFO_TRAIL_SIG)
    img[FSINFO_SECTOR * SECTOR_SIZE : (FSINFO_SECTOR + 1) * SECTOR_SIZE] = fsinfo
    img[BACKUP_FSINFO_SECTOR * SECTOR_SIZE : (BACKUP_FSINFO_SECTOR + 1) * SECTOR_SIZE] = fsinfo

    return bytes(img)


def write_fat32_esp_file(
    out_path: pathlib.Path,
    size_bytes: int,
    files: dict[str, bytes],
    volume_label: str = "HROS_EFI",
) -> None:
    """Write a pure-Python FAT32 ESP image directly to `out_path`."""
    out_path.write_bytes(build_fat32_esp_image(size_bytes, files, volume_label=volume_label))


def read_fat32_file(image_bytes: bytes, file_path: str) -> bytes:
    """Read a file (supporting both 8.3 and VFAT LFN entries) from a FAT32 image."""
    bps = struct.unpack_from("<H", image_bytes, 0x0B)[0]
    spc = image_bytes[0x0D]
    reserved = struct.unpack_from("<H", image_bytes, 0x0E)[0]
    num_fats = image_bytes[0x10]
    fat_sectors = struct.unpack_from("<I", image_bytes, 0x24)[0]
    root_cl = struct.unpack_from("<I", image_bytes, 0x2C)[0]
    fat_base = reserved * bps
    data_base = (reserved + num_fats * fat_sectors) * bps
    cluster_size = bps * spc

    def read_chain(start_cl: int) -> bytes:
        out = bytearray()
        cl = start_cl
        visited: set[int] = set()
        while 2 <= cl < 0x0FFF_FFF8:
            if cl in visited:
                raise ValueError(f"FAT32 cluster cycle detected at {cl}")
            visited.add(cl)
            off = data_base + (cl - 2) * cluster_size
            out.extend(image_bytes[off : off + cluster_size])
            cl = struct.unpack_from("<I", image_bytes, fat_base + cl * 4)[0] & 0x0FFF_FFFF
        return bytes(out)

    def parse_dir(raw: bytes) -> dict[str, tuple[int, int, int]]:
        entries: dict[str, tuple[int, int, int]] = {}
        lfn_parts: list[tuple[int, list[int]]] = []
        for off in range(0, len(raw), 32):
            ent = raw[off : off + 32]
            if len(ent) < 32 or ent[0] == 0x00:
                break
            if ent[0] == 0xE5:
                lfn_parts.clear()
                continue
            attr = ent[11]
            if attr == ATTR_LFN:
                seq = ent[0] & 0x1F
                chars = list(struct.unpack_from("<5H", ent, 1))
                chars.extend(struct.unpack_from("<6H", ent, 14))
                chars.extend(struct.unpack_from("<2H", ent, 28))
                piece: list[int] = []
                for cu in chars:
                    if cu in (0x0000, 0xFFFF):
                        break
                    piece.append(cu)
                lfn_parts.append((seq, piece))
                continue
            if attr & ATTR_VOLUME_ID:
                lfn_parts.clear()
                continue
            stem = ent[0:8].decode("ascii", errors="ignore").rstrip(" ")
            ext = ent[8:11].decode("ascii", errors="ignore").rstrip(" ")
            short_name = f"{stem}.{ext}" if ext else stem
            if lfn_parts:
                lfn_parts.sort(key=lambda item: item[0])
                all_units = [cu for _, chunk in lfn_parts for cu in chunk]
                full_name = struct.pack(f"<{len(all_units)}H", *all_units).decode("utf-16-le")
                lfn_parts.clear()
            else:
                full_name = short_name
            cl_hi = struct.unpack_from("<H", ent, 20)[0]
            cl_lo = struct.unpack_from("<H", ent, 26)[0]
            size = struct.unpack_from("<I", ent, 28)[0]
            cl = (cl_hi << 16) | cl_lo
            entries[full_name.casefold()] = (attr, cl, size)
            entries[short_name.casefold()] = (attr, cl, size)
        return entries

    parts = [p for p in file_path.strip("/").split("/") if p]
    if not parts:
        raise FileNotFoundError("Empty path")
    cur_cl = root_cl
    for idx, comp in enumerate(parts):
        table = parse_dir(read_chain(cur_cl))
        hit = table.get(comp.casefold())
        if hit is None:
            raise FileNotFoundError(f"FAT32 path component not found: {comp!r} in {file_path!r}")
        attr, cl, size = hit
        is_last = idx == len(parts) - 1
        if is_last:
            if attr & ATTR_DIRECTORY:
                raise IsADirectoryError(f"FAT32 path is a directory: {file_path!r}")
            return b"" if size == 0 else read_chain(cl)[:size]
        if not (attr & ATTR_DIRECTORY):
            raise NotADirectoryError(f"FAT32 path component is not a directory: {comp!r}")
        cur_cl = cl
    raise FileNotFoundError(file_path)
