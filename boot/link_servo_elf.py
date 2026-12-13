#!/usr/bin/env python3
"""Servo static archive discovery, symbol resolution, and ELF linking helpers."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
from typing import NamedTuple

sys.dont_write_bytecode = True

_SCRIPT_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PROJECT_ROOT = _SCRIPT_REPO_ROOT


def cargo_offline_args(explicit_offline: bool = False) -> list[str]:
    """Returns `['--offline']` only when requested, `CARGO_NET_OFFLINE=true`, or local mirror exists."""
    if explicit_offline:
        return ["--offline"]
    env_val = os.environ.get("CARGO_NET_OFFLINE", "").strip().lower()
    if env_val in ("1", "true", "yes"):
        return ["--offline"]
    if (PROJECT_ROOT / "target/.cargo_home_mirror").exists() or (
        _SCRIPT_REPO_ROOT / "target/.cargo_home_mirror"
    ).exists():
        return ["--offline"]
    return []

# Strictly disjoint from `LOADER_CODE_BASE` (`0x6E00_0000`) and `MEM_WASM_LINEAR` (`0x6E80_0000`).
DEFAULT_SERVO_USER_MAX_END_VA = 0x6E000000
RING0_LIBC_ARCHIVE_REL = "libc_stubs/target/x86_64-hros-none/release/liblibc_stubs.a"
SLIM_LIBC_TARGET_DIR = "libc_stubs/target/slim_arena"
SLIM_LIBC_ARCHIVE_REL = (
    f"{SLIM_LIBC_TARGET_DIR}/x86_64-hros-none/release/liblibc_stubs.a"
)
SERVO_USER_LIBC_TARGET_DIR = "libc_stubs/target/servo_user"
SERVO_USER_LIBC_ARCHIVE_REL = (
    f"{SERVO_USER_LIBC_TARGET_DIR}/x86_64-hros-none/release/liblibc_stubs.a"
)
SERVO_USER_FLM_LIBC_TARGET_DIR = "libc_stubs/target/servo_user_flm"
SERVO_USER_FLM_LIBC_ARCHIVE_REL = (
    f"{SERVO_USER_FLM_LIBC_TARGET_DIR}/x86_64-hros-none/release/liblibc_stubs.a"
)
SERVO_USER_ENTRY_OBJ_REL = "boot/servo_entry_user.o"
_FAKE_JS_STUB_DEF_RE = re.compile(
    r"\bT\s+((?:JS_|_ZN2JS|_ZNK2JS|_ZN2js|_ZNK2js)[A-Za-z0-9_$]*)\b"
)

_ELF64_EHDR_STRUCT = struct.Struct("<16sHHIQQQIHHHHHH")
_ELF64_PHDR_STRUCT = struct.Struct("<IIQQQQQQ")
_ELF_MAGIC = b"\x7fELF"
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_PT_LOAD = 1
_PF_RWE_MASK = 0x7

_RUSTC_ALLOC_SYM_RE = re.compile(
    r"_RNvCs[A-Za-z0-9_]+___rustc[0-9]+(?:___rust_[a-z_]+|___rdl_[a-z_]+|rust_begin_unwind)"
)
_RUST_V0_CORE_SYM_RE = re.compile(
    r"^(_RNv[A-Za-z0-9_]*?)Cs[A-Za-z0-9]+(_4core[A-Za-z0-9_]+)$"
)
_NM_DEFINED_SYM_RE = re.compile(r"^[0-9a-fA-F]+\s+[TtWw]\s+(\S+)$", re.MULTILINE)
_NM_ANY_DEFINED_SYM_RE = re.compile(r"^[0-9a-fA-F]+\s+[TtWwDdRrBb]\s+(\S+)$", re.MULTILINE)
_NM_UNDEF_SYM_RE = re.compile(r"^\s+U\s+(\S+)$", re.MULTILINE)
_NM_WEAK_UNDEF_SYM_RE = re.compile(r"^\s+[wv]\s+(\S+)$", re.MULTILINE)

_WEAKEN_SYMS: tuple[str, ...] = (
    "setenv",
    "unsetenv",
    "_ZSt9terminatev",
    "_ZSt20__throw_system_errori",
    "__cxa_bad_typeid",
    "_rjem_je_san_check_stashed_ptrs",
    "__cxa_guard_release",
    "mozalloc_abort",
    "_ZdaPv",
    "_ZdlPv",
    "_ZdlPvm",
    "_ZSt11__once_call",
    "_ZSt15__once_callable",
    "_Znam",
    "_Znwm",
    "_ZnwmRKSt9nothrow_t",
)


_LLVM_TOOL_PREFIXES: tuple[str, ...] = ("ld.lld", "llvm-", "clang", "llc")
_LLVM_FALLBACK_BIN_DIRS: tuple[str, ...] = ("/usr/lib/llvm-21/bin", "/usr/lib/llvm-18/bin")


def _resolve_bin(preferred: str, fallback: str) -> str:
    candidates: list[str] = [preferred]
    if preferred.startswith(_LLVM_TOOL_PREFIXES) and not preferred.endswith(("-21", "-18")):
        candidates.append(f"{preferred}-21")
        candidates.append(f"{preferred}-18")
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
    llvm_prefix = (
        os.environ.get("LLVM_SYS_211_PREFIX", "").strip()
        or os.environ.get("LLVM_SYS_180_PREFIX", "").strip()
    )
    search_dirs = ([f"{llvm_prefix}/bin"] if llvm_prefix else []) + list(_LLVM_FALLBACK_BIN_DIRS)
    for bin_dir in search_dirs:
        candidate = pathlib.Path(bin_dir) / preferred
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(fallback) or preferred


def _hardlink_or_copy(src: pathlib.Path, dst: pathlib.Path) -> None:
    if dst.exists() or dst.is_symlink():
        dst.unlink()
    try:
        os.link(src, dst)
    except OSError:
        shutil.copyfile(src, dst)


def _collect_rustc_alloc_symbols(archive_paths: list[str], defined_only: bool = False) -> list[str]:
    existing = [p for p in archive_paths if pathlib.Path(p).is_file()]
    if not existing:
        return []
    nm_flags = ["--defined-only"] if defined_only else ["-u"]
    nm_res = subprocess.run(
        ["nm", *nm_flags, *existing],
        capture_output=True,
        text=True,
        check=False,
    )
    if nm_res.returncode != 0:
        return []
    return sorted(set(_RUSTC_ALLOC_SYM_RE.findall(nm_res.stdout)))


def _collect_defined_weak_gc_roots(scan_paths: list[str]) -> list[str]:
    """Preserves weak undefined references (`save_pristine_tdata`, `getrandom`, etc.) that have real
    definitions across the linked objects/archives as explicit `--undefined=` roots under `--gc-sections`."""
    existing = [p for p in scan_paths if pathlib.Path(p).is_file()]
    if not existing:
        return []
    nm_res = subprocess.run(
        ["nm", *existing],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if nm_res.returncode != 0:
        return []
    weak_undef = set(_NM_WEAK_UNDEF_SYM_RE.findall(nm_res.stdout))
    defined = set(_NM_ANY_DEFINED_SYM_RE.findall(nm_res.stdout))
    return [f"--undefined={sym}" for sym in sorted(weak_undef & defined)]


def _collect_core_hash_bridge_defsyms(
    undef_targets: list[str], defined_targets: list[str]
) -> list[str]:
    """Bridges Rust v0 `core` crate-disambiguator mismatches across separately compiled objects.

    Standalone `rustc` objects (e.g. `boot/servo_entry.o`) reference sysroot `libcore` crate hashes
    whereas `-Z build-std=core,alloc` archives carry a distinct disambiguator hash. Matches each
    undefined `_RNv...Cs<hash>_4core...` symbol by `(prefix, suffix)` against defined `core` symbols
    and emits deterministic `--defsym` aliases so zero `core` symbols remain `UND`.
    """
    existing_undef = [p for p in undef_targets if pathlib.Path(p).is_file()]
    existing_def = [p for p in defined_targets if pathlib.Path(p).is_file()]
    if not existing_undef or not existing_def:
        return []

    defined_exact: set[str] = set()
    defined_by_shape: dict[tuple[str, str], str] = {}
    for target in existing_def:
        nm_def = subprocess.run(
            ["nm", "--defined-only", target],
            capture_output=True,
            text=True,
            check=False,
        )
        if nm_def.returncode != 0:
            continue
        for sym in _NM_DEFINED_SYM_RE.findall(nm_def.stdout):
            defined_exact.add(sym)
            m = _RUST_V0_CORE_SYM_RE.match(sym)
            if m is not None:
                key = (m.group(1), m.group(2))
                if key not in defined_by_shape:
                    defined_by_shape[key] = sym

    nm_undef = subprocess.run(
        ["nm", "-u", *existing_undef],
        capture_output=True,
        text=True,
        check=False,
    )
    if nm_undef.returncode != 0:
        return []

    defsyms: list[str] = []
    for sym in sorted(set(_NM_UNDEF_SYM_RE.findall(nm_undef.stdout))):
        if sym in defined_exact:
            continue
        m = _RUST_V0_CORE_SYM_RE.match(sym)
        if m is None:
            continue
        target_sym = defined_by_shape.get((m.group(1), m.group(2)))
        if target_sym is not None:
            defsyms.append(f"--defsym={sym}={target_sym}")
    return defsyms


def check_servo_archive_freshness(servo_archive: pathlib.Path) -> list[str]:
    """Returns any `boot/servo_port/src` files newer than `servo_archive` and warns if stale."""
    if not servo_archive.is_file():
        return []
    port_src = PROJECT_ROOT / "boot/servo_port/src"
    if not port_src.is_dir():
        return []
    arch_mtime = servo_archive.stat().st_mtime
    nm_def = subprocess.run(
        ["nm", "--defined-only", str(servo_archive)],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    has_host_asset_hook = "hr_servo_register_host_assets" in nm_def
    stale: list[str] = []
    for path in sorted(port_src.rglob("*")):
        if not path.is_file():
            continue
        if path.name == "dom_polyfills.js" and has_host_asset_hook:
            continue
        if path.suffix in (".rs", ".js") and path.stat().st_mtime > arch_mtime:
            stale.append(str(path.relative_to(PROJECT_ROOT)))
    if stale:
        msg = (
            f"WARNING: Servo archive {servo_archive} is older than modified port source(s): "
            f"{', '.join(stale)}. Rebuild via `python3 -B boot/servo_port/build_servo_port.py --offline -j 2`.\n"
        )
        if os.environ.get("HROS_STRICT_SERVO_FRESHNESS", "").strip() in ("1", "true", "yes"):
            raise RuntimeError(msg.strip())
        sys.stderr.write(msg)
    return stale


def _run_in_root(cmd: list[str], env: dict[str, str] | None = None) -> None:
    subprocess.run(cmd, cwd=PROJECT_ROOT, env=env, check=True)


def resolve_servo_checkout_root() -> pathlib.Path:
    env_dir = os.environ.get("HROS_SERVO_BUILD_DIR")
    if env_dir:
        return pathlib.Path(env_dir).resolve()
    candidates = tuple(
        (PROJECT_ROOT / rel_cand).resolve()
        for rel_cand in ("target/servo_upstream", "vendor/servo", "../servo")
    )
    for cand in candidates:
        if (cand / "target").is_dir():
            return cand
    for cand in candidates:
        if (cand / "Cargo.toml").is_file():
            return cand
    return PROJECT_ROOT / "target/servo_upstream"


def resolve_static_archive(
    lib_name: str, extra_files: tuple[pathlib.Path, ...] = ()
) -> pathlib.Path | None:
    local_candidates = (
        PROJECT_ROOT / "boot" / lib_name,
        PROJECT_ROOT / "boot" / "vendor_libs" / lib_name,
        *extra_files,
    )
    for cand in local_candidates:
        if cand.is_file():
            return cand
    driver = "g++" if "stdc++" in lib_name else "cc"
    res = subprocess.run(
        [driver, f"-print-file-name={lib_name}"],
        capture_output=True,
        text=True,
        check=False,
    )
    printed = res.stdout.strip()
    if res.returncode == 0 and printed and printed != lib_name:
        resolved = pathlib.Path(printed)
        if resolved.is_file():
            return resolved
    for sys_dir in (
        pathlib.Path("/usr/lib/x86_64-linux-gnu"),
        pathlib.Path("/usr/lib/aarch64-linux-gnu"),
        pathlib.Path("/usr/lib64"),
        pathlib.Path("/usr/lib"),
    ):
        cand = sys_dir / lib_name
        if cand.is_file():
            return cand
    return None


def archive_embeds_mozjs_cpp(archive_path: pathlib.Path) -> bool:
    res = subprocess.run(
        ["ar", "t", str(archive_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        return False
    members = res.stdout.splitlines()
    has_js_src = any(m.startswith("Unified_cpp_js_src") and m.endswith(".o") for m in members)
    has_js_glue = any(m.endswith("jsglue.o") for m in members)
    return has_js_src and has_js_glue


def resolve_usable_js_cpp_archive(servo_archive: pathlib.Path) -> pathlib.Path | None:
    if archive_embeds_mozjs_cpp(servo_archive):
        return None
    js_cpp_lib = PROJECT_ROOT / "boot/libjs_cpp.a"
    if not js_cpp_lib.is_file():
        return None
    if js_cpp_lib.stat().st_mtime < servo_archive.stat().st_mtime:
        return None
    return js_cpp_lib


def find_servo_archive(prefer_weakened: bool) -> pathlib.Path:
    servo_root = resolve_servo_checkout_root()
    inprocess = servo_root / "target/production-stripped/libhros_servo.a"
    custom = servo_root / "target/x86_64-hros-linux-gnu/production-stripped/libhros_servo.a"
    weakened = PROJECT_ROOT / "boot/libhros_servo_weakened.a"
    vendored = PROJECT_ROOT / "boot/vendor_libs/libhros_servo.a"

    fresh_sources = [cand for cand in (vendored, custom, inprocess) if cand.is_file()]
    newest_source = (
        max(fresh_sources, key=lambda cand: cand.stat().st_mtime)
        if fresh_sources
        else None
    )

    if prefer_weakened:
        if newest_source is not None and (
            not weakened.is_file()
            or newest_source.stat().st_mtime > weakened.stat().st_mtime
        ):
            shutil.copyfile(newest_source, weakened)
            return weakened
        if weakened.is_file():
            return weakened
    else:
        build_tree_sources = [cand for cand in (custom, inprocess) if cand.is_file()]
        if build_tree_sources:
            newest_tree = max(build_tree_sources, key=lambda cand: cand.stat().st_mtime)
            if (
                not vendored.is_file()
                or newest_tree.stat().st_mtime + 60.0 >= vendored.stat().st_mtime
            ):
                return newest_tree
        if newest_source is not None:
            return newest_source
        if weakened.is_file():
            return weakened

    raise FileNotFoundError(
        "No Servo static archive (libhros_servo.a) found; run `python3 -B boot/servo_port/build_servo_port.py` first."
    )


_HARFBUZZ_AND_SHAPING_WRAP_SPECS: tuple[tuple[str, str], ...] = (
    (
        r"\bT\s+(_RNvCs[A-Za-z0-9_]+_12harfbuzz_sys16hb_buffer_create)\b",
        "_RNvCs1fhjkY1Pec6_12harfbuzz_sys16hb_buffer_create",
    ),
    (
        r"\bT\s+(_RNvCs[A-Za-z0-9_]+_12harfbuzz_sys17hb_buffer_destroy)\b",
        "_RNvCs1fhjkY1Pec6_12harfbuzz_sys17hb_buffer_destroy",
    ),
    (
        r"\bT\s+(_RNvCs[A-Za-z0-9_]+_12harfbuzz_sys25hb_buffer_get_glyph_infos)\b",
        "_RNvCs1fhjkY1Pec6_12harfbuzz_sys25hb_buffer_get_glyph_infos",
    ),
    (
        r"\bT\s+(_RNvCs[A-Za-z0-9_]+_12harfbuzz_sys29hb_buffer_get_glyph_positions)\b",
        "_RNvCs1fhjkY1Pec6_12harfbuzz_sys29hb_buffer_get_glyph_positions",
    ),
    (
        r"\bT\s+(_RNvCs[A-Za-z0-9_]+_12harfbuzz_sys25hb_face_create_for_tables)\b",
        "_RNvCs1fhjkY1Pec6_12harfbuzz_sys25hb_face_create_for_tables",
    ),
    (
        r"\bT\s+(_RNvCs[A-Za-z0-9_]+_12harfbuzz_sys14hb_font_create)\b",
        "_RNvCs1fhjkY1Pec6_12harfbuzz_sys14hb_font_create",
    ),
    (
        r"\bT\s+(_RNvMs4_NtCs[A-Za-z0-9_]+_5fonts4fontNtB5_4Font19can_do_fast_shaping)\b",
        "_RNvMs4_NtCscxunCzUJQRk_5fonts4fontNtB5_4Font19can_do_fast_shaping",
    ),
    (
        r"\bT\s+(_RINvMNtNtCs[A-Za-z0-9_]+_3std4sync9once_lockINtB3_8OnceLockbE10initializeNCINvB2_11get_or_initNCNvMs4_NtCs[A-Za-z0-9_]+_5fonts4fontNt[A-Za-z0-9_]+_4Font19can_do_fast_shaping[^\s.]*)",
        "_RINvMNtNtCs6O3Wn5OLnx_3std4sync9once_lockINtB3_8OnceLockbE10initializeNCINvB2_11get_or_initNCNvMs4_NtCscxunCzUJQRk_5fonts4fontNtB1z_4Font19can_do_fast_shaping0E0zEB1B_",
    ),
)


def resolve_font_shaping_link_flags(nm_defined_text: str) -> list[str]:
    """Resolves dynamic crate-hash `--wrap` and `--defsym` flags for HarfBuzz & fast shaping.

    When `libhros_servo.a` contains the native pure-Rust `rustybuzz` HarfBuzz C-ABI implementation
    (`HROS_RUSTYBUZZ_SHAPER_ACTIVE`), skips all legacy `--wrap` overrides so Servo runs full
    OpenType GSUB/GPOS/BiDi shaping directly.
    """
    flags: list[str] = []
    glyph_idx_match = re.search(
        r"\bT\s+(_RNvMs[A-Za-z0-9]+_NtCs[A-Za-z0-9_]+_5fonts4fontNtB5_4Font11glyph_index[^\s]*)",
        nm_defined_text,
    )
    glyph_adv_match = re.search(
        r"\bT\s+(_RNvMs[A-Za-z0-9]+_NtCs[A-Za-z0-9_]+_5fonts4fontNtB5_4Font15glyph_h_advance[^\s]*)",
        nm_defined_text,
    )
    native_shaper = bool(
        re.search(
            r"\b[DRBG]\s+HROS_RUSTYBUZZ_SHAPER_ACTIVE\b|\bT\s+_RNv[^\s]*_5fonts7shapers8harfrust",
            nm_defined_text,
        )
    )
    if glyph_idx_match:
        flags.append(f"--defsym=hros_servo_font_glyph_index={glyph_idx_match.group(1)}")
    elif native_shaper:
        flags.append("--defsym=hros_servo_font_glyph_index=hros_servo_font_glyph_index_stub")
    if glyph_adv_match:
        flags.append(f"--defsym=hros_servo_font_glyph_h_advance={glyph_adv_match.group(1)}")
    elif native_shaper:
        flags.append("--defsym=hros_servo_font_glyph_h_advance=hros_servo_font_glyph_h_advance_stub")

    if native_shaper:
        return flags

    for pattern, stub_base_sym in _HARFBUZZ_AND_SHAPING_WRAP_SPECS:
        match = re.search(pattern, nm_defined_text)
        actual_sym = match.group(1) if match else stub_base_sym
        flags.append(f"--wrap={actual_sym}")
        if actual_sym != stub_base_sym:
            flags.append(f"--defsym=__wrap_{actual_sym}=__wrap_{stub_base_sym}")
    return flags


def patch_elf_osabi_none(elf_path: pathlib.Path) -> None:
    with elf_path.open("r+b") as f:
        f.seek(7)
        f.write(b"\x00")


def verify_servo_user_elf_bounds(
    elf_path: pathlib.Path,
    max_end_va: int = DEFAULT_SERVO_USER_MAX_END_VA,
) -> int:
    """Parses ELF64 PT_LOAD headers, rejects RWE segments, and enforces `_end < max_end_va`."""
    with elf_path.open("rb") as elf_file:
        ehdr_raw = elf_file.read(_ELF64_EHDR_STRUCT.size)
        if len(ehdr_raw) < _ELF64_EHDR_STRUCT.size:
            raise ValueError(
                f"{elf_path}: truncated ELF64 header ({len(ehdr_raw)} bytes)"
            )
        ehdr = _ELF64_EHDR_STRUCT.unpack(ehdr_raw)
        e_ident: bytes = ehdr[0]
        e_phoff: int = ehdr[5]
        e_phentsize: int = ehdr[9]
        e_phnum: int = ehdr[10]

        if (
            e_ident[:4] != _ELF_MAGIC
            or e_ident[4] != _ELFCLASS64
            or e_ident[5] != _ELFDATA2LSB
        ):
            raise ValueError(f"{elf_path}: invalid little-endian ELF64 magic/ident")
        if e_phnum <= 0 or e_phentsize < _ELF64_PHDR_STRUCT.size:
            raise ValueError(
                f"{elf_path}: invalid program header table (e_phnum={e_phnum}, e_phentsize={e_phentsize})"
            )

        elf_file.seek(e_phoff)
        ph_table_bytes = e_phnum * e_phentsize
        ph_raw = elf_file.read(ph_table_bytes)
        if len(ph_raw) < ph_table_bytes:
            raise ValueError(
                f"{elf_path}: truncated ELF64 program header table ({len(ph_raw)} < {ph_table_bytes})"
            )

    load_ends: list[int] = []
    for idx in range(e_phnum):
        offset = idx * e_phentsize
        p_type, p_flags, _p_off, p_vaddr, _p_paddr, _p_filesz, p_memsz, _p_align = (
            _ELF64_PHDR_STRUCT.unpack_from(ph_raw, offset)
        )
        if (p_flags & _PF_RWE_MASK) == _PF_RWE_MASK:
            raise ValueError(
                f"{elf_path}: forbidden RWE segment at program header #{idx} "
                f"(vaddr=0x{p_vaddr:x}, flags=0x{p_flags:x})"
            )
        if p_type == _PT_LOAD:
            load_ends.append(p_vaddr + p_memsz)

    highest_end = max(load_ends, default=0)
    if highest_end <= 0 or highest_end >= max_end_va:
        raise ValueError(
            f"{elf_path}: PT_LOAD highest end 0x{highest_end:x} violates ceiling < 0x{max_end_va:x}"
        )
    return highest_end


def _discover_swgl_archive(servo_root: pathlib.Path) -> pathlib.Path | None:
    swgl_lib = resolve_static_archive("libgl_cc.a")
    if swgl_lib is not None or not (servo_root / "target").is_dir():
        return swgl_lib
    for cand in sorted((servo_root / "target").rglob("libgl_cc.a")):
        nm_out = subprocess.run(
            ["nm", str(cand)], capture_output=True, text=True, check=False
        ).stdout
        if "swgl_get_proc_address" in nm_out:
            if swgl_lib is None or cand.stat().st_mtime > swgl_lib.stat().st_mtime:
                swgl_lib = cand
    return swgl_lib


def _collect_kernel_servo_defsyms(
    servo_weakened: pathlib.Path,
    swgl_lib: pathlib.Path | None,
    js_cpp_lib: pathlib.Path | None,
) -> list[str]:
    nm_targets = [
        str(servo_weakened),
        "boot/servo_entry.o",
        RING0_LIBC_ARCHIVE_REL,
        "runtime_nostd/target/x86_64-hros-none/release/libhr_runtime_nostd.a",
    ]
    if swgl_lib is not None:
        nm_targets.append(str(swgl_lib))
    if js_cpp_lib is not None:
        nm_targets.append(str(js_cpp_lib))
    nm_undef = subprocess.run(
        ["nm", "-u", *nm_targets], capture_output=True, text=True, check=False
    ).stdout
    rust_alloc_syms = sorted(
        set(re.findall(r"_RNvCs[A-Za-z0-9_]+___rustc[0-9]+___rust_[a-z_]+", nm_undef))
    )
    defsyms: list[str] = []
    for sym in rust_alloc_syms:
        for suffix in (
            "___rust_alloc_zeroed",
            "___rust_alloc_error_handler",
            "___rust_alloc",
            "___rust_dealloc",
            "___rust_realloc",
        ):
            if sym.endswith(suffix):
                defsyms.append(f"--defsym={sym}={suffix[1:]}")
                break
    panic_bounds_syms = sorted(
        set(
            re.findall(
                r"_RNvNtCs[A-Za-z0-9_]+_4core9panicking18panic_bounds_check",
                nm_undef,
            )
        )
    )
    for sym in panic_bounds_syms:
        defsyms.append(f"--defsym={sym}=hr_core_panic_bounds_check")

    defsyms.extend(
        _collect_core_hash_bridge_defsyms(
            ["boot/servo_entry.o"],
            [
                "runtime_nostd/target/x86_64-hros-none/release/libhr_runtime_nostd.a",
                RING0_LIBC_ARCHIVE_REL,
                str(servo_weakened),
            ],
        )
    )
    nm_servo_def = subprocess.run(
        ["nm", "--defined-only", str(servo_weakened)],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    defsyms.extend(resolve_font_shaping_link_flags(nm_servo_def))
    return defsyms


def link_servo_kernel_elf() -> None:
    servo_archive = find_servo_archive(prefer_weakened=False)
    check_servo_archive_freshness(servo_archive)
    servo_root = resolve_servo_checkout_root()
    ft_lib = resolve_static_archive("libfreetype.a")
    swgl_lib = _discover_swgl_archive(servo_root)
    js_cpp_lib = resolve_usable_js_cpp_archive(servo_archive)
    defsyms = _collect_kernel_servo_defsyms(servo_archive, swgl_lib, js_cpp_lib)

    link_cmd = [
        _resolve_bin("ld.lld", "ld"),
        "-n",
        "--allow-multiple-definition",
        "--warn-unresolved-symbols",
        "-T",
        "boot/linker_servo.ld",
        *defsyms,
        "--wrap=malloc",
        "--wrap=free",
        "--wrap=calloc",
        "--wrap=realloc",
        "--wrap=memalign",
        "--wrap=posix_memalign",
        "--wrap=__rust_alloc",
        "--wrap=__rust_dealloc",
        "--wrap=__rust_realloc",
        "--wrap=__rust_alloc_zeroed",
        "--wrap=__rg_alloc",
        "--wrap=__rg_alloc_zeroed",
        "--wrap=_Unwind_Resume",
        "--wrap=_Unwind_RaiseException",
        "--wrap=_Unwind_Resume_or_Rethrow",
        "--wrap=__cxa_throw",
        "--wrap=__cxa_rethrow",
        "--wrap=abort",
        "--wrap=mozalloc_abort",
        "--wrap=_ZN7mozilla16InitializeUptimeEv",
        "-o",
        "boot/kernel_servo_mb.elf",
        "boot/boot.o",
        "boot/kernel_full.o",
        "boot/servo_entry.o",
        "--whole-archive",
        "runtime_nostd/target/x86_64-hros-none/release/libhr_runtime_nostd.a",
        "--no-whole-archive",
        str(servo_archive),
    ]
    if js_cpp_lib is not None:
        link_cmd.append(str(js_cpp_lib))
    if ft_lib is not None and ft_lib.is_file():
        link_cmd.append(str(ft_lib))
    for sys_lib_name in (
        "libpng.a",
        "libbz2.a",
        "libbrotlidec.a",
        "libbrotlicommon.a",
        "libz.a",
    ):
        resolved_sys_lib = resolve_static_archive(sys_lib_name)
        if resolved_sys_lib is None:
            raise FileNotFoundError(f"Required static archive not found: {sys_lib_name}")
        link_cmd.append(str(resolved_sys_lib))
    if swgl_lib is not None:
        link_cmd.append(str(swgl_lib))
    stdcpp_lib = resolve_static_archive("libstdc++.a")
    if stdcpp_lib is None:
        raise FileNotFoundError("Required static archive not found: libstdc++.a")
    link_cmd.extend(
        [
            "--whole-archive",
            RING0_LIBC_ARCHIVE_REL,
            "--no-whole-archive",
            str(stdcpp_lib),
        ]
    )
    _run_in_root(link_cmd)

    mb_elf = PROJECT_ROOT / "boot/kernel_servo_mb.elf"
    stripped_elf = PROJECT_ROOT / "boot/kernel_servo_mb_stripped.elf"
    mb32_elf = PROJECT_ROOT / "boot/kernel_servo_mb32.elf"
    patch_elf_osabi_none(mb_elf)
    _run_in_root([_resolve_bin("llvm-strip", "strip"), "-s", str(mb_elf), "-o", str(stripped_elf)])
    _run_in_root(
        [
            _resolve_bin("llvm-objcopy", "objcopy"),
            "-O",
            "elf32-i386",
            str(stripped_elf),
            str(mb32_elf),
        ]
    )
    if stripped_elf.exists():
        stripped_elf.unlink()
    _hardlink_or_copy(mb32_elf, PROJECT_ROOT / "boot/kernel32.elf")
    _hardlink_or_copy(mb_elf, PROJECT_ROOT / "boot/kernel.elf")


class _ServoUserArtifacts(NamedTuple):
    servo_lib: pathlib.Path
    ft_lib: pathlib.Path | None
    mozjs_build_dir: pathlib.Path | None
    libmozjs_rlib: pathlib.Path | None
    libscript_bindings_rlib: pathlib.Path | None
    user_font_defsyms: list[str]


def _parse_servo_user_args(args: list[str]) -> tuple[bool, bool, bool] | None:
    skip_libc_stubs = False
    emit_map = False
    explicit_offline = False
    for arg in args:
        if arg == "--skip-libc-stubs":
            skip_libc_stubs = True
        elif arg == "--emit-map":
            emit_map = True
        elif arg == "--offline":
            explicit_offline = True
        else:
            sys.stderr.write(
                f"ERROR: Unknown argument: {arg}\n"
                "Usage: build_servo_user.sh [--skip-libc-stubs] [--emit-map] [--offline]\n"
            )
            return None
    return skip_libc_stubs, emit_map, explicit_offline


def _collect_fake_js_stub_symbols(archive_path: pathlib.Path) -> list[str]:
    """Finds any residual strong `JS_*`/`JS::*`/`js::*` stubs in `libc_stubs` so they are weakened
    and can never shadow real SpiderMonkey definitions inside `--start-group`."""
    if not archive_path.is_file():
        return []
    nm_res = subprocess.run(
        ["nm", "--defined-only", str(archive_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if nm_res.returncode != 0:
        return []
    return sorted(set(_FAKE_JS_STUB_DEF_RE.findall(nm_res.stdout)))


def _prepare_libc_and_nostd_archives(
    skip_libc_stubs: bool, explicit_offline: bool = False, with_flm: bool = False
) -> tuple[pathlib.Path, pathlib.Path] | None:
    offline_flags = cargo_offline_args(explicit_offline)
    libc_target_dir = (
        SERVO_USER_FLM_LIBC_TARGET_DIR if with_flm else SERVO_USER_LIBC_TARGET_DIR
    )
    libc_archive_rel = (
        SERVO_USER_FLM_LIBC_ARCHIVE_REL if with_flm else SERVO_USER_LIBC_ARCHIVE_REL
    )
    libc_a = PROJECT_ROOT / libc_archive_rel
    if not skip_libc_stubs:
        env = os.environ.copy()
        env["RUSTFLAGS"] = "--cfg=rustix_use_libc"
        libc_features = "servo_user,flm_user" if with_flm else "servo_user"
        _run_in_root(
            [
                "cargo",
                "+nightly",
                "build",
                *offline_flags,
                "-j",
                "2",
                "--manifest-path",
                "libc_stubs/Cargo.toml",
                "--target-dir",
                libc_target_dir,
                "--target",
                "libc_stubs/x86_64-hros-none.json",
                "--features",
                libc_features,
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "json-target-spec",
                "--release",
            ],
            env=env,
        )
    elif not libc_a.is_file():
        sys.stderr.write("ERROR: libc_stubs not found. Run without --skip-libc-stubs first.\n")
        return None

    libc_rust_allocs = _collect_rustc_alloc_symbols([str(libc_a)], defined_only=True)
    weaken_syms = sorted(set([*_WEAKEN_SYMS, *libc_rust_allocs, *_collect_fake_js_stub_symbols(libc_a)]))
    objcopy_bin = _resolve_bin("llvm-objcopy", "objcopy")
    _run_in_root([objcopy_bin, *[f"--weaken-symbol={s}" for s in weaken_syms], str(libc_a)])
    _run_in_root(
        [
            "cargo",
            "+nightly",
            "build",
            *offline_flags,
            "-j",
            "2",
            "--manifest-path",
            "runtime_nostd/Cargo.toml",
            "--no-default-features",
            "--target",
            "libc_stubs/x86_64-hros-none.json",
            "-Z",
            "build-std=core,alloc",
            "-Z",
            "json-target-spec",
            "--release",
        ]
    )
    nostd_dst = (
        PROJECT_ROOT / "runtime_nostd/target/x86_64-unknown-none/release/libhr_runtime_nostd.a"
    )
    nostd_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(
        PROJECT_ROOT / "runtime_nostd/target/x86_64-hros-none/release/libhr_runtime_nostd.a",
        nostd_dst,
    )
    nostd_rust_allocs = _collect_rustc_alloc_symbols([str(nostd_dst)], defined_only=True)
    if nostd_rust_allocs:
        _run_in_root(
            [objcopy_bin, *[f"--weaken-symbol={s}" for s in nostd_rust_allocs], str(nostd_dst)]
        )
    return libc_a, nostd_dst


def _compile_servo_entry_object() -> None:
    _run_in_root(
        [
            "rustc",
            "+nightly",
            "--edition",
            "2021",
            "--crate-type",
            "staticlib",
            "--target",
            "x86_64-unknown-none",
            "--cfg",
            'feature="servo_user"',
            "-C",
            "panic=abort",
            "-C",
            "opt-level=z",
            "-C",
            "lto=no",
            "--emit=obj",
            "-o",
            SERVO_USER_ENTRY_OBJ_REL,
            "boot/servo_entry.rs",
        ]
    )


def _discover_servo_user_artifacts() -> _ServoUserArtifacts:
    servo_lib = find_servo_archive(prefer_weakened=False)
    servo_root = resolve_servo_checkout_root()
    servo_target_dir = servo_lib.parent
    if not (servo_target_dir / "deps").is_dir():
        for cand_tdir in (
            servo_root / "target/x86_64-hros-linux-gnu/production-stripped",
            servo_root / "target/production-stripped",
        ):
            if (cand_tdir / "deps").is_dir():
                servo_target_dir = cand_tdir
                break

    ft_lib: pathlib.Path | None = None
    if (servo_root / "target").is_dir():
        for cand in (servo_root / "target").rglob("libfreetype2.a"):
            if "production-stripped" in str(cand):
                ft_lib = cand
                break
    if ft_lib is None:
        ft_lib = resolve_static_archive("libfreetype.a")

    newest_glue: pathlib.Path | None = None
    for cand in servo_target_dir.glob("build/mozjs_sys-*/out/build/libjsglue.a"):
        if newest_glue is None or cand.stat().st_mtime > newest_glue.stat().st_mtime:
            newest_glue = cand
    mozjs_build_dir = newest_glue.parent if newest_glue is not None else None

    def _pick_newest(pattern: str) -> pathlib.Path | None:
        newest: pathlib.Path | None = None
        for cand in servo_target_dir.glob(pattern):
            if newest is None or cand.stat().st_mtime > newest.stat().st_mtime:
                newest = cand
        return newest

    nm_user_servo = subprocess.run(
        ["nm", "--defined-only", str(servo_lib)],
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    return _ServoUserArtifacts(
        servo_lib=servo_lib,
        ft_lib=ft_lib,
        mozjs_build_dir=mozjs_build_dir,
        libmozjs_rlib=_pick_newest("deps/libmozjs-*.rlib"),
        libscript_bindings_rlib=_pick_newest("deps/libscript_bindings-*.rlib"),
        user_font_defsyms=resolve_font_shaping_link_flags(nm_user_servo),
    )


def _collect_js_cpp_hidden_undef_defsyms(js_cpp_lib: pathlib.Path) -> list[str]:
    readelf_js = subprocess.run(
        ["readelf", "-sW", str(js_cpp_lib)], capture_output=True, text=True, check=False
    ).stdout
    defined_syms = {
        m.group(1)
        for m in re.finditer(
            r"\s+(?!UND\b)\S+\s+([A-Za-z_][A-Za-z0-9_$@.]*)\s*$",
            readelf_js,
            re.MULTILINE,
        )
    }
    hidden_undef = sorted(
        {
            m.group(1)
            for m in re.finditer(
                r"\bHIDDEN\s+UND\s+([A-Za-z_][A-Za-z0-9_$]*)\s*$",
                readelf_js,
                re.MULTILINE,
            )
        }
        - defined_syms
    )
    return [f"--defsym={sym}=0" for sym in hidden_undef]


def _assemble_servo_user_link_cmd(
    artifacts: _ServoUserArtifacts,
    libc_a: pathlib.Path,
    nostd_dst: pathlib.Path,
    emit_map: bool,
    flm_lib: pathlib.Path | None = None,
    extra_objs: list[str] | None = None,
    out_elf_rel: str = "boot/servo_user.elf",
) -> list[str]:
    alloc_scan_libs = [str(artifacts.servo_lib), str(libc_a)]
    if flm_lib is not None:
        alloc_scan_libs.append(str(flm_lib))
    dynamic_alloc_syms = sorted(
        set(
            _collect_rustc_alloc_symbols(alloc_scan_libs, defined_only=False)
            + _collect_rustc_alloc_symbols(alloc_scan_libs, defined_only=True)
        )
    )
    dynamic_alloc_defsyms: list[str] = []
    for sym in dynamic_alloc_syms:
        for suffix in (
            "___rust_alloc_zeroed",
            "___rust_alloc_error_handler",
            "___rust_alloc",
            "___rust_dealloc",
            "___rust_realloc",
        ):
            if sym.endswith(suffix):
                dynamic_alloc_defsyms.append(f"--defsym={sym}={suffix[1:]}")
                break

    core_bridge_defsyms = _collect_core_hash_bridge_defsyms(
        [SERVO_USER_ENTRY_OBJ_REL],
        [str(libc_a), str(artifacts.servo_lib)],
    )
    gc_flags: list[str] = []
    if flm_lib is not None:
        gc_flags.append("--gc-sections")
        gc_flags.extend(
            _collect_defined_weak_gc_roots([SERVO_USER_ENTRY_OBJ_REL, *alloc_scan_libs])
        )

    link_cmd = [
        _resolve_bin("ld.lld", "ld"),
        "-z",
        "relro",
        "-z",
        "now",
        *gc_flags,
        "--error-limit=0",
        "--defsym=syscall_dispatch=0",
        *dynamic_alloc_defsyms,
        *core_bridge_defsyms,
        *artifacts.user_font_defsyms,
        "--allow-multiple-definition",
        "--warn-unresolved-symbols",
        "-T",
        "boot/linker_servo_user_no_phdrs.ld",
        "-e",
        "_servo_user_start",
        "--wrap=malloc",
        "--wrap=free",
        "--wrap=calloc",
        "--wrap=realloc",
        "--wrap=memalign",
        "--wrap=posix_memalign",
        "--wrap=__rust_alloc",
        "--wrap=__rust_dealloc",
        "--wrap=__rust_realloc",
        "--wrap=__rust_alloc_zeroed",
        "--wrap=__rg_alloc",
        "--wrap=__rg_dealloc",
        "--wrap=__rg_realloc",
        "--wrap=__rg_alloc_zeroed",
        "--wrap=mozalloc_abort",
        "--wrap=_Unwind_Resume",
        "--wrap=_Unwind_RaiseException",
        "--wrap=_Unwind_Resume_or_Rethrow",
        "--wrap=__cxa_throw",
        "--wrap=__cxa_rethrow",
        "-o",
        out_elf_rel,
        SERVO_USER_ENTRY_OBJ_REL,
        *(extra_objs or []),
    ]
    if emit_map:
        link_cmd.extend(["-Map", "boot/servo_user.map"])
    if artifacts.ft_lib is not None and artifacts.ft_lib.is_file():
        link_cmd.append(str(artifacts.ft_lib))
    for user_sys_lib in (
        "libz.a",
        "libpng.a",
        "libbz2.a",
        "libbrotlidec.a",
        "libbrotlicommon.a",
        "libexpat.a",
    ):
        resolved_ulib = resolve_static_archive(user_sys_lib)
        if resolved_ulib is None:
            raise FileNotFoundError(f"Required static archive not found: {user_sys_lib}")
        link_cmd.append(str(resolved_ulib))
    if artifacts.mozjs_build_dir is not None:
        link_cmd.append("--start-group")
        if artifacts.libmozjs_rlib is not None:
            link_cmd.append(str(artifacts.libmozjs_rlib))
        if artifacts.libscript_bindings_rlib is not None:
            link_cmd.append(str(artifacts.libscript_bindings_rlib))
        link_cmd.extend(
            [
                str(artifacts.mozjs_build_dir / "libjsglue.a"),
                str(artifacts.mozjs_build_dir / "libjsapi.a"),
                str(artifacts.mozjs_build_dir / "js/src/build/libjs_static.a"),
            ]
        )
        pure_virt = artifacts.mozjs_build_dir / "build/pure_virtual/libpure_virtual.a"
        if pure_virt.is_file():
            link_cmd.append(str(pure_virt))
        link_cmd.append("--end-group")

    js_cpp_lib = resolve_usable_js_cpp_archive(artifacts.servo_lib)
    if js_cpp_lib is not None:
        link_cmd.extend(_collect_js_cpp_hidden_undef_defsyms(js_cpp_lib))
    user_stdcpp = resolve_static_archive("libstdc++.a")
    if user_stdcpp is None:
        raise FileNotFoundError("Required static archive not found: libstdc++.a")
    libgcc_libs: list[str] = []
    if flm_lib is not None:
        libgcc_res = subprocess.run(
            ["cc", "-print-libgcc-file-name"],
            capture_output=True,
            text=True,
            check=False,
        )
        libgcc_cand = libgcc_res.stdout.strip()
        if libgcc_res.returncode == 0 and libgcc_cand and pathlib.Path(libgcc_cand).is_file():
            libgcc_libs.append(libgcc_cand)
    link_cmd.extend(
        [
            "--start-group",
            str(user_stdcpp),
            *([str(js_cpp_lib)] if js_cpp_lib is not None else []),
            str(artifacts.servo_lib),
            *([str(flm_lib)] if flm_lib is not None else []),
            str(libc_a),
            *libgcc_libs,
            "--end-group",
        ]
    )
    _ = nostd_dst
    return link_cmd


def resolve_optional_flm_archive(with_flm: bool) -> pathlib.Path | None:
    """Return `boot/vendor_libs/libhros_flm.a` when `with_flm` is requested, failing if absent."""
    if not with_flm:
        return None
    flm_a = PROJECT_ROOT / "boot" / "vendor_libs" / "libhros_flm.a"
    if not flm_a.is_file():
        raise FileNotFoundError(
            f"Missing optional {flm_a}; run `python3 -B boot/flm_port/build_flm_port.py` first."
        )
    return flm_a


def build_servo_user(args: list[str]) -> int:
    with_flm = "--with-flm" in args or os.environ.get("HROS_FLM", "").strip() == "1"
    out_elf_arg = "boot/servo_user.elf"
    filtered_args: list[str] = []
    for tok in args:
        if tok == "--with-flm":
            continue
        if tok.startswith("--out-elf="):
            out_elf_arg = tok.split("=", 1)[1]
            continue
        filtered_args.append(tok)
    parsed_args = _parse_servo_user_args(filtered_args)
    if parsed_args is None:
        return 1
    skip_libc_stubs, emit_map, explicit_offline = parsed_args

    flm_lib = resolve_optional_flm_archive(with_flm)
    prepared = _prepare_libc_and_nostd_archives(
        skip_libc_stubs, explicit_offline=explicit_offline, with_flm=with_flm
    )
    if prepared is None:
        return 1
    libc_a, nostd_dst = prepared

    _compile_servo_entry_object()
    artifacts = _discover_servo_user_artifacts()
    check_servo_archive_freshness(artifacts.servo_lib)
    link_cmd = _assemble_servo_user_link_cmd(
        artifacts,
        libc_a,
        nostd_dst,
        emit_map,
        flm_lib=flm_lib,
        out_elf_rel=out_elf_arg,
    )
    _run_in_root(link_cmd)

    user_elf = pathlib.Path(out_elf_arg)
    if not user_elf.is_absolute():
        user_elf = PROJECT_ROOT / user_elf
    patch_elf_osabi_none(user_elf)
    _run_in_root([_resolve_bin("llvm-strip", "strip"), "--strip-debug", str(user_elf)])
    highest_end = verify_servo_user_elf_bounds(user_elf)
    print(
        f"[SERVO-USER] Verified {user_elf} PT_LOAD ceiling: "
        f"0x{highest_end:x} < 0x{DEFAULT_SERVO_USER_MAX_END_VA:x} (0 RWE segments)"
    )
    return 0
