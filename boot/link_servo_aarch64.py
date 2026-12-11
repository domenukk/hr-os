#!/usr/bin/env python3
"""Hardware-isolated AArch64 EL0t Servo userspace ELF (`boot/servo_user_aarch64.elf`) linker."""

from __future__ import annotations

import os
import pathlib
import re
import shutil
import subprocess
import sys
from typing import NamedTuple

sys.dont_write_bytecode = True

from link_servo_elf import (
    PROJECT_ROOT,
    _ELF64_EHDR_STRUCT,
    _ELF64_PHDR_STRUCT,
    _ELFCLASS64,
    _ELFDATA2LSB,
    _ELF_MAGIC,
    _PF_RWE_MASK,
    _PT_LOAD,
    _WEAKEN_SYMS,
    _collect_fake_js_stub_symbols,
    _collect_rustc_alloc_symbols,
    _parse_servo_user_args,
    _resolve_bin,
    _run_in_root,
    cargo_offline_args,
    patch_elf_osabi_none,
    resolve_font_shaping_link_flags,
)

AARCH64_SERVO_USER_MIN_VA = 0x1_0000_0000
AARCH64_SERVO_USER_MAX_END_VA = 0x10_0000_0000
SERVO_USER_AA64_TARGET_DIR = "libc_stubs/target/servo_user_aarch64"
SERVO_USER_AA64_LIBC_REL = (
    f"{SERVO_USER_AA64_TARGET_DIR}/aarch64-unknown-none/release/liblibc_stubs.a"
)
SERVO_USER_AA64_ENTRY_OBJ_REL = "boot/servo_entry_user_aarch64.o"
SERVO_USER_AA64_ELF_REL = "boot/servo_user_aarch64.elf"


class _Aarch64ServoArtifacts(NamedTuple):
    servo_lib: pathlib.Path
    ft_lib: pathlib.Path
    extra_archives: list[pathlib.Path]
    mozjs_build_dir: pathlib.Path | None
    libmozjs_rlib: pathlib.Path | None
    libscript_bindings_rlib: pathlib.Path | None
    stdcpp_lib: pathlib.Path
    libgcc_lib: pathlib.Path | None
    font_defsyms: list[str]


def _resolve_aa64_tool(tool_suffix: str, llvm_name: str, fallback: str) -> str:
    bin_dir = os.environ.get("HROS_AARCH64_BIN_DIR", "").strip()
    candidates: list[str | None] = []
    if bin_dir:
        candidates.append(str(pathlib.Path(bin_dir) / f"aarch64-linux-gnu-{tool_suffix}"))
    candidates.extend(
        (
            shutil.which(f"aarch64-linux-gnu-{tool_suffix}"),
            f"/usr/bin/{llvm_name}-21",
            f"/usr/bin/{llvm_name}",
            _resolve_bin(llvm_name, fallback),
        )
    )
    for cand in candidates:
        if cand and pathlib.Path(cand).is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return fallback


def _resolve_aa64_nm() -> str:
    return _resolve_aa64_tool("nm", "llvm-nm", "nm")


def _discover_aa64_target_dirs() -> list[pathlib.Path]:
    dirs: list[pathlib.Path] = []
    env_tdir = os.environ.get("HROS_SERVO_AARCH64_TARGET_DIR", "").strip()
    if env_tdir:
        dirs.append(pathlib.Path(env_tdir))
    dirs.append(
        PROJECT_ROOT
        / "target/servo_upstream/target/aarch64-hros-linux-gnu/production-stripped"
    )
    return [d for d in dirs if d.is_dir()]


def _pick_newest_glob(roots: list[pathlib.Path], pattern: str) -> pathlib.Path | None:
    newest: pathlib.Path | None = None
    for root in roots:
        for cand in root.glob(pattern):
            if cand.is_file() and (newest is None or cand.stat().st_mtime > newest.stat().st_mtime):
                newest = cand
    return newest


def _gcc_cross_version_key(path: pathlib.Path) -> tuple[tuple[int, ...], str]:
    return (tuple(int(part) for part in re.findall(r"\d+", path.parent.name)), path.parent.name)


def _resolve_arm64_toolchain_archive(lib_name: str) -> pathlib.Path | None:
    local_cand = PROJECT_ROOT / "boot/vendor_libs" / lib_name.replace(".a", "_aarch64.a")
    if local_cand.is_file():
        return local_cand
    bin_dir = os.environ.get("HROS_AARCH64_BIN_DIR", "").strip()
    gxx_candidates: list[str | None] = []
    if bin_dir:
        gxx_candidates.append(str(pathlib.Path(bin_dir) / "aarch64-linux-gnu-g++"))
    gxx_candidates.append(shutil.which("aarch64-linux-gnu-g++"))
    for gxx in gxx_candidates:
        if gxx and pathlib.Path(gxx).is_file():
            res = subprocess.run(
                [str(gxx), f"-print-file-name={lib_name}"],
                capture_output=True,
                text=True,
                check=False,
            )
            printed = res.stdout.strip()
            if res.returncode == 0 and printed and printed != lib_name:
                p = pathlib.Path(printed)
                if p.is_file():
                    return p
    sysroot_env = os.environ.get("HROS_ARM64_SYSROOT", "").strip()
    search_paths: list[pathlib.Path] = []
    if sysroot_env:
        sr = pathlib.Path(sysroot_env)
        search_paths.extend(
            (
                *sorted(
                    (sr / "usr/lib/gcc-cross/aarch64-linux-gnu").glob(f"*/{lib_name}"),
                    key=_gcc_cross_version_key,
                    reverse=True,
                ),
                sr / "usr/aarch64-linux-gnu/lib" / lib_name,
            )
        )
    search_paths.extend(
        (
            *sorted(
                pathlib.Path("/usr/lib/gcc-cross/aarch64-linux-gnu").glob(f"*/{lib_name}"),
                key=_gcc_cross_version_key,
                reverse=True,
            ),
            pathlib.Path("/usr/lib/gcc-cross/aarch64-linux-gnu") / lib_name,
            pathlib.Path("/usr/aarch64-linux-gnu/lib") / lib_name,
        )
    )
    for cand in search_paths:
        if cand.is_file():
            return cand
    return None


def _discover_aarch64_artifacts() -> _Aarch64ServoArtifacts:
    tdirs = _discover_aa64_target_dirs()
    vendored_servo = PROJECT_ROOT / "boot/vendor_libs/libhros_servo_aarch64.a"
    built_servo = _pick_newest_glob(tdirs, "libhros_servo.a")
    if built_servo is not None and (
        not vendored_servo.is_file() or built_servo.stat().st_mtime > vendored_servo.stat().st_mtime
    ):
        shutil.copyfile(built_servo, vendored_servo)
    servo_lib = vendored_servo if vendored_servo.is_file() else built_servo
    if servo_lib is None or not servo_lib.is_file():
        raise FileNotFoundError(
            "AArch64 Servo archive (boot/vendor_libs/libhros_servo_aarch64.a) not found."
        )

    ft_lib = PROJECT_ROOT / "boot/vendor_libs/libfreetype_aarch64.a"
    if not ft_lib.is_file():
        built_ft = _pick_newest_glob(tdirs, "build/freetype*/**/libfreetype*.a")
        if built_ft is not None:
            ft_lib = built_ft
        else:
            raise FileNotFoundError(f"Required AArch64 FreeType archive missing: {ft_lib}")

    extra_archives: list[pathlib.Path] = []
    for pat, vendor_fallback in (
        ("build/libz-sys/*/out/lib/libz.a", "libz_aarch64.a"),
        ("build/libsqlite3-sys/*/out/libsqlite3.a", "libsqlite3_aarch64.a"),
        ("build/swgl/*/out/libgl_cc.a", "libgl_cc_aarch64.a"),
        ("build/ring/*/out/libring_core_*.a", "libring_core_aarch64.a"),
        ("build/zstd-sys/*/out/libzstd.a", "libzstd_aarch64.a"),
    ):
        found = _pick_newest_glob(tdirs, pat)
        if found is None:
            vf = PROJECT_ROOT / "boot/vendor_libs" / vendor_fallback
            if vf.is_file():
                found = vf
        if found is not None and "test" not in found.name:
            extra_archives.append(found)

    glue = _pick_newest_glob(tdirs, "build/mozjs_sys/*/out/build/libjsglue.a")
    if glue is None:
        glue = _pick_newest_glob(tdirs, "build/mozjs_sys-*/out/build/libjsglue.a")
    mozjs_build_dir = glue.parent if glue is not None else None

    libmozjs_rlib = _pick_newest_glob(
        tdirs, "build/mozjs/*/out/libmozjs-*.rlib"
    ) or _pick_newest_glob(tdirs, "deps/libmozjs-*.rlib")
    libscript_bindings_rlib = _pick_newest_glob(
        tdirs, "build/servo-script-bindings/*/out/libscript_bindings-*.rlib"
    ) or _pick_newest_glob(tdirs, "deps/libscript_bindings-*.rlib")

    stdcpp = _resolve_arm64_toolchain_archive("libstdc++.a")
    if stdcpp is None:
        raise FileNotFoundError("AArch64 libstdc++.a not found in toolchain/sysroot.")
    libgcc = _resolve_arm64_toolchain_archive("libgcc.a")

    nm_bin = _resolve_aa64_nm()
    nm_def = subprocess.run(
        [nm_bin, "--defined-only", str(servo_lib)],
        capture_output=True,
        text=True,
        check=False,
    ).stdout

    return _Aarch64ServoArtifacts(
        servo_lib=servo_lib,
        ft_lib=ft_lib,
        extra_archives=extra_archives,
        mozjs_build_dir=mozjs_build_dir,
        libmozjs_rlib=libmozjs_rlib,
        libscript_bindings_rlib=libscript_bindings_rlib,
        stdcpp_lib=stdcpp,
        libgcc_lib=libgcc,
        font_defsyms=resolve_font_shaping_link_flags(nm_def),
    )


def _cargo_tool_env() -> dict[str, str]:
    env = os.environ.copy()
    cargo_bin = pathlib.Path.home() / ".cargo/bin"
    cur_path = env.get("PATH", "")
    if cargo_bin.is_dir() and str(cargo_bin) not in cur_path.split(os.pathsep):
        env["PATH"] = f"{cargo_bin}{os.pathsep}{cur_path}" if cur_path else str(cargo_bin)
    env["RUSTC_WRAPPER"] = ""
    return env


def _prepare_aarch64_libc_stubs(
    skip_libc_stubs: bool, explicit_offline: bool = False
) -> pathlib.Path | None:
    offline_flags = cargo_offline_args(explicit_offline)
    libc_a = PROJECT_ROOT / SERVO_USER_AA64_LIBC_REL
    if not skip_libc_stubs:
        env = _cargo_tool_env()
        env["RUSTFLAGS"] = "--cfg=rustix_use_libc"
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
                SERVO_USER_AA64_TARGET_DIR,
                "--target",
                "aarch64-unknown-none",
                "--features",
                "servo_user",
                "-Z",
                "build-std=core,alloc",
                "--release",
            ],
            env=env,
        )
    elif not libc_a.is_file():
        sys.stderr.write("ERROR: AArch64 libc_stubs archive missing; omit --skip-libc-stubs.\n")
        return None

    libc_rust_allocs = _collect_rustc_alloc_symbols([str(libc_a)], defined_only=True)
    weaken_syms = sorted(
        set([*_WEAKEN_SYMS, *libc_rust_allocs, *_collect_fake_js_stub_symbols(libc_a)])
    )
    objcopy_bin = _resolve_aa64_tool("objcopy", "llvm-objcopy", "objcopy")
    _run_in_root([objcopy_bin, *[f"--weaken-symbol={s}" for s in weaken_syms], str(libc_a)])
    return libc_a


def _compile_aarch64_servo_entry() -> None:
    aa64_root = PROJECT_ROOT / SERVO_USER_AA64_TARGET_DIR / "aarch64-unknown-none/release"
    core_rlibs = sorted(
        aa64_root.rglob("libcore-*.rlib"), key=lambda p: p.stat().st_mtime, reverse=True
    )
    builtins_rlibs = sorted(
        aa64_root.rglob("libcompiler_builtins-*.rlib"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    extern_args: list[str] = []
    for rlib in (*core_rlibs[:1], *builtins_rlibs[:1]):
        extern_args.extend(["-L", f"dependency={rlib.parent}"])
    if core_rlibs:
        rmeta = core_rlibs[0].with_suffix(".rmeta")
        core_art = rmeta if rmeta.is_file() else core_rlibs[0]
        extern_args.extend(["--extern", f"core={core_art}"])
    if builtins_rlibs:
        rmeta = builtins_rlibs[0].with_suffix(".rmeta")
        b_art = rmeta if rmeta.is_file() else builtins_rlibs[0]
        extern_args.extend(["--extern", f"compiler_builtins={b_art}"])
    _run_in_root(
        [
            "rustc",
            "+nightly",
            "--edition",
            "2021",
            "--crate-type",
            "staticlib",
            "--target",
            "aarch64-unknown-none",
            "--cfg",
            'feature="servo_user"',
            "-C",
            "panic=abort",
            "-C",
            "opt-level=3",
            "-C",
            "lto=no",
            *extern_args,
            "--emit=obj",
            "-o",
            SERVO_USER_AA64_ENTRY_OBJ_REL,
            "boot/servo_entry.rs",
        ],
        env=_cargo_tool_env(),
    )


def verify_aarch64_servo_user_elf(elf_path: pathlib.Path) -> tuple[int, int]:
    """Verifies 0 RWE segments and all PT_LOAD segments inside `[0x1_0000_0000, 0x10_0000_0000)`."""
    with elf_path.open("rb") as f:
        ehdr = _ELF64_EHDR_STRUCT.unpack(f.read(_ELF64_EHDR_STRUCT.size))
        e_ident, e_type, e_machine = ehdr[0], ehdr[1], ehdr[2]
        e_phoff, e_phentsize, e_phnum = ehdr[5], ehdr[9], ehdr[10]
        if (
            e_ident[:4] != _ELF_MAGIC
            or e_ident[4] != _ELFCLASS64
            or e_ident[5] != _ELFDATA2LSB
            or e_type != 2
            or e_machine != 183
        ):
            raise ValueError(f"{elf_path}: invalid AArch64 ET_EXEC ELF64 header")
        f.seek(e_phoff)
        ph_raw = f.read(e_phnum * e_phentsize)

    lowest_va = 1 << 64
    highest_va = 0
    for idx in range(e_phnum):
        p_type, p_flags, _off, p_vaddr, _pa, _fsz, p_memsz, _al = _ELF64_PHDR_STRUCT.unpack_from(
            ph_raw, idx * e_phentsize
        )
        if (p_flags & _PF_RWE_MASK) == _PF_RWE_MASK:
            raise ValueError(f"{elf_path}: forbidden RWE segment #{idx} at 0x{p_vaddr:x}")
        if p_type == _PT_LOAD and p_memsz > 0:
            lowest_va = min(lowest_va, p_vaddr)
            highest_va = max(highest_va, p_vaddr + p_memsz)

    if lowest_va < AARCH64_SERVO_USER_MIN_VA or highest_va >= AARCH64_SERVO_USER_MAX_END_VA:
        raise ValueError(
            f"{elf_path}: PT_LOAD range [0x{lowest_va:x}, 0x{highest_va:x}) outside "
            f"[0x{AARCH64_SERVO_USER_MIN_VA:x}, 0x{AARCH64_SERVO_USER_MAX_END_VA:x})"
        )
    return lowest_va, highest_va


def build_servo_user_aarch64(args: list[str]) -> int:
    parsed = _parse_servo_user_args(args)
    if parsed is None:
        return 1
    skip_libc_stubs, emit_map, explicit_offline = parsed

    libc_a = _prepare_aarch64_libc_stubs(skip_libc_stubs, explicit_offline=explicit_offline)
    if libc_a is None:
        return 1
    _compile_aarch64_servo_entry()
    art = _discover_aarch64_artifacts()

    nm_bin = _resolve_aa64_nm()
    alloc_syms: set[str] = set()
    for arch_p in (art.servo_lib, libc_a):
        for flag in ("-u", "--defined-only"):
            out = subprocess.run(
                [nm_bin, flag, str(arch_p)], capture_output=True, text=True, check=False
            ).stdout
            alloc_syms.update(
                re.findall(
                    r"_RNvCs[A-Za-z0-9_]+___rustc[0-9]+(?:___rust_[a-z_]+|___rdl_[a-z_]+|rust_begin_unwind)",
                    out,
                )
            )
    alloc_defsyms: list[str] = []
    for sym in sorted(alloc_syms):
        for suffix in (
            "___rust_alloc_zeroed",
            "___rust_alloc_error_handler",
            "___rust_alloc",
            "___rust_dealloc",
            "___rust_realloc",
        ):
            if sym.endswith(suffix):
                alloc_defsyms.append(f"--defsym={sym}={suffix[1:]}")
                break

    bin_dir = os.environ.get("HROS_AARCH64_BIN_DIR", "").strip()
    env_lld = pathlib.Path(bin_dir) / "ld.lld" if bin_dir else None
    lld_bin = str(env_lld) if env_lld and env_lld.is_file() else _resolve_bin("ld.lld", "ld")
    link_cmd = [
        lld_bin,
        "-m",
        "aarch64elf",
        "-z",
        "relro",
        "-z",
        "now",
        "--error-limit=0",
        "--defsym=syscall_dispatch=0",
        *alloc_defsyms,
        *art.font_defsyms,
        "--allow-multiple-definition",
        "--warn-unresolved-symbols",
        "-T",
        "boot/linker_servo_user_aarch64.ld",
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
        SERVO_USER_AA64_ELF_REL,
        SERVO_USER_AA64_ENTRY_OBJ_REL,
    ]
    if emit_map:
        link_cmd.extend(["-Map", "boot/servo_user_aarch64.map"])

    link_cmd.append("--start-group")
    if art.mozjs_build_dir is not None:
        if art.libmozjs_rlib is not None:
            link_cmd.append(str(art.libmozjs_rlib))
        if art.libscript_bindings_rlib is not None:
            link_cmd.append(str(art.libscript_bindings_rlib))
        link_cmd.extend(
            [
                str(art.mozjs_build_dir / "libjsglue.a"),
                str(art.mozjs_build_dir / "libjsapi.a"),
                str(art.mozjs_build_dir / "js/src/build/libjs_static.a"),
            ]
        )
        pure_virt = art.mozjs_build_dir / "build/pure_virtual/libpure_virtual.a"
        if pure_virt.is_file():
            link_cmd.append(str(pure_virt))

    link_cmd.extend(
        [
            str(art.servo_lib),
            str(art.ft_lib),
            *(str(p) for p in art.extra_archives),
            str(art.stdcpp_lib),
            *([str(art.libgcc_lib)] if art.libgcc_lib is not None else []),
            str(libc_a),
            "--end-group",
        ]
    )
    _run_in_root(link_cmd)

    out_elf = PROJECT_ROOT / SERVO_USER_AA64_ELF_REL
    patch_elf_osabi_none(out_elf)
    strip_bin = _resolve_aa64_tool("strip", "llvm-strip", "strip")
    _run_in_root([strip_bin, "--strip-debug", str(out_elf)])
    low_va, high_va = verify_aarch64_servo_user_elf(out_elf)
    print(
        f"[SERVO-USER-AA64] Verified {SERVO_USER_AA64_ELF_REL} PT_LOAD range: "
        f"[0x{low_va:x}, 0x{high_va:x}) (0 RWE segments, {out_elf.stat().st_size} bytes)"
    )
    return 0
