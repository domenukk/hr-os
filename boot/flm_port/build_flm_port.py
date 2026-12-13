#!/usr/bin/env python3
"""Build and link-verify the optional bare-metal CPU-SIMD `hros-flm` archive and Ring-3 ELF."""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

PORT_DIR = pathlib.Path(__file__).resolve().parent
HROS_ROOT = PORT_DIR.parent.parent
DEFAULT_FLM_ROOT = HROS_ROOT.parent / "edge0-rs"
VENDOR_LIBS_DIR = HROS_ROOT / "boot" / "vendor_libs"
RING3_LINKER_SCRIPT = HROS_ROOT / "boot" / "linker_servo_user_no_phdrs.ld"
RING3_ENTRY_C = PORT_DIR / "flm_user_entry.c"
RING3_USER_ELF = HROS_ROOT / "boot" / "flm_user.elf"
RING3_PT_LOAD_CEILING = 0x6E00_0000

KERNEL_PROVIDED_SYMBOLS: tuple[str, ...] = (
    "__tbss_end",
    "__tbss_start",
    "__tdata_end",
    "__tdata_start",
    "e1000_send",
    "exfat_bcache_sync",
    "exfat_find_file",
    "exfat_get_found_size",
    "exfat_read_file",
    "exfat_write_file",
    "usb_msd_handle_ipc",
    "vfs_mount_exfat",
    "virtio_snd_pcm_write_tone",
    "vs6_debug_continue",
    "vs6_debug_step",
    "vs6_dispatch_form_event",
    "vs6_toggle_breakpoint",
)

ENTRY_PROBE_C = """\
#include <stddef.h>
extern long hr_flm_generate_once(
    const unsigned char*, size_t,
    const unsigned char*, size_t,
    size_t,
    unsigned char*, size_t
);
extern long hr_flm_status_json(unsigned char*, size_t);
extern long hr_flm_list_models(const unsigned char*, size_t, unsigned char*, size_t);
extern long hr_flm_search_hub(const unsigned char*, size_t, size_t, unsigned char*, size_t);
extern long hr_flm_pull_model(
    const unsigned char*, size_t,
    const unsigned char*, size_t,
    unsigned char*, size_t
);
extern long hr_flm_dispatch_http(
    const unsigned char*, size_t,
    const unsigned char*, size_t,
    const unsigned char*, size_t,
    unsigned char*, size_t
);
extern long hr_flm_run_http_daemon(const unsigned char*, size_t, size_t);
void _start(void) {
    unsigned char out[256];
    volatile long r0 = hr_flm_generate_once(
        (const unsigned char*)"/mnt/exfat/model", 16,
        (const unsigned char*)"hello", 5,
        16, out, sizeof(out)
    );
    volatile long r1 = hr_flm_status_json(out, sizeof(out));
    volatile long r2 = hr_flm_list_models((const unsigned char*)"/mnt/exfat", 10, out, sizeof(out));
    volatile long r3 = hr_flm_search_hub((const unsigned char*)"qwen", 4, 4, out, sizeof(out));
    volatile long r4 = hr_flm_pull_model(
        (const unsigned char*)"owner/model", 11,
        (const unsigned char*)"/mnt/exfat/models", 17,
        out, sizeof(out)
    );
    volatile long r5 = hr_flm_dispatch_http(
        (const unsigned char*)"GET", 3,
        (const unsigned char*)"/api/kernel/app/flm-chat/status", 31,
        (const unsigned char*)"", 0,
        out, sizeof(out)
    );
    volatile long r6 = hr_flm_run_http_daemon((const unsigned char*)"127.0.0.1:0", 11, 1);
    (void)r0; (void)r1; (void)r2; (void)r3; (void)r4; (void)r5; (void)r6;
    for (;;) {}
}
"""


def resolve_target_spec(arch: str) -> tuple[str, pathlib.Path]:
    stem = f"{arch}-hros-linux-gnu"
    spec = HROS_ROOT / "boot" / "servo_port" / f"{stem}.json"
    if not spec.is_file():
        raise FileNotFoundError(f"Missing HR-OS target spec: {spec}")
    return stem, spec


def resolve_flm_root() -> pathlib.Path:
    env_root = os.environ.get("FLM_ROOT", "").strip()
    root = pathlib.Path(env_root).resolve() if env_root else DEFAULT_FLM_ROOT.resolve()
    if not (root / "crates" / "flm-engine" / "Cargo.toml").is_file():
        raise FileNotFoundError(
            f"ferrisLM checkout not found at {root} (set FLM_ROOT or clone ../edge0-rs)"
        )
    return root


def build_staticlib(
    arch: str,
    jobs: int,
    offline: bool,
    target_dir: pathlib.Path,
    features: str = "",
) -> pathlib.Path:
    flm_root = resolve_flm_root()
    if flm_root != DEFAULT_FLM_ROOT.resolve():
        raise ValueError(
            f"FLM_ROOT ({flm_root}) differs from Cargo.toml relative path ({DEFAULT_FLM_ROOT.resolve()}); "
            "place or symlink the ferrisLM checkout at ../edge0-rs."
        )

    stem, target_spec = resolve_target_spec(arch)
    env = os.environ.copy()
    existing_rustflags = env.get("RUSTFLAGS", "").strip()
    cfg_flag = "--cfg rustix_use_libc"
    if cfg_flag not in existing_rustflags:
        env["RUSTFLAGS"] = f"{existing_rustflags} {cfg_flag}".strip()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_BUILD_JOBS"] = str(jobs)
    if arch == "aarch64":
        arm_cc = shutil.which("aarch64-linux-gnu-gcc")
        arm_ar = (
            shutil.which("aarch64-linux-gnu-ar")
            or shutil.which("llvm-ar")
            or "ar"
        )
        env.setdefault("AR_aarch64_hros_linux_gnu", arm_ar)
        if arm_cc:
            env.setdefault("CC_aarch64_hros_linux_gnu", arm_cc)
        elif shutil.which("clang"):
            env.setdefault("CC_aarch64_hros_linux_gnu", "clang")
            env.setdefault(
                "CFLAGS_aarch64_hros_linux_gnu", "--target=aarch64-unknown-linux-gnu"
            )

    cmd = [
        "cargo",
        "+nightly",
        "build",
        "--release",
        "-j",
        str(jobs),
        "-Z",
        "build-std=core,alloc,std,panic_abort",
        "-Z",
        "json-target-spec",
        "--target",
        str(target_spec),
    ]
    if offline:
        cmd.append("--offline")
    if features:
        cmd.extend(["--features", features])

    subprocess.run(cmd, cwd=PORT_DIR, env=env, check=True)
    archive = target_dir / stem / "release" / "libhros_flm.a"
    if not archive.is_file():
        raise FileNotFoundError(f"Expected built archive missing: {archive}")

    VENDOR_LIBS_DIR.mkdir(parents=True, exist_ok=True)
    dest_name = "libhros_flm.a" if arch == "x86_64" else f"libhros_flm_{arch}.a"
    dest = VENDOR_LIBS_DIR / dest_name
    shutil.copyfile(archive, dest)
    size_mib = dest.stat().st_size / (1024 * 1024)
    print(f"[FLM-PORT] Built {dest} ({size_mib:.1f} MiB)")
    return dest


def build_servo_user_libc(jobs: int, offline: bool) -> pathlib.Path:
    libc_dir = HROS_ROOT / "libc_stubs"
    target_dir = libc_dir / "target" / "servo_user"
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_BUILD_JOBS"] = str(jobs)
    cmd = [
        "cargo",
        "+nightly",
        "build",
        "--release",
        "-j",
        str(jobs),
        "-Z",
        "build-std=core,alloc",
        "-Z",
        "json-target-spec",
        "--target",
        "x86_64-hros-none.json",
        "--features",
        "servo_user",
    ]
    if offline:
        cmd.append("--offline")
    subprocess.run(cmd, cwd=libc_dir, env=env, check=True)
    archive = target_dir / "x86_64-hros-none" / "release" / "liblibc_stubs.a"
    if not archive.is_file():
        raise FileNotFoundError(f"Missing servo_user liblibc_stubs.a: {archive}")
    return archive


def verify_ring3_elf_segments(elf_path: pathlib.Path) -> int:
    phdrs = subprocess.check_output(["readelf", "-lW", str(elf_path)], text=True)
    highest_end = 0
    has_relro = False
    for line in phdrs.splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "GNU_RELRO":
            has_relro = True
        if parts[0] == "LOAD" and len(parts) >= 7:
            vaddr = int(parts[2], 16)
            memsz = int(parts[5], 16)
            flags = " ".join(parts[6:-1])
            if "W" in flags and "E" in flags:
                raise RuntimeError(f"Forbidden RWE PT_LOAD segment in {elf_path}: {line}")
            end = vaddr + memsz
            if end > highest_end:
                highest_end = end
    if highest_end == 0:
        raise RuntimeError(f"No PT_LOAD segments found in {elf_path}")
    if highest_end >= RING3_PT_LOAD_CEILING:
        raise RuntimeError(
            f"{elf_path} PT_LOAD end {highest_end:#x} exceeds Ring-3 ceiling {RING3_PT_LOAD_CEILING:#x}"
        )
    if not has_relro:
        raise RuntimeError(f"{elf_path} missing GNU_RELRO segment")
    return highest_end


def build_x86_64_user_elf(
    archive: pathlib.Path,
    jobs: int,
    offline: bool,
    out_elf: pathlib.Path,
) -> pathlib.Path:
    libc_a = build_servo_user_libc(jobs=jobs, offline=offline)
    libgcc = subprocess.check_output(["cc", "-print-libgcc-file-name"], text=True).strip()
    linker = shutil.which("ld.lld") or "ld"
    with tempfile.TemporaryDirectory(prefix="hros_flm_user_") as tmp:
        obj = pathlib.Path(tmp) / "flm_user_entry.o"
        subprocess.run(
            [
                "cc",
                "-c",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-ffreestanding",
                "-fno-pie",
                "-mno-red-zone",
                str(RING3_ENTRY_C),
                "-o",
                str(obj),
            ],
            check=True,
        )
        link_cmd = [
            linker,
            "-nostdlib",
            "-static",
            "-z",
            "relro",
            "-z",
            "now",
            "--gc-sections",
            "--allow-multiple-definition",
            "--unresolved-symbols=report-all",
            "-T",
            str(RING3_LINKER_SCRIPT),
            "-e",
            "_flm_user_start",
            str(obj),
            str(archive),
            str(libc_a),
            libgcc,
            "-o",
            str(out_elf),
        ]
        subprocess.run(link_cmd, check=True)
    size_out = subprocess.check_output(["size", "-A", "-d", str(out_elf)], text=True)
    highest_end = verify_ring3_elf_segments(out_elf)
    elf_mib = out_elf.stat().st_size / (1024 * 1024)
    print(
        f"[FLM-PORT] Built Ring-3 {out_elf} ({elf_mib:.2f} MiB, "
        f"PT_LOAD end {highest_end:#x} < {RING3_PT_LOAD_CEILING:#x}, Full RELRO, 0 RWE, 0 undefs)"
    )
    for line in size_out.splitlines():
        if line.startswith((".text", ".rodata", ".data", ".bss")):
            print(f"  {line}")
    return out_elf


def verify_x86_64_link(archive: pathlib.Path, out_elf: pathlib.Path | None) -> None:
    libc_a = (
        HROS_ROOT / "libc_stubs" / "target" / "x86_64-hros-none" / "release" / "liblibc_stubs.a"
    )
    nostd_a = (
        HROS_ROOT
        / "runtime_nostd"
        / "target"
        / "x86_64-hros-none"
        / "release"
        / "libhr_runtime_nostd.a"
    )
    for req in (libc_a, nostd_a):
        if not req.is_file():
            raise FileNotFoundError(
                f"Required HR-OS archive missing: {req} (run `just build-libc-stubs build-runtime-nostd`)"
            )

    libgcc = subprocess.check_output(["cc", "-print-libgcc-file-name"], text=True).strip()
    with tempfile.TemporaryDirectory(prefix="hros_flm_link_") as tmp:
        tmp_path = pathlib.Path(tmp)
        c_src = tmp_path / "entry.c"
        obj = tmp_path / "entry.o"
        elf = tmp_path / "hros_flm_probe.elf"
        stripped = out_elf if out_elf is not None else tmp_path / "hros_flm_probe.stripped.elf"
        c_src.write_text(ENTRY_PROBE_C, encoding="utf-8")

        subprocess.run(
            ["cc", "-c", "-O2", "-ffreestanding", "-fno-pie", "-mno-red-zone", str(c_src), "-o", str(obj)],
            check=True,
        )
        defsyms = [f"--defsym={sym}=0" for sym in KERNEL_PROVIDED_SYMBOLS]
        link_cmd = [
            "ld",
            "-nostdlib",
            "-static",
            "--gc-sections",
            "--allow-multiple-definition",
            "--unresolved-symbols=report-all",
            *defsyms,
            "-e",
            "_start",
            str(obj),
            str(archive),
            str(libc_a),
            str(nostd_a),
            libgcc,
            "-o",
            str(elf),
        ]
        subprocess.run(link_cmd, check=True)
        size_out = subprocess.check_output(["size", "-A", "-d", str(elf)], text=True)
        subprocess.run(["strip", "--strip-all", "-o", str(stripped), str(elf)], check=True)
        stripped_mib = stripped.stat().st_size / (1024 * 1024)
        print(
            f"[FLM-PORT] Link verified (0 unresolved non-kernel symbols); stripped ELF: {stripped_mib:.2f} MiB"
        )
        for line in size_out.splitlines():
            if line.startswith((".text", ".rodata", ".data", ".bss")):
                print(f"  {line}")


def _ensure_aarch64_baremetal_archives(jobs: int, offline: bool) -> tuple[pathlib.Path, pathlib.Path]:
    libc_a = (
        HROS_ROOT
        / "libc_stubs"
        / "target"
        / "aarch64-hros-none"
        / "release"
        / "liblibc_stubs.a"
    )
    nostd_a = (
        HROS_ROOT
        / "runtime_nostd"
        / "target"
        / "aarch64-unknown-none"
        / "release"
        / "libhr_runtime_nostd.a"
    )
    offline_args = ["--offline"] if offline else []
    if not libc_a.is_file():
        subprocess.run(
            [
                "cargo",
                "+nightly",
                "build",
                "--release",
                "-j",
                str(jobs),
                *offline_args,
                "-Z",
                "build-std=core,alloc",
                "-Z",
                "json-target-spec",
                "--target",
                "aarch64-hros-none.json",
            ],
            cwd=HROS_ROOT / "libc_stubs",
            check=True,
        )
    if not nostd_a.is_file():
        subprocess.run(
            [
                "cargo",
                "+nightly",
                "build",
                "--release",
                "-j",
                str(jobs),
                *offline_args,
                "-Z",
                "build-std=core,alloc",
                "--target",
                "aarch64-unknown-none",
            ],
            cwd=HROS_ROOT / "runtime_nostd",
            check=True,
        )
    return libc_a, nostd_a


def verify_aarch64_link(
    archive: pathlib.Path,
    jobs: int,
    offline: bool,
    out_elf: pathlib.Path | None,
) -> None:
    libc_a, nostd_a = _ensure_aarch64_baremetal_archives(jobs=jobs, offline=offline)
    arm_gcc = shutil.which("aarch64-linux-gnu-gcc")
    clang_bin = shutil.which("clang")
    linker = shutil.which("ld.lld") or shutil.which("aarch64-linux-gnu-ld")
    strip_bin = (
        shutil.which("llvm-strip")
        or shutil.which("llvm-strip-21")
        or shutil.which("llvm-strip-18")
        or shutil.which("aarch64-linux-gnu-strip")
    )
    if strip_bin is None:
        for cand_strip in ("/usr/lib/llvm-21/bin/llvm-strip", "/usr/lib/llvm-18/bin/llvm-strip"):
            if pathlib.Path(cand_strip).is_file():
                strip_bin = cand_strip
                break
    if linker is None or (arm_gcc is None and clang_bin is None):
        raise FileNotFoundError(
            "AArch64 link verification requires clang (or aarch64-linux-gnu-gcc) and ld.lld"
        )

    with tempfile.TemporaryDirectory(prefix="hros_flm_aarch64_link_") as tmp:
        tmp_path = pathlib.Path(tmp)
        c_src = tmp_path / "entry.c"
        obj = tmp_path / "entry.o"
        elf = tmp_path / "hros_flm_aarch64_probe.elf"
        stripped = (
            out_elf
            if out_elf is not None
            else tmp_path / "hros_flm_aarch64_probe.stripped.elf"
        )
        c_src.write_text(ENTRY_PROBE_C, encoding="utf-8")
        if arm_gcc is not None:
            cc_cmd = [
                arm_gcc,
                "-c",
                "-O2",
                "-ffreestanding",
                "-fno-pie",
                str(c_src),
                "-o",
                str(obj),
            ]
        else:
            assert clang_bin is not None
            cc_cmd = [
                clang_bin,
                "--target=aarch64-unknown-none-elf",
                "-c",
                "-O2",
                "-ffreestanding",
                "-fno-pie",
                str(c_src),
                "-o",
                str(obj),
            ]
        subprocess.run(cc_cmd, check=True)
        defsyms = [f"--defsym={sym}=0" for sym in KERNEL_PROVIDED_SYMBOLS]
        link_cmd = [
            linker,
            "-m",
            "aarch64elf",
            "-nostdlib",
            "-static",
            "--gc-sections",
            "--allow-multiple-definition",
            "--unresolved-symbols=report-all",
            *defsyms,
            "-e",
            "_start",
            str(obj),
            str(archive),
            str(libc_a),
            str(nostd_a),
            "-o",
            str(elf),
        ]
        subprocess.run(link_cmd, check=True)
        size_bin = shutil.which("llvm-size") or "size"
        size_out = subprocess.check_output([size_bin, "-A", "-d", str(elf)], text=True)
        if strip_bin is not None:
            subprocess.run([strip_bin, "--strip-all", "-o", str(stripped), str(elf)], check=True)
        else:
            subprocess.run([*link_cmd[:-2], "--strip-all", "-o", str(stripped)], check=True)
        stripped_mib = stripped.stat().st_size / (1024 * 1024)
        print(
            f"[FLM-PORT] AArch64 link verified (0 unresolved non-kernel symbols); stripped ELF: {stripped_mib:.2f} MiB"
        )
        for line in size_out.splitlines():
            if line.startswith((".text", ".rodata", ".data", ".bss")):
                print(f"  {line}")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("-j", "--jobs", type=int, default=4)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--features", default="", help="Optional Cargo features (e.g. flm-get)")
    parser.add_argument("--verify-link", action="store_true")
    parser.add_argument("--build-user-elf", action="store_true")
    parser.add_argument(
        "--target-dir",
        type=pathlib.Path,
        default=HROS_ROOT / "target" / "flm_port",
    )
    parser.add_argument("--out-elf", type=pathlib.Path, default=None)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    archive = build_staticlib(
        arch=args.arch,
        jobs=args.jobs,
        offline=args.offline,
        target_dir=args.target_dir.resolve(),
        features=args.features.strip(),
    )
    if args.verify_link:
        resolved_out = args.out_elf.resolve() if args.out_elf else None
        if args.arch == "x86_64":
            verify_x86_64_link(archive, resolved_out)
        else:
            verify_aarch64_link(
                archive, jobs=args.jobs, offline=args.offline, out_elf=resolved_out
            )
    if args.build_user_elf:
        if args.arch != "x86_64":
            print("[FLM-PORT] --build-user-elf currently supports x86_64 only", file=sys.stderr)
            return 2
        dest_elf = args.out_elf.resolve() if args.out_elf else RING3_USER_ELF
        build_x86_64_user_elf(archive=archive, jobs=args.jobs, offline=args.offline, out_elf=dest_elf)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
