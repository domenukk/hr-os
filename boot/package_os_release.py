#!/usr/bin/env python3
"""Package HR-OS x86_64, AArch64, and Cobalt WebShell release archives and resolve QEMU accel."""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
import pathlib
import platform
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
_BOOT_DIR = str(pathlib.Path(__file__).resolve().parent)
if _BOOT_DIR not in sys.path:
    sys.path.insert(0, _BOOT_DIR)
from hr_lang_paths import resolve_hr_frontend_wasm
KVM_DEVICE_PATH = "/dev/kvm"
KVM_GET_API_VERSION = 0xAE00
KVM_EXPECTED_API_VERSION = 12


def probe_linux_kvm_usable() -> bool:
    """Return True iff `/dev/kvm` opens read-write and responds to `KVM_GET_API_VERSION == 12`."""
    if not os.access(KVM_DEVICE_PATH, os.R_OK | os.W_OK):
        return False
    try:
        fd = os.open(KVM_DEVICE_PATH, os.O_RDWR | os.O_CLOEXEC)
    except OSError:
        return False
    try:
        return fcntl.ioctl(fd, KVM_GET_API_VERSION, 0) == KVM_EXPECTED_API_VERSION
    except OSError:
        return False
    finally:
        os.close(fd)

SHARED_DOCS: tuple[str, ...] = (
    "README.md",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "THIRD_PARTY_NOTICES.md",
)

RUN_X86_64_SH = """\
#!/bin/sh
set -eu
OS="$(uname -s)"
ARCH="$(uname -m)"
ACCEL="tcg"
CPU="max"
{ [ "$OS" = "Linux" ] && [ "$ARCH" = "x86_64" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] && ACCEL="kvm" && CPU="host"; } || true
{ [ "$OS" = "Darwin" ] && [ "$ARCH" = "x86_64" ] && ACCEL="hvf" && CPU="host"; } || true
{ [ "${HROS_GPU:-0}" = "1" ] && [ -r "${HROS_GPU_RENDERNODE:-/dev/dri/renderD128}" ] && [ -w "${HROS_GPU_RENDERNODE:-/dev/dri/renderD128}" ] && exec qemu-system-x86_64 -accel "$ACCEL" -cpu "$CPU" -m 4096 -kernel "$(dirname "$0")/kernel_full_mb.elf" -vga none -device virtio-gpu-gl-pci -display "egl-headless,rendernode=${HROS_GPU_RENDERNODE:-/dev/dri/renderD128}" -serial stdio -monitor none -no-reboot "$@"; } || true
exec qemu-system-x86_64 -accel "$ACCEL" -cpu "$CPU" -m 4096 \\
  -kernel "$(dirname "$0")/kernel_full_mb.elf" -device VGA -serial stdio -no-reboot "$@"
"""

RUN_DESKTOP_SH = """\
#!/bin/sh
set -eu
DIR="$(dirname "$0")"
OS="$(uname -s)"
ARCH="$(uname -m)"
ACCEL="tcg"
CPU="max"
{ [ "$OS" = "Linux" ] && [ "$ARCH" = "x86_64" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] && ACCEL="kvm" && CPU="host"; } || true
{ [ "$OS" = "Darwin" ] && [ "$ARCH" = "x86_64" ] && ACCEL="hvf" && CPU="host"; } || true
exec qemu-system-x86_64 -accel "$ACCEL" -cpu "$CPU" -m 4096 -smp 4 \\
  -kernel "$DIR/kernel32.elf" \\
  -drive "file=$DIR/disk.img,format=raw,if=ide,snapshot=on" \\
  -vga std -netdev user,id=net0 -device e1000,netdev=net0,mac=52:54:00:12:34:56 \\
  -serial stdio -no-reboot "$@"
"""

RUN_UEFI_SH = """\
#!/bin/sh
set -eu
DIR="$(dirname "$0")"
OS="$(uname -s)"
ARCH="$(uname -m)"
ACCEL="tcg"
CPU="max"
{ [ "$OS" = "Linux" ] && [ "$ARCH" = "x86_64" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] && ACCEL="kvm" && CPU="host"; } || true
{ [ "$OS" = "Darwin" ] && [ "$ARCH" = "x86_64" ] && ACCEL="hvf" && CPU="host"; } || true
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hros_uefi.XXXXXX")"
VARS_TMP="$(mktemp "$WORK_DIR/ovmf_vars.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT INT TERM
zstd -d -q -f -o "$WORK_DIR/hros_uefi.img" "$DIR/hros_uefi.img.zst"
VARS_SRC="${OVMF_VARS:-$DIR/OVMF_VARS_4M.fd}"
[ -r "$VARS_SRC" ] || VARS_SRC="/usr/share/OVMF/OVMF_VARS_4M.fd"
[ -r "$VARS_SRC" ] || VARS_SRC="/usr/share/OVMF/OVMF_VARS.fd"
[ -r "$VARS_SRC" ] || VARS_SRC="/usr/share/edk2/ovmf/OVMF_VARS.fd"
[ -r "$VARS_SRC" ] || VARS_SRC="/usr/share/edk2/x64/OVMF_VARS.4m.fd"
[ -r "$VARS_SRC" ] || { echo "OVMF_VARS firmware template not found; install ovmf or set OVMF_VARS" >&2; exit 1; }
cat "$VARS_SRC" > "$VARS_TMP"
CODE_SRC="${OVMF_CODE:-$DIR/OVMF_CODE_4M.fd}"
[ -r "$CODE_SRC" ] || CODE_SRC="/usr/share/OVMF/OVMF_CODE_4M.fd"
[ -r "$CODE_SRC" ] || CODE_SRC="/usr/share/OVMF/OVMF_CODE.fd"
[ -r "$CODE_SRC" ] || CODE_SRC="/usr/share/edk2/ovmf/OVMF_CODE.fd"
[ -r "$CODE_SRC" ] || CODE_SRC="/usr/share/edk2/x64/OVMF_CODE.4m.fd"
[ -r "$CODE_SRC" ] || { echo "OVMF_CODE firmware image not found; install ovmf or set OVMF_CODE" >&2; exit 1; }
qemu-system-x86_64 -machine pc -accel "$ACCEL" -cpu "$CPU" -m 4096 -device VGA \\
  -drive "if=pflash,format=raw,readonly=on,file=$CODE_SRC" \\
  -drive "if=pflash,format=raw,file=$VARS_TMP" \\
  -drive "if=ide,format=raw,file=$WORK_DIR/hros_uefi.img,snapshot=on" \\
  -serial stdio -no-reboot "$@"
"""

RUN_AARCH64_SH = """\
#!/bin/sh
set -eu
OS="$(uname -s)"
ARCH="$(uname -m)"
ACCEL="tcg"
CPU="max"
{ [ "$OS" = "Linux" ] && [ "$ARCH" = "aarch64" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ] && ACCEL="kvm" && CPU="host"; } || true
{ [ "$OS" = "Darwin" ] && [ "$ARCH" = "arm64" ] && ACCEL="hvf" && CPU="host"; } || true
exec qemu-system-aarch64 -M virt,highmem-ecam=off -accel "$ACCEL" -cpu "$CPU" -m 2048 \\
  -kernel "$(dirname "$0")/kernel_aarch64.elf" -display none -serial stdio -no-reboot "$@"
"""

RUN_KERNEL_SH = RUN_X86_64_SH
RUN_ARM64_SH = RUN_AARCH64_SH

ALL_LAUNCHER_SCRIPTS: tuple[tuple[str, str], ...] = (
    ("run-hros-x86_64.sh", RUN_X86_64_SH),
    ("run-kernel.sh", RUN_KERNEL_SH),
    ("run-desktop.sh", RUN_DESKTOP_SH),
    ("run-hros-uefi.sh", RUN_UEFI_SH),
    ("run-uefi.sh", RUN_UEFI_SH),
    ("run-hros-aarch64.sh", RUN_AARCH64_SH),
    ("run-arm64.sh", RUN_ARM64_SH),
)


def _normalize_arch(raw_arch: str) -> str:
    lowered = raw_arch.strip().lower()
    if lowered in ("x86_64", "amd64"):
        return "x86_64"
    if lowered in ("aarch64", "arm64"):
        return "aarch64"
    return lowered


def qemu_accel_args(
    guest_arch: str = "x86_64",
    *,
    host_system: str | None = None,
    host_machine: str | None = None,
    kvm_accessible: bool | None = None,
) -> list[str]:
    """Select hardware acceleration (`kvm` / `hvf`) on matching host arch, else `tcg -cpu max`."""
    explicit_probe = (
        host_system is not None or host_machine is not None or kvm_accessible is not None
    )
    if not explicit_probe and os.environ.get("HROS_QEMU_FORCE_TCG") == "1":
        return ["-accel", "tcg", "-cpu", "max"]

    guest = _normalize_arch(guest_arch)
    sys_name = host_system if host_system is not None else platform.system()
    host_arch = _normalize_arch(
        host_machine if host_machine is not None else platform.machine()
    )

    if guest not in ("x86_64", "aarch64") or host_arch != guest:
        return ["-accel", "tcg", "-cpu", "max"]

    if sys_name == "Linux":
        can_use_kvm = (
            kvm_accessible
            if kvm_accessible is not None
            else probe_linux_kvm_usable()
        )
        if can_use_kvm:
            return ["-accel", "kvm", "-cpu", "host"]
        return ["-accel", "tcg", "-cpu", "max"]

    if sys_name == "Darwin":
        return ["-accel", "hvf", "-cpu", "host"]

    return ["-accel", "tcg", "-cpu", "max"]


def _sha256_file(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def package_release(
    tag: str, out_dir: pathlib.Path, *, include_desktop: bool = False
) -> list[pathlib.Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="hros_release_stage_") as tmp_str:
        stage_root = pathlib.Path(tmp_str)
        uefi_img = PROJECT_ROOT / "boot/hros_uefi.img"
        if not uefi_img.is_file():
            raise FileNotFoundError(f"Missing UEFI image: {uefi_img}")
        uefi_zst = stage_root / "hros_uefi.img.zst"
        subprocess.run(
            ["zstd", "-19", "-q", "-f", "-o", str(uefi_zst), str(uefi_img)],
            cwd=PROJECT_ROOT,
            check=True,
        )

        specs: list[
            tuple[str, list[tuple[pathlib.Path, str]], list[tuple[str, str]]]
        ] = [
            (
                f"hr-os-{tag}-x86_64-microkernel",
                [
                    (PROJECT_ROOT / "boot/kernel_full_mb.elf", "kernel_full_mb.elf"),
                    (PROJECT_ROOT / "boot/kernel_codegen_mb.elf", "kernel_codegen_mb.elf"),
                    (uefi_zst, "hros_uefi.img.zst"),
                ],
                [
                    ("run-hros-x86_64.sh", RUN_X86_64_SH),
                    ("run-kernel.sh", RUN_KERNEL_SH),
                    ("run-hros-uefi.sh", RUN_UEFI_SH),
                    ("run-uefi.sh", RUN_UEFI_SH),
                ],
            ),
            (
                f"hr-os-{tag}-aarch64-microkernel",
                [
                    (PROJECT_ROOT / "boot/kernel_aarch64.elf", "kernel_aarch64.elf"),
                ],
                [
                    ("run-hros-aarch64.sh", RUN_AARCH64_SH),
                    ("run-arm64.sh", RUN_ARM64_SH),
                ],
            ),
            (
                f"hr-os-{tag}-cobalt-webshell",
                [
                    (PROJECT_ROOT / "boot/desktop_shell.html", "desktop_shell.html"),
                    (
                        resolve_hr_frontend_wasm(PROJECT_ROOT),
                        "hr_frontend.wasm",
                    ),
                    (PROJECT_ROOT / "target/hros_kernel.wasm", "hros_kernel.wasm"),
                    *(
                        (page_path, f"test_pages/{page_path.name}")
                        for page_path in sorted((PROJECT_ROOT / "boot/test_pages").glob("*.html"))
                    ),
                ],
                [],
            ),
        ]
        desktop_kernel = PROJECT_ROOT / "boot/kernel32.elf"
        desktop_disk = PROJECT_ROOT / "boot/disk.img"
        if include_desktop:
            missing = [str(p) for p in (desktop_kernel, desktop_disk) if not p.is_file()]
            if missing:
                raise FileNotFoundError(
                    f"--include-desktop requested, but required desktop artifact(s) are missing: "
                    f"{', '.join(missing)}"
                )
            specs.append(
                (
                    f"hr-os-{tag}-x86_64-desktop",
                    [
                        (desktop_kernel, "kernel32.elf"),
                        (desktop_disk, "disk.img"),
                    ],
                    [
                        ("run-desktop.sh", RUN_DESKTOP_SH),
                    ],
                )
            )

        archives: list[pathlib.Path] = []
        for pkg_name, files, scripts in specs:
            pkg_dir = stage_root / pkg_name
            pkg_dir.mkdir(parents=True, exist_ok=True)
            for doc in SHARED_DOCS:
                shutil.copy2(PROJECT_ROOT / doc, pkg_dir / doc)
            for src_path, dst_name in files:
                if not src_path.is_file():
                    raise FileNotFoundError(f"Missing required release asset: {src_path}")
                dst_path = pkg_dir / dst_name
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_path, dst_path)
            for script_name, script_body in scripts:
                dst_script = pkg_dir / script_name
                dst_script.write_text(script_body, encoding="utf-8")
                dst_script.chmod(0o755)
            tar_path = out_dir / f"{pkg_name}.tar.gz"
            subprocess.run(
                ["tar", "-C", str(stage_root), "-czf", str(tar_path), pkg_name],
                check=True,
            )
            archives.append(tar_path)

    checksum_lines = [f"{_sha256_file(p)}  {p.name}" for p in archives]
    checksum_file = out_dir / "SHA256SUMS-hros.txt"
    checksum_file.write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    for line in checksum_lines:
        print(line)
    return archives


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Package HR-OS release tarballs.")
    parser.add_argument("--tag", default="v0.1.0", help="Release version tag (e.g. v0.1.0).")
    parser.add_argument(
        "--out-dir", default="dist", help="Destination directory for release archives."
    )
    parser.add_argument(
        "--include-desktop",
        action="store_true",
        help="Also bundle kernel32.elf + disk.img with run-desktop.sh when present.",
    )
    args = parser.parse_args(argv[1:])
    package_release(
        args.tag, PROJECT_ROOT / args.out_dir, include_desktop=args.include_desktop
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
