#!/usr/bin/env python3
"""HR-OS Milestone 10 automated QEMU screendump and kernel panic verification."""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import signal
import socket
import subprocess
import sys

sys.dont_write_bytecode = True

import tempfile
import time

PANIC_RE = re.compile(
    r"KERNEL PANIC|Double Fault|Triple Fault|General Protection Fault|CPU Exception",
    re.IGNORECASE,
)


def parse_ppm_dimensions(ppm_path: pathlib.Path) -> tuple[int, int]:
    with ppm_path.open("rb") as handle:
        _magic = handle.readline()
        line = handle.readline().decode("latin1").strip()
        while line.startswith("#"):
            line = handle.readline().decode("latin1").strip()
        parts = line.split()
        if len(parts) < 2:
            return 0, 0
        return int(parts[0]), int(parts[1])


def send_monitor_screendump(mon_sock: pathlib.Path, screenshot_ppm: pathlib.Path) -> None:
    payload = f"screendump {screenshot_ppm}\nquit\n".encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5.0)
        sock.connect(str(mon_sock))
        sock.sendall(payload)


def main(argv: list[str] | None = None) -> int:
    script_dir = pathlib.Path(__file__).resolve().parent
    project_root = script_dir.parent

    parser = argparse.ArgumentParser(
        description="Boot HR-OS in QEMU, verify zero panics, and capture a desktop screendump."
    )
    parser.add_argument(
        "output_ppm",
        nargs="?",
        default="desktop.ppm",
        help="Output PPM path (default: desktop.ppm).",
    )
    parser.add_argument(
        "--kernel",
        default=None,
        help="Kernel ELF path (defaults to boot/kernel32.elf or boot/kernel_servo_mb32.elf).",
    )
    parser.add_argument(
        "--disk",
        default=str(project_root / "boot" / "disk.img"),
        help="ExFAT disk image path (default: boot/disk.img, mounted snapshot=on).",
    )
    parser.add_argument(
        "--wait",
        type=int,
        default=15,
        help="Seconds to wait for boot and GUI composition before screendump (default: 15).",
    )
    args = parser.parse_args(argv)

    screenshot_ppm = pathlib.Path(args.output_ppm).resolve()
    if args.kernel:
        kernel_elf = pathlib.Path(args.kernel)
        if not kernel_elf.is_absolute():
            kernel_elf = (project_root / kernel_elf).resolve()
    else:
        kernel_elf = project_root / "boot/kernel32.elf"
        if not kernel_elf.is_file():
            kernel_elf = project_root / "boot/kernel_servo_mb32.elf"
    if not kernel_elf.is_file():
        print(f"ERROR: Kernel ELF not found at {kernel_elf}", file=sys.stderr)
        return 1

    disk_path = pathlib.Path(args.disk)
    if not disk_path.is_absolute():
        disk_path = (project_root / disk_path).resolve()

    screenshot_ppm.parent.mkdir(parents=True, exist_ok=True)
    screenshot_ppm.unlink(missing_ok=True)

    with tempfile.TemporaryDirectory(prefix=f"hros_m10_{os.getpid()}_") as tmp_dir:
        tmp_path = pathlib.Path(tmp_dir)
        mon_sock = tmp_path / "qemu_mon.sock"
        boot_log = tmp_path / "qemu_boot.log"

        print("=== HR-OS Milestone 10 Automated Screendump Runner ===")
        print(f"Kernel target: {kernel_elf}")
        print(f"Disk image: {disk_path} (snapshot=on)")
        print(f"Monitor socket: {mon_sock}")
        print(f"Screendump output: {screenshot_ppm}")

        qemu_cmd = [
            "qemu-system-x86_64",
            "-cpu",
            "max",
            "-kernel",
            str(kernel_elf),
            "-device",
            "VGA,vgamem_mb=16",
            "-m",
            "8192",
            "-display",
            "none",
            "-serial",
            f"file:{boot_log}",
            "-monitor",
            f"unix:{mon_sock},server,nowait",
            "-no-reboot",
        ]
        if disk_path.is_file():
            qemu_cmd.extend(["-drive", f"file={disk_path},format=raw,if=ide,snapshot=on"])

        print("Launching QEMU VM in background...")
        qemu_proc = subprocess.Popen(qemu_cmd)
        try:
            wait_secs = max(1, args.wait)
            print(f"Waiting for kernel boot and GUI composition ({wait_secs}s)...")
            for sec in range(1, wait_secs + 1):
                if qemu_proc.poll() is not None:
                    print(f"ERROR: QEMU exited prematurely at {sec}s", file=sys.stderr)
                    if boot_log.is_file():
                        tail = boot_log.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]
                        print("\n".join(tail), file=sys.stderr)
                    return 1
                time.sleep(1)

            print("Connecting to QEMU monitor and firing screendump command...")
            try:
                send_monitor_screendump(mon_sock, screenshot_ppm)
            except OSError as exc:
                print(f"WARN: monitor screendump socket error: {exc}", file=sys.stderr)
            time.sleep(2)
        finally:
            if qemu_proc.poll() is None:
                qemu_proc.send_signal(signal.SIGTERM)
                try:
                    qemu_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    qemu_proc.kill()
                    qemu_proc.wait()

        log_text = boot_log.read_text(encoding="utf-8", errors="replace") if boot_log.is_file() else ""

    print("=== Log Output Inspection ===")
    for line in log_text.splitlines()[-25:]:
        print(line)

    print("=== Checking for Kernel Panics ===")
    panic_hits = [line for line in log_text.splitlines() if PANIC_RE.search(line)]
    if panic_hits:
        print("FAIL: Kernel Panic or CPU Exception detected:", file=sys.stderr)
        for hit in panic_hits:
            print(hit, file=sys.stderr)
        return 1
    print("✓ ZERO KERNEL PANICS CONFIRMED.")

    print("=== Verifying Screendump Image Dimensions ===")
    if not screenshot_ppm.is_file():
        print(f"FAIL: Screendump image file {screenshot_ppm} was not generated!", file=sys.stderr)
        return 1

    file_size = screenshot_ppm.stat().st_size
    if file_size < 1000:
        print(f"FAIL: Screendump file size too small ({file_size} bytes)", file=sys.stderr)
        return 1

    width, height = parse_ppm_dimensions(screenshot_ppm)
    print(f"Screendump resolution: {width}x{height} (File size: {file_size} bytes)")
    if width < 640 or height < 400:
        print(f"FAIL: Invalid output pixel dimensions ({width}x{height})", file=sys.stderr)
        return 1

    print(f"✓ VERIFIED OUTPUT PIXEL DIMENSIONS: {width}x{height} matches desktop display specifications.")
    shutil.copyfile(screenshot_ppm, f"/tmp/screen_ui_m10_{os.getpid()}.ppm")
    print("=== M10 SCREENDUMP & PANIC VERIFICATION SUCCESSFUL ===")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
