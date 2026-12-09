#!/usr/bin/env python3
"""Graphics microbenchmark harness for HR-OS (TCG vs KVM, VGA vs VirtIO-GPU 2D vs Virgl3D)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib
import re
import sys
import time

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = BOOT_DIR.parent
if str(BOOT_DIR) not in sys.path:
    sys.path.insert(0, str(BOOT_DIR))

import qemu_gpu
import test_virtio_gpu_live

BENCH_RE = re.compile(
    r"\[HROS-GPU-BENCH\] backend=(\S+) mode=(\d+x\d+) iters=(\d+) "
    r"full_cycles=(\d+) dirty64_cycles=(\d+)"
    r"(?: flip_cycles=(\d+) virgl5_cycles=(\d+))?"
)


@dataclasses.dataclass(frozen=True)
class BenchRow:
    accel: str
    mode: str
    resolution: str
    backend: str
    iters: int
    full_cycles_per_frame: int
    dirty64_cycles_per_frame: int
    dirty_speedup: float
    flip_cycles_per_frame: int
    virgl_cycles_per_draw: int
    wall_sec: float


def run_case(
    caps: qemu_gpu.HostGpuCapabilities,
    *,
    kernel: str,
    accel: str,
    mode: str,
    xres: int,
    yres: int,
) -> BenchRow | None:
    try:
        resolved, cmd = qemu_gpu.build_qemu_command(
            caps,
            kernel=kernel,
            mode=mode,
            display="headless",
            accel=accel,
            xres=xres,
            yres=yres,
        )
    except RuntimeError as exc:
        sys.stderr.write(f"[BENCH] skip accel={accel} mode={mode} {xres}x{yres}: {exc}\n")
        return None

    t0 = time.monotonic()
    out = test_virtio_gpu_live.run_interactive_qemu(
        cmd,
        commands=("gpubench",),
        timeout_sec=60.0,
    )
    elapsed = time.monotonic() - t0
    m = BENCH_RE.search(out)
    if not m:
        sys.stderr.write(f"[BENCH] no marker for accel={accel} mode={resolved} {xres}x{yres}\n")
        return None
    backend = m.group(1)
    res_str = m.group(2)
    iters = max(1, int(m.group(3)))
    full_c = int(m.group(4))
    dirty_c = max(1, int(m.group(5)))
    flip_c = int(m.group(6)) if m.group(6) else 0
    virgl_c = int(m.group(7)) if m.group(7) else 0
    return BenchRow(
        accel=accel,
        mode=resolved,
        resolution=res_str,
        backend=backend,
        iters=iters,
        full_cycles_per_frame=full_c // iters,
        dirty64_cycles_per_frame=dirty_c // iters,
        dirty_speedup=round(full_c / dirty_c, 2),
        flip_cycles_per_frame=flip_c // iters if flip_c else 0,
        virgl_cycles_per_draw=virgl_c // 5 if virgl_c else 0,
        wall_sec=round(elapsed, 2),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HR-OS live graphics backend benchmarks")
    parser.add_argument("--kernel", default=str(PROJECT_ROOT / "boot/kernel_full_mb.elf"))
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args(argv)

    caps = qemu_gpu.probe_host_gpu("x86_64")
    matrix: list[tuple[str, str, int, int]] = [
        ("kvm", "virgl", 800, 600),
        ("kvm", "virgl", 1280, 720),
        ("kvm", "virgl", 1920, 1080),
        ("kvm", "venus", 1280, 720),
        ("kvm", "2d", 1280, 720),
        ("kvm", "vga", 800, 600),
        ("tcg", "2d", 800, 600),
    ]
    rows: list[BenchRow] = []
    for accel, mode, w, h in matrix:
        if accel == "kvm" and not caps.has_kvm:
            continue
        row = run_case(caps, kernel=args.kernel, accel=accel, mode=mode, xres=w, yres=h)
        if row is not None:
            rows.append(row)

    print(
        "| Accel | Mode | Resolution | Backend | Full cyc/frame | Dirty 64x64 cyc | "
        "Dirty Speedup | Page Flip cyc | Virgl3D Draw+RB cyc | Wall (s) |"
    )
    print("|---|---|---|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print(
            f"| {r.accel} | {r.mode} | {r.resolution} | {r.backend} | "
            f"{r.full_cycles_per_frame:,} | {r.dirty64_cycles_per_frame:,} | "
            f"{r.dirty_speedup:.2f}x | {r.flip_cycles_per_frame:,} | "
            f"{r.virgl_cycles_per_draw:,} | {r.wall_sec:.2f} |"
        )

    if args.json_out:
        pathlib.Path(args.json_out).write_text(
            json.dumps([dataclasses.asdict(r) for r in rows], indent=2) + "\n",
            encoding="utf-8",
        )
    return 0 if rows else 1


if __name__ == "__main__":
    raise SystemExit(main())
