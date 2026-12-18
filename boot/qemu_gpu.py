#!/usr/bin/env python3
"""Portable QEMU host-GPU forwarding detector and launcher for HR-OS.

Automatically discovers the host DRM render node (`/dev/dri/renderD*` or
`$HROS_GPU_RENDERNODE`), probes the chosen QEMU binary (`$QEMU_BIN` or `PATH`)
for VirtIO-GPU OpenGL/Virgl3D/Venus/blob devices and display backends
(`egl-headless`, `gtk,gl=on`, `sdl,gl=on`), and constructs clean QEMU CLI
arguments with deterministic fallback (`venus` -> `virgl` -> `2d` -> `vga`).
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import os
import pathlib
import platform
import re
import shlex
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

DEFAULT_MEMORY_MB = 4096
DEFAULT_HOSTMEM_MB = 256
DEFAULT_XRES = 1280
DEFAULT_YRES = 720
PROBE_TIMEOUT_SEC = 5.0
KVM_DEVICE_PATH = "/dev/kvm"
KVM_GET_API_VERSION = 0xAE00
KVM_EXPECTED_API_VERSION = 12
X86_KVM_REQUIRED_FLAGS = ("smep", "smap", "umip")
VALID_MODES = ("auto", "venus", "virgl", "2d", "vga")
VALID_DISPLAYS = ("auto", "headless", "gui", "none")


@dataclasses.dataclass(frozen=True)
class HostGpuCapabilities:
    qemu_bin: str
    arch: str
    rendernode: str | None
    has_virtio_gpu_gl: bool
    has_virtio_gpu_2d: bool
    has_virgl_prop: bool
    has_blob_prop: bool
    has_venus_prop: bool
    has_hostmem_prop: bool
    has_egl_headless: bool
    has_gtk_gl: bool
    has_sdl_gl: bool
    has_kvm: bool
    has_hvf: bool


def resolve_qemu_binary(arch: str = "x86_64") -> str:
    """Resolve the QEMU executable via `$QEMU_BIN` or `PATH`."""
    override = os.environ.get("QEMU_BIN", "").strip()
    if override:
        return override
    name = "qemu-system-aarch64" if arch == "aarch64" else "qemu-system-x86_64"
    found = shutil.which(name)
    return found if found else name


def discover_rendernode() -> str | None:
    """Return `$HROS_GPU_RENDERNODE` or the first readable/writable `/dev/dri/renderD*`."""
    override = os.environ.get("HROS_GPU_RENDERNODE", "").strip()
    if override:
        p = pathlib.Path(override)
        return str(p) if p.exists() and os.access(p, os.R_OK | os.W_OK) else None
    dri_dir = pathlib.Path("/dev/dri")
    if not dri_dir.is_dir():
        return None
    for entry in sorted(dri_dir.iterdir()):
        if entry.name.startswith("renderD") and os.access(entry, os.R_OK | os.W_OK):
            return str(entry)
    return None


def discover_virgl_render_server(qemu_bin: str) -> str | None:
    """Resolve `virgl_render_server` from env, a companion QEMU sysroot, or `/usr/libexec`."""
    override = os.environ.get("RENDER_SERVER_EXEC_PATH", "").strip()
    if override and os.access(override, os.X_OK):
        return override
    candidates: list[pathlib.Path] = []
    qpath = pathlib.Path(qemu_bin)
    if qpath.is_absolute():
        resolved = qpath.resolve()
        for base in (qpath.parent.parent, resolved.parent.parent, resolved.parent.parent.parent):
            candidates.append(base / "usr" / "libexec" / "virgl_render_server")
            candidates.append(base / "libexec" / "virgl_render_server")
    candidates.append(pathlib.Path("/usr/libexec/virgl_render_server"))
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def build_qemu_env(caps: HostGpuCapabilities, resolved_mode: str) -> dict[str, str]:
    """Return an environment copy with `RENDER_SERVER_EXEC_PATH` populated for Venus sysroots."""
    env = os.environ.copy()
    if resolved_mode == "venus" and not env.get("RENDER_SERVER_EXEC_PATH", "").strip():
        server = discover_virgl_render_server(caps.qemu_bin)
        if server is not None:
            env["RENDER_SERVER_EXEC_PATH"] = server
    return env


def _run_probe(cmd: list[str]) -> str:
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT_SEC,
            check=False,
        )
        return f"{res.stdout}\n{res.stderr}"
    except (OSError, subprocess.SubprocessError):
        return ""


def _probe_kvm_usable(arch: str) -> bool:
    """Return True iff `/dev/kvm` is functional and host CPU exposes required security flags."""
    if os.environ.get("HROS_QEMU_FORCE_TCG") == "1":
        return False
    if not os.access(KVM_DEVICE_PATH, os.R_OK | os.W_OK):
        return False
    if arch == "x86_64":
        cpuinfo = pathlib.Path("/proc/cpuinfo")
        if cpuinfo.is_file():
            flags_text = cpuinfo.read_text(encoding="utf-8", errors="replace")
            if not all(re.search(rf"\b{feat}\b", flags_text) for feat in X86_KVM_REQUIRED_FLAGS):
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


def _probe_egl_headless_usable(qbin: str, rendernode: str | None) -> bool:
    """Verify QEMU can actually initialize `egl-headless` against `rendernode`."""
    if rendernode is None:
        return False
    try:
        res = subprocess.run(
            [
                qbin,
                *extra_bios_args(),
                "-accel",
                "tcg",
                "-m",
                "64M",
                "-vga",
                "none",
                "-display",
                f"egl-headless,rendernode={rendernode}",
                "-monitor",
                "none",
                "-serial",
                "none",
                "-S",
                "-qmp",
                "stdio",
            ],
            input='{"execute":"qmp_capabilities"}\n{"execute":"quit"}\n',
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT_SEC,
            check=False,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def probe_host_gpu(arch: str = "x86_64", qemu_bin: str | None = None) -> HostGpuCapabilities:
    """Probe QEMU device/display plugins and host GPU acceleration support."""
    qbin = qemu_bin or resolve_qemu_binary(arch)
    dev_help = _run_probe([qbin, "-device", "help"])
    has_gl = "virtio-gpu-gl-pci" in dev_help
    has_2d = "virtio-gpu-pci" in dev_help

    gl_props = _run_probe([qbin, "-device", "virtio-gpu-gl-pci,help"]) if has_gl else ""
    disp_help = _run_probe([qbin, "-display", "help"])
    rendernode = discover_rendernode()
    has_egl = (
        ("egl-headless" in disp_help)
        and (rendernode is None or _probe_egl_headless_usable(qbin, rendernode))
    )

    sys_os = platform.system()
    sys_arch = platform.machine()
    same_arch = (arch == "x86_64" and sys_arch == "x86_64") or (
        arch == "aarch64" and sys_arch in ("aarch64", "arm64")
    )
    has_kvm = sys_os == "Linux" and same_arch and _probe_kvm_usable(arch)
    has_hvf = (
        sys_os == "Darwin"
        and same_arch
        and os.environ.get("HROS_QEMU_FORCE_TCG") != "1"
    )

    return HostGpuCapabilities(
        qemu_bin=qbin,
        arch=arch,
        rendernode=rendernode,
        has_virtio_gpu_gl=has_gl,
        has_virtio_gpu_2d=has_2d,
        has_virgl_prop="virgl=" in gl_props,
        has_blob_prop="blob=" in gl_props,
        has_venus_prop="venus=" in gl_props,
        has_hostmem_prop="hostmem=" in gl_props,
        has_egl_headless=has_egl,
        has_gtk_gl="gtk" in disp_help,
        has_sdl_gl="sdl" in disp_help,
        has_kvm=has_kvm,
        has_hvf=has_hvf,
    )


def select_gpu_mode(requested: str, caps: HostGpuCapabilities, allow_gui: bool) -> str:
    """Resolve `auto` or validate an explicit GPU forwarding mode against host capabilities."""
    if requested not in VALID_MODES:
        raise ValueError(f"Unsupported GPU mode {requested!r}; expected one of {VALID_MODES}")
    can_gl = (
        caps.has_virtio_gpu_gl
        and caps.rendernode is not None
        and (caps.has_egl_headless or (allow_gui and (caps.has_gtk_gl or caps.has_sdl_gl)))
    )
    can_venus = can_gl and caps.has_blob_prop and caps.has_venus_prop and caps.has_hostmem_prop
    if requested == "auto":
        if can_gl:
            return "virgl"
        if caps.has_virtio_gpu_2d:
            return "2d"
        return "vga"
    if requested == "venus" and not can_venus:
        raise RuntimeError(
            "Requested GPU mode 'venus' requires virtio-gpu-gl-pci with blob/venus/hostmem "
            f"and a writable DRM render node (found rendernode={caps.rendernode!r})"
        )
    if requested == "virgl" and not can_gl:
        raise RuntimeError(
            "Requested GPU mode 'virgl' requires virtio-gpu-gl-pci, a GL display backend, "
            f"and a writable DRM render node (found rendernode={caps.rendernode!r})"
        )
    if requested == "2d" and not caps.has_virtio_gpu_2d:
        raise RuntimeError("Requested GPU mode '2d' requires virtio-gpu-pci support in QEMU")
    return requested


def extra_bios_args() -> list[str]:
    """Return optional `-L <dir>` arguments from `$QEMU_BIOS_DIRS` (colon-separated)."""
    raw = os.environ.get("QEMU_BIOS_DIRS", "").strip()
    if not raw:
        return []
    args: list[str] = []
    for item in raw.split(os.pathsep):
        if item and pathlib.Path(item).is_dir():
            args.extend(["-L", item])
    return args


def build_qemu_command(
    caps: HostGpuCapabilities,
    *,
    kernel: str,
    mode: str = "auto",
    display: str = "auto",
    memory_mb: int = DEFAULT_MEMORY_MB,
    hostmem_mb: int = DEFAULT_HOSTMEM_MB,
    smp: int = 1,
    xres: int = DEFAULT_XRES,
    yres: int = DEFAULT_YRES,
    accel: str = "auto",
    disk: str | None = None,
    qmp_sock: str | None = None,
    serial: str = "stdio",
    extra_args: list[str] | None = None,
) -> tuple[str, list[str]]:
    """Build a complete QEMU invocation with optimal host GPU forwarding and fallback."""
    if display not in VALID_DISPLAYS:
        raise ValueError(f"Unsupported display {display!r}; expected one of {VALID_DISPLAYS}")

    has_gui_env = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    allow_gui = display == "gui" or (display == "auto" and has_gui_env)
    resolved_mode = select_gpu_mode(mode, caps, allow_gui=allow_gui)

    cmd: list[str] = [caps.qemu_bin, *extra_bios_args()]
    if caps.arch == "aarch64":
        cmd.extend(["-M", "virt,highmem-ecam=off"])

    if accel == "tcg":
        cmd.extend(["-accel", "tcg", "-cpu", "max"])
    elif accel == "kvm" or (accel == "auto" and caps.has_kvm):
        cmd.extend(["-accel", "kvm", "-cpu", "host"])
    elif accel == "hvf" or (accel == "auto" and caps.has_hvf):
        cmd.extend(["-accel", "hvf", "-cpu", "host"])
    else:
        cmd.extend(["-accel", "tcg", "-cpu", "max"])

    if smp > 1:
        cmd.extend(["-smp", str(smp)])

    cmd.extend(["-m", f"{memory_mb}M"])
    if resolved_mode == "venus":
        cmd.extend(
            [
                "-object",
                f"memory-backend-memfd,id=hros_mem,size={memory_mb}M",
                "-machine",
                "memory-backend=hros_mem",
            ]
        )

    cmd.extend(["-kernel", kernel])

    if resolved_mode in ("virgl", "venus"):
        props = ["virtio-gpu-gl-pci", f"xres={xres}", f"yres={yres}"]
        if caps.has_virgl_prop:
            props.append("virgl=on")
        if resolved_mode == "venus":
            props.extend(["blob=true", f"hostmem={hostmem_mb}M", "venus=true"])
        cmd.extend(["-vga", "none", "-device", ",".join(props)])
        if display == "gui" or (display == "auto" and has_gui_env and not caps.has_egl_headless):
            if caps.has_gtk_gl:
                cmd.extend(["-display", "gtk,gl=on"])
            elif caps.has_sdl_gl:
                cmd.extend(["-display", "sdl,gl=on"])
            else:
                cmd.extend(["-display", f"egl-headless,rendernode={caps.rendernode}"])
        else:
            # Never combine `-nographic` with `egl-headless` (QEMU disables GL under `-nographic`).
            cmd.extend(["-display", f"egl-headless,rendernode={caps.rendernode}"])
    elif resolved_mode == "2d":
        cmd.extend(["-vga", "none", "-device", f"virtio-gpu-pci,xres={xres},yres={yres}"])
        if display == "gui" and has_gui_env:
            if caps.has_gtk_gl:
                cmd.extend(["-display", "gtk"])
            elif caps.has_sdl_gl:
                cmd.extend(["-display", "sdl"])
            else:
                cmd.extend(["-display", "none"])
        else:
            cmd.extend(["-display", "none"])
    else:
        cmd.extend(["-vga", "none", "-device", "VGA,vgamem_mb=16"])
        if display in ("headless", "none") or not has_gui_env:
            cmd.extend(["-display", "none"])

    if disk:
        cmd.extend(["-drive", f"file={disk},format=raw,if=ide,snapshot=on"])

    if qmp_sock:
        cmd.extend(["-qmp", f"unix:{qmp_sock},server,nowait"])

    cmd.extend(["-serial", serial, "-monitor", "none", "-no-reboot"])
    if extra_args:
        cmd.extend(extra_args)

    raw_extra = os.environ.get("QEMU_EXTRA_ARGS", "").strip()
    if raw_extra:
        cmd.extend(shlex.split(raw_extra))

    return resolved_mode, cmd


def _parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="HR-OS QEMU host-GPU forwarding launcher")
    parser.add_argument("--arch", choices=("x86_64", "aarch64"), default="x86_64")
    parser.add_argument("--kernel", default="boot/kernel_full_mb.elf")
    parser.add_argument("--mode", choices=VALID_MODES, default="auto")
    parser.add_argument("--display", choices=VALID_DISPLAYS, default="auto")
    parser.add_argument("--memory-mb", type=int, default=DEFAULT_MEMORY_MB)
    parser.add_argument("--hostmem-mb", type=int, default=DEFAULT_HOSTMEM_MB)
    parser.add_argument("--smp", type=int, default=1)
    parser.add_argument("--xres", type=int, default=DEFAULT_XRES)
    parser.add_argument("--yres", type=int, default=DEFAULT_YRES)
    parser.add_argument("--accel", choices=("auto", "kvm", "hvf", "tcg"), default="auto")
    parser.add_argument("--disk", default=None)
    parser.add_argument("--qmp", default=None)
    parser.add_argument("--serial", default="stdio")
    parser.add_argument("--probe", action="store_true", help="Print detected GPU capabilities and exit")
    parser.add_argument("--print-cmd", action="store_true", help="Print resolved QEMU command and exit")
    parser.add_argument("extra", nargs=argparse.REMAINDER)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(sys.argv[1:] if argv is None else argv)
    caps = probe_host_gpu(arch=args.arch)
    if args.probe:
        for field in dataclasses.fields(caps):
            print(f"{field.name}={getattr(caps, field.name)}")
        return 0

    extra = [tok for tok in args.extra if tok != "--"]
    resolved_mode, cmd = build_qemu_command(
        caps,
        kernel=args.kernel,
        mode=args.mode,
        display=args.display,
        memory_mb=args.memory_mb,
        hostmem_mb=args.hostmem_mb,
        smp=args.smp,
        xres=args.xres,
        yres=args.yres,
        accel=args.accel,
        disk=args.disk,
        qmp_sock=args.qmp,
        serial=args.serial,
        extra_args=extra,
    )
    if args.print_cmd:
        print(f"# mode={resolved_mode} rendernode={caps.rendernode}")
        print(shlex.join(cmd))
        return 0

    sys.stderr.write(
        f"[HROS-GPU-LAUNCH] mode={resolved_mode} rendernode={caps.rendernode} "
        f"res={args.xres}x{args.yres}\n"
    )
    env = build_qemu_env(caps, resolved_mode)
    os.execvpe(cmd[0], cmd, env)


if __name__ == "__main__":
    raise SystemExit(main())
