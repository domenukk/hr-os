#!/usr/bin/env python3
"""Offline unit tests + live QEMU host-GPU forwarding verification for HR-OS.

Offline tests validate `boot/qemu_gpu.py` capability resolution and fallback
logic during `unittest discover`. Live KVM QEMU tests (gated behind
`HROS_RUN_LIVE_TESTS=1` or `--live`) boot `boot/kernel_full_mb.elf` across:
1. `virtio-gpu-gl-pci` + `egl-headless` (real host GPU Virgl3D TGSI triangle draw,
   `TRANSFER_FROM_HOST_3D` readback, Ring-3 `HROS_SYS_GPU_INFO` syscall + SMAP
   NULL-pointer rejection, sandboxed `gpu_drv` daemon, shell `gpu`/`gpubench`,
   and QMP `screendump` pixel verification + PNG export).
2. `virtio-gpu-gl-pci,blob=true,hostmem=256M,venus=true` (64-bit PCI BAR mapping
   and Venus capset discovery).
3. `virtio-gpu-pci` (2D double-buffered scanout + QMP `screendump`).
4. Bochs `VGA` fallback parity.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import selectors
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = BOOT_DIR.parent
if str(BOOT_DIR) not in sys.path:
    sys.path.insert(0, str(BOOT_DIR))

import qemu_gpu

X86_MB_ELF = PROJECT_ROOT / "boot/kernel_full_mb.elf"
SHELL_PROMPT = "HR> "
LIVE_TIMEOUT_SEC = 45.0


def _live_enabled() -> bool:
    return os.environ.get("HROS_RUN_LIVE_TESTS") == "1" or "--live" in sys.argv


def _parse_ppm(ppm_path: pathlib.Path) -> tuple[int, int, bytes]:
    """Parse binary PPM (`P6`) emitted by QEMU QMP `screendump` into `(w, h, rgb_bytes)`."""
    data = ppm_path.read_bytes()
    idx = 0
    tokens: list[bytes] = []
    while len(tokens) < 4:
        while idx < len(data) and data[idx] in b" \t\r\n":
            idx += 1
        if idx < len(data) and data[idx] == ord("#"):
            while idx < len(data) and data[idx] != ord("\n"):
                idx += 1
            continue
        start = idx
        while idx < len(data) and data[idx] not in b" \t\r\n":
            idx += 1
        tokens.append(data[start:idx])
    if tokens[0] != b"P6" or tokens[3] != b"255":
        raise ValueError(f"Unexpected PPM header: {tokens!r}")
    w = int(tokens[1])
    h = int(tokens[2])
    rgb = data[idx + 1 :]
    if len(rgb) < w * h * 3:
        raise ValueError(f"Truncated PPM payload: got {len(rgb)}, expected {w * h * 3}")
    return w, h, rgb[: w * h * 3]


def _write_png_rgb(png_path: pathlib.Path, width: int, height: int, rgb: bytes) -> None:
    """Encode raw 24-bit RGB pixels as a standard PNG without external packages."""

    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFF_FFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    raw_rows = bytearray()
    stride = width * 3
    for y in range(height):
        raw_rows.append(0)  # Filter type None
        raw_rows.extend(rgb[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", zlib.compress(bytes(raw_rows), level=6))
        + chunk(b"IEND", b"")
    )
    png_path.write_bytes(png)


def _pixel_rgb(rgb: bytes, width: int, x: int, y: int) -> tuple[int, int, int]:
    off = (y * width + x) * 3
    return (rgb[off], rgb[off + 1], rgb[off + 2])


def _qmp_screendump(qmp_sock: pathlib.Path, out_ppm: pathlib.Path) -> None:
    deadline = time.monotonic() + 10.0
    while not qmp_sock.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10.0)
        sock.connect(str(qmp_sock))
        reader = sock.makefile("rb")
        greeting = reader.readline()
        if not greeting:
            raise RuntimeError("Empty QMP greeting")
        sock.sendall(b'{"execute":"qmp_capabilities"}\n')
        cap_resp = json.loads(reader.readline().decode("utf-8"))
        if "error" in cap_resp:
            raise RuntimeError(f"qmp_capabilities failed: {cap_resp}")
        cmd = json.dumps({"execute": "screendump", "arguments": {"filename": str(out_ppm)}})
        sock.sendall((cmd + "\n").encode("utf-8"))
        while True:
            line = reader.readline()
            if not line:
                raise RuntimeError("QMP closed before screendump response")
            msg = json.loads(line.decode("utf-8"))
            if "return" in msg:
                return
            if "error" in msg:
                raise RuntimeError(f"QMP screendump failed: {msg}")


PKILL_RC_MATCHED = 0
PKILL_RC_NO_MATCH = 1


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    """Stops QEMU, then reaps its whole session.

    `virtio-gpu-gl` with Venus forks a render-server worker that moves into its own process group
    and outlives a signalled QEMU, so everything left in QEMU's session (QEMU is launched as the
    session leader) is killed afterwards.
    """
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired as exc:
                sys.stderr.write(f"[HROS-GPU-TEST] kill wait note: {exc}\n")
    reap = subprocess.run(
        ["pkill", "-KILL", "--session", str(proc.pid)],
        capture_output=True,
        text=True,
        check=False,
    )
    if reap.returncode not in (PKILL_RC_MATCHED, PKILL_RC_NO_MATCH):
        sys.stderr.write(f"[HROS-GPU-TEST] session reap failed rc={reap.returncode}: {reap.stderr}\n")


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise EOFError(f"RFB socket closed after {len(buf)}/{count} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _vnc_capture_rgb(vnc_sock: pathlib.Path) -> tuple[int, int, bytes]:
    """Capture the live `egl-headless` OpenGL scanout texture over QEMU's Unix VNC RFB socket."""
    deadline = time.monotonic() + 10.0
    while not vnc_sock.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10.0)
        sock.connect(str(vnc_sock))
        _recv_exact(sock, 12)
        sock.sendall(b"RFB 003.008\n")
        num_sec = _recv_exact(sock, 1)[0]
        sec_types = _recv_exact(sock, num_sec)
        if 1 not in sec_types:
            raise RuntimeError(f"RFB None auth unavailable: {list(sec_types)}")
        sock.sendall(b"\x01")
        if _recv_exact(sock, 4) != b"\x00\x00\x00\x00":
            raise RuntimeError("RFB authentication failed")
        sock.sendall(b"\x01")  # ClientInit (shared=1)
        init = _recv_exact(sock, 24)
        width, height = struct.unpack(">HH", init[:4])
        name_len = struct.unpack(">I", init[20:24])[0]
        _recv_exact(sock, name_len)
        # SetPixelFormat: 32bpp little-endian BGRX (r=16, g=8, b=0) + Raw encoding only.
        sock.sendall(
            struct.pack(">BBHBBBBHHHBBB", 0, 0, 0, 32, 24, 0, 1, 255, 255, 255, 16, 8, 0)
            + b"\x00\x00\x00"
        )
        sock.sendall(struct.pack(">BBHi", 2, 0, 1, 0))
        sock.sendall(struct.pack(">BBHHHH", 3, 0, 0, 0, width, height))

        canvas = bytearray(width * height * 3)
        while True:
            msg_type = _recv_exact(sock, 1)[0]
            if msg_type == 0:
                _recv_exact(sock, 1)
                nrects = struct.unpack(">H", _recv_exact(sock, 2))[0]
                for _ in range(nrects):
                    rx, ry, rw, rh, enc = struct.unpack(">HHHHi", _recv_exact(sock, 12))
                    if enc != 0:
                        raise RuntimeError(f"Unexpected RFB encoding {enc}")
                    raw = _recv_exact(sock, rw * rh * 4)
                    for row in range(rh):
                        src_base = row * rw * 4
                        dst_base = ((ry + row) * width + rx) * 3
                        for col in range(rw):
                            so = src_base + col * 4
                            do = dst_base + col * 3
                            canvas[do] = raw[so + 2]
                            canvas[do + 1] = raw[so + 1]
                            canvas[do + 2] = raw[so]
                return width, height, bytes(canvas)
            if msg_type == 1:
                _recv_exact(sock, 3)
                ncols = struct.unpack(">H", _recv_exact(sock, 2))[0]
                _recv_exact(sock, ncols * 6)
            elif msg_type == 3:
                _recv_exact(sock, 3)
                tlen = struct.unpack(">I", _recv_exact(sock, 4))[0]
                _recv_exact(sock, tlen)


def run_interactive_qemu(
    cmd: list[str],
    *,
    commands: tuple[str, ...] = (),
    qmp_sock: pathlib.Path | None = None,
    screendump_ppm: pathlib.Path | None = None,
    vnc_sock: pathlib.Path | None = None,
    vnc_capture_out: list[tuple[int, int, bytes]] | None = None,
    timeout_sec: float = LIVE_TIMEOUT_SEC,
) -> str:
    """Boot QEMU until `HR> `, optionally capture a QMP screendump, run shell commands, and return output."""
    proc = subprocess.Popen(
        cmd,
        cwd=PROJECT_ROOT,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    chunks = bytearray()
    try:
        assert proc.stdout is not None and proc.stdin is not None
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        deadline = time.monotonic() + timeout_sec

        def wait_for_prompt_count(expected: int) -> str:
            with selectors.DefaultSelector() as sel:
                sel.register(fd, selectors.EVENT_READ)
                while True:
                    decoded = chunks.decode("utf-8", errors="replace")
                    if decoded.count(SHELL_PROMPT) >= expected:
                        return decoded
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return decoded
                    if sel.select(timeout=min(0.2, rem)):
                        data = os.read(fd, 65536)
                        if not data:
                            return chunks.decode("utf-8", errors="replace")
                        chunks.extend(data)
                    elif proc.poll() is not None:
                        return chunks.decode("utf-8", errors="replace")

        wait_for_prompt_count(1)
        if qmp_sock is not None and screendump_ppm is not None and proc.poll() is None:
            _qmp_screendump(qmp_sock, screendump_ppm)
        if vnc_sock is not None and vnc_capture_out is not None and proc.poll() is None:
            vnc_capture_out.append(_vnc_capture_rgb(vnc_sock))

        seen_prompts = 1
        for shell_cmd in commands:
            if proc.poll() is not None:
                break
            proc.stdin.write((shell_cmd + "\n").encode("utf-8"))
            proc.stdin.flush()
            seen_prompts += 1
            wait_for_prompt_count(seen_prompts)
    finally:
        _terminate_proc(proc)
        if proc.stdin is not None:
            proc.stdin.close()
        if proc.stdout is not None:
            try:
                tail = proc.stdout.read()
                if tail:
                    chunks.extend(tail)
            except (BlockingIOError, OSError) as exc:
                if not isinstance(exc, BlockingIOError):
                    sys.stderr.write(f"[HROS-GPU-TEST] trailing pipe read note: {exc}\n")
            proc.stdout.close()
    return chunks.decode("utf-8", errors="replace")


class TestQemuGpuLauncherOffline(unittest.TestCase):
    """Offline unit tests for `boot/qemu_gpu.py` resolution and fallback rules."""

    def _caps(
        self,
        *,
        rendernode: str | None = "/dev/dri/renderD128",
        has_virtio_gpu_gl: bool = True,
        has_virtio_gpu_2d: bool = True,
    ) -> qemu_gpu.HostGpuCapabilities:
        return qemu_gpu.HostGpuCapabilities(
            qemu_bin="qemu-system-x86_64",
            arch="x86_64",
            rendernode=rendernode,
            has_virtio_gpu_gl=has_virtio_gpu_gl,
            has_virtio_gpu_2d=has_virtio_gpu_2d,
            has_virgl_prop=True,
            has_blob_prop=True,
            has_venus_prop=True,
            has_hostmem_prop=True,
            has_egl_headless=True,
            has_gtk_gl=False,
            has_sdl_gl=False,
            has_kvm=True,
            has_hvf=False,
        )

    def test_auto_selects_virgl_then_2d_then_vga(self) -> None:
        caps_gl = self._caps()
        self.assertEqual(qemu_gpu.select_gpu_mode("auto", caps_gl, allow_gui=False), "virgl")

        caps_no_node = self._caps(rendernode=None)
        self.assertEqual(qemu_gpu.select_gpu_mode("auto", caps_no_node, allow_gui=False), "2d")

        caps_vga = self._caps(has_virtio_gpu_gl=False, has_virtio_gpu_2d=False, rendernode=None)
        self.assertEqual(qemu_gpu.select_gpu_mode("auto", caps_vga, allow_gui=False), "vga")

    def test_headless_virgl_never_passes_nographic_and_venus_adds_memfd(self) -> None:
        caps = self._caps()
        mode, cmd = qemu_gpu.build_qemu_command(
            caps, kernel="boot/kernel_full_mb.elf", mode="virgl", display="headless"
        )
        self.assertEqual(mode, "virgl")
        self.assertNotIn("-nographic", cmd)
        self.assertIn("-vga", cmd)
        self.assertIn("egl-headless,rendernode=/dev/dri/renderD128", cmd)

        v_mode, v_cmd = qemu_gpu.build_qemu_command(
            caps, kernel="boot/kernel_full_mb.elf", mode="venus", display="headless"
        )
        self.assertEqual(v_mode, "venus")
        self.assertTrue(any("memory-backend-memfd" in tok for tok in v_cmd))
        self.assertTrue(any("venus=true" in tok and "blob=true" in tok for tok in v_cmd))

    def test_explicit_virgl_without_rendernode_raises(self) -> None:
        caps = self._caps(rendernode=None)
        with self.assertRaises(RuntimeError):
            qemu_gpu.select_gpu_mode("virgl", caps, allow_gui=False)


@unittest.skipUnless(
    _live_enabled(),
    "Live QEMU VirtIO-GPU tests require HROS_RUN_LIVE_TESTS=1 or --live",
)
class TestLiveVirtioGpu(unittest.TestCase):
    """End-to-end live QEMU KVM verification against physical host GPU & fallback devices."""

    def setUp(self) -> None:
        self.assertTrue(X86_MB_ELF.is_file(), f"Missing {X86_MB_ELF}")
        self.caps = qemu_gpu.probe_host_gpu("x86_64")
        self.shot_dir = os.environ.get("HROS_GPU_SCREENSHOT_DIR", "").strip()

    def _maybe_save_png(self, name: str, w: int, h: int, rgb: bytes) -> None:
        if not self.shot_dir:
            return
        out_dir = pathlib.Path(self.shot_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        _write_png_rgb(out_dir / name, w, h, rgb)

    def test_01_live_virgl3d_host_gpu_render_readback_ring3_and_screendump(self) -> None:
        if not (self.caps.has_virtio_gpu_gl and self.caps.rendernode and self.caps.has_egl_headless):
            self.skipTest("Host lacks virtio-gpu-gl-pci + egl-headless + writable DRM render node")

        with tempfile.TemporaryDirectory(prefix="hros_gpu_virgl_") as tmp:
            vnc = pathlib.Path(tmp) / "vnc.sock"
            captured: list[tuple[int, int, bytes]] = []
            _, cmd = qemu_gpu.build_qemu_command(
                self.caps,
                kernel=str(X86_MB_ELF),
                mode="virgl",
                display="headless",
                xres=1280,
                yres=720,
                extra_args=["-vnc", f"unix:{vnc}"],
            )
            out = run_interactive_qemu(
                cmd,
                commands=("gpu", "gpubench"),
                vnc_sock=vnc,
                vnc_capture_out=captured,
            )
            self.assertNotIn("DOUBLE FAULT", out, out)
            self.assertRegex(out, r"\[HROS-GPU\] init backend=4 .*mode=1280x720", out)
            self.assertIn("[HROS-GPU] virgl_selftest=PASS", out, out)
            self.assertRegex(out, r"\[HROS-GPU\] daemon pid=\d+ port=\d+ sandboxed=1", out)
            self.assertIn("[HROS-GPU] ring3_gpu_info backend=4 smap_null_efault=1", out, out)
            self.assertIn("[GPU] backend=4 (virtio-gpu-virgl)", out, out)
            self.assertIn("[HROS-GPU-BENCH] backend=4 mode=1280x720", out, out)

            self.assertEqual(len(captured), 1, "Expected live EGL/OpenGL scanout capture")
            w, h, rgb = captured[0]
            self.assertEqual((w, h), (1280, 720))
            self._maybe_save_png("hros_virgl_1280x720.png", w, h, rgb)

            # Verify desktop sky (0x3A, 0x6E, 0xA5), Start green (0x3C, 0x9A, 0x2E), taskbar (0x24, 0x5E, 0xDB)
            self.assertEqual(_pixel_rgb(rgb, w, 640, 360), (0x3A, 0x6E, 0xA5))
            self.assertEqual(_pixel_rgb(rgb, w, 48, 705), (0x3C, 0x9A, 0x2E))
            self.assertEqual(_pixel_rgb(rgb, w, 400, 705), (0x24, 0x5E, 0xDB))
            # White border around hardware-rendered Virgl3D badge at (30, 30)
            self.assertEqual(_pixel_rgb(rgb, w, 30, 30), (0xFF, 0xFF, 0xFF))
            # Cleared dark-navy corner vs interpolated RGB triangle center rendered by host GPU
            corner_r, corner_g, corner_b = _pixel_rgb(rgb, w, 38, 38)
            center_r, center_g, center_b = _pixel_rgb(rgb, w, 128, 128)
            self.assertGreater(corner_b, corner_r)
            self.assertLessEqual(corner_r, 30)
            self.assertGreaterEqual(center_r, 40)
            self.assertGreaterEqual(center_g, 40)
            self.assertGreaterEqual(center_b, 90)
            self.assertNotEqual((corner_r, corner_g, corner_b), (center_r, center_g, center_b))

    def test_02_live_venus_blob_64bit_bar_and_capsets(self) -> None:
        can_venus = (
            self.caps.has_virtio_gpu_gl
            and self.caps.rendernode
            and self.caps.has_egl_headless
            and self.caps.has_blob_prop
            and self.caps.has_venus_prop
            and self.caps.has_hostmem_prop
        )
        if not can_venus:
            self.skipTest("Host QEMU lacks Venus/blob/hostmem properties")
        _, cmd = qemu_gpu.build_qemu_command(
            self.caps,
            kernel=str(X86_MB_ELF),
            mode="venus",
            display="headless",
            xres=1280,
            yres=720,
        )
        out = run_interactive_qemu(cmd, commands=("gpu",))
        self.assertNotIn("DOUBLE FAULT", out, out)
        m = re.search(r"\[HROS-GPU\] init backend=([45]) .*shm=0x([0-9a-f]+)\+0x10000000", out)
        self.assertIsNotNone(m, f"Expected Virgl/Venus init with 256M SHM BAR:\n{out}")
        self.assertIn("[HROS-GPU] virgl_selftest=PASS", out, out)
        assert m is not None
        expected_backend = m.group(1)
        self.assertIn(
            f"[HROS-GPU] ring3_gpu_info backend={expected_backend} smap_null_efault=1",
            out,
            out,
        )

    def test_03_live_virtio_gpu_2d_scanout_and_screendump(self) -> None:
        if not self.caps.has_virtio_gpu_2d:
            self.skipTest("Host QEMU lacks virtio-gpu-pci")
        with tempfile.TemporaryDirectory(prefix="hros_gpu_2d_") as tmp:
            qmp = pathlib.Path(tmp) / "qmp.sock"
            ppm = pathlib.Path(tmp) / "gpu2d.ppm"
            _, cmd = qemu_gpu.build_qemu_command(
                self.caps,
                kernel=str(X86_MB_ELF),
                mode="2d",
                display="headless",
                xres=1024,
                yres=768,
                qmp_sock=str(qmp),
            )
            out = run_interactive_qemu(
                cmd,
                commands=("gpu",),
                qmp_sock=qmp,
                screendump_ppm=ppm,
            )
            self.assertNotIn("DOUBLE FAULT", out, out)
            self.assertRegex(out, r"\[HROS-GPU\] init backend=3 .*mode=1024x768", out)
            self.assertIn("[HROS-GPU] virgl_selftest=SKIP backend=2d", out, out)
            self.assertIn("[HROS-GPU] ring3_gpu_info backend=3 smap_null_efault=1", out, out)
            w, h, rgb = _parse_ppm(ppm)
            self.assertEqual((w, h), (1024, 768))
            self._maybe_save_png("hros_2d_1024x768.png", w, h, rgb)
            self.assertEqual(_pixel_rgb(rgb, w, 512, 384), (0x3A, 0x6E, 0xA5))
            self.assertEqual(_pixel_rgb(rgb, w, 48, 750), (0x3C, 0x9A, 0x2E))

    def test_04_live_vga_fallback_parity(self) -> None:
        _, cmd = qemu_gpu.build_qemu_command(
            self.caps,
            kernel=str(X86_MB_ELF),
            mode="vga",
            display="headless",
        )
        out = run_interactive_qemu(cmd, commands=("gpu",))
        self.assertNotIn("DOUBLE FAULT", out, out)
        self.assertIn("[HR-OS] FB init: 1", out, out)
        self.assertIn("[HROS-GPU] ring3_gpu_info backend=1 smap_null_efault=1", out, out)
        self.assertIn("[GPU] backend=1 (bochs-vga)", out, out)


if __name__ == "__main__":
    filtered = [arg for arg in sys.argv if arg != "--live"]
    unittest.main(argv=filtered)
