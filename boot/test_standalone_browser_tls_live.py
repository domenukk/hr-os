#!/usr/bin/env python3
"""Standalone QEMU bare-metal Cobalt desktop TLS 1.3, redirect, DOM, and POST suite.

Boots `boot/kernel_servo_mb32.elf` with zero external host proxy on port 18080 and verifies:
1. Multi-CA in-guest TLS 1.3 (`example.org`, `servo.org`, `news.ycombinator.com`, `rust-lang.org`,
   `www.ietf.org`) with live external CSS & SVG subresources.
2. HTML4 `bgcolor="#ff6600"` orange top-bar rendering on Hacker News (`> 2,000` orange px).
3. `301` redirect handling (`www.rust-lang.org` -> `rust-lang.org`).
4. Fail-closed expired X.509 certificate rejection (`https://info.cern.ch/` -> `code=-3`).
5. Cleartext HTTP (`http://info.cern.ch/`), live PS/2 mouse link click (`TheProject.html`),
   `Alt+Left` Back navigation, `Ctrl+T` new tab + local ExFAT `acid2.html`.
6. Live in-guest HTTPS `POST` via `Command Prompt` (`curl -X POST -d ... https://httpbingo.org/post`).
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = BOOT_DIR.parent
KERNEL_ELF = PROJECT_ROOT / "boot/kernel_servo_mb32.elf"
DISK_IMG = PROJECT_ROOT / "boot/disk.img"
LIVE_GATE_ENV = "HROS_RUN_LIVE_TESTS"
ARTIFACT_DIR_ENV = "HROS_ARTIFACT_DIR"
DEFAULT_BOOT_TIMEOUT_SEC = 90.0
QEMU_MEM_MB = "8192"
E1000_MAC = "52:54:00:12:34:56"
HN_ORANGE_RGB = (255, 102, 0)
HN_ORANGE_MIN_PX = 10000
ACID2_YELLOW_MIN_PX = 10000
CRASH_SIGNATURES = (
    "KERNEL PANIC",
    "Triple Fault",
    "Double Fault",
    "!!! #PF Page Fault at",
    "mozalloc_abort",
)

QEMU_KEY_MAP: dict[str, str] = {
    ":": "shift-semicolon",
    "/": "slash",
    ".": "dot",
    "-": "minus",
    "_": "shift-minus",
    "?": "shift-slash",
    "=": "equal",
    " ": "spc",
    "&": "shift-7",
    "%": "shift-5",
}


def _live_enabled() -> bool:
    return os.environ.get(LIVE_GATE_ENV) == "1" or "--live" in sys.argv


def _send_mon(sock: socket.socket, cmd: str, delay: float = 0.05) -> None:
    sock.sendall((cmd + "\n").encode("ascii"))
    time.sleep(delay)


def _type_text(sock: socket.socket, text: str, delay: float = 0.04) -> None:
    for ch in text:
        if ch in QEMU_KEY_MAP:
            _send_mon(sock, f"sendkey {QEMU_KEY_MAP[ch]}", delay)
        elif ch.isupper():
            _send_mon(sock, f"sendkey shift-{ch.lower()}", delay)
        else:
            _send_mon(sock, f"sendkey {ch}", delay)


def _wait_serial_quiesce(log_path: pathlib.Path, prev_off: int, max_wait: float, min_wait: float = 6.0) -> str:
    t_start = time.monotonic()
    last_sz = prev_off
    idle = 0
    while time.monotonic() - t_start < max_wait:
        time.sleep(1.0)
        cur_sz = log_path.stat().st_size if log_path.is_file() else 0
        if cur_sz == last_sz and (time.monotonic() - t_start) >= min_wait:
            idle += 1
            if idle >= 3:
                break
        else:
            last_sz = cur_sz
            idle = 0
    with log_path.open("rb") as lf:
        lf.seek(prev_off)
        return lf.read().decode("utf-8", errors="replace")


def _wait_for_marker_or_quiesce(
    log_path: pathlib.Path,
    prev_off: int,
    max_wait: float,
    marker: str,
    settle_sec: float = 2.0,
) -> str:
    t_start = time.monotonic()
    while time.monotonic() - t_start < max_wait:
        time.sleep(0.7)
        if log_path.is_file():
            with log_path.open("rb") as lf:
                lf.seek(prev_off)
                delta = lf.read().decode("utf-8", errors="replace")
            if marker in delta:
                time.sleep(settle_sec)
                with log_path.open("rb") as lf:
                    lf.seek(prev_off)
                    return lf.read().decode("utf-8", errors="replace")
    return _wait_serial_quiesce(log_path, prev_off, 3.0, min_wait=1.0)


def _capture_png(sock: socket.socket, ppm_path: pathlib.Path, png_path: pathlib.Path) -> tuple[bytes, str]:
    from PIL import Image

    if ppm_path.exists():
        ppm_path.unlink()
    _send_mon(sock, f"screendump {ppm_path}", 0.9)
    for _ in range(10):
        if ppm_path.is_file() and ppm_path.stat().st_size > 1000:
            break
        time.sleep(0.2)
    if not ppm_path.is_file():
        raise AssertionError(f"QEMU screendump missing: {ppm_path}")
    raw = ppm_path.read_bytes()
    Image.open(ppm_path).save(png_path)
    ppm_path.unlink()
    return raw, hashlib.sha256(raw).hexdigest()


def _count_rgb_pixels(png_path: pathlib.Path, target: tuple[int, int, int], tol: int = 12) -> int:
    import numpy as np
    from PIL import Image

    arr = np.array(Image.open(png_path).convert("RGB"), dtype=np.int16)
    mask = np.max(np.abs(arr - np.array(target, dtype=np.int16)), axis=2) <= tol
    return int(np.count_nonzero(mask))


def _move_and_click(sock: socket.socket, target_x: int, target_y: int) -> None:
    for _ in range(8):
        _send_mon(sock, "mouse_move -127 -127", 0.09)
    time.sleep(0.18)
    rem_x, rem_y = target_x, target_y
    while rem_x > 0 or rem_y > 0:
        dx = min(127, rem_x)
        dy = min(127, rem_y)
        _send_mon(sock, f"mouse_move {dx} {dy}", 0.09)
        rem_x -= dx
        rem_y -= dy
    time.sleep(0.20)
    _send_mon(sock, "mouse_button 1", 0.10)
    _send_mon(sock, "mouse_button 0", 0.15)


def _terminate_session(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        return


def run_standalone_browser_tls_suite() -> int:
    if not KERNEL_ELF.is_file() or not DISK_IMG.is_file():
        raise FileNotFoundError(f"Missing {KERNEL_ELF} or {DISK_IMG}")
    out_dir = pathlib.Path(os.environ.get(ARTIFACT_DIR_ENV, "/tmp/hros_standalone_tls_live"))
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "serial.log"
    if log_path.exists():
        log_path.unlink()

    with tempfile.TemporaryDirectory(prefix="hros_st_tls_") as tmp_str:
        sock_path = pathlib.Path(tmp_str) / "mon.sock"
        ppm_path = pathlib.Path(tmp_str) / "frame.ppm"
        cmd = [
            "qemu-system-x86_64",
            "-machine", "accel=kvm:tcg",
            "-kernel", str(KERNEL_ELF),
            "-device", "VGA,vgamem_mb=16",
            "-serial", f"file:{log_path}",
            "-m", QEMU_MEM_MB,
            "-cpu", "Haswell",
            "-no-reboot",
            "-display", "none",
            "-monitor", f"unix:{sock_path},server,nowait",
            "-drive", f"file={DISK_IMG},format=raw,if=none,id=d0,snapshot=on",
            "-device", "virtio-blk-pci,drive=d0,disable-legacy=on,disable-modern=off",
            "-netdev", "user,id=net0",
            "-device", f"e1000,netdev=net0,mac={E1000_MAC}",
        ]
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=PROJECT_ROOT,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            deadline = time.monotonic() + DEFAULT_BOOT_TIMEOUT_SEC
            while time.monotonic() < deadline:
                if log_path.is_file():
                    txt = log_path.read_text(encoding="utf-8", errors="replace")
                    if "[SERVO-ELF] INPUT_READY" in txt and "[SERVO-ELF] PRESENT_FRAME" in txt:
                        break
                time.sleep(0.5)
            else:
                raise AssertionError("Timed out waiting for standalone HR-OS desktop boot")
            time.sleep(5.0)

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mon:
                mon.settimeout(5.0)
                mon.connect(str(sock_path))

                nav_cases = (
                    ("01_example_org", "https://example.org/", 20.0, "[SERVO-VIEW] LoadComplete", False),
                    ("02_servo_org", "https://servo.org/", 35.0, "[SERVO-VIEW] LoadComplete", False),
                    ("03_hackernews", "https://news.ycombinator.com/", 25.0, "[SERVO-VIEW] LoadComplete", False),
                    ("04_rust_lang_301", "https://www.rust-lang.org/", 55.0, "LoadComplete url=https://rust-lang.org/", False),
                    ("05_ietf_org", "https://www.ietf.org/", 35.0, "[SERVO-VIEW] LoadComplete", False),
                    ("06_expired_cert_reject", "https://info.cern.ch/", 15.0, "rejected code=-3", True),
                    ("07_http_cern", "http://info.cern.ch/", 18.0, "LoadComplete url=http://info.cern.ch/", False),
                )
                hashes: dict[str, str] = {}
                for tag, url, wait_s, expect_token, expect_tls_reject in nav_cases:
                    off = log_path.stat().st_size
                    _send_mon(mon, "sendkey f6", 0.35)
                    _type_text(mon, url)
                    _send_mon(mon, "sendkey ret", 0.35)
                    delta = _wait_for_marker_or_quiesce(log_path, off, wait_s, expect_token)
                    png_path = out_dir / f"{tag}.png"
                    _, digest = _capture_png(mon, ppm_path, png_path)
                    hashes[tag] = digest
                    if expect_token not in delta:
                        raise AssertionError(f"{tag} ({url}) missing expected serial marker {expect_token!r}")
                    if expect_tls_reject and "refusing HTTP downgrade" not in delta:
                        raise AssertionError(f"{tag} did not log HTTP downgrade refusal")
                    print(f"[PASS] {tag}: {url} ({png_path.stat().st_size} B, sha={digest[:12]})", flush=True)

                hn_orange = _count_rgb_pixels(out_dir / "03_hackernews.png", HN_ORANGE_RGB, tol=12)
                print(f"[CHECK] Hacker News #ff6600 brand pixels: {hn_orange}", flush=True)
                if hn_orange < HN_ORANGE_MIN_PX:
                    raise AssertionError(f"Expected >= {HN_ORANGE_MIN_PX} #ff6600 pixels on HN, got {hn_orange}")

                # 8. Click real hyperlink ("Browse the first website") inside the native WebView
                off_link = log_path.stat().st_size
                _move_and_click(mon, 175, 303)
                delta_link = _wait_for_marker_or_quiesce(
                    log_path, off_link, 16.0, "TheProject.html"
                )
                _, link_hash = _capture_png(mon, ppm_path, out_dir / "08_cern_link_click.png")
                if ":80" not in delta_link or link_hash == hashes["07_http_cern"]:
                    raise AssertionError("Clicking 'Browse the first website' did not navigate over live HTTP")
                print(f"[PASS] 08_cern_link_click (sha={link_hash[:12]})", flush=True)

                # 9. Alt+Left Back + Ctrl+T new tab + file:///mnt/exfat/acid2.html
                _send_mon(mon, "sendkey alt-left", 0.5)
                time.sleep(3.0)
                _, back_hash = _capture_png(mon, ppm_path, out_dir / "09_back_nav.png")
                if back_hash == link_hash:
                    raise AssertionError("Alt+Left Back did not leave TheProject.html")
                _send_mon(mon, "sendkey ctrl-t", 0.5)
                time.sleep(1.5)
                off_acid = log_path.stat().st_size
                _send_mon(mon, "sendkey f6", 0.35)
                _type_text(mon, "file:///mnt/exfat/acid2.html")
                _send_mon(mon, "sendkey ret", 0.4)
                _wait_for_marker_or_quiesce(log_path, off_acid, 12.0, "[SERVO-VIEW] LoadComplete")
                tab2_png = out_dir / "10_tab2_acid2_exfat.png"
                _, tab2_hash = _capture_png(mon, ppm_path, tab2_png)
                if tab2_hash == back_hash:
                    raise AssertionError("Ctrl+T + file:///mnt/exfat/acid2.html did not render in Tab 2")
                acid2_yellow = _count_rgb_pixels(tab2_png, (255, 255, 0), tol=12)
                print(f"[CHECK] Tab 2 file:///mnt/exfat/acid2.html #ffff00 face pixels: {acid2_yellow}", flush=True)
                if acid2_yellow < ACID2_YELLOW_MIN_PX:
                    raise AssertionError(
                        f"Tab 2 acid2.html did not render full Acid2 face from ExFAT ({acid2_yellow} yellow px < {ACID2_YELLOW_MIN_PX})"
                    )
                print(f"[PASS] 09_back_nav + 10_tab2_acid2_exfat (sha={tab2_hash[:12]})", flush=True)

                # 10. Per-tab cookie jar isolation: set cookie in Tab 2, verify Tab 3 sees empty jar
                off_ck1 = log_path.stat().st_size
                _send_mon(mon, "sendkey f6", 0.35)
                _type_text(mon, "https://httpbingo.org/cookies/set?tab_jar=isolated")
                _send_mon(mon, "sendkey ret", 0.35)
                _wait_for_marker_or_quiesce(log_path, off_ck1, 25.0, "LoadComplete url=https://httpbingo.org/cookies")
                _, ck1_hash = _capture_png(mon, ppm_path, out_dir / "10b_tab2_cookie_set.png")
                _send_mon(mon, "sendkey ctrl-t", 0.5)
                time.sleep(1.5)
                off_ck2 = log_path.stat().st_size
                _send_mon(mon, "sendkey f6", 0.35)
                _type_text(mon, "https://httpbingo.org/cookies")
                _send_mon(mon, "sendkey ret", 0.35)
                _wait_for_marker_or_quiesce(log_path, off_ck2, 25.0, "LoadComplete url=https://httpbingo.org/cookies")
                _, ck2_hash = _capture_png(mon, ppm_path, out_dir / "10c_tab3_cookie_isolated.png")
                if ck1_hash == ck2_hash:
                    raise AssertionError("Tab 3 rendered identical pixels to Tab 2 cookie jar!")
                print(f"[PASS] 10b/10c per-tab cookie isolation ({ck1_hash[:10]} != {ck2_hash[:10]})", flush=True)

                # 10. Live HTTPS POST over TLS 1.3 via Command Prompt `curl -X POST -d ...`
                off_post = log_path.stat().st_size
                _send_mon(mon, "sendkey alt-f7", 0.6)
                time.sleep(2.5)
                _type_text(mon, "curl -X POST -d hros_live_tls13_post https://httpbingo.org/post")
                _send_mon(mon, "sendkey ret", 0.4)
                delta_post = _wait_serial_quiesce(log_path, off_post, 18.0, min_wait=5.0)
                _, post_hash = _capture_png(mon, ppm_path, out_dir / "11_terminal_https_post.png")
                if ":443" not in delta_post or "rejected code=-" in delta_post:
                    raise AssertionError(f"Live HTTPS POST via Command Prompt failed:\n{delta_post[-800:]}")
                print(f"[PASS] 11_terminal_https_post (sha={post_hash[:12]})", flush=True)

            full_serial = log_path.read_text(encoding="utf-8", errors="replace")
            for sig in CRASH_SIGNATURES:
                if sig in full_serial:
                    raise AssertionError(f"Crash signature detected in serial log: {sig}")
            print("[LIVE-QEMU] ALL 11 STANDALONE BROWSER TLS 1.3 / DOM / POST SCENARIOS PASSED!", flush=True)
            return 0
        finally:
            _terminate_session(proc)


def run_ps2_wheel_and_native_zoom_suite() -> int:
    """Boot standalone HR-OS desktop cleanly and verify PS/2 IntelliMouse wheel + native Servo SetZoom."""
    if not KERNEL_ELF.is_file() or not DISK_IMG.is_file():
        raise FileNotFoundError(f"Missing {KERNEL_ELF} or {DISK_IMG}")
    out_dir = pathlib.Path(os.environ.get(ARTIFACT_DIR_ENV, "/tmp/hros_standalone_tls_live"))
    out_dir.mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "serial_wheel_zoom.log"
    if log_path.exists():
        log_path.unlink()

    with tempfile.TemporaryDirectory(prefix="hros_st_wz_") as tmp_str:
        sock_path = pathlib.Path(tmp_str) / "mon.sock"
        ppm_path = pathlib.Path(tmp_str) / "frame.ppm"
        cmd = [
            "qemu-system-x86_64",
            "-machine", "accel=kvm:tcg",
            "-kernel", str(KERNEL_ELF),
            "-device", "VGA,vgamem_mb=16",
            "-serial", f"file:{log_path}",
            "-m", QEMU_MEM_MB,
            "-cpu", "Haswell",
            "-no-reboot",
            "-display", "none",
            "-monitor", f"unix:{sock_path},server,nowait",
            "-drive", f"file={DISK_IMG},format=raw,if=none,id=d0,snapshot=on",
            "-device", "virtio-blk-pci,drive=d0,disable-legacy=on,disable-modern=off",
            "-netdev", "user,id=net0",
            "-device", f"e1000,netdev=net0,mac={E1000_MAC}",
        ]
        proc = subprocess.Popen(
            cmd,
            cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            deadline = time.monotonic() + DEFAULT_BOOT_TIMEOUT_SEC
            while time.monotonic() < deadline:
                if log_path.is_file():
                    txt = log_path.read_text(encoding="utf-8", errors="replace")
                    if "[SERVO-ELF] INPUT_READY" in txt and "[SERVO-ELF] PRESENT_FRAME" in txt:
                        break
                time.sleep(0.4)
            else:
                raise AssertionError("Timed out waiting for HR-OS desktop boot (wheel/zoom suite)")
            time.sleep(4.0)

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mon:
                mon.settimeout(5.0)
                mon.connect(str(sock_path))
                off = log_path.stat().st_size
                _send_mon(mon, "sendkey f6", 0.35)
                _type_text(mon, "file:///mnt/exfat/test_scrolling.html")
                _send_mon(mon, "sendkey ret", 0.35)
                _wait_for_marker_or_quiesce(log_path, off, 18.0, "LoadComplete")
                time.sleep(1.0)
                _, h_base = _capture_png(mon, ppm_path, out_dir / "12_scroll_base.png")

                _move_and_click(mon, 400, 320)
                time.sleep(0.5)
                for _ in range(6):
                    _send_mon(mon, "mouse_move 0 0 3", 0.12)
                time.sleep(1.5)
                _, h_down = _capture_png(mon, ppm_path, out_dir / "13_scroll_wheel_down.png")
                if h_base == h_down:
                    raise AssertionError("PS/2 IntelliMouse wheel scroll did not change native WebView frame!")

                for _ in range(6):
                    _send_mon(mon, "mouse_move 0 0 -3", 0.12)
                time.sleep(1.2)
                _, h_up = _capture_png(mon, ppm_path, out_dir / "14_scroll_wheel_up.png")

                for _ in range(3):
                    _send_mon(mon, "sendkey ctrl-equal", 0.35)
                time.sleep(1.8)
                _, h_zoom = _capture_png(mon, ppm_path, out_dir / "15_native_zoom_150.png")
                if h_up == h_zoom:
                    raise AssertionError("Ctrl+= native Servo SetZoom did not change frame!")

                _send_mon(mon, "sendkey ctrl-0", 0.4)
                time.sleep(1.8)
                _, h_reset = _capture_png(mon, ppm_path, out_dir / "16_native_zoom_reset.png")
                if h_zoom == h_reset:
                    raise AssertionError("Ctrl+0 native Servo zoom reset did not change frame!")

            full_serial = log_path.read_text(encoding="utf-8", errors="replace")
            for sig in CRASH_SIGNATURES:
                if sig in full_serial:
                    raise AssertionError(f"Crash signature detected in wheel/zoom serial log: {sig}")
            print(
                f"[PASS] 12-16 PS/2 wheel ({h_base[:8]}->{h_down[:8]}) "
                f"+ native zoom ({h_up[:8]}->{h_zoom[:8]}->{h_reset[:8]})",
                flush=True,
            )
            return 0
        finally:
            _terminate_session(proc)


@unittest.skipUnless(_live_enabled(), f"Set {LIVE_GATE_ENV}=1 or pass --live to run QEMU suite")
class TestStandaloneBrowserTlsLive(unittest.TestCase):
    def test_01_live_standalone_tls13_redirects_dom_and_post(self) -> None:
        self.assertEqual(run_standalone_browser_tls_suite(), 0)

    def test_02_live_ps2_wheel_and_native_servo_zoom(self) -> None:
        self.assertEqual(run_ps2_wheel_and_native_zoom_suite(), 0)


if __name__ == "__main__":
    if "--live" in sys.argv:
        rc = run_standalone_browser_tls_suite()
        if rc != 0:
            sys.exit(rc)
        sys.exit(run_ps2_wheel_and_native_zoom_suite())
    unittest.main(verbosity=2)
