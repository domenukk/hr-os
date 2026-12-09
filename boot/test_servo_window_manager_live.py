#!/usr/bin/env python3
"""
HR-OS Bare-Metal Servo Window Manager Dual-Mode Verification Suite
==================================================================
1. Default mode (Headless Chrome CDP with `Servo/1.0` User-Agent override):
   Verifies `isStandardRgbBrowser() === false`, 72-byte 1x1 BGR PNG surface
   solidification, `-3000px` SWGL `IS_OPAQUE` window parking, zero `.focus()`
   / `.select()` calls, `buttons === 0` Servo mousemove drag/resize, `Alt+Tab`,
   `Win+D`, Scientific Calculator, POSIX Terminal pipes, and CosmoBrowse tabs.
2. Live bare-metal QEMU mode (`--live`):
   Boots `boot/kernel32.elf` + `boot/disk.img`, verifies `[HROS-SEC]`, and
   drives real PS/2 mouse + keyboard WM operations with NumPy pixel checks.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import base64
import hashlib
import os
import re
import signal
import socket
import subprocess
import time
from typing import Callable, Optional, Tuple
import unittest

import numpy as np
from PIL import Image

BOOT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BOOT_DIR)
for _p in (PROJECT_ROOT, BOOT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ui_test_framework.chrome_cdp import (
    HeadlessDesktopSession,
    MOD_ALT,
    MOD_CTRL,
    MOD_META,
    MOD_NONE,
)
from ui_test_framework.server import UITestbedServer

SERVO_USER_AGENT = "Mozilla/5.0 Servo/1.0"
HROS_SEC_RE = re.compile(
    r"\[HROS-SEC\]\s+rwx_pages=(0x[0-9a-fA-F]+|\d+)\s+cr0_wp=(0x[0-9a-fA-F]+|\d+)"
)
CRASH_SIGNATURES: Tuple[str, ...] = (
    "KERNEL PANIC",
    "Triple Fault",
    "Double Fault",
    "!!! #PF Page Fault at",
    "mozalloc_abort",
    "rust_alloc_error_handler",
    "Segmentation fault",
)


def _live_tests_enabled() -> bool:
    return os.environ.get("HROS_RUN_LIVE_TESTS") == "1" or "--live" in sys.argv


@unittest.skipUnless(
    _live_tests_enabled(),
    "Live Chrome CDP / QEMU Window Manager suite requires HROS_RUN_LIVE_TESTS=1 or --live",
)
class TestServoWindowManagerCdp(unittest.TestCase):
    session: HeadlessDesktopSession

    @classmethod
    def setUpClass(cls) -> None:
        shell_override = os.environ.get("HROS_TEST_SHELL_URL_PATH", "/desktop_shell.html")
        static_override = os.environ.get("HROS_TEST_STATIC_DIR") or None
        cls.session = HeadlessDesktopSession(
            viewport_width=1024,
            viewport_height=768,
            shell_url_path=shell_override,
            static_dir=static_override,
            user_agent=SERVO_USER_AGENT,
        )
        cls.session.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.session.close()

    def setUp(self) -> None:
        self.session.reset_desktop_state(close_all_windows=True)

    def tearDown(self) -> None:
        self.session.assert_clean_diagnostics()

    def test_01_servo_user_agent_and_bgr_1x1_png_surface_solidification(self) -> None:
        """Verify Servo/1.0 UA activates BGR-swizzled 72-byte 1x1 PNG solidification."""
        s = self.session
        self.assertEqual(s.eval_str("navigator.userAgent"), SERVO_USER_AGENT)
        self.assertFalse(s.eval_bool("Boolean(document.getElementById('hros-bgr-swap-svg'))"))

        uri_blue = s.eval_str("window.bgrSolidPngDataUri('#0054e3')")
        self.assertTrue(uri_blue.startswith("data:image/png;base64,"))
        raw_png = base64.b64decode(uri_blue.split(",", 1)[1])
        self.assertEqual(len(raw_png), 72)
        self.assertEqual(raw_png[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(int.from_bytes(raw_png[16:20], "big"), 1)
        self.assertEqual(int.from_bytes(raw_png[20:24], "big"), 1)
        # Scanline at offset 48..52 in 72-byte uncompressed sRGB PNG: [filter=0, R, G, B]
        self.assertEqual(list(raw_png[48:52]), [0x00, 0x00, 0x54, 0xE3])

        uri_inact = s.eval_str("window.bgrSolidPngDataUri('#7a96df')")
        raw_inact = base64.b64decode(uri_inact.split(",", 1)[1])
        self.assertEqual(list(raw_inact[48:52]), [0x00, 0x7A, 0x96, 0xDF])

        s.eval_js("window.getAppById('app-calculator').launch(window.__hros_wm)")
        surf_check = s.eval_dict(
            """(() => {
                const tb = document.getElementById('desktop-taskbar');
                const sb = document.getElementById('start-menu-btn');
                const hdr = document.querySelector('#win-app-calculator .window-header');
                return {
                    tb_img: tb ? tb.style.backgroundImage : '',
                    sb_img: sb ? sb.style.backgroundImage : '',
                    hdr_img: hdr ? hdr.style.backgroundImage : '',
                    hdr_hex: hdr ? hdr.getAttribute('data-solid-hex') : ''
                };
            })()"""
        )
        self.assertIn("data:image/png;base64,", str(surf_check["tb_img"]))
        self.assertIn("data:image/png;base64,", str(surf_check["sb_img"]))
        self.assertIn("data:image/png;base64,", str(surf_check["hdr_img"]))
        self.assertEqual(surf_check["hdr_hex"], "#0054e3")

    def test_02_swgl_offscreen_minus_3000px_window_parking_and_zero_focus_calls(self) -> None:
        """Verify minimized/parked windows keep display:flex & visibility:visible at -3000px and activeElement===body."""
        s = self.session
        s.eval_js("window.getAppById('app-browser').launch(window.__hros_wm)")
        s.eval_js("window.__hros_wm.minimizeWindow('app-browser')")
        snap = s.get_window_snapshot("app-browser")
        self.assertTrue(snap.is_minimized)
        self.assertEqual(snap.style_left, "-3000px")
        self.assertEqual(snap.display, "flex")
        self.assertEqual(snap.visibility, "visible")

        # Verify zero .focus() / .select() calls across Run, Terminal, Calculator, and Editor in Servo mode
        for app_id in ("app-run", "app-terminal", "app-calculator", "app-editor"):
            s.eval_js(f"window.getAppById('{app_id}').launch(window.__hros_wm)")
            self.assertTrue(
                s.eval_bool("document.activeElement === document.body"),
                f"{app_id} stole focus from document.body in Servo/1.0 mode",
            )
        # Switch Editor to Raw mode and Immediate REPL tab -> still zero .focus() on <textarea>/<input> in Servo mode!
        s.eval_js("document.getElementById('ed-mode-btn').click()")
        self.assertTrue(s.eval_bool("document.activeElement === document.body"))
        s.eval_js("document.getElementById('ed-tab-immediate').click()")
        self.assertTrue(s.eval_bool("document.activeElement === document.body"))

        # Trigger Ctrl+F and #ed-find-btn in EditorApp -> #ed-find-bar opens while activeElement stays document.body
        s.key_tap("f", "KeyF", 70, modifiers=MOD_CTRL)
        self.assertEqual(s.eval_str("document.getElementById('ed-find-bar')?.style.display"), "flex")
        self.assertTrue(
            s.eval_bool("document.activeElement === document.body"),
            "EditorApp Ctrl+F stole focus from document.body in Servo/1.0 mode",
        )
        s.eval_js("document.getElementById('ed-find-btn').click()")
        self.assertEqual(s.eval_str("document.getElementById('ed-find-bar')?.style.display"), "none")
        s.eval_js("document.getElementById('ed-find-btn').click()")
        self.assertEqual(s.eval_str("document.getElementById('ed-find-bar')?.style.display"), "flex")
        self.assertTrue(
            s.eval_bool("document.activeElement === document.body"),
            "EditorApp #ed-find-btn stole focus from document.body in Servo/1.0 mode",
        )
        s.eval_js("window.__hros_wm.closeWindow('app-editor')")
        self.assertTrue(s.eval_bool("document.activeElement === document.body"))

        # Trigger #bnav-url click and Ctrl+F in BrowserApp -> #browser-find-bar opens while activeElement stays body
        s.eval_js("window.getAppById('app-browser').launch(window.__hros_wm)")
        s.eval_js("document.getElementById('bnav-url').click()")
        self.assertTrue(
            s.eval_bool("document.activeElement === document.body"),
            "BrowserApp #bnav-url click stole focus from document.body in Servo/1.0 mode",
        )
        s.key_tap("f", "KeyF", 70, modifiers=MOD_CTRL)
        self.assertEqual(s.eval_str("document.getElementById('browser-find-bar')?.style.display"), "flex")
        self.assertTrue(
            s.eval_bool("document.activeElement === document.body"),
            "BrowserApp Ctrl+F stole focus from document.body in Servo/1.0 mode",
        )
        s.eval_js("window.__hros_wm.closeWindow('app-browser')")
        self.assertTrue(s.eval_bool("document.activeElement === document.body"))

    def test_03_servo_window_drag_and_resize_with_buttons_zero_mousemove(self) -> None:
        """Verify window drag & resize sustain MouseEvent('mousemove', {buttons: 0}) in Servo/1.0 mode."""
        s = self.session
        drag_res = s.eval_dict(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-calculator').launch(wm);
                const w = wm.getWindow('app-calculator');
                const r0 = w.element.getBoundingClientRect();
                const hdr = w.element.querySelector('.window-drag-region') || w.element.querySelector('.window-header');
                const hr = hdr.getBoundingClientRect();
                const sx = hr.left + 20, sy = hr.top + 10;
                hdr.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true, clientX: sx, clientY: sy, button: 0, buttons: 1 }));
                window.dispatchEvent(new MouseEvent('mousemove', { bubbles: true, clientX: sx + 95, clientY: sy + 55, button: 0, buttons: 0 }));
                window.dispatchEvent(new MouseEvent('mouseup', { bubbles: true, clientX: sx + 95, clientY: sy + 55, button: 0, buttons: 0 }));
                const r1 = w.element.getBoundingClientRect();
                return { dx: r1.left - r0.left, dy: r1.top - r0.top };
            })()"""
        )
        self.assertEqual((drag_res["dx"], drag_res["dy"]), (95, 55))

        resize_res = s.eval_dict(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-terminal').launch(wm);
                const w = wm.getWindow('app-terminal');
                const r0 = w.element.getBoundingClientRect();
                const se = w.element.querySelector('.window-resize-handle[data-dir="se"]');
                const sr = se.getBoundingClientRect();
                const sx = sr.left + 4, sy = sr.top + 4;
                se.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true, clientX: sx, clientY: sy, button: 0, buttons: 1 }));
                window.dispatchEvent(new MouseEvent('mousemove', { bubbles: true, clientX: sx + 70, clientY: sy + 45, button: 0, buttons: 0 }));
                window.dispatchEvent(new MouseEvent('mouseup', { bubbles: true, clientX: sx + 70, clientY: sy + 45, button: 0, buttons: 0 }));
                const r1 = w.element.getBoundingClientRect();
                return { dw: r1.width - r0.width, dh: r1.height - r0.height };
            })()"""
        )
        self.assertEqual((resize_res["dw"], resize_res["dh"]), (70, 45))

    def test_04_servo_alt_tab_and_win_d_desktop_cycling(self) -> None:
        """Verify Alt+Tab task switcher and Win+D Show/Restore Desktop in Servo/1.0 mode."""
        s = self.session
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-browser').launch(wm);
                window.getAppById('app-calculator').launch(wm);
                window.getAppById('app-terminal').launch(wm);
            })()"""
        )
        s.key_down("Alt", "AltLeft", 18, modifiers=MOD_ALT)
        s.key_tap("Tab", "Tab", 9, modifiers=MOD_ALT)
        self.assertTrue(s.eval_bool("Boolean(document.getElementById('xp-alttab-overlay'))"))
        s.key_up("Alt", "AltLeft", 18, modifiers=MOD_NONE)
        self.assertFalse(s.eval_bool("Boolean(document.getElementById('xp-alttab-overlay'))"))
        self.assertTrue(s.get_window_snapshot("app-calculator").is_active)

        s.key_tap("d", "KeyD", 68, modifiers=MOD_META)
        for wid in ("app-browser", "app-calculator", "app-terminal"):
            snap = s.get_window_snapshot(wid)
            self.assertTrue(snap.is_minimized)
            self.assertEqual(snap.style_left, "-3000px")
            self.assertEqual(snap.display, "flex")
            self.assertEqual(snap.visibility, "visible")

        s.key_tap("d", "KeyD", 68, modifiers=MOD_META)
        self.assertTrue(s.get_window_snapshot("app-calculator").is_active)
        self.assertGreaterEqual(s.get_window_snapshot("app-browser").left, 0.0)
        self.assertGreaterEqual(s.get_window_snapshot("app-terminal").left, 0.0)

    def test_05_servo_calculator_scientific_math_and_unfocused_keyboard(self) -> None:
        """Verify Calculator arithmetic and Scientific pi math with unfocused keyboard routing."""
        s = self.session
        s.eval_js("window.getAppById('app-calculator').launch(window.__hros_wm)")
        self.assertTrue(s.eval_bool("document.activeElement === document.body"))
        s.type_text("12*8+4=")
        self.assertEqual(s.eval_str("document.getElementById('calc-display')?.textContent"), "100.")

        s.click_selector("#calc-mode-sci")
        s.type_text("c2*p=")
        pi_val = float(s.eval_str("document.getElementById('calc-display')?.textContent"))
        self.assertAlmostEqual(pi_val, 6.2831853, places=5)

    def test_06_servo_terminal_posix_commands_and_pipes(self) -> None:
        """Verify Terminal POSIX commands & pipes via unfocused Servo keyboard input."""
        s = self.session
        s.eval_js("window.getAppById('app-terminal').launch(window.__hros_wm)")
        self.assertTrue(s.eval_bool("document.activeElement === document.body"))
        s.type_text("uname\nwhoami\nls /mnt/exfat\necho servo_pipe_ok | cat\n")
        out = s.eval_str("document.querySelector('#win-app-terminal .terminal-output')?.textContent")
        self.assertIn("x86_64", out)
        self.assertIn("acid2.html", out)
        self.assertIn("servo_pipe_ok", out)
        self.assertTrue(s.eval_bool("document.activeElement === document.body"))

    def test_07_servo_cosmobrowse_multitab_and_jsonp_omnibox_navigation(self) -> None:
        """Verify CosmoBrowse multi-tab creation/closing and JSONP omnibox navigation in Servo mode."""
        s = self.session
        base = s.base_url
        s.eval_js("window.getAppById('app-browser').launch(window.__hros_wm)")
        init_tabs = s.eval_int("document.querySelectorAll('#win-app-browser .b-tab').length")
        self.assertGreaterEqual(init_tabs, 1)
        s.click_selector("#browser-add-tab-btn")
        self.assertEqual(
            s.eval_int("document.querySelectorAll('#win-app-browser .b-tab').length"),
            init_tabs + 1,
        )
        s.wait_until("(document.getElementById('bnav-status-text')?.textContent || '') !== 'Opening page...'")

        s.eval_js(f"document.getElementById('bnav-url').value = '{base}/acid2.html'")
        s.click_selector("#bnav-go")
        s.wait_until("Boolean(document.querySelector('#browser-view-surface .acid2-root'))")

        s.click_selector("#win-app-browser .b-tab.active .b-tab-close")
        self.assertEqual(
            s.eval_int("document.querySelectorAll('#win-app-browser .b-tab').length"),
            init_tabs,
        )

        s.click_selector("#browser-add-tab-btn")
        self.assertEqual(
            s.eval_int("document.querySelectorAll('#win-app-browser .b-tab').length"),
            init_tabs + 1,
        )
        s.wait_until("(document.getElementById('bnav-status-text')?.textContent || '') !== 'Opening page...'")
        s.eval_js(f"document.getElementById('bnav-url').value = '{base}/test_dashboard.html'")
        s.click_selector("#bnav-go")
        s.wait_until("(document.getElementById('browser-view-surface')?.textContent || '').length > 50")

        s.click_selector("#win-app-browser .b-tab.active .b-tab-close")
        self.assertEqual(
            s.eval_int("document.querySelectorAll('#win-app-browser .b-tab').length"),
            init_tabs,
        )


# ── Live Bare-Metal QEMU PS/2 Mouse & Keyboard E2E Harness (`--live`) ─────────


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class LiveQemuMonitor:
    """TCP HMP monitor client with calibrated exact-delta PS/2 mouse moves and PRESENT_FRAME sync."""

    def __init__(self, port: int, serial_log: str) -> None:
        self.serial_log = serial_log
        self.cur_x = 400
        self.cur_y = 300
        self.calibrated = False
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=3.0)
        self.sock.settimeout(2.0)
        try:
            self.sock.recv(4096)
        except OSError as exc:
            sys.stderr.write(f"[LIVE-QEMU] initial banner note: {exc}\n")

    def cmd(self, command: str, pace: float = 0.05) -> None:
        self.sock.sendall((command.strip() + "\n").encode("utf-8"))
        time.sleep(pace)
        self.sock.setblocking(False)
        try:
            while True:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
        except BlockingIOError as exc:
            _ = exc
        except OSError as exc:
            sys.stderr.write(f"[LIVE-QEMU] drain note: {exc}\n")
        finally:
            self.sock.setblocking(True)
            self.sock.settimeout(2.0)

    def read_serial(self) -> str:
        if not os.path.isfile(self.serial_log):
            return ""
        with open(self.serial_log, "r", encoding="utf-8", errors="replace") as f:
            return f.read()

    def count_frames(self) -> int:
        return self.read_serial().count("[SERVO-ELF] PRESENT_FRAME")

    def wait_new_frame(self, prev_frames: int, timeout: float = 55.0) -> int:
        deadline = time.monotonic() + timeout
        last_seen = prev_frames
        stable = 0
        while time.monotonic() < deadline:
            time.sleep(0.5)
            cur = self.count_frames()
            if cur > prev_frames:
                if cur == last_seen:
                    stable += 1
                    if stable >= 12:
                        return cur
                else:
                    last_seen = cur
                    stable = 0
        return self.count_frames()

    def move_rel_chunked(self, dx: int, dy: int, max_step: int = 60, pace: float = 0.05) -> None:
        rx, ry = dx, dy
        while rx != 0 or ry != 0:
            sx = max(-max_step, min(max_step, rx))
            sy = max(-max_step, min(max_step, ry))
            self.cmd(f"mouse_move {sx} {sy}", pace=pace)
            rx -= sx
            ry -= sy

    def calibrate_origin(self) -> None:
        self.move_rel_chunked(-420, -320, max_step=50, pace=0.06)
        time.sleep(0.5)
        self.cur_x = 0
        self.cur_y = 0
        self.calibrated = True

    def mouse_move_abs(self, x: int, y: int) -> None:
        if not self.calibrated:
            self.calibrate_origin()
        tx = max(0, min(799, int(x)))
        ty = max(0, min(599, int(y)))
        dx = tx - self.cur_x
        dy = ty - self.cur_y
        if dx != 0 or dy != 0:
            self.move_rel_chunked(dx, dy, max_step=60, pace=0.05)
            time.sleep(0.25)
        self.cur_x = tx
        self.cur_y = ty

    def mouse_click_abs(self, x: int, y: int, btn_mask: int = 1) -> None:
        self.mouse_move_abs(x, y)
        time.sleep(0.15)
        self.cmd("mouse_button 0", pace=0.03)
        self.cmd(f"mouse_button {btn_mask}", pace=0.12)
        time.sleep(0.15)
        self.cmd("mouse_button 0", pace=0.12)

    def mouse_drag_abs(self, x1: int, y1: int, x2: int, y2: int) -> None:
        self.mouse_move_abs(x1, y1)
        time.sleep(0.3)
        self.cmd("mouse_button 0", pace=0.03)
        pf_down = self.count_frames()
        self.cmd("mouse_button 1", pace=0.1)
        down_deadline = time.monotonic() + 2.5
        while time.monotonic() < down_deadline:
            if self.count_frames() > pf_down:
                break
            time.sleep(0.25)
        pf_drag = self.count_frames()
        tx2 = max(0, min(799, int(x2)))
        ty2 = max(0, min(599, int(y2)))
        rem_dx = tx2 - self.cur_x
        rem_dy = ty2 - self.cur_y
        if abs(rem_dx) >= 8 or abs(rem_dy) >= 8:
            s1x = max(-8, min(8, rem_dx))
            s1y = max(-8, min(8, rem_dy))
            self.move_rel_chunked(s1x, s1y, max_step=60, pace=0.05)
            self.cur_x += s1x
            self.cur_y += s1y
            time.sleep(0.25)
        self.mouse_move_abs(tx2, ty2)
        self.wait_new_frame(pf_drag, timeout=30.0)
        self.cmd("mouse_button 0", pace=0.1)
        time.sleep(1.5)

    def capture_rgb(self, name: str, out_dir: str) -> Tuple[np.ndarray, str]:
        ppm = os.path.join(out_dir, f"{name}.ppm")
        png = os.path.join(out_dir, f"{name}.png")
        if os.path.exists(ppm):
            os.remove(ppm)
        self.cmd(f"screendump {ppm}", pace=0.15)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if os.path.isfile(ppm):
                cur_size = os.path.getsize(ppm)
                if cur_size >= 16:
                    with open(ppm, "rb") as fp:
                        hdr = fp.read(64)
                    m = re.match(rb"^P6\s+(\d+)\s+(\d+)\s+(\d+)\s", hdr)
                    if m:
                        expected_size = m.end() + int(m.group(1)) * int(m.group(2)) * 3
                        if cur_size >= expected_size:
                            break
            time.sleep(0.1)
        img = Image.open(ppm).convert("RGB")
        img.save(png)
        arr = np.asarray(img, dtype=np.uint8)
        if os.path.exists(ppm):
            os.remove(ppm)
        digest = hashlib.sha256(arr.tobytes()).hexdigest()
        return arr, digest

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError as exc:
            sys.stderr.write(f"[LIVE-QEMU] monitor close note: {exc}\n")


HeaderBbox = Tuple[int, int, int, int, int]
CALC_BODY_RGB: Tuple[int, int, int] = (236, 233, 216)


def _color_mask(arr: np.ndarray, rgb: Tuple[int, int, int], tol: int = 8) -> np.ndarray:
    diff = np.abs(arr.astype(np.int16) - np.array(rgb, dtype=np.int16))
    return np.all(diff <= tol, axis=2)


MIN_TITLEBAR_ROW_PX = 80
MIN_WINDOW_SPAN_PX = 120


def _header_bbox(arr: np.ndarray, rgb: Tuple[int, int, int] = (0, 84, 227)) -> HeaderBbox:
    # Exclude bottom 34px taskbar and miniature (< 80px) desktop-icon titlebars
    work = arr[:-34, :, :]
    mask = _color_mask(work, rgb, tol=8)
    row_counts = np.count_nonzero(mask, axis=1)
    hdr_rows = np.where(row_counts >= MIN_TITLEBAR_ROW_PX)[0]
    if len(hdr_rows) == 0:
        return (0, 0, 0, 0, 0)
    col_any = np.any(mask[hdr_rows, :], axis=0)
    best_x0, best_x1 = 0, -1
    cur_x0: Optional[int] = None
    for x, val in enumerate(col_any):
        if val and cur_x0 is None:
            cur_x0 = x
        elif not val and cur_x0 is not None:
            if (x - 1 - cur_x0) > (best_x1 - best_x0):
                best_x0, best_x1 = cur_x0, x - 1
            cur_x0 = None
    if cur_x0 is not None and (len(col_any) - 1 - cur_x0) > (best_x1 - best_x0):
        best_x0, best_x1 = cur_x0, len(col_any) - 1
    if best_x1 - best_x0 + 1 < MIN_WINDOW_SPAN_PX:
        return (0, 0, 0, 0, 0)
    sub = mask[:, best_x0 : best_x1 + 1]
    ys, xs = np.where(sub)
    if len(xs) == 0:
        return (0, 0, 0, 0, 0)
    return (
        int(best_x0 + xs.min()),
        int(ys.min()),
        int(best_x0 + xs.max()),
        int(ys.max()),
        int(len(xs)),
    )


def _measure_calc_body_ymax(arr: np.ndarray, wx0: int, wy0: int, wx1: int) -> int:
    x_lo = max(0, wx0 + 8)
    x_hi = min(arr.shape[1], wx1 - 8)
    y_lo = max(0, wy0 + 30)
    y_hi = min(560, arr.shape[0] - 34)
    if x_hi <= x_lo or y_hi <= y_lo:
        return 0
    region = arr[y_lo:y_hi, x_lo:x_hi, :]
    mask = _color_mask(region, CALC_BODY_RGB, tol=8)
    seen_body = False
    gap_rows = 0
    body_ymax = 0
    for rel_y in range(mask.shape[0]):
        if int(np.count_nonzero(mask[rel_y])) >= 8:
            seen_body = True
            gap_rows = 0
            body_ymax = y_lo + rel_y
        elif seen_body:
            gap_rows += 1
            if gap_rows >= 12:
                break
    return body_ymax


def _capture_until_bbox(
    mon: LiveQemuMonitor,
    tag: str,
    out_dir: str,
    predicate: Callable[[HeaderBbox, np.ndarray], bool],
    timeout: float = 35.0,
    prev_frames: Optional[int] = None,
) -> Tuple[np.ndarray, HeaderBbox]:
    base_frames = mon.count_frames() if prev_frames is None else prev_frames
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if mon.count_frames() > base_frames:
            break
        time.sleep(0.4)
    else:
        diag_arr, _ = mon.capture_rgb(tag, out_dir)
        diag_bbox = _header_bbox(diag_arr)
        raise AssertionError(
            f"{tag}: timed out waiting for PRESENT_FRAME > {base_frames} "
            f"(cur={mon.count_frames()}, bbox={diag_bbox})"
        )

    last_bbox: HeaderBbox = (0, 0, 0, 0, 0)
    while time.monotonic() < deadline:
        arr, _ = mon.capture_rgb(tag, out_dir)
        bbox = _header_bbox(arr)
        last_bbox = bbox
        if predicate(bbox, arr):
            time.sleep(1.5)
            stable_arr, _ = mon.capture_rgb(tag, out_dir)
            stable_bbox = _header_bbox(stable_arr)
            last_bbox = stable_bbox
            if predicate(stable_bbox, stable_arr) and np.array_equal(
                stable_arr[:-34], arr[:-34]
            ):
                return stable_arr, stable_bbox
            arr = stable_arr
            continue
        time.sleep(1.5)

    raise AssertionError(
        f"{tag}: geometry predicate not satisfied within {timeout:.1f}s "
        f"(observed bbox={last_bbox}, frames={mon.count_frames()})"
    )


def run_live_qemu_window_manager_suite() -> int:
    kernel_elf = os.path.join(BOOT_DIR, "kernel32.elf")
    disk_img = os.path.join(BOOT_DIR, "disk.img")
    out_dir = os.environ.get("HROS_ARTIFACT_DIR", "/tmp/hros_servo_wm_live")
    os.makedirs(out_dir, exist_ok=True)
    serial_log = os.path.join(out_dir, "qemu_servo_wm_serial.log")
    if os.path.exists(serial_log):
        os.remove(serial_log)

    mon_port = _get_free_port()
    server = UITestbedServer(port=18080, hros_persona=True)
    server_started = server.start()
    proc: Optional[subprocess.Popen[bytes]] = None
    mon: Optional[LiveQemuMonitor] = None

    try:
        qemu_cmd = [
            "qemu-system-x86_64",
            "-machine", "accel=kvm:tcg",
            "-kernel", kernel_elf,
            "-device", "VGA,vgamem_mb=16",
            "-drive", f"file={disk_img},format=raw,if=ide,snapshot=on",
            "-m", "8192",
            "-cpu", "Haswell",
            "-no-reboot",
            "-serial", f"file:{serial_log}",
            "-monitor", f"tcp:127.0.0.1:{mon_port},server,nowait",
            "-display", "none",
            "-device", "e1000,netdev=net0,mac=52:54:00:12:34:56",
            "-netdev", "user,id=net0",
        ]
        proc = subprocess.Popen(
            qemu_cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        time.sleep(1.5)
        mon = LiveQemuMonitor(mon_port, serial_log)

        deadline = time.monotonic() + 260.0
        while time.monotonic() < deadline:
            txt = mon.read_serial()
            if "[SERVO-ELF] PRESENT_FRAME" in txt and txt.count("[SERVO] LoadStatus ready! Complete") >= 2:
                break
            time.sleep(1.0)
        else:
            raise AssertionError("Timed out waiting for initial bare-metal Servo desktop frame")

        # Wait for initial desktop + deferred SVG icon quiescence
        idle = 0
        last_f = mon.count_frames()
        for _ in range(150):
            time.sleep(1.0)
            cur_f = mon.count_frames()
            if cur_f == last_f:
                idle += 1
                if (cur_f >= 35 and idle >= 12) or idle >= 25:
                    break
            else:
                last_f = cur_f
                idle = 0

        sec_matches = list(HROS_SEC_RE.finditer(mon.read_serial()))
        assert sec_matches, "Missing [HROS-SEC] attestation in serial log"
        for m in sec_matches:
            assert int(m.group(1), 0) == 0, f"Expected rwx_pages=0, got {m.group(1)}"
            assert int(m.group(2), 0) == 1, f"Expected cr0_wp=1, got {m.group(2)}"
        mon.calibrate_origin()

        # 1. Boot desktop + CosmoBrowse (#0054e3 active Cobalt Royal Blue header)
        f1_arr, _ = mon.capture_rgb("01_boot_cosmobrowse", out_dir)
        fb_h, _fb_w, _ = f1_arr.shape
        bx0, by0, bx1, _by1, b_cnt = _header_bbox(f1_arr)
        assert b_cnt > 800, f"Expected active #0054e3 header on CosmoBrowse, got {b_cnt} px ({bx0}..{bx1}, y={by0})"

        # 2. Launch Calculator (alt-f4) & Terminal (alt-f7) -> 3-window stacking & 0.000% bleed + pure #000000 quad
        pf = mon.count_frames()
        mon.cmd("sendkey alt-f4")
        mon.wait_new_frame(pf)
        pf = mon.count_frames()
        mon.cmd("sendkey alt-f7")
        mon.wait_new_frame(pf)
        f2_arr, _ = mon.capture_rgb("02_three_window_stack", out_dir)
        _, _, _, _, act_cnt = _header_bbox(f2_arr, (0, 84, 227))
        _, _, _, _, inact_cnt = _header_bbox(f2_arr, (122, 150, 223))
        assert act_cnt > 500 and inact_cnt > 500, f"Expected active+inactive headers, got {act_cnt}, {inact_cnt}"
        # Verify 0.000% Horizon Meadow sky/grass bleed AND pure #000000 black background inside active Terminal interior
        tx0, ty0, tx1, _ty1, _ = _header_bbox(f2_arr, (0, 84, 227))
        interior = f2_arr[ty0 + 70 : ty0 + 220, tx0 + 30 : min(tx1 - 30, tx0 + 320), :]
        meadow_sky_bleed = float(np.mean(_color_mask(interior, (62, 131, 228), tol=12)))
        assert meadow_sky_bleed == 0.0, f"Expected 0.000% Horizon Meadow bleed inside Terminal, got {meadow_sky_bleed:.5f}"
        lower_black = f2_arr[ty0 + 135 : ty0 + 235, tx0 + 30 : min(tx1 - 30, tx0 + 320), :]
        black_ratio = float(np.mean(_color_mask(lower_black, (0, 0, 0), tol=8)))
        assert black_ratio > 0.95, f"Expected pure #000000 SWGL Terminal quad (>95%), got {black_ratio:.4f}"

        # 3. Focus Calculator (alt-f4) & real PS/2 Mouse Window Titlebar Drag (+110, +65)
        pf = mon.count_frames()
        mon.cmd("sendkey alt-f4")
        mon.wait_new_frame(pf)
        c0_arr, _ = mon.capture_rgb("03a_calc_before_drag", out_dir)
        cx0, cy0, cx1, _cy1, c_cnt = _header_bbox(c0_arr)
        assert c_cnt > 300, "Calculator active header not found before drag"
        drag_x = cx0 + min(95, (cx1 - cx0) // 3)
        drag_y = cy0 + 14
        pf = mon.count_frames()
        mon.mouse_drag_abs(drag_x, drag_y, drag_x + 110, drag_y + 65)
        mon.wait_new_frame(pf)
        c1_arr, _ = mon.capture_rgb("03b_calc_after_drag", out_dir)
        nx0, ny0, _nx1, _ny1, nc_cnt = _header_bbox(c1_arr)
        assert nc_cnt > 300 and nx0 > cx0 + 60 and ny0 > cy0 + 35, (
            f"Calculator header did not shift (+110,+65): ({cx0},{cy0}) -> ({nx0},{ny0})"
        )

        # 4. Keyboard Snap Left, Snap Right, Maximize, Restore, & Incremental Resize
        pf = mon.count_frames()
        mon.cmd("sendkey alt-left")
        _, s4a_bbox = _capture_until_bbox(
            mon,
            "04a_snap_left",
            out_dir,
            lambda b, _a: (
                b[4] > 300
                and 70 <= b[0] <= 105
                and 390 <= b[2] <= 460
                and (b[2] - b[0] + 1) >= 320
                and b[1] <= 25
            ),
            prev_frames=pf,
        )
        sl_x0, sl_y0, sl_x1, sl_y1, _ = s4a_bbox
        assert (
            70 <= sl_x0 <= 105
            and 390 <= sl_x1 <= 460
            and (sl_x1 - sl_x0 + 1) >= 320
            and sl_y0 <= 25
        ), f"04a_snap_left geometry mismatch: {s4a_bbox}"

        pf = mon.count_frames()
        mon.cmd("sendkey alt-right")
        _, s4b_bbox = _capture_until_bbox(
            mon,
            "04b_snap_right",
            out_dir,
            lambda b, _a: (
                b[4] > 300
                and 425 <= b[0] <= 465
                and 770 <= b[2] <= 799
                and (b[2] - b[0] + 1) >= 320
                and b[1] <= 25
            ),
            prev_frames=pf,
        )
        sr_x0, sr_y0, sr_x1, sr_y1, _ = s4b_bbox
        assert (
            425 <= sr_x0 <= 465
            and 770 <= sr_x1 <= 799
            and (sr_x1 - sr_x0 + 1) >= 320
            and sr_y0 <= 25
        ), f"04b_snap_right geometry mismatch: {s4b_bbox}"

        pf = mon.count_frames()
        mon.cmd("sendkey alt-up")
        _, s4c_bbox = _capture_until_bbox(
            mon,
            "04c_maximize",
            out_dir,
            lambda b, _a: (
                b[4] > 600
                and b[0] <= 10
                and b[2] >= 788
                and (b[2] - b[0] + 1) >= 780
                and b[1] <= 10
            ),
            prev_frames=pf,
        )
        mx_x0, mx_y0, mx_x1, mx_y1, _ = s4c_bbox
        assert (
            mx_x0 <= 10
            and mx_x1 >= 788
            and (mx_x1 - mx_x0 + 1) >= 780
            and mx_y0 <= 10
        ), f"04c_maximize geometry mismatch: {s4c_bbox}"

        pf = mon.count_frames()
        mon.cmd("sendkey alt-up")
        _, s4d_bbox = _capture_until_bbox(
            mon,
            "04d_restore",
            out_dir,
            lambda b, _a: (
                b[4] > 200
                and abs(b[0] - nx0) <= 12
                and abs(b[1] - ny0) <= 12
                and 240 <= (b[2] - b[0] + 1) <= 285
            ),
            prev_frames=pf,
        )
        rx0, ry0, rx1, ry1, _ = s4d_bbox
        assert (
            abs(rx0 - nx0) <= 12
            and abs(ry0 - ny0) <= 12
            and 240 <= (rx1 - rx0 + 1) <= 285
        ), f"04d_restore geometry mismatch vs post-drag ({nx0},{ny0}): {s4d_bbox}"

        pf = mon.count_frames()
        mon.cmd("sendkey shift-alt-right")
        s4e_arr, s4e_bbox = _capture_until_bbox(
            mon,
            "04e_resize_w",
            out_dir,
            lambda b, _a: (
                b[4] > 200
                and abs(b[0] - rx0) <= 6
                and abs(b[1] - ry0) <= 6
                and 20 <= ((b[2] - b[0]) - (rx1 - rx0)) <= 42
            ),
            prev_frames=pf,
        )
        wx0, wy0, wx1, wy1, _ = s4e_bbox
        assert (
            abs(wx0 - rx0) <= 6
            and abs(wy0 - ry0) <= 6
            and 20 <= ((wx1 - wx0) - (rx1 - rx0)) <= 42
        ), f"04e_resize_w geometry mismatch vs restore {s4d_bbox}: {s4e_bbox}"
        w_body_ymax = _measure_calc_body_ymax(s4e_arr, wx0, wy0, wx1)
        assert w_body_ymax > wy0 + 180, (
            f"04e_resize_w Calculator body y_max not detected: {w_body_ymax}"
        )

        pf = mon.count_frames()
        mon.cmd("sendkey shift-alt-down")
        s4f_arr, s4f_bbox = _capture_until_bbox(
            mon,
            "04f_resize_h",
            out_dir,
            lambda b, a: (
                b[4] > 200
                and abs(b[0] - wx0) <= 6
                and 20 <= (_measure_calc_body_ymax(a, wx0, wy0, wx1) - w_body_ymax) <= 44
            ),
            prev_frames=pf,
        )
        hx0, hy0, hx1, hy1, _ = s4f_bbox
        h_body_ymax = _measure_calc_body_ymax(s4f_arr, wx0, wy0, wx1)
        assert (
            abs(hx0 - wx0) <= 6
            and 20 <= (h_body_ymax - w_body_ymax) <= 44
        ), (
            f"04f_resize_h geometry mismatch: bbox={s4f_bbox}, "
            f"w_body_ymax={w_body_ymax}, h_body_ymax={h_body_ymax}"
        )
        print(
            "[LIVE-QEMU] Scenario 4 bounds: "
            f"04a_snap_left=({sl_x0},{sl_y0},{sl_x1},{sl_y1}) "
            f"04b_snap_right=({sr_x0},{sr_y0},{sr_x1},{sr_y1}) "
            f"04c_maximize=({mx_x0},{mx_y0},{mx_x1},{mx_y1}) "
            f"04d_restore=({rx0},{ry0},{rx1},{ry1}) "
            f"04e_resize_w=({wx0},{wy0},{wx1},{wy1},body_ymax={w_body_ymax}) "
            f"04f_resize_h=({hx0},{hy0},{hx1},{hy1},body_ymax={h_body_ymax})"
        )

        # 5. Alt+Tab Task Switcher (verifies focus switch and #xp-alttab-overlay dismissed)
        before_tab_arr, before_tab_hash = mon.capture_rgb("05a_before_alttab", out_dir)
        _ = before_tab_arr
        pf = mon.count_frames()
        mon.cmd("sendkey alt-tab")
        mon.wait_new_frame(pf)
        after_tab_arr, after_tab_hash = mon.capture_rgb("05b_after_alttab", out_dir)
        assert after_tab_hash != before_tab_hash, "Alt+Tab did not switch active window"
        _ = after_tab_arr

        # 6. Win+D Show Desktop -> 2nd Win+D Restore Desktop
        pf = mon.count_frames()
        mon.cmd("sendkey meta_l-d")
        mon.wait_new_frame(pf)
        d1_arr, _ = mon.capture_rgb("06a_show_desktop", out_dir)
        _, _, _, _, min_hdr_cnt = _header_bbox(d1_arr)
        assert min_hdr_cnt < 100, f"Expected 0 active headers after Win+D, got {min_hdr_cnt}"

        pf = mon.count_frames()
        mon.cmd("sendkey meta_l-d")
        mon.wait_new_frame(pf)
        d2_arr, _ = mon.capture_rgb("06b_restore_desktop", out_dir)
        _, _, _, _, rest_hdr_cnt = _header_bbox(d2_arr)
        assert rest_hdr_cnt > 400, f"Expected active header restored after 2nd Win+D, got {rest_hdr_cnt}"

        # 7. Start Menu click -> Esc, Desktop right-click -> Esc, Close (ctrl-w) & Re-Open (alt-f4)
        pf = mon.count_frames()
        mon.mouse_click_abs(42, fb_h - 15, btn_mask=1)
        mon.wait_new_frame(pf)
        _, sm_open_hash = mon.capture_rgb("07a_start_menu_open", out_dir)
        pf = mon.count_frames()
        mon.cmd("sendkey esc")
        mon.wait_new_frame(pf)
        _, sm_closed_hash = mon.capture_rgb("07b_start_menu_closed", out_dir)
        assert sm_open_hash != sm_closed_hash, "Start Menu did not open/dismiss"

        pf = mon.count_frames()
        mon.cmd("sendkey meta_l-d")
        mon.wait_new_frame(pf)
        pf = mon.count_frames()
        mon.mouse_click_abs(500, 300, btn_mask=2)
        mon.wait_new_frame(pf)
        _, ctx_open_hash = mon.capture_rgb("07c_context_menu_open", out_dir)
        pf = mon.count_frames()
        mon.cmd("sendkey esc")
        mon.wait_new_frame(pf)
        _, ctx_closed_hash = mon.capture_rgb("07d_context_menu_closed", out_dir)
        assert ctx_open_hash != ctx_closed_hash, "Desktop context menu did not open/dismiss"

        pf = mon.count_frames()
        mon.cmd("sendkey alt-f4")
        mon.wait_new_frame(pf)
        pf = mon.count_frames()
        mon.cmd("sendkey ctrl-w")
        mon.wait_new_frame(pf)
        pf = mon.count_frames()
        mon.cmd("sendkey alt-f4")
        mon.wait_new_frame(pf)
        final_arr, _ = mon.capture_rgb("07e_reopen_calc", out_dir)
        _, _, _, _, final_cnt = _header_bbox(final_arr)
        assert final_cnt > 300, "Re-opened Calculator missing active #0054e3 header"

        serial_text = mon.read_serial()
        for sig in CRASH_SIGNATURES:
            assert sig not in serial_text, f"Crash signature in QEMU serial log: {sig}"
        print("[LIVE-QEMU] All 7 bare-metal Servo Window Manager scenarios PASSED!")
        return 0
    finally:
        if mon is not None:
            mon.close()
        if proc is not None:
            try:
                pgid = os.getpgid(proc.pid)
            except ProcessLookupError:
                pgid = -1
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                if pgid > 0:
                    try:
                        os.killpg(pgid, signal.SIGKILL)
                    except OSError as exc:
                        sys.stderr.write(f"[LIVE-QEMU] killpg note: {exc}\n")
                proc.kill()
                proc.wait(timeout=2.0)
        if server_started:
            server.stop()


if __name__ == "__main__":
    if "--live" in sys.argv:
        sys.exit(run_live_qemu_window_manager_suite())
    unittest.main(verbosity=2)
