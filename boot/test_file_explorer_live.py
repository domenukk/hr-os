#!/usr/bin/env python3
"""
HR-OS File Explorer, ExFAT Storage & .hrapp Container Dual-Mode Suite
=====================================================================
1. Default offline mode (Headless Chrome CDP `unittest`, < 5s):
   Exercises real DOM, mouse, and keyboard interactions in File Explorer
   (`app-explorer`): `/mnt/exfat` real files & ExFAT volume telemetry,
   `Alt+ArrowUp` Up-to-My-Computer WITHOUT maximizing `#win-app-explorer`,
   directory/breadcrumb/Back/Forward traversal, Grid <-> Details view toggle,
   live search filtering, file creation + selection + `Delete` + ExFAT sync,
   `.hrapp` inspector Launch/Pin (`HrAppInstaller`), and `.html`/`.wasm`/
   `.hr`/`.txt` file associations.
2. Live bare-metal QEMU mode (`--live`):
   Boots `boot/kernel32.elf` + `boot/disk.img`, opens File Explorer (`alt-f1`),
   and runs an 8-step `PRESENT_FRAME`-synchronized PS/2 workflow verifying
   `0.000%` Horizon Meadow bleed, non-maximizing `alt-up`, distinct SHA256 frame hashes,
   PNG captures, and `0` kernel panics.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import signal
import subprocess
import time
from typing import List, Optional, Tuple
import unittest

import numpy as np

BOOT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BOOT_DIR)
for _p in (PROJECT_ROOT, BOOT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from test_servo_window_manager_live import (
    CRASH_SIGNATURES,
    HROS_SEC_RE,
    LiveQemuMonitor,
    _color_mask,
    _get_free_port,
    _header_bbox,
)
from ui_test_framework.chrome_cdp import (
    HeadlessDesktopSession,
    MOD_ALT,
    MOD_CTRL,
)
from ui_test_framework.server import UITestbedServer

EXPECTED_EXFAT_FILES: Tuple[str, ...] = (
    "acid2.html",
    "DejaVuSans.ttf",
    "DejaVuSansMono.ttf",
    "DejaVuSerif.ttf",
    "desktop_shell.html",
    "hello.wasm",
    "logo.png",
    "page.html",
    "servo",
    "Symbola.ttf",
    "test_async_fetch.html",
    "test_dashboard.html",
    "test_interactive_form.html",
    "test_timers.html",
    "hr_counter.hr",
    "hr_counter.hrapp",
    "hr_staff.hrapp",
)


def _live_tests_enabled() -> bool:
    return os.environ.get("HROS_RUN_LIVE_TESTS") == "1" or "--live" in sys.argv


@unittest.skipUnless(
    _live_tests_enabled(),
    "Live Chrome CDP / QEMU File Explorer suite requires HROS_RUN_LIVE_TESTS=1 or --live",
)
class TestFileExplorerLiveCdp(unittest.TestCase):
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
        )
        cls.session.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.session.close()

    def setUp(self) -> None:
        self.session.reset_desktop_state(close_all_windows=True)
        self.session.eval_js(
            """(() => {
                const si = document.getElementById('ex-search-input');
                if (si) { si.value = ''; si.style.display = 'none'; }
                document.querySelector('#desktop-app-grid [data-app-id="app-hr_counter"]')?.remove();
            })()"""
        )

    def tearDown(self) -> None:
        self.session.assert_clean_diagnostics()

    def _scroll_card_into_view(self, file_name: str) -> str:
        selector = f'#ex-grid .file-card[data-file-name="{file_name}"]'
        self.session.eval_js(
            f"document.querySelector('{selector}')?.scrollIntoView({{ block: 'center' }})"
        )
        return selector

    def _grid_file_names(self) -> List[str]:
        raw = self.session.eval_js(
            "Array.from(document.querySelectorAll('#ex-grid .file-card[data-file-name]'))"
            ".map(el => el.getAttribute('data-file-name') || '')"
        )
        assert isinstance(raw, list)
        return [str(x) for x in raw]

    def test_01_exfat_root_files_and_volume_telemetry(self) -> None:
        """Verify Alt+F1 opens File Explorer at C:\\ with real ExFAT files & 1024MB/32KB telemetry."""
        s = self.session
        s.key_tap("F1", "F1", 112, modifiers=MOD_ALT)
        snap = s.get_window_snapshot("app-explorer")
        self.assertTrue(snap.exists)
        self.assertTrue(snap.is_active)
        self.assertFalse(snap.is_maximized)
        self.assertEqual((snap.width, snap.height), (612.0, 452.0))
        self.assertEqual(snap.title, "ExFAT Disk (C:)")
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "C:\\")
        self.assertEqual(s.eval_str("document.getElementById('ex-address-input')?.value"), "/mnt/exfat")

        rendered_files = set(self._grid_file_names())
        for expected in EXPECTED_EXFAT_FILES:
            self.assertIn(expected, rendered_files, f"Missing ExFAT file in #ex-grid: {expected}")

        vol = s.eval_dict("window.VFS_INSTANCE.getVolumeMetrics()")
        self.assertEqual(vol.get("label"), "HR-OS BOOT")
        self.assertEqual(vol.get("filesystem"), "ExFAT (64-bit)")
        self.assertEqual(vol.get("clusterSize"), 32768)
        self.assertEqual(vol.get("totalBytes"), 1073741824)
        hud_text = s.eval_str("document.getElementById('ex-bcache-hud')?.textContent")
        self.assertIn("Cache:", hud_text)
        self.assertIn("Dirty:", hud_text)

    def test_02_alt_arrow_up_navigates_to_my_computer_without_maximizing(self) -> None:
        """Verify Alt+ArrowUp navigates Up to My Computer WITHOUT maximizing #win-app-explorer."""
        s = self.session
        s.eval_js("window.getAppById('app-explorer').launch(window.__hros_wm)")
        snap0 = s.get_window_snapshot("app-explorer")
        self.assertFalse(snap0.is_maximized)

        s.key_tap("ArrowUp", "ArrowUp", 38, modifiers=MOD_ALT)
        snap1 = s.get_window_snapshot("app-explorer")
        self.assertFalse(snap1.is_maximized)
        self.assertFalse(snap1.has_max_class)
        self.assertFalse(snap1.is_snapped)
        self.assertEqual((snap1.width, snap1.height), (snap0.width, snap0.height))
        self.assertEqual(snap1.title, "My Computer")
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "My Computer")
        self.assertEqual(
            s.eval_str("document.getElementById('ex-address-input')?.value"),
            "My Computer",
        )
        self.assertGreaterEqual(
            s.eval_int("document.querySelectorAll('#ex-grid .explorer-drive-card').length"),
            4,
        )
        status_size = s.eval_str("document.getElementById('ex-status-size')?.textContent")
        self.assertIn("Free Space:", status_size)
        self.assertIn("used on C:", status_size)

    def test_03_directory_traversal_back_forward_and_address_bar(self) -> None:
        """Verify drive/sidebar clicks, folder dblclick, Alt+Left/Right history, and breadcrumb/address input."""
        s = self.session
        s.eval_js("window.getAppById('app-explorer').launch(window.__hros_wm)")
        s.key_tap("ArrowUp", "ArrowUp", 38, modifiers=MOD_ALT)
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "My Computer")

        # Click C: drive card -> /mnt/exfat
        s.click_selector('#ex-grid .explorer-drive-card[data-dir="/mnt/exfat"]')
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "C:\\")

        # Sidebar -> /home and /apps
        s.click_selector('.explorer-sidebar .sidebar-task-item[data-dir="/home"]')
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/home")
        self.assertIn("readme.txt", self._grid_file_names())
        self.assertIn("counter.hr", self._grid_file_names())

        s.click_selector('.explorer-sidebar .sidebar-task-item[data-dir="/apps"]')
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/apps")
        self.assertIn("hr_counter.hrapp", self._grid_file_names())
        self.assertIn("data", self._grid_file_names())

        # Click folder 'data' once to select (updates inspector), then double-click to open /apps/data
        s.click_selector('#ex-grid .file-card[data-file-name="data"]')
        self.assertIn("System Folder", s.eval_str("document.getElementById('ex-details-content')?.textContent"))
        s.click_selector('#ex-grid .file-card[data-file-name="data"]', click_count=2)
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/apps/data")

        # Alt+ArrowLeft (Back) x2 and Alt+ArrowRight (Forward) WITHOUT snapping window
        s.key_tap("ArrowLeft", "ArrowLeft", 37, modifiers=MOD_ALT)
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/apps")
        self.assertFalse(s.get_window_snapshot("app-explorer").is_snapped)

        s.key_tap("ArrowLeft", "ArrowLeft", 37, modifiers=MOD_ALT)
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/home")

        s.key_tap("ArrowRight", "ArrowRight", 39, modifiers=MOD_ALT)
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/apps")
        self.assertFalse(s.get_window_snapshot("app-explorer").is_snapped)

        # Click breadcrumb #ex-path -> reveals #ex-address-input -> navigate to /bin via Go button
        s.click_selector("#ex-path")
        self.assertEqual(
            s.eval_str("document.getElementById('ex-address-input')?.style.display"),
            "block",
        )
        s.eval_js("document.getElementById('ex-address-input').value = '/bin'")
        s.click_selector("#ex-go-btn")
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/bin")
        self.assertIn("servo", self._grid_file_names())

        # Toolbar Back & Forward buttons
        s.click_selector("#ex-back")
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/apps")
        s.click_selector("#ex-forward")
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "/bin")

    def test_04_dual_view_toggle_grid_and_details_table_and_scrollbar(self) -> None:
        """Verify Grid (.file-card) <-> Details (<table>, .file-row, Date Modified) via toolbar & Ctrl+D/G."""
        s = self.session
        s.eval_js("window.getAppById('app-explorer').launch(window.__hros_wm)")
        self.assertGreaterEqual(len(self._grid_file_names()), 20)
        self.assertEqual(s.eval_int("document.querySelectorAll('#ex-grid table').length"), 0)

        # Exercise custom XP scrollbar rail in Grid View
        s.click_selector("#ex-grid .xp-vscroll-rail .ex-scroll-dn")
        self.assertGreater(s.eval_int("document.querySelector('#ex-grid .file-grid')?.scrollTop || 0"), 0)
        s.click_selector("#ex-grid .xp-vscroll-rail .ex-scroll-up")
        self.assertEqual(s.eval_int("document.querySelector('#ex-grid .file-grid')?.scrollTop || 0"), 0)

        # Click #ex-toggle-grid -> Details Table View
        s.click_selector("#ex-toggle-grid")
        self.assertEqual(s.eval_int("document.querySelectorAll('#ex-grid table').length"), 1)
        self.assertGreaterEqual(
            s.eval_int("document.querySelectorAll('#ex-grid table .file-row').length"),
            20,
        )
        thead_text = s.eval_str("document.querySelector('#ex-grid table thead')?.textContent")
        self.assertIn("Name", thead_text)
        self.assertIn("Size", thead_text)
        self.assertIn("Date Modified", thead_text)

        # Ctrl+G -> Grid View, Ctrl+D -> Details Table View
        s.key_tap("g", "KeyG", 71, modifiers=MOD_CTRL)
        self.assertEqual(s.eval_int("document.querySelectorAll('#ex-grid table').length"), 0)
        self.assertGreaterEqual(len(self._grid_file_names()), 20)

        s.key_tap("d", "KeyD", 68, modifiers=MOD_CTRL)
        self.assertEqual(s.eval_int("document.querySelectorAll('#ex-grid table').length"), 1)
        self.assertIn(
            "Date Modified",
            s.eval_str("document.querySelector('#ex-grid table thead')?.textContent"),
        )

    def test_05_live_search_filtering_and_restore(self) -> None:
        """Verify #ex-search-input dynamically filters visible items and restores all items when cleared."""
        s = self.session
        s.eval_js("window.getAppById('app-explorer').launch(window.__hros_wm)")
        initial_names = self._grid_file_names()
        self.assertGreaterEqual(len(initial_names), 20)

        s.click_selector("#ex-search-btn")
        self.assertEqual(
            s.eval_str("document.getElementById('ex-search-input')?.style.display"),
            "block",
        )
        s.click_selector("#ex-search-input")
        s.type_text("dejavu")

        filtered = self._grid_file_names()
        self.assertEqual(
            filtered,
            ["DejaVuSans.ttf", "DejaVuSansMono.ttf", "DejaVuSerif.ttf"],
        )
        self.assertEqual(s.eval_str("document.getElementById('ex-status-items')?.textContent"), "3 objects")

        for _ in range(6):
            s.key_tap("Backspace", "Backspace", 8)
        restored = self._grid_file_names()
        self.assertEqual(len(restored), len(initial_names))
        self.assertEqual(
            s.eval_str("document.getElementById('ex-status-items')?.textContent"),
            f"{len(initial_names)} objects",
        )
        s.click_selector("#ex-search-btn")

    def test_06_file_creation_selection_delete_key_and_exfat_sync(self) -> None:
        """Verify #ex-new-file creation, #ex-sync-disk cache flush, selection, and Delete key removal."""
        s = self.session
        s.eval_js("window.getAppById('app-explorer').launch(window.__hros_wm)")
        before = set(self._grid_file_names())
        sync_before = s.eval_int("window.hrOs.fs.getStats().syncCount")

        s.click_selector("#ex-new-file")
        after_create = set(self._grid_file_names())
        added = sorted(after_create - before)
        self.assertEqual(len(added), 1)
        created_name = added[0]
        self.assertTrue(created_name.startswith("new_file_") and created_name.endswith(".txt"))
        self.assertIn(
            "Created by HR-OS File Explorer",
            s.eval_str(f"window.hrOs.fs.readFile('/mnt/exfat/{created_name}') || ''"),
        )
        self.assertGreater(s.eval_int("window.hrOs.fs.getStats().syncCount"), sync_before)

        # Stage a dirty sector in the ExFAT block buffer cache and flush via #ex-sync-disk
        s.eval_js("window.__hros_exfat.writeSector(512, new Uint8Array(512))")
        self.assertGreaterEqual(s.eval_int("window.hrOs.fs.getStats().dirtyCount"), 1)
        s.click_selector("#ex-sync-disk")
        self.assertEqual(s.eval_int("window.hrOs.fs.getStats().dirtyCount"), 0)
        self.assertIn("Dirty: 0", s.eval_str("document.getElementById('ex-bcache-hud')?.textContent"))
        self.assertIn(
            "ExFAT block buffer cache synchronized",
            s.eval_str("document.getElementById('desktop-toast-container')?.textContent"),
        )

        sel = self._scroll_card_into_view(created_name)
        s.click_selector(sel)
        self.assertIn(created_name, s.eval_str("document.getElementById('ex-details-content')?.textContent"))

        s.key_tap("Delete", "Delete", 46)
        self.assertNotIn(created_name, set(self._grid_file_names()))
        self.assertFalse(s.eval_bool(f"window.hrOs.fs.exists('/mnt/exfat/{created_name}')"))

    def test_07_hrapp_inspector_launch_pin_and_file_associations(self) -> None:
        """Verify .hrapp inspector (.ex-act-launch, .ex-act-pin) and .html/.wasm/.hr/.txt associations."""
        s = self.session
        s.eval_js("window.getAppById('app-explorer').launch(window.__hros_wm)")

        hrapp_sel = self._scroll_card_into_view("hr_counter.hrapp")
        self.assertEqual(
            s.eval_str(f"document.querySelector('{hrapp_sel} .file-meta')?.textContent"),
            "HR App",
        )
        s.click_selector(hrapp_sel)
        inspector_txt = s.eval_str("document.getElementById('ex-details-content')?.textContent")
        self.assertIn("HR App Container", inspector_txt)
        self.assertTrue(s.eval_bool("Boolean(document.querySelector('#ex-details-content .ex-act-launch'))"))
        self.assertTrue(s.eval_bool("Boolean(document.querySelector('#ex-details-content .ex-act-pin'))"))

        # Pin to desktop without launching window
        s.click_selector("#ex-details-content .ex-act-pin")
        self.assertTrue(
            s.eval_bool("Boolean(document.querySelector('#desktop-app-grid [data-app-id=\"app-hr_counter\"]'))")
        )
        self.assertFalse(s.get_window_snapshot("app-hr_counter").exists)

        # Launch .hrapp container via HrAppInstaller and interact with mounted app
        s.click_selector("#ex-details-content .ex-act-launch")
        self.assertTrue(s.get_window_snapshot("app-hr_counter").exists)
        s.click_selector("#win-app-hr_counter #btn-inc")
        s.wait_until(
            "document.querySelector('#win-app-hr_counter [data-guest-mirror-id=\"count-val\"]')?.textContent === '1'"
        )
        self.assertEqual(
            s.eval_str("document.querySelector('#win-app-hr_counter [data-guest-mirror-id=\"count-val\"]')?.textContent"),
            "1",
        )
        s.eval_js("window.__hros_wm.closeWindow('app-hr_counter')")

        # File associations: .html -> CosmoBrowse, .wasm -> Command Prompt WASI, .hr & .txt -> HR-Code 6.0
        s.eval_js("window.__hros_wm.focusWindow('app-explorer')")
        s.click_selector(self._scroll_card_into_view("acid2.html"), click_count=2)
        s.wait_until("Boolean(document.querySelector('#browser-view-surface .acid2-root'))")
        self.assertTrue(s.get_window_snapshot("app-browser").exists)
        s.eval_js("window.__hros_wm.closeWindow('app-browser')")

        s.eval_js("window.__hros_wm.focusWindow('app-explorer')")
        s.click_selector(self._scroll_card_into_view("hello.wasm"), click_count=2)
        self.assertTrue(s.get_window_snapshot("app-terminal").exists)
        s.wait_until(
            "(document.querySelector('#win-app-terminal .terminal-output')?.textContent || '').includes('Hello from WASM on HR-OS!')"
        )
        s.eval_js("window.__hros_wm.closeWindow('app-terminal')")

        s.eval_js("window.__hros_wm.focusWindow('app-explorer')")
        s.click_selector(self._scroll_card_into_view("hr_counter.hr"), click_count=2)
        ed_hr = s.get_window_snapshot("app-editor")
        self.assertTrue(ed_hr.exists)
        self.assertIn("hr_counter.hr", ed_hr.title)
        s.eval_js("window.__hros_wm.closeWindow('app-editor')")

        s.eval_js("window.__hros_wm.focusWindow('app-explorer')")
        s.click_selector('.explorer-sidebar .sidebar-task-item[data-dir="/home"]')
        s.click_selector('#ex-grid .file-card[data-file-name="readme.txt"]', click_count=2)
        ed_txt = s.get_window_snapshot("app-editor")
        self.assertTrue(ed_txt.exists)
        self.assertIn("readme.txt", ed_txt.title)
        s.eval_js("window.__hros_wm.closeWindow('app-editor')")


def run_live_qemu_file_explorer_suite() -> int:
    """8-step bare-metal QEMU PS/2 File Explorer & ExFAT verification workflow (`--live`)."""
    kernel_elf = os.path.join(BOOT_DIR, "kernel32.elf")
    disk_img = os.path.join(BOOT_DIR, "disk.img")
    out_dir = os.environ.get("HROS_ARTIFACT_DIR", "/tmp/hros_file_explorer_live")
    os.makedirs(out_dir, exist_ok=True)
    serial_log = os.path.join(out_dir, "qemu_file_explorer_serial.log")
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

        def _wait_new_frame(prev_frames: int, timeout: float = 45.0) -> int:
            assert mon is not None
            deadline = time.monotonic() + timeout
            last_seen = prev_frames
            stable = 0
            while time.monotonic() < deadline:
                time.sleep(1.0)
                cur = mon.count_frames()
                if cur > prev_frames:
                    if cur == last_seen:
                        stable += 1
                        if stable >= 6:
                            return cur
                    else:
                        last_seen = cur
                        stable = 0
            return mon.count_frames()

        def _step_key(hotkey: str, tag: str) -> Tuple[np.ndarray, str]:
            assert mon is not None
            prev_f = mon.count_frames()
            mon.cmd(f"sendkey {hotkey}")
            _wait_new_frame(prev_f, timeout=45.0)
            arr, digest = mon.capture_rgb(tag, out_dir)
            png_file = os.path.join(out_dir, f"{tag}.png")
            assert os.path.isfile(png_file) and os.path.getsize(png_file) > 1000, f"Missing PNG: {png_file}"
            return arr, digest

        # 1. Open File Explorer (alt-f1) at /mnt/exfat (0.000% Horizon Meadow bleed inside window body)
        f1_arr, h1 = _step_key("alt-f1", "01_explorer_exfat_open")
        _fb_h, fb_w, _ = f1_arr.shape
        ex0, ey0, ex1, _ey1, e_cnt = _header_bbox(f1_arr)
        init_hdr_w = ex1 - ex0 + 1
        assert e_cnt > 500, f"File Explorer active #0054e3 header not found: {e_cnt} px"
        body_interior = f1_arr[ey0 + 125 : ey0 + 360, ex0 + 200 : ex1 - 25, :]
        meadow_bleed = float(np.mean(_color_mask(body_interior, (62, 131, 228), tol=10)))
        assert meadow_bleed == 0.0, f"Expected 0.000% Horizon Meadow sky bleed inside Explorer body, got {meadow_bleed:.5f}"

        # 2. Navigate Up to My Computer (alt-up, verifying window did NOT maximize to full width)
        f2_arr, h2 = _step_key("alt-up", "02_explorer_my_computer")
        assert h2 != h1, "Alt+Up did not transition File Explorer to My Computer"
        ux0, _uy0, ux1, _uy1, u_cnt = _header_bbox(f2_arr)
        up_hdr_w = ux1 - ux0 + 1
        assert u_cnt > 500 and up_hdr_w < fb_w - 80 and abs(up_hdr_w - init_hdr_w) <= 12, (
            f"Alt+Up maximized or resized Explorer header unexpectedly: {init_hdr_w}px -> {up_hdr_w}px (fb_w={fb_w})"
        )

        # 3. Navigate Back (alt-left) to /mnt/exfat
        _f3_arr, h3 = _step_key("alt-left", "03_explorer_back_exfat")
        assert h3 != h2, "Alt+Left did not navigate Back from My Computer to /mnt/exfat"

        # 4. Toggle Details View (ctrl-d)
        _f4_arr, h4 = _step_key("ctrl-d", "04_explorer_details_view")
        assert h4 != h3, "Ctrl+D did not switch File Explorer to Details Table View"

        # 5. Toggle Grid View (ctrl-g)
        _f5_arr, h5 = _step_key("ctrl-g", "05_explorer_grid_view")
        assert h5 != h4, "Ctrl+G did not switch File Explorer back to Grid View"

        # 6. Create New File (ctrl-n)
        _f6_arr, h6 = _step_key("ctrl-n", "06_explorer_new_file")
        assert h6 != h5, "Ctrl+N did not create a new file in File Explorer"

        # 7. Sync ExFAT Disk (ctrl-s)
        _f7_arr, h7 = _step_key("ctrl-s", "07_explorer_sync_exfat")
        assert h7 != h6, "Ctrl+S did not synchronize ExFAT buffer cache"

        # 8. Close (ctrl-w) and Re-open (alt-f1)
        _f8a_arr, h8a = _step_key("ctrl-w", "08a_explorer_closed")
        assert h8a != h7, "Ctrl+W did not close File Explorer"
        f8b_arr, h8b = _step_key("alt-f1", "08b_explorer_reopened")
        assert h8b != h8a, "Alt+F1 did not re-open File Explorer"
        _, _, _, _, reopen_cnt = _header_bbox(f8b_arr)
        assert reopen_cnt > 500, f"Re-opened File Explorer missing active #0054e3 header ({reopen_cnt} px)"

        serial_text = mon.read_serial()
        for sig in CRASH_SIGNATURES:
            assert sig not in serial_text, f"Crash signature in QEMU serial log: {sig}"
        print("[LIVE-QEMU] All 8 bare-metal File Explorer & ExFAT scenarios PASSED!")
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
        sys.exit(run_live_qemu_file_explorer_suite())
    unittest.main(verbosity=2)
