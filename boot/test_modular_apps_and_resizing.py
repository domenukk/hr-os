#!/usr/bin/env python3
"""
Real Headless Chrome CDP E2E Suite: Modular Architecture, 8-Direction Resize,
Viewport Snapping, & All 19 Native Desktop Apps Open->Interact->Close->Re-Open
==============================================================================
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import subprocess
import unittest

BOOT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BOOT_DIR)
WEB_SHELL_DIR = os.path.join(BOOT_DIR, "web_shell")
for _p in (PROJECT_ROOT, BOOT_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ui_test_framework.chrome_cdp import (
    HeadlessDesktopSession,
    MOD_ALT,
    MOD_SHIFT,
)

ALL_19_APP_IDS: tuple[str, ...] = (
    "app-browser",
    "app-explorer",
    "app-terminal",
    "app-editor",
    "app-calculator",
    "app-taskmgr",
    "app-diagnostics",
    "app-wasm",
    "app-weather",
    "app-display-props",
    "app-help",
    "app-rdp",
    "app-minesweeper",
    "app-paint",
    "app-run",
    "app-turnoff",
    "app-datetime",
    "app-volume",
    "app-network",
    "app-programs",
    "app-doom",
)


class TestModularAppsAndResizingCdp(unittest.TestCase):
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

    def tearDown(self) -> None:
        self.session.assert_clean_diagnostics()

    def test_01_modular_file_structure_exists(self) -> None:
        """Verify codebase is decoupled into clean, dedicated modules."""
        expected_modules = (
            "core/types.ts",
            "core/vfs.ts",
            "core/audio.ts",
            "core/window_gestures.ts",
            "core/text_selection.ts",
            "core/text_context_menu.ts",
            "core/responsive_layout.ts",
            "core/window_manager.ts",
            "core/hr_guest_api.ts",
            "core/hr_form_file.ts",
            "ui/icons.ts",
            "ui/vs6_icons.ts",
            "ui/dock.ts",
            "ui/taskbar.ts",
            "apps/browser_offline_game.ts",
            "apps/browser_chrome.ts",
            "apps/browser.ts",
            "apps/explorer.ts",
            "apps/terminal.ts",
            "apps/editor_hr_smart_edit.ts",
            "apps/editor_chrome.ts",
            "apps/editor_autocomplete.ts",
            "apps/editor_designer.ts",
            "apps/editor_disk_dialog.ts",
            "apps/editor_new_project.ts",
            "apps/editor_menus.ts",
            "apps/editor.ts",
            "apps/calculator.ts",
            "apps/taskmgr.ts",
            "apps/diagnostics.ts",
            "apps/wasm_runner.ts",
            "apps/weather.ts",
            "apps/display_props.ts",
            "apps/help.ts",
            "apps/rdp.ts",
            "apps/minesweeper.ts",
            "apps/paint.ts",
            "apps/run_dialog.ts",
            "apps/turn_off.ts",
            "apps/datetime_props.ts",
            "apps/volume_popup.ts",
            "apps/network_status.ts",
            "apps/programs_manager.ts",
            "apps/doom_sfx.ts",
            "apps/doom_hud.ts",
            "apps/doom.ts",
            "apps/registry.ts",
            "build.py",
        )
        for rel_path in expected_modules:
            full_path = os.path.join(WEB_SHELL_DIR, rel_path)
            self.assertTrue(os.path.isfile(full_path), f"Missing modular file: {rel_path}")

    def test_02_all_8_resize_handles_and_west_north_clamping(self) -> None:
        """Verify real CDP mouse drag across all 8 resize handles plus West/North clamping."""
        s = self.session
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-terminal').launch(wm);
                const w = wm.getWindow('app-terminal');
                w.x = 220; w.y = 140; w.width = 420; w.height = 300;
                w.element.style.left = '220px'; w.element.style.top = '140px';
                w.element.style.width = '420px'; w.element.style.height = '300px';
            })()"""
        )

        # (dir, dx, dy, exp_left, exp_top, exp_width, exp_height)
        resize_steps = (
            ("e", 60, 0, 220.0, 140.0, 480.0, 300.0),
            ("s", 0, 50, 220.0, 140.0, 480.0, 350.0),
            ("w", -40, 0, 180.0, 140.0, 520.0, 350.0),
            ("n", 0, -35, 180.0, 105.0, 520.0, 385.0),
            ("se", 30, 25, 180.0, 105.0, 550.0, 410.0),
            ("nw", -20, -15, 160.0, 90.0, 570.0, 425.0),
            ("ne", 25, -20, 160.0, 70.0, 595.0, 445.0),
            ("sw", -30, 20, 130.0, 70.0, 625.0, 465.0),
        )
        for dir_name, dx, dy, exp_l, exp_t, exp_w, exp_h in resize_steps:
            hr = s.get_rect(f'#win-app-terminal .window-resize-handle[data-dir="{dir_name}"]')
            s.mouse_drag(hr.center_x, hr.center_y, hr.center_x + dx, hr.center_y + dy, steps=3)
            snap = s.get_window_snapshot("app-terminal")
            self.assertAlmostEqual(snap.left, exp_l, delta=1.0, msg=f"dir={dir_name} left")
            self.assertAlmostEqual(snap.top, exp_t, delta=1.0, msg=f"dir={dir_name} top")
            self.assertAlmostEqual(snap.width, exp_w, delta=1.0, msg=f"dir={dir_name} width")
            self.assertAlmostEqual(snap.height, exp_h, delta=1.0, msg=f"dir={dir_name} height")

        # Fast West drag (+220px rightward on 300px window) clamps smoothly to width == 180
        s.eval_js(
            """(() => {
                const w = window.__hros_wm.getWindow('app-terminal');
                w.x = 200; w.y = 150; w.width = 300; w.height = 240;
                w.element.style.left = '200px'; w.element.style.top = '150px';
                w.element.style.width = '300px'; w.element.style.height = '240px';
            })()"""
        )
        hw = s.get_rect('#win-app-terminal .window-resize-handle[data-dir="w"]')
        s.mouse_drag(hw.center_x, hw.center_y, hw.center_x + 220, hw.center_y, steps=3)
        west_clamped = s.get_window_snapshot("app-terminal")
        self.assertEqual(west_clamped.width, 180.0)
        self.assertEqual(west_clamped.left, 320.0)

        # Fast North drag (-300px upward) clamps rect.top >= 0 (titlebar NEVER off-screen!)
        s.eval_js(
            """(() => {
                const w = window.__hros_wm.getWindow('app-terminal');
                w.x = 200; w.y = 120; w.width = 300; w.height = 220;
                w.element.style.left = '200px'; w.element.style.top = '120px';
                w.element.style.width = '300px'; w.element.style.height = '220px';
            })()"""
        )
        hn = s.get_rect('#win-app-terminal .window-resize-handle[data-dir="n"]')
        s.mouse_drag(hn.center_x, hn.center_y, hn.center_x, hn.center_y - 300, steps=3)
        north_top_clamp = s.get_window_snapshot("app-terminal")
        self.assertEqual(north_top_clamp.top, 0.0)
        self.assertEqual(north_top_clamp.height, 340.0)

        # Fast North drag (+300px downward) clamps height >= 100 and anchors bottom edge at 340
        hn2 = s.get_rect('#win-app-terminal .window-resize-handle[data-dir="n"]')
        s.mouse_drag(hn2.center_x, hn2.center_y, hn2.center_x, hn2.center_y + 300, steps=3)
        north_min_h = s.get_window_snapshot("app-terminal")
        self.assertEqual(north_min_h.height, 100.0)
        self.assertEqual(north_min_h.top, 240.0)

    def test_03_viewport_snapping_tearoff_threshold_rightclick_and_alt_shift_resize(self) -> None:
        """Verify Alt+Left/Right snapping, <4px vs >=4px titlebar tear-off, right-click immunity, & Alt+Shift+Arrow."""
        s = self.session
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-terminal').launch(wm);
                const w = wm.getWindow('app-terminal');
                w.x = 160; w.y = 90; w.width = 480; w.height = 320;
                w.element.style.left = '160px'; w.element.style.top = '90px';
                w.element.style.width = '480px'; w.element.style.height = '320px';
            })()"""
        )

        # Alt+ArrowLeft -> Snap Left on 1024x768 (30px taskbar -> height = 738)
        s.key_tap("ArrowLeft", "ArrowLeft", 37, modifiers=MOD_ALT)
        snap_l = s.get_window_snapshot("app-terminal")
        self.assertTrue(snap_l.is_snapped)
        self.assertTrue(snap_l.has_snap_class)
        self.assertEqual((snap_l.left, snap_l.top, snap_l.width, snap_l.height), (84.0, 0.0, 462.0, 738.0))

        # Alt+ArrowRight -> Snap Right on 1024x768 (30px taskbar -> height = 738)
        s.key_tap("ArrowRight", "ArrowRight", 39, modifiers=MOD_ALT)
        snap_r = s.get_window_snapshot("app-terminal")
        self.assertTrue(snap_r.is_snapped)
        self.assertEqual((snap_r.left, snap_r.top, snap_r.width, snap_r.height), (554.0, 0.0, 462.0, 738.0))

        # Right-click on snapped titlebar must NOT unsnap
        hdr = s.get_rect("#win-app-terminal .window-drag-region")
        s.mouse_click(hdr.center_x, hdr.center_y, button="right")
        self.assertTrue(s.get_window_snapshot("app-terminal").is_snapped)
        s.key_tap("Escape", "Escape", 27)

        # Sub-threshold drag (< 4px: hypot(2, 2) = 2.83 < 4) keeps window snapped
        s.mouse_drag(hdr.center_x, hdr.center_y, hdr.center_x + 2, hdr.center_y + 2, steps=2)
        still_snapped = s.get_window_snapshot("app-terminal")
        self.assertTrue(still_snapped.is_snapped)
        self.assertEqual(still_snapped.left, 554.0)
        self.assertEqual(still_snapped.width, 462.0)

        # Tear-off drag (>= 4px) unsnaps proportionally under cursor and restores 480x320
        target_x = hdr.center_x - 140.0
        target_y = hdr.center_y + 65.0
        s.mouse_drag(hdr.center_x, hdr.center_y, target_x, target_y, steps=4)
        torn_off = s.get_window_snapshot("app-terminal")
        self.assertFalse(torn_off.is_snapped)
        self.assertFalse(torn_off.has_snap_class)
        self.assertEqual((torn_off.width, torn_off.height), (480.0, 320.0))
        self.assertLessEqual(torn_off.left, target_x)
        self.assertGreaterEqual(torn_off.left + torn_off.width, target_x)

        # Alt+Shift+Arrow +/-30px keyboard resize clears .maximized / .snapped
        s.key_tap("ArrowLeft", "ArrowLeft", 37, modifiers=MOD_ALT)
        self.assertTrue(s.get_window_snapshot("app-terminal").has_snap_class)
        s.key_tap("ArrowRight", "ArrowRight", 39, modifiers=MOD_ALT | MOD_SHIFT)
        r1 = s.get_window_snapshot("app-terminal")
        self.assertFalse(r1.is_snapped)
        self.assertFalse(r1.has_snap_class)
        self.assertEqual(r1.width, 492.0)  # 462 + 30

        s.key_tap("ArrowLeft", "ArrowLeft", 37, modifiers=MOD_ALT | MOD_SHIFT)
        self.assertEqual(s.get_window_snapshot("app-terminal").width, 462.0)  # 492 - 30

        s.key_tap("ArrowUp", "ArrowUp", 38, modifiers=MOD_ALT | MOD_SHIFT)
        self.assertEqual(s.get_window_snapshot("app-terminal").height, 708.0)  # 738 - 30

        s.key_tap("ArrowDown", "ArrowDown", 40, modifiers=MOD_ALT | MOD_SHIFT)
        self.assertEqual(s.get_window_snapshot("app-terminal").height, 734.0)  # clamped to viewportH - 34

        # Also verify Alt+Shift+Arrow clears .maximized
        s.key_tap("ArrowUp", "ArrowUp", 38, modifiers=MOD_ALT)
        self.assertTrue(s.get_window_snapshot("app-terminal").has_max_class)
        s.key_tap("ArrowLeft", "ArrowLeft", 37, modifiers=MOD_ALT | MOD_SHIFT)
        after_max_resize = s.get_window_snapshot("app-terminal")
        self.assertFalse(after_max_resize.is_maximized)
        self.assertFalse(after_max_resize.has_max_class)

    def test_04_all_19_registered_apps_metadata_and_launchability(self) -> None:
        """Verify all 19 registered apps exist in window.APPS with valid launch callbacks."""
        registered = self.session.eval_js(
            "window.APPS.map(a => ({ id: a.id, name: a.name, hasLaunch: typeof a.launch === 'function' }))"
        )
        self.assertIsInstance(registered, list)
        assert isinstance(registered, list)
        ids = [str(item.get("id")) for item in registered if isinstance(item, dict)]
        self.assertEqual(tuple(ids), ALL_19_APP_IDS)
        for item in registered:
            assert isinstance(item, dict)
            self.assertTrue(item.get("name"))
            self.assertTrue(item.get("hasLaunch"))

    def test_05_full_19_app_open_interact_close_reopen_interact_lifecycle(self) -> None:
        """Verify Open -> Interact -> Close -> Re-Open -> Interact across ALL 19 native apps."""
        s = self.session
        base = s.base_url

        def launch(app_id: str) -> None:
            s.eval_js(f"window.getAppById('{app_id}').launch(window.__hros_wm)")

        def close(app_id: str) -> None:
            s.eval_js(f"window.__hros_wm.closeWindow('{app_id}')")
            self.assertFalse(s.get_window_snapshot(app_id).exists)

        # 1. app-browser
        launch("app-browser")
        s.click_selector("#browser-add-tab-btn")
        self.assertGreaterEqual(s.eval_int("document.querySelectorAll('#win-app-browser .b-tab').length"), 2)
        s.wait_until("(document.getElementById('bnav-status-text')?.textContent || '') !== 'Opening page...'")
        s.eval_js(f"document.getElementById('bnav-url').value = '{base}/acid2.html'")
        s.click_selector("#bnav-go")
        s.wait_until("Boolean(document.querySelector('#browser-view-surface .acid2-root'))")
        close("app-browser")
        launch("app-browser")
        s.click_selector("#browser-add-tab-btn")
        s.wait_until("(document.getElementById('bnav-status-text')?.textContent || '') !== 'Opening page...'")
        s.eval_js(f"document.getElementById('bnav-url').value = '{base}/tools.html'")
        s.click_selector("#bnav-go")
        s.wait_until("(document.getElementById('browser-view-surface')?.textContent || '').length > 40")
        close("app-browser")

        # 2. app-explorer
        launch("app-explorer")
        self.assertGreaterEqual(s.eval_int("document.querySelectorAll('#ex-grid .file-card').length"), 15)
        s.click_selector("#ex-toggle-grid")
        self.assertGreaterEqual(s.eval_int("document.querySelectorAll('#ex-grid table .ex-detail-row').length"), 15)
        close("app-explorer")
        launch("app-explorer")
        s.click_selector("#ex-up")
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "My Computer")
        s.click_selector('#ex-grid [data-dir="/mnt/exfat"]')
        self.assertEqual(s.eval_str("document.getElementById('ex-path')?.textContent"), "C:\\")
        close("app-explorer")

        # 3. app-terminal (fresh session banner & pipe `echo hi | cat` on both opens)
        launch("app-terminal")
        self.assertIn("HR-OS [Version 0.1.0]", s.eval_str("document.querySelector('#win-app-terminal .terminal-output')?.textContent"))
        s.click_selector("#win-app-terminal .term-input")
        s.type_text("echo hi | cat\n")
        self.assertIn("hi", s.eval_str("document.querySelector('#win-app-terminal .terminal-output')?.textContent"))
        close("app-terminal")
        launch("app-terminal")
        out_2nd = s.eval_str("document.querySelector('#win-app-terminal .terminal-output')?.textContent")
        self.assertIn("HR-OS [Version 0.1.0]", out_2nd)
        self.assertNotIn("echo hi | cat", out_2nd)
        s.click_selector("#win-app-terminal .term-input")
        s.type_text("echo hi | cat\n")
        self.assertIn("hi", s.eval_str("document.querySelector('#win-app-terminal .terminal-output')?.textContent"))
        close("app-terminal")

        # 4. app-editor (ArrowDown + F9 + menu outside-click dismiss on BOTH 1st & 2nd open)
        for cycle in (1, 2):
            launch("app-editor")
            s.click_selector('#ed-syntax-view .ed-code-row[data-line="1"]')
            start_pos = s.eval_str("document.getElementById('ed-pos-info')?.textContent")
            start_ln = int(start_pos.split(",")[0].replace("Ln", "").strip())
            s.key_tap("ArrowDown", "ArrowDown", 40)
            after_pos = s.eval_str("document.getElementById('ed-pos-info')?.textContent")
            after_ln = int(after_pos.split(",")[0].replace("Ln", "").strip())
            self.assertEqual(after_ln, start_ln + 1, f"Editor ArrowDown cycle {cycle}")
            bkpt_before = s.eval_int("window.HR_DEBUG_ENGINE.getBreakpoints().length")
            s.key_tap("F9", "F9", 120)
            bkpt_after = s.eval_int("window.HR_DEBUG_ENGINE.getBreakpoints().length")
            self.assertNotEqual(bkpt_after, bkpt_before, f"Editor F9 cycle {cycle}")
            if bkpt_after > bkpt_before:
                s.key_tap("F9", "F9", 120)
            s.click_selector('#win-app-editor [data-ed-menu="file"]')
            self.assertEqual(s.eval_str("document.getElementById('ed-menubar-dropdown')?.style.display"), "block")
            s.click_selector("#ed-syntax-view", offset_x=220.0, offset_y=90.0)
            self.assertEqual(s.eval_str("document.getElementById('ed-menubar-dropdown')?.style.display"), "none")
            close("app-editor")

        # 5. app-calculator ('7' -> close -> reopen -> '7' == '7.' and Sci -> close -> reopen == 264x284 standard)
        launch("app-calculator")
        s.key_tap("7", "Digit7", 55, text="7")
        self.assertEqual(s.eval_str("document.getElementById('calc-display')?.textContent"), "7.")
        s.click_selector("#calc-mode-sci")
        self.assertEqual(
            s.eval_str("document.querySelector('#win-app-calculator .calc-container')?.getAttribute('data-calc-mode')"),
            "scientific",
        )
        close("app-calculator")
        launch("app-calculator")
        calc_snap = s.get_window_snapshot("app-calculator")
        self.assertEqual((calc_snap.width, calc_snap.height), (264.0, 284.0))
        calc_meta = s.eval_dict(
            """(() => {
                const c = document.querySelector('#win-app-calculator .calc-container');
                return {
                    mode: c ? c.getAttribute('data-calc-mode') : '',
                    disp: document.getElementById('calc-display')?.textContent || '',
                    overflowX: c ? (c.scrollWidth - c.clientWidth) : 999,
                    overflowY: c ? (c.scrollHeight - c.clientHeight) : 999
                };
            })()"""
        )
        self.assertEqual(calc_meta["mode"], "standard")
        self.assertEqual(calc_meta["disp"], "0.")
        self.assertLessEqual(float(calc_meta["overflowX"]), 2.0)
        self.assertLessEqual(float(calc_meta["overflowY"]), 2.0)
        s.key_tap("7", "Digit7", 55, text="7")
        self.assertEqual(s.eval_str("document.getElementById('calc-display')?.textContent"), "7.")
        close("app-calculator")

        # 6. app-taskmgr
        for _ in (1, 2):
            launch("app-taskmgr")
            self.assertGreaterEqual(s.eval_int("document.querySelectorAll('#tm-process-rows .tm-proc-row').length"), 3)
            s.click_selector('#win-app-taskmgr [data-tm-menu="view"]')
            self.assertTrue(s.eval_bool("Boolean(document.getElementById('tm-menubar-dropdown'))"))
            s.click_selector("#tm-menubar-dropdown .tm-menu-action-row")
            close("app-taskmgr")

        # 7. app-diagnostics
        launch("app-diagnostics")
        s.click_selector('#win-app-diagnostics .diag-tab-btn[data-tab="hardware"]')
        s.click_selector('#win-app-diagnostics .res-pill[data-w="1024"]')
        self.assertIn("1024x768", s.eval_str("document.getElementById('diag-active-mode')?.textContent"))
        close("app-diagnostics")
        launch("app-diagnostics")
        s.click_selector('#win-app-diagnostics .diag-tab-btn[data-tab="network"]')
        self.assertEqual(s.eval_str("document.getElementById('pane-network')?.style.display"), "flex")
        s.click_selector("#diag-btn-apply")
        close("app-diagnostics")

        # 8. app-wasm (real WASI & WASM execution)
        launch("app-wasm")
        s.click_selector("#wasm-run-btn")
        s.wait_until("(document.getElementById('wasm-out')?.textContent || '').includes('Hello from WASM on HR-OS!')")
        self.assertIn("proc_exit(0)", s.eval_str("document.getElementById('wasm-out')?.textContent"))
        close("app-wasm")
        launch("app-wasm")
        s.eval_js(
            """(() => {
                const sel = document.getElementById('wasm-module-select');
                sel.value = 'hr_form1_live';
                sel.onchange(new Event('change'));
            })()"""
        )
        s.click_selector("#wasm-run-btn")
        s.wait_until("(document.getElementById('wasm-out')?.textContent || '').includes('CommandInc_Click(1) => 42')")
        close("app-wasm")

        # 9. app-weather
        launch("app-weather")
        u0 = s.eval_str("document.getElementById('wx-toggle-unit')?.textContent").strip()
        s.click_selector("#wx-toggle-unit")
        u1 = s.eval_str("document.getElementById('wx-toggle-unit')?.textContent").strip()
        self.assertNotEqual(u0, u1)
        close("app-weather")
        launch("app-weather")
        s.click_selector('#win-app-weather .wx-tab[data-idx="1"]')
        self.assertTrue(s.eval_bool("document.querySelector('#win-app-weather .wx-tab[data-idx=\"1\"]').classList.contains('active')"))
        close("app-weather")

        # 10. app-display-props
        launch("app-display-props")
        s.click_selector("#dp-tab-settings")
        self.assertIn("pixels", s.eval_str("document.getElementById('dp-res-text')?.textContent"))
        close("app-display-props")
        launch("app-display-props")
        s.click_selector("#dp-tab-desktop")
        s.click_selector('#win-app-display-props .dp-wp-item[data-idx="1"]')
        close("app-display-props")

        # 11. app-help (XSS-safe search escaping + article navigation)
        launch("app-help")
        s.click_selector("#help-search-input")
        s.eval_js("document.getElementById('help-search-input').value = '<img src=x onerror=\"window.__help_xss=1\">'")
        s.click_selector("#help-search-btn")
        self.assertTrue(s.eval_bool("window.__help_xss === undefined"))
        self.assertEqual(s.eval_int("document.querySelectorAll('#help-content-body img').length"), 0)
        self.assertIn('<img src=x onerror="window.__help_xss=1">', s.eval_str("document.getElementById('help-content-body')?.textContent"))
        close("app-help")
        launch("app-help")
        s.click_selector('#win-app-help .help-topic-link[data-art="networking"]')
        self.assertTrue(s.eval_bool("Boolean(document.querySelector('#help-content-body h2'))"))
        close("app-help")

        # 12. app-rdp
        launch("app-rdp")
        s.click_selector("#rdp-options-btn")
        self.assertTrue(s.eval_bool("Boolean(document.getElementById('rdp-user-input'))"))
        s.click_selector("#rdp-connect-btn")
        self.assertIn("[RDP-SESSION]", s.eval_str("document.querySelector('#win-app-rdp .window-body')?.textContent"))
        close("app-rdp")
        launch("app-rdp")
        s.click_selector("#rdp-dropdown-btn")
        self.assertEqual(s.eval_str("document.getElementById('rdp-target-input')?.value"), "10.0.2.15")
        s.click_selector("#rdp-connect-btn")
        self.assertIn("10.0.2.15:3389", s.eval_str("document.querySelector('#win-app-rdp .window-body')?.textContent"))
        close("app-rdp")

        # 13. app-minesweeper (F2 reset & Best Times modal cleanup on close)
        launch("app-minesweeper")
        s.click_selector("#win-app-minesweeper td")
        s.key_tap("F2", "F2", 113)
        self.assertEqual(
            s.eval_int(
                "Array.from(document.querySelectorAll('#win-app-minesweeper td')).filter(td => td.style.borderWidth === '1px').length"
            ),
            0,
        )
        s.click_selector("#mine-menu-game")
        s.click_selector("#mine-act-scores")
        self.assertTrue(s.eval_bool("Boolean(document.getElementById('mine-best-times-modal'))"))
        close("app-minesweeper")
        self.assertFalse(s.eval_bool("Boolean(document.getElementById('mine-best-times-modal'))"))
        launch("app-minesweeper")
        s.click_selector("#win-app-minesweeper td")
        s.key_tap("F2", "F2", 113)
        self.assertEqual(
            s.eval_int(
                "Array.from(document.querySelectorAll('#win-app-minesweeper td')).filter(td => td.style.borderWidth === '1px').length"
            ),
            0,
        )
        close("app-minesweeper")

        # 14. app-paint (real CDP canvas stroke on both opens)
        for _ in (1, 2):
            launch("app-paint")
            before_url = s.eval_str("document.getElementById('paint-canvas').toDataURL()")
            cv = s.get_rect("#paint-canvas")
            s.mouse_drag(cv.left + 40, cv.top + 40, cv.left + 150, cv.top + 110, steps=4)
            after_url = s.eval_str("document.getElementById('paint-canvas').toDataURL()")
            self.assertNotEqual(before_url, after_url)
            close("app-paint")

        # 15. app-run ('winver' -> close -> reopen -> 'cmd' == 'cmd')
        launch("app-run")
        s.type_text("winver")
        self.assertEqual(s.eval_str("document.getElementById('run-dialog-input')?.value"), "winver")
        close("app-run")
        launch("app-run")
        s.type_text("cmd")
        self.assertEqual(s.eval_str("document.getElementById('run-dialog-input')?.value"), "cmd")
        s.key_tap("Enter", "Enter", 13)
        self.assertFalse(s.get_window_snapshot("app-run").exists)
        self.assertTrue(s.get_window_snapshot("app-terminal").exists)
        close("app-terminal")

        # 16. app-turnoff
        launch("app-turnoff")
        self.assertEqual(s.eval_str("document.getElementById('xp-turnoff-overlay')?.style.display"), "flex")
        s.click_selector("#btn-power-cancel")
        self.assertEqual(s.eval_str("document.getElementById('xp-turnoff-overlay')?.style.display"), "none")
        launch("app-turnoff")
        self.assertEqual(s.eval_str("document.getElementById('xp-turnoff-overlay')?.style.display"), "flex")
        s.key_tap("Escape", "Escape", 27)
        self.assertEqual(s.eval_str("document.getElementById('xp-turnoff-overlay')?.style.display"), "none")

        # 17. app-datetime
        launch("app-datetime")
        self.assertTrue(s.eval_bool("Boolean(document.getElementById('dt-analog-clock'))"))
        s.click_selector("#dt-today-btn")
        close("app-datetime")
        launch("app-datetime")
        s.click_selector("#dt-tab-btn-internet")
        s.click_selector("#dt-ntp-update-btn")
        self.assertIn("Synchronized with", s.eval_str("document.getElementById('dt-ntp-status-msg')?.textContent"))
        close("app-datetime")

        # 18. app-volume
        launch("app-volume")
        s.click_selector("#vol-master-mute")
        self.assertIn("Muted", s.eval_str("document.getElementById('vol-status-label')?.textContent"))
        s.click_selector("#vol-master-mute")
        close("app-volume")
        launch("app-volume")
        s.click_selector("#vol-test-ding")
        self.assertIn("Played Chime Ding", s.eval_str("document.getElementById('vol-status-label')?.textContent"))
        close("app-volume")

        # 19. app-network (Details modal cleanup on close & adapter enable/disable on 2nd open)
        launch("app-network")
        s.click_selector("#tab-btn-support")
        s.click_selector("#net-btn-details")
        self.assertTrue(s.eval_bool("Boolean(document.getElementById('net-details-dialog'))"))
        close("app-network")
        self.assertFalse(s.eval_bool("Boolean(document.getElementById('net-details-dialog'))"))
        launch("app-network")
        s.click_selector("#net-btn-disable")
        self.assertIn("Disconnected", s.eval_str("document.getElementById('net-tab-body')?.textContent"))
        s.click_selector("#net-btn-disable")
        self.assertIn("Connected", s.eval_str("document.getElementById('net-tab-body')?.textContent"))
        close("app-network")

    def test_06_repository_lint_hygiene_gate(self) -> None:
        """Verify scripts/lint_hygiene.py passes across the entire repository."""
        hygiene_script = os.path.join(PROJECT_ROOT, "scripts", "lint_hygiene.py")
        self.assertTrue(os.path.isfile(hygiene_script), "scripts/lint_hygiene.py must exist")
        res = subprocess.run(
            ["python3", "-B", hygiene_script, PROJECT_ROOT],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"lint_hygiene.py failed:\n{res.stderr}\n{res.stdout}",
        )


    def test_07_crit24_live_hrapp_iframe_sandbox_and_terminal_redirection(self) -> None:
        """Verify live .hrapp runs in opaque-origin <iframe sandbox='allow-scripts'>, jails VFS, and Terminal unspaced >> works."""
        s = self.session
        isolation = s.eval_dict(
            """(async () => {
                window.__host_secret_probe = 'TOP_SECRET';
                const evilSrc = `
app evil_probe {
  name: "Evil <img src=x onerror=alert(1)>",
  subtitle: "Sub <b>bold</b>",
  width: 360,
  height: 260,
  ui: '<div id="probe-out">init</div>',
  script: \\`
    const out = document.getElementById('probe-out');
    let parentBlocked = false;
    try {
      void window.parent.document;
    } catch (e) {
      parentBlocked = true;
    }
    window.__host_secret_probe = 'CLOBBERED';
    (async () => {
      const esc = await window.hrOs.vfs.writeFile('/home/escape_probe.txt', 'pwn');
      const ok = await window.hrOs.vfs.writeFile('jailed_ok.json', '{"v":42}');
      const rd = await window.hrOs.vfs.readFile('jailed_ok.json');
      if (out) out.textContent = JSON.stringify({ parentBlocked, escOk: esc.success, ok: ok.success, rd });
    })();
  \\`
}
`;
                const comp = window.HrCompiler.compile(evilSrc);
                window.HrAppInstaller.installAndLaunch(comp.package, window.__hros_wm, true);
                for (let i = 0; i < 40; i++) {
                    const txt = document.querySelector('#win-app-evil_probe [data-guest-mirror-id="probe-out"]')?.textContent || '';
                    if (txt.startsWith('{')) break;
                    await new Promise(r => setTimeout(r, 25));
                }
                const winEl = document.getElementById('win-app-evil_probe');
                const iframe = winEl?.querySelector('iframe.hr-app-sandbox-frame');
                const mirrorTxt = document.querySelector('#win-app-evil_probe [data-guest-mirror-id="probe-out"]')?.textContent || '{}';
                const dockCard = document.querySelector('#desktop-app-grid [data-app-id="app-evil_probe"]');
                const hasInjectedImg = Boolean(dockCard?.querySelector('img'));
                const hostSecretIntact = window.__host_secret_probe === 'TOP_SECRET';
                const escapedExists = window.VFS_INSTANCE.readFile('/home/escape_probe.txt');
                const jailedContent = window.EXFAT_SERVICE.readFile('/apps/data/app-evil_probe/jailed_ok.json');
                window.__hros_wm.closeWindow('app-evil_probe');

                const badIdRes = window.HrCompiler.compile(JSON.stringify({
                    manifest: { id: 'not_prefixed_with_app', name: 'Bad' },
                    htmlTemplate: '<div>x</div>'
                }));

                // Terminal clean console (0 .term-quickbar) + unspaced > and >> redirection
                window.getAppById('app-terminal').launch(window.__hros_wm);
                const termWin = document.getElementById('win-app-terminal');
                const hasQuickbar = Boolean(termWin?.querySelector('.term-quickbar'));
                const inp = termWin?.querySelector('.term-input');
                if (inp) {
                    inp.value = 'echo line1>/home/redir_test.txt';
                    inp.onkeydown(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
                    inp.value = 'echo line2>>/home/redir_test.txt';
                    inp.onkeydown(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
                }
                const redirData = window.VFS_INSTANCE.readFile('/home/redir_test.txt') || '';
                window.__hros_wm.closeWindow('app-terminal');

                return {
                    sandboxAttr: iframe ? iframe.getAttribute('sandbox') : '',
                    mirror: JSON.parse(mirrorTxt),
                    hasInjectedImg,
                    hostSecretIntact,
                    escapedExists,
                    jailedContent,
                    badIdRejected: badIdRes.success === false,
                    hasQuickbar,
                    redirData,
                };
            })()"""
        )
        self.assertEqual(isolation["sandboxAttr"], "allow-scripts")
        mirror = isolation["mirror"]
        assert isinstance(mirror, dict)
        self.assertTrue(mirror.get("parentBlocked"))
        self.assertFalse(mirror.get("escOk"))
        self.assertTrue(mirror.get("ok"))
        self.assertEqual(mirror.get("rd"), '{"v":42}')
        self.assertFalse(isolation["hasInjectedImg"])
        self.assertTrue(isolation["hostSecretIntact"])
        self.assertIsNone(isolation["escapedExists"])
        self.assertEqual(isolation["jailedContent"], '{"v":42}')
        self.assertTrue(isolation["badIdRejected"])
        self.assertFalse(isolation["hasQuickbar"])
        self.assertEqual(isolation["redirData"], "line1\nline2\n")

    def test_08_surface_cascade_unfocused_find_and_theme_start_width_parity(self) -> None:
        """Verify cascade-order solid surfaces, unfocused Ctrl+F routing, and 0px Start-button theme jitter."""
        s = self.session
        res = s.eval_dict(
            """(() => {
                const wm = window.__hros_wm;
                // 1. Start button width & taskbar tab X parity across all 5 themes
                window.getAppById('app-browser').launch(wm);
                const startBtn = document.getElementById('start-menu-btn');
                const tabBtn = document.getElementById('tb-app-browser');
                const themes = ['cobalt-blue', 'cobalt-silver', 'cobalt-olive', 'modern-dark', 'classic-bevel'];
                const startWidths = [];
                const tabLefts = [];
                for (const t of themes) {
                    window.setTheme(t);
                    startWidths.push(Math.round(startBtn.getBoundingClientRect().width * 100) / 100);
                    tabLefts.push(Math.round(tabBtn.getBoundingClientRect().left * 100) / 100);
                }
                window.setTheme('cobalt-blue');

                // 2. Unfocused Ctrl+F Find routing in CosmoBrowse (ensure sync about:home surface)
                wm.focusWindow('app-browser');
                const bWin = document.getElementById('win-app-browser');
                const bHomeBtn = bWin.querySelector('#bnav-home');
                if (bHomeBtn) bHomeBtn.click();
                const bFindBtn = bWin.querySelector('#bnav-search');
                bFindBtn.click();
                if (document.activeElement && typeof document.activeElement.blur === 'function') {
                    document.activeElement.blur();
                }
                for (const ch of ['S', 'e', 'r', 'v', 'o', 'X', 'Backspace']) {
                    window.dispatchEvent(new KeyboardEvent('keydown', { key: ch, bubbles: true, cancelable: true }));
                }
                const bFindInput = bWin.querySelector('#browser-find-input');
                const bTypedVal = bFindInput.value;
                const bCount1 = bWin.querySelector('#browser-find-count').textContent;
                window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
                const bCount2 = bWin.querySelector('#browser-find-count').textContent;
                window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
                const bHiddenAfterEsc = bWin.querySelector('#browser-find-bar').style.display === 'none';

                // 3. Cascade-order background solidification & unfocused Ctrl+F in HR-Code 6.0
                window.getAppById('app-editor').launch(wm);
                wm.focusWindow('app-editor');
                const edWin = document.getElementById('win-app-editor');
                const deployBg = edWin.querySelector('#ed-deploy-btn').style.backgroundImage || '';
                const formBg = edWin.querySelector('#ed-view-form-btn').style.backgroundImage || '';
                edWin.querySelector('#ed-view-code-btn').click();
                const codeBg = edWin.querySelector('#ed-view-code-btn').style.backgroundImage || '';
                const expectedNavyUri = window.bgrSolidPngDataUri('#000080');
                const expectedWhiteUri = window.bgrSolidPngDataUri('#ffffff');
                const deployIsNavy = deployBg.includes(expectedNavyUri);
                const codeIsWhite = formBg.includes(expectedWhiteUri) && codeBg.includes(expectedWhiteUri);

                const textarea = edWin.querySelector('#ed-code');
                const srcBefore = textarea.value;
                edWin.querySelector('#ed-find-btn').click();
                if (document.activeElement && typeof document.activeElement.blur === 'function') {
                    document.activeElement.blur();
                }
                for (const ch of ['c', 'o', 'u', 'n', 't', 'Z', 'Backspace']) {
                    window.dispatchEvent(new KeyboardEvent('keydown', { key: ch, bubbles: true, cancelable: true }));
                }
                const edFindVal = edWin.querySelector('#ed-find-input').value;
                const edCount1 = edWin.querySelector('#ed-find-count').textContent;
                window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true }));
                const edCount2 = edWin.querySelector('#ed-find-count').textContent;
                window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
                const edHiddenAfterEsc = edWin.querySelector('#ed-find-bar').style.display === 'none';
                const srcUnchanged = textarea.value === srcBefore;
                wm.closeWindow('app-editor');

                return {
                    startWidths,
                    tabLefts,
                    bTypedVal,
                    bCount1,
                    bCount2,
                    bHiddenAfterEsc,
                    deployIsNavy,
                    codeIsWhite,
                    edFindVal,
                    edCount1,
                    edCount2,
                    edHiddenAfterEsc,
                    srcUnchanged,
                };
            })()"""
        )
        widths = res["startWidths"]
        lefts = res["tabLefts"]
        assert isinstance(widths, list) and isinstance(lefts, list)
        self.assertEqual(len(set(widths)), 1, f"Start button width jittered across themes: {widths}")
        self.assertEqual(widths[0], 84, f"Expected 84px Start button width, got {widths}")
        self.assertEqual(len(set(lefts)), 1, f"Taskbar tab left shifted across themes: {lefts}")
        self.assertEqual(res["bTypedVal"], "Servo")
        self.assertTrue(str(res["bCount1"]).startswith("1/"), f"Unexpected browser find count: {res['bCount1']}")
        self.assertNotEqual(res["bCount1"], "0 matches")
        self.assertTrue(res["bHiddenAfterEsc"])
        self.assertTrue(res["deployIsNavy"])
        self.assertTrue(res["codeIsWhite"])
        self.assertEqual(res["edFindVal"], "count")
        self.assertTrue(str(res["edCount1"]).startswith("1/"), f"Unexpected editor find count: {res['edCount1']}")
        self.assertTrue(str(res["edCount2"]).startswith("2/"), f"Expected step to match 2, got: {res['edCount2']}")
        self.assertTrue(res["edHiddenAfterEsc"])
        self.assertTrue(res["srcUnchanged"], "Unfocused Find typing must never mutate #ed-code buffer")


if __name__ == "__main__":
    unittest.main(verbosity=2)
