#!/usr/bin/env python3
"""
Real Headless Chrome CDP E2E Suite for HR-OS Window Manager & Desktop Shell
===========================================================================
Exercises live browser DOM layout, getBoundingClientRect(), getComputedStyle(),
z-index stacking, MRU focus history, CDP mouse dragging, minimize/maximize/restore,
Alt+Tab / Alt+Shift+Tab, Win+D / Win+R / Ctrl+Alt+C, Turn Off modal isolation,
desktop icon drag, rubber-band marquee, Start Menu flyouts, context menus, and themes.
"""
from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import os
import unittest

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
    MOD_SHIFT,
)

COBALT_ACTIVE_BLUE_RGB = "rgb(0, 84, 227)"
COBALT_INACTIVE_PERIWINKLE_RGB = "rgb(122, 150, 223)"


class TestWindowManagerInteractiveCdp(unittest.TestCase):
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

    def test_01_multi_window_creation_clamped_bounds_zindex_and_cobalt_colors(self) -> None:
        """Verify 4-window z-index stacking, 1024x768 spawn clamping/cascading, Cobalt colors, and click focus."""
        s = self.session
        bounds_info = s.eval_dict(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-browser').launch(wm);
                const b = wm.getWindow('app-browser');
                b.x = 80; b.y = 10; b.element.style.left = '80px'; b.element.style.top = '10px';
                window.getAppById('app-calculator').launch(wm);
                const c = wm.getWindow('app-calculator');
                c.x = 220; c.y = 90; c.element.style.left = '220px'; c.element.style.top = '90px';
                window.getAppById('app-terminal').launch(wm);
                const t = wm.getWindow('app-terminal');
                t.x = 310; t.y = 160; t.element.style.left = '310px'; t.element.style.top = '160px';
                window.getAppById('app-taskmgr').launch(wm);
                const m = wm.getWindow('app-taskmgr');
                m.x = 410; m.y = 230; m.element.style.left = '410px'; m.element.style.top = '230px';

                const clamped = wm.openWindow({
                    id: 'app-clamp-probe',
                    title: 'Clamp Probe',
                    iconSvg: '',
                    width: 320,
                    height: 220,
                    x: 9999,
                    y: 9999,
                    contentRenderer: (body) => { body.textContent = 'clamped'; }
                });
                const casc1 = wm.openWindow({
                    id: 'app-casc-1',
                    title: 'Cascade 1',
                    iconSvg: '',
                    width: 240,
                    height: 160,
                    contentRenderer: (body) => { body.textContent = 'c1'; }
                });
                const casc2 = wm.openWindow({
                    id: 'app-casc-2',
                    title: 'Cascade 2',
                    iconSvg: '',
                    width: 240,
                    height: 160,
                    contentRenderer: (body) => { body.textContent = 'c2'; }
                });
                const cr = clamped.element.getBoundingClientRect();
                const r1 = casc1.element.getBoundingClientRect();
                const r2 = casc2.element.getBoundingClientRect();
                wm.closeWindow('app-casc-2');
                wm.closeWindow('app-casc-1');
                wm.closeWindow('app-clamp-probe');
                return {
                    clamp_left: cr.left,
                    clamp_top: cr.top,
                    clamp_right: cr.right,
                    clamp_bottom: cr.bottom,
                    casc_dx: r2.left - r1.left,
                    casc_dy: r2.top - r1.top
                };
            })()"""
        )
        self.assertGreaterEqual(float(bounds_info["clamp_left"]), 4.0)
        self.assertGreaterEqual(float(bounds_info["clamp_top"]), 4.0)
        self.assertLessEqual(float(bounds_info["clamp_right"]), 1024.0)
        self.assertLessEqual(float(bounds_info["clamp_bottom"]), 738.0)
        self.assertNotEqual((bounds_info["casc_dx"], bounds_info["casc_dy"]), (0, 0))

        w_browser = s.get_window_snapshot("app-browser")
        w_calc = s.get_window_snapshot("app-calculator")
        w_term = s.get_window_snapshot("app-terminal")
        w_tm = s.get_window_snapshot("app-taskmgr")

        self.assertLess(w_browser.z_index, w_calc.z_index)
        self.assertLess(w_calc.z_index, w_term.z_index)
        self.assertLess(w_term.z_index, w_tm.z_index)

        self.assertTrue(w_tm.is_active)
        self.assertEqual(w_tm.frame_bg, COBALT_ACTIVE_BLUE_RGB)
        self.assertEqual(w_tm.header_bg, COBALT_ACTIVE_BLUE_RGB)

        for bg_win in (w_browser, w_calc, w_term):
            self.assertFalse(bg_win.is_active)
            self.assertEqual(bg_win.frame_bg, COBALT_INACTIVE_PERIWINKLE_RGB)
            self.assertEqual(bg_win.header_bg, COBALT_INACTIVE_PERIWINKLE_RGB)

        # Click exposed top-left body/frame region of background app-browser (80, 10) -> (110, 65)
        s.mouse_click(110, 65)
        w_browser_after = s.get_window_snapshot("app-browser")
        w_tm_after = s.get_window_snapshot("app-taskmgr")
        self.assertTrue(w_browser_after.is_active)
        self.assertGreater(w_browser_after.z_index, w_tm_after.z_index)
        self.assertEqual(w_browser_after.header_bg, COBALT_ACTIVE_BLUE_RGB)
        self.assertFalse(w_tm_after.is_active)
        self.assertEqual(w_tm_after.header_bg, COBALT_INACTIVE_PERIWINKLE_RGB)

    def test_02_mru_1000_step_browser_stress(self) -> None:
        """Run a deterministic 1,000-step MRU stress test directly against live browser WindowManager."""
        result = self.session.eval_dict(
            """(() => {
                const wm = window.__hros_wm;
                let seed = 0x13579bdf;
                const nextRand = (mod) => {
                    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
                    return seed % mod;
                };
                const actions = ['open', 'focus', 'minimize', 'restore', 'close', 'alttab'];
                for (let step = 0; step < 1000; step++) {
                    const act = actions[nextRand(actions.length)];
                    const wid = 'app-stress-' + (nextRand(10) + 1);
                    if (act === 'open') {
                        wm.openWindow({
                            id: wid,
                            title: wid,
                            iconSvg: '',
                            width: 240,
                            height: 160,
                            contentRenderer: (b) => { b.textContent = wid; }
                        });
                    } else if (act === 'focus') {
                        const w = wm.getWindow(wid);
                        if (w && !w.isMinimized) wm.focusWindow(wid);
                    } else if (act === 'minimize') {
                        if (wm.getWindow(wid)) wm.minimizeWindow(wid);
                    } else if (act === 'restore') {
                        const w = wm.getWindow(wid);
                        if (w && w.isMinimized) {
                            wm.restoreMinimizedWindow(wid);
                            wm.focusWindow(wid);
                        }
                    } else if (act === 'close') {
                        if (wm.getWindow(wid)) wm.closeWindow(wid);
                    } else if (act === 'alttab') {
                        const ordered = wm.getAltTabOrderedWindows();
                        if (ordered.length > 1) {
                            const pick = ordered[1];
                            if (pick.isMinimized) wm.restoreMinimizedWindow(pick.id);
                            wm.focusWindow(pick.id);
                        }
                    }

                    const mru = wm.getMruHistory();
                    const openWins = wm.getOpenWindows();
                    if (new Set(mru).size !== mru.length) {
                        return { ok: false, step, reason: 'duplicate IDs in mruHistory' };
                    }
                    if (mru.length !== openWins.length) {
                        return { ok: false, step, reason: `mru len ${mru.length} != open len ${openWins.length}` };
                    }
                    const expectedActiveId = mru.find((id) => {
                        const cand = wm.getWindow(id);
                        return Boolean(cand && !cand.isMinimized);
                    }) || null;
                    const actualActive = wm.getActiveWindow();
                    const actualId = actualActive ? actualActive.id : null;
                    if (actualId !== expectedActiveId) {
                        return { ok: false, step, reason: `active ${actualId} != expected ${expectedActiveId}` };
                    }
                    if (actualActive && !actualActive.element.classList.contains('active')) {
                        return { ok: false, step, reason: 'active window missing .active class' };
                    }
                }
                for (const w of [...wm.getOpenWindows()]) {
                    wm.closeWindow(w.id);
                }
                return { ok: true, remaining: wm.getOpenWindows().length, mru_len: wm.getMruHistory().length };
            })()"""
        )
        self.assertTrue(result.get("ok"), f"MRU stress test failed: {result}")
        self.assertEqual(result.get("remaining"), 0)
        self.assertEqual(result.get("mru_len"), 0)

    def test_03_titlebar_mouse_drag_clamping_and_button_tab_immunity(self) -> None:
        """Verify real CDP titlebar mouse_drag exact pixel delta, y >= 0 clamping, and tab/button immunity."""
        s = self.session
        s.eval_js("window.getAppById('app-calculator').launch(window.__hros_wm)")
        w0 = s.get_window_snapshot("app-calculator")
        drag_reg = s.get_rect("#win-app-calculator .window-drag-region")
        s.mouse_drag(drag_reg.center_x, drag_reg.center_y, drag_reg.center_x + 135, drag_reg.center_y + 75, steps=4)

        w1 = s.get_window_snapshot("app-calculator")
        self.assertAlmostEqual(w1.left - w0.left, 135.0, delta=1.0)
        self.assertAlmostEqual(w1.top - w0.top, 75.0, delta=1.0)

        # Drag upward past top of viewport -> clamps cleanly at y == 0
        drag_reg2 = s.get_rect("#win-app-calculator .window-drag-region")
        s.mouse_drag(drag_reg2.center_x, drag_reg2.center_y, drag_reg2.center_x + 20, -90, steps=4)
        w2 = s.get_window_snapshot("app-calculator")
        self.assertEqual(w2.top, 0.0)

        # Drag starting on window control button must NOT drag window
        min_btn = s.get_rect("#win-app-calculator .win-btn-min")
        s.mouse_drag(min_btn.center_x, min_btn.center_y, min_btn.center_x + 80, min_btn.center_y + 60, steps=3)
        w3 = s.get_window_snapshot("app-calculator")
        self.assertEqual(w3.left, w2.left)
        self.assertEqual(w3.top, w2.top)

        # Drag starting on CosmoBrowse .b-tab must NOT drag browser window
        s.eval_js("window.getAppById('app-browser').launch(window.__hros_wm)")
        b0 = s.get_window_snapshot("app-browser")
        tab_rect = s.get_rect("#win-app-browser .b-tab")
        s.mouse_drag(tab_rect.center_x, tab_rect.center_y, tab_rect.center_x + 100, tab_rect.center_y + 55, steps=3)
        b1 = s.get_window_snapshot("app-browser")
        self.assertEqual(b1.left, b0.left)
        self.assertEqual(b1.top, b0.top)

    def test_04_window_minimize_parking_mru_focus_and_taskbar_toggle(self) -> None:
        """Verify minimize parks at -3000px, marks taskbar .minimized, focuses MRU window, and toggles via tab."""
        s = self.session
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-terminal').launch(wm);
                window.getAppById('app-calculator').launch(wm);
            })()"""
        )
        calc0 = s.get_window_snapshot("app-calculator")
        self.assertTrue(calc0.is_active)

        s.click_selector("#win-app-calculator .win-btn-min")
        calc_min = s.get_window_snapshot("app-calculator")
        term_act = s.get_window_snapshot("app-terminal")
        self.assertTrue(calc_min.is_minimized)
        self.assertEqual(calc_min.style_left, "-3000px")
        self.assertEqual(calc_min.left, -3000.0)
        self.assertTrue(calc_min.tb_minimized)
        self.assertFalse(calc_min.tb_active)
        self.assertTrue(term_act.is_active)

        # Clicking minimized taskbar tab restores and focuses Calculator
        s.click_selector("#tb-app-calculator")
        calc_restored = s.get_window_snapshot("app-calculator")
        self.assertFalse(calc_restored.is_minimized)
        self.assertEqual(calc_restored.left, calc0.left)
        self.assertTrue(calc_restored.is_active)
        self.assertFalse(calc_restored.tb_minimized)
        self.assertTrue(calc_restored.tb_active)

        # Clicking active taskbar tab minimizes Calculator again
        s.click_selector("#tb-app-calculator")
        calc_remin = s.get_window_snapshot("app-calculator")
        self.assertTrue(calc_remin.is_minimized)
        self.assertEqual(calc_remin.style_left, "-3000px")
        self.assertTrue(s.get_window_snapshot("app-terminal").is_active)

    def test_05_maximize_restore_dialog_immunity_and_static_window_cleanup(self) -> None:
        """Verify maximize/restore (button, dblclick, Alt+Up), Run/RDP dialog immunity, and Explorer class cleanup."""
        s = self.session
        s.eval_js("window.getAppById('app-terminal').launch(window.__hros_wm)")
        orig = s.get_window_snapshot("app-terminal")
        self.assertEqual((orig.width, orig.height), (580.0, 360.0))

        # 1. Maximize button click & restore
        s.click_selector("#win-app-terminal .win-btn-max")
        max1 = s.get_window_snapshot("app-terminal")
        self.assertTrue(max1.is_maximized)
        self.assertTrue(max1.has_max_class)
        self.assertEqual((max1.left, max1.top, max1.width, max1.height), (0.0, 0.0, 1024.0, 738.0))

        s.click_selector("#win-app-terminal .win-btn-max")
        rest1 = s.get_window_snapshot("app-terminal")
        self.assertFalse(rest1.is_maximized)
        self.assertFalse(rest1.has_max_class)
        self.assertEqual((rest1.left, rest1.top, rest1.width, rest1.height), (orig.left, orig.top, orig.width, orig.height))

        # 2. Titlebar double-click maximize & restore
        s.click_selector("#win-app-terminal .window-drag-region", click_count=2)
        max2 = s.get_window_snapshot("app-terminal")
        self.assertTrue(max2.is_maximized)
        self.assertEqual((max2.width, max2.height), (1024.0, 738.0))

        s.click_selector("#win-app-terminal .window-drag-region", click_count=2)
        rest2 = s.get_window_snapshot("app-terminal")
        self.assertFalse(rest2.is_maximized)
        self.assertEqual((rest2.left, rest2.top, rest2.width, rest2.height), (orig.left, orig.top, orig.width, orig.height))

        # 3. Alt+ArrowUp maximize & Alt+ArrowDown restore
        s.key_tap("ArrowUp", "ArrowUp", 38, modifiers=MOD_ALT)
        max3 = s.get_window_snapshot("app-terminal")
        self.assertTrue(max3.is_maximized)
        self.assertEqual((max3.width, max3.height), (1024.0, 738.0))

        s.key_tap("ArrowDown", "ArrowDown", 40, modifiers=MOD_ALT)
        rest3 = s.get_window_snapshot("app-terminal")
        self.assertFalse(rest3.is_maximized)
        self.assertEqual((rest3.left, rest3.top, rest3.width, rest3.height), (orig.left, orig.top, orig.width, orig.height))

        # 4. Non-maximizable dialog immunity on app-run and app-rdp
        for dialog_id in ("app-run", "app-rdp"):
            s.eval_js(f"window.getAppById('{dialog_id}').launch(window.__hros_wm)")
            d_before = s.get_window_snapshot(dialog_id)
            has_max_btn = s.eval_bool(f"Boolean(document.querySelector('#win-{dialog_id} .win-btn-max'))")
            self.assertFalse(has_max_btn)
            s.click_selector(f"#win-{dialog_id} .window-drag-region", click_count=2)
            s.key_tap("ArrowUp", "ArrowUp", 38, modifiers=MOD_ALT)
            d_after = s.get_window_snapshot(dialog_id)
            self.assertFalse(d_after.is_maximized)
            self.assertFalse(d_after.has_max_class)
            self.assertEqual((d_after.width, d_after.height), (d_before.width, d_before.height))
            s.eval_js(f"window.__hros_wm.closeWindow('{dialog_id}')")

        # 5. Static-HTML window (app-explorer) .maximized / .snapped cleanup across close -> re-open
        s.eval_js("window.getAppById('app-explorer').launch(window.__hros_wm)")
        ex_init = s.get_window_snapshot("app-explorer")
        s.click_selector("#win-app-explorer .win-btn-max")
        self.assertTrue(s.get_window_snapshot("app-explorer").has_max_class)
        s.click_selector("#win-app-explorer .win-btn-close")
        s.eval_js("window.getAppById('app-explorer').launch(window.__hros_wm)")
        ex_reopen = s.get_window_snapshot("app-explorer")
        self.assertFalse(ex_reopen.is_maximized)
        self.assertFalse(ex_reopen.has_max_class)
        self.assertFalse(ex_reopen.has_snap_class)
        self.assertEqual((ex_reopen.width, ex_reopen.height), (ex_init.width, ex_init.height))

        # Also verify snapped static-HTML window (app-calculator) cleans up .snapped across close -> re-open
        s.eval_js("window.getAppById('app-calculator').launch(window.__hros_wm)")
        s.key_tap("ArrowLeft", "ArrowLeft", 37, modifiers=MOD_ALT)
        self.assertTrue(s.get_window_snapshot("app-calculator").has_snap_class)
        s.click_selector("#win-app-calculator .win-btn-close")
        s.eval_js("window.getAppById('app-calculator').launch(window.__hros_wm)")
        calc_reopen = s.get_window_snapshot("app-calculator")
        self.assertFalse(calc_reopen.is_snapped)
        self.assertFalse(calc_reopen.has_snap_class)
        self.assertEqual((calc_reopen.width, calc_reopen.height), (264.0, 284.0))

    def test_06_alt_tab_and_alt_shift_tab_mru_cycling_and_minimized_restore(self) -> None:
        """Verify Alt+Tab & Alt+Shift+Tab follow zIndex/MRU order (!= DOM insertion order) and restore minimized."""
        s = self.session
        # Create 3 windows in DOM insertion order: [app-calculator, app-terminal, app-taskmgr],
        # then reorder zIndex/MRU so unminimized order is [app-taskmgr, app-calculator] + minimized [app-terminal]
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-calculator').launch(wm);
                window.getAppById('app-terminal').launch(wm);
                window.getAppById('app-taskmgr').launch(wm);
                wm.minimizeWindow('app-terminal');
                wm.focusWindow('app-calculator');
                wm.focusWindow('app-taskmgr');
            })()"""
        )
        ordered_ids = s.eval_js("window.__hros_wm.getAltTabOrderedWindows().map(w => w.id)")
        self.assertEqual(ordered_ids, ["app-taskmgr", "app-calculator", "app-terminal"])

        # Hold Alt and press Tab -> selects index 1 (app-calculator, NOT insertion neighbor app-terminal!)
        s.key_down("Alt", "AltLeft", 18, modifiers=MOD_ALT)
        s.key_tap("Tab", "Tab", 9, modifiers=MOD_ALT)
        idx1 = s.eval_str("document.getElementById('xp-alttab-overlay')?.getAttribute('data-index') || ''")
        self.assertEqual(idx1, "1")

        # Press Tab again -> index 2 (minimized app-terminal)
        s.key_tap("Tab", "Tab", 9, modifiers=MOD_ALT)
        idx2 = s.eval_str("document.getElementById('xp-alttab-overlay')?.getAttribute('data-index') || ''")
        self.assertEqual(idx2, "2")

        # Press Shift+Tab while Alt held -> cycles backward to index 1 (app-calculator)
        s.key_tap("Tab", "Tab", 9, modifiers=MOD_ALT | MOD_SHIFT)
        idx_back = s.eval_str("document.getElementById('xp-alttab-overlay')?.getAttribute('data-index') || ''")
        self.assertEqual(idx_back, "1")

        # Advance back to index 2 (minimized app-terminal) and release Alt -> restores & focuses app-terminal
        s.key_tap("Tab", "Tab", 9, modifiers=MOD_ALT)
        s.key_up("Alt", "AltLeft", 18, modifiers=MOD_NONE)

        overlay_present = s.eval_bool("Boolean(document.getElementById('xp-alttab-overlay'))")
        self.assertFalse(overlay_present)
        term_snap = s.get_window_snapshot("app-terminal")
        self.assertFalse(term_snap.is_minimized)
        self.assertGreaterEqual(term_snap.left, 0.0)
        self.assertTrue(term_snap.is_active)

    def test_07_win_d_show_restore_desktop_and_win_r_ctrl_alt_c_when_empty(self) -> None:
        """Verify Win+D parks and restores ALL background windows, plus Win+R & Ctrl+Alt+C when desktop is empty."""
        s = self.session
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-browser').launch(wm);
                window.getAppById('app-calculator').launch(wm);
                window.getAppById('app-terminal').launch(wm);
            })()"""
        )
        before_b = s.get_window_snapshot("app-browser")
        before_c = s.get_window_snapshot("app-calculator")
        before_t = s.get_window_snapshot("app-terminal")

        # 1st Win+D: parks all 3 windows off-screen at -3000px
        s.key_tap("d", "KeyD", 68, modifiers=MOD_META)
        for wid in ("app-browser", "app-calculator", "app-terminal"):
            snap = s.get_window_snapshot(wid)
            self.assertTrue(snap.is_minimized)
            self.assertEqual(snap.style_left, "-3000px")
        self.assertTrue(s.eval_bool("window.__hros_wm.getActiveWindow() === null"))

        # 2nd Win+D: restores ALL 3 windows with concrete on-screen coords, zIndex > 0, and surfaces
        s.key_tap("d", "KeyD", 68, modifiers=MOD_META)
        after_b = s.get_window_snapshot("app-browser")
        after_c = s.get_window_snapshot("app-calculator")
        after_t = s.get_window_snapshot("app-terminal")

        self.assertEqual((after_b.left, after_b.top), (before_b.left, before_b.top))
        self.assertEqual((after_c.left, after_c.top), (before_c.left, before_c.top))
        self.assertEqual((after_t.left, after_t.top), (before_t.left, before_t.top))
        self.assertGreater(after_b.z_index, 0)
        self.assertGreater(after_c.z_index, 0)
        self.assertGreater(after_t.z_index, 0)
        self.assertTrue(after_t.is_active)
        self.assertEqual(after_t.header_bg, COBALT_ACTIVE_BLUE_RGB)
        self.assertEqual(after_b.header_bg, COBALT_INACTIVE_PERIWINKLE_RGB)
        self.assertEqual(after_c.header_bg, COBALT_INACTIVE_PERIWINKLE_RGB)

        # When all windows are minimized via Win+D, Win+R opens Run Dialog
        s.key_tap("d", "KeyD", 68, modifiers=MOD_META)
        s.key_tap("r", "KeyR", 82, modifiers=MOD_META)
        run_snap = s.get_window_snapshot("app-run")
        self.assertTrue(run_snap.exists)
        self.assertTrue(run_snap.is_active)

        # When all windows are closed, Ctrl+Alt+C launches Calculator
        s.reset_desktop_state(close_all_windows=True)
        self.assertEqual(s.eval_int("window.__hros_wm.getOpenWindows().length"), 0)
        s.key_tap("c", "KeyC", 67, modifiers=MOD_CTRL | MOD_ALT)
        calc_snap = s.get_window_snapshot("app-calculator")
        self.assertTrue(calc_snap.exists)
        self.assertTrue(calc_snap.is_active)

    def test_08_turnoff_modal_keyboard_priority_over_background_windows(self) -> None:
        """Verify #xp-turnoff-overlay blocks Ctrl+W/Alt+Tab and Escape dismisses modal without closing app-volume."""
        s = self.session
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-volume').launch(wm);
                window.getAppById('app-turnoff').launch(wm);
            })()"""
        )
        self.assertEqual(
            s.eval_str("window.getComputedStyle(document.getElementById('xp-turnoff-overlay')).display"),
            "flex",
        )
        self.assertTrue(s.get_window_snapshot("app-volume").exists)

        # Ctrl+W and Alt+Tab must be blocked while Turn Off modal is visible
        s.key_tap("w", "KeyW", 87, modifiers=MOD_CTRL)
        s.key_down("Alt", "AltLeft", 18, modifiers=MOD_ALT)
        s.key_tap("Tab", "Tab", 9, modifiers=MOD_ALT)
        self.assertFalse(s.eval_bool("Boolean(document.getElementById('xp-alttab-overlay'))"))
        s.key_up("Alt", "AltLeft", 18, modifiers=MOD_NONE)
        self.assertTrue(s.get_window_snapshot("app-volume").exists)

        # 1st Escape dismisses #xp-turnoff-overlay WITHOUT closing background app-volume
        s.key_tap("Escape", "Escape", 27)
        self.assertEqual(
            s.eval_str("document.getElementById('xp-turnoff-overlay')?.style.display || ''"),
            "none",
        )
        self.assertTrue(s.get_window_snapshot("app-volume").exists)

        # 2nd Escape now dismisses app-volume (dismissOnEscape: true)
        s.key_tap("Escape", "Escape", 27)
        self.assertFalse(s.get_window_snapshot("app-volume").exists)

    def test_09_desktop_icon_drag_marquee_start_menu_context_menus_and_themes(self) -> None:
        """Verify icon drag non-launch, rubber-band marquee, Start Menu/.hrapp, context menus, and ThemeManager."""
        s = self.session

        # 1. Desktop icon drag (+120, +60) moves icon WITHOUT launching app
        icon_sel = '.desktop-icon[data-app-id="app-calculator"]'
        ic0 = s.get_rect(icon_sel)
        s.mouse_drag(ic0.center_x, ic0.center_y, ic0.center_x + 120, ic0.center_y + 60, steps=6)
        ic1 = s.get_rect(icon_sel)
        self.assertAlmostEqual(ic1.left - ic0.left, 120.0, delta=3.0)
        self.assertAlmostEqual(ic1.top - ic0.top, 60.0, delta=3.0)
        self.assertFalse(s.get_window_snapshot("app-calculator").exists)

        # Reset desktop icon layout via right-click -> Refresh
        s.mouse_click(520, 300, button="right")
        s.click_selector("#ctx-refresh")

        # 2. Rubber-band marquee selection (rgba(49, 106, 197, 0.28), icons stay .selected after mouseup)
        s.mouse_down(220, 12, button="left", click_count=1)
        s.mouse_move(8, 340, buttons=1)
        marquee_info = s.eval_dict(
            """(() => {
                const m = document.querySelector('.desktop-marquee');
                if (!m) return { exists: false };
                const cs = window.getComputedStyle(m);
                const r = m.getBoundingClientRect();
                return { exists: true, bg: cs.backgroundColor, w: r.width, h: r.height };
            })()"""
        )
        self.assertTrue(marquee_info.get("exists"))
        self.assertEqual(marquee_info.get("bg"), "rgba(49, 106, 197, 0.28)")
        self.assertGreater(float(marquee_info["w"]), 150.0)
        self.assertGreater(float(marquee_info["h"]), 250.0)
        s.mouse_up(8, 340, button="left", click_count=1)
        self.assertFalse(s.eval_bool("Boolean(document.querySelector('.desktop-marquee'))"))
        selected_count = s.eval_int("document.querySelectorAll('.desktop-icon.selected').length")
        self.assertGreaterEqual(selected_count, 2)

        # 3. Start Menu + All Programs cascading flyout + .hrapp Start Menu -3000px close
        s.eval_js(
            """(() => {
                const pkg = window.HrCompiler.compile(
                    'app hr_counter { name: "HR Counter", subtitle: "Test", category: "Utilities", width: 420, height: 300 }'
                ).package;
                window.HrAppInstaller.installAndLaunch(pkg, window.__hros_wm, false);
            })()"""
        )
        s.click_selector("#start-menu-btn")
        self.assertEqual(s.eval_str("document.getElementById('start-menu-popup')?.style.left"), "0px")
        s.click_selector("#start-item-all-programs")
        self.assertEqual(s.eval_str("document.getElementById('xp-all-programs-flyout')?.style.left"), "186px")
        s.click_selector("#xp-all-programs-flyout .flyout-item.has-sub")
        self.assertGreater(s.eval_int("document.querySelectorAll('#xp-all-programs-flyout .sub-item').length"), 0)

        # Click mounted .hrapp item in Start Menu -> launches app AND parks Start Menu at -3000px
        s.click_selector('#start-menu-app-list [data-app-id="app-hr_counter"]')
        self.assertEqual(s.eval_str("document.getElementById('start-menu-popup')?.style.left"), "-3000px")
        self.assertTrue(s.get_window_snapshot("app-hr_counter").exists)
        s.eval_js("window.__hros_wm.closeWindow('app-hr_counter')")

        # 4. Context menus: #ctx-win-restore on snapped window, #ctx-new-item submenu, Minesweeper/Paint isolation
        s.eval_js("window.getAppById('app-terminal').launch(window.__hros_wm)")
        t_init = s.get_window_snapshot("app-terminal")
        s.key_tap("ArrowLeft", "ArrowLeft", 37, modifiers=MOD_ALT)
        self.assertTrue(s.get_window_snapshot("app-terminal").is_snapped)
        s.click_selector("#win-app-terminal .window-drag-region", button="right")
        s.click_selector("#ctx-win-restore")
        t_unsnapped = s.get_window_snapshot("app-terminal")
        self.assertFalse(t_unsnapped.is_snapped)
        self.assertFalse(t_unsnapped.has_snap_class)
        self.assertEqual((t_unsnapped.width, t_unsnapped.height), (t_init.width, t_init.height))
        s.eval_js("window.__hros_wm.closeWindow('app-terminal')")

        # Desktop right-click -> #ctx-new-item opens submenu WITHOUT launching Editor prematurely
        s.mouse_click(520, 300, button="right")
        s.click_selector("#ctx-new-item")
        self.assertEqual(
            s.eval_str("document.getElementById('desktop-context-submenu')?.style.display"),
            "block",
        )
        self.assertFalse(s.get_window_snapshot("app-editor").exists)
        s.click_selector("#ctx-new-hr")
        self.assertTrue(s.get_window_snapshot("app-editor").exists)
        s.eval_js("window.__hros_wm.closeWindow('app-editor')")

        # Minesweeper & Paint right-click isolation (must NOT open OS #desktop-context-menu)
        s.eval_js("window.getAppById('app-minesweeper').launch(window.__hros_wm)")
        s.click_selector("#win-app-minesweeper td", button="right")
        self.assertFalse(s.eval_bool("Boolean(document.getElementById('desktop-context-menu'))"))
        self.assertGreaterEqual(s.eval_int("document.querySelectorAll('#win-app-minesweeper td svg').length"), 1)
        s.eval_js("window.__hros_wm.closeWindow('app-minesweeper')")

        s.eval_js("window.getAppById('app-paint').launch(window.__hros_wm)")
        s.click_selector("#paint-canvas", button="right")
        self.assertFalse(s.eval_bool("Boolean(document.getElementById('desktop-context-menu'))"))
        s.eval_js("window.__hros_wm.closeWindow('app-paint')")

        # 5. ThemeManager live surface updates (modern-dark -> cobalt-sky)
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-terminal').launch(wm);
                window.getAppById('app-calculator').launch(wm);
                window.__hros_theme.setTheme('modern-dark');
            })()"""
        )
        self.assertEqual(s.eval_str("document.body.getAttribute('data-theme')"), "modern-dark")
        self.assertEqual(
            s.eval_str("window.getComputedStyle(document.getElementById('desktop-taskbar')).backgroundColor"),
            "rgb(15, 23, 42)",
        )
        self.assertEqual(s.get_window_snapshot("app-calculator").header_bg, "rgb(30, 41, 59)")
        self.assertEqual(s.get_window_snapshot("app-terminal").header_bg, "rgb(15, 23, 42)")

        s.eval_js("window.__hros_theme.setTheme('cobalt-sky')")
        self.assertEqual(s.eval_str("document.body.getAttribute('data-theme')"), "cobalt-sky")
        self.assertEqual(
            s.eval_str("window.getComputedStyle(document.getElementById('desktop-taskbar')).backgroundColor"),
            "rgb(36, 94, 219)",
        )
        self.assertEqual(s.get_window_snapshot("app-calculator").header_bg, COBALT_ACTIVE_BLUE_RGB)
        self.assertEqual(s.get_window_snapshot("app-terminal").header_bg, COBALT_INACTIVE_PERIWINKLE_RGB)

    def test_10_cobalt_classic_chrome_icons_and_svg_warmer(self) -> None:
        """Verify Cobalt coral-red/cobalt caption buttons, 0 missing icons, transparent meadow dock, and .hros-svg-warmer."""
        s = self.session
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-browser').launch(wm);
                window.getAppById('app-calculator').launch(wm);
                wm.focusWindow('app-browser');
            })()"""
        )
        chrome_probe = s.eval_dict(
            """(() => {
                const winB = document.getElementById('win-app-browser');
                const winC = document.getElementById('win-app-calculator');
                const closeBtn = winB?.querySelector('.win-btn-close');
                const minBtn = winB?.querySelector('.win-btn-min');
                const maxBtn = winB?.querySelector('.win-btn-max');
                const inactClose = winC?.querySelector('.win-btn-close');
                const inactMin = winC?.querySelector('.win-btn-min');
                const startBtn = document.getElementById('start-menu-btn');
                const qlBtn = document.getElementById('quick-launch-show-desktop');
                const tray = document.getElementById('taskbar-system-tray');
                const grid = document.getElementById('desktop-app-grid');
                const throbber = winB?.querySelector('.xp-menubar-throbber');
                const warmerSvgs = document.querySelectorAll('.hros-svg-warmer svg').length;
                const tbTabs = [...document.querySelectorAll('#taskbar-window-tabs .taskbar-tab')];
                const allTabsHaveSvg = tbTabs.length >= 2 && tbTabs.every(t => Boolean(t.querySelector('.tb-tab-icon svg')));
                const allTabsWhiteText = tbTabs.every(t => window.getComputedStyle(t).color === 'rgb(255, 255, 255)');
                const desktopIcons = [...document.querySelectorAll('#desktop-app-grid .app-card')];
                const allDesktopIconsHaveSvg = desktopIcons.length >= 8 && desktopIcons.every(c => Boolean(c.querySelector('svg')));
                return {
                    closeBg: closeBtn ? window.getComputedStyle(closeBtn).backgroundColor : '',
                    minBg: minBtn ? window.getComputedStyle(minBtn).backgroundColor : '',
                    maxBg: maxBtn ? window.getComputedStyle(maxBtn).backgroundColor : '',
                    inactCloseBg: inactClose ? window.getComputedStyle(inactClose).backgroundColor : '',
                    inactMinBg: inactMin ? window.getComputedStyle(inactMin).backgroundColor : '',
                    hasTitleSvg: Boolean(winB?.querySelector('.window-title-icon svg')),
                    hasCloseSvg: Boolean(closeBtn?.querySelector('svg')),
                    hasMinSvg: Boolean(minBtn?.querySelector('svg')),
                    hasMaxSvg: Boolean(maxBtn?.querySelector('svg')),
                    hasStartSvg: Boolean(startBtn?.querySelector('svg')),
                    hasQuickLaunchSvg: Boolean(qlBtn?.querySelector('svg')),
                    trayIconsCount: tray ? tray.querySelectorAll('.tray-icon svg').length : 0,
                    trayBg: tray ? window.getComputedStyle(tray).backgroundColor : '',
                    gridBg: grid ? window.getComputedStyle(grid).backgroundColor : '',
                    throbberBg: throbber ? window.getComputedStyle(throbber).backgroundColor : '',
                    hasThrobberSvg: Boolean(throbber?.querySelector('svg')),
                    warmerSvgs,
                    allTabsHaveSvg,
                    allTabsWhiteText,
                    allDesktopIconsHaveSvg,
                };
            })()"""
        )
        self.assertEqual(chrome_probe["closeBg"], "rgb(224, 67, 40)")
        self.assertEqual(chrome_probe["minBg"], "rgb(34, 103, 236)")
        self.assertEqual(chrome_probe["maxBg"], "rgb(34, 103, 236)")
        self.assertEqual(chrome_probe["inactCloseBg"], "rgb(201, 120, 109)")
        self.assertEqual(chrome_probe["inactMinBg"], "rgb(139, 164, 226)")
        self.assertEqual(chrome_probe["trayBg"], "rgb(15, 142, 233)")
        self.assertIn(chrome_probe["gridBg"], ("rgba(0, 0, 0, 0)", "transparent"))
        self.assertEqual(chrome_probe["throbberBg"], "rgb(6, 34, 51)")
        self.assertTrue(chrome_probe["hasTitleSvg"])
        self.assertTrue(chrome_probe["hasCloseSvg"])
        self.assertTrue(chrome_probe["hasMinSvg"])
        self.assertTrue(chrome_probe["hasMaxSvg"])
        self.assertTrue(chrome_probe["hasStartSvg"])
        self.assertTrue(chrome_probe["hasQuickLaunchSvg"])
        self.assertTrue(chrome_probe["hasThrobberSvg"])
        self.assertGreaterEqual(int(chrome_probe["trayIconsCount"]), 3)
        self.assertGreaterEqual(int(chrome_probe["warmerSvgs"]), 25)
        self.assertLessEqual(int(chrome_probe["warmerSvgs"]), 96)
        self.assertTrue(chrome_probe["allTabsHaveSvg"])
        self.assertTrue(chrome_probe["allTabsWhiteText"])
        self.assertTrue(chrome_probe["allDesktopIconsHaveSvg"])

        # Dynamic Maximize <-> Restore SVG swap on .win-btn-max
        before_max_svg = s.eval_str("document.querySelector('#win-app-browser .win-btn-max')?.innerHTML")
        s.click_selector("#win-app-browser .win-btn-max")
        after_max_svg = s.eval_str("document.querySelector('#win-app-browser .win-btn-max')?.innerHTML")
        self.assertNotEqual(before_max_svg, after_max_svg)
        self.assertEqual(s.eval_str("document.querySelector('#win-app-browser .win-btn-max')?.title"), "Restore")
        s.click_selector("#win-app-browser .win-btn-max")
        self.assertEqual(s.eval_str("document.querySelector('#win-app-browser .win-btn-max')?.innerHTML"), before_max_svg)

    def test_11_aero_edge_snap_system_menu_cascade_tile_and_quick_launch(self) -> None:
        """Verify mouse edge Aero-Snap (#wm-snap-preview), Window System Menu, Cascade, Tile, and Quick Launch."""
        s = self.session
        s.eval_js(
            """(() => {
                const wm = window.__hros_wm;
                window.getAppById('app-browser').launch(wm);
                window.getAppById('app-terminal').launch(wm);
                wm.focusWindow('app-browser');
            })()"""
        )

        # 1. Mouse Edge Aero-Snap: drag header to left screen edge (x=2), check preview, release -> snapped left
        hdr = s.get_rect("#win-app-browser .window-drag-region")
        s.mouse_move(hdr.center_x, hdr.center_y, buttons=0)
        s.mouse_down(hdr.center_x, hdr.center_y, button="left")
        try:
            s.mouse_move(2.0, 220.0, buttons=1)
            self.assertTrue(s.eval_bool("Boolean(document.getElementById('wm-snap-preview'))"))
        finally:
            s.mouse_up(2.0, 220.0, button="left")
        snap_left = s.get_window_snapshot("app-browser")
        self.assertTrue(snap_left.is_snapped)
        self.assertAlmostEqual(snap_left.left, 84.0, delta=2.0)

        # Drag to top screen edge (y=1) -> maximizes window
        hdr2 = s.get_rect("#win-app-browser .window-drag-region")
        s.mouse_drag(hdr2.center_x, hdr2.center_y, 500.0, 1.0, steps=6)
        snap_top = s.get_window_snapshot("app-browser")
        self.assertTrue(snap_top.is_maximized)
        self.assertAlmostEqual(snap_top.width, 1024.0, delta=2.0)
        self.assertAlmostEqual(snap_top.height, 738.0, delta=2.0)

        # 2. Window System Menu via Alt+Space -> Restore
        s.key_tap(" ", "Space", 32, modifiers=MOD_ALT)
        self.assertTrue(s.eval_bool("Boolean(document.getElementById('desktop-context-menu'))"))
        s.click_selector("#ctx-win-restore")
        self.assertFalse(s.get_window_snapshot("app-browser").is_maximized)

        # Window System Menu via .window-title-icon click
        s.click_selector("#win-app-browser .window-title-icon")
        self.assertTrue(s.eval_bool("Boolean(document.getElementById('ctx-win-min'))"))
        s.key_tap("Escape", "Escape", 27)
        self.assertFalse(s.eval_bool("Boolean(document.getElementById('desktop-context-menu'))"))

        # 3. Taskbar right-click -> Tile Windows Vertically & Cascade Windows
        tb_rect = s.get_rect("#desktop-taskbar")
        s.mouse_click(tb_rect.left + 680.0, tb_rect.center_y, button="right")
        self.assertTrue(s.eval_bool("Boolean(document.getElementById('ctx-tb-tile-v'))"))
        s.click_selector("#ctx-tb-tile-v")
        b_tile = s.get_window_snapshot("app-browser")
        t_tile = s.get_window_snapshot("app-terminal")
        self.assertNotAlmostEqual(b_tile.left, t_tile.left, delta=100.0)

        s.mouse_click(tb_rect.left + 680.0, tb_rect.center_y, button="right")
        s.click_selector("#ctx-tb-cascade")
        b_cas = s.get_window_snapshot("app-browser")
        t_cas = s.get_window_snapshot("app-terminal")
        self.assertNotAlmostEqual(b_cas.top, t_cas.top, delta=10.0)

        # 4. Quick Launch Show Desktop toggle (#quick-launch-show-desktop)
        s.click_selector("#quick-launch-show-desktop")
        self.assertTrue(s.get_window_snapshot("app-browser").is_minimized)
        self.assertTrue(s.get_window_snapshot("app-terminal").is_minimized)
        s.click_selector("#quick-launch-show-desktop")
        self.assertFalse(s.get_window_snapshot("app-browser").is_minimized)
        self.assertFalse(s.get_window_snapshot("app-terminal").is_minimized)


if __name__ == "__main__":
    unittest.main(verbosity=2)
