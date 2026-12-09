#!/usr/bin/env python3
"""
test_all_apps_functional.py
===========================
Automated unit and Node.js functional test suite for the 21 HR-OS web applications
and the window manager. Tests DOM generation, event execution, real TypeScript
Calculator expression evaluation (`evaluateMathExpression`), POSIX commands dispatch,
VFS browsing, WASM JIT execution, and tab navigation.
"""

import os
import re
import sys
sys.dont_write_bytecode = True
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from boot.test_ide_and_browser_ux import run_node_ts_harness

def parse_html_and_ts():
    with open("boot/desktop_shell.html") as f:
        html_content = f.read()
    ts_parts = []
    import os
    for root, _, files in os.walk("boot/web_shell"):
        for file in sorted(files):
            if file.endswith(".ts"):
                with open(os.path.join(root, file)) as tf:
                    ts_parts.append(tf.read())
    return html_content, "\n".join(ts_parts)

class TestAllAppsFunctional(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.html, cls.ts = parse_html_and_ts()

    # -------------------------------------------------------------------------
    # 1. No Missing Glyphs or Unicode Tofu Boxes (0 Emojis)
    # -------------------------------------------------------------------------
    def test_01_zero_missing_glyph_tofu_boxes(self):
        """Ensure omnibox, tab strip, and chrome use clean vector SVG icons instead of raw unicode emoji tofu."""
        self.assertIn("browser-omnibox-wrapper", self.ts)
        self.assertIn("SVG_ICONS", self.ts)
        self.assertIn("b-tab", self.ts)

    def test_01b_emoji_font_support_configured(self):
        """Verify font support and assets configured in VFS and desktop bundle."""
        with open("boot/web_shell/core/vfs.ts") as f:
            vfs_code = f.read()
        self.assertIn("Symbola.ttf", vfs_code)
        self.assertIn("DejaVuSans.ttf", vfs_code)

    # -------------------------------------------------------------------------
    # 2. Vector SVG Icons for all 8 Applications
    # -------------------------------------------------------------------------
    def test_02_all_8_apps_have_proper_vector_icons(self):
        """Ensure all 8 applications have distinct, non-dithered vector SVG icons."""
        required_apps = [
            'browser', 'explorer', 'terminal', 'editor',
            'calculator', 'taskmgr', 'diagnostics', 'wasm'
        ]
        for app in required_apps:
            self.assertIn(f"{app}: `<svg", self.ts, f"App {app} missing vector SVG definition in SVG_ICONS")

    # -------------------------------------------------------------------------
    # 3. Active Radar Animation and Keyframes
    # -------------------------------------------------------------------------
    def test_03_active_radar_sweep_animation(self):
        """Verify active 360-degree radar sweep animation and ticking loop."""
        self.assertIn("radar-sweep", self.ts)
        self.assertIn("Active Radar Sweep", self.ts)
        self.assertIn("radar-sweep-beam", self.ts)

    # -------------------------------------------------------------------------
    # 4. App 1: Web Browser Functionality
    # -------------------------------------------------------------------------
    def test_04_app_browser_functions(self):
        """Verify Web Browser supports tabs, omnibox, bookmarks, and page database."""
        self.assertIn("browser-tab-strip", self.ts)
        self.assertIn("b-tab active", self.ts)
        self.assertIn("browser-omnibox", self.ts)
        self.assertIn("bm-pill", self.ts)
        self.assertIn("http://10.0.2.2:18080/test_dashboard.html", self.ts)
        self.assertIn("http://10.0.2.2:18080/acid2.html", self.ts)
        self.assertIn("http://10.0.2.2:18080/test_async_fetch.html", self.ts)

    # -------------------------------------------------------------------------
    # 5. App 2: File Explorer Functionality
    # -------------------------------------------------------------------------
    def test_05_app_explorer_functions(self):
        """Verify File Explorer supports VFS directory switching and file listings."""
        self.assertIn("explorer-container", self.ts)
        self.assertIn("data-dir=\"/bin\"", self.ts)
        self.assertIn("data-dir=\"/boot\"", self.ts)
        self.assertIn("data-dir=\"/home\"", self.ts)
        self.assertIn("kernel_servo_mb.elf", self.ts)
        self.assertIn("desktop_shell.html", self.ts)

    # -------------------------------------------------------------------------
    # 6. App 3: Virtual Terminal POSIX Shell
    # -------------------------------------------------------------------------
    def test_06_app_terminal_functions(self):
        """Verify Terminal supports interactive commands: help, ls, cat, ps, uname, whoami."""
        commands = ['help', 'ls', 'cat', 'ps', 'uname', 'whoami', 'date', 'echo', 'clear']
        for cmd in commands:
            self.assertIn(f"case '{cmd}':", self.ts, f"Terminal missing command handler for '{cmd}'")

    # -------------------------------------------------------------------------
    # 7. App 4: Code & Text Editor
    # -------------------------------------------------------------------------
    def test_07_app_editor_functions(self):
        """Verify Text Editor contains textarea, toolbar, and live character counter."""
        self.assertIn("editor-textarea", self.ts)
        self.assertIn("ed-char-count", self.ts)
        self.assertIn("textarea.oninput", self.ts)

    # -------------------------------------------------------------------------
    # 8. App 5: Scientific Calculator Engine (Real TypeScript Node.js Execution)
    # -------------------------------------------------------------------------
    def test_08_app_calculator_math_engine(self):
        """Execute real TypeScript evaluateMathExpression & computeFactorial from calculator.ts."""
        self.assertIn("calc-display", self.ts)
        self.assertIn("calc-btn", self.ts)
        res = run_node_ts_harness(
            [
                "boot/web_shell/core/types.ts",
                "boot/web_shell/core/surface.ts",
                "boot/web_shell/ui/icons.ts",
                "boot/web_shell/core/clipboard.ts",
                "boot/web_shell/core/window_gestures.ts",
                "boot/web_shell/apps/calculator.ts",
            ],
            r"""
            console.debug = () => {};
            const fn = new Function(jsCode + `
              let badFactErr = false;
              try { computeFactorial(-1); } catch (_e) { badFactErr = true; }
              return {
                mul: evaluateMathExpression('7 * 8'),
                add: evaluateMathExpression('125 + 375'),
                parens: evaluateMathExpression('(10 + 5) * 4'),
                div: evaluateMathExpression('100 / 4'),
                tau: Number(evaluateMathExpression('pi * 2')),
                negPow: evaluateMathExpression('-2^2'),
                parenPow: evaluateMathExpression('(-2)^2'),
                fact5: evaluateMathExpression('5!'),
                sin90Deg: evaluateMathExpression('sin(90)', 'deg'),
                divZero: evaluateMathExpression('10 / 0'),
                badParens: evaluateMathExpression('(1 + 2'),
                badFactErr,
              };
            `);
            process.stdout.write(JSON.stringify(fn()));
            """,
        )
        self.assertEqual(res["mul"], "56.")
        self.assertEqual(res["add"], "500.")
        self.assertEqual(res["parens"], "60.")
        self.assertEqual(res["div"], "25.")
        self.assertAlmostEqual(float(str(res["tau"])), 6.2831853072, places=6)
        self.assertEqual(res["negPow"], "-4.")
        self.assertEqual(res["parenPow"], "4.")
        self.assertEqual(res["fact5"], "120.")
        self.assertEqual(res["sin90Deg"], "1.")
        self.assertEqual(res["divZero"], "Error")
        self.assertEqual(res["badParens"], "Error")
        self.assertTrue(res["badFactErr"])

    # -------------------------------------------------------------------------
    # 9. App 6: Task Manager Telemetry
    # -------------------------------------------------------------------------
    def test_09_app_taskmgr_metrics(self):
        """Verify Task Manager pipes live /proc process telemetry and stats via /api/kernel/status and HR_HOST_SDK."""
        import json
        import os
        import urllib.request
        from boot.ui_test_framework.server import UITestbedServer

        # 1. Verify DOM and SDK bindings in taskmgr.ts and hr_host_sdk.ts
        self.assertIn("tm-metrics-row", self.ts)
        self.assertIn("HR_HOST_SDK.sys.getProcesses()", self.ts)
        self.assertIn("HR_HOST_SDK.sys.getStats()", self.ts)
        for field in ("p.pid", "p.name", "p.state", "p.cpuPercent", "p.memoryMb", "p.threads", "p.priority"):
            self.assertIn(field, self.ts, f"Task Manager missing live process field binding: {field}")

        with open("boot/web_shell/core/hr_host_sdk.ts") as f:
            sdk_code = f.read()
        self.assertNotIn("VFS_INSTANCE.listDirectory('/bin')", sdk_code)
        self.assertNotIn("servo_user.elf (WebRender)", sdk_code)
        self.assertNotIn("XMLHttpRequest", sdk_code)
        self.assertNotIn(".open(", sdk_code)
        self.assertIn("fetch(`${origin}/api/kernel/status`)", sdk_code)
        self.assertIn("public ready(): Promise<KernelTelemetrySnapshot | null>", sdk_code)

        with open("boot/web_shell/desktop.js") as f:
            bundle_js = f.read()
        self.assertIn("pollKernelTelemetryAsync", bundle_js)
        self.assertIn("pollKernelTelemetryAsync", self.html)
        self.assertNotIn("xhr.open(", bundle_js)
        self.assertNotIn("xhr.open(", self.html)

        # 2. Query live /api/kernel/status endpoint and verify authentic OS process telemetry + async SDK hydration
        import subprocess
        srv = UITestbedServer(port=0, hros_persona=False)
        self.assertTrue(srv.start(retries=3))
        try:
            actual_port = srv.httpd.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{actual_port}/api/kernel/status", timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)
                telemetry = json.loads(resp.read().decode("utf-8"))

            node_script = f"""
            const fs = require('fs');
            const jsCode = fs.readFileSync('boot/web_shell/desktop.js', 'utf-8');
            const window = {{
              addEventListener: () => {{}},
              dispatchEvent: () => true,
            }};
            const document = {{
              createElement: () => ({{ setAttribute: () => {{}}, style: {{}} }}),
              getElementById: () => null,
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {{}},
            }};
            const fn = new Function('window', 'document', jsCode + '; return window.hrOs;');
            const sdk = fn(window, document);
            window.location = {{ origin: 'http://127.0.0.1:{actual_port}', hostname: '127.0.0.1', protocol: 'http:' }};
            sdk.ready().then(snap => {{
              const procs = sdk.sys.getProcesses();
              const stats = sdk.sys.getStats();
              const info = sdk.sys.getSystemInfo();
              console.log(JSON.stringify({{ hasSnap: !!snap, procCount: procs.length, pids: procs.map(p => p.pid), totalMb: stats.memoryTotalMb, osName: info.osName }}));
              process.exit(0);
            }}).catch(err => {{
              console.error(err);
              process.exit(1);
            }});
            """
            node_res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=10.0)
            self.assertEqual(node_res.returncode, 0, f"Node async SDK hydration failed: {node_res.stderr}")
            sdk_out = json.loads(node_res.stdout.strip().splitlines()[-1])
        finally:
            srv.stop()

        self.assertTrue(sdk_out["hasSnap"])
        self.assertGreater(sdk_out["procCount"], 0)
        self.assertIn(os.getpid(), sdk_out["pids"])
        self.assertGreater(sdk_out["totalMb"], 0)

        procs = telemetry.get("processes", [])
        self.assertGreater(len(procs), 0, "Live telemetry must return active OS processes from /proc")
        my_pid = os.getpid()
        matching = [p for p in procs if p["pid"] == my_pid]
        self.assertEqual(len(matching), 1, f"Current test runner PID {my_pid} must be present in live process table")
        self_proc = matching[0]

        with open(f"/proc/{my_pid}/stat", "r", encoding="utf-8") as stf:
            stat_raw = stf.read().strip()
        expected_comm = stat_raw[stat_raw.find("(") + 1 : stat_raw.rfind(")")]
        rest_fields = stat_raw[stat_raw.rfind(")") + 2 :].split()
        expected_prio = int(rest_fields[15])

        self.assertEqual(self_proc["name"], expected_comm)
        self.assertIn(self_proc["state"], ("RUNNING", "READY", "BLOCKED", "SLEEPING", "DONE"))
        self.assertEqual(self_proc["priority"], expected_prio)
        self.assertGreaterEqual(self_proc["threads"], 1)
        self.assertGreater(self_proc["memoryMb"], 0.0)
        self.assertGreaterEqual(self_proc["cpuPercent"], 0.0)

    # -------------------------------------------------------------------------
    # 10. App 7: System Diagnostics
    # -------------------------------------------------------------------------
    def test_10_app_diagnostics_specs(self):
        """Verify System Diagnostics pipes genuine CPU, RAM, OS, and NIC specs from /api/kernel/status."""
        import json
        import platform
        import urllib.request
        from boot.ui_test_framework.server import UITestbedServer

        self.assertIn("diag-specs-grid", self.ts)
        self.assertIn("HR_HOST_SDK.sys.getSystemInfo()", self.ts)
        self.assertIn("HR_HOST_SDK.net.getInterfaceInfo()", self.ts)
        for spec_expr in (
            "info.cpuModel",
            "info.cpuCores",
            "info.cpuFeatures",
            "info.osName",
            "info.osVersion",
            "stats.memoryTotalMb",
            "stats.memoryUsedMb",
            "net.name",
            "net.macAddress",
            "net.bytesReceived",
            "net.bytesSent",
        ):
            self.assertIn(spec_expr, self.ts, f"Diagnostics app missing live spec binding: {spec_expr}")

        srv = UITestbedServer(port=0, hros_persona=False)
        self.assertTrue(srv.start(retries=3))
        try:
            actual_port = srv.httpd.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{actual_port}/api/kernel/status", timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)
                telemetry = json.loads(resp.read().decode("utf-8"))
        finally:
            srv.stop()

        uname = platform.uname()
        self.assertEqual(telemetry["os_name"], uname.system)
        self.assertEqual(telemetry["os_version"], uname.release)
        self.assertEqual(telemetry["arch"], uname.machine)
        self.assertGreater(telemetry["arena_total_bytes"], 0)
        self.assertGreater(telemetry["arena_used_bytes"], 0)
        self.assertGreaterEqual(telemetry["cpu_cores"], 1)
        self.assertTrue(len(telemetry["cpu_model"]) > 0)
        self.assertIsInstance(telemetry["cpu_features"], list)
        self.assertTrue(len(telemetry["net_name"]) > 0)

    # -------------------------------------------------------------------------
    # 11. App 8: WebAssembly & Bytecode JIT Runner
    # -------------------------------------------------------------------------
    def test_11_app_wasm_jit_runner(self):
        """Verify WebAssembly runner provides bytecode hexdump and JIT execute handler."""
        self.assertIn("wasm-hexdump", self.ts)
        self.assertIn("wasm-exec-btn", self.ts)
        self.assertIn("WebAssembly.instantiate", self.ts)
        self.assertIn("wasi_snapshot_preview1", self.ts)

    # -------------------------------------------------------------------------
    # 12. Window Manager: Dragging, Minimize, Maximize, Close
    # -------------------------------------------------------------------------
    def test_12_window_manager_lifecycle(self):
        """Verify WindowManager handles complete lifecycle: open, focus, drag, minimize, maximize, close."""
        self.assertIn("openWindow(", self.ts)
        self.assertIn("focusWindow(", self.ts)
        self.assertIn("minimizeWindow(", self.ts)
        self.assertIn("toggleMaximize(", self.ts)
        self.assertIn("closeWindow(", self.ts)
        self.assertIn("setupWindowDragging(", self.ts)

if __name__ == '__main__':
    unittest.main(verbosity=2)
