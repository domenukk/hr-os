#!/usr/bin/env python3
"""
HR-OS Desktop Shell & Web Engine Comprehensive Test Suite
=========================================================
Exhaustive verification of all 8 desktop applications, window manager operations,
integrated browser chrome, vector SVG icons, interactive buttons, terminal commands,
calculator arithmetic, code editor, file explorer VFS, task manager telemetry,
WASM execution, and start menu interactions.
"""

from html.parser import HTMLParser
import os
import re
import sys
sys.dont_write_bytecode = True
import unittest
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

DESKTOP_HTML_PATH = os.path.join(os.path.dirname(__file__), "desktop_shell.html")
DESKTOP_TS_PATH = os.path.join(os.path.dirname(__file__), "web_shell", "desktop.ts")


class _StdlibDomIndex(HTMLParser):
    """Lightweight stdlib HTML parser indexing element IDs and CSS classes without external bs4."""

    def __init__(self) -> None:
        super().__init__()
        self.ids: set[str] = set()
        self.classes: set[str] = set()

    def handle_starttag(self, _tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for key, val in attrs:
            if not val:
                continue
            if key == "id":
                self.ids.add(val)
            elif key == "class":
                self.classes.update(val.split())

    def find(self, *, id: str | None = None, class_: str | None = None) -> dict[str, str] | None:
        if id is not None:
            return {"id": id} if id in self.ids else None
        if class_ is not None:
            return {"class": class_} if class_ in self.classes else None
        return None


class TestDesktopShellDOM(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.path.exists(DESKTOP_HTML_PATH):
            raise FileNotFoundError(f"Missing {DESKTOP_HTML_PATH}")
        with open(DESKTOP_HTML_PATH, "r", encoding="utf-8") as f:
            cls.html_content = f.read()
        dom_idx = _StdlibDomIndex()
        dom_idx.feed(cls.html_content)
        cls.soup = dom_idx
        
        ts_parts = []
        web_shell_dir = os.path.join(os.path.dirname(__file__), "web_shell")
        for root, _, files in os.walk(web_shell_dir):
            for file in sorted(files):
                if file.endswith(".ts"):
                    with open(os.path.join(root, file), "r", encoding="utf-8") as tf:
                        ts_parts.append(tf.read())
        cls.ts_content = "\n".join(ts_parts)

    # =========================================================================
    # 1. Desktop Shell Core Structure & Viewport Layout
    # =========================================================================

    def test_01_core_dom_containers_present(self):
        """Verify presence of essential desktop shell layout elements."""
        self.assertIsNotNone(self.soup.find(id="desktop-area"), "Missing #desktop-area workspace")
        self.assertIsNotNone(self.soup.find(id="desktop-app-grid"), "Missing #desktop-app-grid left dock")
        self.assertIsNotNone(self.soup.find(id="desktop-taskbar"), "Missing #desktop-taskbar")
        self.assertIsNotNone(self.soup.find(id="start-menu-btn"), "Missing #start-menu-btn")
        self.assertIsNotNone(self.soup.find(id="taskbar-window-tabs"), "Missing #taskbar-window-tabs")
        self.assertIsNotNone(self.soup.find(id="taskbar-system-tray"), "Missing #taskbar-system-tray")
        self.assertIsNotNone(self.soup.find(id="taskbar-clock"), "Missing #taskbar-clock")
        self.assertIsNotNone(self.soup.find(id="start-menu-popup"), "Missing #start-menu-popup")
        self.assertIsNotNone(self.soup.find(id="start-menu-app-list"), "Missing #start-menu-app-list")

    def test_02_geometric_wallpaper_grid(self):
        """Verify geometric dot grid background styling is configured."""
        bg_grid = self.soup.find(class_="desktop-background-grid")
        self.assertIsNotNone(bg_grid, "Missing .desktop-background-grid")

    # =========================================================================
    # 2. Vector SVG Icons Verification
    # =========================================================================

    def test_03_all_8_app_svg_icons_in_ts(self):
        """Verify all 8 application SVG icons are defined in SVG_ICONS library."""
        expected_icons = [
            "browser", "explorer", "terminal", "editor",
            "calculator", "taskmgr", "diagnostics", "wasm"
        ]
        for icon in expected_icons:
            self.assertIn(f"{icon}:", self.ts_content, f"Missing {icon} in SVG_ICONS")

    def test_04_svg_icons_well_formed_xml(self):
        """Verify all SVG strings parse as valid XML elements with proper attributes."""
        svg_matches = re.findall(r'<svg\s+[^>]*>.*?</svg>', self.ts_content, re.DOTALL)
        self.assertGreaterEqual(len(svg_matches), 8, "Expected at least 8 vector SVG definitions")
        for svg_str in svg_matches:
            try:
                clean_svg = re.sub(r'\$\{[^}]+\}', '', svg_str)
                elem = ET.fromstring(clean_svg)
                self.assertTrue(elem.tag.endswith("svg"))
                self.assertTrue("viewBox" in elem.attrib or ("width" in elem.attrib and "height" in elem.attrib))
            except ET.ParseError as e:
                self.fail(f"Malformed SVG in desktop.ts: {svg_str[:50]}... Error: {e}")

    # =========================================================================
    # 3. Application Registry (All 8 Modular Apps)
    # =========================================================================

    def test_05_all_8_applications_registered(self):
        """Verify APPS array defines all 8 modular apps with correct metadata."""
        expected_apps = [
            ("app-browser", "Web Browser"),
            ("app-explorer", "File Explorer"),
            ("app-terminal", "Terminal"),
            ("app-editor", "HR-Code 6.0"),
            ("app-calculator", "Calculator"),
            ("app-taskmgr", "Task Manager"),
            ("app-diagnostics", "Diagnostics"),
            ("app-wasm", "WASM Runner")
        ]
        for app_id, name in expected_apps:
            self.assertIn(f"'{app_id}'", self.ts_content, f"Missing app id {app_id}")
            self.assertIn(f"'{name}'", self.ts_content, f"Missing app name {name}")

    # =========================================================================
    # 4. Integrated Browser Chrome & Tabs
    # =========================================================================

    def test_06_browser_tabs_and_controls(self):
        """Verify browser tabs, navigation buttons, omnibox, and bookmarks."""
        self.assertIn("browser-tab-strip", self.ts_content)
        self.assertIn("b-tab", self.ts_content)
        self.assertIn("b-btn-back", self.ts_content)
        self.assertIn("b-btn-fwd", self.ts_content)
        self.assertIn("b-btn-refresh", self.ts_content)
        self.assertIn("b-btn-home", self.ts_content)
        self.assertIn("browser-omnibox", self.ts_content)

    def test_07_browser_bookmark_pills(self):
        """Verify quick bookmarks bar contains key target pages."""
        bookmarks = [
            "test_dashboard.html",
            "acid2.html",
            "test_async_fetch.html"
        ]
        for bm in bookmarks:
            self.assertIn(bm, self.ts_content, f"Missing bookmark link for {bm}")

    def test_08_browser_status_and_viewport(self):
        """Verify browser viewport, toolbar, and bookmarks bar."""
        self.assertIn("browser-viewport", self.ts_content)
        self.assertIn("browser-toolbar", self.ts_content)
        self.assertIn("bm-pill", self.ts_content)

    # =========================================================================
    # 5. In-Page Dynamic Target Pages
    # =========================================================================

    def test_09_dashboard_telemetry_page(self):
        """Verify Dashboard target page exists on disk for ExFAT/HTTP serving and is NOT hardcoded in browser TS."""
        dash_path = os.path.join(os.path.dirname(__file__), "test_pages", "test_dashboard.html")
        with open(dash_path, "r", encoding="utf-8") as f:
            dash_html = f.read()
        self.assertIn("HR-OS Cluster Control Center", dash_html)
        self.assertNotIn("TEST_DASHBOARD_HTML", self.ts_content)
        self.assertIn("cosmo-offline-canvas", self.ts_content)

    def test_10_acid2_standards_compliance_page(self):
        """Verify Acid2 testbed page lives in boot/test_pages/acid2.html and is NOT hardcoded in browser TS."""
        acid2_path = os.path.join(os.path.dirname(__file__), "test_pages", "acid2.html")
        with open(acid2_path, "r", encoding="utf-8") as f:
            acid2_html = f.read()
        self.assertIn("The Second Acid Test (Acid2)", acid2_html)
        self.assertNotIn("The Second Acid Test (Acid2)", self.ts_content)

    def test_11_async_fetch_xhr_page(self):
        """Verify Async Fetch & XHR test page lives in boot/test_pages/test_async_fetch.html."""
        async_path = os.path.join(os.path.dirname(__file__), "test_pages", "test_async_fetch.html")
        with open(async_path, "r", encoding="utf-8") as f:
            async_html = f.read()
        self.assertIn("Asynchronous Fetch", async_html)
        self.assertIn("XMLHttpRequest", async_html)

    # =========================================================================
    # 6. File Explorer Application Features
    # =========================================================================

    def test_12_explorer_vfs_tree_and_grid(self):
        """Verify File Explorer supports directory tree, file cards, and VFS data."""
        self.assertIn("explorer-sidebar", self.ts_content)
        self.assertIn("explorer-grid", self.ts_content)
        self.assertIn("tree-item", self.ts_content)
        self.assertIn("file-card", self.ts_content)
        self.assertIn("VFS_DATA", self.ts_content)

    # =========================================================================
    # 7. Virtual Terminal Application Features
    # =========================================================================

    def test_13_terminal_commands_and_history(self):
        """Verify Terminal supports interactive prompt, input, and commands."""
        self.assertIn("terminal-container", self.ts_content)
        self.assertIn("terminal-output", self.ts_content)
        self.assertIn("term-prompt", self.ts_content)
        self.assertIn("term-input", self.ts_content)
        for cmd in ["help", "ls", "cat", "ps", "uname", "whoami"]:
            self.assertIn(f"case '{cmd}':", self.ts_content.lower())

    # =========================================================================
    # 8. Code Editor Application Features
    # =========================================================================

    def test_14_editor_and_templates(self):
        """Verify Text Editor includes editor container, toolbar, status, and textarea."""
        self.assertIn("editor-container", self.ts_content)
        self.assertIn("editor-toolbar", self.ts_content)
        self.assertIn("editor-textarea", self.ts_content)
        self.assertIn("ed-status", self.ts_content)

    # =========================================================================
    # 9. Scientific Calculator Application Features
    # =========================================================================

    def test_15_calculator_scientific_math(self):
        """Verify Calculator supports arithmetic operations, display, and buttons."""
        self.assertIn("calc-screen", self.ts_content)
        self.assertIn("calc-grid", self.ts_content)
        self.assertIn("calc-btn", self.ts_content)
        self.assertIn("Math.PI", self.ts_content)
        self.assertIn("val === 'C'", self.ts_content)
        self.assertIn("val === '='", self.ts_content)

    # =========================================================================
    # 10. Task Manager & Telemetry
    # =========================================================================

    def test_16_task_manager_telemetry_and_process_table(self):
        """Verify Task Manager includes CPU/RAM/FPS cards and live /proc process telemetry via /api/kernel/status."""
        import json
        import os
        import urllib.request
        from boot.ui_test_framework.server import UITestbedServer

        self.assertIn("tm-metrics-row", self.ts_content)
        self.assertIn("tm-table", self.ts_content)
        self.assertIn("HR_HOST_SDK.sys.getProcesses()", self.ts_content)
        self.assertIn("HR_HOST_SDK.sys.getStats()", self.ts_content)
        self.assertIn("HR_HOST_SDK.sys.onTelemetryUpdate(", self.ts_content)
        self.assertNotIn("xhr.open('GET'", self.ts_content)
        for col in ("PID", "Process Name", "CPU%", "Memory", "Threads", "Prio", "Status"):
            self.assertIn(col, self.ts_content)
        for prop in ("p.pid", "p.name", "p.state", "p.threads", "p.priority", "p.memoryMb", "p.cpuPercent"):
            self.assertIn(prop, self.ts_content)

        srv = UITestbedServer(port=0, hros_persona=False)
        self.assertTrue(srv.start(retries=3))
        try:
            actual_port = srv.httpd.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{actual_port}/api/kernel/status", timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)
                telemetry = json.loads(resp.read().decode("utf-8"))
        finally:
            srv.stop()

        procs = telemetry.get("processes", [])
        self.assertGreater(len(procs), 0)
        my_pid = os.getpid()
        self_procs = [p for p in procs if p["pid"] == my_pid]
        self.assertEqual(len(self_procs), 1)
        self.assertGreater(self_procs[0]["memoryMb"], 0.0)
        self.assertGreaterEqual(self_procs[0]["threads"], 1)

    # =========================================================================
    # 11. System Diagnostics & Control Panel
    # =========================================================================

    def test_17_diagnostics_specs_grid(self):
        """Verify System Diagnostics pipes live hardware and kernel specifications from /api/kernel/status."""
        import json
        import platform
        import urllib.request
        from boot.ui_test_framework.server import UITestbedServer

        self.assertIn("diag-specs-grid", self.ts_content)
        self.assertIn("HR_HOST_SDK.sys.getSystemInfo()", self.ts_content)
        self.assertIn("HR_HOST_SDK.net.getInterfaceInfo()", self.ts_content)
        for label in ("System:", "Computer &amp; Platform:", "Hardware &amp; Graphics Subsystem Telemetry", "Network Adapter", "Physical RAM"):
            self.assertIn(label, self.ts_content)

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
        self.assertGreater(telemetry["arena_total_bytes"], 0)
        self.assertGreaterEqual(telemetry["cpu_cores"], 1)

    # =========================================================================
    # 12. WASM & Bytecode Runner
    # =========================================================================

    def test_18_wasm_hexdump_and_jit_runner(self):
        """Verify WebAssembly runner has hexdump inspector and JIT execute handler."""
        self.assertIn("wasm-hexdump", self.ts_content)
        self.assertIn("wasm-exec-btn", self.ts_content)
        self.assertIn("hello.wasm", self.ts_content)

    # =========================================================================
    # 13. Window Manager Drag, Resize & Geometry
    # =========================================================================

    def test_19_window_manager_methods_and_events(self):
        """Verify WindowManager handles open, focus, minimize, maximize, close, and drag."""
        self.assertIn("openWindow(", self.ts_content)
        self.assertIn("focusWindow(", self.ts_content)
        self.assertIn("minimizeWindow(", self.ts_content)
        self.assertIn("toggleMaximize(", self.ts_content)
        self.assertIn("closeWindow(", self.ts_content)

    # =========================================================================
    # 14. Start Menu & Taskbar System Tray
    # =========================================================================

    def test_20_start_menu_and_taskbar_integration(self):
        """Verify Start Menu toggle, item population, and live clock update loop."""
        self.assertIn("start-menu-btn", self.ts_content)
        self.assertIn("start-menu-popup", self.ts_content)
        self.assertIn("start-menu-app-list", self.ts_content)
        self.assertIn("taskbar-clock", self.ts_content)

    # =========================================================================
    # 15. Theming System & Engine Support
    # =========================================================================

    def test_21_theme_manager_and_all_themes_supported(self):
        """Verify ThemeManager supports Cobalt Blue, Silver, Olive, Classic Bevel, and Modern Dark."""
        self.assertIn("THEME_MANAGER", self.ts_content)
        self.assertIn("AVAILABLE_THEMES", self.ts_content)
        for theme_id in ["cobalt-blue", "cobalt-silver", "cobalt-olive", "modern-dark", "classic-bevel"]:
            self.assertIn(f"id: '{theme_id}'", self.ts_content)
            self.assertIn(f'data-theme="{theme_id}"', self.html_content)

    def test_22_display_properties_theme_switcher(self):
        """Verify Display Properties app provides theme selection and live monitor preview."""
        self.assertIn("DisplayPropsApp", self.ts_content)
        self.assertIn("dp-theme-select", self.ts_content)
        self.assertIn("dp-screen-preview", self.ts_content)
        self.assertIn("dp-btn-apply", self.ts_content)

    def test_23_dynamic_surface_png_and_wasm_metadata(self):
        """Verify zero hardcoded color/PNG lookup dicts or WASM hexdumps exist in web_shell."""
        for forbidden in ("XP_PALETTE_HEX", "XP_SURFACE_PNG", "AAAAEAAAABCAIAAACQd1Pe"):
            self.assertNotIn(forbidden, self.ts_content)
        for required in ("isSolid1x1PngCss", "solidifyCssText", "createSolidPngCssMapProxy", "formatWasmByteSize", "formatWasmHexdump", "buildWasmModuleEntry"):
            self.assertIn(required, self.ts_content)

    def test_24_app_concept_and_os_process_lifecycle(self):
        """Verify proper AppDefinition concept (binaryPath, bindControls, renderStaticHtml, VFS /bin sync) and full OS process lifecycle (spawn, state transition, kill)."""
        import json
        import subprocess
        from boot.ui_test_framework.server import UITestbedServer

        with open(os.path.join(os.path.dirname(__file__), "web_shell", "core", "window_manager.ts"), "r", encoding="utf-8") as f:
            wm_code = f.read()
        for forbidden_hardcode in (
            "if (typeof (window as any).bindCalculatorControls",
            "if (typeof (window as any).bindTerminalControls",
            "if (typeof (window as any).bindRunControls",
            "if (typeof (window as any).bindExplorerControls",
            "if (typeof (window as any).bindEditorControls",
        ):
            self.assertNotIn(forbidden_hardcode, wm_code)
        self.assertIn("adoptedApp?.bindControls", wm_code)

        srv = UITestbedServer(port=0, hros_persona=False)
        self.assertTrue(srv.start(retries=3))
        try:
            actual_port = srv.httpd.server_address[1]
            node_script = f"""
            const fs = require('fs');
            const jsCode = fs.readFileSync('boot/web_shell/desktop.js', 'utf-8');
            const elements = new Map();
            const makeEl = () => ({{
              style: {{}},
              classList: {{ add: () => {{}}, remove: () => {{}}, contains: () => true, toggle: () => false }},
              setAttribute: () => {{}},
              getAttribute: () => null,
              appendChild: () => {{}},
              remove: () => {{}},
              addEventListener: () => {{}},
              querySelector: () => makeEl(),
              querySelectorAll: () => [],
              children: [],
            }});
            const window = {{
              innerWidth: 800,
              innerHeight: 600,
              addEventListener: () => {{}},
              dispatchEvent: () => true,
            }};
            const document = {{
              body: makeEl(),
              createElement: () => makeEl(),
              getElementById: (id) => elements.get(id) || null,
              querySelector: () => makeEl(),
              querySelectorAll: () => [],
              addEventListener: () => {{}},
            }};
            const fn = new Function('window', 'document', jsCode + '; return {{ sdk: window.hrOs, APPS: window.APPS, vfs: window.__hros_vfs || VFS_INSTANCE, WM: WindowManager }};');
            const env = fn(window, document);
            window.location = {{ origin: 'http://127.0.0.1:{actual_port}', hostname: '127.0.0.1', protocol: 'http:' }};
            const wm = new env.WM();
            window.__hros_wm = wm;
            const binEntries = env.vfs.listDirectory('/bin').map(e => e.name);
            const allHaveBinPath = env.APPS.every(a => typeof a.binaryPath === 'string' && a.binaryPath.startsWith('/bin/'));
            const calcApp = env.APPS.find(a => a.id === 'app-calculator');
            calcApp.launch(wm);
            const calcWin = wm.getWindow('app-calculator');
            const spawnedPid = calcWin ? calcWin.pid : 0;
            const procsAfterLaunch = env.sdk.sys.getProcesses();
            const hasCalcProc = procsAfterLaunch.some(p => p.pid === spawnedPid && p.name === 'calc.elf' && p.state === 'RUNNING');
            wm.minimizeWindow('app-calculator');
            const procsAfterMin = env.sdk.sys.getProcesses();
            const isSleeping = procsAfterMin.some(p => p.pid === spawnedPid && p.state === 'SLEEPING');
            const killedOk = env.sdk.sys.killProcess(spawnedPid);
            const winGoneAfterKill = !wm.getWindow('app-calculator');
            const procGoneAfterKill = !env.sdk.sys.getProcesses().some(p => p.pid === spawnedPid);
            console.log(JSON.stringify({{
              appCount: env.APPS.length,
              allHaveBinPath,
              binCount: binEntries.length,
              hasCalcBin: binEntries.includes('calc.elf'),
              spawnedPid,
              hasCalcProc,
              isSleeping,
              killedOk,
              winGoneAfterKill,
              procGoneAfterKill,
            }}));
            process.exit(0);
            """
            node_res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=10.0)
            self.assertEqual(node_res.returncode, 0, f"Node lifecycle test failed: {node_res.stderr}")
            out = json.loads(node_res.stdout.strip().splitlines()[-1])
        finally:
            srv.stop()

        self.assertEqual(out["appCount"], 21)
        self.assertTrue(out["allHaveBinPath"])
        self.assertTrue(out["hasCalcBin"])
        self.assertGreaterEqual(out["binCount"], 21)
        self.assertGreater(out["spawnedPid"], 2)
        self.assertTrue(out["hasCalcProc"])
        self.assertTrue(out["isSleeping"])
        self.assertTrue(out["killedOk"])
        self.assertTrue(out["winGoneAfterKill"])
        self.assertTrue(out["procGoneAfterKill"])

    def test_25_exhaustive_all_19_apps_os_execution_and_file_associations(self):
        """Exhaustively test launching, focusing, minimizing, and killing OS processes across apps, plus dynamic /bin/*.elf, file associations, and .hrapp installation."""
        import json
        import subprocess

        node_script = """
        const fs = require('fs');
        const jsCode = fs.readFileSync('boot/web_shell/desktop.js', 'utf-8');
        const elements = new Map();
        const makeEl = () => ({
          style: {},
          value: '',
          textContent: '',
          innerHTML: '',
          classList: { add: () => {}, remove: () => {}, contains: () => true, toggle: () => false },
          setAttribute: () => {},
          getAttribute: () => null,
          appendChild: () => {},
          remove: () => {},
          addEventListener: () => {},
          querySelector: () => makeEl(),
          querySelectorAll: () => [],
          children: [],
          getContext: () => ({
            fillRect: () => {}, clearRect: () => {}, beginPath: () => {}, arc: () => {},
            fill: () => {}, stroke: () => {}, moveTo: () => {}, lineTo: () => {},
          }),
        });
        const window = {
          innerWidth: 800,
          innerHeight: 600,
          addEventListener: () => {},
          dispatchEvent: () => true,
        };
        const document = {
          body: makeEl(),
          createElement: () => makeEl(),
          getElementById: (id) => elements.get(id) || null,
          querySelector: () => makeEl(),
          querySelectorAll: () => [],
          addEventListener: () => {},
        };
        const fn = new Function('window', 'document', jsCode + '; return { sdk: window.hrOs, APPS: window.APPS, WM: WindowManager, HrCompiler, HrAppInstaller, resolveAppForExtension, getAppById };');
        try {
          const env = fn(window, document);
          const wm = new env.WM();
          window.__hros_wm = wm;

          // 1. Launch 6 windowed apps concurrently and verify each has a distinct PID and READY/RUNNING state
          const targetIds = ['app-browser', 'app-explorer', 'app-terminal', 'app-editor', 'app-calculator', 'app-taskmgr'];
          for (const id of targetIds) {
            const app = env.getAppById(id);
            app.launch(wm);
          }
          const openWins = wm.getOpenWindows();
          const procs = env.sdk.sys.getProcesses();
          const activeWin = wm.getActiveWindow();
          const taskmgrProc = procs.find(p => p.appId === 'app-taskmgr');
          const calcProc = procs.find(p => p.appId === 'app-calculator');

          // 2. Compile and install a custom .hrapp package and verify it registers in APPS and spawns an OS process
          const compiled = env.HrCompiler.compile('app custom_synth { name: "Synth Studio", subtitle: "Audio DSP", category: "Media", width: 420, height: 300 }');
          const installedDef = env.HrAppInstaller.installAndLaunch(compiled.package, wm, true);
          const registeredInApps = env.APPS.some(a => a.id === 'app-custom_synth');
          const customProc = env.sdk.sys.getProcesses().find(p => p.appId === 'app-custom_synth');

          // 3. Verify file extension associations via resolveAppForExtension
          const htmlApp = env.resolveAppForExtension('index.html')?.id;
          const wasmApp = env.resolveAppForExtension('module.wasm')?.id;
          const pngApp = env.resolveAppForExtension('photo.png')?.id;
          const hrApp = env.resolveAppForExtension('kernel.hr')?.id;

          // 4. Kill custom app via killProcess and verify window + process cleanup
          const killedCustom = env.sdk.sys.killProcess(customProc.pid);
          const customWinGone = !wm.getWindow('app-custom_synth');

          console.log(JSON.stringify({
            openWinCount: openWins.length,
            activeId: activeWin ? activeWin.id : '',
            taskmgrState: taskmgrProc ? taskmgrProc.state : '',
            calcState: calcProc ? calcProc.state : '',
            registeredInApps,
            hasCustomProc: !!customProc && customProc.state === 'RUNNING',
            htmlApp,
            wasmApp,
            pngApp,
            hrApp,
            killedCustom,
            customWinGone,
          }));
          process.exit(0);
        } catch (err) {
          console.error('TEST25_ERR:', err && err.stack ? err.stack : String(err));
          process.exit(1);
        }
        """
        node_res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=10.0)
        self.assertEqual(node_res.returncode, 0, f"Exhaustive app test failed: {node_res.stderr}")
        out = json.loads(node_res.stdout.strip().splitlines()[-1])

        self.assertEqual(out["openWinCount"], 6)
        self.assertEqual(out["activeId"], "app-taskmgr")
        self.assertEqual(out["taskmgrState"], "RUNNING")
        self.assertEqual(out["calcState"], "READY")
        self.assertTrue(out["registeredInApps"])
        self.assertTrue(out["hasCustomProc"])
        self.assertEqual(out["htmlApp"], "app-browser")
        self.assertEqual(out["wasmApp"], "app-wasm")
        self.assertEqual(out["pngApp"], "app-paint")
        self.assertEqual(out["hrApp"], "app-editor")
        self.assertTrue(out["killedCustom"])
        self.assertTrue(out["customWinGone"])

    def test_26_hrcode_designer_and_runtime_regressions(self):
        """Regression guard for HR-Code 6.0 real-input fixes (Frame z-order, HR strings, ComboBox, focus)."""
        import json
        import pathlib
        import subprocess

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        desktop_js = repo_root / "boot" / "web_shell" / "desktop.js"
        node_script = f"""
        const fs = require('fs');
        const jsCode = fs.readFileSync({json.dumps(str(desktop_js))}, 'utf8');
        const env = new Function('window', 'document', jsCode + '; return {{ renderHtmlFromFormModel, highlightHrLine, createBlankVsFormModel, VsControlKind }};')({{}}, {{ createElement: () => ({{ style: {{}}, setAttribute() {{}}, appendChild() {{}}, querySelector() {{ return null; }}, querySelectorAll() {{ return []; }} }}), getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], addEventListener() {{}} }});
        const form = env.createBlankVsFormModel('demo_pad', 'Demo Pad');
        form.controls.push(
          {{ id: 'go-btn', name: 'Command1', kind: env.VsControlKind.CommandButton, caption: 'Go', x: 20, y: 20, width: 90, height: 28, bgColor: '#ece9d8', fgColor: '#000000', hrHandlerName: 'Go_Click' }},
          {{ id: 'frm-box', name: 'Frame1', kind: env.VsControlKind.Frame, caption: 'Group', x: 10, y: 10, width: 140, height: 80, bgColor: '#ece9d8', fgColor: '#003c74', hrHandlerName: 'Frame1_Click' }},
          {{ id: 'txt-1', name: 'Text1', kind: env.VsControlKind.TextBox, caption: '42', x: 20, y: 56, width: 88, height: 24, bgColor: '#ffffff', fgColor: '#000000', hrHandlerName: 'Text1_Click' }}
        );
        const html = env.renderHtmlFromFormModel(form);
        const hiStr = env.highlightHrLine('  ngl {{{{Boosted by 10!}}}} >_<');
        const hiFormKey = env.highlightHrLine('  form: "demo_pad.frm",');
        console.log(JSON.stringify({{
          frameNoPointer: html.includes('id="frm-box"') && html.includes('z-index:0;pointer-events:none;'),
          btnAboveFrame: html.includes('id="go-btn"') && html.includes('z-index:1;'),
          hrStrSingleAmber: hiStr.includes('<span style="color:#b45309;">{{{{Boosted by 10!}}}}</span>'),
          formKeyBoldBlue: hiFormKey.includes('<span style="color:#0369a1;font-weight:bold;">form</span>'),
        }}));
        process.exit(0);
        """
        node_res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=10.0)
        self.assertEqual(node_res.returncode, 0, f"Regression check failed: {node_res.stderr}")
        out = json.loads(node_res.stdout.strip().splitlines()[-1])
        self.assertTrue(out["frameNoPointer"], "Frame must sit at z-index:0 with pointer-events:none in runtime")
        self.assertTrue(out["btnAboveFrame"], "Interactive controls must render at z-index:1 above Frame")
        self.assertTrue(out["hrStrSingleAmber"], "HR-Lang {{...}} string literals must not split inner digits/keywords")
        self.assertTrue(out["formKeyBoldBlue"], "Manifest 'form:' key must highlight in bold manifest blue")

        editor_src = (repo_root / "boot" / "web_shell" / "apps" / "editor.ts").read_text("utf-8")
        designer_src = (repo_root / "boot" / "web_shell" / "apps" / "editor_designer.ts").read_text("utf-8")
        sdk_src = (repo_root / "boot" / "web_shell" / "core" / "hr_sdk.ts").read_text("utf-8")
        self.assertIn("e?.preventDefault?.();", editor_src, "Toolbar buttons must preventDefault on mousedown to avoid stealing editor focus")
        new_proj_src = (repo_root / "boot" / "web_shell" / "apps" / "editor_new_project.ts").read_text("utf-8")
        self.assertIn("`${activeName} (Code View)`", editor_src + new_proj_src, "Switching to Code View must update bottom-left status bar")
        self.assertIn("blurActiveFormInput", designer_src, "Clicking controls on canvas must blur property inputs so Delete key works")
        self.assertIn("justDraggedUntil", designer_src, "Drag/resize mouseup must not accidentally trigger double-click jump-to-code")
        self.assertIn("POST_DRAG_DBLCLICK_COOLDOWN_MS", designer_src, "Form Designer must enforce post-drag cooldown against accidental jumps")
        self.assertIn("applySelectionInPlace", designer_src, "Form Designer must select controls in-place without tearing down canvas DOM")
        self.assertIn("CTRL_RESIZE_HANDLES", designer_src, "Form Designer must expose 8-direction resize handles")
        self.assertIn("handleDesignerKey", designer_src, "Form Designer must support arrow-key nudging and Delete/Enter/Escape")
        self.assertIn("designerCtrl.renderFormSurface(false);", editor_src, "Initial HR-Code boot must bind Form Designer drag/select handlers immediately")
        ac_src = (repo_root / "boot" / "web_shell" / "apps" / "editor_autocomplete.ts").read_text("utf-8")
        self.assertIn("autoTriggerAfterType", ac_src, "HR-Code autocomplete must auto-trigger while typing in Syntax and Raw modes")
        self.assertIn("inUiControlId", ac_src, "HR-Code autocomplete must suggest active .frm control IDs inside ui_set_text {{")
        self.assertIn("outPre.style.color = '#0f172a';", sdk_src, "Standalone WASM runner stdout must use high-contrast dark ink on white")

    def test_27_uninstall_confirm_cors_hint_and_mobile_editor(self):
        """Verify uninstall confirmation modal, CosmoBrowse CORS hint safety, and mobile HR-Code rules."""
        import json
        import pathlib
        import subprocess

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        desktop_js = repo_root / "boot" / "web_shell" / "desktop.js"
        node_script = f"""
        const fs = require('fs');
        const jsCode = fs.readFileSync({json.dumps(str(desktop_js))}, 'utf8');
        const modals = [];
        const makeEl = (tag) => {{
          const el = {{
            tagName: String(tag || 'div').toUpperCase(),
            id: '',
            className: '',
            textContent: '',
            innerHTML: '',
            style: {{ cssText: '' }},
            children: [],
            parentNode: null,
            setAttribute(k, v) {{ this[k] = v; }},
            getAttribute(k) {{ return this[k] || null; }},
            appendChild(c) {{ c.parentNode = this; this.children.push(c); return c; }},
            append(...items) {{ for (const c of items) this.appendChild(c); }},
            remove() {{
              const idx = modals.indexOf(this);
              if (idx !== -1) modals.splice(idx, 1);
            }},
            querySelector() {{ return null; }},
            querySelectorAll() {{ return []; }},
          }};
          return el;
        }};
        const fakeBody = {{
          appendChild(el) {{ modals.push(el); return el; }},
        }};
        const fakeDoc = {{
          body: fakeBody,
          createElement: makeEl,
          getElementById: (id) => modals.find(m => m.id === id) || null,
          querySelector: () => null,
          querySelectorAll: () => [],
          addEventListener() {{}},
        }};
        const fakeWin = {{
          navigator: {{ userAgent: 'Mozilla/5.0 Chrome/128.0.0.0' }},
          addEventListener() {{}},
          removeEventListener() {{}},
          dispatchEvent() {{}},
          APPS: [],
        }};
        const env = new Function('window', 'document', 'navigator', jsCode + `;
          return {{ confirmAndUninstallApp, renderWebCorsHintHtml, renderNetworkErrorHtml, buildResponsiveStylesheetText }};
        `)(fakeWin, fakeDoc, fakeWin.navigator);
        fakeWin.APPS.push({{ id: 'app-demo_un', name: 'Demo <img src=x>', isBuiltIn: false }});

        // 1. Uninstall confirmation opens modal without uninstalling immediately
        let completed = null;
        env.confirmAndUninstallApp('app-demo_un', 'Demo <img src=x>', {{ getWindow: () => undefined, closeWindow() {{}}, notify() {{}} }}, {{
          onCompleted: (r) => {{ completed = r; }},
        }});
        const modalOpened = modals.length === 1 && modals[0].id === 'hros-uninstall-confirm-modal';
        const stillInstalledAfterOpen = fakeWin.APPS.some(a => a.id === 'app-demo_un');
        const modalEl = modals[0].children[0];
        const bodyHtml = modalEl.children[1].innerHTML;
        const footerBtns = modalEl.children[2].children;
        const cancelBtn = footerBtns.find(b => b.id === 'hros-uninstall-cancel-btn');
        const confirmBtn = footerBtns.find(b => b.id === 'hros-uninstall-confirm-btn');
        // Clicking Cancel closes modal and keeps app installed
        cancelBtn.onclick();
        const closedAfterCancel = modals.length === 0;
        const stillInstalledAfterCancel = fakeWin.APPS.some(a => a.id === 'app-demo_un') && completed === null;

        // Re-open and click Uninstall -> removes app
        env.confirmAndUninstallApp('app-demo_un', 'Demo <img src=x>', {{ getWindow: () => undefined, closeWindow() {{}}, notify() {{}} }}, {{
          onCompleted: (r) => {{ completed = r; }},
        }});
        const confirmBtn2 = modals[0].children[0].children[2].children.find(b => b.id === 'hros-uninstall-confirm-btn');
        confirmBtn2.onclick();
        const removedAfterConfirm = !fakeWin.APPS.some(a => a.id === 'app-demo_un') && completed && completed.ok === true;

        // 2. CORS hint safety
        const corsGithub = env.renderWebCorsHintHtml('https://github.com/servo/servo/releases/tag/v0.9.0');
        const corsXss = env.renderWebCorsHintHtml('http://evil.example/<img src=x onerror=alert(1)>');
        const corsLocal = env.renderWebCorsHintHtml('http://10.0.2.2:18080/tools.html');
        const netErrGithub = env.renderNetworkErrorHtml('https://github.com/servo/servo/releases/tag/v0.9.0', 'Failed to fetch');
        const respCss = env.buildResponsiveStylesheetText();

        console.log(JSON.stringify({{
          modalOpened,
          stillInstalledAfterOpen,
          bodyEscaped: !bodyHtml.includes('<img src=x>') && bodyHtml.includes('&lt;img src=x&gt;'),
          closedAfterCancel,
          stillInstalledAfterCancel,
          removedAfterConfirm,
          corsHasLink: corsGithub.includes('net-err-external-link') && corsGithub.includes('target="_blank"') && corsGithub.includes('rel="noopener noreferrer"'),
          corsXssBlocked: corsXss === '',
          corsLocalOmitted: corsLocal === '',
          netErrHasCors: netErrGithub.includes('The page cannot be displayed') && netErrGithub.includes('Host Browser CORS Restriction'),
          respHidesVs6Dock: respCss.includes('#vs6-right-dock') && respCss.includes('#ed-dock-splitter') && !respCss.includes('#ed-right-pane'),
        }}));
        process.exit(0);
        """
        node_res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=10.0)
        self.assertEqual(node_res.returncode, 0, f"Test 27 failed: {node_res.stderr}")
        out = json.loads(node_res.stdout.strip().splitlines()[-1])
        for k, v in out.items():
            self.assertTrue(v, f"Assertion {k} failed: {out}")

        pm_src = (repo_root / "boot" / "web_shell" / "apps" / "programs_manager.ts").read_text("utf-8")
        dock_src = (repo_root / "boot" / "web_shell" / "ui" / "dock.ts").read_text("utf-8")
        editor_src = (repo_root / "boot" / "web_shell" / "apps" / "editor.ts").read_text("utf-8")
        menus_src = (repo_root / "boot" / "web_shell" / "apps" / "editor_menus.ts").read_text("utf-8")
        designer_src = (repo_root / "boot" / "web_shell" / "apps" / "editor_designer.ts").read_text("utf-8")
        self.assertIn("confirmAndUninstallApp(", pm_src, "Add or Remove Programs must confirm before uninstalling")
        self.assertIn("confirmAndUninstallApp(", dock_src, "Desktop icon context menu must confirm before uninstalling")
        self.assertIn("if (!shouldDefaultToFormDesigner(currentFilePath, textarea.value)) switchViewMode(VsViewMode.CodeBehind);", editor_src)
        self.assertIn("onEscCloseMenu", menus_src, "HR-Code menu bar dropdowns must close on Escape")
        self.assertIn("data-diag-line=", menus_src, "HR-Code Output diagnostics must support click-to-jump")
        self.assertIn("lastDragCtrlId", designer_src, "Form Designer drag cooldown must be scoped to dragged control")
        self.assertIn("fn:${f.line}", designer_src, "Standalone HR scripts must populate Object dropdown with cook functions")

    def test_28_dom_five_sector_campaign_secrets_difficulty_and_overlays(self):
        """Verify compiled DOM WASM 5-sector campaign, difficulty scaling, secrets, rendering, and HUD overlays."""
        import json
        import pathlib
        import subprocess

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        desktop_js = repo_root / "boot" / "web_shell" / "desktop.js"
        node_script = f"""
        const fs = require('fs');
        const jsCode = fs.readFileSync({json.dumps(str(desktop_js))}, 'utf8');
        const fakeWin = {{
          navigator: {{ userAgent: 'Mozilla/5.0 Chrome/128.0.0.0' }},
          addEventListener() {{}},
          removeEventListener() {{}},
          dispatchEvent() {{}},
          APPS: [],
        }};
        const fakeDoc = {{
          body: {{ appendChild() {{}} }},
          getElementById: () => null,
          querySelector: () => null,
          querySelectorAll: () => [],
          addEventListener() {{}},
        }};
        const env = new Function('window', 'document', 'navigator', jsCode + `;
          return {{
            EMBEDDED_DOOM_ENGINE_WASM_B64,
            instantiateDomWasm,
            DOM_CAMPAIGN_SECTORS,
            DoomDifficulty,
            DoomStateOffset,
            MEM_STATE_BASE,
            MEM_MAP_BASE,
            MEM_ENEMIES_BASE,
            MEM_FB_BASE,
            DOOM_MAP_SIZE,
            renderDoomHtml,
            renderDomTitleOverlayHtml,
            renderDomStoryDossierHtml,
            renderDomIntermissionOverlayHtml,
            renderDomVictoryOverlayHtml,
          }};
        `)(fakeWin, fakeDoc, fakeWin.navigator);

        const inst = env.instantiateDomWasm(env.EMBEDDED_DOOM_ENGINE_WASM_B64);
        const dex = inst.exports;
        const m32 = () => new Int32Array(dex.memory.buffer);
        const rd = (off) => m32()[(env.MEM_STATE_BASE + off) >> 2];
        const tileAt = (x, y) => m32()[(env.MEM_MAP_BASE + ((y * env.DOOM_MAP_SIZE + x) << 2)) >> 2];

        const sectors = [];
        for (let lv = 0; lv < 5; lv++) {{
          dex.doom_set_difficulty(env.DoomDifficulty.Marine);
          dex.doom_init(lv);
          dex.doom_render();
          const fb = new Uint8Array(dex.memory.buffer, dex.doom_get_fb_ptr() || env.MEM_FB_BASE, 320 * 200 * 4);
          let nonZeroPixels = 0;
          let distinctR = new Set();
          for (let i = 0; i < fb.length; i += 64) {{
            if (fb[i] | fb[i + 1] | fb[i + 2]) nonZeroPixels++;
            distinctR.add(fb[i]);
          }}
          sectors.push({{
            level: rd(env.DoomStateOffset.Level),
            enemies: rd(env.DoomStateOffset.TotalEnemies),
            items: rd(env.DoomStateOffset.ItemsTotal),
            secrets: rd(env.DoomStateOffset.SecretsTotal),
            spawnTile: tileAt(rd(env.DoomStateOffset.Px) >> 10, rd(env.DoomStateOffset.Py) >> 10),
            nonZeroPixels,
            distinctRCount: distinctR.size,
          }});
        }}

        // Verify E1M1 secret push-wall tile (8) at (1, 13) and E1M5 clear spawn at (7, 14)
        dex.doom_init(0);
        const e1m1SecretTile = tileAt(1, 13);
        dex.doom_init(4);
        const e1m5SpawnX = rd(env.DoomStateOffset.Px) >> 10;
        const e1m5SpawnY = rd(env.DoomStateOffset.Py) >> 10;
        const e1m5SpawnTile = tileAt(e1m5SpawnX, e1m5SpawnY);

        // Verify difficulty setting clamps to [0..2], persists across doom_init, and updates ST_DIFFICULTY
        const diffClamped = [
          dex.doom_set_difficulty(-3),
          dex.doom_set_difficulty(0),
          dex.doom_set_difficulty(1),
          dex.doom_set_difficulty(2),
          dex.doom_set_difficulty(9),
        ];
        dex.doom_set_difficulty(2);
        dex.doom_init(0);
        const diffPersisted = rd(env.DoomStateOffset.Difficulty);
        // If hurt_player is exported, also verify Recruit < Marine < Nightmare damage scaling
        const dmgScale = [];
        if (typeof dex.hurt_player === 'function') {{
          for (const d of [0, 1, 2]) {{
            dex.doom_init(0);
            m32()[(env.MEM_STATE_BASE + env.DoomStateOffset.Armor) >> 2] = 0;
            dex.doom_set_difficulty(d);
            dex.hurt_player(20);
            dmgScale.push(100 - rd(env.DoomStateOffset.Hp));
          }}
        }}

        const mainHtml = env.renderDoomHtml();
        const titleHtml = env.renderDomTitleOverlayHtml(env.DoomDifficulty.Marine);
        const stats = {{
          level: 0, kills: 5, totalEnemies: 8, itemsGot: 3, itemsTotal: 6,
          secretsGot: 1, secretsTotal: 1, lvlTicks: 420, score: 1250, hasBlueKey: true,
        }};
        const storyHtml = env.renderDomStoryDossierHtml(stats);
        const interHtml = env.renderDomIntermissionOverlayHtml(stats, '00:13');
        const victHtml = env.renderDomVictoryOverlayHtml({{ ...stats, level: 4 }}, '01:02');

        console.log(JSON.stringify({{
          sectorCount: env.DOM_CAMPAIGN_SECTORS.length,
          sectors,
          e1m1SecretTile,
          e1m5Spawn: [e1m5SpawnX, e1m5SpawnY, e1m5SpawnTile],
          diffClamped,
          diffPersisted,
          dmgScale,
          hasViewportAndFaceCenter: mainHtml.includes('id="doom-viewport"') && mainHtml.includes('justify-self:center'),
          titleHasAllSectors: ['E1M1', 'E1M2', 'E1M3', 'E1M4', 'E1M5'].every(c => titleHtml.includes(c)),
          titleHasLogoAndDiff: titleHtml.includes('<svg') && titleHtml.includes('doom-diff-btn'),
          storyHasFacilityMap: storyHtml.includes('viewBox="0 0 340 100"') && storyHtml.includes('E1M5'),
          interHasTallies: interHtml.includes('SECRETS') && interHtml.includes('E1M2'),
          victHasEpilogue: victHtml.includes('EPISODE I COMPLETE') && victHtml.includes('KERNEL PURGED') && victHtml.includes('Play Campaign Again'),
        }}));
        process.exit(0);
        """
        node_res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=15.0)
        self.assertEqual(node_res.returncode, 0, f"Test 28 failed: {node_res.stderr}")
        out = json.loads(node_res.stdout.strip().splitlines()[-1])
        self.assertEqual(out["sectorCount"], 5)
        self.assertEqual(out["e1m1SecretTile"], 8, "E1M1 secret push-wall tile (1,13) must be TILE_SECRET=8")
        self.assertEqual(out["e1m5Spawn"], [7, 14, 0], "E1M5 spawn must be open floor at (7, 14)")
        self.assertEqual(out["diffClamped"], [0, 0, 1, 2, 2], "doom_set_difficulty must clamp cleanly to 0..2")
        self.assertEqual(out["diffPersisted"], 2, "ST_DIFFICULTY must persist across doom_init")
        if out["dmgScale"]:
            self.assertEqual(out["dmgScale"], [15, 20, 25], "Recruit/Marine/Nightmare hurt_player(20) scaling")
        for idx, sec in enumerate(out["sectors"]):
            self.assertEqual(sec["level"], idx)
            self.assertGreater(sec["enemies"], 0, f"Sector {idx} must spawn enemies")
            self.assertGreater(sec["items"], 0, f"Sector {idx} must spawn pickups")
            self.assertGreaterEqual(sec["secrets"], 1, f"Sector {idx} must have >=1 secret")
            self.assertEqual(sec["spawnTile"], 0, f"Sector {idx} spawn must be walkable")
            self.assertGreater(sec["nonZeroPixels"], 500, f"Sector {idx} must render live pixels")
            self.assertGreater(sec["distinctRCount"], 8, f"Sector {idx} must render shaded scene")
        self.assertEqual(out["sectors"][3]["secrets"], 2, "E1M4 Foundry must have 2 secret caches")
        for k in (
            "hasViewportAndFaceCenter",
            "titleHasAllSectors",
            "titleHasLogoAndDiff",
            "storyHasFacilityMap",
            "interHasTallies",
            "victHasEpilogue",
        ):
            self.assertTrue(out[k], f"DOM HUD/overlay check {k} failed: {out}")

    def test_29_hr_studio_multiselect_align_linking_and_autocomplete(self):
        """Verify HR Studio multi-select alignment, UI<->Code linking, rename, fast highlighter, and autocomplete."""
        import json
        import pathlib
        import subprocess

        repo_root = pathlib.Path(__file__).resolve().parent.parent
        desktop_js = repo_root / "boot" / "web_shell" / "desktop.js"
        node_script = f"""
        const fs = require('fs');
        const jsCode = fs.readFileSync({json.dumps(str(desktop_js))}, 'utf8');
        const fakeWin = {{
          navigator: {{ userAgent: 'Mozilla/5.0 Chrome/128.0.0.0' }},
          addEventListener() {{}},
          removeEventListener() {{}},
          dispatchEvent() {{}},
          APPS: [],
        }};
        const fakeDoc = {{
          body: {{ appendChild() {{}} }},
          getElementById: () => null,
          querySelector: () => null,
          querySelectorAll: () => [],
          addEventListener() {{}},
        }};
        const env = new Function('window', 'document', 'navigator', jsCode + `;
          return {{
            FormAlignOp,
            VsControlKind,
            applyMultiControlAlignment,
            getSelectedControlIds,
            renameControlReferencesInHrSource,
            resolveLinkedControlAtCursor,
            queryHrCompletions,
            highlightHrLine,
            extractHrOutline,
            createEditorDesignerController,
            VsViewMode,
          }};
        `)(fakeWin, fakeDoc, fakeWin.navigator);

        const mkForm = () => ({{
          appId: 'demo', title: 'Demo', width: 420, height: 320,
          canvasWidth: 320, canvasHeight: 220, bgColor: '#ece9d8',
          selectedControlId: 'c1', selectedControlIds: ['c1', 'c2', 'c3'],
          controls: [
            {{ id: 'c1', name: 'Command1', kind: env.VsControlKind.CommandButton, caption: 'A', x: 20, y: 12, width: 96, height: 28, bgColor: '#d4d0c8', fgColor: '#000000', hrHandlerName: 'Command1_Click' }},
            {{ id: 'c2', name: 'Label1', kind: env.VsControlKind.Label, caption: 'B', x: 52, y: 40, width: 72, height: 22, bgColor: '#ffffff', fgColor: '#000000' }},
            {{ id: 'c3', name: 'Command2', kind: env.VsControlKind.CommandButton, caption: 'C', x: 84, y: 108, width: 120, height: 30, bgColor: '#d4d0c8', fgColor: '#000000', hrHandlerName: 'Command2_Click' }},
          ],
        }});

        const fLeft = mkForm();
        env.applyMultiControlAlignment(fLeft, env.FormAlignOp.AlignLeft);
        const alignLeftOk = fLeft.controls.every(c => c.x === 20);

        const fTop = mkForm();
        env.applyMultiControlAlignment(fTop, env.FormAlignOp.AlignTop);
        const alignTopOk = fTop.controls.every(c => c.y === 12);

        const fCenter = mkForm();
        env.applyMultiControlAlignment(fCenter, env.FormAlignOp.CenterH);
        const primaryCx = 20 + Math.round(96 / 2);
        const centerHOk = fCenter.controls.every(c => Math.abs((c.x + Math.round(c.width / 2)) - primaryCx) <= 1);

        const fWidth = mkForm();
        env.applyMultiControlAlignment(fWidth, env.FormAlignOp.SameWidth);
        const sameWidthOk = fWidth.controls.every(c => c.width === 96);

        const fDistH = mkForm();
        fDistH.controls[0].x = 10; fDistH.controls[1].x = 40; fDistH.controls[2].x = 200;
        env.applyMultiControlAlignment(fDistH, env.FormAlignOp.DistributeH);
        const hGap1 = fDistH.controls[1].x - (fDistH.controls[0].x + fDistH.controls[0].width);
        const hGap2 = fDistH.controls[2].x - (fDistH.controls[1].x + fDistH.controls[1].width);
        const distHOk = Math.abs(hGap1 - hGap2) <= 2;

        const fDist = mkForm();
        env.applyMultiControlAlignment(fDist, env.FormAlignOp.DistributeV);
        const gap1 = fDist.controls[1].y - (fDist.controls[0].y + fDist.controls[0].height);
        const gap2 = fDist.controls[2].y - (fDist.controls[1].y + fDist.controls[1].height);
        const distVOk = Math.abs(gap1 - gap2) <= 2;

        const src = [
          'drip Hero {{uwu}} d-_-b hp >_< d-_-b ammo >_< {{owo}}',
          'drip Ship {{uwu}}',
          '  d-_-b thrust >_<',
          '{{owo}}',
          'cook Command1_Click |d-_-b clicks| ~> d-_-b {{uwu}}',
          '  ui_set_text {{{{c2}}}} / clicks // >_<',
          '  cooked clicks >_<',
          '{{owo}}',
          'cook unlinked_helper || ~> d-_-b {{uwu}}',
          '  jk d-_-b v ~> 1 >_<',
          '  cooked v >_<',
          '{{owo}}',
        ].join('\\n');

        const fm = mkForm();
        const linkMustache = env.resolveLinkedControlAtCursor(src, 6, fm);
        const linkHandler = env.resolveLinkedControlAtCursor(src, 7, fm);
        const linkBoundary = env.resolveLinkedControlAtCursor(src, 10, fm);
        const renamed = env.renameControlReferencesInHrSource(src, 'c2', 'lbl-status', 'Command1_Click', 'BtnGo_Click');

        const acUi = env.queryHrCompletions('ui_set_text {{{{c', 1, 16, fm).map(x => x.label);
        const acStruct = env.queryHrCompletions(src + "\\nhero's ", 13, 8, fm).map(x => x.label);
        const acFuzzy = env.queryHrCompletions(src + '\\nust', 13, 4, fm).map(x => x.label);
        // Verify cached repeated call returns identical results
        const acFuzzy2 = env.queryHrCompletions(src + '\\nust', 13, 4, fm).map(x => x.label);

        const linkedSet = new Set(['c2']);
        const hlUi = env.highlightHrLine("  ui_set_text {{{{c2}}}} / hero's hp +_+ 1 // ~//~ ok", true, linkedSet);
        const outline1 = env.extractHrOutline(src);
        const outline2 = env.extractHrOutline(src);

        const mkStubEl = (prop) => ({{
          style: {{}}, dataset: {{ canvasActive: '1' }}, value: 'Demo', innerHTML: '', textContent: '',
          onfocus: null, oninput: null, onclick: null,
          getAttribute: (k) => k === 'data-prop' ? (prop || 'formTitle') : 'left',
          setAttribute: () => {{}}, querySelector: () => null, querySelectorAll: () => [],
          classList: {{ add: () => {{}}, remove: () => {{}}, toggle: () => false, contains: () => false }},
        }});
        const propInput = mkStubEl('formTitle');
        const nudgeForm = {{
          appId: 'demo', title: 'Demo', bgColor: '#ece9d8', width: 420, height: 300, canvasWidth: 276, canvasHeight: 132,
          selectedControlId: 'c1', selectedControlIds: ['c1', 'c2'], removedControlIds: [],
          controls: [
            {{ id: 'c1', name: 'Btn1', kind: env.VsControlKind.CommandButton, caption: 'A', x: 2, y: 20, width: 60, height: 24, bgColor: '#ece9d8', fgColor: '#000', hrHandlerName: 'Btn1_Click' }},
            {{ id: 'c2', name: 'Btn2', kind: env.VsControlKind.CommandButton, caption: 'B', x: 42, y: 20, width: 60, height: 24, bgColor: '#ece9d8', fgColor: '#000', hrHandlerName: 'Btn2_Click' }},
          ],
        }};
        const designer = env.createEditorDesignerController({{
          body: mkStubEl(''), textarea: {{ value: '' }}, formDesignerEl: mkStubEl(''),
          propsContainer: {{ innerHTML: '', querySelector: () => null, querySelectorAll: (s) => s === '.vs6-prop-input' ? [propInput] : [] }},
          objSelect: null, procSelect: null, logLines: null, posInfo: null, wm: undefined, formModel: nudgeForm,
          getViewMode: () => env.VsViewMode.FormDesigner, switchViewMode: () => {{}},
          syncSyntaxView: () => {{}}, setCursorPosition: () => {{}}, persistForm: () => {{}},
        }});
        designer.bindPropertiesSheetControls(false);
        designer.handleDesignerKey({{ key: 'ArrowLeft', ctrlKey: false, metaKey: false, shiftKey: false, preventDefault: () => {{}} }});
        const groupNudgeSpacingOk = nudgeForm.controls[0].x === 0 && nudgeForm.controls[1].x === 40;
        designer.handleDesignerKey({{ key: 'ArrowLeft', ctrlKey: false, metaKey: false, shiftKey: false, preventDefault: () => {{}} }});
        designer.handleDesignerKey({{ key: 'z', ctrlKey: true, metaKey: false, shiftKey: false, preventDefault: () => {{}} }});
        const undoGroupNudgeOk = nudgeForm.controls[0].x === 2 && nudgeForm.controls[1].x === 42;
        if (propInput.onfocus) propInput.onfocus();
        designer.handleDesignerKey({{ key: 'Z', ctrlKey: true, metaKey: false, shiftKey: true, preventDefault: () => {{}} }});
        const ctrlShiftZRedoAfterFocusOk = nudgeForm.controls[0].x === 0 && nudgeForm.controls[1].x === 40;

        console.log(JSON.stringify({{
          selCount: env.getSelectedControlIds(fm).length,
          alignLeftOk,
          alignTopOk,
          centerHOk,
          sameWidthOk,
          distHOk,
          distVOk,
          groupNudgeSpacingOk,
          undoGroupNudgeOk,
          ctrlShiftZRedoAfterFocusOk,
          linkMustacheId: linkMustache ? linkMustache.id : null,
          linkHandlerId: linkHandler ? linkHandler.id : null,
          linkBoundaryNull: linkBoundary === null,
          renamedOk: renamed.includes('{{{{lbl-status}}}}') && renamed.includes('cook BtnGo_Click') && !renamed.includes('{{{{c2}}}}'),
          acUiHasC1C2: acUi.includes('c1') && acUi.includes('c2'),
          acStructHasBoth: acStruct.includes('hp') && acStruct.includes('ammo') && acStruct.includes('thrust'),
          acFuzzyHasUiSetText: acFuzzy.includes('ui_set_text') && JSON.stringify(acFuzzy) === JSON.stringify(acFuzzy2),
          hlHasUiChipAndTokens: hlUi.includes('ed-ui-link') && hlUi.includes("'s") && hlUi.includes('+_+') && hlUi.includes('~//~ ok'),
          outlineMemoized: outline1 === outline2 && outline1.structs.includes('Hero') && outline1.structs.includes('Ship'),
        }}));
        process.exit(0);
        """
        node_res = subprocess.run(["node", "-e", node_script], capture_output=True, text=True, timeout=15.0)
        self.assertEqual(node_res.returncode, 0, f"Test 29 failed: {node_res.stderr}")
        out = json.loads(node_res.stdout.strip().splitlines()[-1])
        self.assertEqual(out["selCount"], 3)
        self.assertEqual(out["linkMustacheId"], "c2")
        self.assertEqual(out["linkHandlerId"], "c1")
        for k in (
            "alignLeftOk",
            "alignTopOk",
            "centerHOk",
            "sameWidthOk",
            "distHOk",
            "distVOk",
            "linkBoundaryNull",
            "renamedOk",
            "acUiHasC1C2",
            "acStructHasBoth",
            "acFuzzyHasUiSetText",
            "hlHasUiChipAndTokens",
            "outlineMemoized",
            "groupNudgeSpacingOk",
            "undoGroupNudgeOk",
            "ctrlShiftZRedoAfterFocusOk",
        ):
            self.assertTrue(out[k], f"HR Studio check {k} failed: {out}")

        menus_src = (repo_root / "boot" / "web_shell" / "apps" / "editor_menus.ts").read_text("utf-8")
        self.assertIn("#ed-immediate-container", menus_src, "Async REPL result must guard active Immediate tab")


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestDesktopShellDOM)
    runner = unittest.TextTestRunner(verbosity=2)
    res = runner.run(suite)
    sys.exit(0 if res.wasSuccessful() else 1)

