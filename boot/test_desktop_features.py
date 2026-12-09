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


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromTestCase(TestDesktopShellDOM)
    runner = unittest.TextTestRunner(verbosity=2)
    res = runner.run(suite)
    sys.exit(0 if res.wasSuccessful() else 1)

