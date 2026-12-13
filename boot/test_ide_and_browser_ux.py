#!/usr/bin/env python3
"""Unit and WebAssembly integration tests for HR-Code 6.0 IDE, 6-stage HrCompiler, and Web Shell apps."""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import unittest

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = BOOT_DIR.parent
if str(BOOT_DIR) not in sys.path:
    sys.path.insert(0, str(BOOT_DIR))
from hr_lang_paths import resolve_hr_frontend_wasm
WEB_SHELL_DIR = BOOT_DIR / "web_shell"
WASM_PATH = resolve_hr_frontend_wasm(REPO_ROOT)
DESKTOP_HTML_PATH = BOOT_DIR / "desktop_shell.html"

CORE_COMPILER_MODULES: list[str] = [
    "boot/web_shell/core/types.ts", "boot/web_shell/core/surface.ts",
    "boot/web_shell/ui/icons.ts", "boot/web_shell/ui/vs6_icons.ts",
    "boot/web_shell/core/vfs.ts", "boot/web_shell/core/exfat_service.ts",
    "boot/web_shell/core/wasi_preview1.ts",
    "boot/web_shell/core/hr_host_wasi.ts",
    "boot/web_shell/core/hr_host_sdk.ts",
    "boot/web_shell/core/audio.ts",
    "boot/web_shell/core/clipboard.ts",
    "boot/web_shell/core/theme.ts",
    "boot/web_shell/apps/browser_offline_game.ts",
    "boot/web_shell/apps/browser_css_scope.ts",
    "boot/web_shell/apps/browser_sanitizer.ts",
    "boot/web_shell/apps/browser_zoom.ts",
    "boot/web_shell/apps/browser_chrome.ts",
    "boot/web_shell/apps/browser_startpage.ts",
    "boot/web_shell/apps/browser_native_bridge.ts",
    "boot/web_shell/apps/browser_menus.ts",
    "boot/web_shell/apps/browser.ts",
    "boot/web_shell/core/pointer_input.ts",
    "boot/web_shell/core/window_gestures.ts",
    "boot/web_shell/core/text_selection.ts",
    "boot/web_shell/core/text_context_menu.ts",
    "boot/web_shell/core/responsive_layout.ts",
    "boot/web_shell/core/window_manager.ts",
    "boot/web_shell/core/hr_wasm_selftest.ts",
    "boot/web_shell/core/hr_wasm_backend.ts",
    "boot/web_shell/core/hr_kernel_wasm.ts",
    "boot/web_shell/core/hr_guest_api.ts",
    "boot/web_shell/core/hr_app_bus.ts",
    "boot/web_shell/core/hr_app_lifecycle.ts",
    "boot/web_shell/core/hr_guest_container.ts",
    "boot/web_shell/core/hr_sdk.ts",
    "boot/web_shell/core/hr_sample_apps.ts",
    "boot/web_shell/core/hr_syntax.ts",
    "boot/web_shell/core/usb_service.ts",
    "boot/web_shell/core/hr_debugger_theme.ts",
    "boot/web_shell/core/hr_form_file.ts",
    "boot/web_shell/core/hr_debugger.ts",
]

FULL_SHELL_TEST_MODULES: list[str] = [
    *CORE_COMPILER_MODULES,
    "boot/web_shell/apps/calculator.ts",
    "boot/web_shell/apps/wasm_runner.ts",
    "boot/web_shell/apps/editor_hr_smart_edit.ts",
    "boot/web_shell/apps/editor_chrome.ts",
    "boot/web_shell/apps/editor_autocomplete.ts",
    "boot/web_shell/apps/editor_designer.ts",
    "boot/web_shell/apps/editor_disk_dialog.ts",
    "boot/web_shell/apps/editor_new_project.ts",
    "boot/web_shell/apps/editor_menus.ts",
    "boot/web_shell/apps/editor.ts",
    "boot/web_shell/apps/explorer_views.ts",
    "boot/web_shell/apps/explorer.ts",
    "boot/web_shell/apps/terminal_pipes.ts",
    "boot/web_shell/apps/terminal_commands.ts",
    "boot/web_shell/apps/terminal.ts",
    "boot/web_shell/apps/taskmgr.ts",
]


def run_node_ts_harness(module_paths: list[str], harness_js: str) -> dict[str, object]:
    node_bootstrap = f"""
    const fs = require('fs');
    const ts = require('typescript');
    const modulePaths = {json.dumps(module_paths)};
    const combinedTs = modulePaths
      .map(p => fs.readFileSync(p, 'utf8')
        .replace(/import\\s+[\\s\\S]*?from\\s+['"][^'"]+['"];?\\n?/g, '')
        .replace(/export\\s*\\{{[^}}]*\\}}\\s*;?\\n?/g, '')
        .replace(/declare\\s+global\\s*\\{{([\\s\\S]*?)\\n\\}}/g, '$1')
        .replace(/\\bexport\\s+/g, '')
      )
      .join('\\n');
    const jsCode = ts.transpileModule(combinedTs, {{
      compilerOptions: {{ target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.None }}
    }}).outputText;
    {harness_js}
    """
    node_env = dict(os.environ)
    node_env["HROS_TEST_HR_FRONTEND_WASM"] = str(WASM_PATH)
    proc = subprocess.run(
        ["node", "-e", node_bootstrap],
        cwd=REPO_ROOT,
        env=node_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Node harness failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}"
        )
    parsed = json.loads(proc.stdout.strip())
    assert isinstance(parsed, dict)
    return parsed


class TestIdeAndShellUx(unittest.TestCase):
    """Verifies real Wasm 6-stage HrCompiler diagnostics, 2D IDE cursor/REPL/stepInto, and shell apps."""

    def test_01_desktop_shell_layout_and_editor_dimensions(self) -> None:
        html = DESKTOP_HTML_PATH.read_text(encoding="utf-8")
        self.assertIn("max-height: calc(100vh - 34px)", html)
        self.assertIn('id="ed-insert-eq-btn"', html)
        self.assertIn('id="ed-insert-neq-btn"', html)
        self.assertIn('id="ed-find-bar"', html)
        self.assertIn('id="browser-find-bar"', html)
        self.assertIn('id="bnav-bookmark-star"', html)

        editor_ts = (WEB_SHELL_DIR / "apps" / "editor.ts").read_text(encoding="utf-8")
        self.assertIn("defaultWidth: 820,", editor_ts)
        self.assertIn("width: edWidth,", editor_ts)
        self.assertIn("height: edHeight,", editor_ts)
        self.assertFalse((WEB_SHELL_DIR / "ui" / "desktop.ts").exists())

    def test_02_real_wasm_hr_compiler_6_stage_verification_fmt_and_repl(self) -> None:
        self.assertTrue(WASM_PATH.is_file(), f"Missing {WASM_PATH}")
        data = run_node_ts_harness(
            CORE_COMPILER_MODULES,
            r"""
            const fakeEl = () => ({
              style: {},
              classList: { add: () => {}, remove: () => {}, contains: () => false },
              setAttribute: () => {},
              appendChild: () => {},
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {},
            });
            global.window = {
              location: { protocol: 'http:', origin: 'http://127.0.0.1:18080', hostname: '127.0.0.1' },
              addEventListener: () => {},
              removeEventListener: () => {},
              dispatchEvent: () => {},
              innerWidth: 800,
              innerHeight: 600,
            };
            global.navigator = { userAgent: 'NodeTest', hardwareConcurrency: 4 };
            global.document = {
              body: fakeEl(),
              createElement: () => fakeEl(),
              getElementById: () => null,
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {},
            };
            global.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
            global.atob = (s) => Buffer.from(s, 'base64').toString('binary');
            global.fetch = () => Promise.resolve({
              ok: true,
              arrayBuffer: () => {
                const buf = fs.readFileSync(process.env.HROS_TEST_HR_FRONTEND_WASM || '../hr-lang/hr-frontend/target/wasm32-unknown-unknown/release/hr_frontend.wasm');
                return Promise.resolve(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
              },
              json: () => Promise.resolve({ arena_used_bytes: 1024, arena_total_bytes: 65536, ticks: 10 }),
            });

            (async () => {
              const runBundle = new Function(jsCode + `\n
                return (async () => {
                  const readyOk = await HR_WASM_BACKEND.ensureRustCompilerLoaded();

                  const sampleResults = {};
                  for (const [k, src] of Object.entries(EXTRA_SAMPLE_HR_APPS)) {
                    const res = HrCompiler.compile(src);
                    sampleResults[k] = { success: res.success, wasmBytes: res.package ? (res.package.wasmBytes || 0) : 0, logs: res.logs };
                  }

                  const badTypeSrc = [
                    'app bad_type {',
                    '  name: "Bad Type"',
                    '  width: 320',
                    '  height: 200',
                    '}',
                    'cook broken || ~> d-_-b {uwu}',
                    '  fr d-_-b x ~> {{not_an_int}} >_<',
                    '  cooked x >_<',
                    '{owo}',
                  ].join('\\n');
                  const badTypeRes = HrCompiler.compile(badTypeSrc);

                  const badConsentSrc = [
                    'cook move_err || ~> d-_-b {uwu}',
                    '  fr $_$ s1 ~> {{owned}} >_<',
                    '  fr $_$ s2 ~> s1 >_<',
                    '  ngl s1 >_<',
                    '  cooked 0 >_<',
                    '{owo}',
                  ].join('\\n');
                  const badConsentRes = HrCompiler.compile(badConsentSrc);

                  const badBorrowSrc = [
                    'cook borrow_err || ~> d-_-b {uwu}',
                    '  jk d-_-b val ~> 10 >_<',
                    '  &jk d-_-b r1 ~> &jk val >_<',
                    '  &jk d-_-b r2 ~> &jk val >_<',
                    '  *r1 ~> *r2 +_+ 1 >_<',
                    '  cooked val >_<',
                    '{owo}',
                  ].join('\\n');
                  const badBorrowRes = HrCompiler.compile(badBorrowSrc);

                  const messy = 'app demo {\\n  name: "Demo"\\n}\\ncook   add |d-_-b a,d-_-b b| ~> d-_-b {uwu}\\ncooked a +_+ b >_<\\n{owo}\\n';
                  const formatted = HR_WASM_BACKEND.formatSourceViaRust(messy);

                  const repl1 = HR_WASM_BACKEND.evaluateReplExpression('20 +_+ 22', '', []);
                  const repl2 = HR_WASM_BACKEND.evaluateReplExpression('(state_count *_* 3) +_+ 2', '', [
                    { name: 'state_count', value: '10', hrType: 'd-_-b' },
                  ]);
                  const replErr = HR_WASM_BACKEND.evaluateReplExpression('10 +_+ {{bad}}', '', []);

                  return { readyOk, sampleResults, badTypeRes, badConsentRes, badBorrowRes, formatted, repl1, repl2, replErr };
                })();
              `);
              console.log(JSON.stringify(await runBundle()));
              process.exit(0);
            })().catch(err => { console.error(err); process.exit(1); });
            """,
        )
        self.assertIs(data["readyOk"], True)

        sample_results = data["sampleResults"]
        assert isinstance(sample_results, dict)
        for name, res in sample_results.items():
            assert isinstance(res, dict)
            self.assertIs(res["success"], True, f"Sample HR app '{name}' failed: {res['logs']}")
            self.assertTrue(any("Packaged executable container" in line for line in res["logs"]))

        for bad_key in ("badTypeRes", "badConsentRes", "badBorrowRes"):
            bad_entry = data[bad_key]
            assert isinstance(bad_entry, dict)
            self.assertIs(bad_entry["success"], False)
            self.assertGreaterEqual(len(bad_entry["diagnostics"]), 1)
            for log_line in bad_entry["logs"]:
                self.assertNotIn("Packaged executable container", log_line)

        bad_type_res = data["badTypeRes"]
        bad_consent_res = data["badConsentRes"]
        assert isinstance(bad_type_res, dict) and isinstance(bad_consent_res, dict)
        bad_type_diag = bad_type_res["diagnostics"][0]
        formatted_res = data["formatted"]
        assert isinstance(formatted_res, dict)
        repl1 = data["repl1"]
        repl2 = data["repl2"]
        repl_err = data["replErr"]
        assert isinstance(repl1, dict) and isinstance(repl2, dict) and isinstance(repl_err, dict)

        self.assertEqual(bad_type_diag["stage"], "types")
        self.assertEqual(bad_type_diag["line"], 7)
        self.assertEqual(bad_consent_res["diagnostics"][0]["stage"], "consent")
        self.assertIs(formatted_res["usedRustFormatter"], True)
        self.assertIn("cook add |d-_-b a, d-_-b b| ~> d-_-b {uwu}", str(formatted_res["formatted"]))
        self.assertIn('app demo {\n  name: "Demo"\n}', str(formatted_res["formatted"]))
        self.assertIs(repl1["isError"], False)
        self.assertEqual(repl1["value"], "42 (d-_-b)")
        self.assertIs(repl2["isError"], False)
        self.assertEqual(repl2["value"], "32 (d-_-b)")
        self.assertIs(repl_err["isError"], True)

    def test_03_editor_2d_cursor_undo_redo_eos_and_debugger_step_into(self) -> None:
        res = run_node_ts_harness(
            [
                *CORE_COMPILER_MODULES,
                "boot/web_shell/apps/editor_hr_smart_edit.ts",
                "boot/web_shell/apps/editor_chrome.ts",
            ],
            r"""
            const fakeEl = () => ({
              style: {},
              classList: { add: () => {}, remove: () => {}, contains: () => false },
              setAttribute: () => {},
              appendChild: () => {},
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {},
            });
            global.window = {
              location: { protocol: 'http:', origin: 'http://127.0.0.1:18080', hostname: '127.0.0.1' },
              addEventListener: () => {},
              removeEventListener: () => {},
              dispatchEvent: () => {},
            };
            global.navigator = { userAgent: 'NodeTest' };
            global.document = {
              body: fakeEl(),
              createElement: () => fakeEl(),
              getElementById: () => null,
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {},
            };
            global.fetch = () => Promise.resolve({ json: () => Promise.resolve({}) });

            const fn = new Function(jsCode + `\n
              const ctrl = new EditorCursor2DController();
              let buf = 'cook demo || {uwu}\\n  cooked 1 >_<\\n{owo}';
              ctrl.line = 1;
              ctrl.col = 19;
              const enterRes = ctrl.handleEditKey('Enter', buf);
              buf = enterRes.updatedText;
              const afterEnterPos = { line: ctrl.line, col: ctrl.col };

              buf = ctrl.insertText(buf, HR_EQ_OPERATOR);
              const hasEqLen = HR_EQ_OPERATOR === '=_=' && HR_NEQ_OPERATOR === '!_=';

              const undo1 = ctrl.undo(buf);
              const undo2 = ctrl.undo(undo1);
              const redo1 = ctrl.redo(undo2);

              ctrl.line = 2;
              ctrl.col = 1;
              const joinRes = ctrl.handleEditKey('Backspace', undo2);

              const debugSrc = [
                'cook helper |d-_-b v| ~> d-_-b {uwu}',
                '  fr d-_-b doubled ~> v *_* 2 >_<',
                '  cooked doubled >_<',
                '{owo}',
                'cook Command1_Click || ~> d-_-b {uwu}',
                '  fr d-_-b res ~> helper 5 // >_<',
                '  cooked res >_<',
                '{owo}',
              ].join('\\n');
              for (const ln of HR_DEBUG_ENGINE.getBreakpoints()) {
                HR_DEBUG_ENGINE.setBreakpoint(ln, false);
              }
              HR_DEBUG_ENGINE.toggleBreakpoint(6);
              let finalDone = false;
              HR_DEBUG_ENGINE.interceptOrExecuteEvent(
                'app-hr_counter',
                'Command1_Click',
                'btn-inc',
                0,
                1,
                debugSrc,
                () => { finalDone = true; }
              );
              const pausedLineBefore = HR_DEBUG_ENGINE.getCurrentLine();
              HR_DEBUG_ENGINE.stepInto(debugSrc);
              const pausedLineInsideHelper = HR_DEBUG_ENGINE.getCurrentLine();
              const stackInsideHelper = HR_DEBUG_ENGINE.getCallStack(debugSrc);
              HR_DEBUG_ENGINE.stepNext();
              HR_DEBUG_ENGINE.stepNext();
              const stackAfterReturn = HR_DEBUG_ENGINE.getCallStack(debugSrc);
              HR_DEBUG_ENGINE.continueExecution();

              const diagHtml = renderNumberedCodeHtml(
                buf,
                1,
                new Set(),
                null,
                new Map([[2, 'Type mismatch <3 on line 2']]),
                3,
                'cook'
              );
              const immHtml = renderVs6ImmediateHtml([
                { input: '? a <3 b', output: '>_< & </3', isError: false }
              ]);

              return {
                afterEnterPos,
                hasEqLen,
                undo2Lines: undo2.split('\\n').length,
                redo1Lines: redo1.split('\\n').length,
                joinLines: joinRes.updatedText.split('\\n').length,
                pausedLineBefore,
                pausedLineInsideHelper,
                stackDepthInside: stackInsideHelper.length,
                topFrameFn: stackInsideHelper[0] ? stackInsideHelper[0].functionName : '',
                stackDepthAfter: stackAfterReturn.length,
                returnTopFn: stackAfterReturn[0] ? stackAfterReturn[0].functionName : '',
                finalDone,
                hasDiagMarker: diagHtml.includes('Type mismatch &lt;3 on line 2') && diagHtml.includes('text-decoration:none') && diagHtml.includes('ed-caret'),
                immEscaped: immHtml.includes('&lt;3') && immHtml.includes('&gt;_&lt;') && immHtml.includes('&lt;/3'),
              };
            `);
            console.log(JSON.stringify(fn()));
            process.exit(0);
            """,
        )
        self.assertEqual(res["afterEnterPos"], {"line": 2, "col": 3})
        self.assertIs(res["hasEqLen"], True)
        self.assertEqual(res["undo2Lines"], 3)
        self.assertEqual(res["redo1Lines"], 4)
        self.assertEqual(res["joinLines"], 2)
        self.assertEqual(res["pausedLineBefore"], 6)
        self.assertEqual(res["pausedLineInsideHelper"], 2)
        self.assertEqual(res["stackDepthInside"], 3)
        self.assertEqual(res["topFrameFn"], "Form1.hr!helper")
        self.assertEqual(res["stackDepthAfter"], 2)
        self.assertEqual(res["returnTopFn"], "Form1.hr!Command1_Click")
        self.assertIs(res["finalDone"], True)
        self.assertIs(res["hasDiagMarker"], True)
        self.assertIs(res["immEscaped"], True)

    def test_04_pipe_aware_ls_hotkey_isolation_and_app_polish(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            r"""
            const keyListeners = [];
            const makeEl = (id = '', tag = 'DIV') => {
              const classes = new Set();
              const children = [];
              const attrs = {};
              const el = {
                id,
                tagName: tag,
                style: {},
                dataset: {},
                value: '',
                textContent: '',
                innerHTML: '',
                children,
                classList: {
                  add: (...cs) => cs.forEach(c => classes.add(c)),
                  remove: (...cs) => cs.forEach(c => classes.delete(c)),
                  contains: (c) => classes.has(c),
                  toggle: (c, f) => {
                    const add = f === undefined ? !classes.has(c) : Boolean(f);
                    if (add) classes.add(c); else classes.delete(c);
                    return add;
                  },
                },
                setAttribute: (k, v) => { attrs[k] = String(v); },
                getAttribute: (k) => attrs[k] ?? null,
                removeAttribute: (k) => { delete attrs[k]; },
                appendChild: (c) => { c.parentElement = el; children.push(c); return c; },
                remove: () => {
                  if (el.parentElement) {
                    const i = el.parentElement.children.indexOf(el);
                    if (i >= 0) el.parentElement.children.splice(i, 1);
                  }
                },
                querySelector: (sel) => {
                  if (sel === '.terminal-output' || sel === '.term-output') return el._termOut || null;
                  if (sel === '.term-input') return el._termIn || null;
                  if (sel === '.terminal-container') return el._termCont || null;
                  if (sel === '.term-prompt') return el._termPrompt || null;
                  if (sel === '.window-body') return el._body || null;
                  return null;
                },
                querySelectorAll: () => [],
                addEventListener: () => {},
                removeEventListener: () => {},
                closest: (sel) => (sel === '#ed-syntax-view' && el._inSyntax) ? el : null,
              };
              return el;
            };

            const toastContainer = makeEl('desktop-toast-container');
            const desktopArea = makeEl('desktop-area');
            const taskbarTabs = makeEl('taskbar-window-tabs');

            global.window = {
              location: { protocol: 'http:', origin: 'http://127.0.0.1:18080', hostname: '127.0.0.1' },
              innerWidth: 1024,
              innerHeight: 768,
              addEventListener: (ev, fn) => { if (ev === 'keydown') keyListeners.push(fn); },
              removeEventListener: () => {},
              dispatchEvent: () => {},
            };
            global.navigator = { userAgent: 'NodeTest', hardwareConcurrency: 4 };
            global.document = {
              body: makeEl('body', 'BODY'),
              createElement: (t) => makeEl('', String(t).toUpperCase()),
              getElementById: (id) => {
                if (id === 'desktop-toast-container') return toastContainer;
                if (id === 'desktop-area' || id === 'windows-container') return desktopArea;
                if (id === 'taskbar-window-tabs') return taskbarTabs;
                return null;
              },
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {},
            };
            global.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
            global.atob = (s) => Buffer.from(s, 'base64').toString('binary');
            global.fetch = () => Promise.resolve({
              ok: true,
              arrayBuffer: () => {
                const buf = fs.readFileSync(process.env.HROS_TEST_HR_FRONTEND_WASM || '../hr-lang/hr-frontend/target/wasm32-unknown-unknown/release/hr_frontend.wasm');
                return Promise.resolve(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
              },
              json: () => Promise.resolve({ arena_used_bytes: 1024, arena_total_bytes: 65536, ticks: 10 }),
            });

            (async () => {
              const run = new Function('makeEl', 'keyListeners', 'toastContainer', jsCode + `\n
                return (async () => {
                  await HR_WASM_BACKEND.ensureRustCompilerLoaded();

                  const termBody = makeEl('term-body');
                  const termCont = makeEl('term-cont');
                  const termOut = makeEl('term-out');
                  const termIn = makeEl('term-in', 'INPUT');
                  const termPrompt = makeEl('term-prompt');
                  const appendedLines = [];
                  termOut.appendChild = (node) => {
                    appendedLines.push(node.textContent || node.innerHTML || '');
                    return node;
                  };
                  termBody._termCont = termCont;
                  termBody._termOut = termOut;
                  termBody._termIn = termIn;
                  termBody._termPrompt = termPrompt;

                  const wm = new WindowManager();
                  global.window.__hros_wm = wm;
                  bindTerminalControls(termBody, wm);
                  appendedLines.length = 0;

                  termIn.value = 'ls /mnt/exfat | head -n 3';
                  await termIn.onkeydown({ key: 'Enter', preventDefault: () => {}, stopPropagation: () => {}, ctrlKey: false });
                  const lsHeadLines = appendedLines.slice(1).join('\\n').split('\\n').map(s => s.trim()).filter(Boolean);

                  appendedLines.length = 0;
                  termIn.value = 'ls /mnt/exfat | grep .hr';
                  await termIn.onkeydown({ key: 'Enter', preventDefault: () => {}, stopPropagation: () => {}, ctrlKey: false });
                  const lsGrepLines = appendedLines.slice(1).join('\\n').split('\\n').map(s => s.trim()).filter(Boolean);

                  const launchedIds = [];
                  global.window.APPS = [
                    { id: 'app-editor', name: 'Editor', subtitle: '', category: '', iconSvg: '', iconBg: '', hotkeys: ['F3'], launch: () => launchedIds.push('app-editor') },
                    { id: 'app-taskmgr', name: 'TaskMgr', subtitle: '', category: '', iconSvg: '', iconBg: '', hotkeys: ['F5'], launch: () => launchedIds.push('app-taskmgr') },
                    { id: 'app-diagnostics', name: 'Diag', subtitle: '', category: '', iconSvg: '', iconBg: '', hotkeys: ['F9'], launch: () => launchedIds.push('app-diagnostics') },
                    { id: 'app-help', name: 'Help', subtitle: '', category: '', iconSvg: '', iconBg: '', hotkeys: ['F10'], launch: () => launchedIds.push('app-help') },
                    { id: 'app-paint', name: 'Paint', subtitle: '', category: '', iconSvg: '', iconBg: '', hotkeys: ['F11'], launch: () => launchedIds.push('app-paint') },
                    { id: 'app-browser', name: 'Browser', subtitle: '', category: '', iconSvg: '', iconBg: '', hotkeys: ['F2', 'Home'], launch: () => launchedIds.push('app-browser') },
                    { id: 'app-network', name: 'Net', subtitle: '', category: '', iconSvg: '', iconBg: '', hotkeys: ['End'], launch: () => launchedIds.push('app-network') },
                    { id: 'app-calculator', name: 'Calc', subtitle: '', category: '', iconSvg: '', iconBg: '', hotkeys: ['F4'], launch: () => launchedIds.push('app-calculator') },
                  ];
                  wm.openWindow({
                    id: 'app-editor',
                    appId: 'app-editor',
                    title: 'HR-Code 6.0',
                    iconSvg: '',
                    width: 668,
                    height: 510,
                    contentRenderer: () => {},
                  });
                  wm.setupKeyboardShortcuts();
                  const wmKeyHandler = keyListeners[keyListeners.length - 1];
                  const syntaxTarget = makeEl('ed-syntax-view');
                  syntaxTarget._inSyntax = true;

                  for (const bareKey of ['F5', 'F9', 'F10', 'F11', 'Home', 'End']) {
                    wmKeyHandler({
                      type: 'keydown', key: bareKey, code: bareKey,
                      altKey: false, ctrlKey: false, shiftKey: false, metaKey: false,
                      target: syntaxTarget, preventDefault: () => {}, stopPropagation: () => {},
                    });
                  }
                  const hijackedOnBareKeys = [...launchedIds];

                  for (const altKey of ['F5', 'F4', 'Home']) {
                    wmKeyHandler({
                      type: 'keydown', key: altKey, code: altKey,
                      altKey: true, ctrlKey: false, shiftKey: false, metaKey: false,
                      target: syntaxTarget, preventDefault: () => {}, stopPropagation: () => {},
                    });
                  }
                  const launchedWithAlt = [...launchedIds];

                  renderDesktopToast('Balloon test', 'info', 'HR-Code 6.0', 30);
                  const toastCountImmediate = toastContainer.children.length;
                  await new Promise(r => setTimeout(r, 60));
                  const toastCountAfterTimer = toastContainer.children.length;

                  const memFmt = {
                    mb512: formatTaskMemoryMb(512),
                    gb2: formatTaskMemoryMb(2048),
                    hitRate: computeExfatHitRatePercent(90, 10),
                  };
                  const calcParens = evaluateMathExpression('2 + (3 * 4)');
                  AUDIO_ENGINE.setMixerState({ masterVolume: 64, waveVolume: 55, synthVolume: 40, waveMuted: true });
                  const persistedMixer = AUDIO_ENGINE.getMixerState();

                  return {
                    lsHeadLines,
                    lsGrepAllHr: lsGrepLines.length > 0 && lsGrepLines.every(l => l.includes('.hr')),
                    hijackedOnBareKeys,
                    launchedWithAlt,
                    toastCountImmediate,
                    toastCountAfterTimer,
                    memFmt,
                    calcParens,
                    persistedMixer,
                  };
                })();
              `);
              console.log(JSON.stringify(await run(makeEl, keyListeners, toastContainer)));
              process.exit(0);
            })().catch(err => { console.error(err); process.exit(1); });
            """,
        )
        ls_head = res["lsHeadLines"]
        assert isinstance(ls_head, list)
        self.assertEqual(len(ls_head), 3, f"Expected 3 piped ls lines, got {ls_head}")
        for entry in ls_head:
            self.assertNotIn("  ", str(entry))
        self.assertIs(res["lsGrepAllHr"], True)
        self.assertEqual(res["hijackedOnBareKeys"], [])
        self.assertEqual(res["launchedWithAlt"], ["app-taskmgr", "app-calculator", "app-browser"])
        self.assertEqual(res["toastCountImmediate"], 1)
        self.assertEqual(res["toastCountAfterTimer"], 0)
        self.assertEqual(res["memFmt"], {"mb512": "512 MB", "gb2": "2.0 GB", "hitRate": 90})
        self.assertEqual(res["calcParens"], "14.")
        mixer = res["persistedMixer"]
        assert isinstance(mixer, dict)
        self.assertEqual(mixer["masterVolume"], 64)
        self.assertEqual(mixer["waveVolume"], 55)
        self.assertEqual(mixer["synthVolume"], 40)
        self.assertIs(mixer["waveMuted"], True)

    def test_07_autocomplete_caret_alignment_codebehind_and_multipart(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            r"""
            const fn = new Function(jsCode + `
              const sampleSrc = [
                'app demo_pkg {',
                '  name: "Demo",',
                '  icon_bg: "#0284c7",',
                '  ui: \`',
                '    <div id="root"><div id="hr-app-output">Ready</div></div>',
                '  \`',
                '}',
                'cook custom_helper |d-_-b x| ~> d-_-b {uwu}',
                '  cooked x >_<',
                '{owo}',
              ].join('\\n');

              const dynItems = queryHrCompletions(sampleSrc + '\\ncustom_h', 11, 9).map(i => i.label);
              const apiItems = queryHrCompletions('window.hrOs.api.p', 1, 18).map(i => i.label);
              const kwItems = queryHrCompletions('ui_set', 1, 7).map(i => i.label);

              const hexLine = '  icon_bg: "#0284c7",';
              const rowHtml = renderNumberedCodeHtml(hexLine, 1, undefined, null, undefined, 17);
              const noSquareGlyph = !rowHtml.includes('&#9632;');
              const caretMatch = new RegExp('#028<span class="ed-caret"[^>]*></span>4c7').test(rowHtml);

              const form = {
                appId: 'demo_pkg',
                title: 'Demo',
                width: 440,
                height: 320,
                bgColor: '#0f172a',
                selectedControlId: 'ctrl-button-1',
                controls: [{
                  id: 'ctrl-button-1',
                  name: 'Command1',
                  kind: VsControlKind.CommandButton,
                  caption: 'Run Check',
                  x: 20, y: 40, width: 96, height: 26,
                  bgColor: '#0284c7', fgColor: '#ffffff',
                  hrHandlerName: 'Command1_Click',
                }],
              };
              const syncedSrc = syncFormControlsIntoHrSource(form, sampleSrc);
              const usesBraceStrings = syncedSrc.includes('ui_notify {{Run Check dispatched via HR Server}} // >_<') &&
                !syncedSrc.includes('ui_notify "');
              const hasInvokeHrFallback = syncedSrc.includes("window.hrOs.ipc.invokeHr('Command1_Click'");
              const hasInjectedButton = syncedSrc.includes('id="ctrl-button-1"');

              const cur = new EditorCursor2DController();
              cur.line = 3;
              cur.col = 5;
              const off = cur.toCharOffset(sampleSrc);
              const cur2 = new EditorCursor2DController();
              cur2.syncFromTextareaSelection({ value: sampleSrc, selectionStart: off });

              const stripped = stripBrowserFieldPrefix('bview-package_file');
              const mp = buildMultipartFormPayload(
                '----TestBoundary',
                [['channel', 'stable']],
                [{ fieldName: 'package_file', fileName: 'demo.hrapp', contentType: 'application/json', content: '{"ok":true}' }]
              );
              return {
                dynItems,
                apiItems,
                kwItems,
                noSquareGlyph,
                caretMatch,
                usesBraceStrings,
                hasInvokeHrFallback,
                hasInjectedButton,
                roundTripLine: cur2.line,
                roundTripCol: cur2.col,
                stripped,
                mpHasHeader: mp.includes('name="package_file"; filename="demo.hrapp"'),
                mpHasBody: mp.includes('{"ok":true}'),
                mpHasField: mp.includes('name="channel"\\r\\n\\r\\nstable'),
              };
            `);
            console.log(JSON.stringify(fn()));
            """,
        )
        self.assertIn("custom_helper", res["dynItems"])
        self.assertIn("window.hrOs.api.post", res["apiItems"])
        self.assertIn("ui_set_text", res["kwItems"])
        self.assertIs(res["noSquareGlyph"], True)
        self.assertIs(res["caretMatch"], True)
        self.assertIs(res["usesBraceStrings"], True)
        self.assertIs(res["hasInvokeHrFallback"], True)
        self.assertIs(res["hasInjectedButton"], True)
        self.assertEqual((res["roundTripLine"], res["roundTripCol"]), (3, 5))
        self.assertEqual(res["stripped"], "package_file")
        self.assertIs(res["mpHasHeader"], True)
        self.assertIs(res["mpHasBody"], True)
        self.assertIs(res["mpHasField"], True)

    def test_08_uninstall_interapp_bus_manifest_and_syntax_selection(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            r"""
            (async () => {
              const fn = new Function(jsCode + `
                return (async () => {
                  const ext = parseManifestExtensions(
                    'name: "Relay", permissions: ["wasm", "ipc", "apps", "clipboard", "vfs:shared"], ' +
                    'backend: { routes: { "POST /ping": "Ping_Click" } }'
                  );

                  const receivedEvents = [];
                  HR_APP_BUS.registerEndpoint('app-alpha', m => receivedEvents.push(['alpha', m]));
                  HR_APP_BUS.registerEndpoint('app-beta', m => {
                    receivedEvents.push(['beta', m]);
                    if (m.type === HR_RPC_TYPES.BUS_REQUEST) {
                      HR_APP_BUS.resolveReply('app-beta', m.callId, { echo: m.payload, from: 'app-beta' });
                    }
                  });
                  HR_APP_BUS.subscribe('app-beta', 'telemetry/tick');
                  const delivered = HR_APP_BUS.publish('app-alpha', 'telemetry/tick', { hz: 60 });
                  const rpcResp = await HR_APP_BUS.request('app-alpha', 'app-beta', 'ping', { n: 42 });

                  const rpcReplies = [];
                  const fakeWm = { getOpenWindows: () => [], getWindow: () => undefined, closeWindow: () => {}, notify: () => {} };
                  dispatchExtendedGuestRpc(
                    { type: HR_RPC_TYPES.SHARED_WRITE, path: '../escape.txt', content: 'bad' },
                    1,
                    { manifest: { id: 'app-alpha' }, activeWm: fakeWm, hasCapability: () => true, postReply: p => rpcReplies.push(p) }
                  );
                  dispatchExtendedGuestRpc(
                    { type: HR_RPC_TYPES.SHARED_WRITE, path: 'handoff.json', content: '{"ok":1}' },
                    2,
                    { manifest: { id: 'app-alpha' }, activeWm: fakeWm, hasCapability: () => true, postReply: p => rpcReplies.push(p) }
                  );
                  dispatchExtendedGuestRpc(
                    { type: HR_RPC_TYPES.SHARED_READ, path: 'handoff.json' },
                    3,
                    { manifest: { id: 'app-beta' }, activeWm: fakeWm, hasCapability: () => true, postReply: p => rpcReplies.push(p) }
                  );
                  dispatchExtendedGuestRpc(
                    { type: HR_RPC_TYPES.CLIPBOARD_WRITE, text: 'shared-clip' },
                    4,
                    { manifest: { id: 'app-alpha' }, activeWm: fakeWm, hasCapability: () => false, postReply: p => rpcReplies.push(p) }
                  );

                  const builtInRefusal = uninstallInstalledApp('app-browser', fakeWm);
                  VFS_INSTANCE.writeFile('/apps/temp_widget.hrapp', '{"manifest":{"id":"app-temp_widget"}}');
                  const userRemoved = uninstallInstalledApp('app-temp_widget', fakeWm);
                  const stillExists = Boolean(VFS_INSTANCE.resolvePath('/apps/temp_widget.hrapp'));

                  const cur = new EditorCursor2DController();
                  const text = ['alpha beta', 'gamma delta'].join('\\n');
                  cur.selAnchorLine = 1;
                  cur.selAnchorCol = 7;
                  cur.line = 2;
                  cur.col = 6;
                  const selText = cur.getSelectedText(text);
                  const rowPart = renderSingleNumberedCodeRowInnerHtml({
                    lineNum: 1,
                    rawLine: 'alpha beta',
                    activeLine: 1,
                    activeCol: 7,
                    selection: cur.getNormalizedSelection(),
                  });
                  const afterDel = cur.deleteSelection(text);

                  return {
                    perms: ext.permissions,
                    routes: ext.backend?.routes,
                    delivered,
                    rpcResp,
                    escapeErr: String(rpcReplies[0]?.error || ''),
                    sharedRead: rpcReplies[2]?.result,
                    clipDenied: String(rpcReplies[3]?.error || ''),
                    builtInRefused: !builtInRefusal.ok,
                    userRemovedOk: userRemoved.ok,
                    stillExists,
                    selText,
                    hasSelSpan: rowPart.innerHtml.includes('ed-sel-span'),
                    afterDel,
                  };
                })();
              `);
              console.log(JSON.stringify(await fn()));
            })().catch(e => { console.error(e); process.exit(1); });
            """,
        )
        self.assertEqual(res["perms"], ["wasm", "ipc", "apps", "clipboard", "vfs:shared"])
        self.assertEqual(res["routes"], {"POST /ping": "Ping_Click"})
        self.assertEqual(res["delivered"], 1)
        self.assertEqual(res["rpcResp"], {"echo": {"n": 42}, "from": "app-beta"})
        self.assertIn("InvalidPath", str(res["escapeErr"]))
        self.assertEqual(res["sharedRead"], '{"ok":1}')
        self.assertIn("PermissionDenied", str(res["clipDenied"]))
        self.assertIs(res["builtInRefused"], True)
        self.assertIs(res["userRemovedOk"], True)
        self.assertIs(res["stillExists"], False)
        self.assertEqual(res["selText"], "beta\ngamma")
        self.assertIs(res["hasSelSpan"], True)
        self.assertEqual(res["afterDel"], "alpha  delta")

    def test_09_hr_smart_edit_and_cobalt_designer_console_theme(self) -> None:
        res = run_node_ts_harness(
            [
                *CORE_COMPILER_MODULES,
                "boot/web_shell/apps/editor_hr_smart_edit.ts",
                "boot/web_shell/apps/editor_designer.ts",
                "boot/web_shell/apps/editor_chrome.ts",
            ],
            r"""
            global.window = {
              location: { protocol: 'http:', origin: 'http://127.0.0.1:18080', hostname: '127.0.0.1' },
              addEventListener: () => {},
              removeEventListener: () => {},
            };
            global.document = {
              getElementById: () => null,
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {},
              removeEventListener: () => {},
            };
            const out = eval(jsCode + `
            (() => {
            const typeSeq = (cur, src, seq) => {
              let out = src;
              for (const k of seq) {
                out = cur.handleEditKey(k, out).updatedText;
              }
              return out;
            };

            const cur = new EditorCursor2DController();
            cur.filePath = '/mnt/exfat/demo.hr';
            let buf = '';
            buf = typeSeq(cur, buf, [...'cook hi || {', 'Enter']);
            const afterOpen = buf;
            const afterOpenIndent = cur.col;

            buf = typeSeq(cur, buf, [...'jk v = 10 - 3', 'Enter']);
            const afterStmt = buf;

            // Immediate Backspace removes auto-inserted ' >_<' and newline atomically.
            buf = cur.handleEditKey('Backspace', buf).updatedText;
            const afterStmtBs = buf;

            // Re-terminate and add closing brace -> '{owo}' outdented.
            buf = typeSeq(cur, buf, ['Enter', '}', 'Enter']);
            const afterClose = buf;
            const afterCloseBs = cur.handleEditKey('Backspace', buf).updatedText;

            // Space operator expansion + immediate Backspace revert + literal second Space.
            const opCur = new EditorCursor2DController();
            opCur.filePath = '/mnt/exfat/ops.hr';
            let opBuf = '';
            opBuf = typeSeq(opCur, opBuf, [...'jk x = a + b - c * d % e ^ f / g ']);
            const arithLine = opBuf;

            const cmpCur = new EditorCursor2DController();
            let cmpBuf = '';
            cmpBuf = typeSeq(cmpCur, cmpBuf, [...'sus a == b && c != d || e <= f && g >= h && i < j && k > l && m << n && o >> p && ! q ']);
            const cmpMatchesEq = cmpBuf.includes(HR_EQ_OPERATOR) && cmpBuf.includes(HR_NEQ_OPERATOR);

            const callCur = new EditorCursor2DController();
            const callArgSep = typeSeq(callCur, '', [...'ui_set_text {{id}} / state_count ']);

            const revCur = new EditorCursor2DController();
            let revBuf = typeSeq(revCur, '', [...'10 - ']);
            const expandedMinus = revBuf;
            revBuf = revCur.handleEditKey('Backspace', revBuf).updatedText;
            const revertedMinus = revBuf;
            revBuf = revCur.handleEditKey(' ', revBuf).updatedText;
            const literalMinusAfterRevert = revBuf;

            // Atomic Backspace directly after ' >_<' without prior Enter in session.
            const atomCur = new EditorCursor2DController();
            atomCur.line = 1;
            atomCur.col = 14;
            const atomicBs = atomCur.handleEditKey('Backspace', 'jk x ~> 1 >_<').updatedText;

            // Context skips: app manifest, template backtick, comment, brace string, .ts.
            const skipAppCur = new EditorCursor2DController();
            const skipApp = typeSeq(skipAppCur, '', [...'app demo {', 'Enter']);

            const skipCloseCur = new EditorCursor2DController();
            const appSrc = 'app demo {\\n  name: "Demo"\\n}';
            skipCloseCur.line = 3;
            skipCloseCur.col = 2;
            const skipAppClose = skipCloseCur.handleEditKey('Enter', appSrc).updatedText;

            const skipUiCur = new EditorCursor2DController();
            const bt = String.fromCharCode(96);
            const uiSrc = 'app demo {\\n  ui: ' + bt + '\\n    <div>10 -</div>\\n  ' + bt + '\\n}';
            skipUiCur.line = 3;
            skipUiCur.col = 14;
            const skipUiSpace = skipUiCur.handleEditKey(' ', uiSrc).updatedText;

            const skipTsCur = new EditorCursor2DController();
            skipTsCur.filePath = '/mnt/exfat/helper.ts';
            const skipTs = typeSeq(skipTsCur, '', [...'const x = 1 - 2', 'Enter']);

            // REPL Space operator expansion helper.
            const replDiv = expandTrailingAsciiOperatorOnSpace('20 /', true);

            // Cobalt Classic default theme & non-overlapping designer slots.
            const form = createDefaultVsFormModel();
            const addedSlots = [];
            for (let i = 0; i < 4; i++) {
              const slot = findNonOverlappingControlSlot(form, 88, 24);
              addedSlots.push(slot);
              form.controls.push({
                id: 'ctrl-test-' + i,
                name: 'CommandT' + i,
                kind: VsControlKind.CommandButton,
                caption: 'T' + i,
                x: slot.x,
                y: slot.y,
                width: 88,
                height: 24,
                bgColor: '#f4f2e8',
                fgColor: '#0f172a',
                hrHandlerName: 'CommandT' + i + '_Click',
              });
            }
            let overlapCount = 0;
            for (let i = 0; i < form.controls.length; i++) {
              for (let j = i + 1; j < form.controls.length; j++) {
                const a = form.controls[i];
                const b = form.controls[j];
                if (
                  a.x < b.x + b.width &&
                  a.x + a.width > b.x &&
                  a.y < b.y + b.height &&
                  a.y + a.height > b.y
                ) {
                  overlapCount++;
                }
              }
            }
            const edHtml = renderEditorHtml(SAMPLE_HR_APPS.counter);
            const localsHtml = renderVs6LocalsHtml(
              [{ name: 'state_count', value: '0', hrType: 'd-_-b', scope: 'Module' }],
              VsDebugState.PausedAtBreakpoint,
              155,
              [155]
            );
            const replHtml = renderVs6ImmediateHtml();

            return {
              afterOpen,
              afterOpenIndent,
              afterStmt,
              afterStmtBs,
              afterClose,
              afterCloseBs,
              arithLine,
              cmpMatchesEq,
              cmpHasOps: cmpBuf.includes('&&>') && cmpBuf.includes('||>') && cmpBuf.includes('<=3') && cmpBuf.includes('<=/3') && cmpBuf.includes('<3') && cmpBuf.includes('</3') && cmpBuf.includes('<<>') && cmpBuf.includes('<>>') && cmpBuf.includes('!>'),
              callArgSep,
              expandedMinus,
              revertedMinus,
              literalMinusAfterRevert,
              atomicBs,
              skipApp,
              skipAppClose,
              skipUiSpace,
              skipTs,
              replDiv: replDiv ? replDiv.replaced : null,
              defaultFormBg: form.bgColor,
              overlapCount,
              edConsoleLight: edHtml.includes('id="ed-console"') && !edHtml.includes('#020617'),
              localsLight: localsHtml.includes('#fef9c3') && !localsHtml.includes('#1e293b'),
              replLight: replHtml.includes('background-color:#ffffff') && !replHtml.includes('#0f172a;border:1px solid #334155'),
            };
            })();
            `);
            console.log(JSON.stringify(out));
            process.exit(0);
            """,
        )
        self.assertEqual(res["afterOpen"], "cook hi || {uwu}\n  ")
        self.assertEqual(res["afterOpenIndent"], 3)
        self.assertEqual(res["afterStmt"], "cook hi || {uwu}\n  jk v ~> 10 -_- 3 >_<\n  ")
        self.assertEqual(res["afterStmtBs"], "cook hi || {uwu}\n  jk v ~> 10 -_- 3")
        self.assertEqual(res["afterClose"], "cook hi || {uwu}\n  jk v ~> 10 -_- 3 >_<\n{owo}\n")
        self.assertEqual(res["afterCloseBs"], "cook hi || {uwu}\n  jk v ~> 10 -_- 3 >_<\n  }")
        self.assertEqual(res["arithLine"], "jk x ~> a +_+ b -_- c *_* d %_% e ^_^ f /_/ g ")
        self.assertIs(res["cmpMatchesEq"], True)
        self.assertIs(res["cmpHasOps"], True)
        self.assertEqual(res["callArgSep"], "ui_set_text {{id}} / state_count ")
        self.assertEqual(res["expandedMinus"], "10 -_- ")
        self.assertEqual(res["revertedMinus"], "10 -")
        self.assertEqual(res["literalMinusAfterRevert"], "10 - ")
        self.assertEqual(res["atomicBs"], "jk x ~> 1")
        self.assertEqual(res["skipApp"], "app demo {\n  ")
        self.assertEqual(res["skipAppClose"], 'app demo {\n  name: "Demo"\n}\n')
        self.assertIn("<div>10 - </div>", str(res["skipUiSpace"]))
        self.assertEqual(res["skipTs"], "const x = 1 - 2\n")
        self.assertEqual(res["replDiv"], "20 /_/ ")
        self.assertEqual(res["defaultFormBg"], "#ece9d8")
        self.assertEqual(res["overlapCount"], 0)
        self.assertIs(res["edConsoleLight"], True)
        self.assertIs(res["localsLight"], True)
        self.assertIs(res["replLight"], True)

    def test_10_new_project_form_ssot_and_custom_hr_freedom(self) -> None:
        res = run_node_ts_harness(
            FULL_SHELL_TEST_MODULES,
            r"""
            global.window = {
              location: { protocol: 'http:', origin: 'http://127.0.0.1:18080', hostname: '127.0.0.1' },
              addEventListener: () => {},
              removeEventListener: () => {},
            };
            global.document = {
              getElementById: () => null,
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {},
              removeEventListener: () => {},
            };
            global.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
            global.atob = (s) => Buffer.from(s, 'base64').toString('binary');
            global.fetch = () => Promise.resolve({
              ok: true,
              arrayBuffer: () => {
                const buf = fs.readFileSync(process.env.HROS_TEST_HR_FRONTEND_WASM || '../hr-lang/hr-frontend/target/wasm32-unknown-unknown/release/hr_frontend.wasm');
                return Promise.resolve(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength));
              },
            });
            (async () => {
              const fn = new Function(jsCode + `
                return (async () => {
                  await HR_WASM_BACKEND.ensureRustCompilerLoaded();
                  const formProj = createNewHrProjectScaffold('HR-Code 6.0', {
                    kind: HrNewProjectKind.BlankForm,
                    projectName: 'Score Board',
                    readFile: () => null,
                  });
                  const parsedBlank = parseFrmToFormModel(formProj.frmContent || '');

                  const scriptProj = createNewHrProjectScaffold('HR-Code 6.0', {
                    kind: HrNewProjectKind.BlankScript,
                    projectName: 'math_demo',
                    readFile: () => null,
                  });
                  const scriptComp = HrCompiler.compile(scriptProj.hrContent);

                  const webProj = createNewHrProjectScaffold('HR-Code 6.0', {
                    kind: HrNewProjectKind.CustomWebApp,
                    projectName: 'widget_box',
                    readFile: () => null,
                  });
                  const webComp = HrCompiler.compile(webProj.hrContent);

                  // Edit the blank form model, persist to its own .frm path (NOT Form1.frm), and compile!
                  parsedBlank.title = 'Score Board Live';
                  parsedBlank.bgColor = '#f0f9ff';
                  parsedBlank.controls.push(
                    {
                      id: 'score-lbl', name: 'lblScore', kind: VsControlKind.Label,
                      caption: '0', x: 16, y: 12, width: 120, height: 24,
                      bgColor: '#f0f9ff', fgColor: '#003c74', hrHandlerName: 'lblScore_Click',
                    },
                    {
                      id: 'score-bar', name: 'prgScore', kind: VsControlKind.ProgressBar,
                      caption: '25%', x: 16, y: 44, width: 200, height: 20,
                      bgColor: '#ffffff', fgColor: '#16a34a', hrHandlerName: 'prgScore_Click',
                    },
                    {
                      id: 'diff-combo', name: 'cmbDiff', kind: VsControlKind.ComboBox,
                      caption: 'Easy, Normal, Hard', x: 16, y: 74, width: 140, height: 24,
                      bgColor: '#ffffff', fgColor: '#0f172a', hrHandlerName: 'cmbDiff_Click',
                    },
                    {
                      id: 'btn-add', name: 'cmdAdd', kind: VsControlKind.CommandButton,
                      caption: 'Add +25', x: 16, y: 108, width: 110, height: 28,
                      bgColor: '#dbeafe', fgColor: '#003c74', hrHandlerName: 'AddScore_Click',
                    },
                    {
                      id: 'tick-timer', name: 'tmrTick', kind: VsControlKind.Timer,
                      caption: '500', x: 240, y: 12, width: 28, height: 28,
                      bgColor: '#ece9d8', fgColor: '#0f172a', hrHandlerName: 'OnTick_Timer',
                    }
                  );
                  VFS_INSTANCE.writeFile(formProj.frmPath, serializeFormModelToFrm(parsedBlank, 'Form1'));
                  const customFormHr = formProj.hrContent + [
                    '',
                    'jk pts ~> 0 >_<',
                    'cook AddScore_Click |$_$ sender| ~> d-_-b {uwu}',
                    '  pts ~> pts +_+ 25 >_<',
                    '  ui_set_text {{score-lbl}} / pts // >_<',
                    '  ui_set_text {{score-bar}} / pts // >_<',
                    '  ngl {{Scored!}} >_<',
                    '  cooked pts >_<',
                    '{owo}',
                  ].join('\\n');
                  const formComp = HrCompiler.compile(customFormHr);

                  // Execute compiled WASM with real host callbacks (ui_set_text + onPrint)
                  const uiEvents = [];
                  const prints = [];
                  const wasmInst = HR_WASM_BACKEND.instantiatePrebuiltWasm(
                    formComp.package.wasmBase64,
                    (id, val) => uiEvents.push([id, val]),
                    undefined,
                    { onPrint: (t) => prints.push(t) }
                  );
                  const r1 = wasmInst.invokeHandler('AddScore_Click', 1);
                  const r2 = wasmInst.invokeHandler('AddScore_Click', 1);

                  return {
                    formPath: formProj.frmPath,
                    blankControlCount: parseFrmToFormModel(formProj.frmContent || '').controls.length,
                    blankHasCounterCruft: formProj.hrContent.includes('state_count') || formProj.hrContent.includes('CommandInc_Click'),
                    scriptDefaultsToDesigner: shouldDefaultToFormDesigner(scriptProj.hrPath, scriptProj.hrContent),
                    webDefaultsToDesigner: shouldDefaultToFormDesigner(webProj.hrPath, webProj.hrContent),
                    formDefaultsToDesigner: shouldDefaultToFormDesigner(formProj.hrPath, formProj.hrContent),
                    scriptCompOk: scriptComp.success && Boolean(scriptComp.package?.isStandaloneWasm),
                    webCompOk: webComp.success && (webComp.package?.wasmBytes || 0) > 8,
                    formCompOk: formComp.success,
                    hasComboOptions: (formComp.package?.htmlTemplate || '').includes('<option value="Hard">Hard</option>'),
                    hasProgressBar: (formComp.package?.htmlTemplate || '').includes('data-hr-kind="progress"'),
                    hasTimerInterval: (formComp.package?.htmlTemplate || '').includes('data-interval="500"'),
                    hasCustomBg: (formComp.package?.htmlTemplate || '').includes('#f0f9ff'),
                    hasNoHardcodedCounterJs: !(formComp.package?.clientScript || '').includes('counter_state.json') && !(formComp.package?.clientScript || '').includes('count-val'),
                    wasmSeq: [r1, r2],
                    uiEvents,
                    prints,
                  };
                })();
              `);
              console.log(JSON.stringify(await fn()));
              process.exit(0);
            })().catch(e => { console.error(e); process.exit(1); });
            """,
        )
        self.assertEqual(res["formPath"], "/mnt/exfat/score_board.frm")
        self.assertEqual(res["blankControlCount"], 0)
        self.assertIs(res["blankHasCounterCruft"], False)
        self.assertIs(res["scriptDefaultsToDesigner"], False)
        self.assertIs(res["webDefaultsToDesigner"], False)
        self.assertIs(res["formDefaultsToDesigner"], True)
        self.assertIs(res["scriptCompOk"], True)
        self.assertIs(res["webCompOk"], True)
        self.assertIs(res["formCompOk"], True)
        self.assertIs(res["hasComboOptions"], True)
        self.assertIs(res["hasProgressBar"], True)
        self.assertIs(res["hasTimerInterval"], True)
        self.assertIs(res["hasCustomBg"], True)
        self.assertIs(res["hasNoHardcodedCounterJs"], True)
        self.assertEqual(res["wasmSeq"], [25, 50])
        self.assertEqual(res["uiEvents"], [["score-lbl", 25], ["score-bar", 25], ["score-lbl", 50], ["score-bar", 50]])
        self.assertEqual(res["prints"], ["Scored!", "Scored!"])


if __name__ == "__main__":
    unittest.main()
