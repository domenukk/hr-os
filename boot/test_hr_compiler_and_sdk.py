#!/usr/bin/env python3
"""
Test Suite: In-OS HR Compiler, App Packaging Library & Dynamic Desktop Deployment
================================================================================
Verifies:
1. HrCompiler can parse, check, and compile HR source code containing `app <id> { ... }`.
2. HrAppPackage bundles the manifest, web-based UI layer, and HR code.
3. HrAppInstaller dynamically creates:
   - A new desktop dock card in #desktop-app-grid with custom background and SVG icon.
   - A new Start Menu item in #start-menu-app-list.
   - A registered application in WindowManager that can be opened, focused, dragged, and resized.
4. EditorApp provides interactive compilation, template selection, and direct [Deploy to Desktop] workflow.
"""

import json
import os
import subprocess
import sys
sys.dont_write_bytecode = True
from typing import Optional, TypedDict
import unittest

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(BASE_DIR)
sys.path.insert(0, REPO_ROOT)
WEB_SHELL_DIR = os.path.join(BASE_DIR, "web_shell")
DESKTOP_TS = os.path.join(WEB_SHELL_DIR, "desktop.ts")
HR_SDK_TS = os.path.join(WEB_SHELL_DIR, "core", "hr_sdk.ts")
DESKTOP_HTML = os.path.join(BASE_DIR, "desktop_shell.html")


class InstallerProbeResult(TypedDict):
    cardClass: str
    cardId: str
    cardAppId: Optional[str]
    draggedBeforeClick: Optional[str]
    dragPrevented: bool
    dragStopped: bool
    launchesAfterDraggedClick: int
    draggedAfterClick: Optional[str]
    launchesAfterDoubleClick: int
    launchesAfterDelayedDblClick: int
    startItemClass: str
    startItemAppId: Optional[str]
    popupLeft: str
    popupOpen: bool
    startBtnActive: bool
    flyoutRemoved: bool
    startLaunches: int


HR_SDK_INSTALLER_NODE_PROBE = r"""
const fs = require('fs'), vm = require('vm'), ts = require('typescript');
const jsCode = ts.transpileModule(fs.readFileSync('boot/web_shell/core/hr_sdk.ts', 'utf8'), {
  compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.CommonJS }
}).outputText;
const docListeners = {}, elementsById = new Map();
function makeMockElement(tag, id) {
  const attrs = new Map(), classes = new Set(), listeners = {}, children = [];
  const el = {
    tagName: String(tag || 'div').toUpperCase(), id: id || '', className: '', title: '', innerHTML: '',
    dataset: {}, style: { cssText: '', left: '0px', top: '0px', position: '', zIndex: '', background: '', color: '' },
    parentElement: null, children, removed: false,
    setAttribute(k, v) { attrs.set(k, String(v)); if (k === 'data-just-dragged') el.dataset.justDragged = String(v); },
    getAttribute(k) {
      if (k === 'data-just-dragged' && el.dataset.justDragged !== undefined) return el.dataset.justDragged;
      return attrs.has(k) ? attrs.get(k) : null;
    },
    removeAttribute(k) { attrs.delete(k); if (k === 'data-just-dragged') delete el.dataset.justDragged; },
    appendChild(child) { child.parentElement = el; children.push(child); return child; },
    querySelector(sel) {
      const m = /^\[([a-zA-Z0-9_-]+)="([^"]+)"\]$/.exec(sel);
      return m ? (children.find((c) => c.getAttribute(m[1]) === m[2]) || null) : null;
    },
    querySelectorAll() { return []; },
    addEventListener(type, fn) { (listeners[type] || (listeners[type] = [])).push(fn); },
    dispatchMouse(type, ev) { for (const fn of listeners[type] || []) fn(ev); },
    getBoundingClientRect() { return { left: 12, top: 24, width: 64, height: 64 }; },
    remove() { el.removed = true; },
    classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c), contains: (c) => classes.has(c) },
  };
  if (id) elementsById.set(id, el);
  return el;
}
const appGrid = makeMockElement('div', 'desktop-app-grid');
const startList = makeMockElement('div', 'start-menu-app-list');
const startPopup = makeMockElement('div', 'start-menu-popup');
startPopup.classList.add('open'); startPopup.style.left = '0px';
const startBtn = makeMockElement('button', 'start-menu-btn');
startBtn.classList.add('active');
const flyout = makeMockElement('div', 'xp-all-programs-flyout');
const fakeExports = {};
const fakeRequire = (spec) => {
  if (spec === './types') return { HR_RPC_TYPES: {}, StartMenuSlot: { PinnedLeft: 'pinned-left' }, exportCommonJsSymbols: () => {}, formatUnknownError: String };
  if (spec === './surface') return { applySolidSurface: () => {}, isStandardRgbBrowser: () => true, solidifyCssText: (s) => s, solidifyDomSurfaces: () => {} };
  if (spec === '../ui/icons') return { SVG_ICONS: { code: '<svg></svg>' } };
  return { renderDesktopToast: () => {}, WindowManager: function () {}, VFS_INSTANCE: {}, EXFAT_SERVICE: {}, HR_WASM_BACKEND: {}, HR_HOST_SDK: {}, buildSandboxedGuestSrcdoc: () => '', createGuestRpcMessageHandler: () => () => {} };
};
let currentNow = 10000;
const sandbox = {
  exports: fakeExports, module: { exports: fakeExports }, require: fakeRequire,
  Date: Object.assign(function Date() {}, { now: () => currentNow }), Math, setTimeout: () => 0, clearTimeout: () => {}, window: {}, console,
  document: {
    getElementById: (id) => elementsById.get(id) || null, createElement: (tag) => makeMockElement(tag, ''),
    addEventListener: (t, fn) => { (docListeners[t] || (docListeners[t] = [])).push(fn); },
    removeEventListener: (t, fn) => { const a = docListeners[t] || [], i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); },
  },
};
vm.createContext(sandbox);
vm.runInContext(jsCode, sandbox);
let dockLaunches = 0, startLaunches = 0;
const manifest = { id: 'app-probe', name: 'Probe App', subtitle: 'Probe Sub', category: 'Dev', width: 400, height: 300 };
fakeExports.HrAppInstaller.mountDockIcon(manifest, { id: 'app-probe', iconBg: '#123456', iconSvg: '<svg/>', launch: () => { dockLaunches += 1; } }, {});
const card = appGrid.children[0];
card.dispatchMouse('mousedown', { button: 0, clientX: 10, clientY: 10 });
for (const fn of (docListeners.mousemove || []).slice()) fn({ buttons: 1, clientX: 30, clientY: 35 });
for (const fn of (docListeners.mouseup || []).slice()) fn({});
const draggedBeforeClick = card.getAttribute('data-just-dragged');
let dragPrevented = false, dragStopped = false;
card.onclick({ detail: 1, preventDefault: () => { dragPrevented = true; }, stopPropagation: () => { dragStopped = true; } });
const launchesAfterDraggedClick = dockLaunches, draggedAfterClick = card.getAttribute('data-just-dragged');
currentNow = 20000; card.onclick({ detail: 1, preventDefault: () => {}, stopPropagation: () => {} });
currentNow = 20040; card.onclick({ detail: 2, preventDefault: () => {}, stopPropagation: () => {} });
card.ondblclick({ detail: 2, preventDefault: () => {}, stopPropagation: () => {} });
const launchesAfterDoubleClick = dockLaunches;
currentNow = 20500; card.ondblclick({ detail: 2, preventDefault: () => {}, stopPropagation: () => {} });
const launchesAfterDelayedDblClick = dockLaunches;
fakeExports.HrAppInstaller.mountStartMenuItem(manifest, { id: 'app-probe', iconBg: '#123456', iconSvg: '<svg/>', launch: () => { startLaunches += 1; } }, {});
const startItem = startList.children[0];
startItem.onclick();
console.log(JSON.stringify({
  cardClass: card.className, cardId: card.id, cardAppId: card.getAttribute('data-app-id'),
  draggedBeforeClick, dragPrevented, dragStopped, launchesAfterDraggedClick, draggedAfterClick,
  launchesAfterDoubleClick, launchesAfterDelayedDblClick,
  startItemClass: startItem.className, startItemAppId: startItem.getAttribute('data-start-app-id'),
  popupLeft: startPopup.style.left, popupOpen: startPopup.classList.contains('open'),
  startBtnActive: startBtn.classList.contains('active'), flyoutRemoved: flyout.removed, startLaunches,
}));
"""


def _run_hr_sdk_installer_probe() -> InstallerProbeResult:
    proc = subprocess.run(
        ["node", "-e", HR_SDK_INSTALLER_NODE_PROBE],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    raw = json.loads(proc.stdout.strip())
    return {
        "cardClass": str(raw["cardClass"]),
        "cardId": str(raw["cardId"]),
        "cardAppId": None if raw["cardAppId"] is None else str(raw["cardAppId"]),
        "draggedBeforeClick": None if raw["draggedBeforeClick"] is None else str(raw["draggedBeforeClick"]),
        "dragPrevented": bool(raw["dragPrevented"]),
        "dragStopped": bool(raw["dragStopped"]),
        "launchesAfterDraggedClick": int(raw["launchesAfterDraggedClick"]),
        "draggedAfterClick": None if raw["draggedAfterClick"] is None else str(raw["draggedAfterClick"]),
        "launchesAfterDoubleClick": int(raw["launchesAfterDoubleClick"]),
        "launchesAfterDelayedDblClick": int(raw["launchesAfterDelayedDblClick"]),
        "startItemClass": str(raw["startItemClass"]),
        "startItemAppId": None if raw["startItemAppId"] is None else str(raw["startItemAppId"]),
        "popupLeft": str(raw["popupLeft"]),
        "popupOpen": bool(raw["popupOpen"]),
        "startBtnActive": bool(raw["startBtnActive"]),
        "flyoutRemoved": bool(raw["flyoutRemoved"]),
        "startLaunches": int(raw["startLaunches"]),
    }


class TestHrCompilerAndAppSdk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ts_parts = []
        for root, _, files in os.walk(WEB_SHELL_DIR):
            for file in sorted(files):
                if file.endswith(".ts"):
                    with open(os.path.join(root, file), encoding="utf-8") as tf:
                        ts_parts.append(tf.read())
        cls.ts_code = "\n".join(ts_parts)
        with open(HR_SDK_TS, encoding="utf-8") as sf:
            cls.hr_sdk_code = sf.read()
        cls.installer_probe = _run_hr_sdk_installer_probe()
        with open(DESKTOP_HTML, encoding="utf-8") as f:
            cls.html_code = f.read()

    def test_01_hr_compiler_class_defined(self):
        """Verify HrCompiler class exists with 6-stage static HR-Lang verification."""
        self.assertIn("class HrCompiler", self.ts_code)
        self.assertIn(
            "Running HR-Lang Lexer, Parser, TypeChecker, ConsentChecker & BorrowChecker",
            self.ts_code,
        )
        self.assertIn("Verified types/consent/borrows & emitted", self.ts_code)
        self.assertNotIn("Consent verified — everyone agreed to this. no cap", self.ts_code)

    def test_02_hr_app_package_specification(self):
        """Verify HrAppPackage defines manifest, web UI HTML template, and source code."""
        self.assertIn("interface HrAppManifest", self.ts_code)
        self.assertIn("interface HrAppPackage", self.ts_code)
        self.assertIn("htmlTemplate: string", self.ts_code)
        self.assertIn("hrSourceCode: string", self.ts_code)

    def test_03_dynamic_desktop_dock_installer(self):
        """Verify HrAppInstaller mounts drag-aware, double-click-deduplicated dock icon to #desktop-app-grid."""
        self.assertIn("class HrAppInstaller", self.hr_sdk_code)
        dock_start = self.hr_sdk_code.index("private static mountDockIcon(")
        dock_end = self.hr_sdk_code.index("private static mountStartMenuItem(", dock_start)
        dock_body = self.hr_sdk_code[dock_start:dock_end]
        for expected in (
            "document.getElementById('desktop-app-grid')",
            "card.setAttribute('data-app-id', manifest.id)",
            "card.className = 'app-card desktop-icon'",
            "const consumeDragFlag = (ev: MouseEvent): boolean =>",
            "if (consumeDragFlag(ev)) return;",
            "card.onclick = (ev: MouseEvent) => {",
            "card.ondblclick = (ev: MouseEvent) => {",
            "appDef.launch(wm);",
            "appGridEl.appendChild(card)",
        ):
            self.assertIn(expected, dock_body)

        probe = self.installer_probe
        self.assertEqual(probe["cardClass"], "app-card desktop-icon")
        self.assertEqual(probe["cardId"], "desktop-app-probe")
        self.assertEqual(probe["cardAppId"], "app-probe")
        self.assertEqual(probe["draggedBeforeClick"], "1")
        self.assertTrue(probe["dragPrevented"])
        self.assertTrue(probe["dragStopped"])
        self.assertEqual(probe["launchesAfterDraggedClick"], 0)
        self.assertIsNone(probe["draggedAfterClick"])
        self.assertEqual(probe["launchesAfterDoubleClick"], 1)
        self.assertEqual(probe["launchesAfterDelayedDblClick"], 2)

    def test_04_dynamic_start_menu_installer(self):
        """Verify HrAppInstaller mounts Start Menu item and parks #start-menu-popup at -3000px on click."""
        start_idx = self.hr_sdk_code.index("private static mountStartMenuItem(")
        end_idx = self.hr_sdk_code.index("static showDesktopToast(", start_idx)
        start_body = self.hr_sdk_code[start_idx:end_idx]
        for expected in (
            "document.getElementById('start-menu-app-list')",
            "document.getElementById('start-menu-popup')",
            "popup.classList.remove('open')",
            "popup.style.left = '-3000px'",
            "item.className = 'start-item start-menu-item'",
            "startListEl.appendChild(item)",
        ):
            self.assertIn(expected, start_body)

        probe = self.installer_probe
        self.assertEqual(probe["startItemClass"], "start-item start-menu-item")
        self.assertEqual(probe["startItemAppId"], "app-probe")
        self.assertEqual(probe["popupLeft"], "-3000px")
        self.assertFalse(probe["popupOpen"])
        self.assertFalse(probe["startBtnActive"])
        self.assertTrue(probe["flyoutRemoved"])
        self.assertEqual(probe["startLaunches"], 1)

    def test_05_editor_ide_hr_features(self):
        """Verify Editor has Compile HR and Deploy to Desktop buttons and template selection."""
        self.assertIn("ed-template-select", self.ts_code)
        self.assertIn("ed-compile-btn", self.ts_code)
        self.assertIn("ed-deploy-btn", self.ts_code)
        self.assertIn("ed-log-lines", self.ts_code)
        self.assertIn("persistEditorPackageToExfat", self.ts_code)

    def test_06_sample_hr_apps_included(self):
        """Verify built-in sample HR applications (Counter, Directory)."""
        self.assertIn("SAMPLE_HR_APPS", self.ts_code)
        self.assertIn("app hr_counter", self.ts_code)
        self.assertIn("app hr_staff", self.ts_code)
        self.assertIn("HR Reactive Counter", self.ts_code)
        self.assertIn("HR-OS Personnel Directory", self.ts_code)

    def test_07_terminal_hr_cli_integration(self):
        """Verify Terminal supports `hr build`, `hr run`, `hr check`, call-stack scoped `ProcessIoStack`, incremental `executeStreamingPipeline`, and single `case 'test':`."""
        self.assertIn("case 'hr':", self.ts_code)
        self.assertIn("hr <build|run|check|fmt|install>", self.ts_code)
        term_path = os.path.join(WEB_SHELL_DIR, "apps", "terminal.ts")
        cmds_path = os.path.join(WEB_SHELL_DIR, "apps", "terminal_commands.ts")
        pipes_path = os.path.join(WEB_SHELL_DIR, "apps", "terminal_pipes.ts")
        self.assertTrue(os.path.exists(pipes_path), "terminal_pipes.ts must exist")
        self.assertTrue(os.path.exists(cmds_path), "terminal_commands.ts must exist")
        with open(term_path) as tf:
            term_code = tf.read()
        with open(cmds_path) as cf:
            cmds_code = cf.read()
        with open(pipes_path) as pf:
            pipes_code = pf.read()
        self.assertEqual((term_code + cmds_code).count("case 'test':"), 1)
        self.assertEqual((term_code + cmds_code).count("case 'wasi':"), 1)
        self.assertLess(len(term_code.splitlines()), 1130)
        self.assertIn("const ioStack = new ProcessIoStack();", term_code)
        self.assertIn("ioStack.current().stdoutFd", term_code)
        self.assertIn("ioStack.current().stdinFd", term_code)
        self.assertIn("HR_HOST_SDK.sys.pipeWrite(ioStack.current().stdoutFd,", term_code)
        self.assertIn("HR_HOST_SDK.sys.pipeRead(ioStack.current().stdinFd)", term_code)
        self.assertIn("splitCommandChain(fullCmd)", term_code)
        self.assertIn("parseUnquotedRedirection(", term_code)
        self.assertIn("splitByUnquotedPipe(cmdBody)", term_code)
        self.assertIn("executeStreamingPipeline(", term_code)
        self.assertNotIn("activeStdinFd", term_code)
        self.assertNotIn("activeStdoutFd", term_code)
        self.assertNotIn("captureStageOutput", term_code)
        self.assertNotIn("applyPipeStage", term_code)

        for sym in (
            "export interface ProcessIoContext",
            "export class ProcessIoStack",
            "withProcessIo<T>(stdinFd: number, stdoutFd: number, fn: () => T): T",
            "createIncrementalStageProcessor",
            "executeStreamingPipeline",
            "splitByUnquoted",
            "HR_HOST_SDK.sys.pipe()",
            "HR_HOST_SDK.sys.registerPipeConsumer(",
            "HR_HOST_SDK.sys.dup2(stdinFd, 0)",
            "HR_HOST_SDK.sys.dup2(stdoutFd, 1)",
            "HR_HOST_SDK.sys.dup2(restored.stdinFd, 0)",
            "HR_HOST_SDK.sys.dup2(restored.stdoutFd, 1)",
            "HR_HOST_SDK.sys.pipeRead(inRfd)",
            "HR_HOST_SDK.sys.pipeRead(prevRfd)",
            "HR_HOST_SDK.sys.closeFd(outWfd)",
            "HR_HOST_SDK.sys.closeFd(inRfd)",
            "HR_HOST_SDK.sys.closeFd(prevRfd)",
            "Wrote ${textOutput.length} bytes to ${resolvedPath}",
        ):
            self.assertIn(sym, pipes_code)
        for stage_case in ("case 'grep':", "case 'wc':", "case 'head':", "case 'tail':", "case 'cat':"):
            self.assertIn(stage_case, term_code)

        import json
        import subprocess
        node_check = subprocess.run(
            [
                "node",
                "-e",
                r"""
                const fs = require('fs');
                const ts = require('typescript');
                const vfsSrc = fs.readFileSync('boot/web_shell/core/vfs.ts', 'utf8');
                const exfatSrc = fs.readFileSync('boot/web_shell/core/exfat_service.ts', 'utf8');
                const sdkSrc = fs.readFileSync('boot/web_shell/core/hr_host_sdk.ts', 'utf8');
                const pipesSrc = fs.readFileSync('boot/web_shell/apps/terminal_pipes.ts', 'utf8');
                const combinedTs = [vfsSrc, exfatSrc, sdkSrc, pipesSrc]
                  .map(s => s
                    .replace(/import\s+[\s\S]*?from\s+['"][^'"]+['"];?\n?/g, '')
                    .replace(/export\s*\{[^}]*\}\s*;?\n?/g, '')
                    .replace(/\bexport\s+/g, '')
                  )
                  .join('\n');
                const jsCode = ts.transpileModule(combinedTs, {
                  compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.None }
                }).outputText;
                const runFn = new Function(jsCode + `\n
                  const ioStack = new ProcessIoStack();
                  const terminalLines = [];
                  const printLine = (t) => {
                    if (ioStack.current().stdoutFd !== 1) {
                      HR_HOST_SDK.sys.pipeWrite(ioStack.current().stdoutFd, t + '\\n');
                      return;
                    }
                    terminalLines.push(t);
                  };
                  let emitExecCount = 0;
                  let asyncStdoutFdDuringCallback = -1;
                  const dispatchSingle = (cmd) => {
                    if (cmd === 'emit5') {
                      emitExecCount += 1;
                      ['alpha_hr', 'beta_os', 'gamma_hr', 'delta_os', 'epsilon_hr'].forEach(l => printLine(l));
                    } else if (cmd === 'async_wasi') {
                      return Promise.resolve().then(() => {
                        asyncStdoutFdDuringCallback = ioStack.current().stdoutFd;
                        printLine('Hello from WASM on HR-OS!');
                        printLine('other line');
                      });
                    }
                  };
                  executeStreamingPipeline(['emit5', 'grep hr', 'wc -l'], '', ioStack, dispatchSingle, p => p || '/', printLine);
                  const out1 = terminalLines.splice(0);
                  executeStreamingPipeline(['emit5', 'grep hr', 'head -2'], '', ioStack, dispatchSingle, p => p || '/', printLine);
                  const out2 = terminalLines.splice(0);
                  executeStreamingPipeline(['emit5', 'tail -2'], '', ioStack, dispatchSingle, p => p || '/', printLine);
                  const out3 = terminalLines.splice(0);
                  const pAsync = executeStreamingPipeline(['async_wasi', 'grep WASM'], '', ioStack, dispatchSingle, p => p || '/', printLine);
                  return Promise.resolve(pAsync).then(() => ({
                    out1,
                    out2,
                    out3,
                    outAsync: terminalLines.splice(0),
                    asyncStdoutFdDuringCallback,
                    emitExecCount,
                    finalIo: ioStack.current(),
                  }));
                `);
                runFn().then(r => console.log(JSON.stringify(r)));
                """,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        pipe_res = json.loads(node_check.stdout.strip())
        self.assertEqual(pipe_res["out1"], ["3"])
        self.assertEqual(pipe_res["out2"], ["alpha_hr", "gamma_hr"])
        self.assertEqual(pipe_res["out3"], ["delta_os", "epsilon_hr"])
        self.assertEqual(pipe_res["outAsync"], ["Hello from WASM on HR-OS!"])
        self.assertNotEqual(pipe_res["asyncStdoutFdDuringCallback"], 1)
        self.assertGreater(pipe_res["asyncStdoutFdDuringCallback"], 1)
        self.assertEqual(pipe_res["emitExecCount"], 3)
        self.assertEqual(pipe_res["finalIo"], {"stdinFd": 0, "stdoutFd": 1})

        host_sdk_path = os.path.join(WEB_SHELL_DIR, "core", "hr_host_sdk.ts")
        with open(host_sdk_path) as hf:
            host_sdk_code = hf.read()
        for rpc in (
            "ensurePipeCapacity(pipe: KernelPipeSlot, additionalBytes: number)",
            "registerPipeConsumer:",
            "pipe?op=open&slot=${slot}",
            "pipe?op=write&slot=${slot}&len=",
            "pipe?op=read&slot=${slot}&len=",
            "pipe?op=dup2&oldfd=${oldfd}&newfd=${newfd}",
            "pipe?op=close&slot=${slot}",
            "this.fdTable.get(fd)?.type === FD_TYPE_PIPE",
            "this.sys.pipeWrite(fd, data)",
            "this.sys.pipeRead(fd, checked.totalLen)",
        ):
            self.assertIn(rpc, host_sdk_code)

        calc_path = os.path.join(WEB_SHELL_DIR, "apps", "calculator.ts")
        with open(calc_path) as cf:
            calc_code = cf.read()
        self.assertIn("CALC_KEYDOWN_HANDLERS", calc_code)
        self.assertIn("window.removeEventListener('keydown', prevHandler)", calc_code)
        calc_dedup_check = subprocess.run(
            [
                "node",
                "-e",
                r"""
                const fs = require('fs');
                const ts = require('typescript');
                const combinedTs = [
                  'boot/web_shell/core/types.ts',
                  'boot/web_shell/core/surface.ts',
                  'boot/web_shell/ui/icons.ts',
                  'boot/web_shell/apps/calculator.ts',
                ]
                  .map(p => fs.readFileSync(p, 'utf8')
                    .replace(/import\s+[\s\S]*?from\s+['"][^'"]+['"];?\n?/g, '')
                    .replace(/export\s*\{[^}]*\}\s*;?\n?/g, '')
                    .replace(/\bexport\s+/g, '')
                  )
                  .join('\n');
                const jsCode = ts.transpileModule(combinedTs, {
                  compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.None }
                }).outputText;
                const listeners = [];
                global.window = {
                  location: { protocol: 'http:', origin: 'http://127.0.0.1' },
                  addEventListener: (t, fn) => { if (t === 'keydown') listeners.push(fn); },
                  removeEventListener: (t, fn) => {
                    if (t === 'keydown') {
                      const idx = listeners.indexOf(fn);
                      if (idx >= 0) listeners.splice(idx, 1);
                    }
                  },
                  dispatchEvent: () => {},
                };
                global.navigator = { userAgent: 'NodeTest' };
                const disp = { textContent: '0.' };
                const body = {
                  style: {},
                  innerHTML: '',
                  querySelector: (s) => s === '#calc-display' ? disp : null,
                  querySelectorAll: () => [],
                  closest: () => ({ classList: { contains: (c) => c === 'active' }, style: {} }),
                };
                global.document = {
                  body: { style: {}, querySelectorAll: () => [] },
                  getElementById: () => null,
                  querySelectorAll: () => [],
                  addEventListener: () => {},
                };
                new Function(jsCode)();
                for (let i = 0; i < 5; i++) {
                  window.bindCalculatorControls(body, 'standard');
                }
                if (listeners.length !== 1) {
                  throw new Error('Expected 1 keydown listener after 5 rebinds, got ' + listeners.length);
                }
                listeners[0]({ key: '7', defaultPrevented: false, altKey: false, ctrlKey: false, metaKey: false, preventDefault: () => {} });
                if (disp.textContent !== '7.') {
                  throw new Error('Expected display 7., got ' + disp.textContent);
                }
                """,
            ],
            cwd=os.path.dirname(BASE_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(calc_dedup_check.returncode, 0, calc_dedup_check.stderr)

        wasm_path = os.path.join(WEB_SHELL_DIR, "apps", "wasm_runner.ts")
        with open(wasm_path) as wf:
            wasm_code = wf.read()
        self.assertIn("moduleSelect.value = initialModuleKey", wasm_code)

        sdk_path = os.path.join(WEB_SHELL_DIR, "core", "hr_sdk.ts")
        with open(sdk_path) as sf:
            sdk_code = sf.read()
        self.assertIn("HR_HOST_SDK.sys.getStats()", sdk_code)
        self.assertNotIn("'388 MB / 1024 MB'", sdk_code)

    def test_08_css_and_ts_script_support(self):
        """Verify HrAppPackage and HrCompiler support scoped CSS and TypeScript/JS logic."""
        self.assertIn("cssStyles?: string", self.ts_code)
        self.assertIn("clientScript?: string", self.ts_code)
        self.assertIn("Parsed scoped CSS styles", self.ts_code)
        self.assertIn("Parsed TypeScript/JavaScript client script", self.ts_code)
        self.assertIn("Loaded pre-packaged .hrapp JSON container", self.ts_code)

    def test_09_guest_window_hros_sdk_bridge(self):
        """Verify window.hrOs guest client SDK is injected into iframe container srcdoc."""
        self.assertIn("window.hrOs = {", self.ts_code)
        self.assertIn("vfs: {", self.ts_code)
        self.assertIn("readFile(path)", self.ts_code)
        self.assertIn("writeFile(path, content)", self.ts_code)
        self.assertIn("listDirectory(path)", self.ts_code)
        self.assertIn("ipc: {", self.ts_code)
        self.assertIn("send(action, payload)", self.ts_code)
        self.assertIn("ui: {", self.ts_code)
        self.assertIn("notify(message, level", self.ts_code)
        self.assertIn("setTitle(title)", self.ts_code)
        self.assertIn("system: {", self.ts_code)
        self.assertIn("getStats()", self.ts_code)

    def test_10_host_rpc_message_handler(self):
        """Verify host listener routes VFS, IPC, notifications, and system metrics via strongly typed constants."""
        self.assertTrue("HR_RPC_TYPES.VFS_READ" in self.ts_code or "case 'hr:vfs-read':" in self.ts_code)
        self.assertTrue("HR_RPC_TYPES.VFS_WRITE" in self.ts_code or "case 'hr:vfs-write':" in self.ts_code)
        self.assertTrue("HR_RPC_TYPES.VFS_LIST" in self.ts_code or "case 'hr:vfs-list':" in self.ts_code)
        self.assertTrue("HR_RPC_TYPES.UI_NOTIFY" in self.ts_code or "case 'hr:ui-notify':" in self.ts_code)
        self.assertTrue("HR_RPC_TYPES.SYS_STATS" in self.ts_code or "case 'hr:sys-stats':" in self.ts_code)

    def test_11_servo_native_shell_embedding(self):
        """Verify boot/servo_entry.rs embeds full desktop_shell.html, restores cursor in present_dram_to_vram, and removes dead HTML."""
        servo_entry_path = os.path.join(BASE_DIR, "servo_entry.rs")
        servo_input_path = os.path.join(BASE_DIR, "servo_input.rs")
        self.assertTrue(os.path.exists(servo_entry_path))
        with open(servo_entry_path) as f:
            entry_code = f.read()
        self.assertIn('static DESKTOP_SHELL_HTML: &[u8] = include_bytes!("desktop_shell.html");', entry_code)
        for dead_const in ("DESKTOP_EXPLORER_HTML", "DESKTOP_TERMINAL_HTML", "DESKTOP_SYSINFO_HTML"):
            self.assertNotIn(dead_const, entry_code)
        present_idx = entry_code.index("unsafe fn present_dram_to_vram")
        present_end = entry_code.index("\n}", present_idx)
        present_body = entry_code[present_idx:present_end]
        self.assertLess(
            present_body.index("servo_cursor::restore_cursor_from_dram"),
            present_body.index("hr_fb_damage_blit"),
        )
        with open(servo_input_path) as inf:
            input_code = inf.read()
        self.assertIn("FB_WIDTH.load(Ordering::Relaxed)", input_code)
        self.assertIn("FB_HEIGHT.load(Ordering::Relaxed)", input_code)

    def test_12_native_kernel_gui_hrapp_support(self):
        """Verify bare-metal HR-OS GUI includes hrapp.hr with Servo rendering for .hrapp containers."""
        hrapp_path = os.path.join(BASE_DIR, "src", "gui", "hrapp.hr")
        sdk_path = os.path.join(WEB_SHELL_DIR, "core", "hr_sdk.ts")
        build_sh_path = os.path.join(BASE_DIR, "build_full_kernel.sh")

        self.assertTrue(os.path.exists(hrapp_path), "boot/src/gui/hrapp.hr must exist")
        with open(hrapp_path) as f:
            hrapp_code = f.read()
        self.assertIn("cook hrapp_draw", hrapp_code)
        self.assertIn("hr_servo_render_page", hrapp_code)

        with open(sdk_path) as f:
            sdk_code = f.read()
        self.assertIn("installAndLaunch", sdk_code)

        with open(build_sh_path) as bf:
            build_sh_code = bf.read()
        self.assertIn('exec python3 -B "$(dirname "$0")/build_kernel.py" "full" "$@"', build_sh_code)

        kernel_manifest = os.path.join(BASE_DIR, "kernel_full.hr")
        self.assertTrue(os.path.isfile(kernel_manifest), "kernel_full.hr must exist")
        with open(kernel_manifest) as mf:
            manifest_code = mf.read()
        self.assertIn("tax src's gui's hrapp >_<", manifest_code)

    def test_13_window_manager_onclose_lifecycle_cleanup(self):
        """Verify WindowManager and HrAppInstaller cleanly unbind message listeners on close."""
        self.assertIn("onClose?: (win: WindowState) => void", self.ts_code)
        self.assertIn("removeEventListener('message', rpcHandler)", self.ts_code)

    def test_14_hr_syntax_highlighting_and_ast_inspector(self):
        """Verify hr_syntax.ts provides HR-Lang syntax highlighting, line numbers, outline, and AST summary."""
        syntax_path = os.path.join(WEB_SHELL_DIR, "core", "hr_syntax.ts")
        self.assertTrue(os.path.exists(syntax_path), "hr_syntax.ts must exist")
        with open(syntax_path) as f:
            syn_code = f.read()
        for fn_name in (
            "highlightHrLine",
            "renderNumberedCodeHtml",
            "extractHrOutline",
            "generateHrAstSummaryHtml",
            "formatHrSource",
            "HR_CODE_SNIPPETS",
            "EXTRA_SAMPLE_HR_APPS",
        ):
            self.assertIn(fn_name, syn_code)
        self.assertIn("ed-syntax-view", self.ts_code)
        self.assertIn("ed-gutter-cell", self.ts_code)
        self.assertIn("ed-tab-ast", self.ts_code)
        self.assertIn("ed-tab-pkg", self.ts_code)
        self.assertIn("ed-exfat-select", self.ts_code)

    def test_15_host_and_inos_exfat_app_toolchain(self):
        """Verify host hrapp_toolchain.py and in-OS terminal hr init/list/build ExFAT integration."""
        from boot.hrapp_toolchain import compile_hr_to_hrapp, generate_scaffold_hr, build_samples

        scaffold = generate_scaffold_hr("demo_widget")
        self.assertIn("app demo_widget", scaffold)
        pkg = compile_hr_to_hrapp(scaffold)
        self.assertEqual(pkg["manifest"]["id"], "app-demo_widget")
        self.assertEqual(pkg["manifest"]["name"], "Demo Widget")
        self.assertIn("app-root", pkg["htmlTemplate"])

        built = build_samples()
        self.assertGreaterEqual(len(built), 8)
        for path in built:
            self.assertTrue(os.path.exists(path))

        self.assertIn("subcmd === 'init'", self.ts_code)
        self.assertIn("subcmd === 'list'", self.ts_code)
        self.assertIn("persistEditorPackageToExfat", self.ts_code)

    def test_16_visual_studio_6_forms_designer_and_hr_debugger(self):
        """Verify Visual HR Studio 6.0 Forms Designer, double-click auto-forward, and HR-Lang step debugger."""
        dbg_ts = os.path.join(WEB_SHELL_DIR, "core", "hr_debugger.ts")
        vs6_hr = os.path.join(BASE_DIR, "src", "apps", "vs6_backend.hr")
        self.assertTrue(os.path.exists(dbg_ts))
        self.assertTrue(os.path.exists(vs6_hr))

        with open(vs6_hr) as f:
            hr_code = f.read()
        for sym in ("cook vs6_backend_init", "cook vs6_toggle_breakpoint", "cook vs6_dispatch_form_event", "cook vs6_debug_step", "cook vs6_debug_continue"):
            self.assertIn(sym, hr_code)

        for sym in (
            "VS6_SVG_ICONS",
            "ensureCodeBehindHandler",
            "HR_DEBUG_ENGINE",
            "interceptOrExecuteEvent",
            "stepNext",
            "continueExecution",
            "ed-form-designer",
            "vs6-toolbox",
            "ed-bkpt-btn",
            "ed-step-over-btn",
            "ed-tab-locals",
            "ed-tab-stack",
        ):
            self.assertIn(sym, self.ts_code)

    def test_17_microkernel_usb_mass_storage_and_browser_upload(self):
        """Verify Microkernel USB service (usb_msd_drv.hr + usb_service.ts), Explorer E: drive, and /api/apps/upload."""
        import json
        import urllib.request
        from boot.ui_test_framework.server import UITestbedServer

        usb_hr = os.path.join(BASE_DIR, "src", "userspace", "drivers", "usb_msd_drv.hr")
        self.assertTrue(os.path.exists(usb_hr))
        with open(usb_hr) as f:
            u_code = f.read()
        for sym in ("USB_CBW_SIGNATURE", "cook usb_bot_build_cbw", "cook usb_msd_init", "cook usb_msd_read_sector", "cook usb_msd_write_sector"):
            self.assertIn(sym, u_code)

        for sym in ("UsbStorageService", "USB_SERVICE", "exportShareableApp", "USB Flash Drive (E:)", "ex-act-usb"):
            self.assertIn(sym, self.ts_code)

        srv = UITestbedServer(port=0)
        self.assertTrue(srv.start(retries=3))
        try:
            actual_port = srv.httpd.server_address[1]
            req = urllib.request.Request(
                f"http://127.0.0.1:{actual_port}/api/apps/upload?name=test_vs6.hrapp&sig=hrsig-1234&target=usb",
                data=json.dumps({"manifest": {"id": "app-test_vs6", "name": "Test VS6 App", "width": 440, "height": 320}}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                self.assertEqual(resp.status, 200)
                up_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(up_data["status"], "uploaded")
                self.assertEqual(up_data["name"], "test_vs6.hrapp")

            with urllib.request.urlopen(f"http://127.0.0.1:{actual_port}/api/apps", timeout=5.0) as lresp:
                self.assertEqual(lresp.status, 200)
                list_data = json.loads(lresp.read().decode("utf-8"))
                names = [a["name"] for a in list_data.get("apps", [])]
                self.assertIn("test_vs6.hrapp", names)
        finally:
            srv.stop()

    def test_12_browser_and_surface_performance_architecture(self):
        """Verifies CosmoBrowse pageCache, single-pass tab/progress updates, unrolled CSS regex, and SOLIDIFIED_HTML_CACHE."""
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        surface_path = os.path.join(repo_root, "boot/web_shell/core/surface.ts")
        with open(surface_path) as f:
            surface_src = f.read()
        self.assertIn("SOLIDIFIED_HTML_CACHE", surface_src)
        self.assertIn("MAX_SOLIDIFIED_HTML_CACHE_ENTRIES", surface_src)
        self.assertIn(r"/([^{}]+)\{([^\\{}]*(?:\\.[^\\{}]*)*)\}/g", surface_src)

        browser_path = os.path.join(repo_root, "boot/web_shell/apps/browser.ts")
        with open(browser_path) as f:
            browser_src = f.read()
        self.assertIn("const pageCache = new Map<string, { html: string; title: string }>()", browser_src)
        self.assertIn("if (tab.classList.contains('active') === isMatch) return;", browser_src)

    def test_18_build_kernel_orchestrator_and_hygiene_gate(self):
        """Verifies boot/build_kernel.py profiles, create_servo_disk.py, test_runner_scripts.py, 0-complexity shell wrappers, and scripts/lint_hygiene.py."""
        import subprocess
        from scripts.lint_hygiene import audit_shell_script_complexity
        from boot import create_servo_disk, test_runner_scripts

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        builder_py = os.path.join(repo_root, "boot/build_kernel.py")
        disk_py = os.path.join(repo_root, "boot/create_servo_disk.py")
        runner_py = os.path.join(repo_root, "boot/test_runner_scripts.py")
        self.assertTrue(os.path.exists(builder_py))
        self.assertTrue(os.path.exists(disk_py))
        self.assertTrue(os.path.exists(runner_py))
        self.assertTrue(callable(create_servo_disk.build_exfat_disk_image))
        self.assertTrue(callable(create_servo_disk.write_file_to_exfat))
        for fn_name in ("run_aarch64_browser", "run_m3_stress", "run_servo_browser", "run_servo_e2e"):
            self.assertTrue(callable(getattr(test_runner_scripts, fn_name)))

        res = subprocess.run(["python3", "-B", builder_py, "--help"], capture_output=True, text=True, check=True)
        for profile in ("full", "codegen", "serial", "aarch64", "servo", "servo-user"):
            self.assertIn(profile, res.stdout)

        runner_help = subprocess.run(["python3", "-B", runner_py, "--help"], capture_output=True, text=True, check=True)
        for suite in ("aarch64-browser", "m3-stress", "servo-browser", "servo-e2e"):
            self.assertIn(suite, runner_help.stdout)

        expected_wrappers = (
            "build_full_kernel.sh",
            "build_codegen_kernel.sh",
            "build_serial_kernel.sh",
            "build_aarch64_kernel.sh",
            "build_servo_kernel.sh",
            "build_servo_user.sh",
            "create_servo_disk.sh",
            "test_aarch64_browser.sh",
            "test_m3_empirical_stress.sh",
            "test_servo_browser.sh",
            "test_servo_e2e.sh",
        )
        boot_dir = os.path.join(repo_root, "boot")
        boot_sh_files = sorted(f for f in os.listdir(boot_dir) if f.endswith(".sh"))
        for wrapper in expected_wrappers:
            self.assertIn(wrapper, boot_sh_files, f"Missing wrapper {wrapper}")

        for wrapper in boot_sh_files:
            wpath = os.path.join(boot_dir, wrapper)
            sh_check = subprocess.run(["sh", "-n", wpath], capture_output=True, text=True)
            self.assertEqual(sh_check.returncode, 0, sh_check.stderr)
            with open(wpath, encoding="utf-8") as wf:
                wlines = wf.read().splitlines()
            errs = audit_shell_script_complexity(f"boot/{wrapper}", wlines, wpath)
            self.assertEqual(errs, [], f"Non-zero complexity in boot/{wrapper}: {errs}")

        bad_errs = audit_shell_script_complexity(
            "boot/bad.sh",
            ["#!/bin/sh", "if [ -f foo ]; then", "  echo hi", "fi"],
            None,
        )
        self.assertTrue(len(bad_errs) >= 1)

        hygiene_res = subprocess.run(
            ["python3", "-B", os.path.join(repo_root, "scripts/lint_hygiene.py")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(hygiene_res.returncode, 0, hygiene_res.stderr)
        self.assertIn("[HYGIENE OK]", hygiene_res.stdout)

    def test_19_gpt_bootable_disk_image_and_crc32_verification(self):
        """Verifies hybrid Protective-MBR + GPT bootable disk image builder, IEEE CRC32s, PE32+ UEFI ESP, ExFAT VBR, and runGptSystemInstaller."""
        import json
        import subprocess
        import tempfile
        import zlib
        from boot import create_servo_disk

        self.assertEqual(create_servo_disk.GPT_HEADER_SIGNATURE, b"EFI PART")
        self.assertEqual(create_servo_disk.GPT_REVISION, 0x00010000)
        self.assertEqual(create_servo_disk.GPT_HEADER_SIZE, 92)
        self.assertEqual(create_servo_disk.GPT_ENTRY_SIZE, 128)
        self.assertEqual(create_servo_disk.GPT_NUM_ENTRIES, 128)
        self.assertEqual(create_servo_disk.PE_DOS_MAGIC, b"MZ")
        self.assertEqual(create_servo_disk.PE_SIGNATURE, b"PE\x00\x00")
        self.assertEqual(create_servo_disk.IMAGE_FILE_MACHINE_AMD64, 0x8664)
        self.assertEqual(create_servo_disk.IMAGE_FILE_MACHINE_ARM64, 0xAA64)
        self.assertEqual(create_servo_disk.PE32PLUS_MAGIC, 0x020B)
        self.assertEqual(create_servo_disk.IMAGE_SUBSYSTEM_EFI_APPLICATION, 10)
        self.assertEqual(
            create_servo_disk.ESP_TYPE_GUID_LE,
            bytes.fromhex("28732ac11ff8d211ba4b00a0c93ec93b"),
        )
        self.assertEqual(
            create_servo_disk.BASIC_DATA_GUID_LE,
            bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7"),
        )

        # Verify standalone PE32+ UEFI Application generator for both x86_64 and aarch64
        pe_x64 = create_servo_disk.build_uefi_pe32plus_executable("x86_64")
        self.assertEqual(len(pe_x64), 1024)
        self.assertIn(b"HR-OS UEFI GOP Bootloader (BOOTX64.EFI)", pe_x64)
        self.assertIn(create_servo_disk.EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID_LE, pe_x64)
        pe_x64_info = create_servo_disk.verify_uefi_pe32plus_executable(pe_x64)
        self.assertIs(pe_x64_info["valid"], True)
        self.assertEqual(pe_x64_info["machine"], 0x8664)
        self.assertEqual(pe_x64_info["subsystem"], 10)
        self.assertEqual(pe_x64_info["entry_rva"], 0x1000)
        self.assertIs(pe_x64_info["gop_protocol_guid_present"], True)
        self.assertEqual(pe_x64_info["kernel_handoff_entry"], 0x100000)

        pe_aa64 = create_servo_disk.build_uefi_pe32plus_executable("aarch64")
        self.assertEqual(len(pe_aa64), 1024)
        self.assertIn(b"HR-OS UEFI GOP Bootloader (BOOTAA64.EFI)", pe_aa64)
        pe_aa64_info = create_servo_disk.verify_uefi_pe32plus_executable(pe_aa64)
        self.assertIs(pe_aa64_info["valid"], True)
        self.assertEqual(pe_aa64_info["machine"], 0xAA64)
        self.assertEqual(pe_aa64_info["subsystem"], 10)
        self.assertEqual(pe_aa64_info["entry_rva"], 0x1000)
        self.assertIs(pe_aa64_info["gop_protocol_guid_present"], True)
        self.assertEqual(pe_aa64_info["kernel_handoff_entry"], 0x42200000)

        bad_pe = create_servo_disk.verify_uefi_pe32plus_executable(b"BAD!" + pe_x64[4:])
        self.assertIs(bad_pe["valid"], False)
        stub_pe = bytearray(pe_x64)
        stub_pe[0x200:0x203] = bytes.fromhex("31c0c3")
        self.assertIs(create_servo_disk.verify_uefi_pe32plus_executable(bytes(stub_pe))["valid"], False)

        with tempfile.TemporaryDirectory(prefix="hros_gpt_test_") as tmp_dir:
            out_img = os.path.join(tmp_dir, "gpt_boot.img")
            img_bytes = create_servo_disk.build_gpt_bootable_disk_image(out_img)
            self.assertTrue(os.path.isfile(out_img))
            with open(out_img, "rb") as f:
                disk_file_bytes = f.read()
            self.assertEqual(img_bytes, disk_file_bytes)

            # LBA 0 Protective MBR checks
            self.assertEqual(img_bytes[446 + 4], 0xEE)
            self.assertEqual(img_bytes[510:512], b"\x55\xAA")

            info = create_servo_disk.verify_gpt_disk_image(img_bytes)
            self.assertTrue(info["valid"], f"Expected valid GPT image, got: {info}")
            self.assertEqual(info["protective_mbr_type"], 0xEE)
            self.assertEqual(info["esp_start_lba"], 34)
            self.assertEqual(info["esp_end_lba"], 65)
            self.assertEqual(info["exfat_start_lba"], 66)
            self.assertEqual(info["esp_name"], "HR-OS EFI System")
            self.assertEqual(info["exfat_name"], "HR-OS ExFAT Root")
            self.assertIs(info["uefi_pe32plus_valid"], True)
            self.assertEqual(info["uefi_subsystem"], 10)
            self.assertIs(info["gop_protocol_guid_present"], True)
            self.assertEqual(info["kernel_handoff_entry"], 0x100000)

            # Verify Primary and Backup GPT headers & Partition Entry Array CRC32s
            primary_entries = img_bytes[2 * 512 : 34 * 512]
            total_sectors = len(img_bytes) // 512
            backup_entries = img_bytes[(total_sectors - 33) * 512 : (total_sectors - 1) * 512]
            self.assertEqual(primary_entries, backup_entries)
            expected_entries_crc = zlib.crc32(primary_entries) & 0xFFFFFFFF
            self.assertEqual(info["entries_crc32"], expected_entries_crc)
            self.assertGreater(info["header_crc32"], 0)
            self.assertGreater(info["backup_header_crc32"], 0)

            # Verify embedded ExFAT VBR at exfat_start_lba (LBA 66)
            exfat_offset = info["exfat_start_lba"] * 512
            self.assertEqual(img_bytes[exfat_offset + 3 : exfat_offset + 11], b"EXFAT   ")
            self.assertEqual(img_bytes[exfat_offset + 510 : exfat_offset + 512], b"\x55\xAA")

            # Verify parse_and_verify_gpt_image alias and corruption detection
            alias_info = create_servo_disk.parse_and_verify_gpt_image(img_bytes)
            self.assertEqual(alias_info, info)

            corrupted = bytearray(img_bytes)
            corrupted[512 + 16] ^= 0xFF  # Corrupt Primary GPT Header CRC32
            bad_info = create_servo_disk.verify_gpt_disk_image(bytes(corrupted))
            self.assertFalse(bad_info["valid"])

        # Verify In-OS GPT/UEFI System Installer command in terminal_pipes.ts and terminal.ts
        term_path = os.path.join(WEB_SHELL_DIR, "apps", "terminal.ts")
        pipes_path = os.path.join(WEB_SHELL_DIR, "apps", "terminal_pipes.ts")
        with open(term_path, encoding="utf-8") as tf:
            term_src = tf.read()
        with open(pipes_path, encoding="utf-8") as pf:
            pipes_src = pf.read()
        self.assertLess(len(term_src.splitlines()), 1130)
        self.assertIn("runGptSystemInstaller", term_src)
        self.assertIn("case 'install':", term_src)
        self.assertIn("case 'gpt':", term_src)
        self.assertIn("export function runGptSystemInstaller", pipes_src)
        self.assertIn("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", pipes_src)
        self.assertIn("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", pipes_src)
        self.assertIn("Subsystem=10 EFI_APPLICATION", pipes_src)
        self.assertIn("Machine=0x8664", pipes_src)
        self.assertIn("/mnt/exfat/EFI_BOOTX64.EFI", pipes_src)

        node_installer = subprocess.run(
            [
                "node",
                "-e",
                r"""
                const fs = require('fs');
                const ts = require('typescript');
                const vfsSrc = fs.readFileSync('boot/web_shell/core/vfs.ts', 'utf8');
                const exfatSrc = fs.readFileSync('boot/web_shell/core/exfat_service.ts', 'utf8');
                const sdkSrc = fs.readFileSync('boot/web_shell/core/hr_host_sdk.ts', 'utf8');
                const pipesSrc = fs.readFileSync('boot/web_shell/apps/terminal_pipes.ts', 'utf8');
                const combinedTs = [vfsSrc, exfatSrc, sdkSrc, pipesSrc]
                  .map(s => s
                    .replace(/import\s+[\s\S]*?from\s+['"][^'"]+['"];?\n?/g, '')
                    .replace(/export\s*\{[^}]*\}\s*;?\n?/g, '')
                    .replace(/\bexport\s+/g, '')
                  )
                  .join('\n');
                const jsCode = ts.transpileModule(combinedTs, {
                  compilerOptions: { target: ts.ScriptTarget.ES2020, module: ts.ModuleKind.None }
                }).outputText;
                const runFn = new Function(jsCode + `\n
                  const lines = [];
                  runGptSystemInstaller(['verify'], (t) => lines.push(t));
                  const efiFile = VFS_INSTANCE.readFile('/mnt/exfat/EFI_BOOTX64.EFI');
                  return { lines, efiFile };
                `);
                console.log(JSON.stringify(runFn()));
                """,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        inst_res = json.loads(node_installer.stdout.strip())
        joined_out = "\n".join(inst_res["lines"])
        self.assertIn("C12A7328-F81F-11D2-BA4B-00A0C93EC93B", joined_out)
        self.assertIn("EBD0A0A2-B9E5-4433-87C0-68B6B72699C7", joined_out)
        self.assertIn("Subsystem=10 EFI_APPLICATION", joined_out)
        self.assertIn("Machine=0x8664", joined_out)
        self.assertTrue(inst_res["efiFile"])

    def test_20_virtio_snd_pcm_audio_kernel_bridge(self):
        """Verifies VirtIO-SND PCM tone synthesis helper, /api/kernel/audio endpoint, HR_HOST_SDK.sys.playKernelTone, and AudioEngine.playTone."""
        repo_root = os.path.dirname(BASE_DIR)
        virtio_snd_hr = os.path.join(BASE_DIR, "src", "drivers", "virtio_snd.hr")
        kernel_proc_rs = os.path.join(repo_root, "libc_stubs", "src", "kernel_proc", "mod.rs")
        host_sdk_ts = os.path.join(WEB_SHELL_DIR, "core", "hr_host_sdk.ts")
        audio_ts = os.path.join(WEB_SHELL_DIR, "core", "audio.ts")

        with open(virtio_snd_hr, encoding="utf-8", errors="replace") as f:
            vsnd_src = f.read()
        self.assertIn("cook virtio_snd_pcm_write_tone", vsnd_src)
        self.assertIn("virtio_snd_tx_push stream_id / 11899000 / (frames *_* 4) //", vsnd_src)
        self.assertIn("MEM_VIRTIO_SND_STATE +_+ 24", vsnd_src)
        self.assertIn("MEM_VIRTIO_SND_STATE +_+ 28", vsnd_src)

        with open(kernel_proc_rs, encoding="utf-8") as f:
            kproc_src = f.read()
        self.assertLess(len(kproc_src.splitlines()), 1200)
        self.assertIn('const API_ROUTE_AUDIO: &[u8] = b"audio";', kproc_src)
        self.assertIn("AUDIO_FRAMES_WRITTEN", kproc_src)
        self.assertIn("audio_frames_written", kproc_src)

        with open(host_sdk_ts, encoding="utf-8") as f:
            hsdk_src = f.read()
        self.assertLess(len(hsdk_src.splitlines()), 1200)
        self.assertIn("playKernelTone:", hsdk_src)
        self.assertIn("audio?op=pcm&freq=", hsdk_src)

        with open(audio_ts, encoding="utf-8") as f:
            audio_src = f.read()
        self.assertIn("public playTone(", audio_src)
        self.assertIn("HR_HOST_SDK.sys.playKernelTone", audio_src)
        for freq in ("622", "311", "147", "1047", "800"):
            self.assertIn(freq, audio_src)

        desktop_js_path = os.path.join(WEB_SHELL_DIR, "desktop.js")
        node_check = subprocess.run(
            [
                "node",
                "-e",
                f"""
                const fs = require('fs');
                const jsCode = fs.readFileSync({json.dumps(desktop_js_path)}, 'utf-8');
                const urls = [];
                const fn = new Function('urls', `
                  const window = {{}};
                  const document = {{
                    createElement: () => ({{ setAttribute: () => {{}}, style: {{}} }}),
                    getElementById: () => null,
                    querySelector: () => null,
                    querySelectorAll: () => [],
                    addEventListener: () => {{}},
                  }};
                  const fetch = (u) => {{
                    urls.push(String(u));
                    return Promise.resolve({{ json: () => Promise.resolve({{ arena_used_bytes: 1048576, arena_total_bytes: 67108864, alloc_calls: 10, ticks: 100, audio_frames_written: 2400 }}) }});
                  }};
                  const setInterval = () => 0;
                  const clearInterval = () => {{}};
                  const setTimeout = () => 0;
                  const clearTimeout = () => {{}};
                  ${{jsCode}}
                  window.location = {{ origin: 'http://127.0.0.1:18080', hostname: '127.0.0.1', protocol: 'http:' }};
                  const f1 = HR_HOST_SDK.sys.playKernelTone(440, 50, 128);
                  const f2 = AUDIO_ENGINE.playTone(880, 25, 100);
                  AUDIO_ENGINE.playStartup();
                  AUDIO_ENGINE.playShutdown();
                  AUDIO_ENGINE.playError();
                  AUDIO_ENGINE.playDing();
                  AUDIO_ENGINE.playClick();
                  return {{ f1, f2, urls }};
                `);
                console.log(JSON.stringify(fn(urls)));
                """,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(node_check.stdout.strip())
        self.assertEqual(out["f1"], 2400)
        self.assertEqual(out["f2"], 1200)
        audio_urls = [u for u in out["urls"] if "/api/kernel/audio?op=pcm" in u]
        self.assertGreaterEqual(len(audio_urls), 7, f"Expected >= 7 kernel audio RPCs, got: {audio_urls}")

    def test_26_sys_stats_rpc_live_system_info_and_stats(self):
        """Verify HR_HOST_SDK.sys.getSystemInfo() and SYS_STATS RPC execute cleanly in desktop.js."""
        desktop_js_path = os.path.join(WEB_SHELL_DIR, "desktop.js")
        node_check = subprocess.run(
            [
                "node",
                "-e",
                f"""
                const fs = require('fs');
                const vm = require('vm');
                const jsCode = fs.readFileSync({json.dumps(desktop_js_path)}, 'utf-8');
                const listeners = [];
                const posted = [];
                const makeEl = () => ({{
                  setAttribute: () => {{}},
                  appendChild: () => {{}},
                  querySelector: () => null,
                  querySelectorAll: () => [],
                  addEventListener: () => {{}},
                  style: {{}},
                  classList: {{ add: () => {{}}, remove: () => {{}}, contains: () => false }},
                }});
                const fakeIframeWin = {{ postMessage: (msg) => posted.push(msg) }};
                const ctx = {{
                  window: {{
                    innerWidth: 1280,
                    innerHeight: 800,
                    screen: {{ colorDepth: 32 }},
                    addEventListener: (ev, cb) => {{ if (ev === 'message') listeners.push(cb); }},
                    removeEventListener: () => {{}},
                    dispatchEvent: () => {{}},
                  }},
                  navigator: {{ hardwareConcurrency: 8, platform: 'Linux x86_64', vendor: 'HR-OS' }},
                  document: {{
                    createElement: (tag) => {{
                      if (tag === 'iframe') {{
                        const fr = Object.assign(makeEl(), {{ contentWindow: fakeIframeWin }});
                        ctx.__lastIframe = fr;
                        return fr;
                      }}
                      return makeEl();
                    }},
                    getElementById: () => null,
                    querySelector: () => null,
                    querySelectorAll: () => [],
                    addEventListener: () => {{}},
                    body: makeEl(),
                  }},
                  fetch: () => Promise.resolve({{
                    json: () => Promise.resolve({{
                      os_name: 'HR-OS TestKernel',
                      os_version: '2.0',
                      arch: 'x86_64',
                      arena_used_bytes: 67108864,
                      arena_total_bytes: 536870912,
                      alloc_calls: 42,
                      ticks: 500,
                    }})
                  }}),
                  setInterval: () => 0,
                  clearInterval: () => {{}},
                  setTimeout: () => 0,
                  clearTimeout: () => {{}},
                  console,
                  WebAssembly,
                  TextEncoder,
                  TextDecoder,
                  Uint8Array,
                  Uint32Array,
                  ArrayBuffer,
                  DataView,
                  performance,
                }};
                vm.createContext(ctx);
                vm.runInContext(jsCode, ctx);
                ctx.window.location = {{ origin: 'http://127.0.0.1:18080', hostname: '127.0.0.1', protocol: 'http:' }};
                const probe = vm.runInContext(`(() => {{
                  const sysStats = HR_HOST_SDK.sys.getStats();
                  const sysInfo = HR_HOST_SDK.sys.getSystemInfo();
                  const pkg = HrCompiler.compile('app SysProbe {{ name: "SysProbe" width: 320 height: 240 }}').package;
                  const fakeWm = {{
                    registerApp: () => {{}},
                    openWindow: (cfg) => {{ if (cfg && cfg.contentRenderer) cfg.contentRenderer(document.createElement('div')); }},
                    closeWindow: () => {{}},
                    getWindow: () => null,
                    notify: () => {{}},
                  }};
                  HrAppInstaller.installAndLaunch(pkg, fakeWm);
                  return {{ sysStats, sysInfoOs: sysInfo.osName, sysInfoArch: sysInfo.arch, pkgId: pkg.manifest.id, rpcType: HR_RPC_TYPES.SYS_STATS }};
                }})()`, ctx);
                const tokMatch = /const RPC_TOKEN = "([0-9a-f]+)"/.exec((ctx.__lastIframe && ctx.__lastIframe.srcdoc) || '');
                const rpcToken = tokMatch ? tokMatch[1] : '';
                for (const cb of listeners) {{
                  cb({{ source: fakeIframeWin, data: {{ appId: probe.pkgId, type: probe.rpcType, reqId: 100 }} }}); // missing token rejected
                  cb({{ source: fakeIframeWin, data: {{ appId: probe.pkgId, type: probe.rpcType, reqId: 101, rpcToken }} }});
                  cb({{ source: fakeIframeWin, data: {{ appId: probe.pkgId, type: probe.rpcType, reqId: 102, compact: true, rpcToken }} }});
                }}
                const unauthReply = posted.find(p => p.reqId === 100);
                const jsonReply = posted.find(p => p.reqId === 101);
                const compactReply = posted.find(p => p.reqId === 102);
                console.log(JSON.stringify({{
                  sysStats: probe.sysStats,
                  sysInfoOs: probe.sysInfoOs,
                  sysInfoArch: probe.sysInfoArch,
                  unauthRejected: !unauthReply,
                  jsonReplyResult: jsonReply ? jsonReply.result : null,
                  compactByteLen: compactReply && compactReply.result ? compactReply.result.byteLength : 0,
                }}));
                """,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(node_check.stdout.strip())
        self.assertGreater(out["sysStats"]["memoryTotalMb"], 0)
        self.assertTrue(out["sysInfoOs"])
        self.assertTrue(out["sysInfoArch"])
        self.assertIsNotNone(out["jsonReplyResult"])
        self.assertIn("MB /", out["jsonReplyResult"]["memory"])
        self.assertEqual(out["compactByteLen"], 32)

if __name__ == "__main__":
    unittest.main()

