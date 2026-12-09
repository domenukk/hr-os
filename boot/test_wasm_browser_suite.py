import sys
sys.dont_write_bytecode = True
import json
import os
import subprocess
import unittest


class TestHrOsWasmBrowserSuite(unittest.TestCase):
    """Verifies the HR-Lang -> WebAssembly compiler backend (hr_frontend.wasm),
    compiled HR-OS kernel services (vs6_backend.wasm, usb_msd_drv.wasm),
    and the in-browser automated OS / UI / IDE test runner (HR_WASM_BACKEND).
    """

    def test_01_rust_wasm_compiler_and_kernel_services_in_v8(self):
        script = r"""
        const fs = require('fs');
        const jsCode = fs.readFileSync('boot/web_shell/desktop.js', 'utf-8');
        const fn = new Function('require', `
          globalThis.require = require;
          const window = globalThis;
          const document = {
            createElement: () => ({ setAttribute: () => {}, style: {}, appendChild: () => {} }),
            getElementById: () => null,
            querySelector: () => null,
            querySelectorAll: () => [],
            addEventListener: () => {},
            body: { appendChild: () => {}, querySelectorAll: () => [] },
          };
          ${jsCode}
          return HR_WASM_BACKEND.runAllBrowserTests();
        `);
        fn(require).then(summary => {
          console.log(JSON.stringify(summary));
          if (summary.failed > 0 || summary.passed < 7) {
            process.exit(1);
          }
          process.exit(0);
        }).catch(err => {
          console.error(err);
          process.exit(1);
        });
        """
        res = subprocess.run(["node", "-e", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f"WASM Browser Test Suite failed: {res.stderr}\n{res.stdout}")
        summary = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertTrue(summary["rustWasmCompilerActive"])
        self.assertTrue(summary["vs6KernelWasmActive"])
        self.assertTrue(summary["usbKernelWasmActive"])
        self.assertEqual(summary["failed"], 0)
        self.assertGreaterEqual(summary["passed"], 7)

    def test_02_hr_compiler_attaches_executable_wasm_to_hrapp_packages(self):
        script = r"""
        const fs = require('fs');
        const jsCode = fs.readFileSync('boot/web_shell/desktop.js', 'utf-8');
        const fn = new Function('require', `
          globalThis.require = require;
          const window = globalThis;
          const document = {
            createElement: () => ({ setAttribute: () => {}, style: {}, appendChild: () => {} }),
            getElementById: () => null,
            querySelector: () => null,
            querySelectorAll: () => [],
            addEventListener: () => {},
            body: { appendChild: () => {}, querySelectorAll: () => [] },
          };
          ${jsCode}
          const res = HrCompiler.compile(SAMPLE_HR_APPS.counter);
          return {
            success: res.success,
            wasmBytes: res.package.wasmBytes,
            hasWasmB64: Boolean(res.package.wasmBase64 && res.package.wasmBase64.length > 40),
            logs: res.logs,
          };
        `);
        const out = fn(require);
        console.log(JSON.stringify(out));
        process.exit(0);
        """
        res = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertTrue(out["success"])
        self.assertTrue(out["hasWasmB64"])
        self.assertGreater(out["wasmBytes"], 100)
        self.assertTrue(any("[WASM BACKEND]" in l for l in out["logs"]))

    def test_03_live_codebehind_wasm_execution_and_wasm_studio_hookup(self):
        script = r"""
        const fs = require('fs');
        const jsCode = fs.readFileSync('boot/web_shell/desktop.js', 'utf-8');
        const fn = new Function('require', `
          globalThis.require = require;
          const window = globalThis;
          const document = {
            createElement: () => ({ setAttribute: () => {}, style: {}, appendChild: () => {} }),
            getElementById: () => null,
            querySelector: () => null,
            querySelectorAll: () => [],
            addEventListener: () => {},
            body: { appendChild: () => {}, querySelectorAll: () => [] },
          };
          ${jsCode}
          const customHr = \`
            cook CommandInc_Click |d-_-b sender| ~> d-_-b {uwu}
              jk next_val ~> state_count +_+ 10 >_<
              state_count ~> next_val >_<
              ui_set_text {{count-val}} / state_count // >_<
              cooked state_count >_<
            {owo}
          \`;
          let committedVal = -1;
          HR_DEBUG_ENGINE.interceptOrExecuteEvent(
            'app-hr_counter',
            'CommandInc_Click',
            'btn-inc',
            5,
            1,
            customHr,
            (val) => { committedVal = val; }
          );
          const t0 = performance.now();
          for (let i = 0; i < 50; i++) {
            HR_WASM_BACKEND.compileAndInstantiate(customHr);
          }
          const avgCachedMs = (performance.now() - t0) / 50.0;
          return {
            committedVal,
            avgCachedMs,
            hasVs6Mod: Boolean(WASM_MODULES.vs6_backend && WASM_MODULES.vs6_backend.bytes.length > 500),
            hasUsbMod: Boolean(WASM_MODULES.usb_msd_drv && WASM_MODULES.usb_msd_drv.bytes.length > 500),
            hasForm1Mod: Boolean(WASM_MODULES.hr_form1_live && WASM_MODULES.hr_form1_live.bytes.length > 100),
          };
        `);
        const out = fn(require);
        console.log(JSON.stringify(out));
        process.exit(0);
        """
        res = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(out["committedVal"], 15)
        self.assertLess(out["avgCachedMs"], 1.0)
        self.assertTrue(out["hasVs6Mod"])
        self.assertTrue(out["hasUsbMod"])
        self.assertTrue(out["hasForm1Mod"])

    def test_04_browser_omnibox_typing_does_not_trigger_shortcut_navigation(self):
        script = r"""
        const fs = require('fs');
        const jsCode = fs.readFileSync('boot/web_shell/desktop.js', 'utf-8');
        const fn = new Function('require', `
          globalThis.require = require;
          const window = globalThis;
          const listeners = {};
          window.addEventListener = (type, cb) => {
            (listeners[type] = listeners[type] || []).push(cb);
          };
          window.dispatchEvent = (evt) => {
            const type = evt && evt.type;
            for (const cb of (listeners[type] || [])) cb(evt);
            return true;
          };
          globalThis.CustomEvent = class CustomEvent {
            constructor(type, opts) {
              this.type = type;
              this.detail = opts && opts.detail;
            }
          };
          const navigatedUrls = [];
          let backCount = 0;
          const document = {
            createElement: () => ({ setAttribute: () => {}, style: {}, appendChild: () => {}, classList: { add: () => {}, remove: () => {} } }),
            getElementById: () => null,
            querySelector: () => null,
            querySelectorAll: () => [],
            addEventListener: () => {},
            body: { appendChild: () => {}, querySelectorAll: () => [] },
          };
          ${jsCode}
          window.addEventListener('hr:browser-navigate', (e) => {
            if (e && e.detail && e.detail.url) navigatedUrls.push(e.detail.url);
          });
          window.addEventListener('hr:browser-back', () => { backCount++; });

          const wm = Object.create(WindowManager.prototype);
          wm.getActiveWindow = () => ({ id: 'app-browser', appId: 'app-browser', element: { style: {}, classList: { remove: () => {}, add: () => {} } } });
          wm.findAppDef = () => null;
          wm.switchOrLaunchApp = () => {};
          wm.setupKeyboardShortcuts();

          const omniboxTarget = {
            id: 'bnav-url',
            tagName: 'INPUT',
            classList: { contains: (c) => c === 'browser-omnibox' },
          };

          let preventedCount = 0;
          for (const key of ['s', 'S', 'u', 'a', 'o', 'b', 'Home', 'End', 'Delete']) {
            const evt = {
              type: 'keydown',
              key,
              target: omniboxTarget,
              altKey: false,
              ctrlKey: false,
              shiftKey: false,
              metaKey: false,
              preventDefault: () => { preventedCount++; },
              stopPropagation: () => {},
              stopImmediatePropagation: () => {},
            };
            for (const cb of (listeners['keydown'] || [])) cb(evt);
          }

          const altSEvt = {
            type: 'keydown',
            key: 's',
            target: omniboxTarget,
            altKey: true,
            ctrlKey: false,
            shiftKey: false,
            metaKey: false,
            preventDefault: () => {},
            stopPropagation: () => {},
            stopImmediatePropagation: () => {},
          };
          for (const cb of (listeners['keydown'] || [])) cb(altSEvt);

          return { preventedCount, navigatedUrls, backCount };
        `);
        const out = fn(require);
        console.log(JSON.stringify(out));
        process.exit(0);
        """
        res = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(out["preventedCount"], 0)
        self.assertEqual(out["backCount"], 0)
        self.assertEqual(out["navigatedUrls"], ["https://servo.org"])

    def test_05_e2e_app_dev_compile_deploy_and_surface_cache(self):
        script = r"""
        const fs = require('fs');
        const jsCode = fs.readFileSync('boot/web_shell/desktop.js', 'utf-8');
        const fn = new Function('require', `
          globalThis.require = require;
          const window = globalThis;
          const document = {
            createElement: () => ({
              setAttribute: () => {},
              getAttribute: () => null,
              removeAttribute: () => {},
              style: {},
              classList: { add: () => {}, remove: () => {}, contains: () => false, toggle: () => {} },
              appendChild: () => {},
              querySelector: () => null,
              querySelectorAll: () => [],
              addEventListener: () => {},
            }),
            getElementById: () => null,
            querySelector: () => null,
            querySelectorAll: () => [],
            addEventListener: () => {},
            body: { appendChild: () => {}, querySelectorAll: () => [] },
          };
          ${jsCode}
          // 1. Compile HR Counter source into .hrapp + .wasm
          const comp = HrCompiler.compile(SAMPLE_HR_APPS.counter);
          if (!comp.success || !comp.package) throw new Error('Compile failed: ' + comp.errors.join(', '));
          const wasmMod = HR_WASM_BACKEND.compileAndInstantiate(comp.package.hrSourceCode || SAMPLE_HR_APPS.counter);
          const v1 = wasmMod.invokeHandler('CommandInc_Click', 1);
          const v2 = wasmMod.invokeHandler('CommandInc_Click', 1);
          const v3 = wasmMod.invokeHandler('CommandDec_Click', 1);
          const v4 = wasmMod.invokeHandler('CommandReset_Click', 1);

          // 2. Verify solidifyHtmlString memoization cache (SOLIDIFIED_HTML_CACHE)
          const sampleHtml = '<div style="background-color:#0054e3;color:#ffffff;"><style>.box{background:#16a34a;}</style><span>Hello</span></div>';
          const s1 = solidifyHtmlString(sampleHtml);
          const t0 = performance.now();
          for (let i = 0; i < 500; i++) {
            solidifyHtmlString(sampleHtml);
          }
          const cacheMs = performance.now() - t0;

          return {
            compileSuccess: comp.success,
            appId: comp.package.manifest.id,
            wasmBytes: wasmMod.report.wasmBytes,
            seq: [v1, v2, v3, v4],
            solidifiedHasPng: s1.includes('data:image/png;base64,'),
            cache500CallsMs: cacheMs,
          };
        `);
        const out = fn(require);
        console.log(JSON.stringify(out));
        process.exit(0);
        """
        res = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        out = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertTrue(out["compileSuccess"])
        self.assertEqual(out["appId"], "app-hr_counter")
        self.assertGreater(out["wasmBytes"], 100)
        self.assertEqual(out["seq"], [1, 2, 1, 0])
        self.assertTrue(out["solidifiedHasPng"])
        self.assertLess(out["cache500CallsMs"], 50.0)


if __name__ == "__main__":
    unittest.main()
