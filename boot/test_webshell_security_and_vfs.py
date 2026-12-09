#!/usr/bin/env python3
"""Comprehensive regression suite for Web Shell sandbox, sanitizer, proxy, server, VFS, ExFAT, WASI & benchmarks."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import base64
import http.client
import http.server
import io
import ipaddress
import json
import os
import pathlib
import re
import shutil
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import unittest
import unittest.mock
import urllib.error
import urllib.parse
import urllib.request

BOOT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = BOOT_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from boot.ui_test_framework.proxy_security import (
    PinnedHTTPSConnection,
    fetch_jsonp_target,
    inspect_proxy_path,
    is_disallowed_outbound_ip,
    is_local_or_loopback_host,
    normalize_initial_jsonp_target,
    validate_jsonp_redirect_hop,
)
from boot.ui_test_framework.server import UITestbedServer
from boot.web_shell.build import BUNDLE_FILES


def _build_temp_shell_bundles(tmp_dir: str) -> tuple[str, str]:
    """Builds both an esbuild ESM/CJS bundle (when available) and a canonical global bundle in `tmp_dir`."""
    chunks: list[str] = []
    for rel_mod in BUNDLE_FILES:
        src = (REPO_ROOT / rel_mod).read_text(encoding="utf-8")
        src = re.sub(r"import\s+[\s\S]*?from\s+['\"][^'\"]+['\"];?\n?", "", src)
        src = re.sub(r"export\s*\{[^}]*\}\s*;?\n?", "", src)
        src = re.sub(r"declare\s+global\s*\{([\s\S]*?)\n\}", r"\1", src)
        src = re.sub(r"\bexport\s+", "", src)
        chunks.append(f"// Module: {os.path.basename(rel_mod)}\n{src}")

    concat_ts = os.path.join(tmp_dir, "shell_concat.ts")
    global_js = os.path.join(tmp_dir, "shell_global.js")
    pathlib.Path(concat_ts).write_text("\n".join(chunks), encoding="utf-8")

    local_tsc = REPO_ROOT / "boot/web_shell/node_modules/.bin/tsc"
    sys_tsc = shutil.which("tsc")
    tsc_prefix = (
        [str(local_tsc)]
        if local_tsc.is_file()
        else ([sys_tsc] if sys_tsc else ["npx", "--no-install", "tsc"])
    )
    tsc_cmd = tsc_prefix + [
        "--target", "ES2020", "--module", "None", "--lib", "DOM,ES2020",
        "--strict", "--noImplicitAny", "--removeComments", "--outFile", global_js, concat_ts,
    ]
    res = subprocess.run(tsc_cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=60, check=False)
    if res.returncode != 0:
        raise AssertionError(f"Temp bundle tsc failed:\n{res.stdout}\n{res.stderr}")

    esbuild_js = os.path.join(tmp_dir, "desktop_shell_esbuild.js")
    esbuild_bin = shutil.which("esbuild")
    if esbuild_bin:
        eb_cmd = [
            esbuild_bin, str(REPO_ROOT / "boot/web_shell/desktop_shell.ts"),
            "--bundle", "--platform=browser", "--target=es2020", "--format=cjs", f"--outfile={esbuild_js}",
        ]
        eb_res = subprocess.run(eb_cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=30, check=False)
        if eb_res.returncode != 0:
            raise AssertionError(f"esbuild bundle failed:\n{eb_res.stdout}\n{eb_res.stderr}")
    else:
        esbuild_js = global_js
    return global_js, esbuild_js


def _run_node_in_bundle(bundle_js_path: str, probe_js: str) -> dict[str, object]:
    """Executes `probe_js` inside a fresh Node VM loaded with `bundle_js_path` and returns parsed JSON."""
    probe_wrapped = f"(async () => {{\n{probe_js}\n}})()"
    runner = f"""
const fs = require('fs'), vm = require('vm'), crypto = require('crypto');
const bundleCode = fs.readFileSync({json.dumps(bundle_js_path)}, 'utf8');
const docById = new Map(), winListeners = new Map(), docListeners = new Map();
const addL = (m, t, fn) => {{ if (!m.has(t)) m.set(t, []); m.get(t).push(fn); }};
const remL = (m, t, fn) => {{ const a = m.get(t) || [], i = a.indexOf(fn); if (i >= 0) a.splice(i, 1); }};
function makeEl(tag, id = '') {{
  const attrs = new Map(), classes = new Set(), listeners = new Map();
  const el = {{
    tagName: String(tag || 'DIV').toUpperCase(), id: id || '', className: '', title: '', value: '', type: '',
    src: '', srcdoc: '', innerHTML: '', _text: '', dataset: {{}}, children: [], childNodes: [],
    style: {{ cssText: '', display: '', width: '', height: '', left: '', top: '', color: '', background: '', backgroundColor: '' }},
    parentNode: null, parentElement: null, onload: null, onerror: null, onclick: null, onmousedown: null, ondblclick: null, onkeydown: null,
    contentWindow: {{ postMessage: () => {{}} }},
    get textContent() {{ return el._text; }},
    set textContent(v) {{ el._text = String(v ?? ''); el.innerHTML = ''; }},
    setAttribute(k, v) {{ const s = String(v); attrs.set(k, s); if (k === 'id') {{ el.id = s; if (s) docById.set(s, el); }} }},
    getAttribute(k) {{ return k === 'id' ? (el.id || null) : (attrs.has(k) ? attrs.get(k) : null); }},
    removeAttribute(k) {{ attrs.delete(k); }},
    appendChild(c) {{
      c.parentNode = c.parentElement = el;
      if (!el.children.includes(c)) el.children.push(c);
      if (!el.childNodes.includes(c)) el.childNodes.push(c);
      if (c.id) docById.set(c.id, c);
      return c;
    }},
    removeChild(c) {{
      for (const arr of [el.children, el.childNodes]) {{ const i = arr.indexOf(c); if (i >= 0) arr.splice(i, 1); }}
      c.parentNode = c.parentElement = null;
      return c;
    }},
    remove() {{ if (el.parentNode) el.parentNode.removeChild(el); }},
    contains(o) {{ return el.children.includes(o); }},
    closest() {{ return null; }}, focus() {{}}, blur() {{}}, select() {{}},
    getBoundingClientRect() {{ return {{ left: 0, top: 0, width: 100, height: 40 }}; }},
    addEventListener: (t, fn) => addL(listeners, t, fn),
    removeEventListener: (t, fn) => remL(listeners, t, fn),
    querySelector(sel) {{
      if (sel === '.window-body') return (el._qmap && el._qmap['.window-body']) || makeEl('DIV');
      if (sel === '.hr-sandbox-readout-mirror') return el.children.find(c => c.className === 'hr-sandbox-readout-mirror') || null;
      if (sel === '.window-title > span:last-child') {{
        const wt = el.children.find(c => c.className === 'window-title');
        const sp = wt ? wt.children.filter(c => c.tagName === 'SPAN') : [];
        return sp.length ? sp[sp.length - 1] : null;
      }}
      if (sel === '.window-title') return el.children.find(c => c.className === 'window-title') || null;
      if (sel === '.window-title-icon') return el.children.find(c => c.classList.contains('window-title-icon')) || null;
      if (sel === '.tb-tab-title') return el.children.find(c => c.classList.contains('tb-tab-title')) || null;
      if (sel === 'span:last-child') {{ const sp = el.children.filter(c => c.tagName === 'SPAN'); return sp.length ? sp[sp.length - 1] : null; }}
      const am = /^\\[([a-zA-Z0-9_-]+)="([^"]+)"\\]$/.exec(sel);
      if (am) return el.children.find(c => c.getAttribute(am[1]) === am[2]) || null;
      return el._qmap && sel in el._qmap ? el._qmap[sel] : null;
    }},
    querySelectorAll: (sel) => (el._qall && sel in el._qall ? el._qall[sel] : []),
    classList: {{
      add: (...cs) => {{ cs.forEach(c => classes.add(c)); el.className = [...classes].join(' '); }},
      remove: (...cs) => {{ cs.forEach(c => classes.delete(c)); el.className = [...classes].join(' '); }},
      contains: (c) => classes.has(c),
      toggle: (c, f) => {{ const on = f !== undefined ? Boolean(f) : !classes.has(c); on ? classes.add(c) : classes.delete(c); el.className = [...classes].join(' '); return on; }},
    }},
  }};
  if (id) docById.set(id, el);
  return el;
}}
const docHead = makeEl('HEAD', 'doc-head'), docBody = makeEl('BODY', 'doc-body');
const docObj = {{
  readyState: 'loading', head: docHead, body: docBody, activeElement: docBody,
  createElement: (t) => makeEl(t), createTextNode: (s) => ({{ nodeType: 3, nodeValue: String(s) }}),
  getElementById: (id) => docById.get(id) || null,
  querySelector: (s) => (s.startsWith('#') ? docById.get(s.slice(1)) || null : null),
  querySelectorAll: () => [],
  addEventListener: (t, fn) => addL(docListeners, t, fn), removeEventListener: (t, fn) => remL(docListeners, t, fn),
}};
const winObj = {{
  document: docObj, innerWidth: 1024, innerHeight: 768, screen: {{ colorDepth: 32 }},
  location: {{ protocol: 'about:', origin: 'null', hostname: '', href: 'about:desktop', search: '' }},
  navigator: {{ userAgent: 'Servo/1.0 HR-OS', hardwareConcurrency: 4 }},
  addEventListener: (t, fn) => addL(winListeners, t, fn), removeEventListener: (t, fn) => remL(winListeners, t, fn),
  dispatchEvent: (ev) => {{ for (const fn of (winListeners.get(ev.type) || []).slice()) fn(ev); return true; }},
}};
const silentLog = () => {{}};
const sandbox = {{
  console: {{ log: silentLog, info: silentLog, warn: silentLog, debug: silentLog, error: silentLog }},
  setTimeout, clearTimeout, setInterval, clearInterval, performance, TextEncoder, TextDecoder, WebAssembly,
  URL, Response, AbortController, crypto: crypto.webcrypto, Buffer, __HOST_TOP_SECRET__: 'NEVER_LEAK_ME_9999',
  CustomEvent: class CustomEvent {{ constructor(type, init) {{ this.type = type; this.detail = init && init.detail; }} }},
  fetch: () => Promise.reject(new Error('host fetch forbidden')),
  XMLHttpRequest: function X() {{}}, WebSocket: function W() {{}}, EventSource: function E() {{}},
  Worker: function K() {{}}, SharedWorker: function S() {{}},
  document: docObj, window: winObj, navigator: winObj.navigator, makeEl, docById, docHead, docBody, winListeners,
}};
sandbox.globalThis = sandbox;
sandbox.self = sandbox.top = sandbox.parent = sandbox.frames = winObj;
vm.createContext(sandbox);
vm.runInContext(bundleCode, sandbox);
(async () => {{
  const result = await vm.runInContext({json.dumps(probe_wrapped)}, sandbox);
  process.stdout.write(JSON.stringify(result) + '\\n', () => process.exit(0));
}})().catch((err) => {{ process.stderr.write(String(err && err.stack ? err.stack : err) + '\\n'); process.exit(1); }});
"""
    proc = subprocess.run(["node", "-e", runner], cwd=REPO_ROOT, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"Node VM probe failed ({proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


class TestWebShellSecurityAndVfs(unittest.TestCase):
    """End-to-end positive and adversarial regression tests for [C-2..C-3, H-1..H-4, H-6, M-1, M-4, M-5, U-1, BENCH-1]."""

    _tmp_dir: tempfile.TemporaryDirectory[str]
    _bundle_js: str
    _esbuild_js: str

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_dir = tempfile.TemporaryDirectory(prefix="hros_webshell_sec_")
        cls._bundle_js, cls._esbuild_js = _build_temp_shell_bundles(cls._tmp_dir.name)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_dir.cleanup()

    def test_01_c2_manifest_icon_svg_sanitizer_and_host_dom_xss(self) -> None:
        res = _run_node_in_bundle(
            self._bundle_js,
            r"""
            const appGrid = makeEl('DIV', 'desktop-app-grid');
            const startList = makeEl('DIV', 'start-menu-app-list');
            const validGradSvg =
              '<svg viewBox="0 0 24 24" width="24" height="24">' +
              '<defs><linearGradient id="start-menu" x1="0%" y1="0%" x2="100%" y2="100%">' +
              '<stop offset="0%" stop-color="#38bdf8"/><stop offset="100%" stop-color="#0284c7" stop-opacity="0.8"/>' +
              '</linearGradient><clipPath id="clip_a"><circle cx="12" cy="12" r="10"/></clipPath></defs>' +
              '<g clip-path="url(#clip_a)" transform="translate(0,0)">' +
              '<rect x="1" y="1" width="22" height="22" rx="3" fill="url(#start-menu)" stroke="#ffffff" stroke-width="1.5"/>' +
              '<path d="M6 12L10 16L18 8" fill="none" stroke="#ffffff" stroke-linecap="round" stroke-linejoin="round"/>' +
              '</g></svg>';
            const clean1 = sanitizeManifestIconSvg(validGradSvg);
            const clean2 = sanitizeManifestIconSvg(validGradSvg);

            const badPayloads = {
              onloadUnquoted: '<svg onload=alert(1)>',
              onloadQuoted: '<svg onload="alert(1)"><circle cx="4" cy="4" r="2"/></svg>',
              siblingBreakout: '<svg></svg><img src=x onerror=alert(1)><svg></svg>',
              leadingComment: '<!--x--><svg viewBox="0 0 16 16"><rect width="8" height="8"/></svg>',
              innerComment: '<svg viewBox="0 0 16 16"><!--x--><rect width="8" height="8"/></svg>',
              scriptTag: '<svg><script>alert(1)</script></svg>',
              foreignObj: '<svg><foreignObject><body onload="alert(1)"></body></foreignObject></svg>',
              useHref: '<svg><use href="#x"/></svg>',
              useXlink: '<svg><use xlink:href="data:image/svg+xml,<svg onload=alert(1)>"/></svg>',
              imageHref: '<svg><image href="https://evil.example/track.png" width="16" height="16"/></svg>',
              anchorJs: '<svg><a href="javascript:alert(1)"><circle cx="8" cy="8" r="6"/></a></svg>',
              animateTag: '<svg><animate attributeName="href" to="javascript:alert(1)"/></svg>',
              animateTransform: '<svg><animateTransform attributeName="transform" type="scale"/></svg>',
              setTag: '<svg><set attributeName="onload" to="alert(1)"/></svg>',
              styleAttr: '<svg style="position:fixed;inset:0;background:url(https://evil.example)"><rect width="8" height="8"/></svg>',
              extFillUrl: '<svg><rect width="8" height="8" fill="url(https://evil.example/a.svg#g)"/></svg>',
              danglingHostUrl: '<svg><rect width="8" height="8" fill="url(#desktop-taskbar)"/></svg>',
              quotedFillUrl: '<svg><defs><linearGradient id="g"/></defs><rect width="8" height="8" fill="url(\'#g\')"/></svg>',
              badXmlns: '<svg xmlns="http://evil.example/ns"><circle cx="5" cy="5" r="3"/></svg>',
              nestedSvg: '<svg><svg><circle cx="5" cy="5" r="3"/></svg></svg>',
              mismatchedTag: '<svg><g></path></svg>',
              textContent: '<svg>hello</svg>',
            };
            const badResults = {};
            for (const [k, v] of Object.entries(badPayloads)) {
              badResults[k] = sanitizeManifestIconSvg(v) === SVG_ICONS.bolt;
            }

            const compiledJson = HrCompiler.compile(JSON.stringify({
              manifest: { id: 'app-xss_icon', name: 'Icon Test', subtitle: 'Sub', category: 'Utilities', width: 320, height: 240, iconSvg: '<svg></svg><img src=x onerror=alert(1)><svg></svg>' },
              htmlTemplate: '<div>ok</div>',
            }));
            let openedWinIcon = '';
            const noop = () => {};
            const fakeWm = { openWindow: (cfg) => { openedWinIcon = cfg.iconSvg; }, getWindow: () => undefined, focusWindow: noop, closeWindow: noop, notify: noop };
            HrAppInstaller.installAndLaunch({
              manifest: { id: 'app-raw_evil', name: 'Raw Evil', subtitle: 'Sub', category: 'Utilities', width: 320, height: 240, iconSvg: '<svg onload=alert(1)><script>alert(2)</script></svg>' },
              htmlTemplate: '<div>ok</div>', hrSourceCode: '',
            }, fakeWm, true);
            const compiledBlock = HrCompiler.compile('app blk_evil { name: "Blk", icon_svg: `<svg onload=alert(1)></svg>`, ui: `<p>ok</p>` }');
            const persistedJson = VFS_INSTANCE.readFile('/apps/raw_evil.hrapp') || '';
            return {
              clean1, clean2, badResults, persistedJson, openedWinIcon,
              compiledIconIsBolt: compiledJson.package.manifest.iconSvg === SVG_ICONS.bolt,
              blockIconIsBolt: compiledBlock.package.manifest.iconSvg === SVG_ICONS.bolt,
              dockHtml: appGrid.children[0].innerHTML, startHtml: startList.children[0].innerHTML,
            };
            """,
        )
        self.assertGreater(os.path.getsize(self._esbuild_js), 10000)
        c1, c2 = str(res["clean1"]), str(res["clean2"])
        self.assertTrue(c1.startswith('<svg xmlns="http://www.w3.org/2000/svg"'))
        self.assertNotIn('id="start-menu"', c1)
        self.assertNotIn("url(#start-menu)", c1)
        m1 = re.search(r'id="(hricon-[a-z0-9]+-start-menu)"', c1)
        m2 = re.search(r'id="(hricon-[a-z0-9]+-start-menu)"', c2)
        self.assertIsNotNone(m1)
        self.assertIsNotNone(m2)
        assert m1 is not None and m2 is not None
        self.assertIn(f'fill="url(#{m1.group(1)})"', c1)
        self.assertNotEqual(m1.group(1), m2.group(1))

        bad_map = res["badResults"]
        assert isinstance(bad_map, dict)
        for key, matched_bolt in bad_map.items():
            self.assertIs(matched_bolt, True, f"Adversarial SVG {key} did not fall back to SVG_ICONS.bolt")

        self.assertIs(res["compiledIconIsBolt"], True)
        self.assertIs(res["blockIconIsBolt"], True)
        for surface_key in ("dockHtml", "startHtml", "openedWinIcon", "persistedJson"):
            low = str(res[surface_key]).lower()
            self.assertNotIn("onload", low)
            self.assertNotIn("onerror", low)
            self.assertNotIn("<script", low)
            self.assertNotIn("<img", low)

    def test_02_c3_direct_mount_sandbox_globals_timer_cleanup_and_set_title(self) -> None:
        self.assertNotIn("new Function", self._bundle_js, "Bundle must never execute guest code via new Function")
        res = _run_node_in_bundle(
            self._bundle_js,
            r"""
            const timers = createDirectMountTimerTracker();
            let intervalTicks = 0;
            let timeoutFired = false;
            let clearedTimeoutFired = false;
            const winEl = makeEl('DIV', 'win-app-dm_test'), titleBar = makeEl('DIV');
            titleBar.className = 'window-title';
            const iconSpan = makeEl('SPAN'), titleTextSpan = makeEl('SPAN');
            iconSpan.classList.add('window-title-icon');
            iconSpan.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg"></svg>';
            titleTextSpan.textContent = 'Old Title';
            titleBar.appendChild(iconSpan); titleBar.appendChild(titleTextSpan); winEl.appendChild(titleBar);
            const tbBtn = makeEl('DIV', 'tb-app-dm_test'), tbIcon = makeEl('SPAN'), tbTitle = makeEl('SPAN');
            tbIcon.classList.add('tb-tab-icon'); tbIcon.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg"></svg>';
            tbTitle.classList.add('tb-tab-title'); tbTitle.textContent = 'Old Title';
            tbBtn.appendChild(tbIcon); tbBtn.appendChild(tbTitle);
            const winState = { id: 'app-dm_test', title: 'Old Title', element: winEl, taskbarButton: tbBtn };
            const fakeWm = {
              getWindow: (id) => (id === 'app-dm_test' ? winState : undefined),
              openWindow: (cfg) => { cfg.contentRenderer(makeEl('DIV'), winState); return winState; },
              focusWindow: () => {}, closeWindow: () => {}, notify: () => {},
            };
            let directBlocked = false;
            try { runSandboxedDirectMountScript('1+1', {}, {}, timers); } catch (e) { directBlocked = String(e).includes('SecurityError'); }
            const createdFrames = [], origCreate = document.createElement;
            document.createElement = (t) => { const el = origCreate(t); if (String(t).toUpperCase() === 'IFRAME') createdFrames.push(el); return el; };
            const advPkg = {
              manifest: { id: 'app-adv_iso', name: 'Adv', subtitle: '', category: 'Utilities', width: 320, height: 240, permissions: ['vfs:read', 'ui'] },
              htmlTemplate: '<div id="out">ok</div><img src=x onerror="window.__PWN__=1">',
              clientScript: `const fw=(()=>{}).constructor('return window')(),dv=document.getElementById('out').ownerDocument.defaultView;window.__probe={fnIso:fw.__HOST_TOP_SECRET__===undefined&&fw.VFS_INSTANCE===undefined,dvIso:dv.__HOST_TOP_SECRET__===undefined&&dv.HrAppInstaller===undefined,parentIso:window.parent.__HOST_TOP_SECRET__===undefined&&window.parent.document===undefined,frozen:Object.isFrozen(window.hrOs)&&Object.isFrozen(window.hrOs.vfs),noTok:window.hrOs.rpcToken===undefined&&window.RPC_TOKEN===undefined};window.hrOs.vfs.writeFile('x.txt','no');`,
              hrSourceCode: '',
            };
            window.__hros_wm = fakeWm;
            HrAppInstaller.installAndLaunch(advPkg, fakeWm, true);
            document.createElement = origCreate;
            const frame = createdFrames[createdFrames.length - 1], scriptMatch = /<script>([\s\S]*?)<\/script>/i.exec(frame.srcdoc || '');
            const strTimerBlocked = timers.setTimeout('alert(1)', 1) === 0;
            timers.clearTimeout(timers.setTimeout(() => { clearedTimeoutFired = true; }, 10));
            timers.setTimeout(() => { timeoutFired = true; }, 5);
            timers.setTimeout(() => { clearedTimeoutFired = true; }, 200);
            timers.setInterval(() => { intervalTicks += 1; }, 8);
            applyWindowAndTaskbarTitle(fakeWm, 'app-dm_test', '<img src=x onerror=alert(1)>Safe Title');
            const activeBeforeClose = timers.activeCount();
            await new Promise((r) => setTimeout(r, 30));
            const ticksBeforeClose = intervalTicks;
            timers.dispose();
            const activeAfterClose = timers.activeCount();
            await new Promise((r) => setTimeout(r, 35));
            const solidStyle = solidifyHtmlString('<style>.a::before{content:\'style="background:#112233"\';}</style>');
            const clobSan = sanitizeUntrustedBrowserHtml('<svg><use href="http://127.0.0.1/x"/><style><img src=x onerror=alert(1)></style></svg><x-evil>hi</x-evil><form name="location"><img name="cookie"><input name="user"></form>', 'https://example.com/');
            return {
              directBlocked, sandboxAttr: frame.getAttribute('sandbox'), hasInlineOnerror: (frame.srcdoc || '').includes('onerror='),
              guestScript: scriptMatch ? scriptMatch[1] : '', strTimerBlocked, timeoutFired, clearedTimeoutFired,
              activeBeforeClose, activeAfterClose, ticksBeforeClose, ticksAfterClose: intervalTicks,
              winStateTitle: winState.title, domTitleText: titleTextSpan.textContent, domTitleHtml: titleTextSpan.innerHTML,
              iconPreserved: iconSpan.innerHTML.includes('<svg'), tbTitleText: tbTitle.textContent,
              tbIconPreserved: tbIcon.innerHTML.includes('<svg'), styleNotCorrupted: !solidStyle.includes('background-image:url'), clobSan,
            };
            """,
        )
        self.assertIs(res["directBlocked"], True)
        self.assertEqual(res["sandboxAttr"], "allow-scripts")
        self.assertIs(res["hasInlineOnerror"], False)
        self.assertIs(res["styleNotCorrupted"], True)
        clob = str(res["clobSan"])
        self.assertNotIn("<use", clob)
        self.assertNotIn("<x-evil", clob)
        self.assertNotIn("onerror", clob)
        self.assertNotIn('name="location"', clob)
        self.assertNotIn('name="cookie"', clob)
        self.assertIn('name="bview-user"', clob)
        # Execute emitted opaque-origin iframe guest script in an isolated V8 context & verify zero host leakage
        iso_check = subprocess.run(
            [
                "node", "-e",
                f"""
                const vm = require('vm');
                const sent = [];
                const opaqueParent = Object.freeze({{ postMessage: (d) => sent.push(JSON.parse(JSON.stringify(d))) }});
                const el = {{ tagName: 'DIV', textContent: 'ok', getAttribute: () => 'out', getBoundingClientRect: () => ({{left:0,top:0,width:1,height:1}}) }};
                const guestDoc = {{ body: null, getElementById: () => el, querySelector: () => null, querySelectorAll: () => [el], addEventListener: () => {{}}, createElement: () => ({{ style: {{}} }}) }};
                const guestCtx = {{ console, Map, Set, Object, Array, Promise, Error, Number, String, Boolean, parent: opaqueParent, top: opaqueParent, document: guestDoc, addEventListener: () => {{}} }};
                el.ownerDocument = guestDoc; guestDoc.defaultView = guestCtx; guestCtx.window = guestCtx; guestCtx.globalThis = guestCtx;
                vm.createContext(guestCtx);
                vm.runInContext({json.dumps(res["guestScript"])}, guestCtx);
                process.stdout.write(JSON.stringify({{ probe: guestCtx.__probe, sent }}) + '\\n');
                """,
            ],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=15, check=True,
        )
        iso = json.loads(iso_check.stdout.strip())
        for k, v in iso["probe"].items():
            self.assertIs(v, True, f"Opaque iframe isolation failed for {k}")
        self.assertTrue(all(isinstance(m.get("rpcToken"), str) and len(m["rpcToken"]) == 32 for m in iso["sent"]))
        self.assertIs(res["strTimerBlocked"], True)
        self.assertIs(res["timeoutFired"], True)
        self.assertIs(res["clearedTimeoutFired"], False)
        self.assertGreaterEqual(int(str(res["activeBeforeClose"])), 2)
        self.assertEqual(res["activeAfterClose"], 0)
        self.assertGreaterEqual(int(str(res["ticksBeforeClose"])), 1)
        self.assertEqual(res["ticksBeforeClose"], res["ticksAfterClose"])
        expected_title = "<img src=x onerror=alert(1)>Safe Title"
        self.assertEqual(res["winStateTitle"], expected_title)
        self.assertEqual(res["domTitleText"], expected_title)
        self.assertEqual(res["domTitleHtml"], "")
        self.assertIs(res["iconPreserved"], True)
        self.assertEqual(res["tbTitleText"], expected_title)
        self.assertIs(res["tbIconPreserved"], True)

    def test_03_h1_rfc3986_semicolon_path_parameter_bypass(self) -> None:
        semi_paths = [
            "/api/kernel;v=1/telemetry",
            "/api/kernel;v=1/status",
            "/api/kernel;foo=bar/proc/kill?pid=501",
            "/api;v=1/kernel/status",
            "/api/apps;foo=bar",
            "/api/apps;x=1/upload?name=evil.hrapp",
            "/api/telemetry;x=1",
            "/api/status;x=1",
            "/api/kernel%3bv=1/telemetry",
            "/api/apps%3Bfoo=bar",
            "/api/telemetry%253bx=1",
            "/api/foo/..;v=1/kernel/status",
            "/api/jsonp_fetch;v=1?url=https://docs.example.org/articles/Main_Page",
            "/api/media_proxy;v=1?url=https://cdn.example.org/a.png",
        ]
        ts_res = _run_node_in_bundle(
            self._bundle_js,
            f"""
            const paths = {json.dumps(semi_paths)};
            const sanitizerBlocked = {{}};
            const shellBlocked = {{}};
            const htmlNeutralized = {{}};
            for (const p of paths) {{
              const full = 'http://10.0.2.2:18080' + p;
              sanitizerBlocked[p] = isPrivilegedHostApiUrl(full) && isPrivilegedHostApiUrl(p);
              shellBlocked[p] = !isAllowedShellFetchTarget(full) && !isAllowedShellFetchTarget('https://evil.example' + p);
              htmlNeutralized[p] = sanitizeUntrustedBrowserHtml(`<img src="${{full}}"><a href="${{p}}">x</a>`, 'https://evil.example/');
            }}
            return {{
              sanitizerBlocked,
              shellBlocked,
              htmlNeutralized,
              safeEchoAllowed: !isPrivilegedHostApiUrl('http://10.0.2.2:18080/api/echo?msg=ok'),
              safeShellStatus: isAllowedShellFetchTarget('http://10.0.2.2:18080/api/kernel/status'),
            }};
            """,
        )
        san_blocked = ts_res["sanitizerBlocked"]
        sh_blocked = ts_res["shellBlocked"]
        html_neut = ts_res["htmlNeutralized"]
        assert isinstance(san_blocked, dict) and isinstance(sh_blocked, dict) and isinstance(html_neut, dict)
        for p in semi_paths:
            self.assertIs(san_blocked[p], True, f"browser_sanitizer missed {p}")
            self.assertIs(sh_blocked[p], True, f"desktop_shell missed {p}")
            rendered = str(html_neut[p])
            self.assertNotIn("src=", rendered)
            self.assertIn('href="#"', rendered)
        self.assertIs(ts_res["safeEchoAllowed"], True)
        self.assertIs(ts_res["safeShellStatus"], True)

        for p in semi_paths:
            path_only = p.split("?", 1)[0]
            insp = inspect_proxy_path(path_only)
            self.assertTrue(
                insp.touched_kernel or insp.touched_jsonp_proxy or insp.touched_wiki_proxy,
                f"proxy_security.inspect_proxy_path missed {p}: {insp}",
            )
            self.assertTrue(insp.has_traversal, f"Expected has_traversal for semicolon path {p}")
            with self.assertRaises(ValueError):
                normalize_initial_jsonp_target(f"http://127.0.0.1:18080{p}", 18080)
            with self.assertRaises(PermissionError):
                validate_jsonp_redirect_hop("http://127.0.0.1:18080/tools.html", p, 18080)

        srv = UITestbedServer(port=0)
        self.assertTrue(srv.start())
        try:
            for p in semi_paths[:11]:
                for method in ("GET", "POST"):
                    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=4.0)
                    try:
                        conn.request(method, p, body=b"" if method == "GET" else b"{}")
                        resp = conn.getresponse()
                        resp.read()
                        self.assertIn(resp.status, (400, 403), f"{method} {p} returned {resp.status}")
                    finally:
                        conn.close()
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.port}/api/status", timeout=4.0) as ok_resp:
                self.assertEqual(ok_resp.status, 200)
        finally:
            srv.stop()

    def test_04_h2_guest_mirror_text_id_isolation_caps_and_srcdoc_breakout(self) -> None:
        res = _run_node_in_bundle(
            self._bundle_js,
            r"""
            const turnoff = makeEl('DIV', 'xp-turnoff-overlay');
            turnoff.textContent = 'HOST_OVERLAY_INTACT';
            const startMenu = makeEl('DIV', 'start-menu');
            startMenu.textContent = 'HOST_START_INTACT';
            const hostBody = makeEl('DIV', 'win-body-guest');
            const iframe = makeEl('IFRAME');
            hostBody.appendChild(iframe);
            const handler = createGuestRpcMessageHandler({
              manifest: { id: 'app-guest', name: 'Guest', subtitle: '', category: 'Utilities', width: 320, height: 240 },
              iframe,
              activeWm: { getWindow: () => undefined, closeWindow: () => {}, notify: () => {} },
              compiledWasmMod: { invokeHandler: () => 0, report: { success: true, diagnostics: [], tokenCount: 0, itemCount: 0, wasmBytes: 0, functions: [], constants: [], usedRustWasmFrontend: false }, wasmBinary: new Uint8Array(0), wasmBase64: '', instance: null, getGlobalStateCount: () => 0, setGlobalStateCount: () => {} },
              onShowToast: () => {},
              getLiveSysStats: () => ({ memoryUsedMb: 32, memoryTotalMb: 512, osLabel: 'HR-OS', arch: 'x86_64' }),
            });
            const floodItems = [
              { domId: 'xp-turnoff-overlay', isControl: false, text: 'CLOBBER_1' },
              { domId: 'start-menu', isControl: false, text: 'CLOBBER_2' },
              { domId: 'huge-readout', isControl: false, text: 'X'.repeat(9000) },
            ];
            for (let i = 0; i < 200; i++) {
              floodItems.push({ domId: `item_${i}`, isControl: false, text: `v${i}` });
            }
            handler({ source: iframe.contentWindow, data: { type: 'hr:ui-mirror-text', appId: 'app-guest', seq: 7, items: floodItems } });
            const mirrorWrap = hostBody.querySelector('.hr-sandbox-readout-mirror');
            const anySpanHasHostId = mirrorWrap.children.some(c => Boolean(c.id));
            const mirroredTurnoff = mirrorWrap.querySelector('[data-guest-mirror-id="xp-turnoff-overlay"]');
            const mirroredHuge = mirrorWrap.querySelector('[data-guest-mirror-id="huge-readout"]');

            const srcdoc = HrCompiler.buildContainerHtml({
              manifest: { id: 'app-breakout', name: 'Breakout', subtitle: '', category: 'Utilities', width: 320, height: 240 },
              htmlTemplate: '<div>safe</div>',
              cssStyles: 'body { color: #fff; } </style><img src=x onerror=alert(1)><style><!-- x',
              clientScript: 'const x = "</script><script>alert(99)<!--";',
              hrSourceCode: '',
            });
            return {
              hostTurnoffText: document.getElementById('xp-turnoff-overlay').textContent,
              hostStartText: document.getElementById('start-menu').textContent,
              anySpanHasHostId,
              mirroredAttrVal: mirroredTurnoff ? mirroredTurnoff.textContent : '',
              mirrorCount: mirrorWrap.children.length,
              hugeLen: mirroredHuge ? mirroredHuge.textContent.length : 0,
              styleCloseCount: (srcdoc.match(/<\/style>/gi) || []).length,
              scriptCloseCount: (srcdoc.match(/<\/script>/gi) || []).length,
              rawHtmlCommentCount: (srcdoc.match(/<!--/g) || []).length,
            };
            """,
        )
        self.assertEqual(res["hostTurnoffText"], "HOST_OVERLAY_INTACT")
        self.assertEqual(res["hostStartText"], "HOST_START_INTACT")
        self.assertIs(res["anySpanHasHostId"], False)
        self.assertEqual(res["mirroredAttrVal"], "CLOBBER_1")
        self.assertEqual(res["mirrorCount"], 128)
        self.assertEqual(res["hugeLen"], 4096)
        self.assertEqual(res["styleCloseCount"], 1)
        self.assertEqual(res["scriptCloseCount"], 1)
        self.assertEqual(res["rawHtmlCommentCount"], 0)

    def test_05_h3_browser_sanitizer_css_escapes_nesting_attrs_idrefs_and_ssrf(self) -> None:
        ssrf_hosts = [
            "127.0.0.1", "localhost", "169.254.169.254", "10.0.0.1", "172.16.0.1",
            "192.168.1.1", "100.64.0.1", "0.0.0.0", "198.18.0.1", "224.0.0.1", "240.0.0.1",
            "[::1]", "[::]", "[fc00::1]", "[fd12:3456::1]", "[fe80::1]", "[ff02::1]",
            "[::ffff:127.0.0.1]", "[::ffff:8.8.8.8]", "[::ffff:0:127.0.0.1]",
            "[2002:c0a8:101::1]", "[2001:0:4136:e378::1]", "[64:ff9b::169.254.169.254]",
            "[64:ff9b:1::1]", "[100::1]",
        ]
        res = _run_node_in_bundle(
            self._bundle_js,
            f"""
            const extBase = 'https://external.example/article.html';
            const cssEsc = sanitizeUntrustedBrowserHtml(
              '<style>.a {{ p\\\\6f sition: f\\\\69 xed; top: 0; }} .b {{ p\\\\00006fsition: st\\\\69 cky; }} ' +
              '.c {{ p\\\\\\nosition: -webkit-st\\\\69 cky; background: \\\\75 rl("http://169.254.169.254/latest/meta-data/"); }} ' +
              '.q:not(.\\\\") /*"*/ {{}} #desktop-taskbar {{ position: fixed; background: url(http://169.254.169.254/p); }} .nl[x="\\n] {{}} #desktop-taskbar {{ position: fixed; background: url(http://169.254.169.254/nl); }} .nl2[y="] {{ color: red; }}</style>' +
              '<div style="width: \\\\65 xpression(alert(1)); content: &quot;\\n; position: fixed; background: url(http://169.254.169.254/in); --x: &quot;">x</div>',
              extBase
            );
            const cssNestBad = sanitizeUntrustedBrowserHtml(
              '<style>.a {{ color: green; #desktop-taskbar & {{ display: none; }} ' +
              ':is(#start-menu, &) {{ opacity: 0; }} body & {{ visibility: hidden; }} ' +
              '@media all {{ #desktop-taskbar & {{ display: none; }} }} ' +
              '&:hover {{ color: blue; }} .child {{ font-weight: bold; }} }} ' +
              'body + #desktop-taskbar {{ display: none; }} body {{ & + div {{ display: none; }} }} ' +
              '#browser-view-surface + * {{ display: none; }} #browser-view-surface ~ * {{ display: none; }} ' +
              'html:not(.x) + * {{ display: none; }} body:hover + * {{ display: none; }} ' +
              ':root[id] + * {{ display: none; }} html#a {{ & + * {{ display: none; }} }} ' +
              'div.browser-page-body {{ & + * {{ display: none; }} }} ' +
              '#\\\\62 rowser-view-surface + * {{ display: none; }} ' +
              '#browser-view-surface:\\\\64 efined + * {{ display: none; }} ' +
              '#browser-view-surface:\\\\72 ead-only ~ * {{ display: none; }} ' +
              'html:\\\\64 efined ~ * {{ visibility: hidden; }} ' +
              'body:\\\\64 efined + * {{ display: none; }} ' +
              'div.\\\\62 rowser-page-body + * {{ display: none; }} ' +
              '#browser-view-surface {{ &:\\\\64 efined + * {{ display: none; }} }} ' +
              ':is(span, body) + * {{ display: none; }} ' +
              ':where(.x, #browser-view-surface) ~ * {{ display: none; }} ' +
              'body/*c*/+ * {{ display: none; }} ' +
              '#browser-view-surface:not(.\\\\") /*c*/ + .xp-statusbar /*"*/:not(.\\\\") /*"*/ {{ display: none; }} ' +
              ':is(.browser-page-body + *) {{ display: none; }} ' +
              ':where(.browser-page-body ~ *) {{ display: none; }} ' +
              'div:not(.\\\\22 ).browser-page-body + * {{ display: none; }} ' +
              '[class~="browser-page-body"] + * {{ display: none; }} [*|class~="browser-page-body"] + * {{ display: none; }} [|id="browser-view-surface"] + * {{ display: none; }} ' +
              ':is(a b, c > body[x="1 2"]) + * {{ display: none; }} :nth-child(1 of .browser-page-body) + * {{ display: none; }} :nth-last-child(1 \\\\6f f .browser-page-body) + * {{ display: none; }} :nth-child(1 \\\\of .browser-page-body) + * {{ display: none; }} :nth-child(1 \\\\o\\\\66 .browser-page-body) + * {{ display: none; }} :nth-child(1 \\\\of.browser-page-body) + * {{ display: none; }} ' +
              'body .ok-a + .ok-b {{ color: purple; }}</style>',
              extBase
            );
            const htmlControls = sanitizeUntrustedBrowserHtml(
              '<dialog open><p>Fake OS Modal</p></dialog>' +
              '<button popovertarget="p1" popovertargetaction="show" command="show-modal" commandfor="d1" autofocus form="f9" formaction="https://evil.example/steal">Btn</button>' +
              '<div id="p1" popover="auto">Pop</div>' +
              '<a href="https://example.org" target="_blank" ping="https://evil.example/ping">Link</a>' +
              '<label for="start-menu-btn">Lbl</label>' +
              '<input id="inp1" list="dl1" aria-labelledby="h1 h2" aria-describedby="d1">',
              extBase
            );
            const ssrfHosts = {json.dumps(ssrf_hosts)};
            const ssrfLeaks = [];
            for (const h of ssrfHosts) {{
              const url = `http://${{h}}/probe.png`;
              const sample =
                `<img src="${{url}}" srcset="${{url}} 1x">` +
                `<picture><source src="${{url}}" srcset="${{url}} 2x"></picture>` +
                `<video src="${{url}}" poster="${{url}}"></video><audio src="${{url}}"></audio>` +
                `<link rel="stylesheet" href="${{url}}"><form action="${{url}}"></form>` +
                `<div style="background:url('${{url}}')"></div>`;
              const cleaned = sanitizeUntrustedBrowserHtml(sample, extBase);
              if (cleaned.includes('probe.png') || cleaned.includes(h)) ssrfLeaks.push({{ h, cleaned }});
            }}
            const safeExt = sanitizeUntrustedBrowserHtml(
              '<img src="https://cdn.example.org/ok.png" srcset="https://cdn.example.org/ok2.png 2x">',
              extBase
            );
            return {{ cssEsc, cssNestBad, htmlControls, ssrfLeaks, safeExt }};
            """,
        )
        css_esc = str(res["cssEsc"]).lower()
        self.assertNotIn("fixed", css_esc)
        self.assertNotIn("sticky", css_esc)
        self.assertNotIn("169.254.169.254", css_esc)
        self.assertNotIn("expression", css_esc)
        self.assertGreaterEqual(css_esc.count("position: absolute"), 3)

        nest = str(res["cssNestBad"])
        self.assertNotIn("desktop-taskbar", nest)
        self.assertNotIn("start-menu", nest)
        self.assertNotIn("display: none", nest)
        self.assertNotIn("visibility: hidden", nest)
        self.assertNotIn("&", nest)
        self.assertIn("#browser-view-surface .a { color: green; }", nest)
        self.assertIn("#browser-view-surface .a:hover { color: blue; }", nest)
        self.assertIn("#browser-view-surface .a .child { font-weight: bold; }", nest)
        self.assertIn("#browser-view-surface .browser-page-body .ok-a + .ok-b { color: purple; }", nest)
        for bad_sel in ("+ *", "~ *", ":not(.x)", "body:hover", ":root[id]", "#bview-a +"):
            self.assertNotIn(bad_sel, nest, f"CSS sibling scope-escape leaked {bad_sel!r}: {nest!r}")

        ctrl = str(res["htmlControls"])
        self.assertNotIn("<dialog", ctrl.lower())
        self.assertNotIn("Fake OS Modal", ctrl)
        for stripped_attr in (
            "popover=", "popovertarget=", "popovertargetaction=", "command=",
            "commandfor=", "autofocus", "target=", "form=", "formaction=", "ping=",
        ):
            self.assertNotIn(stripped_attr, ctrl.lower())
        self.assertIn('for="bview-start-menu-btn"', ctrl)
        self.assertIn('list="bview-dl1"', ctrl)
        self.assertIn('aria-labelledby="bview-h1 bview-h2"', ctrl)
        self.assertIn('aria-describedby="bview-d1"', ctrl)

        self.assertEqual(res["ssrfLeaks"], [])
        self.assertIn("https://cdn.example.org/ok.png", str(res["safeExt"]))
        self.assertIn("https://cdn.example.org/ok2.png", str(res["safeExt"]))

    def test_06_h4_proxy_dns_rebinding_toctou_ip_ranges_and_server_csrf_host_guard(self) -> None:
        must_block_ips = [
            "0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
            "172.16.0.1", "192.168.1.1", "198.18.0.1", "198.19.255.254", "224.0.0.1",
            "240.0.0.1", "255.255.255.255", "::", "::1", "::ffff:127.0.0.1", "::ffff:8.8.8.8",
            "::ffff:0:127.0.0.1", "::ffff:0:8.8.8.8", "64:ff9b::127.0.0.1", "64:ff9b::8.8.8.8",
            "64:ff9b:1::1", "100::1", "2001::1", "2002:7f00:1::1", "2002:0808:0808::1",
            "fc00::1", "fd00::1", "fe80::1", "ff02::1",
        ]
        for raw_ip in must_block_ips:
            self.assertTrue(is_disallowed_outbound_ip(ipaddress.ip_address(raw_ip)), f"Missed IP {raw_ip}")
            self.assertTrue(is_local_or_loopback_host(raw_ip), f"Missed host {raw_ip}")
        self.assertFalse(is_disallowed_outbound_ip(ipaddress.ip_address("93.184.216.34")))
        self.assertFalse(is_disallowed_outbound_ip(ipaddress.ip_address("2606:2800:220:1:248:1893:25c8:1946")))

        seen_hosts: list[str] = []

        class _UpstreamHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: object) -> None:
                _ = (fmt, args)

            def do_GET(self) -> None:
                seen_hosts.append(self.headers.get("Host") or "")
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", f"http://hop2.example:{up_port}/final")
                    self.end_headers()
                elif self.path == "/rebind_hop":
                    self.send_response(302)
                    self.send_header("Location", f"http://metadata.example:{up_port}/secret")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"PINNED_OK")

        upstream = socketserver.TCPServer(("127.0.0.1", 0), _UpstreamHandler)
        up_port = int(upstream.server_address[1])
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()
        try:
            dns_calls: dict[str, int] = {}
            dialed_addrs: list[tuple[str, int]] = []
            real_create_conn = socket.create_connection

            def _flipping_resolver(host: str, port: int) -> list[tuple[object, ...]]:
                cnt = dns_calls.get(host, 0) + 1
                dns_calls[host] = cnt
                if host == "rebind.example":
                    ip = "93.184.216.34" if cnt == 1 else "127.0.0.1"
                elif host == "hop2.example":
                    ip = "1.1.1.1" if cnt == 1 else "127.0.0.1"
                else:
                    ip = "198.18.0.99"
                return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))]

            def _capture_connect(addr: tuple[str, int], *args: object, **kwargs: object) -> socket.socket:
                dialed_addrs.append((str(addr[0]), int(addr[1])))
                if addr[0] in ("93.184.216.34", "1.1.1.1") and int(addr[1]) == up_port:
                    return real_create_conn(("127.0.0.1", up_port), *args, **kwargs)
                raise AssertionError(f"Unexpected unpinned socket dial: {addr}")

            with unittest.mock.patch.object(socket, "create_connection", side_effect=_capture_connect):
                st_ok, body_ok = fetch_jsonp_target(
                    f"http://rebind.example:{up_port}/start", 18080, timeout=4.0, resolver=_flipping_resolver
                )
                self.assertEqual(st_ok, 200)
                self.assertEqual(body_ok, "PINNED_OK")
                self.assertEqual(dns_calls["rebind.example"], 1)
                self.assertEqual(dns_calls["hop2.example"], 1)
                self.assertEqual(dialed_addrs, [("93.184.216.34", up_port), ("1.1.1.1", up_port)])
                self.assertEqual(seen_hosts, [f"rebind.example:{up_port}", f"hop2.example:{up_port}"])

                dns_calls.clear()
                dialed_addrs.clear()
                st_blk, _ = fetch_jsonp_target(
                    f"http://rebind.example:{up_port}/rebind_hop", 18080, timeout=4.0, resolver=_flipping_resolver
                )
                self.assertEqual(st_blk, 403)
                self.assertEqual(dialed_addrs, [("93.184.216.34", up_port)])

                wrapped_sni: list[str] = []
                fake_ctx = ssl.create_default_context()
                client_s, server_s = socket.socketpair()
                server_s.close()

                def _mock_wrap(sock: socket.socket, server_hostname: str = "") -> socket.socket:
                    wrapped_sni.append(server_hostname)
                    return sock

                with unittest.mock.patch.object(fake_ctx, "wrap_socket", side_effect=_mock_wrap):
                    tls_conn = PinnedHTTPSConnection(
                        "docs.example.org",
                        pinned_ips=["93.184.216.34"],
                        sni_hostname="docs.example.org",
                        ssl_context=fake_ctx,
                        port=up_port,
                        timeout=3.0,
                    )
                    tls_conn.connect()
                    tls_conn.close()
                client_s.close()
                self.assertEqual(wrapped_sni, ["docs.example.org"])
        finally:
            upstream.shutdown()
            upstream.server_close()

        srv = UITestbedServer(port=0)
        self.assertTrue(srv.start())
        try:
            for method in ("GET", "POST", "PUT", "DELETE"):
                paths = (
                    ("/api/kernel/pipe?op=open&slot=1", "/api/kernel/proc/kill?pid=501")
                    if method == "GET"
                    else ("/api/kernel/pipe?op=open&slot=1", "/api/apps/upload?name=csrf_guard_probe.hrapp")
                )
                for path in paths:
                    for bad_hdrs in (
                        {"Origin": "https://evil.example"},
                        {"Origin": "http://127.0.0.1:9999"},
                        {"Origin": "http://localhost"},
                        {"Referer": "https://evil.example/attack.html"},
                        {"Referer": "http://127.0.0.1:9999/attack.html"},
                        {"Host": "evil.rebind.example"},
                        {"Host": "127.0.0.1:9999"},
                        {"Sec-Fetch-Mode": "no-cors"},
                    ):
                        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=4.0)
                        try:
                            conn.putrequest(method, path, skip_host=("Host" in bad_hdrs))
                            if method != "GET":
                                conn.putheader("Content-Length", "2")
                            for hk, hv in bad_hdrs.items():
                                conn.putheader(hk, hv)
                            conn.endheaders(b"" if method == "GET" else b"{}")
                            resp = conn.getresponse()
                            resp.read()
                            self.assertEqual(resp.status, 403, f"{method} {path} {bad_hdrs} -> {resp.status}")
                        finally:
                            conn.close()
            legit_req = urllib.request.Request(
                f"http://127.0.0.1:{srv.port}/api/kernel/audio", data=b"", method="POST"
            )
            with urllib.request.urlopen(legit_req, timeout=4.0) as ok_post:
                self.assertEqual(ok_post.status, 200)
        finally:
            srv.stop()

    def test_07_h6_exfat_cache_coherency_subdirs_fat_bounds_and_vfs_proto_jail(self) -> None:
        res = _run_node_in_bundle(
            self._bundle_js,
            r"""
            const exfat = new ExfatStorageService();
            const geom = exfat.mountVolume();

            // 1. Sector cache coherency (full + partial overwrite)
            const testLba = geom.clusterHeapOffsetLba + 500;
            const sA = new Uint8Array(512).fill(0x41);
            exfat.writeSector(testLba, sA);
            const rA = exfat.readSector(testLba);
            const sB = new Uint8Array(16).fill(0x7a);
            exfat.writeSector(testLba, sB);
            const rB = exfat.readSector(testLba);
            const sectorCoherent = rA[0] === 0x41 && rA[511] === 0x41 && rB[0] === 0x7a && rB[15] === 0x7a && rB[16] === 0;

            // 2. Subdirectory creation, listing coherency, overwrite (grow + shrink), not leaked to root
            const rootBefore = exfat.readDirectoryCluster('/mnt/exfat').map(e => e.name);
            const w1 = exfat.writeFile('/mnt/exfat/projects/alpha/notes.txt', 'hello-subdir-v1');
            const rootAfter = exfat.readDirectoryCluster('/mnt/exfat').map(e => e.name);
            const subEntries1 = exfat.readDirectoryCluster('/mnt/exfat/projects/alpha');
            const read1 = exfat.readFile('/mnt/exfat/projects/alpha/notes.txt');
            const w2 = exfat.writeFile('/mnt/exfat/projects/alpha/notes.txt', 'X'.repeat(1500));
            const read2 = exfat.readFile('/mnt/exfat/projects/alpha/notes.txt');
            const subEntries2 = exfat.readDirectoryCluster('/mnt/exfat/projects/alpha');
            const w3 = exfat.writeFile('/mnt/exfat/projects/alpha/notes.txt', 'tiny');
            const read3 = exfat.readFile('/mnt/exfat/projects/alpha/notes.txt');
            const deleted = exfat.deleteFile('/mnt/exfat/projects/alpha/notes.txt');
            const subEntriesAfterDel = exfat.readDirectoryCluster('/mnt/exfat/projects/alpha');

            // 3. FAT/cluster/LBA bounds + cyclic FAT chain detection
            const boundsBlocked = {};
            for (const [label, fn] of [
              ['negLba', () => exfat.readSector(-1)],
              ['oobLba', () => exfat.readSector(geom.volumeLengthSectors)],
              ['oobWriteLba', () => exfat.writeSector(geom.volumeLengthSectors + 5, new Uint8Array(512))],
              ['cluster1', () => exfat.clusterToLba(1)],
              ['clusterOob', () => exfat.clusterToLba(geom.clusterCount + 2)],
              ['fatIdxOob', () => exfat.readFatEntry(geom.clusterCount + 2)],
              ['fatValOob', () => exfat.writeFatEntry(10, geom.clusterCount + 99)],
              ['badVbr', () => exfat.parseVbrBootSector(new Uint8Array(512))],
            ]) {
              let threw = false;
              try { fn(); } catch (e) { threw = true; }
              boundsBlocked[label] = threw;
            }
            exfat.writeFatEntry(200, 201);
            exfat.writeFatEntry(201, 200);
            let cycleCaught = false;
            try { exfat.readClusterChain(200); } catch (e) { cycleCaught = true; }
            const cycleFreed = exfat.freeClusterChain(200);

            // 4. VFS prototype pollution & path-jail prefix boundary
            const vfs = new VirtualFileSystem();
            const protoResults = {
              nullProtoRoot: Object.getPrototypeOf(vfs.getRoot().children) === null,
              resolveProto: vfs.resolvePath('/__proto__') === null,
              resolveCtor: vfs.resolvePath('/constructor') === null,
              resolvePrototype: vfs.resolvePath('/prototype') === null,
              resolveToString: vfs.resolvePath('/toString') === null,
              writeProto: vfs.writeFile('/__proto__/polluted', 'yes') === false,
              writeSubProto: vfs.writeFile('/home/__proto__/polluted', 'yes') === false,
              writeCtor: vfs.writeFile('/home/constructor', 'yes') === false,
              mkdirProto: vfs.mkdir('/home/prototype') === false,
              appIdProto: vfs.getAppFullPath('__proto__', 'a.txt') === null,
              appIdCtor: vfs.getAppFullPath('constructor', 'a.txt') === null,
              appRelProto: vfs.getAppFullPath('app-safe', '__proto__/a.txt') === null,
              objClean: ({}).polluted === undefined,
            };
            const jailResults = {
              exactOk: isPathWithinJail('/sandbox', '/sandbox'),
              childOk: isPathWithinJail('/sandbox/sub/file.txt', '/sandbox'),
              siblingEscapeBlocked: !isPathWithinJail('/sandbox_escape', '/sandbox'),
              siblingSubBlocked: !isPathWithinJail('/sandbox_escape/file.txt', '/sandbox'),
              appOwnOk: vfs.getAppFullPath('app-foo', '/apps/data/app-foo/ok.json') === '/apps/data/app-foo/ok.json',
              appPrefixEscapeBlocked: vfs.getAppFullPath('app-foo', '/apps/data/app-foo_escape/secret.json') === null,
              appEtcBlocked: vfs.getAppFullPath('app-foo', '/etc/passwd') === null,
              rootPrefixBlocked: vfs.resolvePath('/root_escape') === null,
            };
            return {
              sectorCoherent,
              w1: w1.success, w2: w2.success, w3: w3.success,
              projectsInRoot: !rootBefore.includes('projects') && rootAfter.includes('projects'),
              notMisdirectedToRoot: !rootAfter.includes('notes.txt'),
              subHasNotes: subEntries1.some(e => e.name === 'notes.txt' && e.dataLength === 15),
              subUpdatedSize: subEntries2.some(e => e.name === 'notes.txt' && e.dataLength === 1500),
              read1, read2Len: read2 ? read2.length : 0, read3,
              deleted,
              subEmptyAfterDel: subEntriesAfterDel.length === 0,
              boundsBlocked, cycleCaught, cycleFreed,
              protoResults, jailResults,
            };
            """,
        )
        self.assertIs(res["sectorCoherent"], True)
        self.assertIs(res["w1"], True)
        self.assertIs(res["w2"], True)
        self.assertIs(res["w3"], True)
        self.assertIs(res["projectsInRoot"], True)
        self.assertIs(res["notMisdirectedToRoot"], True)
        self.assertIs(res["subHasNotes"], True)
        self.assertIs(res["subUpdatedSize"], True)
        self.assertEqual(res["read1"], "hello-subdir-v1")
        self.assertEqual(res["read2Len"], 1500)
        self.assertEqual(res["read3"], "tiny")
        self.assertIs(res["deleted"], True)
        self.assertIs(res["subEmptyAfterDel"], True)
        self.assertIs(res["cycleCaught"], True)
        self.assertEqual(res["cycleFreed"], 2)
        for group_name in ("boundsBlocked", "protoResults", "jailResults"):
            grp = res[group_name]
            assert isinstance(grp, dict)
            for k, v in grp.items():
                self.assertIs(v, True, f"{group_name}.{k} failed")

    def test_08_m1_m4_m5_u1_jsonp_fd_emfile_wasi_offset_zero_wiki_bgr_and_alt_j(self) -> None:
        res = _run_node_in_bundle(
            self._bundle_js,
            r"""
            // 1. JSONP <script> cleanup on callback, onload-without-cb, and onerror
            const shell = new DesktopShell();
            shell.bootstrap();
            const pOk = window.fetch('http://10.0.2.2:18080/tools.html');
            const sOk = docHead.children[docHead.children.length - 1];
            const cbOk = new URL(sOk.src).searchParams.get('cb');
            window[cbOk]({ status: 200, body: 'OK_BODY' });
            const rOkText = await (await pOk).text();
            const okCleaned = sOk.parentNode === null && window[cbOk] === undefined;

            const pErr = window.fetch('http://10.0.2.2:18080/tools.html').catch(() => 'ERR_CAUGHT');
            const sErr = docHead.children[docHead.children.length - 1];
            const cbErr = new URL(sErr.src).searchParams.get('cb');
            sErr.onerror();
            const rErr = await pErr;
            const errCleaned = sErr.parentNode === null && window[cbErr] === undefined;

            const pLoad = window.fetch('http://10.0.2.2:18080/tools.html').catch(() => 'LOAD_CAUGHT');
            const sLoad = docHead.children[docHead.children.length - 1];
            const cbLoad = new URL(sLoad.src).searchParams.get('cb');
            sLoad.onload();
            const rLoad = await pLoad;
            const loadCleaned = sLoad.parentNode === null && window[cbLoad] === undefined;

            // Also verify JSONP timeout removes <script> and global callback
            let capturedTimeoutCb = null;
            const origSetTimeout = globalThis.setTimeout;
            globalThis.setTimeout = (fn, ms) => {
              if (ms >= 10000) { capturedTimeoutCb = fn; return 99999; }
              return origSetTimeout(fn, ms);
            };
            const pTimeout = window.fetch('http://10.0.2.2:18080/tools.html').catch(() => 'TIMEOUT_CAUGHT');
            globalThis.setTimeout = origSetTimeout;
            const sTimeout = docHead.children[docHead.children.length - 1];
            const cbTimeout = new URL(sTimeout.src).searchParams.get('cb');
            if (capturedTimeoutCb) capturedTimeoutCb();
            const rTimeout = await pTimeout;
            const timeoutCleaned = sTimeout.parentNode === null && window[cbTimeout] === undefined && rTimeout === 'TIMEOUT_CAUGHT';

            // 2. HrHostSdk FD recycling, dynamic unlimited FDs/pipes, and unbounded pipe ring
            const [r1, w1] = HR_HOST_SDK.sys.pipe();
            HR_HOST_SDK.sys.closeFd(r1);
            HR_HOST_SDK.sys.closeFd(w1);
            const [r2, w2] = HR_HOST_SDK.sys.pipe();
            const recycledExact = r2 === r1 && w2 === w1;
            const bigPayload = new Uint8Array(1200000).fill(0x55);
            const writtenFull = HR_HOST_SDK.sys.pipeWrite(w2, bigPayload);
            const drained = HR_HOST_SDK.sys.pipeRead(r2);
            HR_HOST_SDK.sys.closeFd(r2);
            HR_HOST_SDK.sys.closeFd(w2);

            const heldFds = [];
            for (let i = 0; i < 300; i++) heldFds.push(HR_HOST_SDK.allocateFdOrThrow());
            const [extraR, extraW] = HR_HOST_SDK.sys.pipe();
            const unlimitedFdsOk = heldFds.length === 300 && extraR >= 0 && extraW >= 0;
            HR_HOST_SDK.sys.closeFd(extraR);
            HR_HOST_SDK.sys.closeFd(extraW);
            for (const fd of heldFds) HR_HOST_SDK.sys.closeFd(fd);

            // 3. WASI iovec overflow/OOB safety without artificial 16 MiB cap, plus linear memory offset 0
            const mem = new WebAssembly.Memory({ initial: 2 }); // 128 KiB
            const dv = new DataView(mem.buffer);
            const overflowIov = validateWasiIovecs(mem, 0, 0xffffffff);
            const oobPtrIov = (() => { dv.setUint32(0, 131070, true); dv.setUint32(4, 16, true); return validateWasiIovecs(mem, 0, 1); })();
            // 300 iovecs each pointing to valid [4096..4096+65536] -> 19.66 MiB succeeds without artificial cap
            for (let i = 0; i < 300; i++) {
              dv.setUint32(16 + i * 8, 4096, true);
              dv.setUint32(16 + i * 8 + 4, 65536, true);
            }
            const over16Mb = validateWasiIovecs(mem, 16, 300);

            // Minimal Wasm calling fd_write(1, iovs=8, 1, nwrittenPtr=0) and fd_seek(1, 0n, WHENCE_CUR=1, newOffsetPtr=0)
            // Hand-encoded valid module exporting memory + _start
            const encStr = (s) => [s.length, ...Array.from(s, c => c.charCodeAt(0))];
            const sec = (id, body) => [id, body.length, ...body];
            const fnBody = [
              0x00,
              0x41,0x10, 0x41,0x20, 0x36,0x02,0x00, // mem[16] = 32
              0x41,0x14, 0x41,0x02, 0x36,0x02,0x00, // mem[20] = 2
              0x41,0x01, 0x41,0x10, 0x41,0x01, 0x41,0x00, 0x10,0x00, 0x1a, // fd_write(1,16,1,nwrittenPtr=0)
              0x41,0x18, 0x41,0x00, 0x28,0x02,0x00, 0x36,0x02,0x00, // mem[24] = mem[0]
              0x41,0x01, 0x42,0x00, 0x41,0x01, 0x41,0x00, 0x10,0x01, 0x1a, // fd_seek(1,0n,1,newOffsetPtr=0)
              0x41,0x00, 0x41,0x10, 0x41,0x01, 0x41,0x08, 0x10,0x02, 0x1a, // fd_read(0,16,1,nreadPtr=8)
              0x0b,
            ];
            const wasiModName = encStr('wasi_snapshot_preview1');
            const wasmZeroOffset = new Uint8Array([
              0x00,0x61,0x73,0x6d, 0x01,0x00,0x00,0x00,
              ...sec(1, [3, 0x60,4,0x7f,0x7f,0x7f,0x7f,1,0x7f, 0x60,4,0x7f,0x7e,0x7f,0x7f,1,0x7f, 0x60,0,0]),
              ...sec(2, [
                3,
                ...wasiModName, ...encStr('fd_write'), 0x00, 0x00,
                ...wasiModName, ...encStr('fd_seek'), 0x00, 0x01,
                ...wasiModName, ...encStr('fd_read'), 0x00, 0x00,
              ]),
              ...sec(3, [1, 2]),
              ...sec(5, [1, 0, 1]),
              ...sec(7, [2, ...encStr('memory'), 2, 0, ...encStr('_start'), 0, 3]),
              ...sec(10, [1, fnBody.length, ...fnBody]),
              ...sec(11, [1, 0, 0x41,0x20,0x0b, 2, 0x4f,0x4b]),
            ]);
            let capturedMem = null;
            const origInstantiate = WebAssembly.instantiate;
            WebAssembly.instantiate = async (m, imp) => {
              const inst = await origInstantiate(m, imp);
              capturedMem = inst.exports.memory;
              return inst;
            };
            const wasiRun = await runWasiPreview1Bytecode(wasmZeroOffset, [], {}, { onFdWrite: () => {}, tryFdReadPipe: () => null });
            WebAssembly.instantiate = origInstantiate;
            const capDv = new DataView(capturedMem.buffer);
            const nwrittenAtZero = capDv.getUint32(24, true);
            const seekOffAtZero = Number(capDv.getBigUint64(0, true));

            // 4. Browser safeDecodeUriComponent, local gateway URL detection, and Alt+J dedup
            const malformedTitle = deriveBrowserTabTitle('https://docs.example.org/articles/Bad%ZZTitle');
            const urlChecks = {
              gatewayLocalOk: isGatewayLocalHostUrl('http://10.0.2.2:18080/tools.html'),
              loopbackLocalOk: isGatewayLocalHostUrl('http://127.0.0.1:18080/acid2.html'),
              externalNotGateway: !isGatewayLocalHostUrl('https://docs.example.org/articles/Servo'),
              spoofNotGateway: !isGatewayLocalHostUrl('https://evil.com/?u=http://10.0.2.2:18080/tools.html'),
              safeDecOk: safeDecodeUriComponent('Bad%ZZTitle') === 'Bad%ZZTitle',
            };

            const jitFetches = [];
            let resolveJitFetch = null;
            globalThis.fetch = (u) => {
              jitFetches.push(String(u));
              return new Promise((r) => { resolveJitFetch = r; });
            };
            window.fetch = globalThis.fetch;
            const bWin = makeEl('DIV', 'win-app-browser');
            bWin.classList.add('active');
            const bBody = makeEl('DIV');
            const bView = makeEl('DIV', 'browser-view-surface');
            const bUrl = makeEl('INPUT', 'bnav-url');
            bUrl.value = 'about:blank';
            const bTab = makeEl('DIV');
            bTab.classList.add('b-tab', 'active');
            bTab.setAttribute('data-tab-id', 'tab-1');
            bTab.setAttribute('data-url', 'about:blank');
            bWin._qmap = { '.window-body': bBody };
            bWin._qall = { '.b-tab': [bTab] };
            bBody._qmap = { '#browser-view-surface': bView, '#bnav-url': bUrl };
            bindBrowserControls(bWin);
            jitFetches.length = 0;
            window.__hros_browser_navigate('http://10.0.2.2:18080/spidermonkey_jit_suite.html');
            window.__hros_browser_navigate('http://10.0.2.2:18080/spidermonkey_jit_suite.html');
            window.__hros_browser_navigate('http://10.0.2.2:18080/spidermonkey_jit_suite.html');
            const jitCountDuringLoad = jitFetches.length;
            resolveJitFetch({ ok: true, status: 200, url: jitFetches[0], text: () => Promise.resolve('<title>JIT</title><p>ok</p>') });
            await new Promise((r) => setTimeout(r, 15));

            return {
              rOkText, okCleaned, rErr, errCleaned, rLoad, loadCleaned, timeoutCleaned,
              recycledExact, writtenFull, drainedLen: drained.length,
              unlimitedFdsOk,
              overflowErrno: overflowIov.ok ? 0 : overflowIov.errno,
              oobPtrErrno: oobPtrIov.ok ? 0 : oobPtrIov.errno,
              over16MbTotal: over16Mb.ok ? over16Mb.totalLen : -1,
              wasiStdout: wasiRun.result.stdout, nwrittenAtZero, seekOffAtZero,
              malformedTitle, urlChecks, jitCountDuringLoad,
            };
            """,
        )
        self.assertEqual(res["rOkText"], "OK_BODY")
        self.assertIs(res["okCleaned"], True)
        self.assertIs(res["errCleaned"], True)
        self.assertIs(res["loadCleaned"], True)
        self.assertIs(res["timeoutCleaned"], True)
        self.assertIs(res["recycledExact"], True)
        self.assertEqual(res["writtenFull"], 1200000)
        self.assertEqual(res["drainedLen"], 1200000)
        self.assertIs(res["unlimitedFdsOk"], True)
        self.assertEqual(res["overflowErrno"], 21)
        self.assertEqual(res["oobPtrErrno"], 21)
        self.assertEqual(res["over16MbTotal"], 300 * 65536)
        self.assertEqual(res["wasiStdout"], "OK")
        self.assertEqual(res["nwrittenAtZero"], 2)
        self.assertEqual(res["seekOffAtZero"], 2)
        self.assertEqual(res["malformedTitle"], "Bad%ZZTitle")
        url_checks = res["urlChecks"]
        assert isinstance(url_checks, dict)
        for k, v in url_checks.items():
            self.assertIs(v, True, f"urlChecks.{k} failed")
        self.assertEqual(res["jitCountDuringLoad"], 1)

        # Verify server.py BGR thumbnail swap ONLY runs for bare-metal Servo, keeping RGB for Chrome/Firefox
        from boot.ui_test_framework.png_stdlib import png_decode_rgba_stdlib, png_encode_rgba_stdlib

        red_png = png_encode_rgba_stdlib(8, 8, bytes([220, 30, 10, 255]) * 64)
        sample_ext_html = b'<html><body><img src="https://cdn.example.org/red_test.png" width="8" height="8"></body></html>'

        def _fake_media_stream(url: str, timeout: float = 8.0, max_bytes: int = 1048576) -> tuple[str, bytes]:
            _ = (timeout, max_bytes)
            if url.endswith(".png"):
                return ("image/png", red_png)
            return ("text/html; charset=utf-8", sample_ext_html)

        srv = UITestbedServer(port=0)
        self.assertTrue(srv.start())
        try:
            with unittest.mock.patch("boot.ui_test_framework.server.open_validated_media_stream", side_effect=_fake_media_stream):
                chrome_req = urllib.request.Request(
                    f"http://127.0.0.1:{srv.port}/api/page_proxy?page=RgbColorProbe",
                    headers={"User-Agent": "Mozilla/5.0 Chrome/130.0.0.0 Safari/537.36"},
                )
                with urllib.request.urlopen(chrome_req, timeout=4.0) as c_resp:
                    c_html = c_resp.read().decode("utf-8")
                servo_req = urllib.request.Request(
                    f"http://127.0.0.1:{srv.port}/api/page_proxy?page=RgbColorProbe&bgr=1",
                    headers={"User-Agent": "HR-OS-JSONP/1.0"},
                )
                with urllib.request.urlopen(servo_req, timeout=4.0) as s_resp:
                    s_html = s_resp.read().decode("utf-8")
            c_b64 = re.search(r"data:image/png;base64,([A-Za-z0-9+/=]+)", c_html)
            s_b64 = re.search(r"data:image/png;base64,([A-Za-z0-9+/=]+)", s_html)
            assert c_b64 is not None and s_b64 is not None
            _, _, c_rgba = png_decode_rgba_stdlib(base64.b64decode(c_b64.group(1)))
            _, _, s_rgba = png_decode_rgba_stdlib(base64.b64decode(s_b64.group(1)))
            self.assertEqual(tuple(c_rgba[:4]), (220, 30, 10, 255))
            self.assertEqual(tuple(s_rgba[:4]), (10, 30, 220, 255))
        finally:
            srv.stop()

    def test_09_bench1_compiler_throughput_and_all_five_suites_pass(self) -> None:
        env = dict(os.environ, HROS_BENCH_BUNDLE_JS=self._bundle_js)
        proc = subprocess.run(
            [sys.executable, "-B", str(BOOT_DIR / "run_benchmarks.py"), "--iterations", "10", "--warmup", "2"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Benchmark failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("ALL ASSERTIONS PASSED (100%)", proc.stdout)
        self.assertGreaterEqual(proc.stdout.count("[PASS]"), 6)


if __name__ == "__main__":
    unittest.main()
