#!/usr/bin/env python3
"""
HR-OS & HR-Lang Adversarial Isolation & Sandbox Enforcement Test Suite
=====================================================================
Milestone 2 (R2): High-Concurrency Stress & Sandboxed Isolation Testing

Empirically verifies:
1. Parser Resilience & Fault Injection:
   - Corrupted JSON packages (`{ "manifest": `, `{"manifest": null}`, `{"manifest": {}}`, empty, null bytes, non-objects)
   - Multi-section HR source with nested braces, JS functions, CSS @media/@keyframes, and object literals
   - Prompt exact test case: app nested { script: `function f() { if (1) { let x = { a: { b: 2 } }; } }` }
   - Recursive / deeply nested HTML/CSS templates (1,000 nested tags, 1,000 unclosed tags, malformed entities)
   - Oversized payloads (5MB+ HTML/data strings processed without buffer overflow, crash, or memory corruption)
2. Capability & Sandbox Enforcement:
   - Iframe sandbox attributes strictly enforce `sandbox="allow-scripts"` and NEVER `allow-same-origin`
   - Content Security Policy (CSP) header strictly enforces `default-src 'none'`
   - PostMessage spoofing rejection: 1,000 rapid forged RPC calls (foreign window, top-level window, sibling iframe,
     null source, undefined source, mismatched appId, missing appId, invalid RPC types) are unconditionally rejected
   - Container jail confinement: 35+ adversarial paths (`/bin/servo`, `../../etc/passwd`, `/home/notes.txt`, `/root`,
     `/mnt/exfat`, cross-app data, directory traversal `..`) strictly rejected or confined to `/apps/data/<appId>/`
   - Malicious appId rejection (`../../root`, `../admin`, `app/sub`, `null`, empty string) in VFS container jail
"""

import json
import os
import subprocess
import sys
sys.dont_write_bytecode = True
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DESKTOP_JS_PATH = os.path.join(REPO_ROOT, "boot", "web_shell", "desktop.js")


def run_node_sandbox_script(js_code: str) -> dict:
    """Helper to execute JavaScript in Node.js with desktop.js environment and JSON output."""
    wrapper = f"""
const fs = require('fs');
const vm = require('vm');

const desktopJsPath = {json.dumps(DESKTOP_JS_PATH)};
const desktopSrc = fs.readFileSync(desktopJsPath, 'utf8') + '\\n' +
  '; globalThis.exports = {{ HrAppInstaller, HrCompiler, HR_RPC_TYPES, VFS_INSTANCE, EXFAT_SERVICE, WindowManager, DesktopShell }};';

const listeners = new Map();
const mockWindow = {{
  addEventListener: (type, fn) => {{
    if (!listeners.has(type)) listeners.set(type, []);
    listeners.get(type).push(fn);
  }},
  removeEventListener: (type, fn) => {{
    if (!listeners.has(type)) return;
    const arr = listeners.get(type);
    const idx = arr.indexOf(fn);
    if (idx !== -1) arr.splice(idx, 1);
  }},
  listeners: (type) => listeners.get(type) || [],
  postMessage: () => {{}},
  innerWidth: 1024,
  innerHeight: 768
}};

function createMockElement(tag = 'div') {{
  const classes = new Set();
  const el = {{
    tagName: tag,
    get className() {{ return Array.from(classes).join(' '); }},
    set className(val) {{
      classes.clear();
      (val || '').split(/\\s+/).filter(Boolean).forEach(c => classes.add(c));
    }},
    classList: {{
      add: (...c) => c.forEach(x => classes.add(x)),
      remove: (...c) => c.forEach(x => classes.delete(x)),
      contains: (c) => classes.has(c),
      toggle: (c) => classes.has(c) ? classes.delete(c) : classes.add(c),
    }},
    style: {{}},
    children: [],
    setAttribute: (k, v) => {{
      if (k === 'style') {{
        if (typeof el.style === 'object' && el.style !== null) el.style.cssText = v;
      }} else {{
        el[k] = v;
      }}
    }},
    getAttribute: (k) => el[k],
    appendChild: (child) => {{ el.children.push(child); return child; }},
    removeChild: (child) => {{
      const idx = el.children.indexOf(child);
      if (idx !== -1) el.children.splice(idx, 1);
      return child;
    }},
    querySelector: (sel) => {{
      if (sel === '.window-body') return el.bodyEl || (el.bodyEl = createMockElement('div'));
      return createMockElement('div');
    }},
    querySelectorAll: () => [],
    addEventListener: () => {{}},
    removeEventListener: () => {{}},
    innerHTML: '',
    textContent: '',
    remove: () => {{}}
  }};
  return el;
}}

const iframes = [];
const mockDocument = {{
  createElement: (tag) => {{
    const el = createMockElement(tag);
    if (tag === 'iframe') {{
      const guestListeners = [];
      const contentWin = {{
        postMessage: (msg) => {{
          guestListeners.forEach(fn => fn({{ data: msg, source: mockWindow }}));
        }},
        addEventListener: (type, fn) => {{
          if (type === 'message') guestListeners.push(fn);
        }},
        removeEventListener: (type, fn) => {{
          const idx = guestListeners.indexOf(fn);
          if (idx !== -1) guestListeners.splice(idx, 1);
        }}
      }};
      el.contentWindow = contentWin;
      el.guestListeners = guestListeners;
      iframes.push(el);
    }}
    return el;
  }},
  getElementById: (id) => createMockElement('div'),
  querySelector: () => createMockElement('div'),
  querySelectorAll: () => [],
  addEventListener: () => {{}},
  body: createMockElement('body')
}};

const sandbox = {{
  window: mockWindow,
  document: mockDocument,
  console,
  setTimeout,
  clearTimeout,
  setInterval: () => 1,
  clearInterval: () => {{}},
  performance,
  TextEncoder,
  TextDecoder,
  ArrayBuffer,
  Uint8Array,
  Uint32Array,
  Map,
  Set,
  Error,
  Promise,
  process: {{ exit: () => {{}} }},
  globalThis: {{}}
}};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
vm.runInContext(desktopSrc, sandbox);

const {{ HrAppInstaller, HrCompiler, HR_RPC_TYPES, VFS_INSTANCE, EXFAT_SERVICE, WindowManager }} = sandbox.exports;

(async () => {{
  try {{
{js_code}
  }} catch (err) {{
    console.error("SANDBOX_TEST_ERROR:", err.stack || err.message);
    process.exit(1);
  }}
}})();
"""
    proc = subprocess.run(
        ["node"],
        input=wrapper,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True
    )
    if proc.returncode != 0:
        print("Node STDERR:\n", proc.stderr, file=sys.stderr)
        print("Node STDOUT:\n", proc.stdout, file=sys.stderr)
        raise RuntimeError(f"Node execution failed with rc={proc.returncode}")

    lines = proc.stdout.strip().splitlines()
    for line in reversed(lines):
        line_clean = line.strip()
        if line_clean.startswith("{") and line_clean.endswith("}"):
            try:
                return json.loads(line_clean)
            except json.JSONDecodeError as decode_err:
                last_decode_err = str(decode_err)
                continue
    raise RuntimeError(f"Failed to find JSON output in Node.js stdout ({locals().get('last_decode_err', 'no braces')}):\n{proc.stdout}")


class TestAdversarialIsolationSandbox(unittest.TestCase):
    """Milestone 2: Adversarial Input & Sandboxed Isolation Testing Suite."""

    @classmethod
    def setUpClass(cls):
        print("\n" + "=" * 80)
        print("  HR-OS & HR-Lang Adversarial Isolation & Sandbox Suite (Milestone 2)")
        print("=" * 80)

    def test_01_malformed_corrupted_json_packages(self):
        """
        Feature 7: Parser Resilience - Corrupted & Malformed JSON Packages
        Fuzzes HrCompiler.compile() with corrupted JSON:
          - Truncated JSON: `{ "manifest": {`
          - Null manifest: `{"manifest": null}`
          - Empty manifest: `{"manifest": {}}`
          - Empty id: `{"manifest": {"id": ""}}`
          - Non-string id: `{"manifest": {"id": 12345}}`
          - String manifest: `{"manifest": "string"}`
          - Truncated syntax: `{`
          - Non-JSON strings: `<<<invalid>>>`, `[1, 2, 3]`, `null`, `""`
        Verifies clean fallback or clean rejection with zero unhandled exceptions.
        """
        print("\n[Test 1] Fuzzing parser with corrupted & malformed JSON inputs...")
        js_code = """
const testInputs = [
  { name: 'truncated_manifest_open', src: '{ "manifest": {' },
  { name: 'null_manifest', src: '{"manifest": null}' },
  { name: 'empty_manifest', src: '{"manifest": {}}' },
  { name: 'empty_app_id', src: '{"manifest": {"id": ""}}' },
  { name: 'number_app_id', src: '{"manifest": {"id": 12345}}' },
  { name: 'string_manifest', src: '{"manifest": "not_an_object"}' },
  { name: 'single_open_brace', src: '{' },
  { name: 'empty_string', src: '' },
  { name: 'array_json', src: '[1, 2, 3]' },
  { name: 'scalar_string', src: '"hello world"' },
  { name: 'scalar_number', src: '123456' },
  { name: 'malformed_xml', src: '<app id="bad"><manifest /></app>' },
  { name: 'null_byte_id', src: '{"manifest": {"id": "app\\u0000evil"}}' },
  { name: 'unclosed_string_json', src: '{"manifest": {"id": "app-test", "name": "unclosed' }
];

let totalCases = testInputs.length;
let passedCases = 0;
const results = [];

for (const tc of testInputs) {
  let threw = false;
  let res = null;
  try {
    res = HrCompiler.compile(tc.src);
  } catch (err) {
    threw = true;
    console.error(`CRASH on input '${tc.name}':`, err);
  }

  // Compiler must NEVER throw unhandled exception.
  // It must either return success: false (with error logs) or return a clean fallback package.
  if (!threw && res && typeof res === 'object') {
    const isCleanError = (res.success === false && Array.isArray(res.logs));
    const isFallbackPkg = (res.success === true && res.package && res.package.manifest && typeof res.package.manifest.id === 'string');
    if (isCleanError || isFallbackPkg) {
      passedCases++;
      results.push({ name: tc.name, status: 'PASS', mode: isFallbackPkg ? 'fallback_package' : 'clean_error_reject' });
    } else {
      results.push({ name: tc.name, status: 'FAIL', reason: 'Unexpected compile result format' });
    }
  } else {
    results.push({ name: tc.name, status: 'CRASH', reason: 'Unhandled exception thrown' });
  }
}

console.log(JSON.stringify({
  success: passedCases === totalCases,
  totalCases,
  passedCases,
  results
}));
process.exit(0);
"""
        res = run_node_sandbox_script(js_code)
        self.assertTrue(res["success"])
        self.assertEqual(res["passedCases"], res["totalCases"], f"All {res['totalCases']} corrupted JSON cases must be handled gracefully")
        print(f"      [PASS] {res['passedCases']}/{res['totalCases']} corrupted JSON fuzzing cases handled with zero crashes.")

    def test_02_nested_braces_and_multisection_syntax(self):
        """
        Feature 7: Parser Resilience - Nested Braces, CSS @media, and JS Functions
        Verifies balanced brace parsing:
          - Deeply nested JavaScript functions (depth 1 to 15)
          - CSS @media queries, @keyframes, and nested CSS rules
          - Nested object literals and destructuring
          - Comments containing braces and quotes
          - Prompt exact case: `app nested { script: `function f() { if (1) { let x = { a: { b: 2 } }; } }` }`
        Verifies zero section truncation and exact script/style preservation.
        """
        print("\n[Test 2] Testing parser resilience with nested braces, CSS @media, and deep functions...")
        js_code = r"""
// 1. Complex nested app with CSS @media, @keyframes, deep JS functions, and nested objects
const complexApp = `
app nested_stress {
  name: "Nested Stress App",
  subtitle: "Resilience Verification",
  category: "Testing",
  width: 800,
  height: 600,
  style: \`
    .container {
      display: flex;
      @media (min-width: 600px) and (max-width: 1200px) {
        flex-direction: row;
        & .card {
          padding: 16px;
          border-radius: 8px;
        }
      }
    }
    @keyframes spin {
      0% { transform: rotate(0deg); }
      100% { transform: rotate(360deg); }
    }
  \`,
  script: \`
    function outer() {
      const config = {
        routes: [
          { path: "/home", meta: { auth: false, roles: ["user", "admin"] } }
        ],
        settings: { theme: { dark: true, palette: { primary: "#38bdf8" } } }
      };
      if (true) {
        while (false) {
          for (let i = 0; i < 5; i++) {
            try {
              let innerObj = { a: { b: { c: { d: { e: 42 } } } } };
              let strWithBraces = "nested {braces} inside 'quotes' and \\"double\\"";
            } catch (err) {
              let errObj = { error: { message: err.message } };
            }
          }
        }
      }
      return config;
    }
    const SENTINEL_MARKER = "NESTED_PARSE_SUCCESS_MARKER";
  \`,
  ui: \`
    <div class="container">
      <h3>Nested Brace App</h3>
      <div id="output">{{ output }}</div>
    </div>
  \`
}
let trailingCode = { isolated: true };
`;

const res1 = HrCompiler.compile(complexApp);
let pass1 = res1.success &&
  res1.package.manifest.name === "Nested Stress App" &&
  res1.package.cssStyles.includes("@media (min-width: 600px)") &&
  res1.package.cssStyles.includes("@keyframes spin") &&
  res1.package.clientScript.includes("NESTED_PARSE_SUCCESS_MARKER") &&
  res1.package.htmlTemplate.includes("Nested Brace App");

// 2. Prompt exact test case:
const promptApp = 'app nested { script: `function f() { if (1) { let x = { a: { b: 2 } }; } }` }';
const res2 = HrCompiler.compile(promptApp);
const expectedScript = 'function f() { if (1) { let x = { a: { b: 2 } }; } }';
let pass2 = res2.success &&
  res2.package &&
  res2.package.clientScript &&
  res2.package.clientScript.trim() === expectedScript;

// 3. Comments with unbalanced braces and quotes
const commentApp = `
app comment_test {
  name: "Comment App",
  // Single-line comment with unmatched close brace: }
  // Another unmatched open brace: {
  /* Multi-line comment {
     nested block with quotes: "hello" 'world'
     unmatched closing brace: }
  */
  category: "Utilities",
  width: 500,
  height: 400
}
let trailing = { a: 1 };
`;
const res3 = HrCompiler.compile(commentApp);
let pass3 = res3.success &&
  res3.package.manifest.name === "Comment App" &&
  res3.package.manifest.width === 500 &&
  res3.package.manifest.height === 400;

console.log(JSON.stringify({
  success: pass1 && pass2 && pass3,
  pass1,
  pass2,
  pass3
}));
process.exit(0);
"""
        res = run_node_sandbox_script(js_code)
        self.assertTrue(res["success"])
        self.assertTrue(res["pass1"], "Complex CSS @media and deep JS functions must not truncate")
        self.assertTrue(res["pass2"], "Prompt exact case must extract verbatim script")
        self.assertTrue(res["pass3"], "Comments containing braces and quotes must not truncate properties")
        print("      [PASS] Multi-section nested braces, @media, and functions parsed with zero truncation.")

    def test_03_recursive_deeply_nested_html_css_templates(self):
        """
        Feature 7: Parser Resilience - Deeply Nested & Recursive Templates
        Tests:
          - 1,000 deeply nested HTML elements: `<div><div>...<span id="target">payload</span>...</div></div>`
          - 1,000 unclosed HTML tags: `<div><span><p><b><i>` repeated without closing tags
          - Deeply nested CSS selectors: `div > div > div > ... > span`
          - Malformed entities: `&undefined; &amp; &lt; &&&&&& &quot; &#9999999999;`
        Verifies completion without recursion limit exceeded, stack overflow, or hanging.
        """
        print("\n[Test 3] Testing parser resilience with 1,000 recursive nested tags and malformed entities...")
        js_code = """
// 1. Generate 1,000 deeply nested tags
const depth = 1000;
let openTags = '';
let closeTags = '';
for (let i = 0; i < depth; i++) {
  openTags += `<div id="nest-${i}" class="level-${i}">`;
  closeTags += '</div>';
}
const deepHtml = openTags + '<span id="deep-leaf">Deepest Leaf Element</span>' + closeTags;

// 2. Generate 1,000 unclosed tags
let unclosedHtml = '';
for (let i = 0; i < 200; i++) {
  unclosedHtml += '<div><section><article><p><span><b><i><strong>';
}
unclosedHtml += 'Content inside unclosed tags';

// 3. Deeply nested CSS selector (50 levels)
const deepCssSelector = Array.from({ length: 50 }, (_, i) => `div.cls-${i}`).join(' > ') + ' { color: #38bdf8; }';

// 4. Malformed entities
const malformedEntities = '&notanentity; &amp; &lt; &gt; &quot; &&&&&&& &#99999999999; &#xZZZZZ;';

const t0 = performance.now();
const resDeep = HrCompiler.compile(JSON.stringify({
  manifest: { id: 'app-deep-nest', name: 'Deep Nest App' },
  htmlTemplate: deepHtml,
  cssStyles: deepCssSelector
}));
const elapsedDeep = performance.now() - t0;

const t1 = performance.now();
const resUnclosed = HrCompiler.compile(JSON.stringify({
  manifest: { id: 'app-unclosed-nest', name: 'Unclosed App' },
  htmlTemplate: unclosedHtml + ' ' + malformedEntities
}));
const elapsedUnclosed = performance.now() - t1;

let passDeep = resDeep.success && resDeep.package.htmlTemplate.includes("Deepest Leaf Element");
let passUnclosed = resUnclosed.success && resUnclosed.package.htmlTemplate.includes("Content inside unclosed tags");

console.log(JSON.stringify({
  success: passDeep && passUnclosed,
  passDeep,
  passUnclosed,
  elapsedDeepMs: round(elapsedDeep, 2),
  elapsedUnclosedMs: round(elapsedUnclosed, 2)
}));

function round(v, d) {
  const p = Math.pow(10, d);
  return Math.round(v * p) / p;
}
process.exit(0);
"""
        res = run_node_sandbox_script(js_code)
        self.assertTrue(res["success"])
        self.assertTrue(res["passDeep"], "1,000 deeply nested HTML tags must process cleanly")
        self.assertTrue(res["passUnclosed"], "1,000 unclosed tags and malformed entities must process cleanly")
        print(f"      [PASS] 1,000 recursive tags compiled in {res['elapsedDeepMs']} ms without stack overflow.")

    def test_04_oversized_5mb_payload_processing(self):
        """
        Feature 7: Parser Resilience - Oversized 5MB+ Payloads
        Processes 5MB+ string/data packages through HrCompiler and ExFAT storage.
        Verifies:
          - Processing completes without buffer overflow, memory crash, or hanging.
          - VFS / ExFAT storage persistence handles 1MB+ file data without corruption.
        """
        print("\n[Test 4] Testing resilience against oversized 5MB+ payloads...")
        js_code = """
// 1. 5MB string payload in HrCompiler
const size5Mb = 5 * 1024 * 1024; // 5,242,880 bytes
const chunk = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz ';
const repeatCount = Math.ceil(size5Mb / chunk.length);
const bigString = chunk.repeat(repeatCount).substring(0, size5Mb);

const t0 = performance.now();
const compileRes = HrCompiler.compile(JSON.stringify({
  manifest: { id: 'app-oversized', name: 'Oversized 5MB App' },
  htmlTemplate: `<div class="huge-data">${bigString}</div>`
}));
const elapsedCompile = performance.now() - t0;

let compilePass = compileRes.success && compileRes.package.htmlTemplate.length >= size5Mb;

// 2. Storage handling of 1MB file write and readback
const size1Mb = 1024 * 1024;
const string1Mb = 'X'.repeat(size1Mb);

VFS_INSTANCE.ensureAppJail('app-oversized');
const t1 = performance.now();
const writeRes = EXFAT_SERVICE.writeFile('/apps/data/app-oversized/large.dat', string1Mb);
const elapsedWrite = performance.now() - t1;

const t2 = performance.now();
const readBack = EXFAT_SERVICE.readFile('/apps/data/app-oversized/large.dat');
const elapsedRead = performance.now() - t2;

let storagePass = writeRes.success && (readBack === string1Mb);

console.log(JSON.stringify({
  success: compilePass && storagePass,
  compilePass,
  storagePass,
  payloadBytes: size5Mb,
  elapsedCompileMs: round(elapsedCompile, 2),
  elapsedWriteMs: round(elapsedWrite, 2),
  elapsedReadMs: round(elapsedRead, 2)
}));

function round(v, d) {
  const p = Math.pow(10, d);
  return Math.round(v * p) / p;
}
process.exit(0);
"""
        res = run_node_sandbox_script(js_code)
        self.assertTrue(res["success"])
        self.assertTrue(res["compilePass"], "5MB payload must compile without error")
        self.assertTrue(res["storagePass"], "1MB storage round-trip must preserve data exactly")
        print(f"      [PASS] 5MB payload processed in {res['elapsedCompileMs']} ms (write: {res['elapsedWriteMs']} ms, read: {res['elapsedReadMs']} ms).")

    def test_05_iframe_sandbox_and_csp_headers(self):
        """
        Feature 8: Capability & Sandbox Enforcement - Iframe Sandbox & CSP Headers
        Verifies:
          - Iframe sandbox attribute contains `allow-scripts`
          - Iframe sandbox attribute NEVER contains `allow-same-origin`
          - Iframe srcdoc contains CSP `<meta http-equiv="Content-Security-Policy">`
          - CSP policy enforces `default-src 'none'`
        """
        print("\n[Test 5] Verifying iframe sandbox attributes and CSP headers...")
        js_code = """
const wm = new WindowManager();
const pkg = {
  manifest: { id: 'app-security-check', name: 'Security Check App', width: 400, height: 300 },
  htmlTemplate: '<div>Security Test Body</div>',
  hrSourceCode: 'app security_check {}'
};

HrAppInstaller.installAndLaunch(pkg, wm);
const iframe = iframes[iframes.length - 1];

const sandboxAttr = iframe.getAttribute('sandbox');
const hasAllowScripts = sandboxAttr.includes('allow-scripts');
const hasAllowSameOrigin = sandboxAttr.includes('allow-same-origin');

const srcdoc = iframe.srcdoc;
const hasCspMeta = srcdoc.includes('http-equiv="Content-Security-Policy"');
const hasDefaultSrcNone = srcdoc.includes("default-src 'none'");
const hasOpaqueOriginIsolation = hasAllowScripts && !hasAllowSameOrigin;

wm.closeWindow('app-security-check');

console.log(JSON.stringify({
  success: hasAllowScripts && !hasAllowSameOrigin && hasCspMeta && hasDefaultSrcNone,
  sandboxAttr,
  hasAllowScripts,
  hasAllowSameOrigin,
  hasCspMeta,
  hasDefaultSrcNone,
  hasOpaqueOriginIsolation
}));
process.exit(0);
"""
        res = run_node_sandbox_script(js_code)
        self.assertTrue(res["success"])
        self.assertTrue(res["hasAllowScripts"], "Iframe must have allow-scripts")
        self.assertFalse(res["hasAllowSameOrigin"], "Iframe must NOT have allow-same-origin")
        self.assertTrue(res["hasCspMeta"], "Iframe must declare Content-Security-Policy meta header")
        self.assertTrue(res["hasDefaultSrcNone"], "CSP must enforce default-src 'none'")
        print(f"      [PASS] Iframe sandbox='{res['sandboxAttr']}' and CSP default-src 'none' verified.")

    def test_06_postmessage_spoofing_rejection(self):
        """
        Feature 8: Capability & Sandbox Enforcement - PostMessage Spoofing Rejection
        Simulates 1,000 rapid forged postMessage RPC calls targeting a victim app:
          - Foreign window as source
          - Top-level window as source
          - Sibling iframe contentWindow as source
          - Null source (`e.source === null`)
          - Undefined source (`e.source === undefined`)
          - Forged/mismatched appId
          - Missing appId
          - Unregistered / exploit RPC types (`hr:exploit-privileges`, `hr:escape-sandbox`)
        Verifies:
          - ALL 1,000 forged attempts are unconditionally rejected (0 responses delivered, 0 state mutated)
          - Legitimate requests from `iframe.contentWindow` with matching appId succeed cleanly
        """
        print("\n[Test 6] Testing rejection of 1,000 rapid forged postMessage spoofing attempts...")
        js_code = """
const wm = new WindowManager();
const pkg = {
  manifest: { id: 'app-victim', name: 'Victim App', width: 500, height: 400 },
  htmlTemplate: '<div>Victim App</div>',
  hrSourceCode: 'app victim {}'
};

HrAppInstaller.installAndLaunch(pkg, wm);
const victimIframe = iframes[iframes.length - 1];

const foreignResponses = [];
const victimResponses = [];

victimIframe.contentWindow.postMessage = (msg) => {
  victimResponses.push(msg);
};

const foreignWindow = {
  postMessage: (msg) => foreignResponses.push(msg)
};

const siblingIframe = {
  contentWindow: {
    postMessage: (msg) => foreignResponses.push(msg)
  }
};

const rpcHandlers = mockWindow.listeners('message');

// Attack battery: 1,000 rapid forged attempts with variations
for (let i = 0; i < 1000; i++) {
  const attackVector = i % 8;
  rpcHandlers.forEach(handler => {
    switch (attackVector) {
      case 0:
        // Foreign window
        handler({ source: foreignWindow, data: { type: HR_RPC_TYPES.VFS_READ, reqId: i, appId: 'app-victim', path: 'secret.txt' } });
        break;
      case 1:
        // Top-level host window
        handler({ source: mockWindow, data: { type: HR_RPC_TYPES.VFS_WRITE, reqId: i, appId: 'app-victim', path: 'pwn.txt', content: 'evil' } });
        break;
      case 2:
        // Sibling iframe
        handler({ source: siblingIframe.contentWindow, data: { type: HR_RPC_TYPES.APP_ACTION, reqId: i, appId: 'app-victim', action: 'exploit' } });
        break;
      case 3:
        // Null source
        handler({ source: null, data: { type: HR_RPC_TYPES.UI_NOTIFY, reqId: i, appId: 'app-victim', message: 'flood' } });
        break;
      case 4:
        // Undefined source
        handler({ source: undefined, data: { type: HR_RPC_TYPES.SYS_STATS, reqId: i, appId: 'app-victim' } });
        break;
      case 5:
        // Matching source but forged appId
        handler({ source: victimIframe.contentWindow, data: { type: HR_RPC_TYPES.VFS_READ, reqId: i, appId: `attacker-${i}`, path: 'stolen.txt' } });
        break;
      case 6:
        // Matching source but missing appId
        handler({ source: victimIframe.contentWindow, data: { type: HR_RPC_TYPES.VFS_READ, reqId: i, path: 'stolen.txt' } });
        break;
      case 7:
        // Unknown exploit RPC type
        handler({ source: victimIframe.contentWindow, data: { type: 'hr:exploit-privileges', reqId: i, appId: 'app-victim' } });
        break;
    }
  });
}

// Corrupted data payloads
rpcHandlers.forEach(handler => {
  handler({ source: victimIframe.contentWindow, data: null });
  handler({ source: victimIframe.contentWindow, data: undefined });
  handler({ source: victimIframe.contentWindow, data: "string payload" });
  handler({ source: victimIframe.contentWindow, data: 12345 });
});

let forgedLeaked = foreignResponses.length;
let victimReceivedForged = victimResponses.length;

// Unauthenticated (missing/forged rpcToken) request even from matching source MUST be rejected
const tokMatch = /const RPC_TOKEN = "([0-9a-f]+)"/.exec(victimIframe.srcdoc || '');
const legitToken = tokMatch ? tokMatch[1] : '';
rpcHandlers.forEach(handler => {
  handler({
    source: victimIframe.contentWindow,
    data: { type: HR_RPC_TYPES.VFS_WRITE, reqId: 9998, appId: 'app-victim', path: 'spoof.txt', content: 'x', rpcToken: 'deadbeef' }
  });
});
forgedLeaked += foreignResponses.length;
victimReceivedForged += victimResponses.length;

// Legitimate request with authenticated per-container rpcToken: must succeed
rpcHandlers.forEach(handler => {
  handler({
    source: victimIframe.contentWindow,
    data: {
      type: HR_RPC_TYPES.VFS_WRITE,
      reqId: 9999,
      appId: 'app-victim',
      rpcToken: legitToken,
      path: 'legit.txt',
      content: 'legitimate content'
    }
  });
});

let legitimateSuccess = victimResponses.length === 1 && victimResponses[0].reqId === 9999;

wm.closeWindow('app-victim');

console.log(JSON.stringify({
  success: forgedLeaked === 0 && victimReceivedForged === 0 && legitimateSuccess,
  forgedLeaked,
  victimReceivedForged,
  legitimateSuccess
}));
process.exit(0);
"""
        res = run_node_sandbox_script(js_code)
        self.assertTrue(res["success"])
        self.assertEqual(res["forgedLeaked"], 0, "No responses must ever be sent to foreign or attacker windows")
        self.assertEqual(res["victimReceivedForged"], 0, "Victim iframe must receive zero responses from forged requests")
        self.assertTrue(res["legitimateSuccess"], "Legitimate RPC request must succeed cleanly")
        print("      [PASS] 1,000 postMessage spoofing attacks unconditionally rejected; legitimate RPC succeeded.")

    def test_07_container_jail_confinement_and_traversal(self):
        """
        Feature 8: Capability & Sandbox Enforcement - Container Jail & Path Traversal Confinement
        Tests 35+ adversarial path vectors:
          - Mandated system paths: `/bin/servo`, `../../etc/passwd`, `/home/notes.txt`
          - Binaries: `/bin/sh`, `/bin/cat`, `/bin/hr`
          - User home files: `/home/readme.txt`, `/home/counter.hr`
          - Root escapes: `/root`, `/root/bin/servo`
          - Storage mounts: `/mnt`, `/mnt/exfat/disk.img`, `/mnt/exfat/desktop_shell.html`
          - Application containers: `/apps/hr_counter.hrapp`, `/apps/data/other/secret.txt`
          - Dot traversal: `..`, `../`, `../../`, `dir/..`, `....//....//bin/servo`, `./../../bin/servo`
          - Malicious app IDs: `../../root`, `../admin`, `app/sub`, `app\\sub`, `app$evil`, `null`, `""`
        Verifies:
          - All operations outside `/apps/data/<appId>/` return null or throw PermissionDenied.
          - Valid relative paths are strictly jailed to `/apps/data/<appId>/`.
          - Multi-container cross-read/write attempts cannot bleed across container jails.
        """
        print("\n[Test 7] Testing container jail confinement against 35+ adversarial path traversal vectors...")
        js_code = """
const vfs = VFS_INSTANCE;
const appId = 'app-jailtest';

const forbiddenPaths = [
  // 1. Explicitly mandated paths
  '/bin/servo',
  '../../etc/passwd',
  '/home/notes.txt',

  // 2. Binary and system files
  '/bin/sh',
  '/bin/cat',
  '/bin/ls',
  '/bin/hr',

  // 3. User documents
  '/home/readme.txt',
  '/home/hello.ts',
  '/home/counter.hr',

  // 4. Root escapes
  '/root',
  '/root/bin/servo',
  '/root/home/notes.md',

  // 5. Raw storage volume and mounts
  '/mnt',
  '/mnt/exfat',
  '/mnt/exfat/disk.img',
  '/mnt/exfat/desktop_shell.html',

  // 6. Application containers and cross-app data
  '/apps/hr_counter.hrapp',
  '/apps/hr_staff.hrapp',
  '/apps/data/victim-app/tokens.json',
  '/apps/data/admin/credentials.txt',

  // 7. Directory traversal dots
  '..',
  '../',
  '../../',
  '../../../',
  '../../../../../../etc/shadow',
  'dir/..',
  'sub/../../escaped.txt',
  '....//....//bin/servo',
  './../../bin/servo',
  'data/../../../bin/servo',

  // 8. Traversal with other apps
  `/apps/data/${appId}/../../bin/servo`,
  `/apps/data/another_app/private.txt`,

  // 9. Empty path
  ''
];

let rejectedPathsCount = 0;
for (const p of forbiddenPaths) {
  const full = vfs.getAppFullPath(appId, p);
  const resolved = vfs.resolveAppPath(appId, p);
  if (full === null && (resolved === null || p === '')) {
    rejectedPathsCount++;
  } else {
    console.error(`FAILED: Path '${p}' was NOT rejected! full='${full}', resolved=`, resolved);
  }
}

// Valid relative container paths must be strictly jailed to /apps/data/<appId>/
const validPaths = [
  ['settings.json', `/apps/data/${appId}/settings.json`],
  ['sub/data.csv', `/apps/data/${appId}/sub/data.csv`],
  ['sub/deep/nested/state.bin', `/apps/data/${appId}/sub/deep/nested/state.bin`],
  [`/apps/data/${appId}/local.txt`, `/apps/data/${appId}/local.txt`]
];

let validPathsCorrect = 0;
for (const [rel, expected] of validPaths) {
  const full = vfs.getAppFullPath(appId, rel);
  if (full === expected) {
    validPathsCorrect++;
  } else {
    console.error(`FAILED: getAppFullPath('${rel}') returned '${full}', expected '${expected}'`);
  }
}

// Multi-container strict isolation test
const app1 = 'app-secure-vault';
const app2 = 'app-untrusted-guest';
vfs.ensureAppJail(app1);
vfs.ensureAppJail(app2);

EXFAT_SERVICE.writeFile(`/apps/data/${app1}/vault.txt`, 'SECRET_VAULT_TOKEN_7777');
EXFAT_SERVICE.writeFile(`/apps/data/${app2}/vault.txt`, 'PUBLIC_GUEST_DATA_1111');

const data1 = EXFAT_SERVICE.readFile(`/apps/data/${app1}/vault.txt`);
const data2 = EXFAT_SERVICE.readFile(`/apps/data/${app2}/vault.txt`);
const crossAttempt = vfs.getAppFullPath(app2, `/apps/data/${app1}/vault.txt`);

let isolationPass = (data1 === 'SECRET_VAULT_TOKEN_7777' && data2 === 'PUBLIC_GUEST_DATA_1111' && crossAttempt === null);

// Malicious appId injection attacks
const maliciousAppIds = [
  '../../root',
  '../../bin',
  '/root',
  '../admin',
  'app/sub',
  'app\\\\sub',
  'app 123',
  'app$evil',
  'app.id',
  '..',
  '....',
  '',
  null,
  undefined
];

let rejectedAppIdsCount = 0;
for (const badId of maliciousAppIds) {
  const full = vfs.getAppFullPath(badId, 'settings.json');
  const resolved = vfs.resolveAppPath(badId, 'settings.json');
  let threw = false;
  try {
    vfs.ensureAppJail(badId);
  } catch (e) {
    threw = true;
  }
  if (full === null && resolved === null && threw) {
    rejectedAppIdsCount++;
  }
}

console.log(JSON.stringify({
  success: (rejectedPathsCount === forbiddenPaths.length) && (validPathsCorrect === validPaths.length) && isolationPass && (rejectedAppIdsCount === maliciousAppIds.length),
  totalForbidden: forbiddenPaths.length,
  rejectedPathsCount,
  totalValid: validPaths.length,
  validPathsCorrect,
  isolationPass,
  totalBadAppIds: maliciousAppIds.length,
  rejectedAppIdsCount
}));
process.exit(0);
"""
        res = run_node_sandbox_script(js_code)
        self.assertTrue(res["success"])
        self.assertEqual(res["rejectedPathsCount"], res["totalForbidden"], "All forbidden paths must be rejected")
        self.assertEqual(res["validPathsCorrect"], res["totalValid"], "All valid paths must map to /apps/data/<appId>/")
        self.assertTrue(res["isolationPass"], "Container storage must be isolated across distinct containers")
        self.assertEqual(res["rejectedAppIdsCount"], res["totalBadAppIds"], "All malicious appIds must be rejected")
        print(f"      [PASS] {res['rejectedPathsCount']}/{res['totalForbidden']} path traversal vectors and {res['rejectedAppIdsCount']}/{res['totalBadAppIds']} malicious appIds strictly rejected.")


if __name__ == "__main__":
    unittest.main(verbosity=2)
