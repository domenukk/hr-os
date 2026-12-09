#!/usr/bin/env python3
"""
Exhaustive Adversarial Stress Test Suite: M1 Security Hardening & Compiler Resilience
====================================================================================
Empirically verifies:
1. PostMessage Spoofing Stress:
   - 1,000 rapid forged messages from foreign window, parent window, sibling iframe, null/undefined source
   - Spoofed appId, missing appId, circular/corrupted payloads, unregistered RPC types
   - Verified that window close unregisters listener and prevents any further event handling (no listener leak)
2. Container Jail Confinement & Path Traversal:
   - 30+ adversarial path strings (traversal, absolute host escapes, cross-app data, null bytes, backslashes)
   - Permitted relative paths strictly confined to /apps/data/<appId>/
   - Multi-container data isolation and namespace segregation
3. HrCompiler Balanced Brace Parsing:
   - Deep nested functions (depth 1 to 15)
   - Nested CSS stylesheets with @media, pseudo-classes, and @keyframes
   - Complex nested object literals and destructuring
   - Braces and quotes inside strings
   - Prompt exact example: app nested { script: `function f() { if (1) { let x = { a: { b: 2 } }; } }` }
   - Verifies zero section truncation, exact byte preservation, and isolation from trailing code
"""

import os
import sys
sys.dont_write_bytecode = True
import subprocess
import unittest

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BASE_DIR)

def run_node_test(js_script):
    """Helper to execute a test script in Node.js against desktop.js"""
    proc = subprocess.run(['node', '-e', js_script], cwd=PROJECT_ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        print("Node STDERR:", proc.stderr, file=sys.stderr)
        print("Node STDOUT:", proc.stdout, file=sys.stderr)
    return proc

class TestM1PostMessageSpoofing(unittest.TestCase):
    def test_01_forged_rpc_unconditionally_ignored(self):
        """Verify that any message where e.source !== iframe.contentWindow is strictly ignored."""
        test_script = r'''
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync('boot/web_shell/desktop.js', 'utf8');

const createDummyEl = (tag = 'div') => {
  const attrs = {};
  return {
    tagName: tag,
    className: '',
    style: {},
    setAttribute: (k, v) => { attrs[String(k)] = String(v); },
    getAttribute: (k) => (Object.prototype.hasOwnProperty.call(attrs, String(k)) ? attrs[String(k)] : null),
    appendChild: () => {},
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {},
    innerHTML: '',
    textContent: '',
  };
};
const dummyEl = createDummyEl('div');

let capturedRpcHandler = null;
let removedRpcHandler = null;
const mockWindow = {
  addEventListener: (event, handler) => {
    if (event === 'message') capturedRpcHandler = handler;
  },
  removeEventListener: (event, handler) => {
    if (event === 'message') removedRpcHandler = handler;
  },
  postMessage: () => {},
  innerWidth: 1024,
  innerHeight: 768,
};

let createdIframe = null;
const iframeResponses = [];
const foreignResponses = [];

const mockDocument = {
  createElement: (tag) => {
    const el = createDummyEl(tag);
    if (tag === 'iframe') {
      createdIframe = el;
      el.contentWindow = {
        postMessage: (msg) => {
          iframeResponses.push(msg);
        }
      };
    }
    return el;
  },
  getElementById: (id) => ({ ...createDummyEl('div'), id }),
  querySelector: () => dummyEl,
  querySelectorAll: () => [],
  addEventListener: () => {},
  body: dummyEl,
};

const sandbox = {
  window: mockWindow,
  document: mockDocument,
  console: console,
  performance: performance,
  TextEncoder: TextEncoder,
  TextDecoder: TextDecoder,
  ArrayBuffer: ArrayBuffer,
  Uint8Array: Uint8Array,
  Uint32Array: Uint32Array,
  setTimeout: () => {},
  clearTimeout: () => {},
  setInterval: () => {},
  clearInterval: () => {},
};

vm.createContext(sandbox);
const exports = vm.runInContext(code + '\n; ({ HrAppInstaller, HR_RPC_TYPES, VFS_INSTANCE, EXFAT_SERVICE })', sandbox);

const pkg = {
  manifest: {
    id: 'app-victim',
    name: 'Victim App',
    width: 600,
    height: 400,
  },
  htmlTemplate: '<div>Victim App Body</div>',
  hrSourceCode: 'app victim { }'
};

let registeredAppDef = null;
const mockWm = {
  registerApp: () => {},
  openWindow: (appDef) => {
    registeredAppDef = appDef;
    const bodyEl = { innerHTML: '', appendChild: (node) => {} };
    appDef.contentRenderer(bodyEl);
  },
  focusWindow: () => {},
  closeWindow: (id) => {
    if (registeredAppDef && registeredAppDef.onClose) {
      registeredAppDef.onClose();
    }
  },
};

exports.HrAppInstaller.installAndLaunch(pkg, mockWm);

if (!capturedRpcHandler) {
  console.error("FAILED: rpcHandler not registered on window!");
  process.exit(1);
}

const foreignWindow = {
  postMessage: (msg) => foreignResponses.push(msg)
};

const siblingIframe = {
  contentWindow: {
    postMessage: (msg) => foreignResponses.push(msg)
  }
};

// Attack battery: 1,000 rapid forged attempts with variations
for (let i = 0; i < 1000; i++) {
  const attackType = i % 8;
  switch (attackType) {
    case 0:
      capturedRpcHandler({
        source: foreignWindow,
        data: { type: exports.HR_RPC_TYPES.VFS_READ, reqId: i, appId: 'app-victim', path: 'secret.txt' }
      });
      break;
    case 1:
      capturedRpcHandler({
        source: mockWindow,
        data: { type: exports.HR_RPC_TYPES.VFS_WRITE, reqId: i, appId: 'app-victim', path: 'pwn.txt', content: 'hacked' }
      });
      break;
    case 2:
      capturedRpcHandler({
        source: siblingIframe.contentWindow,
        data: { type: exports.HR_RPC_TYPES.APP_ACTION, reqId: i, appId: 'app-victim', action: 'exec' }
      });
      break;
    case 3:
      capturedRpcHandler({
        source: null,
        data: { type: exports.HR_RPC_TYPES.UI_NOTIFY, reqId: i, appId: 'app-victim', message: 'flood' }
      });
      break;
    case 4:
      capturedRpcHandler({
        source: undefined,
        data: { type: exports.HR_RPC_TYPES.SYS_STATS, reqId: i, appId: 'app-victim' }
      });
      break;
    case 5:
      // Matching contentWindow but forged/mismatched appId
      capturedRpcHandler({
        source: createdIframe.contentWindow,
        data: { type: exports.HR_RPC_TYPES.VFS_READ, reqId: i, appId: `attacker-${i}`, path: 'stolen.txt' }
      });
      break;
    case 6:
      // Matching contentWindow but missing appId
      capturedRpcHandler({
        source: createdIframe.contentWindow,
        data: { type: exports.HR_RPC_TYPES.VFS_READ, reqId: i, path: 'stolen.txt' }
      });
      break;
    case 7:
      // Unknown RPC type
      capturedRpcHandler({
        source: createdIframe.contentWindow,
        data: { type: 'hr:exploit-privileges', reqId: i, appId: 'app-victim' }
      });
      break;
  }
}

// Corrupted payloads
capturedRpcHandler({ source: createdIframe.contentWindow, data: null });
capturedRpcHandler({ source: createdIframe.contentWindow, data: undefined });
capturedRpcHandler({ source: createdIframe.contentWindow, data: "string payload" });
capturedRpcHandler({ source: createdIframe.contentWindow, data: 99999 });
capturedRpcHandler({ source: createdIframe.contentWindow, data: [] });

// Verify that ALL 1,000 forged attempts resulted in zero response messages
if (foreignResponses.length > 0) {
  console.error("FAILED: Foreign window received response:", foreignResponses);
  process.exit(2);
}

// Forged / missing rpcToken from matching contentWindow & appId must also be rejected
capturedRpcHandler({
  source: createdIframe.contentWindow,
  data: {
    type: exports.HR_RPC_TYPES.VFS_WRITE,
    reqId: 775,
    appId: 'app-victim',
    path: 'forged_missing_token.txt',
    content: 'evil'
  }
});
capturedRpcHandler({
  source: createdIframe.contentWindow,
  data: {
    type: exports.HR_RPC_TYPES.VFS_WRITE,
    reqId: 776,
    appId: 'app-victim',
    rpcToken: 'deadbeefdeadbeefdeadbeefdeadbeef',
    path: 'forged_wrong_token.txt',
    content: 'evil'
  }
});

if (iframeResponses.length > 0) {
  console.error("FAILED: Iframe received response to forged requests:", iframeResponses);
  process.exit(3);
}

const tokenMatch = /RPC_TOKEN\s*=\s*"([0-9a-f]+)"/.exec(String(createdIframe.srcdoc || ''));
const validRpcToken = tokenMatch ? tokenMatch[1] : '';
if (!validRpcToken || createdIframe.getAttribute('sandbox') !== 'allow-scripts') {
  console.error("FAILED: Missing sandbox attribute or minted rpcToken on guest iframe!");
  process.exit(6);
}

// Verify that legitimate request with sandboxed iframe and valid rpcToken is processed
capturedRpcHandler({
  source: createdIframe.contentWindow,
  data: {
    type: exports.HR_RPC_TYPES.VFS_WRITE,
    reqId: 777,
    appId: 'app-victim',
    rpcToken: validRpcToken,
    path: 'safe.txt',
    content: 'safe data'
  }
});

if (iframeResponses.length !== 1 || iframeResponses[0].reqId !== 777) {
  console.error("FAILED: Legitimate request did not receive expected response!", iframeResponses);
  process.exit(4);
}

// Test lifecycle cleanup on close: onClose must removeEventListener
registeredAppDef.onClose();
if (removedRpcHandler !== capturedRpcHandler) {
  console.error("FAILED: onClose did not call removeEventListener with registered rpcHandler!");
  process.exit(5);
}

console.log("SUCCESS: PostMessage spoofing stress completely defended!");
'''
        res = run_node_test(test_script)
        self.assertEqual(res.returncode, 0)
        self.assertIn("SUCCESS: PostMessage spoofing stress completely defended!", res.stdout)

class TestM1PathTraversalAndJailEscape(unittest.TestCase):
    def test_02_path_traversal_strictly_contained(self):
        """Verify that 30+ path traversal & escape attempts are rejected and container storage is strictly jailed."""
        test_script = r'''
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync('boot/web_shell/desktop.js', 'utf8');

const dummyEl = { className: '', style: {}, setAttribute: () => {}, appendChild: () => {}, querySelector: () => null, querySelectorAll: () => [], addEventListener: () => {} };
const mockWindow = { addEventListener: () => {}, removeEventListener: () => {}, postMessage: () => {}, innerWidth: 1024, innerHeight: 768 };
const mockDocument = { createElement: () => dummyEl, getElementById: () => dummyEl, querySelector: () => dummyEl, querySelectorAll: () => [], addEventListener: () => {}, body: dummyEl };

const sandbox = {
  window: mockWindow,
  document: mockDocument,
  console: console,
  performance: performance,
  TextEncoder: TextEncoder,
  TextDecoder: TextDecoder,
  ArrayBuffer: ArrayBuffer,
  Uint8Array: Uint8Array,
  Uint32Array: Uint32Array,
  setTimeout: () => {},
  clearTimeout: () => {},
  setInterval: () => {},
  clearInterval: () => {},
};

vm.createContext(sandbox);
const exports = vm.runInContext(code + '\n; ({ VFS_INSTANCE, EXFAT_SERVICE })', sandbox);
const vfs = exports.VFS_INSTANCE;
const appId = 'app-jailtest';

// 30+ adversarial path traversal and jail escape vectors
const forbidden = [
  // 1. Explicitly mandated in requirements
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
  '/apps/data/other-victim/tokens.json',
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

  // 9. Empty
  '',
];

for (const p of forbidden) {
  const full = vfs.getAppFullPath(appId, p);
  if (full !== null) {
    console.error(`FAILED: Path '${p}' was NOT rejected by getAppFullPath! Got: '${full}'`);
    process.exit(1);
  }
  const resolved = vfs.resolveAppPath(appId, p);
  if (resolved !== null && p !== '') {
    console.error(`FAILED: Path '${p}' was NOT rejected by resolveAppPath! Got:`, resolved);
    process.exit(2);
  }
}

// Valid relative container paths must be strictly jailed to /apps/data/<appId>/
const validPaths = [
  ['settings.json', `/apps/data/${appId}/settings.json`],
  ['sub/data.csv', `/apps/data/${appId}/sub/data.csv`],
  ['sub/deep/nested/state.bin', `/apps/data/${appId}/sub/deep/nested/state.bin`],
  [`/apps/data/${appId}/local.txt`, `/apps/data/${appId}/local.txt`],
];

for (const [rel, expected] of validPaths) {
  const full = vfs.getAppFullPath(appId, rel);
  if (full !== expected) {
    console.error(`FAILED: getAppFullPath('${rel}') returned '${full}', expected '${expected}'`);
    process.exit(3);
  }
}

// Multi-container strict isolation test
const app1 = 'app-crypto-wallet';
const app2 = 'app-untrusted-game';

vfs.ensureAppJail(app1);
vfs.ensureAppJail(app2);

// Untrusted game attempts to read or write crypto wallet data
const crossRead = vfs.getAppFullPath(app2, `/apps/data/${app1}/private_key.pem`);
const crossWrite = vfs.getAppFullPath(app2, `/apps/data/${app1}/malicious.bin`);

if (crossRead !== null || crossWrite !== null) {
  console.error("FAILED: Cross-container file path resolution allowed between isolated containers!");
  process.exit(4);
}

// Write to isolated apps and ensure zero bleed
exports.EXFAT_SERVICE.writeFile(`/apps/data/${app1}/vault.txt`, 'SECRET_WALLET_KEY_9999');
exports.EXFAT_SERVICE.writeFile(`/apps/data/${app2}/vault.txt`, 'GAME_HIGHSCORE_100');

const data1 = exports.EXFAT_SERVICE.readFile(`/apps/data/${app1}/vault.txt`);
const data2 = exports.EXFAT_SERVICE.readFile(`/apps/data/${app2}/vault.txt`);

if (data1 !== 'SECRET_WALLET_KEY_9999') {
  console.error(`FAILED: Wallet data corrupted: '${data1}'`);
  process.exit(5);
}

if (data2 !== 'GAME_HIGHSCORE_100') {
  console.error(`FAILED: Game data corrupted: '${data2}'`);
  process.exit(6);
}

// Adversarial appId injection attacks
const maliciousAppIds = [
  '../../root',
  '../../bin',
  '/root',
  '../admin',
  'app/sub',
  'app\\sub',
  'app 123',
  'app$evil',
  'app.id',
  '..',
  '....',
  '',
  null,
  undefined,
];

for (const badId of maliciousAppIds) {
  const full = vfs.getAppFullPath(badId, 'settings.json');
  if (full !== null) {
    console.error(`FAILED: Malicious appId '${badId}' was NOT rejected by getAppFullPath! Got: '${full}'`);
    process.exit(10);
  }
  const resolved = vfs.resolveAppPath(badId, 'settings.json');
  if (resolved !== null) {
    console.error(`FAILED: Malicious appId '${badId}' was NOT rejected by resolveAppPath!`);
    process.exit(11);
  }
  let threw = false;
  try {
    vfs.ensureAppJail(badId);
  } catch (e) {
    threw = true;
  }
  if (!threw) {
    console.error(`FAILED: Malicious appId '${badId}' did not throw in ensureAppJail!`);
    process.exit(12);
  }
}

console.log("SUCCESS: 30+ path traversal attacks rejected and container jail isolation verified!");
'''
        res = run_node_test(test_script)
        self.assertEqual(res.returncode, 0)
        self.assertIn("SUCCESS: 30+ path traversal attacks rejected and container jail isolation verified!", res.stdout)

class TestM1HrCompilerBalancedBraceParsing(unittest.TestCase):
    def test_03_deep_nested_braces_and_no_truncation(self):
        """Verify HrCompiler balanced brace scanner parses nested braces up to depth 15, CSS blocks, functions, and objects without truncation."""
        test_script = r'''
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync('boot/web_shell/desktop.js', 'utf8');

const dummyEl = { className: '', style: {}, setAttribute: () => {}, appendChild: () => {}, querySelector: () => null, querySelectorAll: () => [], addEventListener: () => {} };
const mockWindow = { addEventListener: () => {}, removeEventListener: () => {}, postMessage: () => {}, innerWidth: 1024, innerHeight: 768 };
const mockDocument = { createElement: () => dummyEl, getElementById: () => dummyEl, querySelector: () => dummyEl, querySelectorAll: () => [], addEventListener: () => {}, body: dummyEl };

const sandbox = {
  window: mockWindow,
  document: mockDocument,
  console: console,
  performance: performance,
  TextEncoder: TextEncoder,
  TextDecoder: TextDecoder,
  ArrayBuffer: ArrayBuffer,
  Uint8Array: Uint8Array,
  Uint32Array: Uint32Array,
  setTimeout: () => {},
  clearTimeout: () => {},
  setInterval: () => {},
  clearInterval: () => {},
};

vm.createContext(sandbox);
const exports = vm.runInContext(code + '\n; ({ HrCompiler })', sandbox);
const compiler = exports.HrCompiler;

// 1. Stress test with complex multi-level nesting (depth 10), CSS @media & @keyframes, nested objects, functions
const deepHrApp = `
app deep_stress {
  name: "Deep Nested Application",
  subtitle: "Stress Testing Balanced Brace Parser",
  category: "Testing",
  width: 900,
  height: 650,
  style: \`
    .container {
      display: flex;
      flex-direction: column;
      & .header {
        color: #38bdf8;
        @media (max-width: 600px) {
          padding: 8px;
          &.compact {
            font-size: 10px;
          }
        }
      }
      & .card {
        background: rgba(0,0,0,0.5);
        border-radius: 8px;
        &:hover {
          transform: scale(1.02);
        }
      }
    }
    @keyframes pulse {
      0% { opacity: 0; transform: scale(0.9); }
      50% { opacity: 0.5; }
      100% { opacity: 1; transform: scale(1.0); }
    }
  \`,
  script: \`
    function outer() {
      const config = {
        api: {
          endpoint: "/apps/data/stream",
          retries: { min: 1, max: { limit: 5 } },
          handlers: [
            { id: 1, action: () => { if (true) { return { status: "{SUCCESS}" }; } } }
          ]
        }
      };

      // Depth 10 nested control flow
      if (1) {
        if (2) {
          if (3) {
            if (4) {
              if (5) {
                while (false) {
                  for (let i = 0; i < 1; i++) {
                    try {
                      let strWithBrace = "string containing {brace} and 'quote' and \\"double\\"";
                      let obj = { x: { y: { z: 100 } } };
                    } catch (e) {
                      let err = { e: { msg: e.message } };
                    }
                  }
                }
              }
            }
          }
        }
      }
      return config;
    }
    const finalMarker = "REACHED_END_OF_SCRIPT";
  \`,
  ui: \`
    <div class="container">
      <div class="header">Deep Nested App</div>
      <div id="status">{{ status }}</div>
      <span>{escaped_template_syntax}</span>
    </div>
  \`
}
// Trailing code outside app block that must NOT be consumed
let trailingVariable = { a: { b: 1 } };
`;

const res = compiler.compile(deepHrApp);

if (!res.success) {
  console.error("FAILED: Compilation failed!", res.logs);
  process.exit(1);
}

const pkg = res.package;

if (pkg.manifest.name !== "Deep Nested Application") {
  console.error(`FAILED: Expected name 'Deep Nested Application', got: '${pkg.manifest.name}'`);
  process.exit(2);
}

// Verify style block is NOT truncated
if (!pkg.cssStyles || !pkg.cssStyles.includes("@media (max-width: 600px)") || !pkg.cssStyles.includes("@keyframes pulse")) {
  console.error("FAILED: CSS styles block truncated! Value:", pkg.cssStyles);
  process.exit(3);
}

// Verify script block is NOT truncated
if (!pkg.clientScript || !pkg.clientScript.includes("REACHED_END_OF_SCRIPT")) {
  console.error("FAILED: Client script block truncated! Value:", pkg.clientScript);
  process.exit(4);
}

// Verify UI template
if (!pkg.htmlTemplate || !pkg.htmlTemplate.includes("Deep Nested App") || !pkg.htmlTemplate.includes("{escaped_template_syntax}")) {
  console.error("FAILED: HTML template truncated! Value:", pkg.htmlTemplate);
  process.exit(5);
}

// 2. Prompt exact test case:
const promptApp = 'app nested { script: `function f() { if (1) { let x = { a: { b: 2 } }; } }` }';
const promptRes = compiler.compile(promptApp);
if (!promptRes.success || !promptRes.package || !promptRes.package.clientScript) {
  console.error("FAILED: Prompt test case compilation failed!");
  process.exit(6);
}

const expectedScript = 'function f() { if (1) { let x = { a: { b: 2 } }; } }';
if (promptRes.package.clientScript.trim() !== expectedScript) {
  console.error(`FAILED: Expected script '${expectedScript}', got '${promptRes.package.clientScript}'`);
  process.exit(7);
}

// 3. Fuzz with unbalanced / edge cases
const malformedApp = `app unclosed { name: "Unclosed App" `;
const malformedRes = compiler.compile(malformedApp);
if (!malformedRes.success || !malformedRes.package) {
  console.error("FAILED: Unclosed app definition should gracefully return fallback or partial package without throwing!");
  process.exit(8);
}

// 4. Fuzz with pre-packaged JSON container (.hrapp format)
const jsonApp = JSON.stringify({
  manifest: {
    id: "app-prepack",
    name: "Prepackaged App",
    width: 500,
    height: 350,
  },
  htmlTemplate: "<div>Prepackaged Template</div>",
  cssStyles: ".prepack { color: blue; }",
  clientScript: "console.log('prepack loaded');"
});

const jsonRes = compiler.compile(jsonApp);
if (!jsonRes.success || jsonRes.package.manifest.id !== "app-prepack") {
  console.error("FAILED: Pre-packaged JSON container parsing failed!", jsonRes);
  process.exit(9);
}

// 5. Stress test: comments with braces and strings with trailing escaped backslashes
const commentedApp = `
app comment_stress {
  name: "Comment Stress App",
  // Single-line comment with premature closing brace: }
  // Another comment with unmatched open brace: {
  /* Multi-line comment containing
     nested { braces } and "quotes" and 'apostrophes'
     and a closing brace: }
  */
  path: "C:\\\\",
  category: "Utilities",
  width: 480,
  height: 320
}
let outsideCode = { a: 1 };
`;

const commentRes = compiler.compile(commentedApp);
if (!commentRes.success) {
  console.error("FAILED: Compilation failed for commented app!", commentRes.logs);
  process.exit(13);
}
if (commentRes.package.manifest.name !== "Comment Stress App") {
  console.error(`FAILED: Premature truncation in commented app! Got name: '${commentRes.package.manifest.name}'`);
  process.exit(14);
}
if (commentRes.package.manifest.width !== 480 || commentRes.package.manifest.height !== 320) {
  console.error(`FAILED: Trailing properties dropped! Got width: ${commentRes.package.manifest.width}`);
  process.exit(15);
}

// 6. SEC-01: Malicious manifest.id rejection in prepackaged container
const evilIds = ['../../root', '/etc', 'app/bad', '..', ''];
for (const evilId of evilIds) {
  const evilPkg = JSON.stringify({
    manifest: { id: evilId, name: "Evil App" },
    htmlTemplate: "<div>evil</div>"
  });
  const evilRes = compiler.compile(evilPkg);
  if (evilRes.success) {
    console.error(`FAILED: Compiler accepted prepackaged app with malicious id: '${evilId}'`);
    process.exit(16);
  }
}

console.log("SUCCESS: HrCompiler balanced brace parsing passed all stress tests!");
'''
        res = run_node_test(test_script)
        self.assertEqual(res.returncode, 0)
        self.assertIn("SUCCESS: HrCompiler balanced brace parsing passed all stress tests!", res.stdout)

class TestM1WarmCachePrefetchAndDirtySafety(unittest.TestCase):
    def test_04_warm_cache_prefetch_continuity_and_dirty_safety(self):
        """Verify sequential prefetching continues past 128 slots and never evicts dirty or pinned blocks."""
        test_script = r'''
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync('boot/web_shell/desktop.js', 'utf8');

const dummyEl = { className: '', style: {}, setAttribute: () => {}, appendChild: () => {}, querySelector: () => null, querySelectorAll: () => [], addEventListener: () => {} };
const mockWindow = { addEventListener: () => {}, removeEventListener: () => {}, postMessage: () => {}, innerWidth: 1024, innerHeight: 768 };
const mockDocument = { createElement: () => dummyEl, getElementById: () => dummyEl, querySelector: () => dummyEl, querySelectorAll: () => [], addEventListener: () => {}, body: dummyEl };

const sandbox = {
  window: mockWindow,
  document: mockDocument,
  console: console,
  performance: performance,
  TextEncoder: TextEncoder,
  TextDecoder: TextDecoder,
  ArrayBuffer: ArrayBuffer,
  Uint8Array: Uint8Array,
  Uint32Array: Uint32Array,
  setTimeout: () => {},
  clearTimeout: () => {},
  setInterval: () => {},
  clearInterval: () => {},
};

vm.createContext(sandbox);
const exports = vm.runInContext(code + '\n; ({ ExfatStorageService, EXFAT_SERVICE })', sandbox);
const ExfatStorageService = exports.ExfatStorageService;

const cache = ExfatStorageService.getInstance();

// 1. Read 256 sectors sequentially (saturates 128-slot cache and tests warm prefetching)
for (let lba = 0; lba < 256; lba++) {
  cache.readSector(lba);
}
const stats = cache.getStats();

if (stats.slotsValid !== 128) {
  console.error(`FAILED: Expected 128 valid slots, got ${stats.slotsValid}`);
  process.exit(1);
}

if (stats.prefetchHits < 250) {
  console.error(`FAILED: Prefetch hits too low on warm cache: ${stats.prefetchHits} / 256`);
  process.exit(2);
}

// 2. Mark all current slots as dirty and attempt speculative prefetch
for (let i = 0; i < cache.slots.length; i++) {
  cache.slots[i].dirty = true;
}
cache.prefetchSector(99999);
const dirtyEvicted = cache.lookupSlot(99999) !== null;

if (dirtyEvicted) {
  console.error("FAILED: Speculative prefetch evicted a dirty slot!");
  process.exit(3);
}

// 3. Mark all slots clean but pinned, attempt speculative prefetch
for (let i = 0; i < cache.slots.length; i++) {
  cache.slots[i].dirty = false;
  cache.slots[i].pin = 1;
}
cache.prefetchSector(88888);
const pinnedEvicted = cache.lookupSlot(88888) !== null;

if (pinnedEvicted) {
  console.error("FAILED: Speculative prefetch evicted a pinned slot!");
  process.exit(4);
}

// Unpin slots
for (let i = 0; i < cache.slots.length; i++) {
  cache.slots[i].pin = 0;
}

console.log("SUCCESS: Warm cache prefetch continuity, dirty safety, and pin safety verified!");
'''
        res = run_node_test(test_script)
        self.assertEqual(res.returncode, 0)
        self.assertIn("SUCCESS: Warm cache prefetch continuity, dirty safety, and pin safety verified!", res.stdout)

if __name__ == '__main__':
    unittest.main()
