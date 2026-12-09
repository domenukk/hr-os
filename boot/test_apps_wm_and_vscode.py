#!/usr/bin/env python3
"""Headless-free regression suite for HR-OS Apps, Window Manager, CI/Hygiene & VS Code Extension.

Validates:
1. VS Code extension JSON configs: hr.code-snippets (zero unescaped $var or premature `}` inside
   `${N:...}`, exact keybinding sync with package.json), language-configuration.json (no `'` in
   autoClosingPairs), and syntaxes/hr.tmLanguage.json + boot/web_shell/core/hr_syntax.ts (100%
   coverage of all 50 `pub const KW_*` keywords parsed from src/lexer/token.rs SSOT, recursive
   `#block-comment`, and possessive-safe character literal pattern).
2. Fresh `/tmp` Web Shell TypeScript bundle executed in Node `vm`:
   - Calculator precedence (`-2^2 == -4`, `(-2)^2 == 4`), scientific notation (`1.5e2 + 5 == 155`,
     `1.5e-3`, `2e4`), parenthesized constants/unary/MR (`(1 + pi)`, `(1 + 9 sqrt)`, `(1 + MR)`),
     factorial validation (`5! == 120`, `0! == 1`, `(-1)!` / `2.5!` / `171!` error), and backspace
     on `"-5"` / `"-"` -> `"0."`.
   - Terminal quoted redirection/pipe handling (`echo "a > b"`, `echo 'x | y >> z'`), awaited
     multi-stage async pipelines (`wasi run` & `curl`), `cd` rejecting regular files and missing
     paths, HTML-escaped `neofetch`, `hr check` / `hr fmt` diagnostics, and Run dialog paths.
   - Weather dynamic EPA AQI categories & monotonic fetch generation counter.
   - Minesweeper `0s` best-time recording, persistence, and formatting.
   - Display Properties (`0` legacy wallpaper brand references, `#hros-bgr-swap` filter clearing on solid
     wallpapers, and `.hros-svg-warmer` staying hidden/offscreen).
   - Paint non-destructive Edit menu, strict `data:image/` validation, and input-safe Ctrl+Z/Y;
     WASM Runner i32 NaN/range diagnostic guard; Date/Time `1970..2100` clamping; Standby capture
     wake cleanup; Explorer focus-preserving `#ex-path` update.
   - Window Manager `viewportH - 30` snap geometry, right/bottom spawn & drag clamping,
     non-maximizable dialog immunity, Ctrl+W browser tab close, Alt+Tab wrap + Escape/blur
     dismiss, Ctrl+Click icon toggle, ClipboardManager cut/copy/paste, and Start Menu Cobalt themes.
3. Build & hygiene invariants: `build.py` CWD independence, zero `shell=True` in `boot/test_*.py`,
   no module-scope `os.makedirs` in `test_all_apps_live_qemu.py`, and zero Win32 `mspaint`/`mstsc`
   process binaries.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

BOOT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BOOT_DIR.parent
WEB_SHELL_DIR = BOOT_DIR / "web_shell"
HR_SYNTAX_TS_PATH = WEB_SHELL_DIR / "core" / "hr_syntax.ts"

for _p in (str(PROJECT_ROOT), str(BOOT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from boot.hr_lang_paths import resolve_hr_lang_root
from boot.web_shell import build as web_shell_build

HR_LANG_ROOT = resolve_hr_lang_root(PROJECT_ROOT)
VSCODE_DIR = HR_LANG_ROOT / "editors" / "vscode"
TOKEN_RS_PATH = HR_LANG_ROOT / "src" / "lexer" / "token.rs"

KW_CONST_RE = re.compile(r'^\s*pub\s+const\s+(KW_[A-Z0-9_]+)\s*:\s*&str\s*=\s*"([^"]+)"\s*;', re.MULTILINE)


def parse_canonical_hr_keywords() -> dict[str, str]:
    text = TOKEN_RS_PATH.read_text(encoding="utf-8")
    return {m.group(1): m.group(2) for m in KW_CONST_RE.finditer(text)}


def format_vscode_keybinding(raw_key: str) -> str:
    parts = [seg.strip() for seg in raw_key.split("+") if seg.strip()]
    label_map = {
        "ctrl": "Ctrl",
        "shift": "Shift",
        "alt": "Alt",
        "cmd": "Cmd",
        "meta": "Meta",
    }
    return "+".join(label_map.get(p.lower(), p.upper() if len(p) == 1 and p.isalpha() else p) for p in parts)


def audit_vscode_snippet_line(line: str) -> list[str]:
    """Validate VS Code TextMate snippet syntax for unescaped `$var` and unbalanced `${N:...}`."""
    issues: list[str] = []
    n = len(line)

    def scan_text(pos: int, stop_on_close_brace: bool) -> tuple[int, bool]:
        i = pos
        while i < n:
            ch = line[i]
            if ch == "\\":
                i += 2
                continue
            if stop_on_close_brace and ch == "}":
                return i + 1, True
            if ch == "$":
                if i + 1 >= n:
                    issues.append(f"trailing unescaped '$' in {line!r}")
                    return i + 1, False
                nxt = line[i + 1]
                if nxt.isdigit():
                    j = i + 1
                    while j < n and line[j].isdigit():
                        j += 1
                    if j < n and (line[j].isalpha() or line[j] == "_"):
                        issues.append(f"malformed tabstop followed by identifier at col {i} in {line!r}")
                    i = j
                    continue
                if nxt == "{":
                    j = i + 2
                    while j < n and line[j].isdigit():
                        j += 1
                    if j == i + 2:
                        issues.append(f"unescaped variable placeholder at col {i} in {line!r}")
                        i = j
                        continue
                    if j < n and line[j] == "}":
                        i = j + 1
                        continue
                    if j < n and line[j] == ":":
                        after_idx, closed = scan_text(j + 1, True)
                        if not closed:
                            issues.append(f"unclosed '${{N:...}}' placeholder starting at col {i} in {line!r}")
                            return after_idx, False
                        # Detect premature close caused by unescaped `}}` inside `{{...}}` HR-Lang string
                        inner = line[j + 1 : after_idx - 1]
                        escaped_closes = inner.count(r"\}")
                        unescaped_inner = re.sub(r"\\.", "", inner)
                        if "{{" in unescaped_inner and unescaped_inner.count("{") > (
                            unescaped_inner.count("}") + escaped_closes
                        ):
                            issues.append(
                                f"premature '}}' inside '${{N:...}}' placeholder at col {i} in {line!r}"
                            )
                        i = after_idx
                        continue
                    issues.append(f"unsupported placeholder syntax at col {i} in {line!r}")
                    i = j
                    continue
                issues.append(f"unescaped '$var' token at col {i} in {line!r}")
                i += 2
                continue
            i += 1
        return i, False

    scan_text(0, False)
    return issues


def resolve_tsc_command() -> list[str]:
    local_tsc = WEB_SHELL_DIR / "node_modules" / ".bin" / "tsc"
    if local_tsc.is_file():
        return [str(local_tsc)]
    sys_tsc = shutil.which("tsc")
    if sys_tsc:
        return [sys_tsc]
    return ["npx", "tsc"]


def compile_temp_webshell_bundle(tmp_dir: Path) -> Path:
    """Compile all modular Web Shell TypeScript sources into a fresh `/tmp` JS bundle without touching desktop.js."""
    chunks: list[str] = []
    for mod_path_str in web_shell_build.BUNDLE_FILES:
        mod_path = Path(mod_path_str)
        if mod_path.name == "desktop_shell.ts":
            continue
        txt = mod_path.read_text(encoding="utf-8")
        txt = re.sub(r"import\s+[\s\S]*?from\s+['\"][^'\"]+['\"];?\n?", "", txt)
        txt = re.sub(r"export\s*\{[^}]*\}\s*;?\n?", "", txt)
        txt = re.sub(r"declare\s+global\s*\{([\s\S]*?)\n\}", r"\1", txt)
        txt = re.sub(r"\bexport\s+", "", txt)
        chunks.append(f"\n// Module: {mod_path.name}\n{txt}")

    bundle_ts = tmp_dir / "webshell_test_bundle.ts"
    bundle_js = tmp_dir / "webshell_test_bundle.js"
    bundle_ts.write_text("".join(chunks), encoding="utf-8")

    esbuild_bin = WEB_SHELL_DIR / "node_modules" / ".bin" / "esbuild"
    sys_esbuild = str(esbuild_bin) if esbuild_bin.is_file() else shutil.which("esbuild")
    if sys_esbuild:
        cmd = [
            sys_esbuild,
            str(bundle_ts),
            "--loader=ts",
            "--target=es2020",
            f"--outfile={bundle_js}",
        ]
    else:
        cmd = [
            *resolve_tsc_command(),
            "--target",
            "ES2020",
            "--module",
            "None",
            "--lib",
            "DOM,ES2020",
            "--strict",
            "--noImplicitAny",
            "--removeComments",
            "--outFile",
            str(bundle_js),
            str(bundle_ts),
        ]
    res = subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise AssertionError(f"Failed to compile temp Web Shell bundle:\n{res.stderr}\n{res.stdout}")
    return bundle_js


class TestVsCodeExtensionAndGrammarParity(unittest.TestCase):
    def test_snippets_valid_json_no_unescaped_placeholders_and_synced_keybindings(self) -> None:
        snippets_path = VSCODE_DIR / "snippets" / "hr.code-snippets"
        pkg_path = VSCODE_DIR / "package.json"
        snippets = json.loads(snippets_path.read_text(encoding="utf-8"))
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))

        self.assertIsInstance(snippets, dict)
        self.assertGreaterEqual(len(snippets), 10)

        for name, spec in snippets.items():
            self.assertIn("prefix", spec, name)
            self.assertIn("body", spec, name)
            self.assertIn("description", spec, name)
            body = spec["body"]
            self.assertIsInstance(body, list, name)
            self.assertGreater(len(body), 0, name)
            for line in body:
                self.assertIsInstance(line, str, name)
                issues = audit_vscode_snippet_line(line)
                self.assertEqual(issues, [], f"Snippet {name!r} invalid: {issues}")

        keybindings = pkg.get("contributes", {}).get("keybindings", [])
        kb_by_cmd = {
            str(kb["command"]): format_vscode_keybinding(str(kb["key"]))
            for kb in keybindings
            if isinstance(kb, dict) and "command" in kb and "key" in kb
        }
        self.assertIn("hrLang.insertEqual", kb_by_cmd)
        self.assertIn("hrLang.insertNotEqual", kb_by_cmd)

        by_prefix = {str(spec["prefix"]): str(spec["description"]) for spec in snippets.values()}
        self.assertIn(kb_by_cmd["hrLang.insertEqual"], by_prefix["eq"])
        self.assertIn(kb_by_cmd["hrLang.insertNotEqual"], by_prefix["neq"])

    def test_language_configuration_excludes_single_quote_autoclosing(self) -> None:
        cfg_path = VSCODE_DIR / "language-configuration.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        pairs = cfg.get("autoClosingPairs", [])
        self.assertGreater(len(pairs), 0)
        for pair in pairs:
            if isinstance(pair, dict):
                self.assertNotEqual(pair.get("open"), "'")
                self.assertNotEqual(pair.get("close"), "'")
            elif isinstance(pair, list):
                self.assertNotIn("'", pair)
        for sur in cfg.get("surroundingPairs", []):
            self.assertNotIn("'", sur)

    def test_tmlanguage_and_webshell_syntax_cover_100_percent_of_50_lexer_keywords(self) -> None:
        kw_map = parse_canonical_hr_keywords()
        self.assertEqual(
            len(kw_map),
            50,
            f"Expected 50 KW_* constants in src/lexer/token.rs, found {len(kw_map)}: {sorted(kw_map)}",
        )
        canonical_keywords = set(kw_map.values())
        self.assertEqual(len(canonical_keywords), 50)

        grammar_path = VSCODE_DIR / "syntaxes" / "hr.tmLanguage.json"
        grammar = json.loads(grammar_path.read_text(encoding="utf-8"))
        repo = grammar["repository"]

        # Verify nested recursive #block-comment rule
        comments_includes = [p.get("include") for p in repo["comments"]["patterns"]]
        self.assertIn("#block-comment", comments_includes)
        block_comment = repo["block-comment"]
        self.assertEqual(block_comment["begin"], "~/~")
        self.assertEqual(block_comment["end"], r"~\\~")
        nested_includes = [p.get("include") for p in block_comment.get("patterns", [])]
        self.assertIn("#block-comment", nested_includes)

        # Verify possessive-safe character literal regex
        char_patterns = [re.compile(p["match"]) for p in repo["char-literals"]["patterns"]]
        self.assertEqual(len(char_patterns), 1)
        char_re = char_patterns[0]
        self.assertIsNone(char_re.search("where T's aura: Showable, Foo's Bar"))
        self.assertIsNotNone(char_re.search("jk c ~> 'a' >_<"))
        self.assertIsNotNone(char_re.search(r"jk nl ~> '\n' >_<"))
        self.assertIsNotNone(char_re.search(r"jk sq ~> '\'' >_<"))
        self.assertIsNotNone(char_re.search(r"jk uni ~> '\u{1F600}' >_<"))

        # Verify 100% of all 50 lexer keywords match tmLanguage keyword/type patterns
        compiled_kw_regexes: list[re.Pattern[str]] = []
        for section in ("keywords", "type-names"):
            for pat in repo[section]["patterns"]:
                if "match" in pat:
                    compiled_kw_regexes.append(re.compile(pat["match"]))
        missing_in_tmlanguage = sorted(
            kw for kw in canonical_keywords if not any(rx.fullmatch(kw) for rx in compiled_kw_regexes)
        )
        self.assertEqual(
            missing_in_tmlanguage,
            [],
            f"Keywords missing from editors/vscode/syntaxes/hr.tmLanguage.json: {missing_in_tmlanguage}",
        )

        # Verify 100% of all 50 lexer keywords exist in boot/web_shell/core/hr_syntax.ts HR_KEYWORDS
        syntax_ts = HR_SYNTAX_TS_PATH.read_text(encoding="utf-8")
        set_match = re.search(r"HR_KEYWORDS\s*=\s*new\s+Set\(\[([\s\S]*?)\]\)", syntax_ts)
        self.assertIsNotNone(set_match, "Could not locate HR_KEYWORDS Set in hr_syntax.ts")
        assert set_match is not None
        webshell_keywords = set(re.findall(r"'([^']+)'|\"([^\"]+)\"", set_match.group(1)))
        flat_ws_keywords = {a or b for a, b in webshell_keywords}
        missing_in_webshell = sorted(canonical_keywords - flat_ws_keywords)
        self.assertEqual(
            missing_in_webshell,
            [],
            f"Keywords missing from boot/web_shell/core/hr_syntax.ts: {missing_in_webshell}",
        )


class TestAppsAndWindowManagerNodeVm(unittest.TestCase):
    _tmp_dir: tempfile.TemporaryDirectory[str]
    _bundle_js: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_dir = tempfile.TemporaryDirectory(prefix="hros_test_apps_wm_")
        cls._bundle_js = compile_temp_webshell_bundle(Path(cls._tmp_dir.name))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp_dir.cleanup()

    def _run_node_probe(self, probe_js: str) -> dict[str, object]:
        harness = r"""
const fs = require('fs'), vm = require('vm'), crypto = require('crypto');
const [bundlePath, projectRoot, probeSrc] = process.argv.slice(1);
const code = fs.readFileSync(bundlePath, 'utf-8');
const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'source']);
const decodeEnt = (s) => String(s || '').replace(/&#(\d+);/g, (_m, n) => String.fromCharCode(+n))
  .replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const mkEvt = (type, props = {}) => ({
  type, bubbles: true, defaultPrevented: false, _stopped: false, _immediateStopped: false,
  preventDefault() { this.defaultPrevented = true; },
  stopPropagation() { this._stopped = true; },
  stopImmediatePropagation() { this._stopped = true; this._immediateStopped = true; },
  ...props,
});
const tokSel = (s) => s.trim().replace(/\s*>\s*/g, ' > ').split(/\s+/).filter(Boolean);
function matchSimple(el, raw) {
  if (!el || el.nodeType !== 1) return false;
  const attrs = [], classes = [];
  let idNeed = null;
  let s = raw.trim()
    .replace(/\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\]/g, (_m, k, v) => { attrs.push({ k, v }); return ''; })
    .replace(/#([a-zA-Z0-9_-]+)/g, (_m, id) => { idNeed = id; return ''; })
    .replace(/\.([a-zA-Z0-9_-]+)/g, (_m, c) => { classes.push(c); return ''; }).trim().toUpperCase();
  if ((s && s !== '*' && el.tagName !== s) || (idNeed && el.id !== idNeed)) return false;
  return classes.every(c => el.classList.contains(c)) &&
    attrs.every(a => el._attrs.has(a.k) && (a.v === undefined || el._attrs.get(a.k) === a.v));
}
function matchChain(el, parts, i, root) {
  if (!matchSimple(el, parts[i])) return false;
  if (i === 0) return true;
  if (parts[i - 1] === '>') return Boolean(el.parentElement && el.parentElement !== root?.parentElement && matchChain(el.parentElement, parts, i - 2, root));
  for (let c = el.parentElement; c; c = c.parentElement) {
    if (matchChain(c, parts, i - 1, root)) return true;
    if (c === root) break;
  }
  return false;
}
function parseHtmlInto(parent, html, doc) {
  parent.children = []; parent.childNodes = [];
  const stack = [parent], re = /<!--[\s\S]*?-->|<\/([a-zA-Z0-9-]+)\s*>|<([a-zA-Z0-9-]+)([^>]*?)(\/?)>|([^<]+)/g;
  let m;
  while ((m = re.exec(String(html || ''))) !== null) {
    const top = stack[stack.length - 1];
    if (m[1]) {
      const ct = m[1].toUpperCase();
      for (let i = stack.length - 1; i > 0; i--) if (stack[i].tagName === ct) { stack.length = i; break; }
    } else if (m[2]) {
      const el = doc.createElement(m[2].toUpperCase()), ar = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;
      let am;
      while ((am = ar.exec(m[3] || '')) !== null) el.setAttribute(am[1], decodeEnt(am[2] ?? am[3] ?? am[4] ?? ''));
      top.appendChild(el);
      if (!m[4] && !VOID_TAGS.has(el.tagName.toLowerCase())) stack.push(el);
    } else if (m[5]) top.appendChild(doc.createTextNode(decodeEnt(m[5])));
  }
}
class MockElement {
  constructor(tag, doc) {
    Object.assign(this, {
      nodeType: 1, tagName: String(tag || 'DIV').toUpperCase(), ownerDocument: doc, parentElement: null,
      parentNode: null, children: [], childNodes: [], _attrs: new Map(), dataset: {}, _rawHtml: '', _value: '',
      checked: false, selectionStart: 0, selectionEnd: 0, scrollTop: 0, scrollHeight: 100, clientHeight: 100,
      offsetWidth: 0, offsetHeight: 0, offsetLeft: 0, offsetTop: 0, title: '', _listeners: new Map(),
    });
    const set = new Set();
    this.classList = {
      _sync: (s) => { set.clear(); String(s || '').split(/\s+/).filter(Boolean).forEach(c => set.add(c)); },
      toString: () => [...set].join(' '), add: (...cs) => cs.forEach(c => c && set.add(c)),
      remove: (...cs) => cs.forEach(c => set.delete(c)), contains: (c) => set.has(c),
      toggle: (c, f) => { const on = f !== undefined ? !!f : !set.has(c); on ? set.add(c) : set.delete(c); return on; },
    };
    const st = { setProperty(k, v) { this[k] = String(v); }, getPropertyValue(k) { return this[k] || ''; } };
    Object.defineProperty(st, 'cssText', {
      get: () => Object.entries(st).filter(([k, v]) => typeof v === 'string' && k !== 'cssText')
        .map(([k, v]) => `${k.replace(/[A-Z]/g, x => '-' + x.toLowerCase())}:${v}`).join(';'),
      set: (raw) => {
        Object.keys(st).forEach(k => { if (typeof st[k] === 'string') delete st[k]; });
        String(raw || '').split(';').forEach(d => {
          const i = d.indexOf(':'); if (i <= 0) return;
          const p = d.slice(0, i).trim().replace(/-([a-z])/g, (_m, c) => c.toUpperCase());
          if (p) st[p] = d.slice(i + 1).trim();
        });
      },
    });
    this.style = st;
  }
  get id() { return this._attrs.get('id') || ''; } set id(v) { this.setAttribute('id', String(v)); }
  get className() { return this.classList.toString(); } set className(v) { this.setAttribute('class', String(v)); }
  get value() { return this._value; } set value(v) { this._value = String(v ?? ''); this.selectionStart = this.selectionEnd = this._value.length; }
  get innerHTML() { return this._rawHtml; } set innerHTML(v) { this._rawHtml = String(v ?? ''); parseHtmlInto(this, this._rawHtml, this.ownerDocument); }
  get textContent() { return this.childNodes.map(c => c.nodeType === 3 ? c.data : c.textContent).join(''); }
  set textContent(v) {
    const s = String(v ?? ''); this._rawHtml = s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    this.children = []; this.childNodes = s ? [{ nodeType: 3, data: s, parentNode: this }] : [];
    if (this.tagName === 'TEXTAREA') this._value = s;
  }
  setAttribute(k, v) {
    const sv = String(v); this._attrs.set(k, sv);
    if (k === 'class') this.classList._sync(sv); else if (k === 'style') this.style.cssText = sv;
    else if (k === 'value') this._value = sv; else if (k === 'checked') this.checked = true;
    else if (k === 'title') this.title = sv;
    else if (k.startsWith('data-')) this.dataset[k.slice(5).replace(/-([a-z])/g, (_m, c) => c.toUpperCase())] = sv;
  }
  getAttribute(k) { return k === 'class' ? this.className : k === 'style' ? this.style.cssText : (this._attrs.get(k) ?? null); }
  removeAttribute(k) { this._attrs.delete(k); }
  appendChild(n) {
    if (n.parentNode?.removeChild) n.parentNode.removeChild(n);
    n.parentNode = this; if (n.nodeType === 1) { n.parentElement = this; this.children.push(n); }
    this.childNodes.push(n); return n;
  }
  insertBefore(n, ref) {
    const i = this.children.indexOf(ref); if (i < 0) return this.appendChild(n);
    n.parentNode = n.parentElement = this; this.children.splice(i, 0, n); this.childNodes.splice(this.childNodes.indexOf(ref), 0, n); return n;
  }
  removeChild(n) { this.children = this.children.filter(c => c !== n); this.childNodes = this.childNodes.filter(c => c !== n); n.parentNode = n.parentElement = null; return n; }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  append(...ns) { ns.forEach(n => this.appendChild(n)); }
  get firstElementChild() { return this.children[0] || null; }
  contains(o) { for (let c = o; c; c = c.parentNode) if (c === this) return true; return false; }
  closest(sel) {
    const gs = String(sel).split(',').map(tokSel);
    for (let c = this; c?.nodeType === 1; c = c.parentElement) if (gs.some(g => g.length && matchChain(c, g, g.length - 1, null))) return c;
    return null;
  }
  querySelectorAll(sel) {
    const gs = String(sel || '').replace(/:scope\s*>/g, '>').split(',').map(s => s.trim()).filter(Boolean), out = [];
    const walk = (el) => el.children.forEach(ch => {
      if (gs.some(g => g.startsWith('>') ? (ch.parentElement === this && matchSimple(ch, g.slice(1))) : matchChain(ch, tokSel(g), tokSel(g).length - 1, this))) out.push(ch);
      walk(ch);
    });
    walk(this); return out;
  }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
  addEventListener(t, fn, o) { const cap = typeof o === 'boolean' ? o : !!o?.capture; (this._listeners.get(t) || this._listeners.set(t, []).get(t)).push({ fn, cap }); }
  removeEventListener(t, fn, o) { const cap = typeof o === 'boolean' ? o : !!o?.capture; this._listeners.set(t, (this._listeners.get(t) || []).filter(e => !(e.fn === fn && e.cap === cap))); }
  dispatchEvent(e) {
    e.target = e.target || this;
    for (const it of [...(this._listeners.get(e.type) || [])]) { it.fn.call(this, e); if (e._immediateStopped) break; }
    if (!e._immediateStopped && typeof this['on' + e.type] === 'function') this['on' + e.type].call(this, e);
    if (!e._stopped && this.parentElement) this.parentElement.dispatchEvent(e);
    return !e.defaultPrevented;
  }
  click(extra = {}) { const e = mkEvt('click', { button: 0, detail: 1, ...extra }); e.target = this; this.dispatchEvent(e); }
  focus() { this.ownerDocument.activeElement = this; }
  blur() { if (this.ownerDocument.activeElement === this) this.ownerDocument.activeElement = this.ownerDocument.body; }
  select() { this.selectionStart = 0; this.selectionEnd = this._value.length; }
  setSelectionRange(a, b) { this.selectionStart = a; this.selectionEnd = b; }
  getBoundingClientRect() {
    const l = +parseFloat(this.style.left || 0) || 0, t = +parseFloat(this.style.top || 0) || 0;
    const w = this.offsetWidth || +parseFloat(this.style.width || 100) || 100, h = this.offsetHeight || +parseFloat(this.style.height || 24) || 24;
    return { left: l, top: t, width: w, height: h, right: l + w, bottom: t + h };
  }
  getContext() {
    const self = this, mut = () => { self._drawOps = (self._drawOps || 0) + 1; }, noop = () => {};
    return { fillRect: mut, clearRect: mut, strokeRect: mut, drawImage: mut, putImageData: mut,
      beginPath: noop, moveTo: noop, lineTo: noop, arc: noop, ellipse: noop, quadraticCurveTo: noop, closePath: noop, fill: noop, stroke: noop, fillText: noop,
      getImageData: (_x, _y, w, h) => ({ width: w, height: h, data: new Uint8ClampedArray(w * h * 4) }) };
  }
  toDataURL() { return 'data:image/png;base64,iVBORw0KGgo='; }
}
const doc = {
  createElement: (t) => new MockElement(t, doc), createTextNode: (d) => ({ nodeType: 3, data: String(d), parentNode: null }),
  getElementById: (id) => doc.body.querySelector('#' + id), querySelector: (s) => doc.body.querySelector(s),
  querySelectorAll: (s) => doc.body.querySelectorAll(s), addEventListener: (t, f, o) => doc.body.addEventListener(t, f, o),
  removeEventListener: (t, f, o) => doc.body.removeEventListener(t, f, o),
};
doc.documentElement = new MockElement('HTML', doc); doc.head = new MockElement('HEAD', doc);
doc.body = new MockElement('BODY', doc); doc.activeElement = doc.body;
const winL = new Map();
const nav = { userAgent: 'Mozilla/5.0 Chrome/128.0.0.0 Safari/537.36', clipboard: { _t: '', writeText(t) { this._t = String(t); return Promise.resolve(); }, readText() { return Promise.resolve(this._t); } } };
const win = {
  innerWidth: 1024, innerHeight: 768, navigator: nav, document: doc, __winListeners: winL,
  location: { protocol: 'http:', hostname: '127.0.0.1', port: '18080', origin: 'http://127.0.0.1:18080', search: '' },
  addEventListener(t, fn, o) { const cap = typeof o === 'boolean' ? o : !!o?.capture; (winL.get(t) || winL.set(t, []).get(t)).push({ fn, cap }); },
  removeEventListener(t, fn, o) { const cap = typeof o === 'boolean' ? o : !!o?.capture; winL.set(t, (winL.get(t) || []).filter(e => !(e.fn === fn && e.cap === cap))); },
  dispatchEvent(e) { const l = [...(winL.get(e.type) || [])]; for (const it of [...l.filter(x => x.cap), ...l.filter(x => !x.cap)]) { it.fn.call(win, e); if (e._immediateStopped) break; } return !e.defaultPrevented; },
  getSelection: () => ({ toString: () => '' }),
};
let imgs = [];
class MockImage { constructor() { this._s = ''; imgs.push(this); } get src() { return this._s; } set src(v) { this._s = String(v); if (this.onload) this.onload(); } }
const sandbox = {
  window: win, document: doc, navigator: nav, Element: MockElement, HTMLElement: MockElement, HTMLInputElement: MockElement, HTMLTextAreaElement: MockElement, Image: MockImage,
  Event: function(t, i) { return mkEvt(t, i || {}); }, MouseEvent: function(t, i) { return mkEvt(t, i || {}); }, CustomEvent: function(t, i) { return mkEvt(t, { detail: i?.detail }); },
  WebAssembly, TextEncoder, TextDecoder, Uint8Array, Uint8ClampedArray, Uint32Array, Int32Array, DataView, ArrayBuffer, Buffer,
  Promise, Map, Set, WeakMap, WeakSet, Proxy, Math, Date, JSON, Object, Array, String, Number, Boolean, RegExp, Error, BigInt,
  parseInt, parseFloat, isNaN, isFinite, encodeURIComponent, decodeURIComponent, crypto: crypto.webcrypto, performance: { now: () => Date.now() },
  atob: (s) => Buffer.from(s, 'base64').toString('binary'), btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  console: { log() {}, info() {}, debug() {}, warn() {}, error() {} }, setTimeout: () => 1, clearTimeout() {}, setInterval: () => 1, clearInterval() {},
  fetch: (...a) => sandbox.__mockFetch(...a), __mockFetch: async () => ({ ok: false, status: 404, text: async () => '', json: async () => null }),
  __lastCreatedImages: () => imgs, __resetCreatedImages: () => { imgs = []; }, __createMockEvent: mkEvt, __realSetTimeout: setTimeout,
  require: (m) => (m === 'fs' ? fs : null), exports: {},
};
sandbox.globalThis = sandbox; process.chdir(projectRoot); vm.createContext(sandbox);
doc.body.innerHTML =
  '<div id="desktop-area"><div class="desktop-background-grid" style="background-image:url(data:image/png;base64,iVBORw0KGgo=);filter:url(#hros-bgr-swap);">' +
  '<div class="hros-svg-warmer" style="position:absolute;left:0px;top:0px;visibility:visible;opacity:1;"><img src="data:image/png;base64,AAAA" /></div>' +
  '<img src="data:image/png;base64,iVBORw0KGgo=" style="display:block;" /></div>' +
  '<div id="desktop-app-grid"></div><div id="windows-container"></div></div>' +
  '<div id="start-menu-popup"></div><div id="desktop-taskbar"><button id="start-menu-btn"></button><div id="taskbar-window-tabs"></div><div id="taskbar-system-tray"></div></div>';
vm.runInContext(code, sandbox, { filename: 'webshell_test_bundle.js' });
vm.runInContext(`(async () => {\n${probeSrc}\n})`, sandbox)().then(
  (r) => process.stdout.write(JSON.stringify(r)),
  (e) => { process.stderr.write(String(e?.stack || e) + '\n'); process.exit(1); }
);
"""
        res = subprocess.run(
            ["node", "-e", harness, str(self._bundle_js), str(PROJECT_ROOT), probe_js],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            self.fail(f"Node VM probe failed (rc={res.returncode}):\n{res.stderr}\n{res.stdout}")
        parsed = json.loads(res.stdout)
        assert isinstance(parsed, dict)
        return parsed

    def test_calculator_precedence_sci_notation_parens_factorial_and_backspace(self) -> None:
        res = self._run_node_probe(
            r"""
            const exprResults = {
              negTwoSq: evaluateMathExpression('-2^2'),
              parenNegTwoSq: evaluateMathExpression('(-2)^2'),
              negThreeSqPlusOne: evaluateMathExpression('-3^2 + 1'),
              negExp: evaluateMathExpression('2^-3'),
              rightAssocExp: evaluateMathExpression('2^3^2'),
              sciAdd: evaluateMathExpression('1.5e2 + 5'),
              sciNegExp: evaluateMathExpression('1.5e-3'),
              sciUpper: evaluateMathExpression('2e4'),
              onePlusPi: evaluateMathExpression('(1 + pi)'),
              fact5: evaluateMathExpression('5!'),
              fact0: evaluateMathExpression('0!'),
              factNeg1: evaluateMathExpression('(-1)!'),
              factFrac: evaluateMathExpression('2.5!'),
              factOverflow: evaluateMathExpression('171!'),
            };

            const body = document.createElement('div');
            body.innerHTML = renderCalculatorHtml('scientific');
            bindCalculatorControls(body, 'scientific');
            const press = (...vals) => {
              for (const v of vals) {
                const btn = body.querySelector(`.calc-btn[data-val="${v}"]`);
                if (!btn) throw new Error('Missing calc button: ' + v);
                btn.click();
              }
              return body.querySelector('#calc-display').textContent;
            };

            const uiParenPi = press('C', '(', '1', '+', 'pi', ')');
            const uiParenSqrt = press('C', '(', '1', '+', '9', 'sqrt', ')');
            const uiParenMr = press('C', '7', 'MS', 'C', '(', '1', '+', 'MR', ')');
            const uiNegPow = press('C', '-', '2', 'x^y', '2', '=');
            const uiParenNegPow = press('C', '(', '-', '2', ')', 'x^y', '2', '=');
            const uiFact5 = press('C', '5', 'n!');
            const uiFact0 = press('C', '0', 'n!');
            const uiFactNeg = press('C', '1', '+/-', 'n!');
            const uiFactFrac = press('C', '2', '.', '5', 'n!');
            const uiFact171 = press('C', '1', '7', '1', 'n!');
            const beforeBs = press('C', '5', '+/-');
            const afterBs = press('Backspace');

            return {
              exprResults,
              uiParenPi,
              uiParenSqrt,
              uiParenMr,
              uiNegPow,
              uiParenNegPow,
              uiFact5,
              uiFact0,
              uiFactNeg,
              uiFactFrac,
              uiFact171,
              beforeBs,
              afterBs,
            };
            """
        )
        expr = res["exprResults"]
        assert isinstance(expr, dict)
        self.assertEqual(expr["negTwoSq"], "-4.")
        self.assertEqual(expr["parenNegTwoSq"], "4.")
        self.assertEqual(expr["negThreeSqPlusOne"], "-8.")
        self.assertEqual(expr["negExp"], "0.125")
        self.assertEqual(expr["rightAssocExp"], "512.")
        self.assertEqual(expr["sciAdd"], "155.")
        self.assertEqual(expr["sciNegExp"], "0.0015")
        self.assertEqual(expr["sciUpper"], "20000.")
        self.assertAlmostEqual(float(str(expr["onePlusPi"])), 1.0 + 3.141592653589793, places=9)
        self.assertEqual(expr["fact5"], "120.")
        self.assertEqual(expr["fact0"], "1.")
        self.assertEqual(expr["factNeg1"], "Error")
        self.assertEqual(expr["factFrac"], "Error")
        self.assertEqual(expr["factOverflow"], "Error")

        self.assertAlmostEqual(float(str(res["uiParenPi"])), 1.0 + 3.141592653589793, places=9)
        self.assertEqual(res["uiParenSqrt"], "4.")
        self.assertEqual(res["uiParenMr"], "8.")
        self.assertEqual(res["uiNegPow"], "-4.")
        self.assertEqual(res["uiParenNegPow"], "4.")
        self.assertEqual(res["uiFact5"], "120.")
        self.assertEqual(res["uiFact0"], "1.")
        self.assertEqual(res["uiFactNeg"], "Error")
        self.assertEqual(res["uiFactFrac"], "Error")
        self.assertEqual(res["uiFact171"], "Error")
        self.assertEqual(res["beforeBs"], "-5.")
        self.assertEqual(res["afterBs"], "0.")

    def test_terminal_quotes_async_pipes_cd_neofetch_escape_hr_check_and_run_dialog(self) -> None:
        res = self._run_node_probe(
            r"""
            EXFAT_SERVICE.mountVolume();
            syncAppBinariesToVfs(APPS);
            const wm = new WindowManager();
            window.__hros_wm = wm;
            window.__hros_vfs = VFS_INSTANCE;
            window.hrOs = HR_HOST_SDK;
            window.APPS = APPS;

            __mockFetch = async (url) => {
              await new Promise(r => __realSetTimeout(r, 15));
              if (String(url).includes('mock-pipe')) {
                return { ok: true, status: 200, text: async () => 'alpha\nbeta-async\ngamma\n' };
              }
              return { ok: false, status: 404, text: async () => '' };
            };

            TerminalApp.launch(wm);
            const termWin = wm.getWindow(AppId.Terminal);
            const outEl = termWin.element.querySelector('.terminal-output');
            const inputEl = termWin.element.querySelector('.term-input');
            const runCmd = async (cmd) => {
              outEl.innerHTML = '';
              inputEl.value = cmd;
              inputEl.onkeydown(__createMockEvent('keydown', { key: 'Enter' }));
              await new Promise(r => __realSetTimeout(r, 40));
              return {
                lines: outEl.children.slice(1).map(c => c.textContent),
                html: outEl.children.slice(1).map(c => c.innerHTML).join('\n'),
                imgCount: outEl.querySelectorAll('img').length,
              };
            };

            const quotedRedir = await runCmd('echo "a > b"');
            const strayFileB = VFS_INSTANCE.readFile('/home/b');
            const quotedPipe = await runCmd("echo 'left | right >> keep'");
            await runCmd('echo "a > b" > /home/quoted_out.txt');
            await runCmd('echo "c | d" >> /home/quoted_out.txt');
            const catQuotedOut = await runCmd('cat /home/quoted_out.txt');

            const asyncWasiPipe = await runCmd('wasi run hello | grep WASM');
            const asyncCurlPipe = await runCmd('curl http://127.0.0.1:18080/mock-pipe | grep beta | wc -l');

            await runCmd('touch /home/regular.txt');
            const cdHomeFile = await runCmd('cd /home/regular.txt');
            const pwdAfterHomeFile = await runCmd('pwd');
            await runCmd('touch /mnt/exfat/exfat_file.txt');
            const cdExfatFile = await runCmd('cd /mnt/exfat/exfat_file.txt');
            const cdExfatMissing = await runCmd('cd /mnt/exfat/no_such_dir');
            await runCmd('mkdir /home/real_dir');
            await runCmd('cd /home/real_dir');
            const pwdInRealDir = await runCmd('pwd');

            // Inject untrusted HTML characters into system info and verify neofetch escapes all fields
            const origGetSysInfo = HR_HOST_SDK.sys.getSystemInfo.bind(HR_HOST_SDK.sys);
            HR_HOST_SDK.sys.getSystemInfo = () => ({
              ...origGetSysInfo(),
              osName: 'HR-OS <img src=x onerror=alert(1)>',
              cpuModel: 'CPU & "Vector" <script>bad()</script>',
            });
            const neofetchOut = await runCmd('neofetch');
            HR_HOST_SDK.sys.getSystemInfo = origGetSysInfo;

            // Test hr check & hr fmt via HR_WASM_BACKEND
            VFS_INSTANCE.writeFile('/home/good.hr', 'cook main || ~> d-_-b {uwu}\n  cooked 7 >_<\n{owo}\n');
            VFS_INSTANCE.writeFile('/home/bad.hr', 'cook broken || ~> d-_-b {uwu}\n  cooked 1\n');
            const hrCheckGood = await runCmd('hr check /home/good.hr');
            const hrCheckBad = await runCmd('hr check /home/bad.hr');
            const hrFmtGood = await runCmd('hr fmt /home/good.hr');

            // Test Run dialog filename/extension handling
            VFS_INSTANCE.writeFile('/mnt/exfat/notes.txt', 'hello run dialog');
            RunApp.launch(wm);
            const runInput = wm.getWindow(AppId.Run).element.querySelector('#run-dialog-input');
            const runOk = wm.getWindow(AppId.Run).element.querySelector('#run-btn-ok');
            runInput.value = 'notes.txt';
            runOk.click();
            const editorCodeAfterRun = wm.getWindow(AppId.Editor)?.element.querySelector('#ed-code')?.value || '';

            return {
              quotedRedir: quotedRedir.lines,
              strayFileB,
              quotedPipe: quotedPipe.lines,
              catQuotedOut: catQuotedOut.lines,
              asyncWasiPipe: asyncWasiPipe.lines,
              asyncCurlPipe: asyncCurlPipe.lines,
              cdHomeFile: cdHomeFile.lines,
              pwdAfterHomeFile: pwdAfterHomeFile.lines,
              cdExfatFile: cdExfatFile.lines,
              cdExfatMissing: cdExfatMissing.lines,
              pwdInRealDir: pwdInRealDir.lines,
              neofetchHtml: neofetchOut.html,
              neofetchImgCount: neofetchOut.imgCount,
              hrCheckGood: hrCheckGood.lines,
              hrCheckBad: hrCheckBad.lines,
              hrFmtGood: hrFmtGood.lines,
              rustCompilerLoaded: HR_WASM_BACKEND.isRustCompilerLoaded(),
              extNotes: extractFileExtension('notes.txt'),
              extDirDot: extractFileExtension('/dir.v1.2/README'),
              extHidden: extractFileExtension('.profile'),
              resolvedPaint: resolveAppByCommand('paint.elf')?.id || '',
              resolvedRemoteDesk: resolveAppByCommand('remotedesk.elf')?.id || '',
              editorCodeAfterRun,
            };
            """
        )
        self.assertEqual(res["quotedRedir"], ["a > b"])
        self.assertIsNone(res["strayFileB"])
        self.assertEqual(res["quotedPipe"], ["left | right >> keep"])
        self.assertEqual(res["catQuotedOut"], ["a > b", "c | d"])
        self.assertEqual(res["asyncWasiPipe"], ["Hello from WASM on HR-OS!"])
        self.assertEqual(res["asyncCurlPipe"], ["1"])

        self.assertTrue(any("not a directory" in str(line) for line in res["cdHomeFile"]))
        self.assertEqual(res["pwdAfterHomeFile"], ["/home"])
        self.assertTrue(any("not a directory" in str(line) for line in res["cdExfatFile"]))
        self.assertTrue(any("No such file or directory" in str(line) for line in res["cdExfatMissing"]))
        self.assertEqual(res["pwdInRealDir"], ["/home/real_dir"])

        neofetch_html = str(res["neofetchHtml"])
        self.assertEqual(res["neofetchImgCount"], 0)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", neofetch_html)
        self.assertIn("&lt;script&gt;bad()&lt;/script&gt;", neofetch_html)
        self.assertNotIn("<script>", neofetch_html)

        self.assertTrue(any("✓" in str(line) for line in res["hrCheckGood"]), res["hrCheckGood"])
        self.assertTrue(any("✗" in str(line) for line in res["hrCheckBad"]), res["hrCheckBad"])
        self.assertTrue(any("Formatted" in str(line) for line in res["hrFmtGood"]), res["hrFmtGood"])

        self.assertEqual(res["extNotes"], "txt")
        self.assertEqual(res["extDirDot"], "")
        self.assertEqual(res["extHidden"], "")
        self.assertEqual(res["resolvedPaint"], "app-paint")
        self.assertEqual(res["resolvedRemoteDesk"], "app-rdp")
        self.assertEqual(res["editorCodeAfterRun"], "hello run dialog")

    def test_weather_minesweeper_display_paint_wasm_datetime_standby_and_explorer(self) -> None:
        dp_src = (WEB_SHELL_DIR / "apps" / "display_props.ts").read_text(encoding="utf-8")
        self.assertNotIn("bli" + "ss", dp_src.lower())

        res = self._run_node_probe(
            r"""
            EXFAT_SERVICE.mountVolume();
            const wm = new WindowManager();
            window.__hros_wm = wm;
            window.__hros_vfs = VFS_INSTANCE;
            window.hrOs = HR_HOST_SDK;
            window.APPS = APPS;

            // 1. Weather AQI bands + out-of-order fetch generation guard
            const aqiBands = [0, 50, 51, 100, 101, 150, 151, 200, 201, 300, 301, 450].map(
              v => classifyAqi(v).label
            );
            const resolvers = [];
            __mockFetch = (url) => new Promise(resolve => {
              resolvers.push({ url: String(url), resolve });
            });
            WeatherApp.launch(wm);
            const wxBody = wm.getWindow(AppId.Weather).element.querySelector('.window-body');
            // Switch from Athens (0) to Tokyo (1) while Athens request is still pending
            wxBody.querySelector('.wx-tab[data-idx="1"]').click();
            const athensReq = resolvers.find(r => r.url.includes('Athens'));
            const tokyoReq = resolvers.find(r => r.url.includes('Tokyo'));
            // Resolve Tokyo first (AQI 125 -> Unhealthy for Sensitive Groups, tempC 19)
            tokyoReq.resolve({ ok: true, json: async () => ({ tempC: 19, aqi: 125, condition: 'Fresh Tokyo' }) });
            await new Promise(r => __realSetTimeout(r, 15));
            // Resolve stale Athens request AFTER Tokyo (tempC 39, aqi 12) - must be ignored!
            athensReq.resolve({ ok: true, json: async () => ({ tempC: 39, aqi: 12, condition: 'Stale Athens' }) });
            await new Promise(r => __realSetTimeout(r, 15));
            const wxAqiText = wxBody.querySelector('#wx-aqi-value')?.textContent || '';
            const wxBodyText = wxBody.textContent;

            // 2. Minesweeper 0-second best time recording, persistence, and dialog rendering
            const testScores = {
              beginner: { time: 99, name: 'Anonymous' },
              intermediate: { time: 99, name: 'Anonymous' },
              expert: { time: 999, name: 'Anonymous' },
            };
            const recordedZero = recordBestTime(testScores, 'beginner', 0, 'SpeedRunner');
            const recordedNeg = recordBestTime(testScores, 'beginner', -1, 'Invalid');
            HR_HOST_SDK.fs.writeFile('/etc/minesweeper.ini', JSON.stringify(testScores));
            MinesweeperApp.launch(wm);
            const mineBody = wm.getWindow(AppId.Minesweeper).element.querySelector('.window-body');
            mineBody.querySelector('#mine-act-scores').click();
            const modalText = document.getElementById('mine-best-times-modal')?.textContent || '';
            document.getElementById('mine-best-times-modal')?.remove();

            // 3. Display Properties: solid wallpaper clears #hros-bgr-swap & hides .hros-svg-warmer
            const bgGrid = document.querySelector('.desktop-background-grid');
            const warmer = bgGrid.querySelector('.hros-svg-warmer');
            applyDesktopWallpaper(bgGrid, WALLPAPERS[1]); // Azul solid
            const afterSolid = {
              filter: bgGrid.style.filter,
              bgImg: bgGrid.style.backgroundImage,
              bgColor: bgGrid.style.backgroundColor,
              warmerVis: warmer.style.visibility,
              warmerLeft: warmer.style.left,
            };
            applyDesktopWallpaper(bgGrid, WALLPAPERS[0]); // Horizon Meadow BGR PNG
            const afterMeadow = {
              filter: bgGrid.style.filter,
              warmerVis: warmer.style.visibility,
              warmerLeft: warmer.style.left,
              defaultId: WALLPAPERS[0].id,
            };

            // 4. WASM Runner NaN/non-finite argument guard
            const wasmArgChecks = {
              zero: parseWasmI32Arg('0', 'arg0'),
              neg: parseWasmI32Arg('-42', 'arg0'),
              hex: parseWasmI32Arg('0x10', 'arg0'),
              nan: parseWasmI32Arg('abc', 'arg0'),
              empty: parseWasmI32Arg('', 'arg0'),
              frac: parseWasmI32Arg('3.14', 'arg0'),
              overflow: parseWasmI32Arg('999999999999', 'arg0'),
            };

            // 5. Paint: non-destructive Edit menu, strict data:image/ check, input-safe Ctrl+Z
            PaintApp.launch(wm);
            const paintWin = wm.getWindow(AppId.Paint);
            const paintBody = paintWin.element.querySelector('.window-body');
            const paintCanvas = paintBody.querySelector('#paint-canvas');
            const opsBeforeEdit = paintCanvas._drawOps || 0;
            paintBody.querySelector('#paint-menu-edit').click();
            const editDropDisplay = paintBody.querySelector('#paint-edit-dropdown')?.style.display || '';
            const opsAfterEdit = paintCanvas._drawOps || 0;
            HR_HOST_SDK.fs.writeFile('/mnt/exfat/evil.png', 'javascript:alert(1)');
            __resetCreatedImages();
            paintBody.querySelector('#paint-inline-input').value = '/mnt/exfat/evil.png';
            paintBody.querySelector('#paint-act-open').click();
            const evilImgLoads = __lastCreatedImages().length;
            const paintInput = paintBody.querySelector('#paint-inline-input');
            paintInput.focus();
            const ctrlZInInput = __createMockEvent('keydown', { key: 'z', ctrlKey: true, target: paintInput });
            window.dispatchEvent(ctrlZInInput);

            // 6. Date/Time year clamping 1970..2100
            const dtYears = [
              clampCalendarYear(1800, 2026),
              clampCalendarYear(1970, 2026),
              clampCalendarYear(2026, 2026),
              clampCalendarYear(2100, 2026),
              clampCalendarYear(2500, 2026),
              clampCalendarYear('not-a-year', 2024),
            ];

            // 7. Turn Off Standby capture-phase wake & cleanup
            TurnOffApp.launch(wm);
            const capBefore = (window.__winListeners.get('keydown') || []).filter(l => l.cap).length;
            document.getElementById('btn-power-standby').click();
            const standbyPresent = Boolean(document.getElementById('xp-standby-screen'));
            const capDuring = (window.__winListeners.get('keydown') || []).filter(l => l.cap).length;
            window.dispatchEvent(__createMockEvent('keydown', { key: 'a' }));
            const standbyAfterWake = Boolean(document.getElementById('xp-standby-screen'));
            const capAfter = (window.__winListeners.get('keydown') || []).filter(l => l.cap).length;

            // 8. Explorer #ex-path update without clobbering focused address input
            ExplorerApp.launch(wm);
            const exBody = wm.getWindow(AppId.Explorer).element.querySelector('.window-body');
            const exPath = exBody.querySelector('#ex-path');
            const exAddr = exBody.querySelector('#ex-address-input');
            exBody.querySelector('.sidebar-task-item[data-dir="/home"]').click();
            const navHomePath = exPath.textContent;
            const navHomeVal = exPath.value;
            const navHomeAddr = exAddr.value;
            exAddr.focus();
            exAddr.value = '/typing/in/progress';
            exBody.querySelector('#ex-refresh').click();
            const preservedTyping = exAddr.value;
            const stillFocused = document.activeElement === exAddr;

            return {
              aqiBands,
              wxAqiText,
              wxShowsTokyo: wxBodyText.includes('Tokyo') && wxBodyText.includes('Fresh Tokyo') && !wxBodyText.includes('Stale Athens'),
              recordedZero,
              recordedNeg,
              zeroTimeSaved: testScores.beginner.time,
              modalText,
              afterSolid,
              afterMeadow,
              wasmArgChecks,
              paintEditNonDestructive: opsAfterEdit === opsBeforeEdit && editDropDisplay === 'block',
              paintUrlChecks: [
                isValidPaintImageDataUrl('data:image/png;base64,iVBORw0KGgo='),
                isValidPaintImageDataUrl('javascript:alert(1)'),
                isValidPaintImageDataUrl('data:text/html,<script>1</script>'),
                isValidPaintImageDataUrl('https://evil.example/x.png'),
                isValidPaintImageDataUrl('data:image/svg+xml,<svg onload=alert(1)>'),
              ],
              evilImgLoads,
              ctrlZInInputPrevented: ctrlZInInput.defaultPrevented,
              dtYears,
              standby: { standbyPresent, addedCap: capDuring > capBefore, standbyAfterWake, cleanedUp: capAfter === capBefore },
              explorer: { navHomePath, navHomeVal, navHomeAddr, preservedTyping, stillFocused },
            };
            """
        )
        expected_aqi = [
            "Good", "Good", "Moderate", "Moderate",
            "Unhealthy for Sensitive Groups", "Unhealthy for Sensitive Groups",
            "Unhealthy", "Unhealthy", "Very Unhealthy", "Very Unhealthy",
            "Hazardous", "Hazardous",
        ]
        self.assertEqual(res["aqiBands"], expected_aqi)
        self.assertEqual(res["wxAqiText"], "125 (Unhealthy for Sensitive Groups)")
        self.assertTrue(res["wxShowsTokyo"])
        self.assertTrue(res["recordedZero"])
        self.assertFalse(res["recordedNeg"])
        self.assertEqual(res["zeroTimeSaved"], 0)
        self.assertIn("0s", str(res["modalText"]))
        self.assertIn("SpeedRunner", str(res["modalText"]))

        after_solid, after_meadow = res["afterSolid"], res["afterMeadow"]
        assert isinstance(after_solid, dict) and isinstance(after_meadow, dict)
        self.assertEqual((after_solid["filter"], after_solid["bgImg"], after_solid["bgColor"]), ("none", "none", "#0284c7"))
        self.assertEqual((after_solid["warmerVis"], after_solid["warmerLeft"]), ("hidden", "-9999px"))
        self.assertEqual((after_meadow["filter"], after_meadow["warmerVis"], after_meadow["defaultId"]), ("none", "hidden", "horizon_meadow"))

        wasm_checks = res["wasmArgChecks"]
        assert isinstance(wasm_checks, dict)
        self.assertEqual((wasm_checks["zero"], wasm_checks["neg"], wasm_checks["hex"]), ({"ok": True, "value": 0}, {"ok": True, "value": -42}, {"ok": True, "value": 16}))
        for bad_key in ("nan", "empty", "frac", "overflow"):
            entry = wasm_checks[bad_key]
            assert isinstance(entry, dict)
            self.assertFalse(entry["ok"], bad_key)
            self.assertTrue(str(entry.get("error", "")).strip(), bad_key)

        self.assertTrue(res["paintEditNonDestructive"])
        self.assertEqual(res["paintUrlChecks"], [True, False, False, False, False])
        self.assertEqual((res["evilImgLoads"], res["ctrlZInInputPrevented"]), (0, False))
        self.assertEqual(res["dtYears"], [1970, 1970, 2026, 2100, 2100, 2024])
        self.assertEqual(res["standby"], {"standbyPresent": True, "addedCap": True, "standbyAfterWake": False, "cleanedUp": True})
        self.assertEqual(res["explorer"], {"navHomePath": "/home", "navHomeVal": "/home", "navHomeAddr": "/home", "preservedTyping": "/typing/in/progress", "stillFocused": True})

    def test_wm_snap_dialogs_ctrl_w_alttab_clipboard_ctrl_click_and_cobalt_themes(self) -> None:
        res = self._run_node_probe(
            r"""
            const wm = new WindowManager();
            const dock = new DockComponent();
            const taskbar = new TaskbarComponent();
            window.__hros_wm = wm;
            window.APPS = APPS;
            wm.setupKeyboardShortcuts();
            dock.bindOrRender(APPS, wm);
            taskbar.initialize(APPS, wm);

            // 1. Exact 30px taskbar height in snap geometry + right-edge spawn clamping on 1024x768
            const snapTop = computeSnapTargetGeometry('top', 1024, 768);
            const snapLeft = computeSnapTargetGeometry('left', 1024, 768);
            const clampedRight = clampWindowToViewport(950, 720, 268, 295, 1024, 768);

            // 2. Non-maximizable dialogs excluded from maximize and tile distortion
            DisplayPropsApp.launch(wm);
            DateTimePropsApp.launch(wm);
            TerminalApp.launch(wm);
            const dpWin = wm.getWindow(AppId.DisplayProps);
            const dtWin = wm.getWindow(AppId.DateTime);
            const dpBefore = { w: dpWin.width, h: dpWin.height, max: isWindowMaximizable(dpWin) };
            wm.toggleMaximize(AppId.DisplayProps);
            wm.tileWindows('vertical');
            const dpAfter = { w: dpWin.width, h: dpWin.height, isMax: dpWin.isMaximized, isSnap: Boolean(dpWin.isSnapped) };
            const dtAfter = { max: isWindowMaximizable(dtWin), isSnap: Boolean(dtWin.isSnapped) };
            wm.openWindowSystemMenu(AppId.DisplayProps, 100, 100);
            const dpSysMaxDisabled = document.getElementById('ctx-win-max')?.getAttribute('data-disabled');
            document.getElementById('desktop-context-menu')?.remove();

            wm.toggleMaximize(AppId.Terminal);
            wm.openWindowSystemMenu(AppId.Terminal, 100, 100);
            const maxTermSysMaxDisabled = document.getElementById('ctx-win-max')?.getAttribute('data-disabled');
            document.getElementById('desktop-context-menu')?.remove();

            // 3. Alt+Tab forward/backward wrap + Escape & blur dismissal
            const orderedLen = wm.getAltTabOrderedWindows().length;
            window.dispatchEvent(__createMockEvent('keydown', { key: 'Tab', altKey: true }));
            const idxFirst = document.getElementById('xp-alttab-overlay')?.getAttribute('data-index');
            window.dispatchEvent(__createMockEvent('keydown', { key: 'Tab', altKey: true, shiftKey: true }));
            const idxBack = document.getElementById('xp-alttab-overlay')?.getAttribute('data-index');
            window.dispatchEvent(__createMockEvent('keydown', { key: 'Tab', altKey: true, shiftKey: true }));
            const idxWrapLast = document.getElementById('xp-alttab-overlay')?.getAttribute('data-index');
            window.dispatchEvent(__createMockEvent('keydown', { key: 'Escape', altKey: true }));
            const dismissedByEsc = !document.getElementById('xp-alttab-overlay');
            window.dispatchEvent(__createMockEvent('keydown', { key: 'Tab', altKey: true }));
            window.dispatchEvent(__createMockEvent('blur', {}));
            const dismissedByBlur = !document.getElementById('xp-alttab-overlay');

            // 4. Ctrl+W closes active CosmoBrowse tab when > 1 .b-tab instead of whole window
            let closedTab1 = false;
            wm.openWindow({
              id: AppId.Browser,
              appId: AppId.Browser,
              title: 'CosmoBrowse',
              iconSvg: SVG_ICONS.browser,
              width: 700,
              height: 500,
              contentRenderer: (b) => {
                b.innerHTML = '<div class="b-tab active"><button class="b-tab-close" id="tc1">x</button></div><div class="b-tab"><button class="b-tab-close" id="tc2">x</button></div>';
                const tc1 = b.querySelector('#tc1');
                tc1.onclick = () => { closedTab1 = true; tc1.parentElement.remove(); };
              },
            });
            window.dispatchEvent(__createMockEvent('keydown', { key: 'w', ctrlKey: true }));
            const browserStillOpenAfter1stCtrlW = Boolean(wm.getWindow(AppId.Browser));
            window.dispatchEvent(__createMockEvent('keydown', { key: 'w', ctrlKey: true }));
            const browserClosedAfterLastTab = !wm.getWindow(AppId.Browser);

            // 5. Desktop icon Ctrl+Click toggles selection without launching
            const calcIcon = document.querySelector('.desktop-icon[data-app-id="app-calculator"]');
            calcIcon.click({ ctrlKey: true });
            const selAfter1 = calcIcon.classList.contains('selected');
            const launchedOnCtrlClick = Boolean(wm.getWindow(AppId.Calculator));
            calcIcon.click({ ctrlKey: true });
            const selAfter2 = calcIcon.classList.contains('selected');

            // 6. ClipboardManager cut/copy/paste
            const ta = document.createElement('textarea');
            ta.value = 'hello cosmic world';
            ta.selectionStart = 6;
            ta.selectionEnd = 13;
            const cutStr = ClipboardManager.cutFromEditor(ta);
            ta.selectionStart = ta.selectionEnd = ta.value.length;
            ta.focus();
            const pastedStr = ClipboardManager.pasteIntoEditor(ta);

            // 7. Start Menu Cobalt Blue unchanged + Olive & Silver adaptation + flyout submenu reset
            const blueTheme = getStartMenuSurfaceTheme('cobalt-blue');
            const oliveTheme = getStartMenuSurfaceTheme('cobalt-olive');
            const silverTheme = getStartMenuSurfaceTheme('cobalt-silver');
            const startBtnEl = document.getElementById('start-menu-btn');
            startBtnEl.click();
            document.getElementById('start-item-all-programs').click();
            document.querySelector('#xp-all-programs-flyout .flyout-item.has-sub').click();
            const subBeforeClose = document.querySelectorAll('#xp-all-programs-flyout .xp-all-programs-submenu').length;
            startBtnEl.click();
            const subAfterClose = document.querySelectorAll('#xp-all-programs-flyout .xp-all-programs-submenu').length;

            // 8. Win32 process name elimination
            const binPaths = APPS.map(a => a.binaryPath || '');

            return {
              snapTop, snapLeft, clampedRight, dpBefore, dpAfter, dtAfter, dpSysMaxDisabled, maxTermSysMaxDisabled,
              altTab: { orderedLen, idxFirst, idxBack, idxWrapLast, dismissedByEsc, dismissedByBlur },
              ctrlW: { closedTab1, browserStillOpenAfter1stCtrlW, browserClosedAfterLastTab },
              ctrlIcon: { selAfter1, launchedOnCtrlClick, selAfter2 },
              clip: { cutStr, pastedStr, finalVal: ta.value },
              themes: { blueHeader: blueTheme.headerBg, blueRight: blueTheme.rightBg, oliveHeader: oliveTheme.headerBg, silverHeader: silverTheme.headerBg },
              flyout: { subBeforeClose, subAfterClose }, binPaths,
            };
            """
        )
        self.assertEqual(res["snapTop"], {"x": 0, "y": 0, "width": 1024, "height": 738})
        snap_left, clamped = res["snapLeft"], res["clampedRight"]
        assert isinstance(snap_left, dict) and isinstance(clamped, dict)
        self.assertEqual(snap_left["height"], 738)
        self.assertLessEqual(int(clamped["x"]) + 268, 1024)
        self.assertLessEqual(int(clamped["y"]) + 295, 738)
        self.assertEqual(res["dpBefore"], {"w": 430, "h": 465, "max": False})
        self.assertEqual(res["dpAfter"], {"w": 430, "h": 465, "isMax": False, "isSnap": False})
        self.assertEqual(res["dtAfter"], {"max": False, "isSnap": False})
        self.assertEqual((res["dpSysMaxDisabled"], res["maxTermSysMaxDisabled"]), ("true", "true"))
        self.assertEqual(res["altTab"], {"orderedLen": 3, "idxFirst": "1", "idxBack": "0", "idxWrapLast": "2", "dismissedByEsc": True, "dismissedByBlur": True})
        self.assertEqual(res["ctrlW"], {"closedTab1": True, "browserStillOpenAfter1stCtrlW": True, "browserClosedAfterLastTab": True})
        self.assertEqual(res["ctrlIcon"], {"selAfter1": True, "launchedOnCtrlClick": False, "selAfter2": False})
        self.assertEqual(res["clip"], {"cutStr": "cosmic ", "pastedStr": "cosmic ", "finalVal": "hello worldcosmic "})
        self.assertEqual(res["themes"], {"blueHeader": "#246ee6", "blueRight": "#d1e4f9", "oliveHeader": "#637a3c", "silverHeader": "#808090"})
        self.assertEqual(res["flyout"], {"subBeforeClose": 1, "subAfterClose": 0})
        bin_paths = res["binPaths"]
        assert isinstance(bin_paths, list)
        self.assertIn("/bin/paint.elf", bin_paths)
        self.assertIn("/bin/remotedesk.elf", bin_paths)
        self.assertNotIn("/bin/mspaint.elf", bin_paths)
        self.assertNotIn("/bin/mstsc.elf", bin_paths)


class TestBuildAndRepoHygieneInvariants(unittest.TestCase):
    def test_build_py_paths_resolve_from_any_working_directory(self) -> None:
        self.assertEqual(web_shell_build.WEB_SHELL_DIR, WEB_SHELL_DIR.resolve())
        self.assertEqual(web_shell_build.PROJECT_ROOT, PROJECT_ROOT.resolve())
        for mod_path in web_shell_build.BUNDLE_FILES:
            self.assertTrue(Path(mod_path).is_absolute(), mod_path)
            self.assertTrue(Path(mod_path).is_file(), mod_path)
        with tempfile.TemporaryDirectory(prefix="hros_cwd_check_") as other_cwd:
            help_res = subprocess.run(
                [sys.executable, "-B", str(WEB_SHELL_DIR / "build.py"), "--help"],
                cwd=other_cwd,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(help_res.returncode, 0, help_res.stderr)

    def test_zero_shell_true_and_import_safe_live_qemu_suite(self) -> None:
        this_file = Path(__file__).resolve()
        offenders: list[str] = []
        for test_py in sorted(BOOT_DIR.glob("test_*.py")):
            if test_py.resolve() == this_file:
                continue
            for lineno, line in enumerate(test_py.read_text(encoding="utf-8").splitlines(), 1):
                if not line.lstrip().startswith("#") and "shell=True" in line:
                    offenders.append(f"{test_py.name}:{lineno}")
        self.assertEqual(offenders, [], f"Unexpected shell=True in boot tests: {offenders}")

        with tempfile.TemporaryDirectory(prefix="hros_no_sideeffect_") as tmp:
            non_existent_art = Path(tmp) / "must_not_be_created_on_import"
            env = {**os.environ, "HROS_ARTIFACT_DIR": str(non_existent_art)}
            imp_res = subprocess.run(
                [sys.executable, "-B", "-c", "import boot.test_all_apps_live_qemu"],
                cwd=str(PROJECT_ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(imp_res.returncode, 0, imp_res.stderr)
            self.assertFalse(
                non_existent_art.exists(),
                "Importing boot.test_all_apps_live_qemu created ARTIFACT_DIR at module scope",
            )


if __name__ == "__main__":
    unittest.main()
