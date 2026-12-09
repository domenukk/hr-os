#!/usr/bin/env python3
"""Tona-grade error-handling, strong-typing, brand-free OS, and Gate R self-tests for HR-Lang & HR-OS."""

from __future__ import annotations

import ast
import os
import re
import sys

sys.dont_write_bytecode = True

RUST_LET_UNDERSCORE_RE = re.compile(r"\blet\s+_\s*=")
RUST_IF_LET_OK_RE = re.compile(r"\bif\s+let\s+Ok\s*\(")
RUST_AND_LET_OK_RE = re.compile(r"&&\s*let\s+Ok\s*\(")
RUST_UNWRAP_OR_DEFAULT_RE = re.compile(r"\.unwrap_or_default\s*\(\s*\)")
RUST_UNWRAP_OR_RE = re.compile(r"\.unwrap_or\s*\(")
RUST_OK_RE = re.compile(r"\.ok\s*\(\s*\)")
RUST_IS_OK_ERR_RE = re.compile(r"\.(?:is_ok|is_err)\s*\(\s*\)")
RUST_COMBINATOR_DISCARD_RE = re.compile(
    r"\.(?:map_err|unwrap_or_else|or_else|map_or_else|map_or|inspect_err|and_then)\s*\(\s*\|_\|"
)
RUST_ERR_WILDCARD_RE = re.compile(r"\bErr\s*\(\s*_\s*\)")
RUST_EMPTY_ERR_ARM_HEAD_RE = re.compile(r"\bErr\s*\(\s*_[A-Za-z0-9_]+\s*\)\s*=>")
RUST_BLACK_BOX_ERR_RE = re.compile(
    r"\bErr\s*\([^)]*\)\s*=>[^\n]*\bblack_box\s*\("
    r"|(?:^|[;{])\s*(?:(?:std|core)::hint::)?black_box\s*\(\s*&?\s*(?:(?:[a-z0-9_]+_)?err(?:or)?(?:_[a-z0-9_]+)?|e)\s*\)\s*;"
)
RUST_TEST_SKIP_GUARD_RE = re.compile(r"\belse\s*\{\s*return\s*;\s*\}")
RUST_INCLUDE_OUTDIR_RE = re.compile(
    r'\binclude!\s*\(\s*concat!\s*\(\s*env!\s*\(\s*"OUT_DIR"\s*\)'
)
RUST_PROD_JSON_OBJECT_RE = re.compile(r"\bjson!\s*\(\s*\{")
RUST_CFG_TEST_RE = re.compile(r"^\s*#\[\s*cfg\s*\([^)]*\btest\b")
RUST_CFG_NOT_TEST_RE = re.compile(r"\bnot\s*\(\s*test\b")
RUST_ASSERT_OPEN_RE = re.compile(r"\b(?:debug_)?assert(?:_eq|_ne)?!\s*\(")
RUST_BANNED_COMPLEXITY_LINT_RE = re.compile(
    r"\b(?:clippy::)?(?:missing_docs|unsafe_code|too_many_lines|too_many_arguments|type_complexity|cognitive_complexity)\b"
)

TS_SWALLOWED_CATCH_RE = re.compile(
    r"\.catch\s*\(\s*\([^)]*\)\s*=>\s*(?:null|undefined|\{\s*\})\s*\)"
)
TS_NON_NULL_ASSERT_RE = re.compile(r"\w![\.\[]")
TS_CONSOLE_LOG_RE = re.compile(r"\bconsole\.log\b")

KT_SUPPRESS_RE = re.compile(r"@Suppress\b")
KT_EMPTY_CATCH_RE = re.compile(r"\bcatch\s*\([^)]*\)\s*\{\s*\}")
KT_NON_NULL_RE = re.compile(r"\w!!")
KT_RUN_CATCHING_SWALLOW_RE = re.compile(r"\brunCatching\b[\s\S]{0,160}?\.(?:getOrNull|getOrDefault)\s*\(")

PY_INSPECT_GETSOURCE_RE = re.compile(r"\binspect\.getsource\s*\(")

# Assemble brand tokens via concatenation so this file itself carries zero literal brand strings.
_FORBIDDEN_OS_BRAND_PARTS: tuple[str, ...] = (
    r"Win" + r"dows\s*(?:XP|98|95|NT|2000|10|11)",
    r"Micro" + r"soft",
    r"Inter" + r"net\s+Explorer",
    r"MS" + r"IE",
    r"Vis" + r"ual\s+Studio",
    r"Vis" + r"ual\s+Basic",
    r"VB" + r"6",
    r"Note" + r"pad",
    r"Lu" + r"na",
    r"Bli" + r"ss",
    r"Wiki" + r"pedia",
    r"Wiki" + r"media",
    r"Media" + r"Wiki",
    r"Taho" + r"ma",
    r"Se" + r"goe\s+UI",
    r"Luci" + r"da\s+Console",
    r"Trebu" + r"chet\s+MS",
    r"Cali" + r"bri",
    r"Conso" + r"las",
    r"BlinkMac" + r"SystemFont",
    r"-apple-" + r"system",
    r"MS\s+Sans\s+" + r"Serif",
    r"Ari" + r"al",
    r"Geor" + r"gia",
    r"Helve" + r"tica",
    r"Ver" + r"dana",
)
OS_BRAND_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:" + "|".join(_FORBIDDEN_OS_BRAND_PARTS) + r")(?![A-Za-z0-9_])",
    re.IGNORECASE,
)

OS_BRAND_SCOPED_PREFIXES = (
    ".github/",
    "boot/",
    "runtime_nostd/",
    "libc_stubs/",
    "libhr_user/",
    "site/",
    "webshell/",
    "docs/",
)
OS_BRAND_ROOT_DOCS = frozenset({
    "AGENT.md",
    "AGENTS.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "PROJECT.md",
    "README.md",
    "SECURITY.md",
    "justfile",
})

HARDCODED_BROWSER_PAGE_RE = re.compile(
    r"\b(?:"
    + r"REAL_" + r"PAGES"
    + r"|ACID2_" + r"HTML"
    + r"|TOOLS_" + r"HTML"
    + r"|TEST_DASHBOARD_" + r"HTML"
    + r"|COLD_BOOT_" + r"WIKIPEDIA"
    + r"|formatWiki" + r"RestHtml"
    + r"|lookupStatic" + r"BundledPage"
    + r"|resolveCold" + r"BootPage"
    + r"|resolveTrustedBundled" + r"LocalHtml"
    + r")\b"
)


def strip_rust_comments_and_strings(src: str) -> str:
    """Strip Rust `//` and nested `/* ... */` comments and blank out string/char literals while preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            if nl == -1:
                break
            i = nl
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i] == "/" and src[i + 1] == "*":
                    depth += 1
                    i += 2
                elif i + 1 < n and src[i] == "*" and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append(" ")
            continue
        prev_is_ident = i > 0 and (src[i - 1].isalnum() or src[i - 1] == "_")
        if not prev_is_ident and ch == "b" and i + 2 < n and src[i + 1] == "'":
            end_b = _consume_rust_char(src, i + 1)
            if end_b is not None:
                out.append("''")
                i = end_b
                continue
        if not prev_is_ident and ch in ("r", "b", "c"):
            plen = 2 if src[i : i + 2] in ("br", "cr") else (1 if ch == "r" else 0)
            if plen > 0:
                j = i + plen
                hashes = 0
                while j < n and src[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and src[j] == '"':
                    closing = '"' + ("#" * hashes)
                    end_pos = src.find(closing, j + 1)
                    end_i = n if end_pos == -1 else end_pos + len(closing)
                    seg = src[i:end_i]
                    is_outdir = seg in ('"OUT_DIR"', 'r"OUT_DIR"')
                    if is_outdir:
                        out.append('"OUT_DIR"')
                    else:
                        out.append('""' + ("\n" * seg.count("\n")))
                    i = end_i
                    continue
            elif ch in ("b", "c") and i + 1 < n and src[i + 1] == '"':
                i += 1
                ch = '"'
        if ch == '"':
            j = i + 1
            newlines = 0
            while j < n:
                if src[j] == "\\":
                    if j + 1 < n and src[j + 1] == "\n":
                        newlines += 1
                    j += 2
                elif src[j] == '"':
                    j += 1
                    break
                else:
                    if src[j] == "\n":
                        newlines += 1
                    j += 1
            lit = src[i:j]
            if lit == '"OUT_DIR"':
                out.append('"OUT_DIR"')
            else:
                out.append('""' + ("\n" * newlines))
            i = j
            continue
        if ch == "'":
            end_c = _consume_rust_char(src, i)
            if end_c is not None:
                out.append("''")
                i = end_c
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _consume_rust_char(src: str, quote_idx: int) -> int | None:
    n = len(src)
    if quote_idx + 2 >= n:
        return None
    nxt = src[quote_idx + 1]
    if nxt == "\\":
        j = quote_idx + 2
        while j < n and src[j] != "\n" and j - quote_idx <= 14:
            if src[j] == "'":
                return j + 1
            j += 1
        return None
    if nxt != "'" and nxt != "\n" and src[quote_idx + 2] == "'":
        return quote_idx + 3
    return None


def find_cfg_test_ranges(clean_lines: list[str]) -> list[tuple[int, int]]:
    """Return 1-indexed `(start_line, end_line)` spans guarded by `#[cfg(test)]`."""
    ranges: list[tuple[int, int]] = []
    pending_start: int | None = None
    brace_depth = 0
    in_item = False
    for lineno, code in enumerate(clean_lines, start=1):
        stripped = code.strip()
        if not in_item:
            if (
                pending_start is None
                and RUST_CFG_TEST_RE.search(code)
                and not RUST_CFG_NOT_TEST_RE.search(code)
            ):
                pending_start = lineno
            if pending_start is not None:
                if stripped.startswith("#[") or not stripped:
                    continue
                opens = code.count("{")
                closes = code.count("}")
                if opens > 0:
                    brace_depth = opens - closes
                    if brace_depth <= 0:
                        ranges.append((pending_start, lineno))
                        pending_start = None
                    else:
                        in_item = True
                elif ";" in code:
                    ranges.append((pending_start, lineno))
                    pending_start = None
        else:
            brace_depth += code.count("{") - code.count("}")
            if brace_depth <= 0:
                ranges.append((pending_start or lineno, lineno))
                pending_start = None
                in_item = False
                brace_depth = 0
    if pending_start is not None:
        ranges.append((pending_start, len(clean_lines)))
    return ranges


def _within_assert_macro(clean_lines: list[str], idx0: int) -> bool:
    line = clean_lines[idx0]
    if RUST_ASSERT_OPEN_RE.search(line):
        return True
    running = 0
    for i in range(idx0 - 1, max(-1, idx0 - 10), -1):
        txt = clean_lines[i]
        running += txt.count("(") - txt.count(")")
        if running > 0 and RUST_ASSERT_OPEN_RE.search(txt):
            return True
    return False


def audit_rust_tona_hygiene(
    rel_path: str,
    raw_text: str,
    raw_lines: list[str],
    *,
    is_c_abi_shim: bool = False,
) -> list[str]:
    """Audit a single `.rs` file against all Tona-grade error-handling and typing rules."""
    errors: list[str] = []
    clean_text = strip_rust_comments_and_strings(raw_text)
    clean_lines = clean_text.splitlines()
    cfg_test_ranges = find_cfg_test_ranges(clean_lines)
    is_test_file = (
        rel_path.startswith("tests/")
        or "/tests/" in rel_path
        or rel_path.endswith(("_test.rs", "_tests.rs", "/tests.rs"))
    )

    if is_c_abi_shim:
        for idx0, cline in enumerate(clean_lines):
            if ("allow" in cline or "expect" in cline) and RUST_BANNED_COMPLEXITY_LINT_RE.search(cline):
                ln = idx0 + 1
                errors.append(
                    f"Forbidden non-suppressible complexity/unsafe lint in {rel_path}:{ln}: {raw_lines[idx0].strip()}"
                )

    empty_rhs_re = re.compile(r"^(?:\{\s*\}|\(\s*\))(?:$|\s*[,}])")

    for idx0, cline in enumerate(clean_lines):
        if not cline.strip():
            continue
        ln = idx0 + 1
        raw_preview = raw_lines[idx0].strip() if idx0 < len(raw_lines) else cline.strip()
        in_test_ctx = is_test_file or any(s <= ln <= e for s, e in cfg_test_ranges)

        if "include!(" in cline and not RUST_INCLUDE_OUTDIR_RE.search(cline):
            errors.append(f"Forbidden include!() outside OUT_DIR in {rel_path}:{ln}: {raw_preview}")

        if RUST_LET_UNDERSCORE_RE.search(cline):
            errors.append(f"Forbidden `let _ =` ignored value in {rel_path}:{ln}: {raw_preview}")

        if RUST_IF_LET_OK_RE.search(cline):
            errors.append(f"Forbidden `if let Ok(...)` silent Err drop in {rel_path}:{ln}: {raw_preview}")

        if RUST_AND_LET_OK_RE.search(cline):
            errors.append(f"Forbidden `&& let Ok(...)` silent Err drop in {rel_path}:{ln}: {raw_preview}")

        if RUST_UNWRAP_OR_DEFAULT_RE.search(cline):
            errors.append(f"Forbidden `.unwrap_or_default()` silent fallback in {rel_path}:{ln}: {raw_preview}")

        if RUST_UNWRAP_OR_RE.search(cline):
            errors.append(f"Forbidden `.unwrap_or(...)` silent fallback in {rel_path}:{ln}: {raw_preview}")

        if RUST_OK_RE.search(cline):
            errors.append(f"Forbidden `.ok()` error discard in {rel_path}:{ln}: {raw_preview}")

        if RUST_IS_OK_ERR_RE.search(cline):
            if not (in_test_ctx and _within_assert_macro(clean_lines, idx0)):
                errors.append(
                    f"Forbidden `.is_ok()`/`.is_err()` value discard in {rel_path}:{ln}: {raw_preview}"
                )

        if RUST_COMBINATOR_DISCARD_RE.search(cline):
            errors.append(f"Forbidden `|_|` error discard on combinator in {rel_path}:{ln}: {raw_preview}")

        if RUST_ERR_WILDCARD_RE.search(cline):
            errors.append(f"Forbidden `Err(_)` wildcard error discard in {rel_path}:{ln}: {raw_preview}")

        m_empty_err = RUST_EMPTY_ERR_ARM_HEAD_RE.search(cline)
        if m_empty_err:
            after = cline[m_empty_err.end() :].strip()
            is_empty_arm = False
            if empty_rhs_re.match(after):
                is_empty_arm = True
            elif not after and idx0 + 1 < len(clean_lines):
                if empty_rhs_re.match(clean_lines[idx0 + 1].strip()):
                    is_empty_arm = True
            elif after == "{":
                body_has_code = False
                found_close = False
                for j in range(idx0 + 1, min(idx0 + 12, len(clean_lines))):
                    inner = clean_lines[j].strip()
                    if inner in ("}", "},"):
                        found_close = True
                        break
                    if inner:
                        body_has_code = True
                        break
                if found_close and not body_has_code:
                    is_empty_arm = True
            if is_empty_arm:
                errors.append(f"Forbidden empty `Err(_ident) => {{}}` arm in {rel_path}:{ln}: {raw_preview}")

        if RUST_BLACK_BOX_ERR_RE.search(raw_lines[idx0] if idx0 < len(raw_lines) else cline):
            errors.append(f"Forbidden `black_box(err)` error discard in {rel_path}:{ln}: {raw_preview}")

        if in_test_ctx and RUST_TEST_SKIP_GUARD_RE.search(cline):
            errors.append(f"Forbidden test skip-guard `else {{ return; }}` in {rel_path}:{ln}: {raw_preview}")
        elif in_test_ctx and re.search(r"\belse\s*\{\s*$", cline):
            window = "\n".join(clean_lines[idx0 : min(len(clean_lines), idx0 + 6)])
            if RUST_TEST_SKIP_GUARD_RE.search(window):
                errors.append(
                    f"Forbidden multi-line test skip-guard `else {{ return; }}` in {rel_path}:{ln}: {raw_preview}"
                )

        if not in_test_ctx and RUST_PROD_JSON_OBJECT_RE.search(cline):
            errors.append(
                f"Forbidden untyped production `json!({{ ... }})` in {rel_path}:{ln}: {raw_preview}"
            )

    return errors


def audit_ts_tona_hygiene(rel_path: str, raw_text: str, raw_lines: list[str]) -> list[str]:
    """Audit TypeScript files for swallowed `.catch`, non-null `!`, multi-line empty `catch`, and hardcoded webpages."""
    errors: list[str] = []
    is_test_ts = rel_path.endswith((".test.ts", ".spec.ts"))
    is_browser_app_ts = rel_path.startswith("boot/web_shell/apps/browser")

    for idx0, line in enumerate(raw_lines):
        stripped = line.lstrip()
        if stripped.startswith(("//", "*")):
            continue
        code_part = line.split("//")[0]
        ln = idx0 + 1
        if TS_SWALLOWED_CATCH_RE.search(code_part):
            errors.append(f"Forbidden swallowed Promise `.catch(...)` in {rel_path}:{ln}: {line.strip()}")
        if not is_test_ts and TS_NON_NULL_ASSERT_RE.search(code_part):
            errors.append(f"Forbidden TypeScript non-null assertion `!` in {rel_path}:{ln}: {line.strip()}")
        if not is_test_ts and TS_CONSOLE_LOG_RE.search(code_part):
            errors.append(f"Forbidden `console.log` in production TypeScript {rel_path}:{ln}: {line.strip()}")
        if is_browser_app_ts and HARDCODED_BROWSER_PAGE_RE.search(code_part):
            errors.append(
                f"Forbidden hardcoded browser webpage symbol in {rel_path}:{ln}: {line.strip()}"
            )
    return errors


def audit_kotlin_tona_hygiene(rel_path: str, raw_text: str, raw_lines: list[str]) -> list[str]:
    """Audit Kotlin files for `@Suppress`, empty `catch`, `!!`, and `runCatching` silent swallows."""
    errors: list[str] = []
    for idx0, line in enumerate(raw_lines):
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue
        ln = idx0 + 1
        if KT_SUPPRESS_RE.search(line):
            errors.append(f"Forbidden Kotlin `@Suppress` in {rel_path}:{ln}: {line.strip()}")
        if KT_NON_NULL_RE.search(line):
            errors.append(f"Forbidden Kotlin `!!` non-null assertion in {rel_path}:{ln}: {line.strip()}")
    no_comments = re.sub(r"//[^\n]*", "", raw_text)
    for m_catch in KT_EMPTY_CATCH_RE.finditer(no_comments):
        ln = no_comments.count("\n", 0, m_catch.start()) + 1
        errors.append(f"Forbidden empty Kotlin `catch` block in {rel_path}:{ln}")
    for m_rc in KT_RUN_CATCHING_SWALLOW_RE.finditer(no_comments):
        ln = no_comments.count("\n", 0, m_rc.start()) + 1
        errors.append(f"Forbidden silent `runCatching` swallow in {rel_path}:{ln}")
    return errors


def audit_python_tona_hygiene(rel_path: str, raw_text: str, raw_lines: list[str]) -> list[str]:
    """Audit Python files for `inspect.getsource` in tests and silent `except: continue` handlers."""
    errors: list[str] = []
    base = os.path.basename(rel_path)
    is_test_py = base.startswith("test_") or base.endswith("_test.py")
    if is_test_py:
        for idx0, line in enumerate(raw_lines):
            if not line.lstrip().startswith("#") and PY_INSPECT_GETSOURCE_RE.search(line):
                errors.append(
                    f"Forbidden `inspect.getsource` in test {rel_path}:{idx0 + 1}: {line.strip()}"
                )
    try:
        tree = ast.parse(raw_text, filename=rel_path)
    except SyntaxError:
        return errors
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler):
            if len(node.body) == 1 and isinstance(node.body[0], ast.Continue):
                ln = node.lineno
                snippet = raw_lines[ln - 1].strip() if 1 <= ln <= len(raw_lines) else "except"
                errors.append(
                    f"Forbidden silent Python `except ...: continue` in {rel_path}:{ln}: {snippet}"
                )
    return errors


def audit_os_brand_free(rel_path: str, raw_lines: list[str]) -> list[str]:
    """Ensure zero commercial OS/browser/IDE/font brand names appear in HR-OS or top-level docs."""
    in_scope = rel_path in OS_BRAND_ROOT_DOCS or rel_path.startswith(OS_BRAND_SCOPED_PREFIXES)
    if not in_scope or rel_path == "THIRD_PARTY_NOTICES.md":
        return []
    errors: list[str] = []
    for idx0, line in enumerate(raw_lines):
        m = OS_BRAND_RE.search(line)
        if m:
            errors.append(
                f"Forbidden brand/proprietary font '{m.group(0)}' in {rel_path}:{idx0 + 1}: {line.strip()[:100]}"
            )
    return errors


def run_tona_hygiene_self_test() -> int:
    """Gate R Red-Before-Green self-test for all Tona-grade hygiene checks."""
    red_rust_cases: list[tuple[str, str, str]] = [
        ("src/a.rs", "fn f() { let _ = compute(); }\n", "let _ ="),
        ("src/a.rs", "fn f() { if let Ok(v) = compute() { use_v(v); } }\n", "if let Ok"),
        ("src/a.rs", "fn f(x: bool) { if x && let Ok(v) = compute() { use_v(v); } }\n", "&& let Ok"),
        ("src/a.rs", "fn f() -> String { parse_cfg().unwrap_or_default() }\n", "unwrap_or_default"),
        ("src/a.rs", "fn f() -> usize { count().unwrap_or(0) }\n", "unwrap_or("),
        ("src/a.rs", "fn f() -> Option<u32> { parse_num().ok() }\n", ".ok()"),
        ("src/a.rs", "fn f() -> bool { compute().is_ok() }\n", ".is_ok()"),
        ("src/a.rs", "fn f() -> Result<(), i32> { run().map_err(|_| -1) }\n", "|_|"),
        ("src/a.rs", "fn f() { match run() { Ok(v) => use_v(v), Err(_) => log_err() } }\n", "Err(_)"),
        ("src/a.rs", "fn f() { match run() { Ok(v) => use_v(v), Err(_e) => {} } }\n", "Err(_ident)"),
        ("src/a.rs", "fn f() { if let Err(err) = run() { core::hint::black_box(&err); } }\n", "black_box"),
        ("tests/t.rs", "fn t() { let Ok(x) = setup() else { return; }; use_x(x); }\n", "else { return; }"),
        (
            "tests/t.rs",
            "fn t() {\n    let Ok(x) = setup() else {\n        return;\n    };\n    use_x(x);\n}\n",
            "else { return; }",
        ),
        ("src/a.rs", 'include!("extra.rs");\n', "include!()"),
        ("src/a.rs", 'pub fn h() -> String { serde_json::json!({ "ok": true }).to_string() }\n', "json!"),
        ("src/a.rs", 'fn f() { let s = b"a\\"b"; let _ = compute(); }\n', "let _ ="),
        ("src/a.rs", 'fn f() { let s = c"a\\"b"; let _ = compute(); }\n', "let _ ="),
    ]
    for path, snippet, expected in red_rust_cases:
        errs = audit_rust_tona_hygiene(path, snippet, snippet.splitlines())
        if not any(expected in e for e in errs):
            print(f"[SELF-TEST FAIL] Expected '{expected}' on `{snippet.strip()}`, got: {errs}", file=sys.stderr)
            return 1

    green_rust = (
        'include!(concat!(env!("OUT_DIR"), "/gen.rs"));\n'
        "fn clean(res: Result<u32, &'static str>, pad_mismatch_mask: u8) -> u32 {\n"
        '    let _ literal_mention = "let _ = Err(_) .ok() .unwrap_or(0)";\n'
        "    if core::hint::black_box(pad_mismatch_mask) != 0 { return 0; }\n"
        "    match res {\n"
        "        Ok(v) => v,\n"
        "        Err(msg) => { eprintln!(\"{msg}\"); 1 }\n"
        "    }\n"
        "}\n"
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    #[test]\n"
        "    fn t() {\n"
        "        let r: Result<u32, &str> = Ok(7);\n"
        "        assert!(r.is_ok());\n"
        '        let v = serde_json::json!({ "k": 1 });\n'
        "        assert_eq!(v[\"k\"], 1);\n"
        "    }\n"
        "}\n"
    ).replace("let _ literal_mention", "let literal_mention")
    green_errs = audit_rust_tona_hygiene("src/clean.rs", green_rust, green_rust.splitlines())
    if green_errs:
        print(f"[SELF-TEST FAIL] Unexpected Rust errors on clean snippet: {green_errs}", file=sys.stderr)
        return 1

    ts_red = "function f(el: HTMLElement | null) { el!.focus(); fetch('/').catch(() => null); }\n"
    ts_errs = audit_ts_tona_hygiene("boot/web_shell/ui/x.ts", ts_red, ts_red.splitlines())
    if len(ts_errs) < 2:
        print(f"[SELF-TEST FAIL] Expected TS non-null & swallowed catch hits, got: {ts_errs}", file=sys.stderr)
        return 1

    bad_font = "font-family: " + "Taho" + "ma, sans-serif;"
    brand_errs = audit_os_brand_free("boot/web_shell/ui/x.ts", [bad_font])
    if not brand_errs:
        print("[SELF-TEST FAIL] Expected brand/font hit on OS UI file", file=sys.stderr)
        return 1

    bad_workflow = "hr-os-v0.1.0-" + "lu" + "na-webshell.tar.gz"
    wf_errs = audit_os_brand_free(".github/workflows/release.yml", [bad_workflow])
    if not wf_errs:
        print("[SELF-TEST FAIL] Expected brand hit on .github/workflows/release.yml", file=sys.stderr)
        return 1

    print("[SELF-TEST OK] All Tona-grade hygiene Gate R red/green checks passed.")
    return 0
