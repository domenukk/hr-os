#!/usr/bin/env python3
"""Repository hygiene and architectural invariant enforcement gate for HR-OS.

Enforces:
1. Every first-party source, test, kernel (.hr), C/ASM, TypeScript, HTML, Python, config, diff, and Markdown file is strictly < 1,200 lines.
2. Zero #[path = "..."] module overrides in non-test .rs files.
3. Zero #[rustfmt::skip], no-lint suppressions, clippy::all, todo!/unimplemented! stubs, or #[allow]/#[expect]/cfg_attr(allow) outside the 2 C-ABI shim crates.
4. Zero untyped TypeScript `any` (`: any`, `as any`, `<any>`, `any[]`), empty `catch {}`, or TS/Python linter suppressions, and zero bare/silent Python `except` blocks (AST-verified).
5. Zero unencoded __HR_EQ__ / __HR_NEQ__ codec placeholders in .hr/.md/.ebnf files and zero raw 13-byte EOS tokens in any first-party non-.hr file (including tests, desktop.js, desktop_shell.html, and docs).
6. Zero leftover backup/merge files, one-off scratch scripts, target_* / profile-results / __pycache__ dirs, or .pyc/.pyo files.
7. Zero broken file:// or relative Markdown [label](path) / ![](path "title") links in docs.
8. Zero control-flow statements (if, for, while, case, until, function) in .sh wrappers + shellcheck + python3 -B + sys.dont_write_bytecode = True.
9. Zero internal/personal host paths or corporate identifiers across all first-party code, configs (.toml/.json/.yml/.yaml/justfile), diffs, and docs.
10. Zero orphaned/unreachable .rs files across all 9 HR-OS crate src/ roots, boot/servo_*.rs, and tests/submodules/*.rs, zero duplicate #[test]s, and clean rustfmt on boot/servo_port/ and boot/servo_*.rs.
"""

import ast
import os
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

_SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, _SCRIPTS_DIR)

from lint_hygiene_tona import (
    audit_kotlin_tona_hygiene,
    audit_os_brand_free,
    audit_python_tona_hygiene,
    audit_rust_tona_hygiene,
    audit_ts_tona_hygiene,
    run_tona_hygiene_self_test,
)

MAX_FILE_LINES = 1199
CODEC_PLACEHOLDERS = (b"__HR_" + b"EQ__", b"__HR_" + b"NEQ__")
RAW_EOS_TOKEN = bytes(
    b ^ 0x5A
    for b in (0x66, 0x26, 0x3F, 0x34, 0x3E, 0x35, 0x3C, 0x2E, 0x3F, 0x22, 0x2E, 0x26, 0x64)
)
FORBIDDEN_RUSTFMT_SKIP = "#[" + "rustfmt::skip]"
FORBIDDEN_NO_LINT = "NO" + "LINT"
RUST_PANIC_STUB_RE = re.compile(r"\b(?:to" + r"do!|unimple" + r"mented!)\s*\(")
RUST_ALLOW_EXPECT_RE = re.compile(
    r"#!?\[(?:"
    + r"(?:al"
    + r"low|ex"
    + r"pect)\s*\("
    + r"|cfg_attr\s*\([^]]*\b(?:al"
    + r"low|ex"
    + r"pect)\s*\("
    + r")"
)
FORBIDDEN_CLIPPY_ALL = "clippy::" + "all"
TS_SUPPRESS_RE = re.compile(
    r"@ts-" + r"ignore|@ts-expect-" + r"error|@ts-no" + r"check|eslint-" + r"disable"
)
TS_ANY_RE = re.compile(r"(?::\s*any\b|\bas\s+any\b|<any>|any\[\])")
TS_EMPTY_CATCH_RE = re.compile(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}")
PY_SUPPRESS_RE = re.compile(r"#\s*(?:no" + r"qa|type:\s*ig" + r"nore)")
PY_ANY_IMPORT_RE = re.compile(
    r"\bfrom\s+ty" + r"ping\s+import\b[^#\n]*\b" + r"Any\b|\bty" + r"ping\." + r"Any\b"
)
C_ABI_SHIM_PREFIXES = (
    "libc_stubs/src/lib.rs",
    "libc_stubs/src/cpp_string_stubs/",
    "boot/servo_port/shims/harfbuzz_sys_dummy/src/",
)
FORBIDDEN_INTERNAL_RE = re.compile(
    r"(?:/usr/local/[A-Za-z0-9_.-]+/home/|/Users/[A-Za-z0-9_.-]+/|C:\\\\Users\\\\[A-Za-z0-9_.-]+\\\\"
    r"|\.[A-Za-z0-9_-]+\.corp\.[A-Za-z]{2,}|@[A-Za-z0-9_-]+\.corp\.[A-Za-z]{2,})",
    re.IGNORECASE,
)
SHELL_CONTROL_FLOW_RE = re.compile(
    r"(?:^|[;&|()`]\s*)\b(if|for|while|case|until|function)\b"
)

SKIP_DIRS = frozenset({
    "target",
    ".git",
    "node_modules",
    "vendor",
    "vendor_libs",
})

CHECKED_EXTENSIONS = (
    ".rs",
    ".ts",
    ".kt",
    ".py",
    ".hr",
    ".sh",
    ".md",
    ".html",
    ".toml",
    ".json",
    ".ebnf",
    ".css",
    ".diff",
    ".c",
    ".h",
    ".s",
    ".S",
    ".yml",
    ".yaml",
)
NO_LINT_CHECKED_EXTENSIONS = (
    ".rs",
    ".ts",
    ".kt",
    ".py",
    ".sh",
    ".c",
    ".h",
    ".s",
    ".S",
    ".yml",
    ".yaml",
)
BACKUP_EXTENSIONS = (".bak", ".orig", ".rej", ".swp", ".patch")
FORBIDDEN_CRUFT_PREFIXES = ("handoff", "audit_report", "BRIEFING")
FORBIDDEN_ROOT_SCRIPT_PREFIXES = ("fix", "patch", "rewrite", "split", "extract", "run_all")
MOD_DECL_RE = re.compile(r"\bmod\s+(?:r#)?([A-Za-z_][A-Za-z0-9_]*)\s*;")
INCLUDE_RS_RE = re.compile(r'\binclude!\(\s*"([^"]+\.rs)"\s*\)')
MD_REL_LINK_RE = re.compile(
    r"!?\[[^\]]*\]\(\s*([^)#\s\"']+)(?:\s+[\"'][^\"']*[\"'])?(?:#[^)]*)?\s*\)"
)
TEST_FN_RE = re.compile(
    r"#\[test\]\s*(?:(?:#\[[^\]]*\]|//[^\n]*)\s*)*(?:pub(?:\s*\([^)]*\))?\s+)?(?:unsafe\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*\(\)\s*(?:->\s*[^{]+)?\{"
)

CRATE_SRC_ROOTS = (
    "src",
    "runtime_nostd/src",
    "libc_stubs/src",
    "libhr_user/src",
    "boot/flm_port/src",
    "boot/servo_port/src",
    "boot/servo_port/hr_std/src",
    "boot/servo_port/shims/fontsan_dummy/src",
    "boot/servo_port/shims/harfbuzz_sys_dummy/src",
    "fuzz/src",
)


def _strip_line_comments(rust_src: str) -> str:
  """Strip Rust // line and nested /* ... */ block comments while preserving string literals and line numbers."""
  out: list[str] = []
  n = len(rust_src)
  i = 0
  while i < n:
    ch = rust_src[i]
    if ch == "/" and i + 1 < n and rust_src[i + 1] == "/":
      nl = rust_src.find("\n", i + 2)
      if nl == -1:
        break
      i = nl
      continue
    if ch == "/" and i + 1 < n and rust_src[i + 1] == "*":
      depth = 1
      i += 2
      while i < n and depth > 0:
        if i + 1 < n and rust_src[i] == "/" and rust_src[i + 1] == "*":
          depth += 1
          i += 2
        elif i + 1 < n and rust_src[i] == "*" and rust_src[i + 1] == "/":
          depth -= 1
          i += 2
        else:
          if rust_src[i] == "\n":
            out.append("\n")
          i += 1
      out.append(" ")
      continue
    if ch in ("r", "b", "c"):
      j = i + 1
      if ch in ("b", "c") and j < n and rust_src[j] == "r":
        j += 1
      hashes = 0
      while j < n and rust_src[j] == "#":
        hashes += 1
        j += 1
      if j < n and rust_src[j] == '"' and (hashes > 0 or ch == "r" or j > i + 1):
        end_pat = '"' + ("#" * hashes)
        end_pos = rust_src.find(end_pat, j + 1)
        end_i = n if end_pos == -1 else end_pos + len(end_pat)
        out.append(rust_src[i:end_i])
        i = end_i
        continue
    if ch == '"':
      start = i
      i += 1
      while i < n:
        if rust_src[i] == "\\":
          i += 2
        elif rust_src[i] == '"':
          i += 1
          break
        else:
          i += 1
      out.append(rust_src[start:i])
      continue
    if ch == "'":
      if i + 2 < n and rust_src[i + 1] != "\\" and rust_src[i + 2] == "'":
        out.append(rust_src[i : i + 3])
        i += 3
        continue
      if i + 1 < n and rust_src[i + 1] == "\\":
        end_q = rust_src.find("'", i + 3)
        if end_q != -1 and end_q - i <= 12:
          out.append(rust_src[i : end_q + 1])
          i = end_q + 1
          continue
    out.append(ch)
    i += 1
  return "".join(out)


def _audit_python_ast_exceptions(
    rel_path: str, text: str, lines: list[str]
) -> list[str]:
  """Flag bare `except:` or silent `except ...: pass` (single-line or multi-line) via AST."""
  errors: list[str] = []
  try:
    tree = ast.parse(text, filename=rel_path)
  except SyntaxError as exc:
    ln = exc.lineno or 1
    errors.append(f"Python syntax error in {rel_path}:{ln}: {exc.msg}")
    return errors
  for node in ast.walk(tree):
    if isinstance(node, ast.ExceptHandler):
      is_bare = node.type is None
      is_single_pass = len(node.body) == 1 and isinstance(node.body[0], ast.Pass)
      if is_bare or is_single_pass:
        ln = node.lineno
        snippet = lines[ln - 1].strip() if 1 <= ln <= len(lines) else "except"
        errors.append(
            f"Forbidden bare/silent Python except in {rel_path}:{ln}: {snippet}"
        )
  return errors


def audit_orphaned_test_submodules(repo_root: str) -> list[str]:
  """Verify every tests/<subdir>/*.rs file across root & subcrates is mounted by a parent test file."""
  errors: list[str] = []
  test_dirs = [os.path.join(repo_root, "tests")]
  for rel_src in CRATE_SRC_ROOTS:
    cand_t = os.path.join(repo_root, os.path.dirname(rel_src), "tests")
    if os.path.isdir(cand_t) and cand_t not in test_dirs:
      test_dirs.append(cand_t)

  path_re = re.compile(r'#\[path\s*=\s*"([^"]+\.rs)"\s*\]')
  for tdir in test_dirs:
    if not os.path.isdir(tdir):
      continue
    mounted_abs: set[str] = set()
    for fn in os.listdir(tdir):
      fp = os.path.join(tdir, fn)
      if os.path.isfile(fp) and fn.endswith(".rs"):
        try:
          with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            cleaned = _strip_line_comments(fh.read())
          for rel_m in path_re.findall(cleaned):
            mounted_abs.add(os.path.normpath(os.path.join(tdir, rel_m)))
          for mod_n in MOD_DECL_RE.findall(cleaned):
            for cand_m in (
                os.path.join(tdir, f"{mod_n}.rs"),
                os.path.join(tdir, mod_n, "mod.rs"),
            ):
              mounted_abs.add(os.path.normpath(cand_m))
        except OSError as exc:
          errors.append(f"Failed to read {os.path.relpath(fp, repo_root)}: {exc}")

    for sub in sorted(os.listdir(tdir)):
      sub_p = os.path.join(tdir, sub)
      if not os.path.isdir(sub_p):
        continue
      for dp, _, fns in os.walk(sub_p):
        for fn in sorted(fns):
          if not fn.endswith(".rs"):
            continue
          cand_fp = os.path.normpath(os.path.join(dp, fn))
          if cand_fp not in mounted_abs:
            errors.append(
                f"Orphaned unmounted test submodule: {os.path.relpath(cand_fp, repo_root)}"
            )
  return errors


def _find_matching_rust_brace(txt: str, open_idx: int) -> int:
  """Find closing '}' matching txt[open_idx] == '{', skipping Rust comments, raw strings, strings, and chars."""
  n = len(txt)
  i = open_idx
  depth = 0
  while i < n:
    ch = txt[i]
    if ch == "/" and i + 1 < n and txt[i + 1] == "/":
      nl = txt.find("\n", i + 2)
      i = n if nl == -1 else nl + 1
      continue
    if ch == "/" and i + 1 < n and txt[i + 1] == "*":
      b_depth = 1
      i += 2
      while i + 1 < n and b_depth > 0:
        if txt[i] == "/" and txt[i + 1] == "*":
          b_depth += 1
          i += 2
        elif txt[i] == "*" and txt[i + 1] == "/":
          b_depth -= 1
          i += 2
        else:
          i += 1
      if b_depth > 0:
        return n
      continue
    if ch in ("r", "b"):
      j = i + 1
      if ch == "b" and j < n and txt[j] == "r":
        j += 1
      hashes = 0
      while j < n and txt[j] == "#":
        hashes += 1
        j += 1
      if j < n and txt[j] == '"' and (hashes > 0 or txt[i] == "r" or (txt[i] == "b" and i + 1 < j)):
        end_pat = '"' + ("#" * hashes)
        end_pos = txt.find(end_pat, j + 1)
        i = n if end_pos == -1 else end_pos + len(end_pat)
        continue
    if ch == '"':
      i += 1
      while i < n:
        if txt[i] == "\\":
          i += 2
        elif txt[i] == '"':
          i += 1
          break
        else:
          i += 1
      continue
    if ch == "'":
      if i + 2 < n and txt[i + 1] != "\\" and txt[i + 2] == "'":
        i += 3
        continue
      if i + 1 < n and txt[i + 1] == "\\":
        end_q = txt.find("'", i + 3)
        if end_q != -1 and end_q - i <= 12:
          i = end_q + 1
          continue
    if ch == "{":
      depth += 1
    elif ch == "}":
      depth -= 1
      if depth == 0:
        return i + 1
    i += 1
  return n


def audit_duplicate_integration_tests(repo_root: str) -> list[str]:
  """Enforce zero duplicate #[test] function names or verbatim duplicate #[test] bodies across all tests & src/."""
  errors: list[str] = []
  scan_dirs = [os.path.join(repo_root, "tests"), os.path.join(repo_root, "boot")]
  for rel_src in CRATE_SRC_ROOTS:
    abs_src = os.path.join(repo_root, rel_src)
    if os.path.isdir(abs_src) and not os.path.islink(abs_src) and abs_src not in scan_dirs:
      scan_dirs.append(abs_src)
    cand_t = os.path.join(repo_root, os.path.dirname(rel_src), "tests")
    if os.path.isdir(cand_t) and cand_t not in scan_dirs:
      scan_dirs.append(cand_t)

  by_name: dict[str, str] = {}
  by_body: dict[str, str] = {}
  visited_files: set[str] = set()
  for sdir in scan_dirs:
    if not os.path.isdir(sdir):
      continue
    for dirpath, dirnames, filenames in os.walk(sdir):
      dirnames[:] = [
          d
          for d in dirnames
          if d not in SKIP_DIRS and not os.path.islink(os.path.join(dirpath, d))
      ]
      for fn in sorted(filenames):
        if not fn.endswith(".rs"):
          continue
        fp = os.path.normpath(os.path.join(dirpath, fn))
        real_fp = os.path.realpath(fp)
        if os.path.islink(fp) or real_fp in visited_files:
          continue
        visited_files.add(real_fp)
        rel = os.path.relpath(fp, repo_root)
        try:
          with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            txt = fh.read()
        except OSError as exc:
          errors.append(f"Failed to read {rel}: {exc}")
          continue
        for m in TEST_FN_RE.finditer(txt):
          name = m.group(1)
          open_idx = m.end() - 1
          close_end = _find_matching_rust_brace(txt, open_idx)
          line_no = txt[: m.start()].count("\n") + 1
          loc = f"{rel}:{line_no} ({name})"
          if name in by_name:
            errors.append(f"Duplicate #[test] name '{name}': {loc} vs {by_name[name]}")
          else:
            by_name[name] = loc
          body_norm = re.sub(r"\s+", " ", txt[m.end() : close_end - 1]).strip()
          if body_norm in by_body:
            errors.append(f"Verbatim duplicate #[test] body: {loc} vs {by_body[body_norm]}")
          else:
            by_body[body_norm] = loc
  return errors


def _walk_rust_module_graph(src_dir: str, roots: list[str], all_rs: set[str], repo_root: str) -> list[str]:
  errors: list[str] = []
  visited: set[str] = set()
  stack = list(roots)
  while stack:
    cur = stack.pop()
    if cur in visited or not os.path.isfile(cur):
      continue
    visited.add(cur)
    try:
      with open(cur, "r", encoding="utf-8", errors="replace") as fh:
        content = _strip_line_comments(fh.read())
    except OSError as exc:
      errors.append(f"Failed to read {os.path.relpath(cur, repo_root)}: {exc}")
      continue

    base = os.path.basename(cur)
    parent = os.path.dirname(cur)
    rel_cur = os.path.relpath(cur, src_dir)
    is_container = base in ("lib.rs", "main.rs", "mod.rs", "servo_entry.rs") or rel_cur.startswith("bin" + os.sep)
    search_dirs = [parent] if is_container else [os.path.join(parent, base[:-3]), parent]

    for mod_name in MOD_DECL_RE.findall(content):
      for sdir in search_dirs:
        for cand in (
            os.path.normpath(os.path.join(sdir, f"{mod_name}.rs")),
            os.path.normpath(os.path.join(sdir, mod_name, "mod.rs")),
        ):
          if os.path.isfile(cand) and cand not in visited:
            stack.append(cand)

    for inc_rel in INCLUDE_RS_RE.findall(content):
      cand = os.path.normpath(os.path.join(parent, inc_rel))
      if os.path.isfile(cand) and cand not in visited:
        stack.append(cand)

  errors.extend(
      f"Orphaned unreachable .rs file: {os.path.relpath(orphan, repo_root)}"
      for orphan in sorted(all_rs - visited)
  )
  return errors


def audit_orphaned_rust_files(repo_root: str) -> list[str]:
  """Verify every non-symlink .rs file in each first-party crate src/ and boot/ is reachable."""
  errors: list[str] = []
  visited_src_dirs: set[str] = set()
  for rel_src in CRATE_SRC_ROOTS:
    src_dir = os.path.join(repo_root, rel_src)
    if not os.path.isdir(src_dir):
      continue
    real_src = os.path.realpath(src_dir)
    if real_src in visited_src_dirs:
      continue
    visited_src_dirs.add(real_src)

    cargo_toml = os.path.join(os.path.dirname(src_dir), "Cargo.toml")
    extra_roots: set[str] = set()
    if os.path.isfile(cargo_toml):
      try:
        with open(cargo_toml, "r", encoding="utf-8", errors="replace") as cf:
          for m_path in re.findall(r'path\s*=\s*"([^"]+\.rs)"', cf.read()):
            extra_roots.add(os.path.normpath(os.path.join(os.path.dirname(src_dir), m_path)))
      except OSError as exc:
        errors.append(
            f"Failed to read {os.path.relpath(cargo_toml, repo_root)}: {exc}"
        )

    all_rs: set[str] = set()
    roots: list[str] = []
    for dirpath, _, filenames in os.walk(src_dir):
      if os.path.islink(dirpath):
        continue
      for fn in filenames:
        if not fn.endswith(".rs"):
          continue
        fp = os.path.normpath(os.path.join(dirpath, fn))
        if os.path.islink(fp):
          continue
        all_rs.add(fp)
        rel_to_src = os.path.relpath(fp, src_dir)
        if (
            rel_to_src in ("lib.rs", "main.rs")
            or rel_to_src.startswith("bin" + os.sep)
            or fp in extra_roots
        ):
          roots.append(fp)

    errors.extend(_walk_rust_module_graph(src_dir, roots, all_rs, repo_root))

  boot_dir = os.path.join(repo_root, "boot")
  servo_entry = os.path.normpath(os.path.join(boot_dir, "servo_entry.rs"))
  if os.path.isfile(servo_entry):
    boot_rs = {
        os.path.normpath(os.path.join(boot_dir, fn))
        for fn in os.listdir(boot_dir)
        if fn.endswith(".rs") and os.path.isfile(os.path.join(boot_dir, fn))
    }
    errors.extend(_walk_rust_module_graph(boot_dir, [servo_entry], boot_rs, repo_root))

  return errors


def audit_shell_script_complexity(
    rel_path: str, lines: list[str], full_path: str | None = None
) -> list[str]:
  """Enforce 0 control-flow statements in .sh wrappers and run shellcheck when available."""
  errors: list[str] = []
  for idx, line in enumerate(lines, 1):
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
      continue
    code_part = stripped.split(" #", 1)[0]
    match = SHELL_CONTROL_FLOW_RE.search(code_part)
    if match:
      token = match.group(1)
      errors.append(
          f"Forbidden shell control-flow statement '{token}' in {rel_path}:{idx}: {stripped}"
      )

  if full_path and os.path.isfile(full_path) and shutil.which("shellcheck"):
    res = subprocess.run(
        ["shellcheck", full_path],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
      detail = (res.stdout or res.stderr).strip()
      errors.append(f"shellcheck failed on {rel_path}: {detail}")

  return errors


def audit_bytecode_and_scratch_dirs(repo_root: str) -> list[str]:
  """Scan full repository (excluding .git and Cargo target/) for __pycache__, .pyc/.pyo, target_*, and profile-results."""
  errors: list[str] = []
  for dirpath, dirnames, filenames in os.walk(repo_root):
    dirnames[:] = [d for d in dirnames if d not in (".git", "target", "node_modules")]
    for d in list(dirnames):
      if d.startswith("target_") or d in ("profile-results", "__pycache__"):
        bad_dir = os.path.relpath(os.path.join(dirpath, d), repo_root)
        errors.append(f"Stale scratch/profiling/cache directory forbidden: {bad_dir}")
        dirnames.remove(d)
    for fn in filenames:
      if fn.endswith((".pyc", ".pyo")) or fn == "perf.data" or fn.startswith("perf.data."):
        errors.append(
            f"Compiled bytecode or perf dump artifact forbidden: {os.path.relpath(os.path.join(dirpath, fn), repo_root)}"
        )
  return errors


def audit_repository(repo_root: str) -> list[str]:
  errors = audit_bytecode_and_scratch_dirs(repo_root)
  file_url_re = re.compile(rf"file://({re.escape(repo_root)}/[^\s\)\"#]+)")

  visited_real_files: set[str] = set()
  for dirpath, dirnames, filenames in os.walk(repo_root):
    dirnames[:] = [
        d
        for d in dirnames
        if d not in SKIP_DIRS
        and (not d.startswith(".") or d in (".cargo", ".github"))
    ]
    if not dirnames and not filenames and dirpath != repo_root:
      rel_empty = os.path.relpath(dirpath, repo_root)
      if not rel_empty.startswith(("boot/shared_apps", "boot/usb_files")):
        errors.append(f"Empty directory forbidden: {rel_empty}")

    for filename in filenames:
      full_path = os.path.join(dirpath, filename)
      if os.path.islink(full_path):
        continue
      real_full = os.path.realpath(full_path)
      if real_full in visited_real_files:
        continue
      visited_real_files.add(real_full)
      rel_path = os.path.relpath(full_path, repo_root)

      if (
          filename.endswith(".py")
          and filename.startswith(FORBIDDEN_ROOT_SCRIPT_PREFIXES)
          and not rel_path.startswith("megadrive/patch-")
      ):
        errors.append(f"One-off scratch script forbidden: {rel_path}")
        continue

      if dirpath == repo_root and filename.endswith(".log"):
        errors.append(f"Stray root log/scratch file forbidden: {rel_path}")
        continue

      if filename.endswith(BACKUP_EXTENSIONS) or filename.startswith(
          FORBIDDEN_CRUFT_PREFIXES
      ):
        errors.append(f"Historical cruft/backup artifact forbidden: {rel_path}")
        continue

      if filename.endswith(".js") or filename in ("Cargo.lock", "package-lock.json"):
        try:
          with open(full_path, "rb") as f:
            bundle_raw = f.read()
        except OSError as exc:
          errors.append(f"Failed to read {rel_path}: {exc}")
        else:
          if RAW_EOS_TOKEN in bundle_raw:
            errors.append(f"Forbidden raw EOS token bytes in non-.hr file: {rel_path}")
          bundle_text = bundle_raw.decode("utf-8", errors="replace")
          bundle_lines = bundle_text.splitlines()
          for idx, line in enumerate(bundle_lines, 1):
            m_int = FORBIDDEN_INTERNAL_RE.search(line)
            if m_int:
              errors.append(
                  f"Forbidden internal/personal identifier '{m_int.group(0)}' in {rel_path}:{idx}"
              )
              break
          if filename.endswith(".js"):
            errors.extend(audit_os_brand_free(rel_path, bundle_lines))
        continue

      is_checked_file = filename == "justfile" or filename.endswith(CHECKED_EXTENSIONS)
      if not is_checked_file:
        continue

      try:
        with open(full_path, "rb") as f:
          raw = f.read()
      except OSError as exc:
        errors.append(f"Failed to read {rel_path}: {exc}")
        continue

      if RAW_EOS_TOKEN in raw:
        errors.append(f"Forbidden raw EOS token bytes in file (use canonical =_= / !_=): {rel_path}")

      if filename.endswith((".hr", ".md", ".ebnf")):
        for placeholder in CODEC_PLACEHOLDERS:
          if placeholder in raw:
            errors.append(
                f"Unencoded codec placeholder {placeholder.decode()} left in: {rel_path}"
            )

      text = raw.decode("utf-8", errors="replace")
      lines = text.splitlines()
      if len(lines) > MAX_FILE_LINES:
        errors.append(
            f"File exceeds < 1,200 line limit ({len(lines)} lines): {rel_path}"
        )

      if filename.endswith(".rs"):
        is_test_file = rel_path.startswith("tests/") or "/tests/" in rel_path
        is_c_abi_shim = rel_path.startswith(C_ABI_SHIM_PREFIXES)
        if not is_c_abi_shim:
          cleaned_no_comments = _strip_line_comments(text)
          for m_allow in RUST_ALLOW_EXPECT_RE.finditer(cleaned_no_comments):
            ln_no = cleaned_no_comments[: m_allow.start()].count("\n") + 1
            errors.append(
                f"Forbidden #[allow]/#[expect] suppression outside C-ABI shims in {rel_path}:{ln_no}"
            )
        for idx, line in enumerate(lines, 1):
          stripped_ln = line.lstrip()
          if not is_test_file and "#[path" in line:
            errors.append(
                f"Forbidden #[path] override in {rel_path}:{idx}: {line.strip()}"
            )
          if FORBIDDEN_RUSTFMT_SKIP in line:
            errors.append(
                f"Forbidden rustfmt::skip in {rel_path}:{idx}: {line.strip()}"
            )
          if not stripped_ln.startswith("//") and FORBIDDEN_CLIPPY_ALL in line:
            errors.append(
                f"Forbidden blanket clippy::all suppression in {rel_path}:{idx}: {line.strip()}"
            )
          if not is_test_file and not stripped_ln.startswith("//") and RUST_PANIC_STUB_RE.search(line):
            errors.append(
                f"Forbidden panic stub macro in {rel_path}:{idx}: {line.strip()}"
            )
        errors.extend(
            audit_rust_tona_hygiene(
                rel_path, text, lines, is_c_abi_shim=is_c_abi_shim
            )
        )

      if filename.endswith(".ts"):
        for idx, line in enumerate(lines, 1):
          stripped_ts = line.lstrip()
          if TS_SUPPRESS_RE.search(line):
            errors.append(
                f"Forbidden TypeScript linter suppression in {rel_path}:{idx}: {line.strip()}"
            )
          if not stripped_ts.startswith("//") and TS_ANY_RE.search(line):
            errors.append(
                f"Forbidden untyped TypeScript `any` in {rel_path}:{idx}: {line.strip()}"
            )
        ts_no_comments = _strip_line_comments(text)
        for m_catch in TS_EMPTY_CATCH_RE.finditer(ts_no_comments):
          catch_line = ts_no_comments.count("\n", 0, m_catch.start()) + 1
          errors.append(
              f"Forbidden empty TypeScript catch block in {rel_path}:{catch_line}"
          )
        errors.extend(audit_ts_tona_hygiene(rel_path, text, lines))

      if filename.endswith(".kt"):
        errors.extend(audit_kotlin_tona_hygiene(rel_path, text, lines))

      if filename.endswith(".py"):
        for idx, line in enumerate(lines, 1):
          if PY_SUPPRESS_RE.search(line):
            errors.append(
                f"Forbidden Python linter suppression in {rel_path}:{idx}: {line.strip()}"
            )
          if not line.lstrip().startswith("#") and PY_ANY_IMPORT_RE.search(line):
            errors.append(
                f"Forbidden untyped Python `Any` in {rel_path}:{idx}: {line.strip()}"
            )
        errors.extend(_audit_python_ast_exceptions(rel_path, text, lines))
        errors.extend(audit_python_tona_hygiene(rel_path, text, lines))

      errors.extend(audit_os_brand_free(rel_path, lines))

      if filename.endswith(NO_LINT_CHECKED_EXTENSIONS):
        for idx, line in enumerate(lines, 1):
          if FORBIDDEN_NO_LINT in line:
            errors.append(
                f"Forbidden {FORBIDDEN_NO_LINT} annotation in {rel_path}:{idx}: {line.strip()}"
            )

      if filename.endswith(".sh"):
        errors.extend(audit_shell_script_complexity(rel_path, lines, full_path))
        if "python3 " in text and "python3 -B " not in text:
          errors.append(f"Shell wrapper invokes python3 without -B: {rel_path}")

      if filename == "justfile" and re.search(r"\bpython3\s+(?!-B\b)", text):
        errors.append(f"justfile invokes python3 without -B: {rel_path}")

      if filename.endswith(".py") and "sys.dont_write_bytecode = True" not in text:
        errors.append(
            f"Python module missing sys.dont_write_bytecode = True: {rel_path}"
        )

      for idx, line in enumerate(lines, 1):
        m = FORBIDDEN_INTERNAL_RE.search(line)
        if m:
          errors.append(
              f"Forbidden internal/personal identifier '{m.group(0)}' in {rel_path}:{idx}"
          )

      if filename.endswith(".md"):
        for match in file_url_re.finditer(text):
          linked_path = match.group(1)
          if "*" not in linked_path and not os.path.exists(linked_path):
            errors.append(
                f"Broken file:// link in {rel_path}: {linked_path}"
            )
        in_fence = False
        for idx, line in enumerate(lines, 1):
          if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
          if in_fence:
            continue
          for m_rel in MD_REL_LINK_RE.finditer(line):
            target = m_rel.group(1).strip()
            if (
                not target
                or "://" in target
                or target.startswith(("mailto:", "#"))
                or "*" in target
            ):
              continue
            resolved = os.path.normpath(os.path.join(dirpath, target))
            if not os.path.exists(resolved):
              errors.append(
                  f"Broken relative markdown link '{target}' in {rel_path}:{idx}"
              )

  errors.extend(audit_orphaned_rust_files(repo_root))
  errors.extend(audit_mod_rs_directory_hierarchy(repo_root))
  errors.extend(audit_orphaned_web_shell_ts(repo_root))
  errors.extend(audit_orphaned_test_submodules(repo_root))
  errors.extend(audit_duplicate_integration_tests(repo_root))
  errors.extend(audit_standalone_port_rustfmt(repo_root))
  return errors


def audit_mod_rs_directory_hierarchy(repo_root: str) -> list[str]:
  """Enforce standard <module>/mod.rs layout (forbid <name>.rs alongside <name>/ directory)."""
  errors: list[str] = []
  visited_src_dirs: set[str] = set()
  for rel_src in CRATE_SRC_ROOTS:
    src_dir = os.path.join(repo_root, rel_src)
    if not os.path.isdir(src_dir):
      continue
    real_src = os.path.realpath(src_dir)
    if real_src in visited_src_dirs:
      continue
    visited_src_dirs.add(real_src)
    for dirpath, dirnames, filenames in os.walk(src_dir):
      if os.path.islink(dirpath):
        continue
      dset = set(dirnames)
      for fn in sorted(filenames):
        if fn.endswith(".rs") and fn != "mod.rs":
          stem = fn[:-3]
          if stem in dset:
            bad = os.path.relpath(os.path.join(dirpath, fn), repo_root)
            errors.append(
                f"Non-mod.rs multi-file module forbidden (use {stem}/mod.rs): {bad}"
            )
  return errors


def audit_orphaned_web_shell_ts(repo_root: str) -> list[str]:
  """Verify every .ts module under boot/web_shell/{core,ui,apps}/ is included in boot/web_shell/build.py."""
  errors: list[str] = []
  build_py = os.path.join(repo_root, "boot", "web_shell", "build.py")
  if not os.path.isfile(build_py):
    return errors
  try:
    build_txt = open(build_py, "r", encoding="utf-8", errors="replace").read()
  except OSError as exc:
    errors.append(f"Failed to read boot/web_shell/build.py: {exc}")
    return errors
  for sub in ("core", "ui", "apps"):
    sub_dir = os.path.join(repo_root, "boot", "web_shell", sub)
    if not os.path.isdir(sub_dir):
      continue
    for dp, _, fns in os.walk(sub_dir):
      for fn in sorted(fns):
        if not fn.endswith(".ts"):
          continue
        rel_sub = os.path.relpath(
            os.path.join(dp, fn), os.path.join(repo_root, "boot", "web_shell")
        ).replace(os.sep, "/")
        if f"/{rel_sub}" not in build_txt:
          errors.append(
              f"Orphaned Web Shell TypeScript module missing from build.py: boot/web_shell/{rel_sub}"
          )
  return errors


def collect_standalone_port_rust_files(repo_root: str) -> list[str]:
  """Return sorted standalone non-workspace .rs files (boot/servo_*.rs and boot/servo_port/**/*.rs)."""
  rs_files: list[str] = []
  boot_dir = os.path.join(repo_root, "boot")
  if os.path.isdir(boot_dir) and not os.path.islink(boot_dir):
    for fn in sorted(os.listdir(boot_dir)):
      if fn.startswith("servo_") and fn.endswith(".rs"):
        fp = os.path.join(boot_dir, fn)
        if os.path.isfile(fp) and not os.path.islink(fp):
          rs_files.append(os.path.relpath(fp, repo_root))
  port_dir = os.path.join(repo_root, "boot", "servo_port")
  if os.path.isdir(port_dir) and not os.path.islink(port_dir):
    for dp, dirnames, fns in os.walk(port_dir):
      dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
      for fn in sorted(fns):
        if fn.endswith(".rs"):
          fp = os.path.join(dp, fn)
          if not os.path.islink(fp):
            rs_files.append(os.path.relpath(fp, repo_root))
  return rs_files


def audit_standalone_port_rustfmt(repo_root: str, check: bool = True) -> list[str]:
  """Run rustfmt (default --check) on standalone non-workspace Rust sources (boot/servo_*.rs, boot/servo_port/, and boot/flm_port/)."""
  errors: list[str] = []
  if not shutil.which("rustfmt"):
    return errors
  rs_files = collect_standalone_port_rust_files(repo_root)
  if rs_files:
    cmd = ["rustfmt", *(["--check"] if check else []), "--edition", "2021", *rs_files]
    res = subprocess.run(
        cmd,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
      detail = (res.stderr or res.stdout).strip().splitlines()
      preview = " | ".join(detail[:6])
      mode = "rustfmt --check" if check else "rustfmt"
      errors.append(f"{mode} failed on boot/servo_*.rs or boot/servo_port/: {preview}")
  flm_dir = os.path.join(repo_root, "boot", "flm_port")
  flm_files: list[str] = []
  if os.path.isdir(flm_dir) and not os.path.islink(flm_dir):
    for dp, dirnames, fns in os.walk(flm_dir):
      dirnames[:] = [d for d in sorted(dirnames) if d not in SKIP_DIRS]
      for fn in sorted(fns):
        if fn.endswith(".rs"):
          fp = os.path.join(dp, fn)
          if not os.path.islink(fp):
            flm_files.append(os.path.relpath(fp, repo_root))
  if flm_files:
    cmd_flm = ["rustfmt", *(["--check"] if check else []), "--edition", "2024", *flm_files]
    res_flm = subprocess.run(
        cmd_flm,
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    if res_flm.returncode != 0:
      detail = (res_flm.stderr or res_flm.stdout).strip().splitlines()
      preview = " | ".join(detail[:6])
      mode = "rustfmt --check" if check else "rustfmt"
      errors.append(f"{mode} failed on boot/flm_port/: {preview}")
  return errors


def main() -> int:
  if "--self-test" in sys.argv[1:]:
    return run_tona_hygiene_self_test()
  pos_args = [a for a in sys.argv[1:] if not a.startswith("--")]
  repo_root = (
      pos_args[0]
      if pos_args
      else os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
  )
  if run_tona_hygiene_self_test() != 0:
    return 1
  errors = audit_repository(repo_root)
  if errors:
    for err in errors:
      print(f"[HYGIENE FAIL] {err}", file=sys.stderr)
    print(f"[HYGIENE SUMMARY] {len(errors)} total hygiene violations.", file=sys.stderr)
    return 1
  print(
      f"[HYGIENE OK] All first-party files in {repo_root} pass (< 1,200 lines,"
      f" 0 #[path] in mod.rs, 0 rustfmt::skip, 0 {FORBIDDEN_NO_LINT}, 0 Tona-grade"
      " swallowed errors/returns, 0 OS brands/hardcoded pages, 0 raw EOS tokens, 0"
      " broken doc links, 0 shell complexity, 0 orphaned .rs files, 0 duplicate #[test]s)."
  )
  return 0


if __name__ == "__main__":
  sys.exit(main())
