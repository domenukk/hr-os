#!/usr/bin/env python3
"""Build and verify the HR-OS static landing page and live browser OS bundle."""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

ASSET_REF_RE = re.compile(r"""["'](assets/[A-Za-z0-9_./-]+)["']""")
DISALLOWED_SVG_TAGS: frozenset[str] = frozenset({"script", "foreignObject"})

sys.dont_write_bytecode = True

SITE_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = SITE_DIR.parent


def resolve_hr_lang_root() -> pathlib.Path:
    raw = os.environ.get("HR_LANG_ROOT", "").strip()
    if raw:
        return pathlib.Path(raw).expanduser().resolve()
    return (PROJECT_ROOT.parent / "hr-lang").resolve()


RAW_EOS_EQ = bytes(
    b ^ 0x5A
    for b in (0x66, 0x26, 0x3F, 0x34, 0x3E, 0x35, 0x3C, 0x2E, 0x3F, 0x22, 0x2E, 0x26, 0x64)
)
WASM_SOURCE_WATCH_PATHS: tuple[str, ...] = (
    "hr-frontend/Cargo.toml",
    "hr-frontend/src",
    "src/ast",
    "src/borrow_checker",
    "src/consent",
    "src/error.rs",
    "src/formatter",
    "src/lexer",
    "src/middle/desugar",
    "src/mir",
    "src/optimizer",
    "src/parser",
    "src/span.rs",
    "src/types",
    "src/wasm_codegen",
)
WEBSHELL_SOURCE_WATCH_PATHS: tuple[str, ...] = (
    "boot/web_shell/build.py",
    "boot/web_shell/desktop_shell.template.html",
    "boot/web_shell/desktop_shell.ts",
    "boot/web_shell/core",
    "boot/web_shell/apps",
    "boot/web_shell/ui",
    "boot/src/apps",
    "boot/src/userspace/drivers/usb_msd_drv.hr",
)


def _is_output_stale(
    output_path: pathlib.Path,
    watch_paths: tuple[str, ...],
    suffixes: tuple[str, ...],
    base_root: pathlib.Path = PROJECT_ROOT,
) -> bool:
    if not output_path.is_file():
        return True
    out_mtime = output_path.stat().st_mtime
    for rel in watch_paths:
        target = base_root / rel
        if target.is_file():
            if target.stat().st_mtime > out_mtime:
                return True
        elif target.is_dir():
            for root, _dirs, files in os.walk(target):
                for fname in files:
                    if fname.endswith(suffixes):
                        cand = pathlib.Path(root) / fname
                        if cand.is_file() and cand.stat().st_mtime > out_mtime:
                            return True
    return False


def _resolve_tsc() -> list[str]:
    local_tsc = PROJECT_ROOT / "boot/web_shell/node_modules/.bin/tsc"
    if local_tsc.is_file():
        return [str(local_tsc)]
    global_tsc = shutil.which("tsc")
    if global_tsc:
        return [global_tsc]
    return ["npx", "--yes", "typescript", "--"]


def _resolve_wasm_toolchain() -> str | None:
    rustup = shutil.which("rustup")
    if not rustup:
        return None
    for candidate in (os.environ.get("RUSTUP_TOOLCHAIN", ""), "stable", "nightly"):
        if not candidate:
            continue
        res = subprocess.run(
            [rustup, "target", "list", "--toolchain", candidate, "--installed"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and "wasm32-unknown-unknown" in res.stdout.splitlines():
            return candidate
    return None


def _optimize_wasm_file(wasm_path: pathlib.Path, level: str = "-Oz") -> tuple[int, int]:
    """Optimize `wasm_path` in place via `wasm-opt` when installed and verified by `WebAssembly.validate`."""
    before = wasm_path.stat().st_size
    wasm_opt = shutil.which("wasm-opt")
    if not wasm_opt:
        return before, before
    with tempfile.NamedTemporaryFile(suffix=".wasm", dir=str(wasm_path.parent), delete=False) as tf:
        tmp_out = pathlib.Path(tf.name)
    try:
        res = subprocess.run(
            [
                wasm_opt,
                level,
                "--enable-bulk-memory",
                "--enable-sign-ext",
                "--enable-mutable-globals",
                "--enable-nontrapping-float-to-int",
                str(wasm_path),
                "-o",
                str(tmp_out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0 and tmp_out.is_file():
            data = tmp_out.read_bytes()
            if len(data) >= 8 and data[:8] == b"\x00asm\x01\x00\x00\x00" and len(data) <= before:
                val = subprocess.run(
                    [
                        "node",
                        "-e",
                        "const fs=require('fs'); process.exit(WebAssembly.validate(fs.readFileSync(process.argv[1]))?0:1);",
                        str(tmp_out),
                    ],
                    capture_output=True,
                    check=False,
                )
                if val.returncode == 0:
                    tmp_out.replace(wasm_path)
                    os.chmod(wasm_path, 0o644)
                    return before, len(data)
    finally:
        if tmp_out.exists():
            tmp_out.unlink()
    return before, before


def ensure_hr_frontend_wasm(skip_rebuild: bool = False) -> pathlib.Path:
    hr_lang_root = resolve_hr_lang_root()
    wasm_path = (
        hr_lang_root / "hr-frontend/target/wasm32-unknown-unknown/release/hr_frontend.wasm"
    )
    needs_build = (not wasm_path.is_file()) or (
        not skip_rebuild
        and _is_output_stale(
            wasm_path, WASM_SOURCE_WATCH_PATHS, (".rs", ".toml"), base_root=hr_lang_root
        )
    )
    if not needs_build:
        return wasm_path
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(hr_lang_root / "hr-frontend/target")
    toolchain = _resolve_wasm_toolchain()
    if toolchain:
        env["RUSTUP_TOOLCHAIN"] = toolchain
    cargo_cmd = ["cargo", "rustc"]
    if (
        os.environ.get("CARGO_NET_OFFLINE") == "true"
        or (hr_lang_root / "target/.cargo_home_mirror").exists()
    ):
        cargo_cmd.append("--offline")
    cargo_cmd.extend([
        "--lib",
        "--crate-type",
        "cdylib",
        "--manifest-path",
        str(hr_lang_root / "hr-frontend/Cargo.toml"),
        "--target",
        "wasm32-unknown-unknown",
        "--release",
        "-j",
        "2",
    ])
    subprocess.run(cargo_cmd, cwd=hr_lang_root, env=env, check=True)
    if not wasm_path.is_file():
        raise FileNotFoundError(f"Failed to produce {wasm_path}")
    return wasm_path


KERNEL_WASM_OS_WATCH_PATHS: tuple[str, ...] = (
    "boot/kernel_full.hr",
    "boot/src",
)
KERNEL_WASM_COMPILER_WATCH_PATHS: tuple[str, ...] = ("src/mir",)


def _resolve_hr_lang_cli() -> pathlib.Path:
    override_bin = os.environ.get("HR_LANG_BIN", "").strip()
    if override_bin:
        cand = pathlib.Path(override_bin).expanduser().resolve()
        if cand.is_file():
            return cand
    hr_lang_root = resolve_hr_lang_root()
    existing = [
        hr_lang_root / rel
        for rel in ("target/release/hr-lang", "target/debug/hr-lang")
        if (hr_lang_root / rel).is_file()
    ]
    existing.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for cand in existing:
        if not _is_output_stale(
            cand, KERNEL_WASM_COMPILER_WATCH_PATHS, (".rs",), base_root=hr_lang_root
        ):
            return cand
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(hr_lang_root / "target")
    cargo_cmd = ["cargo", "build", "--bin", "hr-lang", "-j", "2"]
    if (
        os.environ.get("CARGO_NET_OFFLINE") == "true"
        or (hr_lang_root / "target/.cargo_home_mirror").exists()
    ):
        cargo_cmd.append("--offline")
    subprocess.run(cargo_cmd, cwd=hr_lang_root, env=env, check=True)
    built = hr_lang_root / "target/debug/hr-lang"
    if not built.is_file():
        raise FileNotFoundError(f"Failed to build {built}")
    return built


def ensure_hros_kernel_wasm(skip_rebuild: bool = False) -> pathlib.Path:
    hr_lang_root = resolve_hr_lang_root()
    kernel_wasm = PROJECT_ROOT / "target/hros_kernel.wasm"
    needs_build = (not kernel_wasm.is_file()) or (
        not skip_rebuild
        and (
            _is_output_stale(
                kernel_wasm, KERNEL_WASM_OS_WATCH_PATHS, (".hr",), base_root=PROJECT_ROOT
            )
            or _is_output_stale(
                kernel_wasm, KERNEL_WASM_COMPILER_WATCH_PATHS, (".rs",), base_root=hr_lang_root
            )
        )
    )
    if not needs_build:
        return kernel_wasm
    cli = _resolve_hr_lang_cli()
    kernel_wasm.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [str(cli), "build", "--emit-wasm64", "boot/kernel_full.hr", "-o", str(kernel_wasm)],
        cwd=PROJECT_ROOT,
        check=True,
    )
    if not kernel_wasm.is_file() or kernel_wasm.stat().st_size == 0:
        raise FileNotFoundError(f"Failed to emit {kernel_wasm}")
    return kernel_wasm


def ensure_desktop_shell_html(
    wasm_src: pathlib.Path,
    skip_rebuild: bool = False,
    skip_wasm_rebuild: bool = False,
) -> pathlib.Path:
    desktop_html = PROJECT_ROOT / "boot/desktop_shell.html"
    stale_vs_sources = _is_output_stale(
        desktop_html,
        WEBSHELL_SOURCE_WATCH_PATHS,
        (".ts", ".html", ".css", ".py", ".hr", ".png"),
    )
    stale_vs_wasm = (
        desktop_html.is_file()
        and wasm_src.is_file()
        and wasm_src.stat().st_mtime > desktop_html.stat().st_mtime
    )
    if not desktop_html.is_file() or (not skip_rebuild and (stale_vs_sources or stale_vs_wasm)):
        cmd = [sys.executable, "-B", str(PROJECT_ROOT / "boot/web_shell/build.py")]
        if skip_wasm_rebuild:
            cmd.append("--skip-wasm-rebuild")
        subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)
    return desktop_html


def build_site(
    out_dir: pathlib.Path,
    skip_wasm_rebuild: bool = False,
    skip_webshell_rebuild: bool = False,
) -> None:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    tsc_cmd = [*_resolve_tsc(), "-p", str(SITE_DIR / "tsconfig.json"), "--outDir", str(out_dir)]
    subprocess.run(tsc_cmd, cwd=PROJECT_ROOT, check=True)

    for static_name in ("index.html", "styles.css"):
        shutil.copy2(SITE_DIR / static_name, out_dir / static_name)

    assets_src = SITE_DIR / "assets"
    if assets_src.is_dir():
        shutil.copytree(assets_src, out_dir / "assets")

    wasm_src = ensure_hr_frontend_wasm(skip_rebuild=skip_wasm_rebuild)
    out_fe_wasm = out_dir / "hr_frontend.wasm"
    shutil.copy2(wasm_src, out_fe_wasm)
    _, fe_bytes = _optimize_wasm_file(out_fe_wasm, "-Oz")

    kernel_wasm_src = ensure_hros_kernel_wasm(skip_rebuild=skip_wasm_rebuild)
    out_kern_wasm = out_dir / "hros_kernel.wasm"
    shutil.copy2(kernel_wasm_src, out_kern_wasm)
    _, kern_bytes = _optimize_wasm_file(out_kern_wasm, "-Oz")

    test_pages_src = PROJECT_ROOT / "boot/test_pages"
    if test_pages_src.is_dir():
        tp_out = out_dir / "test_pages"
        tp_out.mkdir(parents=True, exist_ok=True)
        for html_file in sorted(test_pages_src.glob("*.html")):
            shutil.copy2(html_file.resolve(), tp_out / html_file.name)

    desktop_html = ensure_desktop_shell_html(
        wasm_src,
        skip_rebuild=skip_webshell_rebuild,
        skip_wasm_rebuild=skip_wasm_rebuild,
    )
    if shutil.which("wasm-opt"):
        with tempfile.TemporaryDirectory(prefix="hros_site_webshell_") as tmp_ws_dir:
            tmp_js = pathlib.Path(tmp_ws_dir) / "desktop.js"
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(PROJECT_ROOT / "boot/web_shell/build.py"),
                    "--skip-wasm-rebuild",
                    "--wasm-opt",
                    "--out-js",
                    str(tmp_js),
                    "--out-html",
                    str(out_dir / "desktop_shell.html"),
                ],
                cwd=PROJECT_ROOT,
                check=True,
            )
    else:
        shutil.copy2(desktop_html, out_dir / "desktop_shell.html")
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")

    for text_file in ("index.html", "styles.css", "site.js", "catalog.js", "desktop_shell.html"):
        target = out_dir / text_file
        if not target.is_file() or target.stat().st_size == 0:
            raise RuntimeError(f"Missing or empty built site file: {target}")
        if RAW_EOS_EQ in target.read_bytes():
            raise RuntimeError(f"Raw HR-Lang EOS bytes leaked into {target}")

    asset_refs: set[str] = set()
    for ref_file in ("index.html", "catalog.js"):
        ref_text = (out_dir / ref_file).read_text(encoding="utf-8")
        asset_refs.update(ASSET_REF_RE.findall(ref_text))
    if not asset_refs:
        raise RuntimeError("Expected at least one referenced asset under assets/ in built site")
    for rel_asset in sorted(asset_refs):
        asset_path = out_dir / rel_asset
        if not asset_path.is_file() or asset_path.stat().st_size == 0:
            raise RuntimeError(f"Missing or empty referenced site asset: {asset_path}")
        if asset_path.suffix == ".svg":
            svg_root = ET.fromstring(asset_path.read_text(encoding="utf-8"))
            if not svg_root.tag.endswith("svg"):
                raise RuntimeError(f"Invalid SVG root element in {asset_path}: {svg_root.tag}")
            for el in svg_root.iter():
                tag = el.tag.split("}")[-1]
                if tag in DISALLOWED_SVG_TAGS:
                    raise RuntimeError(f"Disallowed <{tag}> element in {asset_path}")

    print(
        f"Built verified site bundle in {out_dir} "
        f"({fe_bytes:,} B hr_frontend.wasm, {kern_bytes:,} B hros_kernel.wasm, "
        f"{len(asset_refs)} verified assets)"
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Build HR-OS static landing page & browser OS bundle.")
    parser.add_argument(
        "--out-dir",
        default="dist/site",
        help="Destination directory for assembled GitHub Pages bundle.",
    )
    parser.add_argument(
        "--skip-wasm-rebuild",
        action="store_true",
        help="Reuse existing hr_frontend.wasm without triggering a Cargo rebuild.",
    )
    parser.add_argument(
        "--skip-webshell-rebuild",
        action="store_true",
        help="Reuse existing boot/desktop_shell.html without rebuilding it in-place.",
    )
    args = parser.parse_args(argv[1:])
    out_path = pathlib.Path(args.out_dir)
    if not out_path.is_absolute():
        out_path = PROJECT_ROOT / out_path
    build_site(
        out_path,
        skip_wasm_rebuild=bool(args.skip_wasm_rebuild),
        skip_webshell_rebuild=bool(args.skip_webshell_rebuild),
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
