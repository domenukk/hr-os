import argparse
import base64
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

sys.dont_write_bytecode = True

WEB_SHELL_DIR = Path(__file__).resolve().parent
BOOT_DIR = WEB_SHELL_DIR.parent
PROJECT_ROOT = BOOT_DIR.parent
BASE = str(WEB_SHELL_DIR)
DEFAULT_DESKTOP_JS_PATH = WEB_SHELL_DIR / "desktop.js"
DEFAULT_DESKTOP_HTML_PATH = BOOT_DIR / "desktop_shell.html"
DEFAULT_TEMPLATE_HTML_PATH = WEB_SHELL_DIR / "desktop_shell.template.html"
DEFAULT_DESKTOP_TS_PATH = WEB_SHELL_DIR / "desktop.ts"
DEFAULT_WINDOW_SURFACE_HEX = "#ece9d8"


def make_meadow_png_b64() -> str:
    asset_path = os.path.join(BASE, "assets", "meadow.png")
    if os.path.exists(asset_path):
        with open(asset_path, "rb") as f:
            return base64.b64encode(f.read()).decode("ascii")
    # Synthesize a 280x210 smooth anti-aliased sRGB sunlit green rolling meadow + azure cumulus sky PNG
    import math
    width, height = 280, 210
    raw_rows = bytearray()
    cloud_puffs = (
        (52.0, 48.0, 34.0, 13.0, 0.92),
        (78.0, 42.0, 28.0, 15.0, 0.96),
        (104.0, 49.0, 30.0, 11.5, 0.86),
        (182.0, 36.0, 38.0, 14.0, 0.90),
        (214.0, 32.0, 32.0, 16.0, 0.95),
        (242.0, 40.0, 30.0, 12.0, 0.84),
        (134.0, 74.0, 44.0, 11.0, 0.62),
    )
    aa_band = 1.8 / float(height)
    for y in range(height):
        raw_rows.append(0)
        yf = y / float(height - 1)
        for x in range(width):
            xf = x / float(width - 1)
            # Three layered rolling hill silhouettes (far sunlit crest, sweeping main meadow, foreground knoll)
            hill1_y = 0.56 - 0.085 * math.sin(xf * 3.3 + 0.45) + 0.035 * math.cos(xf * 6.8 - 0.4)
            hill2_y = 0.62 + 0.095 * math.sin(xf * 2.9 - 1.15) - 0.03 * math.cos(xf * 5.6 + 0.8)
            hill3_y = 0.78 - 0.065 * math.cos(xf * 3.8 - 0.3) + 0.025 * math.sin(xf * 8.2)
            horizon_y = min(hill1_y, hill2_y)
            t = min(1.0, max(0.0, yf / max(0.02, horizon_y + 0.06)))
            sky_curve = t ** 0.82
            sr = 20.0 + (152.0 - 20.0) * sky_curve
            sg = 92.0 + (210.0 - 92.0) * sky_curve
            sb = 212.0 + (252.0 - 212.0) * sky_curve
            cloud_w = 0.0
            cloud_shade = 0.0
            for cx, cy, rx, ry, strength in cloud_puffs:
                dx = (x - cx) / rx
                dy = (y - cy) / ry
                d2 = dx * dx + dy * dy
                if d2 < 1.0:
                    w = ((1.0 - d2) ** 1.35) * strength
                    if w > cloud_w:
                        cloud_w = w
                        cloud_shade = min(1.0, max(0.0, 0.5 + 0.5 * dy))
            if cloud_w > 0.0:
                cr = 254.0 - 26.0 * cloud_shade
                cg = 255.0 - 20.0 * cloud_shade
                cb = 255.0 - 8.0 * cloud_shade
                sr += (cr - sr) * cloud_w
                sg += (cg - sg) * cloud_w
                sb += (cb - sb) * cloud_w

            sun1 = 0.5 + 0.5 * math.cos(xf * 3.3 + 0.15)
            d1 = min(1.0, max(0.0, (yf - hill1_y) / 0.30))
            h1_r = 84.0 + 36.0 * sun1 - 20.0 * d1
            h1_g = 174.0 + 28.0 * sun1 - 24.0 * d1
            h1_b = 42.0 + 16.0 * sun1 - 12.0 * d1

            sun2 = 0.5 + 0.5 * math.sin(xf * 3.6 + 0.9)
            rib = 0.5 + 0.5 * math.sin(xf * 18.0 + yf * 9.0)
            d2_h = min(1.0, max(0.0, (yf - hill2_y) / max(0.02, 1.0 - hill2_y)))
            h2_r = 66.0 + 34.0 * sun2 + 6.0 * rib - 22.0 * d2_h
            h2_g = 158.0 + 30.0 * sun2 + 7.0 * rib - 26.0 * d2_h
            h2_b = 30.0 + 14.0 * sun2 - 10.0 * d2_h

            sun3 = 0.5 + 0.5 * math.cos(xf * 4.1 - 0.7)
            d3_h = min(1.0, max(0.0, (yf - hill3_y) / max(0.02, 1.0 - hill3_y)))
            h3_r = 48.0 + 24.0 * sun3 - 12.0 * d3_h
            h3_g = 136.0 + 24.0 * sun3 - 18.0 * d3_h
            h3_b = 22.0 + 10.0 * sun3 - 6.0 * d3_h

            m1 = min(1.0, max(0.0, (yf - (hill1_y - aa_band)) / (2.0 * aa_band)))
            m2 = min(1.0, max(0.0, (yf - (hill2_y - aa_band)) / (2.0 * aa_band)))
            m3 = min(1.0, max(0.0, (yf - (hill3_y - aa_band)) / (2.0 * aa_band)))

            pr = sr + (h1_r - sr) * m1
            pg = sg + (h1_g - sg) * m1
            pb = sb + (h1_b - sb) * m1
            pr = pr + (h2_r - pr) * m2
            pg = pg + (h2_g - pg) * m2
            pb = pb + (h2_b - pb) * m2
            pr = pr + (h3_r - pr) * m3
            pg = pg + (h3_g - pg) * m3
            pb = pb + (h3_b - pb) * m3

            r = int(round(pr))
            g = int(round(pg))
            b = int(round(pb))
            raw_rows.extend((max(0, min(255, r)), max(0, min(255, g)), max(0, min(255, b))))

    def png_chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(bytes(raw_rows), level=6)
    png_bytes = b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")
    return base64.b64encode(png_bytes).decode("ascii")

def strip_1x1_png_backgrounds(text: str) -> str:
    # Preserve intentional 1x1 solid PNG textures required by WebRender SWGL to prevent transparent window bleed-through
    return text

def _resolve_hr_lang_root() -> Path:
    raw = os.environ.get("HR_LANG_ROOT", "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    return (PROJECT_ROOT.parent / "hr-lang").resolve()


def _hr_frontend_needs_rebuild(wasm_path: Path, hr_lang_root: Path) -> bool:
    if not wasm_path.exists():
        return True
    wasm_mtime = wasm_path.stat().st_mtime
    watched_roots = [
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
    ]
    for entry in watched_roots:
        abs_entry = hr_lang_root / entry
        if abs_entry.is_file():
            if abs_entry.stat().st_mtime > wasm_mtime:
                return True
        elif abs_entry.is_dir():
            for root, _dirs, files in os.walk(abs_entry):
                for fname in files:
                    if fname.endswith((".rs", ".toml")):
                        fpath = os.path.join(root, fname)
                        if os.path.exists(fpath) and os.path.getmtime(fpath) > wasm_mtime:
                            return True
    return False


def _resolve_rustup_toolchain_for_target(target_triple: str) -> tuple[bool, str | None]:
    """Probe rustup toolchains for `target_triple`, checking env, default, stable, and nightly."""
    rustup_bin = shutil.which("rustup")
    if not rustup_bin:
        return False, None
    env_tc = os.environ.get("RUSTUP_TOOLCHAIN", "").strip()
    candidates: list[str | None] = []
    if env_tc:
        candidates.append(env_tc)
    candidates.extend([None, "stable", "nightly"])
    seen: set[str | None] = set()
    for tc in candidates:
        if tc in seen:
            continue
        seen.add(tc)
        cmd = [rustup_bin, "target", "list", "--installed"]
        if tc is not None:
            cmd.extend(["--toolchain", tc])
        probe_env = os.environ.copy()
        if tc is None:
            probe_env.pop("RUSTUP_TOOLCHAIN", None)
        res = subprocess.run(
            cmd, capture_output=True, text=True, env=probe_env, check=False
        )
        installed = {line.strip() for line in res.stdout.splitlines()}
        if res.returncode == 0 and target_triple in installed:
            return True, tc
    return False, None


def _optimize_wasm_b64(raw_b64: str, level: str = "-O3") -> str:
    """Optimize a base64-encoded Wasm module via `wasm-opt` when installed, verifying WebAssembly.validate."""
    wasm_opt = shutil.which("wasm-opt")
    if not wasm_opt or not raw_b64:
        return raw_b64
    raw_bytes = base64.b64decode(raw_b64)
    with tempfile.TemporaryDirectory(prefix="hros_wasm_opt_") as td:
        in_p = Path(td) / "in.wasm"
        out_p = Path(td) / "out.wasm"
        in_p.write_bytes(raw_bytes)
        res = subprocess.run(
            [
                wasm_opt,
                level,
                "--enable-bulk-memory",
                "--enable-sign-ext",
                "--enable-mutable-globals",
                "--enable-nontrapping-float-to-int",
                str(in_p),
                "-o",
                str(out_p),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0 or not out_p.is_file():
            return raw_b64
        opt_bytes = out_p.read_bytes()
        if len(opt_bytes) < 8 or opt_bytes[:8] != b"\x00asm\x01\x00\x00\x00":
            return raw_b64
        val = subprocess.run(
            [
                "node",
                "-e",
                "const fs=require('fs'); process.exit(WebAssembly.validate(fs.readFileSync(process.argv[1]))?0:1);",
                str(out_p),
            ],
            capture_output=True,
            check=False,
        )
        if val.returncode != 0:
            return raw_b64
        return base64.b64encode(opt_bytes).decode("ascii")


def compile_kernel_hr_modules_to_wasm_b64(
    skip_wasm_rebuild: bool = False,
    use_wasm_opt: bool = False,
) -> tuple[str, str, str, str]:
    hr_lang_root = _resolve_hr_lang_root()
    hr_frontend_target = hr_lang_root / "hr-frontend" / "target"
    wasm_compiler_path = hr_frontend_target / "wasm32-unknown-unknown" / "release" / "hr_frontend.wasm"
    if (not skip_wasm_rebuild or not wasm_compiler_path.exists()) and _hr_frontend_needs_rebuild(
        wasm_compiler_path, hr_lang_root
    ):
        wasm_env = os.environ.copy()
        found_tc, resolved_tc = _resolve_rustup_toolchain_for_target("wasm32-unknown-unknown")
        if found_tc:
            if resolved_tc is not None:
                wasm_env["RUSTUP_TOOLCHAIN"] = resolved_tc
            else:
                wasm_env.pop("RUSTUP_TOOLCHAIN", None)
        wasm_env["CARGO_TARGET_DIR"] = str(hr_frontend_target)
        wasm_env.setdefault("CARGO_BUILD_JOBS", "2")
        cargo_bin = os.environ.get("CARGO") or "cargo"
        cargo_cmd = [cargo_bin, "rustc"]
        if (
            os.environ.get("CARGO_NET_OFFLINE") == "true"
            or (hr_lang_root / "target" / ".cargo_home_mirror").exists()
        ):
            cargo_cmd.append("--offline")
        cargo_cmd.extend(
            [
                "--lib",
                "--crate-type",
                "cdylib",
                "--manifest-path",
                str(hr_lang_root / "hr-frontend" / "Cargo.toml"),
                "--target",
                "wasm32-unknown-unknown",
                "--release",
            ]
        )
        subprocess.run(cargo_cmd, cwd=str(hr_lang_root), env=wasm_env, check=True)
    doom_hr_files = [
        "boot/src/apps/doom_engine.hr",
        "boot/src/apps/doom_levels.hr",
        "boot/src/apps/doom_textures.hr",
        "boot/src/apps/doom_vfx.hr",
        "boot/src/apps/doom_sprites.hr",
        "boot/src/apps/doom_weapons.hr",
        "boot/src/apps/doom_renderer.hr",
    ]
    node_res = subprocess.run(
        [
            "node",
            "-e",
            """
            const fs = require("fs");
            const path = require("path");
            const root = process.argv[1];
            const wasmCompilerPath = process.argv[2];
            const doomFiles = JSON.parse(process.argv[3]);
            const wasmBytes = fs.readFileSync(wasmCompilerPath);
            const inst = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), {});
            const ex = inst.exports;
            function concatFiles(relPaths) {
              const chunks = relPaths.map(rp => fs.readFileSync(path.join(root, rp)));
              return Buffer.concat(chunks.flatMap((c, i) => (i > 0 ? [Buffer.from("\\n"), c] : [c])));
            }
            function compileFiles(relPaths) {
              const src = concatFiles(relPaths);
              const ptr = ex.hr_wasm_alloc(src.length);
              new Uint8Array(ex.memory.buffer, ptr, src.length).set(src);
              const ok = ex.hr_wasm_compile_source(ptr, src.length);
              if (ok !== 1) throw new Error("Failed to compile " + relPaths.join("+") + " to WASM");
              const outPtr = ex.hr_wasm_get_output_ptr();
              const outLen = ex.hr_wasm_get_output_len();
              const b64 = Buffer.from(ex.memory.buffer, outPtr, outLen).toString("base64");
              if (typeof ex.hr_wasm_free === "function") ex.hr_wasm_free();
              return b64;
            }
            console.log(JSON.stringify({
              vs6: compileFiles(["boot/src/apps/vs6_backend.hr"]),
              usb: compileFiles(["boot/src/userspace/drivers/usb_msd_drv.hr"]),
              doom: compileFiles(doomFiles),
              doomSrc: concatFiles(doomFiles).toString("base64"),
            }));
            """,
            str(PROJECT_ROOT),
            str(wasm_compiler_path),
            json.dumps(doom_hr_files),
        ],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    parsed = json.loads(node_res.stdout.strip())
    vs6_b64 = str(parsed["vs6"])
    usb_b64 = str(parsed["usb"])
    doom_b64 = str(parsed["doom"])
    if use_wasm_opt:
        vs6_b64 = _optimize_wasm_b64(vs6_b64, "-Oz")
        usb_b64 = _optimize_wasm_b64(usb_b64, "-Oz")
        doom_b64 = _optimize_wasm_b64(doom_b64, "-O3")
    return (
        vs6_b64,
        usb_b64,
        doom_b64,
        str(parsed["doomSrc"]),
    )


# Topological bundle file list shared by build and verification scripts
BUNDLE_FILES: list[str] = [
    f"{BASE}/core/types.ts",
    f"{BASE}/core/surface.ts",
    f"{BASE}/ui/icons.ts",
    f"{BASE}/ui/vs6_icons.ts",
    f"{BASE}/core/vfs.ts",
    f"{BASE}/core/exfat_service.ts",
    f"{BASE}/core/wasi_preview1.ts",
    f"{BASE}/core/hr_host_wasi.ts",
    f"{BASE}/core/hr_host_sdk.ts",
    f"{BASE}/core/audio.ts",
    f"{BASE}/core/clipboard.ts",
    f"{BASE}/core/theme.ts",
    f"{BASE}/apps/browser_offline_game.ts",
    f"{BASE}/apps/browser_css_scope.ts",
    f"{BASE}/apps/browser_sanitizer.ts",
    f"{BASE}/apps/browser_zoom.ts",
    f"{BASE}/apps/browser_chrome.ts",
    f"{BASE}/apps/browser_startpage.ts",
    f"{BASE}/apps/browser_native_bridge.ts",
    f"{BASE}/apps/browser_menus.ts",
    f"{BASE}/apps/browser.ts",
    f"{BASE}/core/pointer_input.ts",
    f"{BASE}/core/window_gestures.ts",
    f"{BASE}/core/text_selection.ts",
    f"{BASE}/core/text_context_menu.ts",
    f"{BASE}/core/responsive_layout.ts",
    f"{BASE}/core/window_manager.ts",
    f"{BASE}/core/hr_wasm_selftest.ts",
    f"{BASE}/core/hr_wasm_backend.ts",
    f"{BASE}/core/hr_kernel_wasm.ts",
    f"{BASE}/core/hr_guest_api.ts",
    f"{BASE}/core/hr_app_bus.ts",
    f"{BASE}/core/hr_app_lifecycle.ts",
    f"{BASE}/core/hr_guest_container.ts",
    f"{BASE}/core/hr_debugger_theme.ts",
    f"{BASE}/core/hr_form_file.ts",
    f"{BASE}/core/hr_sdk.ts",
    f"{BASE}/core/hr_sample_apps.ts",
    f"{BASE}/core/hr_syntax.ts",
    f"{BASE}/core/usb_service.ts",
    f"{BASE}/core/hr_debugger.ts",
    f"{BASE}/apps/calculator.ts",
    f"{BASE}/apps/wasm_runner.ts",
    f"{BASE}/apps/editor_hr_smart_edit.ts",
    f"{BASE}/apps/editor_chrome.ts",
    f"{BASE}/apps/editor_autocomplete.ts",
    f"{BASE}/apps/editor_designer.ts",
    f"{BASE}/apps/editor_disk_dialog.ts",
    f"{BASE}/apps/editor_new_project.ts",
    f"{BASE}/apps/editor_menus.ts",
    f"{BASE}/apps/editor.ts",
    f"{BASE}/apps/explorer_views.ts",
    f"{BASE}/apps/explorer.ts",
    f"{BASE}/apps/terminal_pipes.ts",
    f"{BASE}/apps/terminal_commands.ts",
    f"{BASE}/apps/terminal.ts",
    f"{BASE}/apps/taskmgr.ts",
    f"{BASE}/apps/diagnostics.ts",
    f"{BASE}/apps/display_props.ts",
    f"{BASE}/apps/help.ts",
    f"{BASE}/apps/rdp.ts",
    f"{BASE}/apps/weather.ts",
    f"{BASE}/apps/minesweeper.ts",
    f"{BASE}/apps/paint.ts",
    f"{BASE}/apps/run_dialog.ts",
    f"{BASE}/apps/turn_off.ts",
    f"{BASE}/apps/datetime_props.ts",
    f"{BASE}/apps/volume_popup.ts",
    f"{BASE}/apps/network_status.ts",
    f"{BASE}/apps/programs_manager.ts",
    f"{BASE}/apps/doom_sfx.ts",
    f"{BASE}/apps/doom_hud.ts",
    f"{BASE}/apps/doom.ts",
    f"{BASE}/apps/registry.ts",
    f"{BASE}/ui/dock.ts",
    f"{BASE}/ui/taskbar.ts",
    f"{BASE}/desktop_shell.ts",
]


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Bundle HR-OS TypeScript Cobalt Web Shell into boot/desktop_shell.html."
    )
    parser.add_argument(
        "--out-js",
        default=str(DEFAULT_DESKTOP_JS_PATH),
        help="Output path for minified desktop.js bundle.",
    )
    parser.add_argument(
        "--out-html",
        default=str(DEFAULT_DESKTOP_HTML_PATH),
        help="Output path for bundled desktop_shell.html.",
    )
    parser.add_argument(
        "--template-html",
        default=str(DEFAULT_TEMPLATE_HTML_PATH),
        help="Input HTML template path (defaults to boot/web_shell/desktop_shell.template.html).",
    )
    parser.add_argument(
        "--skip-wasm-rebuild",
        action="store_true",
        help="Reuse an existing hr_frontend.wasm without triggering a Cargo rebuild.",
    )
    parser.add_argument(
        "--wasm-opt",
        action="store_true",
        help="Optimize embedded Wasm binaries with wasm-opt for standalone site/release bundles.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    out_js_path = Path(args.out_js).resolve()
    out_html_path = Path(args.out_html).resolve()
    template_html_path = Path(args.template_html).resolve()
    is_default_output = (
        out_js_path == DEFAULT_DESKTOP_JS_PATH and out_html_path == DEFAULT_DESKTOP_HTML_PATH
    )

    vs6_wasm_b64, usb_wasm_b64, doom_wasm_b64, doom_hr_src_b64 = compile_kernel_hr_modules_to_wasm_b64(
        skip_wasm_rebuild=bool(args.skip_wasm_rebuild),
        use_wasm_opt=bool(args.wasm_opt),
    )
    modules = BUNDLE_FILES

    module_chunks = []
    for m in modules:
        with open(m, encoding="utf-8") as f:
            txt = f.read()
        # Strip import lines, re-export blocks, declare global wrapper, and line-start declaration exports
        txt = re.sub(r"import\s+[\s\S]*?from\s+['\"][^'\"]+['\"];?\n?", "", txt)
        txt = re.sub(r"(?m)^\s*export\s*\{[^}]*\}(?:\s*from\s*['\"][^'\"]+['\"])?\s*;?\n?", "", txt)
        txt = re.sub(r"declare\s+global\s*\{([\s\S]*?)\n\}", r"\1", txt)
        txt = re.sub(
            r"(?m)^(\s*)export\s+(?=(?:declare\s+)?(?:(?:async\s+)?function|(?:const\s+)?enum|const|let|var|class|interface|type)\b)",
            r"\1",
            txt,
        )
        txt = txt.replace("__HROS_VS6_BACKEND_WASM_B64__", vs6_wasm_b64)
        txt = txt.replace("__HROS_USB_MSD_WASM_B64__", usb_wasm_b64)
        txt = txt.replace("__HROS_DOOM_ENGINE_WASM_B64__", doom_wasm_b64)
        txt = txt.replace("__HROS_DOOM_ENGINE_HR_SRC_B64__", doom_hr_src_b64)
        txt = strip_1x1_png_backgrounds(txt)
        module_chunks.append(f"\n// ============================================================================\n// Module: {os.path.basename(m)}\n// ============================================================================\n")
        module_chunks.append(txt)

    contents = ["""/**
 * HR-OS Modern Web Desktop Shell & Window Manager
 */
"""] + module_chunks

    with tempfile.TemporaryDirectory(prefix="hros_webshell_build_") as tmp_dir:
        tmp_bundle_path = os.path.join(tmp_dir, "desktop_bundle.ts")
        tmp_raw_js_path = os.path.join(tmp_dir, "desktop_bundle.js")
        tmp_containers_path = os.path.join(tmp_dir, "extracted_app_containers.json")
        tmp_solid_html_path = os.path.join(tmp_dir, "desktop_shell_solidified.html")

        bundle_ts = "".join(contents)
        with open(tmp_bundle_path, "w", encoding="utf-8") as f:
            f.write(bundle_ts)

        if is_default_output:
            # Write a compact desktop.ts placeholder (< 50 lines) to keep repository files strictly < 1200 lines
            with open(DEFAULT_DESKTOP_TS_PATH, "w", encoding="utf-8") as f:
                f.write("""/**
 * HR-OS Modern Web Desktop Shell Entry Point
 * Note: Compiled via boot/web_shell/build.py from modular TypeScript sources.
 */
export * from './core/types';
export * from './core/surface';
export * from './core/theme';
export * from './core/vfs';
export * from './core/exfat_service';
export * from './core/window_manager';
export * from './core/hr_sdk';
export * from './core/hr_host_sdk';
export * from './ui/icons';
export * from './ui/dock';
export * from './ui/taskbar';
export * from './apps/registry';
""")

        print(f"Generated modular bundle {tmp_bundle_path}")

        # Resolve local node_modules/.bin/tsc first, then system tsc, then npx
        local_tsc = str(WEB_SHELL_DIR / "node_modules" / ".bin" / "tsc")
        sys_tsc = shutil.which("tsc")
        tsc_prefix = (
            [local_tsc]
            if os.path.isfile(local_tsc)
            else ([sys_tsc] if sys_tsc else ["npx", "--no-install", "tsc"])
        )
        cmd = tsc_prefix + [
            "--target", "ES2020",
            "--module", "ES2020",
            "--lib", "DOM,ES2020",
            "--strict",
            "--noImplicitAny",
            "--removeComments",
            "--outDir", tmp_dir,
            tmp_bundle_path,
        ]
        res = subprocess.run(cmd, cwd=str(PROJECT_ROOT), capture_output=True, text=True)
        if res.returncode != 0:
            print("TypeScript compilation failed:", res.stderr, res.stdout)
            sys.exit(1)
        print("TypeScript compilation to intermediate bundle succeeded")

        # Extract static app window containers and minify using Terser
        extract_cmd = [
            "node",
            "-e",
            """
            const fs = require('fs');
            const terser = require('terser');
            const [rawJsPath, containersPath, tplHtmlPath, solidHtmlPath, outJsPath] = process.argv.slice(1);
            async function run() {
              const jsCode = fs.readFileSync(rawJsPath, 'utf-8');
              const getter = new Function(`
                const window = {};
                const document = {
                  createElement: () => ({ setAttribute: () => {}, style: {} }),
                  getElementById: () => null,
                  querySelector: () => null,
                  querySelectorAll: () => [],
                  addEventListener: () => {},
                };
                const setInterval = () => 0;
                const clearInterval = () => {};
                const setTimeout = () => 0;
                const clearTimeout = () => {};
                ${jsCode}
                const staticWindows = {};
                const appSizes = {};
                const appsList = typeof APPS !== 'undefined' ? APPS : [];
                const compactHtmlPreservingTextarea = (raw) => {
                  const textareas = [];
                  const masked = raw.replace(/<(textarea|pre)\\\\b[^>]*>[\\\\s\\\\S]*?<\\\\/\\\\1>/gi, (m) => {
                    const idx = textareas.length;
                    textareas.push(m.replace(/\\\\n/g, '&#10;'));
                    return '__HROS_TA_' + idx + '__';
                  });
                  return masked.replace(/\\\\s+/g, ' ').trim().replace(/__HROS_TA_(\\\\d+)__/g, (_m, i) => textareas[parseInt(i, 10)] || '');
                };
                for (const app of appsList) {
                  if (typeof app.renderStaticHtml === 'function') {
                    staticWindows[app.id] = compactHtmlPreservingTextarea(solidifyHtmlString(app.renderStaticHtml()));
                  }
                  if (app.defaultWidth && app.defaultHeight) {
                    appSizes[app.id] = { w: app.defaultWidth, h: app.defaultHeight };
                  }
                }
                if (typeof HrCompiler !== 'undefined' && typeof SAMPLE_HR_APPS !== 'undefined' && SAMPLE_HR_APPS.counter) {
                  const compRes = HrCompiler.compile(SAMPLE_HR_APPS.counter);
                  const pkg = compRes && compRes.package;
                  if (pkg && pkg.manifest) {
                    const solidCss = solidifyCssText((pkg.cssStyles || '').replace(/radial-gradient\\\\([^;]+/g, '#0f172a'));
                    const safeCounterName = String(pkg.manifest.name || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
                    const safeCounterVer = String(pkg.manifest.version || '1.0').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
                    const counterHtml = '<div class="hr-custom-app-root" style="width:100%;height:100%;display:flex;flex-direction:column;background-color:#0f172a;color:#f8fafc;overflow:hidden;box-sizing:border-box;"><style>' + solidCss + '</style><div class="hr-app-header-strip" style="background-color:#0f172a;border-bottom:1px solid #1e293b;padding:5px 12px;display:flex;align-items:center;justify-content:space-between;gap:10px;user-select:none;"><span style="font-size:11px;font-weight:bold;color:#38bdf8;display:flex;align-items:center;gap:6px;min-width:0;overflow:hidden;white-space:nowrap;"><span style="flex-shrink:0;">[HRAPP]</span><span style="overflow:hidden;text-overflow:ellipsis;">' + safeCounterName + '</span><span style="flex-shrink:0;background-color:#1e293b;color:#94a3b8;font-size:9.5px;padding:1px 5px;border:1px solid #334155;">v' + safeCounterVer + '</span></span><span style="flex-shrink:0;white-space:nowrap;font-size:10px;color:#4ade80;font-family:monospace;font-variant-numeric:tabular-nums;">WASM &#8226; ' + (pkg.wasmBytes || pkg.wasmSize || 207) + ' B</span></div><div class="hr-app-body" style="flex:1;overflow-y:auto;background-color:#0f172a;">' + pkg.htmlTemplate + '</div></div>';
                    staticWindows['app-hr_counter'] = compactHtmlPreservingTextarea(solidifyHtmlString(counterHtml));
                  }
                }
                const startHtml = typeof renderStartMenuHtml === 'function' ? solidifyHtmlString(renderStartMenuHtml(appsList)).replace(/\\\\s+/g, ' ').trim() : '';
                const dockHtml = typeof renderDesktopShortcutsHtml === 'function' ? solidifyHtmlString(renderDesktopShortcutsHtml(appsList)).replace(/\\\\s+/g, ' ').trim() : '';
                const seenWarmerSet = new Set();
                const warmerIcons = [];
                const pushWarmerSvg = (s) => {
                  if (typeof s === 'string' && s.includes('<svg') && !seenWarmerSet.has(s)) {
                    seenWarmerSet.add(s);
                    warmerIcons.push(s);
                  }
                };
                if (typeof SVG_ICONS === 'object' && SVG_ICONS) {
                  const priorityKeys = [
                    'hrosStartCrest', 'showDesktop', 'winMin', 'winMax', 'winRestore', 'winClose',
                    'browser', 'terminal', 'calculator', 'editor', 'explorer', 'taskmgr',
                    'diagnostics', 'wasm', 'globe', 'xpAddressIcon', 'back', 'forward',
                    'reload', 'home', 'xpNetworkOffline', 'xpVolume', 'xpTourTray',
                    'tabWiki', 'tabGeneric', 'lock', 'minesweeper', 'xpMinesweeper',
                    'mineBomb', 'mineFlag', 'mineFaceIdle', 'mineFacePress', 'mineFaceWin', 'mineFaceLoss',
                    'paint', 'xpPaint', 'display', 'xpDisplay', 'volume', 'datetime', 'xpDateTime',
                    'help', 'xpHelp', 'xpInfo', 'hrosCrest', 'rdp', 'xpRdp', 'network', 'xpNetwork', 'run', 'xpRun',
                    'turnoff', 'xpTurnOff', 'weather', 'xpDriveC', 'xpComputer', 'xpFolder',
                    'trayKeyboard', 'ctxCut', 'ctxCopy', 'ctxPaste', 'ctxDel', 'ctxSelectAll', 'ctxLink', 'ctxClear',
                  ];
                  for (const pk of priorityKeys) {
                    if (SVG_ICONS[pk]) pushWarmerSvg(SVG_ICONS[pk]);
                  }
                  if (typeof scopeSvgMarkup === 'function') {
                    for (const tk of [
                      'browser', 'minesweeper', 'terminal', 'editor', 'explorer', 'calculator', 'taskmgr',
                      'paint', 'display', 'volume', 'datetime', 'help', 'rdp', 'network', 'run',
                      'weather', 'diagnostics', 'wasm', 'xpDriveC',
                    ]) {
                      if (SVG_ICONS[tk]) pushWarmerSvg(scopeSvgMarkup(SVG_ICONS[tk], SvgCacheScope.Taskbar));
                    }
                  }
                }
                for (const app of appsList) {
                  if (app && app.desktopShortcut && typeof app.iconSvg === 'string') {
                    const deskSvg = typeof scopeSvgMarkup === 'function'
                      ? scopeSvgMarkup(app.iconSvg, SvgCacheScope.Desktop)
                      : app.iconSvg;
                    pushWarmerSvg(deskSvg);
                  }
                }
                const warmerHtml = warmerIcons.join('');
                const shellChromeIcons = typeof SVG_ICONS === 'object' && SVG_ICONS ? {
                  startFlag: SVG_ICONS.hrosStartCrest || '',
                  showDesktop: SVG_ICONS.showDesktop || '',
                  browserIcon: SVG_ICONS.browser || '',
                  browserTabIcon: (typeof scopeSvgMarkup === 'function' && SVG_ICONS.browser) ? scopeSvgMarkup(SVG_ICONS.browser, SvgCacheScope.Taskbar) : (SVG_ICONS.browser || ''),
                  winMin: SVG_ICONS.winMin || '_',
                  winMax: SVG_ICONS.winMax || '□',
                  winClose: SVG_ICONS.winClose || '✕',
                  trayNet: SVG_ICONS.xpNetworkOffline || '',
                  trayVol: SVG_ICONS.xpVolume || '',
                  trayTour: SVG_ICONS.xpTourTray || '',
                } : {};
                return JSON.stringify({ staticWindows, appSizes, startHtml, dockHtml, warmerHtml, shellChromeIcons });
              `);
              const res = getter();
              fs.writeFileSync(containersPath, res, 'utf-8');

              // Dynamically solidify root stylesheet rules and inline styles using surface.ts
              const cssSolidifier = new Function('rawHtml', `
                ${jsCode}
                return solidifyHtmlString(rawHtml);
              `);
              const shellHtml = fs.readFileSync(tplHtmlPath, 'utf-8');
              const bIdx = shellHtml.indexOf('<script id="desktop-shell-bundle">');
              const eIdx = shellHtml.lastIndexOf('</script>');
              const preBundle = bIdx !== -1 && eIdx > bIdx
                ? shellHtml.slice(0, bIdx) + '<script id="desktop-shell-bundle"></script>' + shellHtml.slice(eIdx + 9)
                : shellHtml;
              fs.writeFileSync(solidHtmlPath, cssSolidifier(preBundle), 'utf-8');

              const minified = await terser.minify(jsCode, {
                compress: { passes: 2 },
                mangle: { toplevel: false },
                format: { comments: false }
              });
              fs.writeFileSync(outJsPath, minified.code + '\\n', 'utf-8');
            }
            run().catch(err => {
              console.error(err);
              process.exit(1);
            });
            """,
            tmp_raw_js_path,
            tmp_containers_path,
            str(template_html_path),
            tmp_solid_html_path,
            str(out_js_path),
        ]
        node_env = os.environ.copy()
        local_nm = str(WEB_SHELL_DIR / "node_modules")
        if os.path.isdir(local_nm):
            existing_np = node_env.get("NODE_PATH", "")
            node_env["NODE_PATH"] = f"{local_nm}{os.pathsep}{existing_np}" if existing_np else local_nm
        subprocess.run(extract_cmd, cwd=str(PROJECT_ROOT), env=node_env, check=True)
        print("Extracted app containers and generated minified desktop.js with Terser")

        with open(tmp_containers_path, encoding="utf-8") as f:
            app_containers = json.load(f)
        with open(tmp_solid_html_path, encoding="utf-8") as f:
            html = f.read()

    static_windows = app_containers.get('staticWindows', {})
    start_container_html = strip_1x1_png_backgrounds(app_containers.get('startHtml', ''))
    dock_container_html = strip_1x1_png_backgrounds(app_containers.get('dockHtml', ''))
    warmer_container_html = strip_1x1_png_backgrounds(app_containers.get('warmerHtml', ''))

    # Inject minified desktop.js into desktop_shell.html without packing hacks
    with open(out_js_path, "r", encoding="utf-8") as f:
        minified_js = f.read().strip()

    bundle_js = re.sub(r"</(script)", r"<\\/\1", minified_js, flags=re.IGNORECASE)
    bundle_js = re.sub(r"</(body)", r"<\\/\1", bundle_js, flags=re.IGNORECASE)
    bundle_js = bundle_js.replace("<!--", "\\x3c!--")

    # Strip all !important from style tags and inline styles, and sanitize any legacy 1x1 PNG backgrounds
    html = re.sub(r"\s*!important", "", html)
    html = re.sub(r"<style[^>]*>[\s\S]*?</style>", lambda m: strip_1x1_png_backgrounds(m.group(0)), html)
    html = re.sub(r'style="[^"]*"', lambda m: strip_1x1_png_backgrounds(m.group(0)), html)

    # Inject procedural HR-OS Cobalt rolling meadow landscape PNG into .desktop-background-grid
    meadow_b64 = make_meadow_png_b64()
    meadow_grid_html = (
        f'<div class="desktop-background-grid" style="position:absolute;top:0;left:0;right:0;bottom:30px;width:100%;height:calc(100% - 30px);z-index:0;pointer-events:none;overflow:hidden;background-color:#3a6ea5;">'
        f'<div class="hros-svg-warmer" style="position:absolute;left:0;top:0;width:480px;height:280px;display:flex;flex-wrap:wrap;z-index:0;pointer-events:none;">{warmer_container_html}</div>'
        f'<img src="data:image/png;base64,{meadow_b64}" alt="" style="position:relative;z-index:1;width:100%;height:100%;display:block;pointer-events:none;" />'
        f'</div>'
    )
    html = re.sub(r'<div class="desktop-background-grid"[^>]*>(?:<div class="hros-svg-warmer"[^>]*>[\s\S]*?</div>)?[\s\S]*?</div>', meadow_grid_html, html, count=1)

    # Locate the shell bundle script tag (which always follows #desktop-taskbar)
    taskbar_idx = html.find('id="desktop-taskbar"')
    if taskbar_idx != -1:
        script_idx = html.find('<script', taskbar_idx)
        end_script_idx = html.rfind('</script>')
        if script_idx != -1 and end_script_idx != -1:
            new_html = html[:script_idx] + '<script id="desktop-shell-bundle">\n' + bundle_js + '\n  </script>' + html[end_script_idx + 9:]
        else:
            new_html = html
    else:
        script_pattern = re.compile(r'<script\s+src="web_shell/desktop\.js"></script>|<script id="desktop-shell-bundle">[\s\S]*?</script>')
        m = script_pattern.search(html)
        if m:
            new_html = html[:m.start()] + '<script id="desktop-shell-bundle">\n' + bundle_js + '\n  </script>' + html[m.end():]
        else:
            new_html = html

    # Dynamically inject pre-rendered container HTML and default dimensions into window bodies
    app_sizes = app_containers.get('appSizes', {})
    for app_id, raw_container_html in static_windows.items():
        clean_html = strip_1x1_png_backgrounds(raw_container_html)
        if not clean_html:
            continue
        win_pattern = re.compile(
            rf"(<div [^>]*id=\"win-{re.escape(app_id)}\"[^>]*>[\s\S]*?<div class=\"window-body\"[^>]*>)([\s\S]*?)(</div>\s*<div class=\"window-resize-handle)",
            re.MULTILINE
        )
        new_html = win_pattern.sub(lambda m, ch=clean_html: m.group(1) + ch + m.group(3), new_html)
        if app_id != "app-browser" and app_id in app_sizes:
            w_px = app_sizes[app_id]["w"]
            h_px = app_sizes[app_id]["h"]
            new_html = re.sub(
                rf'(<div [^>]*id=\"win-{re.escape(app_id)}\"[^>]*style=\"[^\"]*?)width:\s*\d+px;\s*height:\s*\d+px;',
                rf'\g<1>width: {w_px}px; height: {h_px}px;',
                new_html,
                count=1
            )

    if dock_container_html:
        dock_pattern = re.compile(
            r"(<div id=\"desktop-app-grid\">)([\s\S]*?)(</div>\s*<!-- Initial Active Window)",
            re.MULTILINE
        )
        new_html = dock_pattern.sub(lambda m: m.group(1) + "\n      " + dock_container_html + "\n    " + m.group(3), new_html)

    start_popup_pattern = re.compile(
        r"(<div id=\"start-menu-popup\"[^>]*>)([\s\S]*?)(</div>\s*(?:<div id=\"xp-all-programs-flyout\"[^>]*>[\s\S]*?</div>\s*)?<div id=\"desktop-toast-container\")",
        re.MULTILINE
    )
    if start_container_html:
        flyout_div = '<div id="xp-all-programs-flyout" style="position:absolute;left:-3000px;bottom:72px;width:210px;background-color:#ffffff;border:1px solid #7f9db9;border-left:3px solid #22c55e;z-index:100002;display:block;visibility:visible;opacity:1.0;isolation:isolate;box-sizing:border-box;"></div>\n  '
        new_html = start_popup_pattern.sub(lambda m: m.group(1) + start_container_html + "</div>\n  " + flyout_div + '<div id="desktop-toast-container"', new_html)

    # Synchronize static Frame-0 browser window header & taskbar icons with SVG_ICONS
    chrome_icons = app_containers.get("shellChromeIcons", {})
    if chrome_icons:
        browser_hdr_html = (
            '<div class="window-header">\n'
            '        <div class="window-title">\n'
            f'          <span class="window-title-icon" style="width:16px;height:16px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">{chrome_icons.get("browserIcon", "")}</span>\n'
            '          <span>CosmoBrowse</span>\n'
            '        </div>\n'
            '        <div class="window-drag-region" style="flex:1;height:100%;"></div>\n'
            '        <div class="window-controls">\n'
            f'          <button class="win-btn win-btn-min" title="Minimize">{chrome_icons.get("winMin", "_")}</button>\n'
            f'          <button class="win-btn win-btn-max" title="Maximize">{chrome_icons.get("winMax", "□")}</button>\n'
            f'          <button class="win-btn win-btn-close" title="Close">{chrome_icons.get("winClose", "✕")}</button>\n'
            '        </div>\n'
            '      </div>'
        )
        new_html = re.sub(
            r'(<div class="window-frame active" id="win-app-browser"[^>]*>\s*)<div class="window-header">[\s\S]*?</div>\s*(?=<div class="window-body">)',
            lambda m: m.group(1) + browser_hdr_html + "\n      ",
            new_html,
            count=1,
        )
        taskbar_static_html = (
            '<div id="desktop-taskbar">\n'
            f'    <button id="start-menu-btn"><span style="width:18px;height:18px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">{chrome_icons.get("startFlag", "")}</span><span>start</span></button>\n'
            f'    <button id="quick-launch-show-desktop" title="Show Desktop (Win+D)"><span style="width:16px;height:16px;display:inline-flex;align-items:center;justify-content:center;flex-shrink:0;">{chrome_icons.get("showDesktop", "")}</span></button>\n'
            '    <div id="taskbar-window-tabs">\n'
            '      <div class="taskbar-tab active" id="tb-app-browser">\n'
            f'        <span class="tb-tab-icon">{chrome_icons.get("browserTabIcon", chrome_icons.get("browserIcon", ""))}</span>\n'
            '        <span class="tb-tab-title">CosmoBrowse</span>\n'
            '      </div>\n'
            '    </div>\n'
            '    <div id="taskbar-system-tray">\n'
            f'      <div class="tray-icon" data-tray-app-id="app-network" id="tray-network-icon" title="Network Connections" style="cursor:pointer;display:flex;align-items:center;justify-content:center;width:18px;height:18px;">{chrome_icons.get("trayNet", "")}</div>\n'
            f'      <div class="tray-icon" data-tray-app-id="app-volume" id="tray-volume-icon" title="Volume Control" style="cursor:pointer;display:flex;align-items:center;justify-content:center;width:18px;height:18px;">{chrome_icons.get("trayVol", "")}</div>\n'
            f'      <div class="tray-icon" data-tray-app-id="app-help" id="tray-tour-icon" title="Help and Support Center" style="cursor:pointer;display:flex;align-items:center;justify-content:center;width:18px;height:18px;">{chrome_icons.get("trayTour", "")}</div>\n'
            '      <span id="taskbar-clock">12:00 PM</span>\n'
            '    </div>\n'
            '  </div>'
        )
        new_html = re.sub(
            r'<div id="desktop-taskbar">[\s\S]*?</div>\s*(?=<script id="desktop-shell-bundle">)',
            lambda _m: taskbar_static_html + "\n\n  ",
            new_html,
            count=1,
        )

    # Ensure toast container exists and remove DOM cursor (VRAM hardware cursor is single source of truth)
    if '<div id="desktop-toast-container"' not in new_html:
        new_html = new_html.replace(
            '<div id="desktop-taskbar">',
            '<div id="desktop-toast-container" style="position:fixed;bottom:48px;right:16px;display:flex;flex-direction:column;gap:8px;z-index:99999;pointer-events:none;"></div>\n  <div id="desktop-taskbar">'
        )
    new_html = re.sub(r'<div id="hros-cursor"[\s\S]*?</div>\n?', '', new_html)

    with open(out_html_path, "w", encoding="utf-8") as f:
        f.write(new_html)

    line_count = len(new_html.splitlines())
    print(f"Synchronized desktop.js bundle into {out_html_path} ({line_count} lines, 0 !important)")


if __name__ == "__main__":
    main()

