#!/usr/bin/env python3
"""
HR-OS Host Application Toolchain & ExFAT Packager (hrapp_toolchain.py)
======================================================================
CLI toolchain to scaffold, compile, inspect, and package HR-Lang (.hr)
applications into .hrapp bundles and stage them onto the HR-OS ExFAT
disk volume (boot/exfat_apps/ and boot/disk.img).

Usage:
  python3 boot/hrapp_toolchain.py init <app_id> [-o <path.hr>]
  python3 boot/hrapp_toolchain.py compile <source.hr> [-o <output.hrapp>]
  python3 boot/hrapp_toolchain.py inspect <package.hrapp>
  python3 boot/hrapp_toolchain.py build-samples
  python3 boot/hrapp_toolchain.py list
"""

import argparse
import base64
import html
import json
import os
import re
import sys
sys.dont_write_bytecode = True
from typing import Dict, List, Optional, TypedDict

SAFE_MANIFEST_ID_RE = re.compile(r"^app-[a-zA-Z0-9_-]{1,48}$")
KNOWN_HRAPP_PERMISSIONS = frozenset(
    {
        "ui",
        "wasm",
        "vfs",
        "vfs:read",
        "vfs:write",
        "vfs:shared",
        "ipc",
        "audio",
        "system",
        "api",
        "apps",
        "clipboard",
    }
)


class HrAppManifestDict(TypedDict):
    id: str
    name: str
    subtitle: str
    category: str
    iconBg: str
    width: int
    height: int
    version: str
    permissions: List[str]


class HrAppBundleDict(TypedDict):
    manifest: HrAppManifestDict
    htmlTemplate: str
    cssStyles: Optional[str]
    clientScript: Optional[str]
    initScript: Optional[str]
    hrSourceCode: str

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
EXFAT_APPS_DIR = os.path.join(BASE_DIR, "exfat_apps")


def extract_string_field(body: str, key: str, default: str) -> str:
    pattern = re.compile(rf"\b{re.escape(key)}\s*:\s*([\"'`])(.*?)\1", re.DOTALL)
    match = pattern.search(body)
    return match.group(2).strip() if match else default


def extract_number_field(body: str, key: str, default: int) -> int:
    pattern = re.compile(rf"\b{re.escape(key)}\s*:\s*([0-9]+)")
    match = pattern.search(body)
    return int(match.group(1)) if match else default


def _extract_app_metadata_header(source: str) -> str:
    """Extracts the `app <id> { ... }` header section prior to `ui:`/`style:`/`script:` blocks."""
    head_match = re.search(r"\bapp\s+[a-zA-Z0-9_-]+\s*\{", source)
    if not head_match:
        return ""
    body = source[head_match.end() :]
    block_match = re.search(
        r"(?m)^[ \t]*(?:ui|html|template|style|css|styles|script|ts|js|client_script)\s*:",
        body,
    )
    header = body[: block_match.start()] if block_match else body
    if "}" in header:
        header = header.split("}", 1)[0]
    cleaned_lines = [line.split("~//~", 1)[0] for line in header.splitlines()]
    return "\n".join(cleaned_lines)


def _validate_permissions_list(raw_perms: List[str]) -> List[str]:
    validated: List[str] = []
    seen = set()
    for raw in raw_perms:
        perm = str(raw).strip()
        if perm not in KNOWN_HRAPP_PERMISSIONS:
            raise ValueError(f"Unknown or disallowed .hrapp capability: {perm!r}")
        if perm not in seen:
            seen.add(perm)
            validated.append(perm)
    return validated


def extract_permissions_field(source: str) -> List[str]:
    header = _extract_app_metadata_header(source)
    match = re.search(r"\bpermissions\s*:\s*\[([^\]]*)\]", header, re.DOTALL)
    if not match:
        return []
    raw_items = [m.group(2).strip() for m in re.finditer(r"([\"'])([^\"']+)\1", match.group(1))]
    return _validate_permissions_list(raw_items)


def extract_multiline_block(source: str, keys: List[str]) -> str:
    for key in keys:
        idx = source.find(key)
        while idx != -1:
            pos = idx + len(key)
            while pos < len(source) and source[pos].isspace():
                pos += 1
            if pos < len(source) and source[pos] == ":":
                pos += 1
                while pos < len(source) and source[pos].isspace():
                    pos += 1
                if pos < len(source) and source[pos] in ("`", '"', "'"):
                    quote = source[pos]
                    end = pos + 1
                    while end < len(source):
                        if source[end] == "\\":
                            end += 2
                            continue
                        if source[end] == quote:
                            return source[pos + 1 : end].strip()
                        end += 1
            idx = source.find(key, idx + 1)
    return ""


def compile_hr_to_hrapp(source: str) -> HrAppBundleDict:
    """Compiles an HR-Lang app source string into a structured .hrapp dictionary."""
    trimmed = source.strip()
    if trimmed.startswith("{") and '"manifest"' in trimmed:
        parsed = json.loads(trimmed)
        if "manifest" in parsed and "id" in parsed["manifest"]:
            raw_id = str(parsed["manifest"]["id"])
            if not SAFE_MANIFEST_ID_RE.match(raw_id):
                raise ValueError(f"Invalid manifest.id {raw_id!r}: must match ^app-[a-zA-Z0-9_-]{{1,48}}$")
            manifest_obj = parsed["manifest"]
            if "permissions" in manifest_obj:
                if not isinstance(manifest_obj["permissions"], list):
                    raise ValueError("manifest.permissions must be a JSON array of capability strings")
                manifest_obj["permissions"] = _validate_permissions_list(manifest_obj["permissions"])
            else:
                manifest_obj["permissions"] = []
            return parsed

    head_match = re.search(r"\bapp\s+([a-zA-Z0-9_-]+)\s*\{", source)
    app_id = head_match.group(1) if head_match else "hr_custom"
    raw_token = app_id[4:] if app_id.startswith("app-") else app_id
    manifest_id = f"app-{raw_token[:48]}"
    if not SAFE_MANIFEST_ID_RE.match(manifest_id):
        raise ValueError(f"Invalid manifest.id {manifest_id!r}: must match ^app-[a-zA-Z0-9_-]{{1,48}}$")

    name = extract_string_field(source, "name", app_id)
    subtitle = extract_string_field(source, "subtitle", "Native HR-OS Application")
    category = extract_string_field(source, "category", "Applications")
    icon_bg = extract_string_field(source, "icon_bg", "#0284c7")
    width = extract_number_field(source, "width", 480)
    height = extract_number_field(source, "height", 340)
    version = extract_string_field(source, "version", "1.0")
    permissions = extract_permissions_field(source)

    ui_html = extract_multiline_block(source, ["ui", "html", "template"])
    if not ui_html:
        safe_name = html.escape(name, quote=True)
        safe_sub = html.escape(subtitle, quote=True)
        ui_html = (
            f'<div style="padding:16px;color:#f8fafc;background-color:#0b0f19;height:100%;">'
            f'<h3 style="color:#38bdf8;margin:0 0 6px 0;">{safe_name}</h3>'
            f'<p style="color:#94a3b8;font-size:11px;">{safe_sub}</p>'
            f'<div id="hr-app-output" style="color:#4ade80;font-family:monospace;">Ready.</div>'
            f"</div>"
        )

    css_styles = extract_multiline_block(source, ["style", "css", "styles"])
    client_script = extract_multiline_block(source, ["script", "ts", "js", "client_script"])

    return {
        "manifest": {
            "id": manifest_id,
            "name": name,
            "subtitle": subtitle,
            "category": category,
            "iconBg": icon_bg,
            "width": width,
            "height": height,
            "version": version,
            "permissions": permissions,
        },
        "htmlTemplate": ui_html,
        "cssStyles": css_styles or None,
        "clientScript": client_script or None,
        "initScript": client_script or None,
        "hrSourceCode": source,
    }


def compile_app_dir(app_dir: str) -> Dict[str, object]:
    """Compiles a directory-based HR-OS app (`manifest.json`, `icon.svg`, `ui/`, `backend.{hr,wasm}`)."""
    manifest_path = os.path.join(app_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"Missing manifest.json in {app_dir}")
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    raw_id = str(manifest.get("id", "")).strip()
    if not SAFE_MANIFEST_ID_RE.match(raw_id):
        raise ValueError(f"Invalid manifest.id {raw_id!r}: must match ^app-[a-zA-Z0-9_-]{{1,48}}$")
    if "permissions" in manifest:
        if not isinstance(manifest["permissions"], list):
            raise ValueError("manifest.permissions must be a JSON array of capability strings")
        manifest["permissions"] = _validate_permissions_list(manifest["permissions"])
    else:
        manifest["permissions"] = []

    def read_opt(rel: str) -> Optional[str]:
        p = os.path.join(app_dir, rel)
        if os.path.isfile(p):
            with open(p, "r", encoding="utf-8") as fh:
                return fh.read().strip() or None
        return None

    icon_svg = read_opt("icon.svg")
    if icon_svg and "iconSvg" not in manifest:
        manifest["iconSvg"] = icon_svg
    html_tpl = read_opt(os.path.join("ui", "index.html")) or read_opt("index.html") or ""
    css_styles = read_opt(os.path.join("ui", "style.css")) or read_opt("style.css")
    client_script = read_opt(os.path.join("ui", "app.js")) or read_opt("app.js")
    hr_source = read_opt("backend.hr") or ""

    pkg: Dict[str, object] = {
        "manifest": manifest,
        "htmlTemplate": html_tpl,
        "cssStyles": css_styles,
        "clientScript": client_script,
        "initScript": client_script,
        "hrSourceCode": hr_source,
    }
    wasm_path = os.path.join(app_dir, "backend.wasm")
    if os.path.isfile(wasm_path):
        with open(wasm_path, "rb") as wf:
            raw_wasm = wf.read()
        pkg["wasmBase64"] = base64.b64encode(raw_wasm).decode("ascii")
        pkg["wasmBytes"] = len(raw_wasm)
    return pkg


def generate_scaffold_hr(app_id: str) -> str:
    clean_id = re.sub(r"[^a-zA-Z0-9_-]", "_", app_id)[:48] or "custom_app"
    title = html.escape(clean_id.replace("_", " ").title(), quote=True)
    return f"""~//~ ══════════════════════════════════════════════════════════════
~//~  HR-OS Native Application: {title}
~//~  Compiled via boot/hrapp_toolchain.py for ExFAT (/mnt/exfat)
~//~ ══════════════════════════════════════════════════════════════

app {clean_id} {{
  name: "{title}",
  subtitle: "ExFAT Native HR-OS App",
  category: "Utilities",
  icon_bg: "#0284c7",
  width: 460,
  height: 340,

  ui: `
    <div class="app-root">
      <h3 class="app-heading">{title}</h3>
      <p class="app-desc">Loaded from /mnt/exfat/{clean_id}.hrapp</p>
      <button class="app-btn" id="app-action-btn">Trigger Action</button>
      <div class="app-log" id="hr-app-output">Ready on HR-OS.</div>
    </div>
  `,

  style: `
    .app-root {{
      display: flex;
      flex-direction: column;
      height: 100%;
      padding: 16px;
      background-color: #0b0f19;
      color: #f8fafc;
      box-sizing: border-box;
    }}
    .app-heading {{ margin: 0 0 4px 0; color: #38bdf8; font-size: 16px; }}
    .app-desc {{ margin: 0 0 12px 0; color: #94a3b8; font-size: 11px; }}
    .app-btn {{
      background-color: #0284c7;
      color: #ffffff;
      border: 1px solid #0369a1;
      padding: 6px 12px;
      font-size: 11px;
      font-weight: bold;
      cursor: pointer;
      align-self: flex-start;
      margin-bottom: 12px;
    }}
    .app-log {{
      background-color: #020617;
      border: 1px solid #1e293b;
      padding: 8px;
      font-family: monospace;
      font-size: 10.5px;
      color: #4ade80;
    }}
  `,

  script: `
    let clicks = 0;
    const btn = document.getElementById('app-action-btn');
    const out = document.getElementById('hr-app-output');
    btn?.addEventListener('click', () => {{
      clicks++;
      if (out) out.textContent = '[EVENT] Action triggered ' + clicks + ' time(s)';
    }});
  `
}}

cook {clean_id}_entry |$_$ code| ~> d-_-b {{uwu}}
  cooked code >_<
{{owo}}
"""


def build_samples(out_dir: str = EXFAT_APPS_DIR) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    samples = ["hr_counter", "hr_staff", "hr_synth", "hr_pixel"]
    created: List[str] = []
    for app_id in samples:
        hr_path = os.path.join(out_dir, f"{app_id}.hr")
        hrapp_path = os.path.join(out_dir, f"{app_id}.hrapp")
        if os.path.isfile(hr_path) and os.path.getsize(hr_path) > 0:
            with open(hr_path, "r", encoding="utf-8") as f:
                src = f.read()
        else:
            src = generate_scaffold_hr(app_id)
            with open(hr_path, "w", encoding="utf-8") as f:
                f.write(src)
        pkg = compile_hr_to_hrapp(src)
        with open(hrapp_path, "w", encoding="utf-8") as f:
            json.dump(pkg, f, indent=2)
        created.extend([hr_path, hrapp_path])
    return created


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="HR-OS ExFAT App Toolchain")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="Scaffold a new .hr app source file")
    p_init.add_argument("app_id", help="Application identifier (e.g. my_app)")
    p_init.add_argument("-o", "--output", help="Output .hr file path")

    p_comp = sub.add_parser("compile", help="Compile a .hr file into a .hrapp package")
    p_comp.add_argument("source", help="Path to input .hr file")
    p_comp.add_argument("-o", "--output", help="Path to output .hrapp file")

    p_insp = sub.add_parser("inspect", help="Inspect a .hrapp package")
    p_insp.add_argument("package", help="Path to .hrapp file")

    sub.add_parser("build-samples", help="Build sample .hr and .hrapp files in boot/exfat_apps/")
    sub.add_parser("list", help="List staged ExFAT .hr and .hrapp files")

    args = parser.parse_args(argv)

    if args.cmd == "init":
        src = generate_scaffold_hr(args.app_id)
        out_path = args.output or os.path.join(EXFAT_APPS_DIR, f"{args.app_id}.hr")
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(src)
        print(f"Created HR-Lang app scaffold: {out_path} ({len(src)} bytes)")
        return 0

    if args.cmd == "compile":
        if os.path.isdir(args.source):
            pkg = compile_app_dir(args.source)
            default_out = os.path.rstrip(args.source) if hasattr(os.path, "rstrip") else args.source.rstrip("/\\")
            out_path = args.output or (default_out + ".hrapp")
        else:
            with open(args.source, "r", encoding="utf-8") as f:
                src = f.read()
            pkg = compile_hr_to_hrapp(src)
            out_path = args.output or re.sub(r"\.hr$", "", args.source) + ".hrapp"
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        serialized = json.dumps(pkg, indent=2)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(serialized)
        print(f"Compiled {args.source} -> {out_path} ({len(serialized)} bytes)")
        return 0

    if args.cmd == "inspect":
        with open(args.package, "r", encoding="utf-8") as f:
            pkg = json.load(f)
        manifest = pkg.get("manifest", {})
        print(f"Package:  {args.package}")
        print(f"App ID:   {manifest.get('id')}")
        print(f"Name:     {manifest.get('name')} ({manifest.get('subtitle')})")
        print(f"Category: {manifest.get('category')}")
        print(f"Viewport: {manifest.get('width')}x{manifest.get('height')}")
        print(f"UI HTML:  {len(pkg.get('htmlTemplate') or '')} bytes")
        print(f"CSS:      {len(pkg.get('cssStyles') or '')} bytes")
        print(f"Script:   {len(pkg.get('clientScript') or '')} bytes")
        return 0

    if args.cmd == "build-samples":
        paths = build_samples()
        print(f"Built {len(paths)} ExFAT sample artifacts in {EXFAT_APPS_DIR}:")
        for p in paths:
            print(f"  - {os.path.basename(p)} ({os.path.getsize(p)} bytes)")
        return 0

    if args.cmd == "list":
        os.makedirs(EXFAT_APPS_DIR, exist_ok=True)
        files = sorted(os.listdir(EXFAT_APPS_DIR))
        print(f"Staged ExFAT Toolchain Apps ({EXFAT_APPS_DIR}):")
        for fn in files:
            full = os.path.join(EXFAT_APPS_DIR, fn)
            if os.path.isfile(full):
                print(f"  {fn:<24} {os.path.getsize(full):>8} bytes")
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
