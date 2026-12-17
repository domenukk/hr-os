#!/usr/bin/env python3
"""Cross-repository smoke verifier for HR-OS + sibling HR-Lang toolchain.

Verifies:
1. `HR_LANG_ROOT` (env var or sibling `../hr-lang`) exists and provides `hr-lang`.
2. `hr-lang build --emit-wasm64 boot/kernel_full.hr` compiles cleanly to a temporary file.
3. Node.js `WebAssembly.validate()` accepts the emitted kernel WebAssembly module.
4. `python3 -B -m unittest boot/test_servo_port_packaging.py` passes cleanly.
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def resolve_hr_lang_root() -> pathlib.Path:
    raw = os.environ.get("HR_LANG_ROOT", "").strip()
    if raw:
        return pathlib.Path(raw).expanduser().resolve()
    return (REPO_ROOT.parent / "hr-lang").resolve()


def resolve_hr_lang_bin(hr_lang_root: pathlib.Path) -> pathlib.Path:
    override = os.environ.get("HR_LANG_BIN", "").strip()
    if override:
        cand = pathlib.Path(override).expanduser().resolve()
        if not cand.is_file():
            raise FileNotFoundError(f"HR_LANG_BIN does not exist: {cand}")
        return cand

    existing = [
        hr_lang_root / rel
        for rel in ("target/release/hr-lang", "target/debug/hr-lang")
        if (hr_lang_root / rel).is_file()
    ]
    if existing:
        existing.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        return existing[0]

    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(hr_lang_root / "target")
    env.setdefault("CARGO_BUILD_JOBS", "2")
    cmd = ["cargo", "build", "--bin", "hr-lang", "-j", "2"]
    if os.environ.get("CARGO_NET_OFFLINE") == "true":
        cmd.append("--offline")
    subprocess.run(cmd, cwd=hr_lang_root, env=env, check=True)

    built = hr_lang_root / "target/debug/hr-lang"
    if not built.is_file():
        raise FileNotFoundError(f"Failed to build hr-lang binary at {built}")
    return built


def verify_kernel_wasm64(hr_lang_bin: pathlib.Path) -> int:
    with tempfile.TemporaryDirectory(prefix="hros_verify_wasm64_") as tmp_dir:
        out_wasm = pathlib.Path(tmp_dir) / "hros_kernel.wasm"
        subprocess.run(
            [
                str(hr_lang_bin),
                "build",
                "--emit-wasm64",
                "boot/kernel_full.hr",
                "-o",
                str(out_wasm),
            ],
            cwd=REPO_ROOT,
            check=True,
        )
        if not out_wasm.is_file() or out_wasm.stat().st_size == 0:
            raise RuntimeError(f"Missing or empty emitted kernel Wasm: {out_wasm}")
        wasm_size = out_wasm.stat().st_size

        node_script = (
            "const fs = require('fs');"
            "const bytes = fs.readFileSync(process.argv[1]);"
            "if (!WebAssembly.validate(bytes)) {"
            "  console.error('WebAssembly.validate returned false');"
            "  process.exit(1);"
            "}"
            "console.log('WebAssembly.validate OK (' + bytes.length + ' bytes)');"
        )
        subprocess.run(["node", "-e", node_script, str(out_wasm)], check=True)
        return wasm_size


def verify_servo_port_packaging() -> None:
    subprocess.run(
        [sys.executable, "-B", "-m", "unittest", "boot/test_servo_port_packaging.py"],
        cwd=REPO_ROOT,
        check=True,
    )


def main() -> int:
    hr_lang_root = resolve_hr_lang_root()
    if not hr_lang_root.is_dir() or not (hr_lang_root / "Cargo.toml").is_file():
        raise FileNotFoundError(
            f"Sibling HR-Lang checkout not found at {hr_lang_root}. "
            "Clone https://github.com/domenukk/cit into ../cit and "
            "https://github.com/domenukk/hr-lang into ../hr-lang (or set HR_LANG_ROOT)."
        )

    hr_lang_bin = resolve_hr_lang_bin(hr_lang_root)
    print(f"[verify_with_hr_lang] HR_LANG_ROOT={hr_lang_root}")
    print(f"[verify_with_hr_lang] HR_LANG_BIN={hr_lang_bin}")

    wasm_size = verify_kernel_wasm64(hr_lang_bin)
    print(f"[verify_with_hr_lang] kernel_full.hr -> wasm64 validated ({wasm_size:,} bytes)")

    verify_servo_port_packaging()
    print("[verify_with_hr_lang] PASS: all cross-repo checks succeeded")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
