#!/usr/bin/env python3
"""Promote remaining path/git dependencies in HR-OS to pure crates.io once published."""

from __future__ import annotations

import json
import pathlib
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPARSE_INDEX = "https://index.crates.io"
USER_AGENT = "hr-os-upstream-sync/0.1 (+https://github.com/domenukk/hr-os)"


@dataclass(frozen=True)
class CrateRequirement:
    """Expected published crate version and required feature flags."""

    name: str
    version: str
    required_features: tuple[str, ...] = ()


@dataclass(frozen=True)
class ManifestMigration:
    """Atomic set of crates to switch to pure crates.io inside one manifest."""

    label: str
    manifest_rel: str
    toolchain: str
    requirements: tuple[CrateRequirement, ...]
    replacements: tuple[tuple[str, str], ...]


MIGRATIONS: tuple[ManifestMigration, ...] = (
    ManifestMigration(
        label="runtime_nostd (hr-codegen-cl, hr_wasm)",
        manifest_rel="runtime_nostd/Cargo.toml",
        toolchain="+nightly",
        requirements=(
            CrateRequirement("hr-frontend", "0.1.0"),
            CrateRequirement("hr-codegen-cl", "0.1.0"),
            CrateRequirement("hr_wasm", "0.1.0"),
        ),
        replacements=(
            (
                r'(?m)^hr-codegen-cl\s*=\s*\{[^\n]*\}$',
                'hr-codegen-cl = "0.1.0"',
            ),
            (
                r'(?m)^hr_wasm\s*=\s*\{[^\n]*\}$',
                'hr_wasm = "0.1.0"',
            ),
        ),
    ),
    ManifestMigration(
        label="boot/flm_port (ferrisLM 0.2.3 + gpu-compute/wgsl-tmpl 0.2.2)",
        manifest_rel="boot/flm_port/Cargo.toml",
        toolchain="+stable",
        requirements=(
            CrateRequirement("wgsl-tmpl", "0.2.2"),
            CrateRequirement("gpu-compute", "0.2.2", ("half", "wgsl", "spirv-compile")),
            CrateRequirement("flm-tokenizer", "0.2.3"),
            CrateRequirement("flm-get", "0.2.3"),
            CrateRequirement("flm-ops", "0.2.3", ("spirv",)),
            CrateRequirement("flm-engine", "0.2.3", ("spirv",)),
        ),
        replacements=(
            (
                r'(?m)^flm-engine\s*=\s*\{[^\n]*\}$',
                'flm-engine = { version = "0.2.3", default-features = false, features = ["spirv"] }',
            ),
            (
                r'(?m)^flm-get\s*=\s*\{[^\n]*\}$',
                'flm-get = { version = "0.2.3", optional = true }',
            ),
            (
                r'(?m)^flm-ops\s*=\s*\{[^\n]*\}$',
                'flm-ops = { version = "0.2.3", default-features = false, features = ["spirv"] }',
            ),
            (
                r'(?m)^flm-tokenizer\s*=\s*\{[^\n]*\}$',
                'flm-tokenizer = { version = "0.2.3", default-features = false }',
            ),
            (
                r'(?m)^gpu-compute\s*=\s*\{[^\n]*\}$',
                'gpu-compute = { version = "0.2.2", default-features = false, features = ["half", "wgsl", "spirv-compile"] }',
            ),
            (
                r'(?m)^wgsl-tmpl\s*=\s*\{[^\n]*\}$',
                'wgsl-tmpl = "0.2.2"',
            ),
        ),
    ),
)


def _sparse_url(name: str) -> str:
    low = name.lower()
    if len(low) <= 2:
        prefix = f"{len(low)}/{low}"
    elif len(low) == 3:
        prefix = f"3/{low[0]}/{low}"
    else:
        prefix = f"{low[:2]}/{low[2:4]}/{low}"
    return f"{SPARSE_INDEX}/{prefix}"


def _missing_requirement(req: CrateRequirement) -> str | None:
    http_req = urllib.request.Request(
        _sparse_url(req.name),
        headers={"User-Agent": USER_AGENT, "Cache-Control": "no-cache"},
    )
    try:
        with urllib.request.urlopen(http_req, timeout=8) as resp:
            lines = resp.read().decode("utf-8").splitlines()
    except urllib.error.HTTPError as err:
        if err.code in (403, 404):
            return f"{req.name} {req.version} (not published)"
        raise RuntimeError(f"crates.io index error for {req.name}: HTTP {err.code}") from err
    for line in lines:
        if not line.strip():
            continue
        entry = json.loads(line)
        if entry.get("vers") != req.version or entry.get("yanked", False):
            continue
        feats = set((entry.get("features") or {}).keys()) | set((entry.get("features2") or {}).keys())
        missing_feats = [f for f in req.required_features if f not in feats]
        if missing_feats:
            return f"{req.name} {req.version} (missing features: {missing_feats})"
        return None
    return f"{req.name} {req.version} (version not published yet)"


def main() -> int:
    any_pending = False
    for mig in MIGRATIONS:
        manifest = ROOT / mig.manifest_rel
        orig = manifest.read_text(encoding="utf-8")
        candidate = orig
        for pat, repl in mig.replacements:
            candidate = re.sub(pat, repl, candidate)
        if candidate == orig:
            print(f"[OK] {mig.label}: already pure crates.io")
            continue
        gaps = [g for r in mig.requirements if (g := _missing_requirement(r)) is not None]
        if gaps:
            any_pending = True
            print(f"[WAIT] {mig.label}: awaiting crates.io -> {', '.join(gaps)}")
            continue
        manifest.write_text(candidate, encoding="utf-8")
        subprocess.run(
            ["cargo", mig.toolchain, "metadata", "--manifest-path", mig.manifest_rel, "--format-version", "1"],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            check=True,
        )
        print(f"[UPDATED] {mig.label}: switched to pure crates.io and refreshed lockfile")
    return 0 if not any_pending else 2


if __name__ == "__main__":
    raise SystemExit(main())
