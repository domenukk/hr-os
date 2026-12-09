"""Canonical sibling HR-Lang toolchain path resolution for HR-OS scripts."""

from __future__ import annotations

import os
import pathlib
import sys

sys.dont_write_bytecode = True

HR_OS_ROOT = pathlib.Path(__file__).resolve().parent.parent


def resolve_hr_lang_root(repo_root: pathlib.Path = HR_OS_ROOT) -> pathlib.Path:
    raw = os.environ.get("HR_LANG_ROOT", "").strip()
    if raw:
        return pathlib.Path(raw).expanduser().resolve()
    return (repo_root.parent / "hr-lang").resolve()


def resolve_hr_frontend_wasm(repo_root: pathlib.Path = HR_OS_ROOT) -> pathlib.Path:
    hr_lang_root = resolve_hr_lang_root(repo_root)
    return (
        hr_lang_root
        / "hr-frontend"
        / "target"
        / "wasm32-unknown-unknown"
        / "release"
        / "hr_frontend.wasm"
    )
