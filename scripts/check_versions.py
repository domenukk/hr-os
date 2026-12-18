#!/usr/bin/env python3
"""Single-source-of-truth release manifest and tag check for HR-OS."""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

sys.dont_write_bytecode = True

ROOT = pathlib.Path(__file__).resolve().parent.parent
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
DEPENDENCY_SECTIONS: tuple[str, ...] = (
    "dependencies",
    "dev-dependencies",
    "build-dependencies",
)
RELEASE_MANIFESTS: tuple[str, ...] = (
    "Cargo.toml",
    "runtime_nostd/Cargo.toml",
    "libc_stubs/Cargo.toml",
    "libhr_user/Cargo.toml",
    "boot/flm_port/Cargo.toml",
    "boot/servo_port/Cargo.toml",
)
WEB_SHELL_PACKAGE_JSON = "boot/web_shell/package.json"
GIT_REMOTE_TIMEOUT_S = 10
GIT_LOCAL_TIMEOUT_S = 5


def _root_version() -> str:
    data = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
    return str(data["package"]["version"])


def _github_https_remote(remote_url: str) -> str | None:
    """Converts a GitHub SSH remote URL into a read-only HTTPS URL."""
    prefix = "git@github.com:"
    if not remote_url.startswith(prefix):
        return None
    slug = remote_url.removeprefix(prefix).removesuffix(".git").strip("/")
    return f"https://github.com/{slug}.git" if slug else None


def _remote_tag_commit(tag_name: str, remote: str = "origin") -> str | None:
    """Returns the commit SHA mapped to `refs/tags/<tag_name>` on `remote`."""
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_SSH_COMMAND="ssh -o BatchMode=yes")
    targets: list[str] = [remote]
    url_proc = subprocess.run(
        ["git", "remote", "get-url", remote],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=GIT_LOCAL_TIMEOUT_S,
    )
    if url_proc.returncode == 0:
        https_url = _github_https_remote(url_proc.stdout.strip())
        if https_url is not None:
            targets.append(https_url)
    ref_direct = f"refs/tags/{tag_name}"
    ref_peeled = f"refs/tags/{tag_name}^{{}}"
    last_err = ""
    for target in targets:
        try:
            proc = subprocess.run(
                ["git", "ls-remote", "--tags", target, ref_direct, ref_peeled],
                cwd=ROOT,
                text=True,
                capture_output=True,
                check=False,
                timeout=GIT_REMOTE_TIMEOUT_S,
                env=env,
            )
        except subprocess.TimeoutExpired:
            last_err = f"{target}: timed out"
            continue
        if proc.returncode != 0:
            last_err = f"{target}: {proc.stderr.strip() or f'rc={proc.returncode}'}"
            continue
        refs: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            parts = line.split("\t", 1)
            if len(parts) == 2:
                refs[parts[1].strip()] = parts[0].strip()
        return refs.get(ref_peeled) or refs.get(ref_direct)
    if last_err:
        sys.stderr.write(f"[WARN] Could not verify remote tag {tag_name} on {remote} ({last_err})\n")
    return None


def check_versions(expected: str | None) -> str:
    """Verifies manifest version parity, zero [patch], zero git, and zero external path deps."""
    want = expected or _root_version()
    if not SEMVER_RE.match(want):
        raise SystemExit(f"error: invalid semver version {want!r}")
    errors: list[str] = []
    repo_root = ROOT.resolve()

    for rel in RELEASE_MANIFESTS:
        manifest = ROOT / rel
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        if "patch" in data:
            errors.append(f"{rel}: contains a `[patch]` section (not allowed for release)")
        actual = str(data["package"]["version"])
        if actual != want:
            errors.append(f"{rel}: package.version={actual} != {want}")
        for section in DEPENDENCY_SECTIONS:
            for dep_name, dep_spec in data.get(section, {}).items():
                if not isinstance(dep_spec, dict):
                    continue
                if "git" in dep_spec:
                    errors.append(
                        f"{rel} [{section}] {dep_name}: git dependency {dep_spec['git']!r} not allowed for release"
                    )
                raw_path = dep_spec.get("path")
                if isinstance(raw_path, str):
                    resolved = (manifest.parent / raw_path).resolve()
                    if not resolved.is_relative_to(repo_root):
                        errors.append(
                            f"{rel} [{section}] {dep_name}: external path dep {raw_path!r} escapes repo root"
                        )

    web_pkg = json.loads((ROOT / WEB_SHELL_PACKAGE_JSON).read_text(encoding="utf-8"))
    if web_pkg.get("version") != want:
        errors.append(f"{WEB_SHELL_PACKAGE_JSON}: version={web_pkg.get('version')} != {want}")

    if errors:
        raise SystemExit("HR-OS release manifest check failed:\n  - " + "\n  - ".join(errors))
    print(
        f"[OK] Verified version {want} across all {len(RELEASE_MANIFESTS)} HR-OS crates "
        "and Cobalt Web Shell (zero [patch], zero git deps, zero external path deps)"
    )
    return want


def check_remote_tag(version: str) -> None:
    """Fails if `origin` already maps `v<version>` to a commit other than HEAD."""
    tag_name = f"v{version}"
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    remote_sha = _remote_tag_commit(tag_name)
    if remote_sha is not None and remote_sha != head:
        raise SystemExit(
            f"error: remote origin already has tag {tag_name} at {remote_sha[:12]} "
            f"(HEAD is {head[:12]}). Bump the version instead of force-moving a public tag."
        )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Verify HR-OS release manifest parity.")
    parser.add_argument("--expected", default=None, help="Expected semver version (defaults to Cargo.toml).")
    parser.add_argument(
        "--check-remote-tag",
        action="store_true",
        help="Also verify origin does not already point v<version> at a different commit.",
    )
    args = parser.parse_args(argv)
    version = check_versions(args.expected)
    if args.check_remote_tag:
        check_remote_tag(version)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
