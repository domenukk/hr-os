#!/usr/bin/env python3
"""Materializes, bundles, and builds the standalone HR-OS Servo static archives.

Supports both upstream-first online builds and 100% offline/local shareable builds:
1. Resolves upstream Servo (`0ad37176b17bc1a7a95e3dcaecb06e690417b12a`) from local
   bundles/checkouts (`vendor/servo-upstream.tar.gz`, `vendor/servo-upstream.bundle`,
   `vendor/servo`, `target/servo_upstream`, `../servo`, or `--servo-git-url`) before
   falling back to `https://github.com/servo/servo.git`.
2. Applies the minimal bare-metal diffs in `boot/servo_port/patches/*.diff` (`01`–`03`)
   and stages/patches only the 2 crates.io software-rendering companions (`swgl-0.70.0`,
   `webrender-0.70.1`; `surfman`, `fontsan`, `harfrust`, and `wr_glyph_rasterizer` use
   unmodified upstream crates),
   discovering `.crate` tarballs or unpacked sources from local caches (`vendor/crates`,
   `target/.crate_cache`, `$CARGO_HOME`, `~/.cargo`) before `static.crates.io`.
3. Exports a self-contained shareable local bundle via `--export-bundle <dir>` so
   another developer or offline machine can stage and build with `--offline` and zero
   external network access.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import urllib.request

sys.dont_write_bytecode = True

UPSTREAM_SERVO_GIT_URL = "https://github.com/servo/servo.git"
DEFAULT_SERVO_COMMIT = os.environ.get(
    "HROS_SERVO_COMMIT", "0ad37176b17bc1a7a95e3dcaecb06e690417b12a"
)
CRATES_IO_STATIC_BASE = "https://static.crates.io/crates"
PATCHED_COMPANION_CRATES: tuple[tuple[str, str], ...] = (
    ("swgl", "0.70.0"),
    ("webrender", "0.70.1"),
)

PORT_DIR = pathlib.Path(__file__).resolve().parent
HR_LANG_ROOT = PORT_DIR.parent.parent
PATCHES_DIR = PORT_DIR / "patches"
CRATE_PATCHES_DIR = PATCHES_DIR / "crates"


def run_checked(cmd: list[str], cwd: pathlib.Path, env: dict[str, str] | None = None) -> None:
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def git_has_commit(repo_dir: pathlib.Path, commit: str) -> bool:
    if not repo_dir.exists():
        return False
    res = subprocess.run(
        ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    return res.returncode == 0


def resolve_servo_git_source(explicit_url: str | None, commit: str, offline: bool) -> str:
    if explicit_url:
        cand = pathlib.Path(explicit_url)
        if cand.exists():
            return str(cand.resolve())
        if offline and "://" in explicit_url and not explicit_url.startswith("file://"):
            raise RuntimeError(
                f"Offline mode enabled, cannot fetch remote URL '{explicit_url}'."
            )
        return explicit_url

    env_url = os.environ.get("HROS_SERVO_GIT_URL")
    if env_url:
        cand = pathlib.Path(env_url)
        return str(cand.resolve()) if cand.exists() else env_url

    local_tarball = HR_LANG_ROOT / "vendor" / "servo-upstream.tar.gz"
    if local_tarball.is_file():
        return str(local_tarball.resolve())

    local_bundle = HR_LANG_ROOT / "vendor" / "servo-upstream.bundle"
    if local_bundle.is_file():
        return str(local_bundle.resolve())

    for rel_repo in ("vendor/servo", "target/servo_upstream", "../servo"):
        repo_cand = (HR_LANG_ROOT / rel_repo).resolve()
        if (repo_cand / ".git").exists() and git_has_commit(repo_cand, commit):
            return str(repo_cand)

    if offline:
        raise FileNotFoundError(
            f"Offline mode: upstream Servo commit {commit} not found in vendor/servo-upstream.tar.gz, "
            "vendor/servo-upstream.bundle, vendor/servo, target/servo_upstream, or ../servo."
        )
    return UPSTREAM_SERVO_GIT_URL


def candidate_crate_roots(extra_cache_dir: pathlib.Path | None) -> list[pathlib.Path]:
    roots: list[pathlib.Path] = []
    if extra_cache_dir is not None:
        roots.append(extra_cache_dir.resolve())
    env_cache = os.environ.get("HROS_CRATE_CACHE_DIR")
    if env_cache:
        roots.append(pathlib.Path(env_cache).resolve())
    roots.extend(
        [
            HR_LANG_ROOT / "vendor" / "crates",
            HR_LANG_ROOT / "vendor" / "cargo_home",
            PORT_DIR / "vendor_crates",
            HR_LANG_ROOT / "target" / ".crate_cache",
            HR_LANG_ROOT / "target" / ".cargo_home_mirror",
            HR_LANG_ROOT.parent / "servo_cargo_home",
        ]
    )
    cargo_home_env = os.environ.get("CARGO_HOME")
    if cargo_home_env:
        roots.append(pathlib.Path(cargo_home_env).resolve())
    roots.append(pathlib.Path.home() / ".cargo")
    return roots


def find_local_companion_crate(
    name: str,
    ver: str,
    extra_cache_dir: pathlib.Path | None = None,
) -> pathlib.Path | None:
    archive_name = f"{name}-{ver}.crate"
    dir_name = f"{name}-{ver}"
    for root in candidate_crate_roots(extra_cache_dir):
        if not root.exists():
            continue
        direct_archive = root / archive_name
        if direct_archive.is_file():
            return direct_archive
        direct_dir = root / dir_name
        if (direct_dir / "Cargo.toml").is_file():
            return direct_dir
        reg_cache = root / "registry" / "cache"
        if reg_cache.is_dir():
            for match in sorted(reg_cache.glob(f"*/{archive_name}")):
                if match.is_file():
                    return match
        reg_src = root / "registry" / "src"
        if reg_src.is_dir():
            for match in sorted(reg_src.glob(f"*/{dir_name}")):
                if (match / "Cargo.toml").is_file():
                    return match
    return None


def ensure_companion_crate_archive(
    name: str,
    ver: str,
    dest_cache_dir: pathlib.Path,
    extra_cache_dir: pathlib.Path | None = None,
    offline: bool = False,
) -> pathlib.Path:
    dest_cache_dir.mkdir(parents=True, exist_ok=True)
    dest_archive = dest_cache_dir / f"{name}-{ver}.crate"
    if dest_archive.is_file():
        return dest_archive

    local_found = find_local_companion_crate(name, ver, extra_cache_dir)
    if local_found is not None:
        if local_found.is_file():
            if local_found.resolve() != dest_archive.resolve():
                shutil.copyfile(local_found, dest_archive)
            return dest_archive
        with tarfile.open(dest_archive, "w:gz") as tf:
            tf.add(local_found, arcname=f"{name}-{ver}")
        return dest_archive

    if offline:
        raise FileNotFoundError(
            f"Offline mode: companion crate '{name}-{ver}.crate' not found in local caches."
        )
    url = f"{CRATES_IO_STATIC_BASE}/{name}/{name}-{ver}.crate"
    urllib.request.urlretrieve(url, dest_archive)
    return dest_archive


def stage_companion_crates(
    build_dir: pathlib.Path,
    ports_hros: pathlib.Path,
    extra_cache_dir: pathlib.Path | None = None,
    offline: bool = False,
) -> None:
    cache_dir = build_dir / ".crate_cache"
    vendor_dir = ports_hros / "vendor"
    vendor_dir.mkdir(parents=True, exist_ok=True)

    for name, ver in PATCHED_COMPANION_CRATES:
        crate_archive = ensure_companion_crate_archive(
            name, ver, cache_dir, extra_cache_dir=extra_cache_dir, offline=offline
        )
        extracted_dir = vendor_dir / f"{name}-{ver}"
        if extracted_dir.exists():
            shutil.rmtree(extracted_dir)
        with tarfile.open(crate_archive, "r:gz") as tf:
            tf.extractall(vendor_dir, filter="data")
        diff_file = CRATE_PATCHES_DIR / f"{name}-{ver}.diff"
        if not diff_file.is_file():
            raise FileNotFoundError(f"Missing required companion crate patch: {diff_file}")
        run_checked(
            [
                "git",
                "apply",
                "--whitespace=nowarn",
                f"--directory=ports/hros/vendor/{name}-{ver}",
                str(diff_file),
            ],
            cwd=build_dir,
        )


def _compute_stage_fingerprint(commit: str, apply_patches: bool) -> str:
    """Computes a deterministic SHA-256 fingerprint over all staged patches and port sources."""
    hasher = hashlib.sha256()
    hasher.update(f"commit={commit}\napply={int(apply_patches)}\n".encode("utf-8"))
    roots: list[pathlib.Path] = []
    if apply_patches:
        roots.extend(sorted(PATCHES_DIR.glob("*.diff")))
        roots.extend(sorted(CRATE_PATCHES_DIR.glob("*.diff")))
    for sub in ("src", "hr_std", "shims"):
        sub_dir = PORT_DIR / sub
        if sub_dir.is_dir():
            for path in sorted(sub_dir.rglob("*")):
                if path.is_file() and "target" not in path.parts:
                    roots.append(path)
    for cfg in (
        "Cargo.toml",
        "x86_64-hros-linux-gnu.json",
        "x86_64-hros.json",
        "aarch64-hros-linux-gnu.json",
        "aarch64-hros.json",
    ):
        cfg_p = PORT_DIR / cfg
        if cfg_p.is_file():
            roots.append(cfg_p)
    for path in roots:
        rel = str(path.relative_to(PORT_DIR)).replace(os.sep, "/")
        hasher.update(rel.encode("utf-8") + b"\0")
        hasher.update(path.read_bytes() + b"\0")
    return hasher.hexdigest()


def _detect_stylo_git_rev(build_dir: pathlib.Path) -> str | None:
    lock_path = build_dir / "Cargo.lock"
    if not lock_path.is_file():
        return None
    lock_text = lock_path.read_text(encoding="utf-8", errors="replace")
    match = re.search(
        r'source\s*=\s*"git\+https://github\.com/servo/stylo(?:\?[^#"]*)?#([0-9a-f]{40})"',
        lock_text,
    )
    return match.group(1) if match else None


def stage_servo_checkout(
    build_dir: pathlib.Path,
    git_url: str | None,
    commit: str,
    apply_patches: bool,
    extra_crate_cache_dir: pathlib.Path | None = None,
    offline: bool = False,
) -> None:
    fingerprint_file = build_dir / ".hros_stage_fingerprint"
    expected_fp = _compute_stage_fingerprint(commit, apply_patches)
    ports_hros_check = build_dir / "ports" / "hros"
    if (
        (build_dir / "Cargo.toml").is_file()
        and (ports_hros_check / "Cargo.toml").is_file()
        and (not apply_patches or (ports_hros_check / "vendor").is_dir())
        and fingerprint_file.is_file()
        and fingerprint_file.read_text(encoding="utf-8").strip() == expected_fp
    ):
        return

    resolved_source = resolve_servo_git_source(git_url, commit, offline=offline)
    resolved_path = pathlib.Path(resolved_source)
    applied_marker = build_dir / ".hros_applied_patches"
    applied_bundle = build_dir / ".hros_applied_bundle.diff"
    if not (build_dir / "Cargo.toml").exists():
        build_dir.mkdir(parents=True, exist_ok=True)
        if resolved_path.is_file() and resolved_source.endswith((".tar.gz", ".tgz")):
            with tarfile.open(resolved_path, "r:gz") as tf:
                tf.extractall(build_dir, filter="data")
            if not (build_dir / ".git").exists():
                run_checked(["git", "init", "-q"], cwd=build_dir)
        else:
            if not (build_dir / ".git").exists():
                run_checked(["git", "init", "-q"], cwd=build_dir)
            remotes = subprocess.run(
                ["git", "remote"], cwd=build_dir, capture_output=True, text=True, check=True
            ).stdout.splitlines()
            if "origin" not in remotes:
                run_checked(["git", "remote", "add", "origin", resolved_source], cwd=build_dir)
            else:
                run_checked(["git", "remote", "set-url", "origin", resolved_source], cwd=build_dir)
            if resolved_path.is_file():
                run_checked(
                    ["git", "-c", "pack.threads=2", "fetch", "-q", resolved_source, commit],
                    cwd=build_dir,
                )
            else:
                run_checked(
                    [
                        "git",
                        "-c",
                        "pack.threads=2",
                        "fetch",
                        "-q",
                        "--depth=1",
                        "origin",
                        commit,
                    ],
                    cwd=build_dir,
                )
            run_checked(["git", "checkout", "-q", "--force", "FETCH_HEAD"], cwd=build_dir)
    elif applied_bundle.is_file():
        run_checked(
            ["git", "apply", "-R", "--whitespace=nowarn", str(applied_bundle)],
            cwd=build_dir,
        )
        applied_bundle.unlink()
        if applied_marker.is_file():
            applied_marker.unlink()
    elif applied_marker.is_file():
        recorded = [
            pathlib.Path(line.strip())
            for line in applied_marker.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        reverse_ok = True
        for prev_diff in reversed(recorded):
            if prev_diff.is_file():
                res = subprocess.run(
                    ["git", "apply", "-R", "--whitespace=nowarn", str(prev_diff)],
                    cwd=build_dir,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if res.returncode != 0:
                    reverse_ok = False
                    break
        if not reverse_ok:
            if resolved_path.is_file() and resolved_source.endswith((".tar.gz", ".tgz")):
                with tarfile.open(resolved_path, "r:gz") as tf:
                    tf.extractall(build_dir, filter="data")
            elif git_has_commit(build_dir, "HEAD"):
                run_checked(["git", "checkout", "--", "."], cwd=build_dir)
            else:
                raise RuntimeError(f"Failed to reverse modified patches in {build_dir}")
        applied_marker.unlink()
    elif git_has_commit(build_dir, "HEAD"):
        run_checked(["git", "checkout", "--", "."], cwd=build_dir)

    if apply_patches:
        diff_files = sorted(PATCHES_DIR.glob("*.diff"))
        if not diff_files:
            raise FileNotFoundError(f"No Servo patch files found in {PATCHES_DIR}")
        applied_list: list[str] = []
        bundle_chunks: list[str] = []
        for diff_file in diff_files:
            run_checked(
                ["git", "apply", "--whitespace=nowarn", str(diff_file)], cwd=build_dir
            )
            applied_list.append(str(diff_file.resolve()))
            chunk = diff_file.read_text(encoding="utf-8")
            bundle_chunks.append(chunk if chunk.endswith("\n") else chunk + "\n")
        applied_marker.write_text("\n".join(applied_list) + "\n", encoding="utf-8")
        applied_bundle.write_text("".join(bundle_chunks), encoding="utf-8")

    ports_hros = build_dir / "ports" / "hros"
    if ports_hros.exists():
        shutil.rmtree(ports_hros)
    ports_hros.mkdir(parents=True, exist_ok=True)

    for sub in ("src", "hr_std", "shims"):
        src_sub = PORT_DIR / sub
        if not src_sub.is_dir():
            raise FileNotFoundError(f"Missing required port directory: {src_sub}")
        shutil.copytree(
            src_sub,
            ports_hros / sub,
            ignore=shutil.ignore_patterns("target"),
        )
    for cfg in (
        "Cargo.toml",
        "x86_64-hros-linux-gnu.json",
        "x86_64-hros.json",
        "aarch64-hros-linux-gnu.json",
        "aarch64-hros.json",
    ):
        src_cfg = PORT_DIR / cfg
        if not src_cfg.is_file():
            raise FileNotFoundError(f"Missing required port config: {src_cfg}")
        shutil.copyfile(src_cfg, ports_hros / cfg)

    if apply_patches:
        stage_companion_crates(
            build_dir,
            ports_hros,
            extra_cache_dir=extra_crate_cache_dir,
            offline=offline,
        )

    libhr_user_abs = (HR_LANG_ROOT / "libhr_user").resolve()
    boot_abs = (HR_LANG_ROOT / "boot").resolve()
    rel_from_port = os.path.relpath(libhr_user_abs, ports_hros).replace(os.sep, "/")
    rel_from_std = os.path.relpath(libhr_user_abs, ports_hros / "hr_std").replace(os.sep, "/")
    rel_boot_from_src = os.path.relpath(boot_abs, ports_hros / "src").replace(os.sep, "/")

    port_toml = (ports_hros / "Cargo.toml").read_text(encoding="utf-8")
    port_toml = port_toml.replace("../../../libhr_user", rel_from_port).replace(
        "../../libhr_user", rel_from_port
    )
    (ports_hros / "Cargo.toml").write_text(port_toml, encoding="utf-8")

    std_toml = (ports_hros / "hr_std" / "Cargo.toml").read_text(encoding="utf-8")
    std_toml = std_toml.replace("../../../libhr_user", rel_from_std)
    (ports_hros / "hr_std" / "Cargo.toml").write_text(std_toml, encoding="utf-8")

    html_loader_p = ports_hros / "src" / "html_loader.rs"
    html_loader_src = html_loader_p.read_text(encoding="utf-8")
    html_loader_src = html_loader_src.replace('"../../../boot/', f'"{rel_boot_from_src}/')
    html_loader_p.write_text(html_loader_src, encoding="utf-8")

    cargo_vendor_dir = HR_LANG_ROOT / "vendor" / "cargo_vendor"
    if cargo_vendor_dir.is_dir():
        dot_cargo = build_dir / ".cargo"
        dot_cargo.mkdir(parents=True, exist_ok=True)
        vendor_path_str = str(cargo_vendor_dir.resolve()).replace("\\", "/")
        stylo_rev = _detect_stylo_git_rev(build_dir)
        stylo_block = (
            '[source."https://github.com/servo/stylo"]\n'
            'git = "https://github.com/servo/stylo"\n'
            f'rev = "{stylo_rev}"\n'
            'replace-with = "vendored-sources"\n\n'
            if stylo_rev
            else ""
        )
        vendor_cfg = (
            '[source.crates-io]\nreplace-with = "vendored-sources"\n\n'
            f"{stylo_block}"
            f'[source.vendored-sources]\ndirectory = "{vendor_path_str}"\n'
        )
        (dot_cargo / "config.toml").write_text(vendor_cfg, encoding="utf-8")

    fingerprint_file.write_text(expected_fp + "\n", encoding="utf-8")


def export_shareable_bundle(
    bundle_dir: pathlib.Path,
    git_url: str | None,
    commit: str,
    extra_crate_cache_dir: pathlib.Path | None,
    offline: bool,
) -> None:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    crates_out = bundle_dir / "crates"
    crates_out.mkdir(parents=True, exist_ok=True)

    for name, ver in PATCHED_COMPANION_CRATES:
        ensure_companion_crate_archive(
            name, ver, crates_out, extra_cache_dir=extra_crate_cache_dir, offline=offline
        )

    source = resolve_servo_git_source(git_url, commit, offline=offline)
    archive_file = bundle_dir / "servo-upstream.tar.gz"
    source_path = pathlib.Path(source)
    archive_excludes = [":(exclude)tests/wpt", ":(exclude)tests/dromaeo"]
    if source_path.is_file() and source.endswith((".tar.gz", ".tgz")):
        if source_path.resolve() != archive_file.resolve():
            shutil.copyfile(source_path, archive_file)
    elif source_path.is_dir() and git_has_commit(source_path, commit):
        run_checked(
            [
                "git",
                "archive",
                "--format=tar.gz",
                "-o",
                str(archive_file.resolve()),
                commit,
                "--",
                ".",
                *archive_excludes,
            ],
            cwd=source_path,
        )
    else:
        tmp_clone = bundle_dir / ".tmp_servo_fetch"
        if tmp_clone.exists():
            shutil.rmtree(tmp_clone)
        tmp_clone.mkdir(parents=True)
        try:
            run_checked(["git", "init", "-q"], cwd=tmp_clone)
            if source_path.is_file():
                run_checked(
                    ["git", "-c", "pack.threads=2", "fetch", "-q", source, commit],
                    cwd=tmp_clone,
                )
            else:
                run_checked(["git", "remote", "add", "origin", source], cwd=tmp_clone)
                run_checked(
                    [
                        "git",
                        "-c",
                        "pack.threads=2",
                        "fetch",
                        "-q",
                        "--depth=1",
                        "origin",
                        commit,
                    ],
                    cwd=tmp_clone,
                )
            run_checked(
                [
                    "git",
                    "archive",
                    "--format=tar.gz",
                    "-o",
                    str(archive_file.resolve()),
                    "FETCH_HEAD",
                    "--",
                    ".",
                    *archive_excludes,
                ],
                cwd=tmp_clone,
            )
        finally:
            shutil.rmtree(tmp_clone, ignore_errors=True)

    readme_txt = (
        "# Shareable Offline HR-OS Upstream Servo Bundle\n\n"
        f"- Upstream Servo commit: `{commit}` (`servo-upstream.tar.gz`)\n"
        "- Companion crates: `crates/swgl-0.70.0.crate`, `crates/webrender-0.70.1.crate`\n\n"
        "Place this directory's contents at `<hr-os>/vendor/` (auto-discovered) or pass:\n\n"
        "```bash\n"
        "python3 -B boot/servo_port/build_servo_port.py \\\n"
        "  --servo-git-url <bundle_dir>/servo-upstream.tar.gz \\\n"
        "  --crate-cache-dir <bundle_dir>/crates \\\n"
        "  --offline -j 2\n"
        "```\n"
    )
    (bundle_dir / "README.md").write_text(readme_txt, encoding="utf-8")


SUPPORTED_SERVO_ARCHES: tuple[str, ...] = ("x86_64", "aarch64")


def configure_servo_toolchain_env(env: dict[str, str], arch: str) -> None:
    cargo_bin = str(pathlib.Path.home() / ".cargo" / "bin")
    path_entries = env.get("PATH", "").split(os.pathsep)
    if cargo_bin not in path_entries:
        env["PATH"] = f"{cargo_bin}{os.pathsep}{env.get('PATH', '')}"

    env.setdefault("MOZJS_FROM_SOURCE", "1")
    env.setdefault("HOST_CC", "gcc")
    env.setdefault("HOST_CXX", "g++")
    if arch == "x86_64":
        env.setdefault("CC", "gcc")
        env.setdefault("CXX", "g++")
        env.setdefault("CPP", "gcc -E")
        env.setdefault("AR", "ar")
        env.setdefault("TARGET_CC", "gcc")
        env.setdefault("TARGET_CXX", "g++")
        env.setdefault("TARGET_CPP", "gcc -E")
        env.setdefault("TARGET_AR", "ar")
        env.setdefault("CC_x86_64_hros_linux_gnu", "gcc")
        env.setdefault("CXX_x86_64_hros_linux_gnu", "g++")
        env.setdefault("CPP_x86_64_hros_linux_gnu", "gcc -E")
        env.setdefault("AR_x86_64_hros_linux_gnu", "ar")
    elif arch == "aarch64":
        if shutil.which("aarch64-linux-gnu-gcc"):
            env.setdefault("TARGET_CC", "aarch64-linux-gnu-gcc")
            env.setdefault("TARGET_CPP", "aarch64-linux-gnu-gcc -E")
            env.setdefault("CC_aarch64_hros_linux_gnu", "aarch64-linux-gnu-gcc")
            env.setdefault("CPP_aarch64_hros_linux_gnu", "aarch64-linux-gnu-gcc -E")
        if shutil.which("aarch64-linux-gnu-g++"):
            env.setdefault("TARGET_CXX", "aarch64-linux-gnu-g++")
            env.setdefault("CXX_aarch64_hros_linux_gnu", "aarch64-linux-gnu-g++")
            if not env.get("BINDGEN_EXTRA_CLANG_ARGS"):
                inc = _discover_cross_cxx_include_flags("aarch64-linux-gnu-g++")
                if inc:
                    env["BINDGEN_EXTRA_CLANG_ARGS"] = f"--target=aarch64-linux-gnu {inc}"
        if shutil.which("aarch64-linux-gnu-ar"):
            env.setdefault("TARGET_AR", "aarch64-linux-gnu-ar")
            env.setdefault("AR_aarch64_hros_linux_gnu", "aarch64-linux-gnu-ar")


def _discover_cross_cxx_include_flags(gxx_bin: str) -> str:
    resolved = shutil.which(gxx_bin)
    if not resolved or not pathlib.Path(resolved).is_file():
        return ""
    res = subprocess.run(
        [resolved, "-E", "-x", "c++", "-", "-v"],
        input="",
        capture_output=True,
        text=True,
        check=False,
    )
    flags: list[str] = []
    in_search = False
    for raw in res.stderr.splitlines():
        line = raw.strip()
        if line.startswith("#include <...> search starts here:"):
            in_search = True
            continue
        if line.startswith("End of search list."):
            break
        if in_search and line and pathlib.Path(line).is_dir():
            flags.append(f"-isystem {line}")
    return " ".join(flags)


def _cargo_home_has_servo_deps(cargo_home: pathlib.Path) -> bool:
    reg = cargo_home / "registry"
    if not reg.is_dir():
        return False
    return any(reg.glob("cache/*/surfman-0.14.0.crate")) or any(
        reg.glob("src/*/surfman-0.14.0/Cargo.toml")
    )


def resolve_servo_cargo_home(env: dict[str, str]) -> str | None:
    current = env.get("CARGO_HOME")
    if current and _cargo_home_has_servo_deps(pathlib.Path(current)):
        return str(pathlib.Path(current).resolve())
    candidates = (
        HR_LANG_ROOT / "vendor" / "cargo_home",
        HR_LANG_ROOT.parent / "servo_cargo_home",
        pathlib.Path.home() / ".cargo",
    )
    for cand in candidates:
        if _cargo_home_has_servo_deps(cand):
            return str(cand.resolve())
    if current:
        return current
    for cand in candidates:
        if (cand / "registry").is_dir():
            return str(cand.resolve())
    return None


def should_use_cargo_offline(explicit_offline: bool) -> bool:
    if explicit_offline:
        return True
    if os.environ.get("CARGO_NET_OFFLINE", "").strip().lower() in ("1", "true", "yes"):
        return True
    return (HR_LANG_ROOT / "target" / ".cargo_home_mirror").exists()


def build_servo_archives(
    build_dir: pathlib.Path,
    jobs: int,
    offline: bool,
    arch: str = "x86_64",
    with_flm: bool = False,
) -> None:
    if arch not in SUPPORTED_SERVO_ARCHES:
        raise ValueError(f"Unsupported architecture '{arch}'; expected one of {SUPPORTED_SERVO_ARCHES}")
    if arch == "aarch64" and not shutil.which("aarch64-linux-gnu-g++"):
        raise FileNotFoundError(
            "AArch64 Servo build requires `aarch64-linux-gnu-g++` (install `g++-aarch64-linux-gnu`)."
        )
    ports_hros = build_dir / "ports" / "hros"
    env = os.environ.copy()
    env.setdefault("BINDGEN_EXTRA_CLANG_ARGS", "")
    env["PKG_CONFIG_ALLOW_CROSS"] = "1"
    env["CARGO_BUILD_JOBS"] = str(jobs)
    env["NUM_JOBS"] = str(jobs)
    env["MAKEFLAGS"] = f"-j{jobs}"
    configure_servo_toolchain_env(env, arch)

    resolved_cargo_home = resolve_servo_cargo_home(env)
    if resolved_cargo_home is not None:
        env["CARGO_HOME"] = resolved_cargo_home

    target_triple_stem = f"{arch}-hros-linux-gnu"
    target_spec = str(ports_hros / f"{target_triple_stem}.json")
    offline_args = ["--offline", "--locked"] if should_use_cargo_offline(offline) else []
    lib_args = ["--lib", "--features", "flm"] if with_flm else ["--lib"]
    for extra in (["-p", "mozjs_sys"], lib_args):
        run_checked(
            [
                "cargo",
                "+nightly",
                "build",
                *offline_args,
                *extra,
                "--profile",
                "production-stripped",
                "-Z",
                "build-std=core,alloc,std,panic_abort",
                "-Z",
                "json-target-spec",
                "--target",
                target_spec,
            ],
            cwd=ports_hros,
            env=env,
        )

    vendor_libs = HR_LANG_ROOT / "boot" / "vendor_libs"
    vendor_libs.mkdir(parents=True, exist_ok=True)
    dest_name = "libhros_servo.a" if arch == "x86_64" else f"libhros_servo_{arch}.a"

    target_roots: list[pathlib.Path] = []
    cargo_target_env = env.get("CARGO_TARGET_DIR")
    if cargo_target_env:
        target_roots.append(pathlib.Path(cargo_target_env).resolve())
    target_roots.append(build_dir / "target")

    candidate_archives: list[pathlib.Path] = []
    for target_root in target_roots:
        candidate_archives.append(
            target_root / target_triple_stem / "production-stripped" / "libhros_servo.a"
        )
        candidate_archives.append(
            target_root / "production-stripped" / "libhros_servo.a"
        )

    copied = False
    for built_a in candidate_archives:
        if built_a.is_file():
            shutil.copyfile(built_a, vendor_libs / dest_name)
            copied = True
            break
    if not copied:
        searched = ", ".join(str(p) for p in candidate_archives)
        raise FileNotFoundError(
            f"Expected Servo static archive libhros_servo.a missing after build (searched: {searched})"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Stage and build HR-OS Servo static archives.")
    parser.add_argument(
        "--build-dir",
        default=os.environ.get(
            "HROS_SERVO_BUILD_DIR", str(HR_LANG_ROOT / "target" / "servo_upstream")
        ),
        help="Directory where upstream Servo is staged and compiled.",
    )
    parser.add_argument(
        "--servo-git-url",
        default=None,
        help="Upstream/fork Servo git URL, local repo path, `.tar.gz`, or `.bundle` path.",
    )
    parser.add_argument(
        "--servo-commit",
        default=DEFAULT_SERVO_COMMIT,
        help="Servo git commit or branch to fetch (overrides $HROS_SERVO_COMMIT).",
    )
    parser.add_argument(
        "--crate-cache-dir",
        default=None,
        help="Optional local directory containing companion `.crate` archives.",
    )
    parser.add_argument(
        "--no-patches",
        action="store_true",
        help="Skip applying patches/*.diff (use when pointing at a pre-rebased Servo fork).",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Require 100%% local/offline git, companion crate, and Cargo resolution.",
    )
    parser.add_argument(
        "--export-bundle",
        default=None,
        help="Export a shareable offline bundle (upstream Servo `.tar.gz` + companion `.crate` files) to this directory.",
    )
    parser.add_argument(
        "--arch",
        choices=SUPPORTED_SERVO_ARCHES,
        default="x86_64",
        help="Target bare-metal architecture (x86_64 or aarch64).",
    )
    parser.add_argument("--stage-only", action="store_true", help="Stage sources without compiling.")
    parser.add_argument(
        "--skip-stage",
        action="store_true",
        help="Skip re-staging an already prepared build directory (preserves Cargo fingerprints).",
    )
    parser.add_argument(
        "--with-flm",
        action="store_true",
        help="Enable optional `flm` feature for /api/kernel/app/flm-chat/* routes.",
    )
    parser.add_argument("-j", "--jobs", type=int, default=2, help="Parallel build jobs.")
    args = parser.parse_args()

    extra_cache = pathlib.Path(args.crate_cache_dir).resolve() if args.crate_cache_dir else None
    if args.export_bundle:
        bundle_out = pathlib.Path(args.export_bundle).resolve()
        export_shareable_bundle(
            bundle_out,
            args.servo_git_url,
            args.servo_commit,
            extra_cache,
            offline=args.offline,
        )
        print(f"Exported shareable offline Servo bundle to {bundle_out}")
        if args.stage_only:
            return 0

    build_dir = pathlib.Path(args.build_dir).resolve()
    if not args.skip_stage:
        stage_servo_checkout(
            build_dir,
            args.servo_git_url,
            args.servo_commit,
            not args.no_patches,
            extra_crate_cache_dir=extra_cache,
            offline=args.offline,
        )
        print(f"Staged HR-OS Servo port into {build_dir}")
    if not args.stage_only:
        with_flm = args.with_flm or os.environ.get("HROS_FLM", "").strip() == "1"
        build_servo_archives(
            build_dir,
            max(1, args.jobs),
            offline=args.offline,
            arch=args.arch,
            with_flm=with_flm,
        )
        print(f"Built HR-OS Servo static archives for {args.arch}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
