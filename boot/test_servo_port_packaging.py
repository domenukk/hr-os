#!/usr/bin/env python3
"""Unit tests for HR-OS standalone Servo port packaging, offline bundles, and shims."""

from __future__ import annotations

import importlib.util
import os
import pathlib
import re
import struct
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
import unittest.mock

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = BOOT_DIR.parent
SERVO_PORT_DIR = BOOT_DIR / "servo_port"


def _load_module(name: str, path: pathlib.Path) -> types.ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {name} module spec from {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


build_servo_port = _load_module("build_servo_port", SERVO_PORT_DIR / "build_servo_port.py")
link_servo_elf = _load_module("link_servo_elf", BOOT_DIR / "link_servo_elf.py")
build_kernel = _load_module("build_kernel", BOOT_DIR / "build_kernel.py")


def _build_dummy_static_archive(
    work_dir: pathlib.Path,
    archive_name: str,
    member_names: tuple[str, ...],
) -> pathlib.Path:
    obj_dir = work_dir / f"objs_{archive_name.replace('.', '_')}"
    obj_dir.mkdir(parents=True, exist_ok=True)
    obj_paths: list[str] = []
    for idx, member_name in enumerate(member_names):
        asm_path = obj_dir / f"src_{idx}.s"
        obj_path = obj_dir / member_name
        asm_path.write_text(
            f".text\n.globl dummy_sym_{idx}\ndummy_sym_{idx}:\n    nop\n",
            encoding="utf-8",
        )
        subprocess.run(["as", "--64", "-o", str(obj_path), str(asm_path)], check=True)
        obj_paths.append(str(obj_path))
    archive_path = work_dir / archive_name
    if archive_path.exists():
        archive_path.unlink()
    subprocess.run(["ar", "rcs", str(archive_path), *obj_paths], check=True)
    return archive_path


def _write_synthetic_elf64(
    elf_path: pathlib.Path,
    phdrs: tuple[tuple[int, int, int, int], ...],
) -> pathlib.Path:
    e_ident = b"\x7fELF" + bytes((2, 1, 1)) + b"\x00" * 9
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,
        62,
        1,
        0x60000000,
        64,
        0,
        0,
        64,
        56,
        len(phdrs),
        0,
        0,
        0,
    )
    ph_raw = b"".join(
        struct.pack(
            "<IIQQQQQQ",
            p_type,
            p_flags,
            0x1000,
            p_vaddr,
            p_vaddr,
            0,
            p_memsz,
            0x1000,
        )
        for p_type, p_flags, p_vaddr, p_memsz in phdrs
    )
    elf_path.write_bytes(ehdr + ph_raw)
    return elf_path


class TestServoPortPackaging(unittest.TestCase):
    """Verifies minimal upstream Servo patches, offline bundle export/staging, and shims."""

    def test_servo_and_companion_patch_files_minimal_and_clean(self) -> None:
        servo_diffs = sorted((SERVO_PORT_DIR / "patches").glob("*.diff"))
        self.assertEqual(
            [p.name for p in servo_diffs],
            ["01_servo_baremetal.diff", "02_servo_baremetal.diff", "03_servo_lockfile.diff"],
        )
        touched_files: list[str] = []
        plus_files: list[str] = []
        for diff_path in servo_diffs:
            text = diff_path.read_text(encoding="utf-8")
            self.assertIn("diff --git a/", text, f"Missing git diff header in {diff_path.name}")
            self.assertLess(len(text.splitlines()), 1200, f"{diff_path.name} exceeds 1200 lines")
            touched_files.extend(re.findall(r"^diff --git a/(\S+)\s+b/\S+$", text, flags=re.M))
            plus_files.extend(re.findall(r"^\+\+\+ b/(\S+)$", text, flags=re.M))
            for idx, ln in enumerate(text.splitlines(), 1):
                if ln.startswith("+") and not ln.startswith("+++"):
                    self.assertNotIn(
                        "eprintln!(",
                        ln,
                        f"Leftover debug eprintln! in {diff_path.name}:{idx}",
                    )
                    self.assertNotRegex(
                        ln,
                        r"#!?\[(?:allow|expect)\(",
                        f"Forbidden lint suppression in {diff_path.name}:{idx}",
                    )
                    self.assertNotRegex(
                        ln,
                        r"\b(?:todo!|unimplemented!)\s*\(",
                        f"Forbidden panic stub in {diff_path.name}:{idx}",
                    )
                    self.assertEqual(
                        ln,
                        ln.rstrip(" \t"),
                        f"Trailing whitespace in {diff_path.name}:{idx}",
                    )
                    self.assertNotIn(
                        "MOCK_ROOT_CA_DER",
                        ln,
                        f"Hardcoded mock root CA in {diff_path.name}:{idx}",
                    )
                    self.assertNotIn(
                        "ACCESS_CONTROL_ALLOW_ORIGIN",
                        ln,
                        f"Synthetic wildcard CORS header in {diff_path.name}:{idx}",
                    )
        self.assertEqual(touched_files, plus_files)
        self.assertEqual(len(touched_files), 25)
        source_manifest_files = [p for p in touched_files if p != "Cargo.lock"]
        self.assertEqual(len(source_manifest_files), 24)
        self.assertIn("components/net/http_cache.rs", touched_files)
        self.assertIn("components/net/protocols/file.rs", touched_files)
        self.assertIn("components/shared/net/lib.rs", touched_files)
        self.assertIn("Cargo.lock", touched_files)
        self.assertNotIn("components/net/websocket_loader.rs", touched_files)
        self.assertNotIn("components/script/init.rs", touched_files)
        self.assertNotIn("components/script/script_thread.rs", touched_files)

        diff02_text = (SERVO_PORT_DIR / "patches" / "02_servo_baremetal.diff").read_text(
            encoding="utf-8"
        )
        self.assertIn("SqliteEngine::memory(fallback_dir)", diff02_text)
        self.assertNotIn("struct FallbackEngine", diff02_text)

        diff01_text = (SERVO_PORT_DIR / "patches" / "01_servo_baremetal.diff").read_text(
            encoding="utf-8"
        )
        for required_snippet in (
            "pub struct BareMetalHttpRequest<'a>",
            "fn strip_url_fragment(url: &str) -> &str",
            "strip_url_fragment(ref_url.as_str()) == strip_url_fragment(&entry.document_url)",
            "Referrer::Client(ref ref_url) | Referrer::ReferrerUrl(ref ref_url) =>",
            "Referrer::NoReferrer => {",
            "is_window_subresource_destination(builder.destination)",
            "async fn collect_bare_metal_request_body(request: &Request) -> Result<Vec<u8>, &'static str>",
            "if next_len > MAX_BARE_METAL_REQ_BODY_BYTES {",
            'return Err("Bare-metal HTTP request body exceeds 4 MiB limit");',
            'return Err("Bare-metal HTTP request body stream timed out");',
            'return Err("Bare-metal HTTP request body stream error");',
            "Response::network_error(NetworkError::ResourceLoadError(",
        ):
            self.assertIn(
                required_snippet,
                diff01_text,
                f"Missing R2-M1 safety invariant in 01_servo_baremetal.diff: {required_snippet}",
            )
        self.assertNotIn(
            "let rem = MAX_BARE_METAL_REQ_BODY_BYTES.saturating_sub(out.len());",
            diff01_text,
            "collect_bare_metal_request_body must fail closed instead of truncating > 4 MiB bodies",
        )

        self.assertEqual(len(build_servo_port.DEFAULT_SERVO_COMMIT), 40)
        self.assertGreater(len(source_manifest_files), 0)
        self.assertTrue((SERVO_PORT_DIR / "aarch64-hros-linux-gnu.json").is_file())
        self.assertTrue((SERVO_PORT_DIR / "aarch64-hros.json").is_file())

        self.assertEqual(
            build_servo_port.PATCHED_COMPANION_CRATES,
            (("swgl", "0.70.0"), ("webrender", "0.70.1")),
        )
        companion_diffs = sorted((SERVO_PORT_DIR / "patches" / "crates").glob("*.diff"))
        self.assertEqual(
            [p.name for p in companion_diffs],
            ["swgl-0.70.0.diff", "webrender-0.70.1.diff"],
        )
        for companion_diff in companion_diffs:
            text = companion_diff.read_text(encoding="utf-8")
            self.assertIn("--- ", text)
            self.assertIn("+++ ", text)
            self.assertLess(len(text.splitlines()), 1200)
            for idx, ln in enumerate(text.splitlines(), 1):
                if ln.startswith("+") and not ln.startswith("+++"):
                    self.assertNotIn("eprintln!(", ln)
                    self.assertNotRegex(ln, r"\b(?:todo!|unimplemented!)\s*\(")
                    self.assertEqual(
                        ln,
                        ln.rstrip(" \t"),
                        f"Trailing whitespace in {companion_diff.name}:{idx}",
                    )
        swgl_diff_text = (SERVO_PORT_DIR / "patches" / "crates" / "swgl-0.70.0.diff").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("res/composite.glsl", swgl_diff_text)
        self.assertNotIn("res/ps_quad_textured.glsl", swgl_diff_text)
        self.assertNotIn(
            "// copy_bgra8_to_rgba8",
            swgl_diff_text,
            "SWGL convert_copy must preserve SIMD copy_bgra8_to_rgba8 for true sRGB SVG/PNG/canvas rendering",
        )

        for rs_path in SERVO_PORT_DIR.rglob("*.rs"):
            rs_text = rs_path.read_text(encoding="utf-8")
            for idx, line in enumerate(rs_text.splitlines(), 1):
                if not line.lstrip().startswith("//"):
                    self.assertNotRegex(
                        line,
                        r"\b(?:todo!|unimplemented!)\s*\(",
                        f"Forbidden panic stub in {rs_path}:{idx}",
                    )

    def test_offline_bundle_export_and_nested_staging_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_root:
            root = pathlib.Path(tmp_root)
            fake_servo = root / "upstream_servo_repo"
            fake_servo.mkdir()
            (fake_servo / "Cargo.toml").write_text('[workspace]\nresolver = "2"\n', encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=fake_servo, check=True)
            subprocess.run(["git", "add", "Cargo.toml"], cwd=fake_servo, check=True)
            subprocess.run(
                [
                    "git",
                    "-c",
                    "user.name=test",
                    "-c",
                    "user.email=test@example.com",
                    "commit",
                    "-q",
                    "-m",
                    "upstream",
                ],
                cwd=fake_servo,
                check=True,
            )
            fake_sha = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=fake_servo, text=True
            ).strip()

            fake_crates = root / "fake_crates"
            fake_crates.mkdir()
            for cname, cver in build_servo_port.PATCHED_COMPANION_CRATES:
                cdir = root / f"{cname}-{cver}"
                cdir.mkdir()
                (cdir / "Cargo.toml").write_text(
                    f'[package]\nname = "{cname}"\nversion = "{cver}"\n', encoding="utf-8"
                )
                with tarfile.open(fake_crates / f"{cname}-{cver}.crate", "w:gz") as tf:
                    tf.add(cdir, arcname=f"{cname}-{cver}")

            bundle_dir = root / "exported_bundle"
            build_servo_port.export_shareable_bundle(
                bundle_dir=bundle_dir,
                git_url=str(fake_servo),
                commit=fake_sha,
                extra_crate_cache_dir=fake_crates,
                offline=True,
            )
            self.assertTrue((bundle_dir / "servo-upstream.tar.gz").is_file())
            self.assertTrue((bundle_dir / "crates" / "swgl-0.70.0.crate").is_file())
            self.assertTrue((bundle_dir / "crates" / "webrender-0.70.1.crate").is_file())
            self.assertTrue((bundle_dir / "README.md").is_file())

            nested_build = root / "deep" / "nested" / "servo_stage"
            build_servo_port.stage_servo_checkout(
                nested_build,
                git_url=str(bundle_dir / "servo-upstream.tar.gz"),
                commit=fake_sha,
                apply_patches=False,
                extra_crate_cache_dir=bundle_dir / "crates",
                offline=True,
            )

            ports_hros = nested_build / "ports" / "hros"
            for cargo_toml in (ports_hros / "Cargo.toml", ports_hros / "hr_std" / "Cargo.toml"):
                toml_text = cargo_toml.read_text(encoding="utf-8")
                match = re.search(r'libhr_user\s*=\s*\{\s*path\s*=\s*"([^"]+)"\s*\}', toml_text)
                self.assertIsNotNone(match, f"libhr_user path missing in {cargo_toml}")
                assert match is not None
                resolved_libhr = (cargo_toml.parent / match.group(1) / "Cargo.toml").resolve()
                self.assertEqual(resolved_libhr, (REPO_ROOT / "libhr_user" / "Cargo.toml").resolve())

            staged_loader = ports_hros / "src" / "html_loader.rs"
            loader_text = staged_loader.read_text(encoding="utf-8")
            includes = re.findall(r'include_str!\(\s*"([^"]+)"\s*\)', loader_text)
            self.assertGreaterEqual(len(includes), 12)
            for rel_inc in includes:
                resolved_html = (staged_loader.parent / rel_inc).resolve()
                self.assertTrue(resolved_html.is_file(), f"Unresolved include_str! target: {resolved_html}")

    def test_portable_static_archive_resolution_in_build_kernel(self) -> None:
        for required_lib in ("libstdc++.a", "libz.a", "libpng.a", "libfreetype.a"):
            resolved = build_kernel.resolve_static_archive(required_lib)
            self.assertIsNotNone(resolved, f"Failed to portably resolve {required_lib}")
            assert resolved is not None
            self.assertTrue(resolved.is_file())

    def test_archive_embeds_mozjs_cpp_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_root:
            root = pathlib.Path(tmp_root)
            embedded = _build_dummy_static_archive(
                root,
                "libhros_servo_jit.a",
                ("Unified_cpp_js_src_jit0.o", "jsglue.o"),
            )
            self.assertTrue(link_servo_elf.archive_embeds_mozjs_cpp(embedded))

            prefixed_glue = _build_dummy_static_archive(
                root,
                "libhros_servo_prefixed_glue.a",
                ("Unified_cpp_js_src0.o", "mozjs_sys-9f8e7d6c-jsglue.o"),
            )
            self.assertTrue(link_servo_elf.archive_embeds_mozjs_cpp(prefixed_glue))

            missing_glue = _build_dummy_static_archive(
                root,
                "missing_glue.a",
                ("Unified_cpp_js_src_jit0.o", "servo_port.o"),
            )
            self.assertFalse(link_servo_elf.archive_embeds_mozjs_cpp(missing_glue))

            missing_js_src = _build_dummy_static_archive(
                root,
                "missing_js_src.a",
                ("jsglue.o", "servo_port.o"),
            )
            self.assertFalse(link_servo_elf.archive_embeds_mozjs_cpp(missing_js_src))

            corrupt = root / "corrupt.a"
            corrupt.write_bytes(b"not-a-valid-ar-archive")
            self.assertFalse(link_servo_elf.archive_embeds_mozjs_cpp(corrupt))
            self.assertFalse(link_servo_elf.archive_embeds_mozjs_cpp(root / "missing.a"))

    def test_resolve_usable_js_cpp_archive_rejects_embedded_or_stale(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_root:
            root = pathlib.Path(tmp_root)
            boot_dir = root / "boot"
            boot_dir.mkdir(parents=True)

            servo_embedded = _build_dummy_static_archive(
                root,
                "servo_embedded.a",
                ("Unified_cpp_js_src_jit0.o", "jsglue.o"),
            )
            servo_without_mozjs = _build_dummy_static_archive(
                root,
                "servo_without_mozjs.a",
                ("servo_only.o",),
            )

            with unittest.mock.patch.object(link_servo_elf, "PROJECT_ROOT", root):
                self.assertIsNone(
                    link_servo_elf.resolve_usable_js_cpp_archive(servo_without_mozjs)
                )

                js_cpp_lib = _build_dummy_static_archive(
                    boot_dir,
                    "libjs_cpp.a",
                    ("legacy_js_cpp.o",),
                )
                os.utime(servo_embedded, (1_700_000_100, 1_700_000_100))
                os.utime(js_cpp_lib, (1_700_000_500, 1_700_000_500))
                self.assertIsNone(
                    link_servo_elf.resolve_usable_js_cpp_archive(servo_embedded)
                )

                os.utime(servo_without_mozjs, (1_700_000_600, 1_700_000_600))
                os.utime(js_cpp_lib, (1_700_000_500, 1_700_000_500))
                self.assertIsNone(
                    link_servo_elf.resolve_usable_js_cpp_archive(servo_without_mozjs)
                )

                os.utime(js_cpp_lib, (1_700_000_600, 1_700_000_600))
                self.assertEqual(
                    link_servo_elf.resolve_usable_js_cpp_archive(servo_without_mozjs),
                    js_cpp_lib,
                )

                os.utime(js_cpp_lib, (1_700_000_700, 1_700_000_700))
                self.assertEqual(
                    link_servo_elf.resolve_usable_js_cpp_archive(servo_without_mozjs),
                    js_cpp_lib,
                )

    def test_find_servo_archive_refreshes_stale_weakened_and_selects_newest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_root:
            root = pathlib.Path(tmp_root)
            fake_servo_root = root / "target" / "servo_upstream"
            weakened = root / "boot" / "libhros_servo_weakened.a"
            vendored = root / "boot" / "vendor_libs" / "libhros_servo.a"
            custom = (
                fake_servo_root
                / "target"
                / "x86_64-hros-linux-gnu"
                / "production-stripped"
                / "libhros_servo.a"
            )

            with (
                unittest.mock.patch.object(link_servo_elf, "PROJECT_ROOT", root),
                unittest.mock.patch.object(
                    link_servo_elf,
                    "resolve_servo_checkout_root",
                    return_value=fake_servo_root,
                ),
            ):
                with self.assertRaises(FileNotFoundError):
                    link_servo_elf.find_servo_archive(prefer_weakened=True)
                with self.assertRaises(FileNotFoundError):
                    link_servo_elf.find_servo_archive(prefer_weakened=False)

                weakened.parent.mkdir(parents=True, exist_ok=True)
                vendored.parent.mkdir(parents=True, exist_ok=True)
                weakened.write_bytes(b"stale-weakened-codegen-none")
                vendored.write_bytes(b"fresh-vendored-codegen-x64")
                os.utime(weakened, (1_700_000_100, 1_700_000_100))
                os.utime(vendored, (1_700_000_200, 1_700_000_200))

                self.assertEqual(
                    link_servo_elf.find_servo_archive(prefer_weakened=False),
                    vendored,
                )
                self.assertEqual(
                    link_servo_elf.find_servo_archive(prefer_weakened=True),
                    weakened,
                )
                self.assertEqual(weakened.read_bytes(), b"fresh-vendored-codegen-x64")

                weakened.write_bytes(b"already-weakened-up-to-date")
                os.utime(weakened, (1_700_000_250, 1_700_000_250))
                self.assertEqual(
                    link_servo_elf.find_servo_archive(prefer_weakened=True),
                    weakened,
                )
                self.assertEqual(weakened.read_bytes(), b"already-weakened-up-to-date")

                custom.parent.mkdir(parents=True, exist_ok=True)
                custom.write_bytes(b"fresh-custom-target-codegen-x64")
                os.utime(custom, (1_700_000_400, 1_700_000_400))

                self.assertEqual(
                    link_servo_elf.find_servo_archive(prefer_weakened=False),
                    custom,
                )
                self.assertEqual(
                    link_servo_elf.find_servo_archive(prefer_weakened=True),
                    weakened,
                )
                self.assertEqual(
                    weakened.read_bytes(),
                    b"fresh-custom-target-codegen-x64",
                )

                os.utime(vendored, (1_700_000_600, 1_700_000_600))
                self.assertEqual(
                    link_servo_elf.find_servo_archive(prefer_weakened=False),
                    vendored,
                )

    def test_configure_servo_toolchain_env_x86_64_and_aarch64(self) -> None:
        x86_env: dict[str, str] = {"PATH": "/usr/bin:/bin"}
        build_servo_port.configure_servo_toolchain_env(x86_env, "x86_64")
        cargo_bin = str(pathlib.Path.home() / ".cargo" / "bin")
        self.assertIn(cargo_bin, x86_env["PATH"].split(os.pathsep))
        self.assertEqual(x86_env["MOZJS_FROM_SOURCE"], "1")
        self.assertEqual(x86_env["HOST_CC"], "gcc")
        self.assertEqual(x86_env["HOST_CXX"], "g++")
        self.assertEqual(x86_env["CC"], "gcc")
        self.assertEqual(x86_env["CXX"], "g++")
        self.assertEqual(x86_env["CPP"], "gcc -E")
        self.assertEqual(x86_env["AR"], "ar")
        self.assertEqual(x86_env["TARGET_CC"], "gcc")
        self.assertEqual(x86_env["TARGET_CXX"], "g++")
        self.assertEqual(x86_env["TARGET_CPP"], "gcc -E")
        self.assertEqual(x86_env["TARGET_AR"], "ar")
        self.assertEqual(x86_env["CC_x86_64_hros_linux_gnu"], "gcc")
        self.assertEqual(x86_env["CXX_x86_64_hros_linux_gnu"], "g++")
        self.assertEqual(x86_env["CPP_x86_64_hros_linux_gnu"], "gcc -E")
        self.assertEqual(x86_env["AR_x86_64_hros_linux_gnu"], "ar")

        override_env: dict[str, str] = {
            "PATH": cargo_bin,
            "CC_x86_64_hros_linux_gnu": "custom-gcc",
        }
        build_servo_port.configure_servo_toolchain_env(override_env, "x86_64")
        self.assertEqual(override_env["CC_x86_64_hros_linux_gnu"], "custom-gcc")

        aarch64_tools = {
            "aarch64-linux-gnu-gcc",
            "aarch64-linux-gnu-g++",
            "aarch64-linux-gnu-ar",
        }

        def fake_which(tool: str) -> str | None:
            return f"/usr/bin/{tool}" if tool in aarch64_tools else None

        arm_env: dict[str, str] = {"PATH": "/usr/bin:/bin"}
        with unittest.mock.patch.object(
            build_servo_port.shutil, "which", side_effect=fake_which
        ):
            build_servo_port.configure_servo_toolchain_env(arm_env, "aarch64")
        self.assertEqual(arm_env["MOZJS_FROM_SOURCE"], "1")
        self.assertEqual(arm_env["HOST_CC"], "gcc")
        self.assertEqual(arm_env["HOST_CXX"], "g++")
        self.assertEqual(arm_env["TARGET_CC"], "aarch64-linux-gnu-gcc")
        self.assertEqual(arm_env["TARGET_CPP"], "aarch64-linux-gnu-gcc -E")
        self.assertEqual(arm_env["TARGET_CXX"], "aarch64-linux-gnu-g++")
        self.assertEqual(arm_env["TARGET_AR"], "aarch64-linux-gnu-ar")
        self.assertEqual(arm_env["CC_aarch64_hros_linux_gnu"], "aarch64-linux-gnu-gcc")
        self.assertEqual(arm_env["CPP_aarch64_hros_linux_gnu"], "aarch64-linux-gnu-gcc -E")
        self.assertEqual(arm_env["CXX_aarch64_hros_linux_gnu"], "aarch64-linux-gnu-g++")
        self.assertEqual(arm_env["AR_aarch64_hros_linux_gnu"], "aarch64-linux-gnu-ar")

    def test_real_upstream_servo_offline_patch_and_locked_metadata(self) -> None:
        try:
            build_servo_port.resolve_servo_git_source(
                None, build_servo_port.DEFAULT_SERVO_COMMIT, offline=True
            )
        except FileNotFoundError:
            # No local upstream Servo archive/checkout staged on this host; synthetic roundtrip covers logic.
            return

        staged_dir = REPO_ROOT / "target" / "servo_upstream"
        build_servo_port.stage_servo_checkout(
            staged_dir,
            git_url=None,
            commit=build_servo_port.DEFAULT_SERVO_COMMIT,
            apply_patches=True,
            offline=True,
        )
        # Re-run to verify idempotent `.hros_applied_patches` reverse-and-reapply path.
        build_servo_port.stage_servo_checkout(
            staged_dir,
            git_url=None,
            commit=build_servo_port.DEFAULT_SERVO_COMMIT,
            apply_patches=True,
            offline=True,
        )
        ports_hros = staged_dir / "ports" / "hros"
        for target_json in (
            "x86_64-hros-linux-gnu.json",
            "x86_64-hros.json",
            "aarch64-hros-linux-gnu.json",
            "aarch64-hros.json",
        ):
            self.assertTrue((ports_hros / target_json).is_file(), f"Missing {target_json}")
        self.assertEqual(build_servo_port.SUPPORTED_SERVO_ARCHES, ("x86_64", "aarch64"))

        vendor_crates = ports_hros / "vendor"
        self.assertTrue((vendor_crates / "swgl-0.70.0" / "Cargo.toml").is_file())
        self.assertTrue((vendor_crates / "webrender-0.70.1" / "Cargo.toml").is_file())
        self.assertFalse((vendor_crates / "surfman-0.14.0").exists())
        self.assertFalse((vendor_crates / "wr_glyph_rasterizer-0.70.0").exists())

        servo_cargo_home = REPO_ROOT.parent / "servo_cargo_home"
        vendor_cargo_dir = REPO_ROOT / "vendor" / "cargo_vendor"
        if servo_cargo_home.is_dir() or vendor_cargo_dir.is_dir():
            env = os.environ.copy()
            if "CARGO_HOME" not in env and servo_cargo_home.is_dir():
                env["CARGO_HOME"] = str(servo_cargo_home.resolve())
            for filter_triple in ("x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu"):
                res = subprocess.run(
                    [
                        "cargo",
                        "+nightly",
                        "metadata",
                        "--offline",
                        "--locked",
                        "--filter-platform",
                        filter_triple,
                        "--format-version",
                        "1",
                    ],
                    cwd=ports_hros,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(
                    res.returncode,
                    0,
                    f"Offline locked metadata ({filter_triple}) failed:\n{res.stderr}",
                )
                self.assertNotIn("warning:", res.stderr)

    def test_pure_rust_servo_shims_compile_warning_free(self) -> None:
        env = os.environ.copy()
        cargo_bin = pathlib.Path.home() / ".cargo" / "bin"
        env["PATH"] = f"{env.get('PATH', '')}:{cargo_bin}"
        env["RUSTUP_TOOLCHAIN"] = "stable"
        env["RUSTFLAGS"] = "-D warnings"
        target_dir = REPO_ROOT / "target" / "shims_unit_check"
        offline_flags = (
            ["--offline"]
            if os.environ.get("CARGO_NET_OFFLINE") == "true"
            or (REPO_ROOT / "target" / ".cargo_home_mirror").exists()
            else []
        )
        for shim_name in ("fontsan_dummy", "harfbuzz_sys_dummy"):
            res = subprocess.run(
                ["cargo", "check", *offline_flags, "--target-dir", str(target_dir)],
                cwd=SERVO_PORT_DIR / "shims" / shim_name,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{shim_name} failed cargo check:\n{res.stderr}")

        nightly_env = env.copy()
        nightly_env["RUSTUP_TOOLCHAIN"] = "nightly"
        res_std = subprocess.run(
            [
                "cargo",
                "check",
                *offline_flags,
                "--target",
                str(REPO_ROOT / "libc_stubs" / "x86_64-hros-none.json"),
                "-Z",
                "json-target-spec",
                "-Z",
                "build-std=core,alloc",
                "--target-dir",
                str(target_dir),
            ],
            cwd=SERVO_PORT_DIR / "hr_std",
            env=nightly_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res_std.returncode, 0, f"hr_std failed bare-metal cargo check:\n{res_std.stderr}")

        res_std_aarch64 = subprocess.run(
            [
                "cargo",
                "check",
                *offline_flags,
                "--target",
                str(SERVO_PORT_DIR / "aarch64-hros-linux-gnu.json"),
                "-Z",
                "json-target-spec",
                "-Z",
                "build-std=core,alloc,std,panic_abort",
                "--target-dir",
                str(target_dir),
            ],
            cwd=SERVO_PORT_DIR / "hr_std",
            env=nightly_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res_std_aarch64.returncode,
            0,
            f"hr_std failed aarch64-hros-linux-gnu check:\n{res_std_aarch64.stderr}",
        )

    def test_resolve_font_shaping_link_flags_aliases_new_crate_disambiguators(self) -> None:
        sample_nm = "\n".join(
            [
                "00000000047cd4db T _RNvMs4_NtCsj0cmFjGoY2G_5fonts4fontNtB5_4Font11glyph_index",
                "00000000047cd520 T _RNvMs4_NtCsj0cmFjGoY2G_5fonts4fontNtB5_4Font15glyph_h_advance",
                "00000000047efe16 T _RNvCsgtfWF8s1WCz_12harfbuzz_sys16hb_buffer_create",
                "00000000047cd4db T _RNvMs4_NtCsj0cmFjGoY2G_5fonts4fontNtB5_4Font19can_do_fast_shaping",
                "00000000047e1ac9 T _RINvMNtNtCs8qbYlt9TKPJ_3std4sync9once_lockINtB3_8OnceLockbE10initializeNCINvB2_11get_or_initNCNvMs4_NtCsj0cmFjGoY2G_5fonts4fontNtB1A_4Font19can_do_fast_shaping0E0zEB1C_",
            ]
        )
        flags = link_servo_elf.resolve_font_shaping_link_flags(sample_nm)
        self.assertIn(
            "--defsym=hros_servo_font_glyph_index=_RNvMs4_NtCsj0cmFjGoY2G_5fonts4fontNtB5_4Font11glyph_index",
            flags,
        )
        self.assertIn("--wrap=_RNvCsgtfWF8s1WCz_12harfbuzz_sys16hb_buffer_create", flags)
        self.assertIn(
            "--defsym=__wrap__RNvCsgtfWF8s1WCz_12harfbuzz_sys16hb_buffer_create=__wrap__RNvCs1fhjkY1Pec6_12harfbuzz_sys16hb_buffer_create",
            flags,
        )
        self.assertIn(
            "--wrap=_RNvMs4_NtCsj0cmFjGoY2G_5fonts4fontNtB5_4Font19can_do_fast_shaping",
            flags,
        )
        self.assertIn(
            "--defsym=__wrap__RNvMs4_NtCsj0cmFjGoY2G_5fonts4fontNtB5_4Font19can_do_fast_shaping=__wrap__RNvMs4_NtCscxunCzUJQRk_5fonts4fontNtB5_4Font19can_do_fast_shaping",
            flags,
        )

    def test_servo_port_security_json_and_html_loader_unit_suite(self) -> None:
        env = os.environ.copy()
        cargo_bin = pathlib.Path.home() / ".cargo" / "bin"
        env["PATH"] = f"{env.get('PATH', '')}:{cargo_bin}"
        env["RUSTUP_TOOLCHAIN"] = "stable"
        with tempfile.TemporaryDirectory() as tmp_dir:
            test_bin = pathlib.Path(tmp_dir) / "servo_port_unit_tests"
            compile_res = subprocess.run(
                [
                    "rustc",
                    "--edition",
                    "2021",
                    "--test",
                    "-D",
                    "warnings",
                    str(SERVO_PORT_DIR / "src" / "lib.rs"),
                    "-o",
                    str(test_bin),
                ],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                compile_res.returncode,
                0,
                f"servo_port unit test compilation failed:\n{compile_res.stderr}",
            )
            run_res = subprocess.run(
                [str(test_bin), "--test-threads=2"],
                cwd=REPO_ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                run_res.returncode,
                0,
                f"servo_port unit tests failed:\n{run_res.stdout}\n{run_res.stderr}",
            )
            self.assertIn("test result: ok.", run_res.stdout)
            for required_test in (
                "sec02_early_return_drains_pending_origin ... ok",
                "sec02_builtin_about_test_and_vfs_route_parity ... ok",
                "sec02_outbound_headers_reject_crlf_and_invalid_tokens ... ok",
                "sec02_encoded_query_whitespace_allowed_and_nul_or_path_ctl_denied ... ok",
                "bare_metal_http_response_preserves_status_headers_and_never_fakes_cors ... ok",
                "find_dirty_pixel_span_skips_clean_rows_and_bounds_even_odd_spans ... ok",
            ):
                self.assertIn(required_test, run_res.stdout)

            rmeta_out = pathlib.Path(tmp_dir) / "servo_entry.rmeta"
            nightly_env = env.copy()
            nightly_env["RUSTUP_TOOLCHAIN"] = "nightly"
            entry_res = subprocess.run(
                [
                    "rustc",
                    "--edition",
                    "2021",
                    "--crate-type",
                    "staticlib",
                    "--target",
                    "x86_64-unknown-none",
                    "-C",
                    "panic=abort",
                    "-C",
                    "relocation-model=static",
                    "-D",
                    "warnings",
                    "--emit=metadata",
                    "-o",
                    str(rmeta_out),
                    str(BOOT_DIR / "servo_entry.rs"),
                ],
                cwd=REPO_ROOT,
                env=nightly_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                entry_res.returncode,
                0,
                f"servo_entry.rs bare-metal metadata check failed:\n{entry_res.stderr}",
            )
            nav_src = (BOOT_DIR / "servo_nav.rs").read_text(encoding="utf-8")
            self.assertIn('(NET_ERROR_HTML.as_ptr(), NET_ERROR_HTML.len(), url_slice)', nav_src)
            self.assertIn('(url_slice.as_ptr(), url_slice.len(), b"")', nav_src)

    def test_linker_servo_ld_emits_pure_readonly_rodata_pt_load(self) -> None:
        linker_bin = (
            build_servo_port.shutil.which("ld.lld")
            or build_servo_port.shutil.which("ld.lld-21")
            or build_servo_port.shutil.which("ld.lld-18")
            or (
                "/usr/lib/llvm-21/bin/ld.lld"
                if pathlib.Path("/usr/lib/llvm-21/bin/ld.lld").is_file()
                else (
                    "/usr/lib/llvm-18/bin/ld.lld"
                    if pathlib.Path("/usr/lib/llvm-18/bin/ld.lld").is_file()
                    else "ld"
                )
            )
        )
        with tempfile.TemporaryDirectory() as tmp_root:
            root = pathlib.Path(tmp_root)
            boot_s = root / "boot.s"
            boot_o = root / "boot.o"
            kern_s = root / "kern.s"
            kern_o = root / "kern.o"
            out_elf = root / "kernel_wx_check.elf"
            boot_s.write_text(
                ".section .multiboot,\"a\",@progbits\n.long 0x1badb002, 0, -0x1badb002\n"
                ".text\n.globl _start\n_start:\n    ret\n"
                ".data\nboot_var:\n    .quad 1\n",
                encoding="utf-8",
            )
            kern_s.write_text(
                ".text\n.globl kfn\nkfn:\n    ret\n"
                ".section .rodata,\"a\",@progbits\nkconst:\n    .asciz \"pure-readonly\"\n"
                ".section .init_array,\"aw\",@init_array\n.p2align 3\n    .quad kfn\n"
                ".data\nkdata:\n    .quad 42\n"
                ".bss\n.p2align 4\nkbss:\n    .skip 64\n",
                encoding="utf-8",
            )
            subprocess.run(["as", "--64", "-o", str(boot_o), str(boot_s)], check=True)
            subprocess.run(["as", "--64", "-o", str(kern_o), str(kern_s)], check=True)
            subprocess.run(
                [
                    linker_bin,
                    "-n",
                    "-T",
                    str(BOOT_DIR / "linker_servo.ld"),
                    "-o",
                    str(out_elf),
                    str(boot_o),
                    str(kern_o),
                ],
                check=True,
            )
            sec_out = subprocess.check_output(["readelf", "-SW", str(out_elf)], text=True)
            ro_match = re.search(
                r"\[\s*\d+\]\s+\.rodata\s+PROGBITS\s+([0-9a-f]+)\s+[0-9a-f]+\s+[0-9a-f]+\s+[0-9a-f]+\s+(\S+)",
                sec_out,
            )
            self.assertIsNotNone(ro_match, sec_out)
            assert ro_match is not None
            ro_vaddr = int(ro_match.group(1), 16)
            ro_flags = ro_match.group(2)
            self.assertIn("A", ro_flags)
            self.assertNotIn("W", ro_flags, f".rodata must not be writable: {ro_flags}")
            self.assertNotIn("X", ro_flags, f".rodata must not be executable: {ro_flags}")

            ph_out = subprocess.check_output(["readelf", "-lW", str(out_elf)], text=True)
            self.assertNotIn("RWE", ph_out)
            self.assertRegex(
                ph_out,
                rf"LOAD\s+0x[0-9a-f]+\s+0x{ro_vaddr:016x}\s+0x{ro_vaddr:016x}\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+R\s+0x1000",
            )

            sym_out = subprocess.check_output(["readelf", "-sW", str(out_elf)], text=True)
            syms: dict[str, int] = {}
            for line in sym_out.splitlines():
                parts = line.split()
                if len(parts) >= 8 and parts[7] in {
                    "__rodata_start",
                    "__rodata_end",
                    "__data_start",
                    "__init_array_start",
                    "__init_array_end",
                }:
                    syms[parts[7]] = int(parts[1], 16)
            self.assertEqual(syms["__rodata_start"], ro_vaddr)
            self.assertEqual(syms["__rodata_start"] & 0xFFF, 0)
            self.assertEqual(syms["__rodata_end"] & 0xFFF, 0)
            self.assertLess(syms["__rodata_start"], syms["__rodata_end"])
            self.assertEqual(syms["__rodata_end"], syms["__data_start"])
            self.assertGreaterEqual(syms["__init_array_start"], syms["__data_start"])
            self.assertEqual(syms["__init_array_end"] - syms["__init_array_start"], 8)

    def test_linker_servo_user_no_phdrs_ld_page_disjoint_rodata_and_data(self) -> None:
        linker_bin = (
            build_servo_port.shutil.which("ld.lld")
            or build_servo_port.shutil.which("ld.lld-21")
            or build_servo_port.shutil.which("ld.lld-18")
            or (
                "/usr/lib/llvm-21/bin/ld.lld"
                if pathlib.Path("/usr/lib/llvm-21/bin/ld.lld").is_file()
                else (
                    "/usr/lib/llvm-18/bin/ld.lld"
                    if pathlib.Path("/usr/lib/llvm-18/bin/ld.lld").is_file()
                    else "ld"
                )
            )
        )
        with tempfile.TemporaryDirectory() as tmp_root:
            root = pathlib.Path(tmp_root)
            user_s = root / "servo_user.s"
            user_o = root / "servo_user.o"
            out_elf = root / "servo_user_wx_check.elf"
            user_s.write_text(
                ".text\n.globl _servo_start\n_servo_start:\n    ret\n"
                ".section .rodata,\"a\",@progbits\nuconst:\n    .asciz \"pure-user-rodata\"\n"
                ".section .init_array,\"aw\",@init_array\n.p2align 3\n    .quad _servo_start\n"
                ".section .ctors,\"aw\",@progbits\n.p2align 3\n    .quad _servo_start\n"
                ".data\nudata:\n    .quad 99\n    .quad __init_array_start\n    .quad __init_array_end\n"
                ".bss\n.p2align 4\nubss:\n    .skip 64\n",
                encoding="utf-8",
            )
            subprocess.run(["as", "--64", "-o", str(user_o), str(user_s)], check=True)
            subprocess.run(
                [
                    linker_bin,
                    "-n",
                    "-T",
                    str(BOOT_DIR / "linker_servo_user_no_phdrs.ld"),
                    "-o",
                    str(out_elf),
                    str(user_o),
                ],
                check=True,
            )
            sec_out = subprocess.check_output(["readelf", "-SW", str(out_elf)], text=True)
            ro_match = re.search(
                r"\[\s*\d+\]\s+\.rodata\s+PROGBITS\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)\s+[0-9a-f]+\s+(\S+)",
                sec_out,
            )
            init_match = re.search(
                r"\[\s*\d+\]\s+\.init_array\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+(\S+)",
                sec_out,
            )
            data_match = re.search(
                r"\[\s*\d+\]\s+\.data\s+PROGBITS\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+(\S+)",
                sec_out,
            )
            self.assertIsNotNone(ro_match, sec_out)
            self.assertIsNotNone(init_match, sec_out)
            self.assertIsNotNone(data_match, sec_out)
            assert ro_match is not None and init_match is not None and data_match is not None
            ro_vaddr, ro_size, ro_flags = (
                int(ro_match.group(1), 16),
                int(ro_match.group(2), 16),
                ro_match.group(3),
            )
            init_vaddr, init_off, init_size, init_flags = (
                int(init_match.group(1), 16),
                int(init_match.group(2), 16),
                int(init_match.group(3), 16),
                init_match.group(4),
            )
            data_vaddr, data_off, data_size, data_flags = (
                int(data_match.group(1), 16),
                int(data_match.group(2), 16),
                int(data_match.group(3), 16),
                data_match.group(4),
            )
            self.assertEqual(ro_flags, "A")
            self.assertEqual(init_flags, "WA")
            self.assertEqual(data_flags, "WA")
            self.assertEqual(ro_vaddr & 0xFFF, 0)
            self.assertEqual(init_vaddr & 0xFFF, 0)
            self.assertEqual(data_vaddr & 0xFFF, 0)
            self.assertLess((ro_vaddr + max(ro_size, 1) - 1) >> 12, init_vaddr >> 12)
            self.assertEqual(init_size, 16)
            self.assertEqual(data_size, 24)

            ph_out = subprocess.check_output(["readelf", "-lW", str(out_elf)], text=True)
            self.assertNotIn("RWE", ph_out)
            loads = [
                (int(m.group(1), 16), int(m.group(2), 16), m.group(3).strip())
                for m in re.finditer(
                    r"^\s*LOAD\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s+([RWE ]+?)\s+0x[0-9a-f]+\s*$",
                    ph_out,
                    flags=re.M,
                )
            ]
            self.assertGreaterEqual(len(loads), 3, ph_out)
            self.assertEqual(loads[1][0], ro_vaddr)
            self.assertEqual(loads[1][2], "R")
            self.assertEqual(loads[2][0], init_vaddr)
            self.assertEqual(loads[2][2], "RW")
            for idx_a, (va_a, sz_a, fl_a) in enumerate(loads):
                if sz_a == 0:
                    continue
                pages_a = set(range(va_a >> 12, ((va_a + sz_a - 1) >> 12) + 1))
                for va_b, sz_b, fl_b in loads[idx_a + 1 :]:
                    if sz_b == 0:
                        continue
                    pages_b = set(range(va_b >> 12, ((va_b + sz_b - 1) >> 12) + 1))
                    self.assertTrue(
                        pages_a.isdisjoint(pages_b),
                        f"PT_LOAD page overlap between ({va_a:#x}, {fl_a}) and ({va_b:#x}, {fl_b}):\n{ph_out}",
                    )

            elf_bytes = out_elf.read_bytes()
            init0, init1 = struct.unpack_from("<2Q", elf_bytes, init_off)
            self.assertEqual(init0, 0x60000000)
            self.assertEqual(init1, 0x60000000)
            udata_val, init_start, init_end = struct.unpack_from("<3Q", elf_bytes, data_off)
            self.assertEqual(udata_val, 99)
            self.assertEqual(init_start, init_vaddr)
            self.assertEqual(init_end - init_start, 16)

    def test_servo_user_elf_isolated_target_and_memory_ceiling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_root:
            root = pathlib.Path(tmp_root)
            valid_elf = _write_synthetic_elf64(
                root / "valid.elf",
                (
                    (1, 0x5, 0x60000000, 0x05000000),
                    (1, 0x6, 0x65000000, 0x02000000),
                ),
            )
            self.assertEqual(
                link_servo_elf.verify_servo_user_elf_bounds(valid_elf),
                0x67000000,
            )

            at_ceiling_elf = _write_synthetic_elf64(
                root / "at_ceiling.elf",
                ((1, 0x6, 0x60000000, 0x10000000),),
            )
            with self.assertRaisesRegex(ValueError, "0x70000000"):
                link_servo_elf.verify_servo_user_elf_bounds(at_ceiling_elf)

            oversized_elf = _write_synthetic_elf64(
                root / "oversized_bss.elf",
                ((1, 0x6, 0x65AD3000, 0x662093E8),),
            )
            with self.assertRaisesRegex(ValueError, "0xcbcdc3e8"):
                link_servo_elf.verify_servo_user_elf_bounds(oversized_elf)

            rwe_elf = _write_synthetic_elf64(
                root / "rwe.elf",
                ((1, 0x7, 0x60000000, 0x1000),),
            )
            with self.assertRaisesRegex(ValueError, "RWE"):
                link_servo_elf.verify_servo_user_elf_bounds(rwe_elf)

            self.assertEqual(
                link_servo_elf.SERVO_USER_LIBC_ARCHIVE_REL,
                "libc_stubs/target/servo_user/x86_64-hros-none/release/liblibc_stubs.a",
            )
            self.assertNotEqual(
                link_servo_elf.SERVO_USER_LIBC_ARCHIVE_REL,
                "libc_stubs/target/x86_64-hros-none/release/liblibc_stubs.a",
            )

            recorded_cmds: list[list[str]] = []

            def fake_run_in_root(
                cmd: list[str], env: dict[str, str] | None = None
            ) -> None:
                _ = env
                recorded_cmds.append(list(cmd))
                if "libc_stubs/Cargo.toml" in cmd:
                    out_libc = (
                        root
                        / "libc_stubs/target/servo_user/x86_64-hros-none/release/liblibc_stubs.a"
                    )
                    out_libc.parent.mkdir(parents=True, exist_ok=True)
                    out_libc.write_bytes(b"servo-user-libc")
                elif "runtime_nostd/Cargo.toml" in cmd:
                    out_nostd = (
                        root
                        / "runtime_nostd/target/x86_64-hros-none/release/libhr_runtime_nostd.a"
                    )
                    out_nostd.parent.mkdir(parents=True, exist_ok=True)
                    out_nostd.write_bytes(b"nostd")

            with (
                unittest.mock.patch.object(link_servo_elf, "PROJECT_ROOT", root),
                unittest.mock.patch.object(
                    link_servo_elf, "_run_in_root", side_effect=fake_run_in_root
                ),
            ):
                prepared = link_servo_elf._prepare_libc_and_nostd_archives(
                    skip_libc_stubs=False
                )
            self.assertIsNotNone(prepared)
            assert prepared is not None
            libc_a, _nostd_dst = prepared
            self.assertEqual(
                libc_a,
                root
                / "libc_stubs/target/servo_user/x86_64-hros-none/release/liblibc_stubs.a",
            )
            self.assertFalse(
                (
                    root
                    / "libc_stubs/target/x86_64-hros-none/release/liblibc_stubs.a"
                ).exists()
            )
            libc_cargo_cmd = recorded_cmds[0]
            if link_servo_elf.cargo_offline_args():
                self.assertIn("--offline", libc_cargo_cmd)
            else:
                self.assertNotIn("--offline", libc_cargo_cmd)
            with unittest.mock.patch.dict(os.environ, {"CARGO_NET_OFFLINE": "true"}):
                self.assertEqual(link_servo_elf.cargo_offline_args(), ["--offline"])
            self.assertEqual(
                link_servo_elf.cargo_offline_args(explicit_offline=True), ["--offline"]
            )
            self.assertIn("--target-dir", libc_cargo_cmd)
            tdir_idx = libc_cargo_cmd.index("--target-dir")
            self.assertEqual(libc_cargo_cmd[tdir_idx + 1], "libc_stubs/target/servo_user")
            self.assertIn("servo_user", libc_cargo_cmd)

        real_user_elf = BOOT_DIR / "servo_user.elf"
        if real_user_elf.is_file():
            real_highest_end = link_servo_elf.verify_servo_user_elf_bounds(real_user_elf)
            self.assertGreater(real_highest_end, 0x60000000)
            self.assertLess(real_highest_end, 0x70000000)

    def test_rustybuzz_marker_skips_legacy_harfbuzz_wraps(self) -> None:
        sample_nm = "\n".join(
            [
                "0000000000001000 T _RNvMs4_NtCsABCD_5fonts4fontNtB5_4Font11glyph_index",
                "0000000000001100 T _RNvMs4_NtCsABCD_5fonts4fontNtB5_4Font15glyph_h_advance",
                "0000000000001200 T _RNvCsXYZ_12harfbuzz_sys16hb_buffer_create",
                "0000000000002000 R HROS_RUSTYBUZZ_SHAPER_ACTIVE",
            ]
        )
        flags = link_servo_elf.resolve_font_shaping_link_flags(sample_nm)
        self.assertIn(
            "--defsym=hros_servo_font_glyph_index=_RNvMs4_NtCsABCD_5fonts4fontNtB5_4Font11glyph_index",
            flags,
        )
        self.assertFalse(any(f.startswith("--wrap=") for f in flags), f"Unexpected wraps: {flags}")


if __name__ == "__main__":
    unittest.main()
