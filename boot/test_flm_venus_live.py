#!/usr/bin/env python3
"""Offline unit tests + live QEMU VirtIO-GPU Venus and VGA verification for optional `hros-flm`.

Offline tests validate `boot/qemu_gpu.py` `virgl_render_server` discovery and the optional
`flm-chat.hrapp` dual-target package contract (`native-elf` on HR-OS, `hr-wasm` in browsers).
Live KVM QEMU tests (gated behind `HROS_RUN_LIVE_TESTS=1` or `--live`) boot
`boot/kernel_full_mb.elf` with Ring-3 `boot/flm_user.elf` and `models/flm-tiny` on a modern
`virtio-blk-pci` ExFAT volume in both `venus` and `vga` modes and verify bit-exact inference
output parity.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import selectors
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import unittest.mock

sys.dont_write_bytecode = True

BOOT_DIR = pathlib.Path(__file__).resolve().parent
PROJECT_ROOT = BOOT_DIR.parent
if str(BOOT_DIR) not in sys.path:
    sys.path.insert(0, str(BOOT_DIR))

import create_servo_disk as csd
import link_servo_elf
import qemu_gpu
import test_virtio_gpu_live as tvgl
import test_webshell_security_and_vfs as twsv

X86_MB_ELF = BOOT_DIR / "kernel_full_mb.elf"
FLM_USER_ELF = BOOT_DIR / "flm_user.elf"
FLM_CHAT_HRAPP = BOOT_DIR / "flm_port" / "flm-chat.hrapp"
DEFAULT_FLM_TINY_DIR = PROJECT_ROOT.parent / "edge0-rs" / "models" / "flm-tiny"
DISK_SIZE_BYTES = 96 * 1024 * 1024
LIVE_MEMORY_MB = 3072
LIVE_SMP = 2
LIVE_TIMEOUT_SEC = 40.0


def _live_enabled() -> bool:
    return os.environ.get("HROS_RUN_LIVE_TESTS") == "1" or "--live" in sys.argv


def _resolve_model_dir() -> pathlib.Path:
    override = os.environ.get("FLM_TINY_DIR", "").strip()
    if override:
        return pathlib.Path(override)
    return DEFAULT_FLM_TINY_DIR


def _build_flm_exfat_disk(disk_path: pathlib.Path, model_dir: pathlib.Path) -> None:
    csd._create_sparse_image(disk_path, DISK_SIZE_BYTES)
    csd._format_exfat_file(disk_path, label="HROSFLM", cluster_size="32K")
    with open(disk_path, "r+b") as img:
        csd.write_file_to_exfat(img, "servo", FLM_USER_ELF.read_bytes())
        if FLM_CHAT_HRAPP.is_file():
            csd.write_file_to_exfat(img, "flm-chat.hrapp", FLM_CHAT_HRAPP.read_bytes())
        for entry in sorted(model_dir.iterdir()):
            if entry.is_file():
                csd.write_file_to_exfat(img, entry.name, entry.read_bytes())


def _run_flm_qemu(
    caps: qemu_gpu.HostGpuCapabilities,
    mode: str,
    disk_path: pathlib.Path,
) -> str:
    blk_args = [
        "-drive",
        f"file={disk_path},if=none,id=d0,format=raw,snapshot=on",
        "-device",
        "virtio-blk-pci,drive=d0,disable-legacy=on,disable-modern=off",
        "-d",
        "guest_errors",
    ]
    resolved_mode, cmd = qemu_gpu.build_qemu_command(
        caps,
        kernel=str(X86_MB_ELF),
        mode=mode,
        display="headless",
        memory_mb=LIVE_MEMORY_MB,
        smp=LIVE_SMP,
        extra_args=blk_args,
    )
    prev_server = os.environ.get("RENDER_SERVER_EXEC_PATH")
    env = qemu_gpu.build_qemu_env(caps, resolved_mode)
    if "RENDER_SERVER_EXEC_PATH" in env:
        os.environ["RENDER_SERVER_EXEC_PATH"] = env["RENDER_SERVER_EXEC_PATH"]
    try:
        return tvgl.run_interactive_qemu(cmd, timeout_sec=LIVE_TIMEOUT_SEC)
    finally:
        if prev_server is None:
            os.environ.pop("RENDER_SERVER_EXEC_PATH", None)
        else:
            os.environ["RENDER_SERVER_EXEC_PATH"] = prev_server


class TestFlmPortOffline(unittest.TestCase):
    """Offline checks for `virgl_render_server` discovery and `flm-chat.hrapp` manifest."""

    def test_discover_virgl_render_server_finds_companion_sysroot(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hros_sysroot_probe_") as tmp:
            root = pathlib.Path(tmp)
            wrap_bin = root / "wrap" / "qemu-system-x86_64"
            wrap_bin.parent.mkdir(parents=True)
            wrap_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            server = root / "usr" / "libexec" / "virgl_render_server"
            server.parent.mkdir(parents=True)
            server.write_text("#!/bin/sh\n", encoding="utf-8")
            server.chmod(0o755)
            prev = os.environ.pop("RENDER_SERVER_EXEC_PATH", None)
            try:
                found = qemu_gpu.discover_virgl_render_server(str(wrap_bin))
            finally:
                if prev is not None:
                    os.environ["RENDER_SERVER_EXEC_PATH"] = prev
            self.assertEqual(found, str(server))

    def test_flm_chat_hrapp_manifest_is_valid_dual_target(self) -> None:
        self.assertTrue(FLM_CHAT_HRAPP.is_file(), f"Missing {FLM_CHAT_HRAPP}")
        pkg = json.loads(FLM_CHAT_HRAPP.read_text(encoding="utf-8"))
        manifest = pkg["manifest"]
        self.assertEqual(manifest["id"], "app-flm-chat")
        backend = manifest["backend"]
        self.assertEqual(backend["kind"], "native-elf")
        self.assertEqual(backend["nativeApiPrefix"], "/api/kernel/app/flm-chat")
        self.assertEqual(backend["wasmFallback"], "hr-wasm")
        self.assertIn("api", manifest["permissions"])
        self.assertTrue(pkg["htmlTemplate"])
        self.assertTrue(pkg["hrSourceCode"])

    def test_native_api_prefix_rejects_privileged_cross_app_and_encoded_traversal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hros_flm_sec_") as tmp:
            bundle_js, _ = twsv._build_temp_shell_bundles(tmp)
            res = twsv._run_node_in_bundle(
                bundle_js,
                r"""
                const calls = [];
                const stubWasm = { invokeHandler: () => 0, getGlobalStateCount: () => 0 };
                const runReq = (manifest, caps, method, path) => new Promise((resolve) => {
                  dispatchGuestApiRequest(method, path, null, {
                    manifest,
                    compiledWasmMod: stubWasm,
                    hasCapability: (c) => caps.includes(c),
                    onNativeApiRequest: async (m, p) => {
                      calls.push(m + ' ' + p);
                      return { status: 200, ok: true, data: { proxied: true, path: p } };
                    },
                    getLiveSysStats: () => ({ memoryUsedMb: 1, memoryTotalMb: 2, osLabel: 'HR-OS', arch: 'x86_64' }),
                    reply: resolve,
                  });
                });

                const parsedPriv = parseManifestExtensions('backend: { kind: "native-elf" nativeApiPrefix: "/api/kernel/proc" }');
                const parsedUpper = parseManifestExtensions('backend: { kind: "native-elf" nativeApiPrefix: "/api/kernel/app/FlmChat" }');
                const parsedValid = parseManifestExtensions('backend: { kind: "native-elf" nativeApiPrefix: "/api/kernel/app/flm-chat" }');

                const privManifest = { id: 'app-evil', backend: { kind: 'native-elf', nativeApiPrefix: '/api/kernel/proc' } };
                const crossManifest = { id: 'app-evil', backend: { kind: 'native-elf', nativeApiPrefix: '/api/kernel/app/flm-chat' } };
                const validManifest = { id: 'app-flm-chat', backend: { kind: 'native-elf', nativeApiPrefix: '/api/kernel/app/flm-chat' } };

                const privRes = await runReq(privManifest, ['api'], 'POST', '/api/kernel/proc/kill');
                const crossRes = await runReq(crossManifest, ['api'], 'GET', '/api/kernel/app/flm-chat/status');
                const noCapRes = await runReq(validManifest, [], 'GET', '/api/kernel/app/flm-chat/status');
                const prefixCollision = await runReq(validManifest, ['api'], 'GET', '/api/kernel/app/flm-chat-evil/status');

                const badPaths = [
                  '/api/kernel/app/flm-chat/../../proc/kill',
                  '/api/kernel/app/flm-chat/%2e%2e/%2e%2e/proc/kill',
                  '/api/kernel/app/flm-chat/%2E%2E/proc/kill',
                  '/api/kernel/app/flm-chat/%2fstatus',
                  '/api/kernel/app/flm-chat/%2Fstatus',
                  '/api/kernel/app/flm-chat/%5cstatus',
                  '/api/kernel/app/flm-chat/%5Cstatus',
                  '/api/kernel/app/flm-chat/;v=1/status',
                  '/api/kernel/app/flm-chat/%3bstatus',
                  '/api/kernel/app/flm-chat/%252e%252e/proc/kill',
                  '/api/kernel/app/flm-chat/%00status',
                  '/api/kernel/app/flm-chat/\\..\\proc\\kill',
                ];
                const badStatuses = [];
                for (const p of badPaths) {
                  const r = await runReq(validManifest, ['api'], 'GET', p);
                  badStatuses.push({ path: p, ok: r.ok, status: r.status });
                }
                const okRes = await runReq(validManifest, ['api'], 'GET', '/api/kernel/app/flm-chat/status');
                return {
                  parsedPrivPrefix: parsedPriv.backend?.nativeApiPrefix ?? null,
                  parsedUpperPrefix: parsedUpper.backend?.nativeApiPrefix ?? null,
                  parsedValidPrefix: parsedValid.backend?.nativeApiPrefix ?? null,
                  privOk: privRes.ok,
                  crossOk: crossRes.ok,
                  noCapStatus: noCapRes.status,
                  prefixCollisionOk: prefixCollision.ok,
                  badStatuses,
                  okStatus: okRes.status,
                  okFlag: okRes.ok,
                  calls,
                };
                """,
            )
            self.assertIsNone(res["parsedPrivPrefix"])
            self.assertIsNone(res["parsedUpperPrefix"])
            self.assertEqual(res["parsedValidPrefix"], "/api/kernel/app/flm-chat")
            self.assertIs(res["privOk"], False)
            self.assertIs(res["crossOk"], False)
            self.assertEqual(res["noCapStatus"], 403)
            self.assertIs(res["prefixCollisionOk"], False)
            for item in res["badStatuses"]:
                self.assertIs(item["ok"], False, item)
                self.assertEqual(item["status"], 400, item)
            self.assertEqual(res["okStatus"], 200)
            self.assertIs(res["okFlag"], True)
            self.assertEqual(res["calls"], ["GET /api/kernel/app/flm-chat/status"])

    def test_flm_chat_hr_compiles_in_hr_wasm_and_native_hr_lang(self) -> None:
        hr_src = (BOOT_DIR / "flm_port" / "flm_chat.hr").read_text(encoding="utf-8")
        hr_backend = BOOT_DIR / "flm_port" / "flm_chat_backend.hr"
        self.assertTrue(hr_backend.is_file(), f"Missing {hr_backend}")
        with tempfile.TemporaryDirectory(prefix="hros_flm_hr_") as tmp:
            bundle_js, _ = twsv._build_temp_shell_bundles(tmp)
            res = twsv._run_node_in_bundle(
                bundle_js,
                f"""
                const compiled = HrCompiler.compile({json.dumps(hr_src)});
                const mod = HR_WASM_BACKEND.compileAndInstantiate({json.dumps(hr_src)});
                return {{
                  ok: compiled.success && mod.report.success,
                  wasmBytes: mod.report.wasmBytes,
                  fns: mod.report.functions,
                  prefix: compiled.package?.manifest?.backend?.nativeApiPrefix ?? null,
                  ping: mod.invokeHandler('hr_chat_ping', 2, 3),
                  bump: mod.invokeHandler('hr_chat_bump_turn', 4, 1),
                }};
                """,
            )
            self.assertIs(res["ok"], True, res)
            self.assertGreater(int(res["wasmBytes"]), 0)
            self.assertEqual(res["prefix"], "/api/kernel/app/flm-chat")
            self.assertIn("hr_chat_ping", res["fns"])
            self.assertIn("hr_chat_bump_turn", res["fns"])
            self.assertIsInstance(res["ping"], int)
            self.assertIsInstance(res["bump"], int)

        native_bin = PROJECT_ROOT.parent / "hr-lang" / "target" / "release" / "hr-lang"
        if native_bin.is_file() and os.access(native_bin, os.X_OK):
            proc = subprocess.run(
                [str(native_bin), "check", str(hr_backend)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")

    def test_link_servo_elf_with_flm_uses_isolated_target_and_gc_roots(self) -> None:
        self.assertNotEqual(
            link_servo_elf.SERVO_USER_FLM_LIBC_ARCHIVE_REL,
            link_servo_elf.SERVO_USER_LIBC_ARCHIVE_REL,
        )
        with tempfile.TemporaryDirectory(prefix="hros_flm_servo_link_") as tmp:
            root = pathlib.Path(tmp)
            recorded: list[list[str]] = []

            def fake_run(cmd: list[str], env: dict[str, str] | None = None) -> None:
                _ = env
                recorded.append(list(cmd))
                if "libc_stubs/Cargo.toml" in cmd:
                    out_libc = root / link_servo_elf.SERVO_USER_FLM_LIBC_ARCHIVE_REL
                    out_libc.parent.mkdir(parents=True, exist_ok=True)
                    out_libc.write_bytes(b"servo-flm-libc")
                elif "runtime_nostd/Cargo.toml" in cmd:
                    out_nostd = (
                        root / "runtime_nostd/target/x86_64-hros-none/release/libhr_runtime_nostd.a"
                    )
                    out_nostd.parent.mkdir(parents=True, exist_ok=True)
                    out_nostd.write_bytes(b"nostd")

            with (
                unittest.mock.patch.object(link_servo_elf, "PROJECT_ROOT", root),
                unittest.mock.patch.object(link_servo_elf, "_run_in_root", side_effect=fake_run),
            ):
                self.assertIsNone(link_servo_elf.resolve_optional_flm_archive(False))
                with self.assertRaises(FileNotFoundError):
                    link_servo_elf.resolve_optional_flm_archive(True)
                fake_flm = root / "boot" / "vendor_libs" / "libhros_flm.a"
                fake_flm.parent.mkdir(parents=True, exist_ok=True)
                fake_flm.write_bytes(b"flm-archive")
                self.assertEqual(link_servo_elf.resolve_optional_flm_archive(True), fake_flm)

                prepared = link_servo_elf._prepare_libc_and_nostd_archives(
                    skip_libc_stubs=False, explicit_offline=True, with_flm=True
                )
                self.assertIsNotNone(prepared)
                assert prepared is not None
                libc_a, nostd_dst = prepared
                self.assertEqual(libc_a, root / link_servo_elf.SERVO_USER_FLM_LIBC_ARCHIVE_REL)
                self.assertFalse((root / link_servo_elf.SERVO_USER_LIBC_ARCHIVE_REL).exists())
                cargo_cmd = recorded[0]
                tdir_idx = cargo_cmd.index("--target-dir")
                self.assertEqual(
                    cargo_cmd[tdir_idx + 1], link_servo_elf.SERVO_USER_FLM_LIBC_TARGET_DIR
                )
                feat_idx = cargo_cmd.index("--features")
                self.assertEqual(cargo_cmd[feat_idx + 1], "servo_user,flm_user")

                weak_s = root / "weak_ref.s"
                def_s = root / "weak_def.s"
                weak_o = root / "weak_ref.o"
                def_o = root / "weak_def.o"
                weak_s.write_text(".weak save_pristine_tdata\n.text\n.quad save_pristine_tdata\n")
                def_s.write_text(".text\n.globl save_pristine_tdata\nsave_pristine_tdata:\n ret\n")
                subprocess.run(["as", "--64", "-o", str(weak_o), str(weak_s)], check=True)
                subprocess.run(["as", "--64", "-o", str(def_o), str(def_s)], check=True)
                roots = link_servo_elf._collect_defined_weak_gc_roots([str(weak_o), str(def_o)])
                self.assertIn("--undefined=save_pristine_tdata", roots)

                fake_servo = root / "libhros_servo.a"
                fake_servo.write_bytes(b"servo")
                artifacts = link_servo_elf._ServoUserArtifacts(
                    servo_lib=fake_servo,
                    ft_lib=None,
                    mozjs_build_dir=None,
                    libmozjs_rlib=None,
                    libscript_bindings_rlib=None,
                    user_font_defsyms=[],
                )
                cmd = link_servo_elf._assemble_servo_user_link_cmd(
                    artifacts,
                    libc_a,
                    nostd_dst,
                    emit_map=False,
                    flm_lib=fake_flm,
                    out_elf_rel=str(root / "servo_user_flm.elf"),
                )
                self.assertIn("--gc-sections", cmd)
                self.assertIn(str(fake_flm), cmd)

    def test_create_servo_disk_with_flm_stages_and_indexes_hrapp_and_model(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hros_flm_disk_stage_") as tmp:
            root = pathlib.Path(tmp)
            staging = root / "stage"
            staging.mkdir()
            model_dir = root / "mini_model"
            model_dir.mkdir()
            (model_dir / "config.json").write_text('{"model_type":"qwen2"}\n', encoding="utf-8")
            (model_dir / "model.safetensors").write_bytes(b"weights")
            staged = csd._stage_disk_files(
                staging,
                [],
                include_servo_elf=False,
                with_flm=True,
                flm_model_dir=model_dir,
            )
            names = {p.name for p in staged}
            self.assertIn("flm-chat.hrapp", names)
            self.assertIn("config.json", names)
            self.assertIn("model.safetensors", names)
            idx_entries = json.loads(
                (staging / ".hros_exfat_index.json").read_text(encoding="utf-8")
            )
            indexed_names = {entry["name"] for entry in idx_entries}
            self.assertIn("flm-chat.hrapp", indexed_names)
            self.assertIn("config.json", indexed_names)
            self.assertIn("model.safetensors", indexed_names)


@unittest.skipUnless(
    _live_enabled(),
    "Live QEMU ferrisLM Venus tests require HROS_RUN_LIVE_TESTS=1 or --live",
)
class TestLiveFlmVenus(unittest.TestCase):
    """End-to-end Ring-3 QEMU KVM verification of `HrosVenusDevice` + `CpuDevice` parity."""

    def setUp(self) -> None:
        self.assertTrue(X86_MB_ELF.is_file(), f"Missing {X86_MB_ELF}")
        self.assertTrue(FLM_USER_ELF.is_file(), f"Missing {FLM_USER_ELF}")
        self.model_dir = _resolve_model_dir()
        if not self.model_dir.is_dir():
            self.skipTest(f"Missing model fixture directory: {self.model_dir}")
        self.caps = qemu_gpu.probe_host_gpu("x86_64")

    def test_live_venus_compute_and_cpu_fallback_parity(self) -> None:
        can_venus = (
            self.caps.has_virtio_gpu_gl
            and self.caps.rendernode is not None
            and self.caps.has_blob_prop
            and self.caps.has_venus_prop
            and self.caps.has_hostmem_prop
            and self.caps.has_egl_headless
        )
        if not can_venus:
            self.skipTest("Host lacks VirtIO-GPU Venus + DRM render node")
        server = qemu_gpu.discover_virgl_render_server(self.caps.qemu_bin)
        if server is None:
            self.skipTest("Host lacks virgl_render_server binary for Venus")

        with tempfile.TemporaryDirectory(prefix="hros_flm_live_") as tmp:
            disk_path = pathlib.Path(tmp) / "flm_disk.img"
            _build_flm_exfat_disk(disk_path, self.model_dir)

            venus_out = _run_flm_qemu(self.caps, "venus", disk_path)
            self.assertNotIn("DOUBLE FAULT", venus_out, venus_out)
            self.assertNotIn("vkr: ", venus_out, venus_out)
            self.assertRegex(
                venus_out,
                r'\[HROS-FLM-VENUS\] backend=venus gpu="[^"]+" .* vram_staged=1 wgsl_compute=PASS',
                venus_out,
            )
            self.assertIn(
                "[HROS-FLM-RPC] native_hr=PASS statvfs64=PASS status=200 models=200 session_gen=200",
                venus_out,
                venus_out,
            )
            venus_match = re.search(r"\[HROS-FLM\] generate_once=PASS out=(.*)", venus_out)
            self.assertIsNotNone(venus_match, venus_out)

            vga_out = _run_flm_qemu(self.caps, "vga", disk_path)
            self.assertNotIn("DOUBLE FAULT", vga_out, vga_out)
            self.assertIn("[HROS-FLM-VENUS] backend=cpu-fallback wgsl_compute=SKIP", vga_out, vga_out)
            self.assertIn(
                "[HROS-FLM-RPC] native_hr=PASS statvfs64=PASS status=200 models=200 session_gen=200",
                vga_out,
                vga_out,
            )
            vga_match = re.search(r"\[HROS-FLM\] generate_once=PASS out=(.*)", vga_out)
            self.assertIsNotNone(vga_match, vga_out)

            assert venus_match is not None and vga_match is not None
            self.assertEqual(venus_match.group(1), vga_match.group(1))

    def test_live_servo_user_with_flm_links_and_renders_desktop(self) -> None:
        servo_a = BOOT_DIR / "vendor_libs" / "libhros_servo.a"
        flm_a = BOOT_DIR / "vendor_libs" / "libhros_flm.a"
        if not servo_a.is_file() or not flm_a.is_file():
            self.skipTest("Missing libhros_servo.a or libhros_flm.a vendor archives")

        with tempfile.TemporaryDirectory(prefix="hros_servo_flm_e2e_") as tmp:
            tmp_p = pathlib.Path(tmp)
            out_elf = tmp_p / "servo_user_flm.elf"
            skip_flag = (
                ["--skip-libc-stubs"]
                if (PROJECT_ROOT / link_servo_elf.SERVO_USER_FLM_LIBC_ARCHIVE_REL).is_file()
                else []
            )
            rc = link_servo_elf.build_servo_user(
                ["--with-flm", "--offline", *skip_flag, f"--out-elf={out_elf}"]
            )
            self.assertEqual(rc, 0)
            highest_end = link_servo_elf.verify_servo_user_elf_bounds(out_elf)
            self.assertLess(highest_end, link_servo_elf.DEFAULT_SERVO_USER_MAX_END_VA)

            disk = tmp_p / "servo_flm_disk.img"
            mon_sock = tmp_p / "mon.sock"
            ppm_path = tmp_p / "screen.ppm"
            csd._create_sparse_image(disk, 256 * 1024 * 1024)
            csd._format_exfat_file(disk, label="HROSSERVO", cluster_size="32K")
            with open(disk, "r+b") as img:
                csd.write_file_to_exfat(img, "servo", out_elf.read_bytes())
                if FLM_CHAT_HRAPP.is_file():
                    csd.write_file_to_exfat(img, "flm-chat.hrapp", FLM_CHAT_HRAPP.read_bytes())
                for entry in sorted(self.model_dir.iterdir()):
                    if entry.is_file():
                        csd.write_file_to_exfat(img, entry.name, entry.read_bytes())

            extra = [
                "-drive",
                f"file={disk},if=none,id=d0,format=raw,snapshot=on",
                "-device",
                "virtio-blk-pci,drive=d0,disable-legacy=on,disable-modern=off",
                "-monitor",
                f"unix:{mon_sock},server,nowait",
            ]
            _mode, raw_cmd = qemu_gpu.build_qemu_command(
                self.caps,
                kernel=str(X86_MB_ELF),
                mode="vga",
                display="headless",
                memory_mb=LIVE_MEMORY_MB,
                smp=LIVE_SMP,
                extra_args=extra,
            )
            cmd: list[str] = []
            idx = 0
            while idx < len(raw_cmd):
                if raw_cmd[idx] == "-monitor" and idx + 1 < len(raw_cmd) and raw_cmd[idx + 1] == "none":
                    idx += 2
                    continue
                cmd.append(raw_cmd[idx])
                idx += 1

            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                assert proc.stdout is not None
                fd = proc.stdout.fileno()
                os.set_blocking(fd, False)
                serial_buf = bytearray()
                deadline = time.monotonic() + 20.0
                with selectors.DefaultSelector() as sel:
                    sel.register(fd, selectors.EVENT_READ)
                    while time.monotonic() < deadline:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        if sel.select(timeout=min(0.2, remaining)):
                            chunk = os.read(fd, 65536)
                            if not chunk:
                                break
                            serial_buf.extend(chunk)
                            if serial_buf.count(b"[SERVO-ELF] PRESENT_FRAME") >= 5:
                                break

                serial_text = serial_buf.decode("utf-8", errors="replace")
                self.assertNotIn("DOUBLE FAULT", serial_text, serial_text)
                self.assertNotIn("KERNEL PANIC", serial_text, serial_text)
                self.assertGreaterEqual(
                    serial_text.count("[SERVO-ELF] PRESENT_FRAME"), 5, serial_text
                )

                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as mon:
                    mon.connect(str(mon_sock))
                    time.sleep(0.05)
                    mon.sendall(f"screendump {ppm_path}\n".encode("utf-8"))
                    ppm_deadline = time.monotonic() + 4.0
                    while time.monotonic() < ppm_deadline:
                        if ppm_path.is_file() and ppm_path.stat().st_size > 100_000:
                            break
                        time.sleep(0.05)

                self.assertTrue(ppm_path.is_file(), "QEMU screendump PPM was not written")
                raw_ppm = ppm_path.read_bytes()
                header_parts = raw_ppm.split(b"\n", 3)
                w, h = (int(tok) for tok in header_parts[1].split())
                pixels = header_parts[3]
                unique_rgb = len(
                    {pixels[pos : pos + 3] for pos in range(0, min(len(pixels), w * h * 3), 3)}
                )
                self.assertGreater(
                    unique_rgb, 1000, f"Expected rendered desktop (>1000 colors), got {unique_rgb}"
                )
            finally:
                proc.terminate()
                proc.wait(timeout=5.0)


def main(argv: list[str]) -> int:
    filtered = [a for a in argv if a != "--live"]
    if "--live" in argv:
        os.environ["HROS_RUN_LIVE_TESTS"] = "1"
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    _ = (filtered, subprocess)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
