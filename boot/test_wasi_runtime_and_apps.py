#!/usr/bin/env python3
"""
Test Suite: HR-OS WASI Runtime & Application Ecosystem
======================================================
Validates that:
1. Real Rust applications compile cleanly to WASI (wasm32-wasip1)
2. Produced .wasm binaries contain valid WebAssembly magic headers and WASI imports
3. A WASI preview 1 host runtime correctly captures fd_write I/O and proc_exit
4. The .hrapp container format natively supports WASI packages (wasi_calc.hrapp)
5. The WasmRunnerApp provides interactive WASI execution and bytecode inspection
6. The kernel Cranelift WASI engine (hr_wasm/runtime_nostd) is wired to kernel primitives
"""
import sys
sys.dont_write_bytecode = True

import os
import shutil
import subprocess
import unittest


def _cargo_env_for_target(target_triple: str) -> dict[str, str]:
    """Return an env dict pinned to a rustup toolchain with `target_triple` installed."""
    env = os.environ.copy()
    env.setdefault("CARGO_BUILD_JOBS", "2")
    rustup_bin = shutil.which("rustup")
    if not rustup_bin:
        return env
    env_tc = env.get("RUSTUP_TOOLCHAIN", "").strip()
    candidates: list[str | None] = ([env_tc] if env_tc else []) + [None, "stable", "nightly"]
    seen: set[str | None] = set()
    for tc in candidates:
        if tc in seen:
            continue
        seen.add(tc)
        cmd = [rustup_bin, "target", "list", "--installed"]
        if tc is not None:
            cmd.extend(["--toolchain", tc])
        probe_env = env.copy()
        if tc is None:
            probe_env.pop("RUSTUP_TOOLCHAIN", None)
        res = subprocess.run(cmd, capture_output=True, text=True, env=probe_env, check=False)
        installed = {line.strip() for line in res.stdout.splitlines()}
        if res.returncode == 0 and target_triple in installed:
            if tc is not None:
                env["RUSTUP_TOOLCHAIN"] = tc
            else:
                env.pop("RUSTUP_TOOLCHAIN", None)
            return env
    return env


class TestWasiRuntimeAndApps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        boot_dir = os.path.dirname(os.path.abspath(__file__))
        cls.repo_root = os.path.dirname(boot_dir)
        raw_hr_lang = os.environ.get("HR_LANG_ROOT", "").strip()
        cls.hr_lang_root = (
            os.path.abspath(raw_hr_lang)
            if raw_hr_lang
            else os.path.abspath(os.path.join(cls.repo_root, "..", "hr-lang"))
        )

    def test_01_rust_wasi_compilation(self):
        """Verify Rust crate compiles to real wasm32-wasip1 binary."""
        wasm_path = os.path.join(
            self.hr_lang_root, "test_wasm/target/wasm32-wasip1/release/hello.wasm"
        )
        # Ensure it exists or build it
        if not os.path.exists(wasm_path):
            cmd = [
                os.environ.get("CARGO") or "cargo",
                "build",
                "-j",
                "2",
                "--manifest-path",
                "test_wasm/Cargo.toml",
                "--target",
                "wasm32-wasip1",
                "--release",
            ]
            res = subprocess.run(
                cmd,
                cwd=self.hr_lang_root,
                env=_cargo_env_for_target("wasm32-wasip1"),
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                res.returncode, 0, f"Cargo build failed: {res.stderr}"
            )

        self.assertTrue(
            os.path.exists(wasm_path), "hello.wasm was not generated"
        )
        size = os.path.getsize(wasm_path)
        self.assertGreater(size, 1024, "hello.wasm is too small")

    def test_02_wasm_binary_structure_and_imports(self):
        """Verify WASM magic header and wasi_snapshot_preview1 import section."""
        wasm_path = os.path.join(
            self.hr_lang_root, "test_wasm/target/wasm32-wasip1/release/hello.wasm"
        )
        with open(wasm_path, "rb") as f:
            header = f.read(8)

        # Magic: \0asm, version: 1
        self.assertEqual(header[:4], b"\x00asm", "Invalid WASM magic bytes")
        self.assertEqual(header[4:], b"\x01\x00\x00\x00", "Invalid WASM version")

        # Check for wasi import string in binary
        with open(wasm_path, "rb") as f:
            content = f.read()
        self.assertIn(
            b"wasi_snapshot_preview1",
            content,
            "Missing wasi_snapshot_preview1 import",
        )
        self.assertIn(b"fd_write", content, "Missing fd_write syscall import")

    def test_03_wasi_execution_and_stdout_capture(self):
        """Verify that executing the WASI binary via a host runtime captures stdout."""
        wasm_path = os.path.join(
            self.hr_lang_root, "test_wasm/target/wasm32-wasip1/release/hello.wasm"
        )
        script = """
const fs = require('fs');
const wasmBuffer = fs.readFileSync(process.argv[1]);
let memory;
let output = '';

const wasi = {
  wasi_snapshot_preview1: {
    fd_write: (fd, iovs_ptr, iovs_len, nwritten_ptr) => {
      const view = new DataView(memory.buffer);
      const memBytes = new Uint8Array(memory.buffer);
      let total = 0;
      for (let i = 0; i < iovs_len; i++) {
        const ptr = view.getUint32(iovs_ptr + i * 8, true);
        const len = view.getUint32(iovs_ptr + i * 8 + 4, true);
        output += new TextDecoder('utf-8').decode(memBytes.subarray(ptr, ptr + len));
        total += len;
      }
      view.setUint32(nwritten_ptr, total, true);
      return 0;
    },
    proc_exit: (code) => {},
    environ_sizes_get: (c, s) => { new DataView(memory.buffer).setUint32(c, 0, true); return 0; },
    environ_get: () => 0,
    args_sizes_get: (c, s) => { new DataView(memory.buffer).setUint32(c, 0, true); return 0; },
    args_get: () => 0,
    clock_time_get: () => 0,
    fd_close: () => 0,
    fd_seek: () => 0,
    fd_fdstat_get: () => 0
  }
};

WebAssembly.instantiate(wasmBuffer, wasi).then(({ instance }) => {
  memory = instance.exports.memory;
  if (instance.exports._start) instance.exports._start();
  process.stdout.write(output);
});
"""
        res = subprocess.run(
            ["node", "-e", script, wasm_path],
            cwd=self.repo_root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            res.returncode, 0, f"Node WASI execution failed: {res.stderr}"
        )
        self.assertIn("Hello from WASM on HR-OS!", res.stdout)

    def test_04_wasi_app_container_in_vfs(self):
        """Verify .hrapp container format supports WASI packages in VFS."""
        vfs_path = os.path.join(self.repo_root, "boot/web_shell/core/vfs.ts")
        with open(vfs_path) as f:
            vfs_content = f.read()

        self.assertIn("wasi_calc.hrapp", vfs_content)
        self.assertIn("Rust wasm32-wasip1 Core", vfs_content)
        self.assertIn("app-wasm", vfs_content)

    def test_05_wasm_runner_app_features(self):
        """Verify WasmRunnerApp exposes WASI selector, hexdump, and execution."""
        runner_path = os.path.join(
            self.repo_root, "boot/web_shell/apps/wasm_runner.ts"
        )
        with open(runner_path) as f:
            content = f.read()

        self.assertIn("wasi_hello", content)
        self.assertIn("wasi_snapshot_preview1", content)
        self.assertIn("wasm-exec-btn", content)
        self.assertIn("wasm-hexdump", content)

    def test_06_kernel_cranelift_wasi_subsystem(self):
        """Verify kernel runtime_nostd and hr_wasm compile WASI binaries into native x86_64 code."""
        runtime_toml = os.path.join(self.repo_root, "runtime_nostd/Cargo.toml")
        with open(runtime_toml) as f:
            content = f.read()
        self.assertIn("WebAssembly JIT compiler and WASI runtime", content)

        wasm_toml = os.path.join(self.hr_lang_root, "hr_wasm/Cargo.toml")
        with open(wasm_toml) as f:
            content = f.read()
        self.assertIn("cranelift-codegen", content)
        self.assertIn("wasi", content.lower())

        # Ensure hello.wasm exists before executing host_test (even when tests run out-of-order)
        self.test_01_rust_wasi_compilation()
        # Execute native hr_wasm translation engine on test_wasm
        hr_wasm_dir = os.path.join(self.hr_lang_root, "hr_wasm")
        host_env = os.environ.copy()
        host_env.setdefault("CARGO_BUILD_JOBS", "2")
        res = subprocess.run(
            [os.environ.get("CARGO") or "cargo", "run", "-j", "2", "--example", "host_test"],
            cwd=hr_wasm_dir,
            env=host_env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"hr_wasm host_test failed: {res.stderr}")
        self.assertIn("Loaded wasm binary", res.stdout)
        self.assertIn("Compilation successful", res.stdout)
        self.assertIn("Code size:", res.stdout)

    def test_07_crit27_wasi_utf8_args_efault_csprng_pipes_vfs_and_calc(self):
        """Verify WASI UTF-8 multi-byte args/env, EFAULT bounds checks, WasiExitSignal, pipe reuse, VFS .., and Calc."""
        import json
        node_probe = r"""
        const fs = require('fs');
        const ts = require('typescript');
        function loadTs(rel, reqMap = {}) {
          const src = fs.readFileSync(rel, 'utf8');
          const js = ts.transpileModule(src, {
            compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2020 }
          }).outputText;
          const mod = { exports: {} };
          new Function('exports', 'module', 'require', js)(
            mod.exports,
            mod,
            (sp) => {
              if (sp in reqMap) return reqMap[sp];
              throw new Error('Unexpected require: ' + sp);
            }
          );
          return mod.exports;
        }
        const typesMod = loadTs('boot/web_shell/core/types.ts');
        const surfaceMod = loadTs('boot/web_shell/core/surface.ts', { './types': typesMod });
        const iconsMod = loadTs('boot/web_shell/ui/icons.ts');
        const vfsMod = loadTs('boot/web_shell/core/vfs.ts', { './types': typesMod, './surface': surfaceMod });
        const exfatMod = loadTs('boot/web_shell/core/exfat_service.ts', { './types': typesMod, './vfs': vfsMod, './surface': surfaceMod });
        const wasiMod = loadTs('boot/web_shell/core/hr_host_wasi.ts', { './types': typesMod, './surface': surfaceMod });
        const clipboardMod = loadTs('boot/web_shell/core/clipboard.ts', { './types': typesMod, './surface': surfaceMod });
        const calcMod = loadTs('boot/web_shell/apps/calculator.ts', {
          '../core/types': typesMod,
          '../core/surface': surfaceMod,
          '../core/clipboard': clipboardMod,
          '../core/window_gestures': { clampWindowToViewport: () => {} },
          '../ui/icons': iconsMod,
        });
        const sdkMod = loadTs('boot/web_shell/core/hr_host_sdk.ts', {
          './vfs': vfsMod,
          './types': typesMod,
          './surface': surfaceMod,
          './exfat_service': exfatMod,
          './hr_sdk': { HrCompiler: { compile: () => ({ success: true, logs: [] }) } },
          './hr_host_wasi': wasiMod,
        });
        const wasiCoreMod = loadTs('boot/web_shell/core/wasi_preview1.ts', {
          './types': typesMod,
        });
        const runnerMod = loadTs('boot/web_shell/apps/wasm_runner.ts', {
          '../core/types': typesMod,
          '../core/surface': surfaceMod,
          '../ui/icons': iconsMod,
          '../core/hr_wasm_backend': {
            HR_WASM_BACKEND: {
              getVs6KernelWasmBytes: () => new Uint8Array(0),
              getUsbKernelWasmBytes: () => new Uint8Array(0),
              compileAndInstantiate: () => ({ wasmBinary: new Uint8Array(8) }),
            },
          },
          '../core/hr_app_lifecycle': { readKernelExfatBytesAsync: async () => null },
          '../core/hr_host_sdk': sdkMod,
          '../core/hr_host_wasi': wasiMod,
          '../core/wasi_preview1': wasiCoreMod,
          '../core/exfat_service': exfatMod,
          '../core/vfs': vfsMod,
        });

        const mem = new WebAssembly.Memory({ initial: 1 });
        const envState = {
          stdout: [],
          stderr: [],
          exitCode: null,
          memory: mem,
          args: ['app.wasm', '🚀こんにちは'],
          envVars: { GREET: '€uro' },
        };
        const imp = runnerMod.createWasiImports(envState).wasi_snapshot_preview1;
        const rcSz = imp.args_sizes_get(0, 4);
        const view = new DataView(mem.buffer);
        const argc = view.getUint32(0, true);
        const argvByteSz = view.getUint32(4, true);
        const rcGet = imp.args_get(16, 64);
        const arg1Ptr = view.getUint32(20, true);
        const rawSlice = new Uint8Array(mem.buffer, arg1Ptr, argvByteSz - (arg1Ptr - 64) - 1);
        const decodedArg1 = new TextDecoder().decode(rawSlice);

        const oobFdWrite = imp.fd_write(1, -16, 1, 0);
        const oobRandom = imp.random_get(65500, 100);
        const okRandom = imp.random_get(256, 32);
        const randBytes = Array.from(new Uint8Array(mem.buffer, 256, 32));
        let caughtExit = -1;
        try {
          imp.proc_exit(42);
        } catch (e) {
          if (e instanceof wasiMod.WasiExitSignal) caughtExit = e.exitCode;
        }

        // Pipe slot reuse even when unread bytes remain on close
        const sys = sdkMod.HR_HOST_SDK.sys;
        for (let round = 0; round < 20; round++) {
          const [rfd, wfd] = sys.pipe();
          if (rfd < 0 || wfd < 0) throw new Error('Pipe leaked at round ' + round);
          sys.pipeWrite(wfd, 'unread-payload');
          sys.closeFd(wfd);
          sys.closeFd(rfd);
        }
        const activeSlots = [];
        for (let i = 0; i < 16; i++) activeSlots.push(sys.pipe());
        const seventeenth = sys.pipe();
        if (seventeenth[0] >= 0 && seventeenth[1] >= 0) activeSlots.push(seventeenth);
        for (const [r, w] of activeSlots) { sys.closeFd(r); sys.closeFd(w); }

        // VFS .. normalization in mkdir / writeFile / removeNode
        const vfs = vfsMod.VFS_INSTANCE;
        vfs.writeFile('/home/sub/../norm_check.txt', 'clean');
        const vfsRead = vfs.readFile('/home/norm_check.txt');
        const vfsRemoved = vfs.removeNode('/home/sub/../norm_check.txt');

        // Calculator angleMode & trailing token rejection
        const sinDeg90 = calcMod.evaluateMathExpression('sin(90)', 'deg');
        const trailingErr = calcMod.evaluateMathExpression('2+3)4', 'deg');
        const unclosedErr = calcMod.evaluateMathExpression('(2+3', 'deg');

        console.log(JSON.stringify({
          rcSz, argc, argvByteSz, rcGet, decodedArg1,
          oobFdWrite, oobRandom, okRandom,
          nonZeroRand: randBytes.some(b => b !== 0),
          caughtExit,
          seventeenth,
          vfsRead, vfsRemoved,
          sinDeg90, trailingErr, unclosedErr,
        }));
        """;
        proc = subprocess.run(
            ["node", "-e", node_probe],
            cwd=self.repo_root,
            capture_output=True,
            text=True,
            check=True,
        )
        out = json.loads(proc.stdout.strip().splitlines()[-1])
        self.assertEqual(out["rcSz"], 0)
        self.assertEqual(out["argc"], 2)
        expected_utf8_len = len("app.wasm\0".encode("utf-8")) + len("🚀こんにちは\0".encode("utf-8"))
        self.assertEqual(out["argvByteSz"], expected_utf8_len)
        self.assertEqual(out["rcGet"], 0)
        self.assertEqual(out["decodedArg1"], "🚀こんにちは")
        self.assertEqual(out["oobFdWrite"], 21)
        self.assertEqual(out["oobRandom"], 21)
        self.assertEqual(out["okRandom"], 0)
        self.assertTrue(out["nonZeroRand"])
        self.assertEqual(out["caughtExit"], 42)
        self.assertGreaterEqual(out["seventeenth"][0], 3)
        self.assertGreaterEqual(out["seventeenth"][1], 3)
        self.assertEqual(out["vfsRead"], "clean")
        self.assertTrue(out["vfsRemoved"])
        self.assertEqual(out["sinDeg90"], "1.")
        self.assertEqual(out["trailingErr"], "Error")
        self.assertEqual(out["unclosedErr"], "Error")


if __name__ == "__main__":
    unittest.main(verbosity=2)

